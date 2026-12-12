"""Re-rank a bug-candidate SARIF without CodeQL: against a diff, with a
consumer's feedback, or both (the diff first, then the feedback).

    cull rerank results.sarif [--diff d.patch] [--feedback feedback.jsonl] [-o ranked.sarif]

## --diff

Delta mode's ranking (`cull.scoping`, the same code `cull scan --diff` runs)
from what the SARIF already carries: each result's location and enclosing
function span, its evidence score before any band (`triageScore`), and the
scan's call graph (`runs[0].properties["cull/v1:call_graph"]`). Every result
gets `diff_proximity` (in-diff, changed-function, near-change with its hops,
changed-file, or null) in its evidence record and as `diffProximity`, its
score is banded, and `position`, `confidence`, `triageRank` and `rank`
follow the new order. `candidate_id` is never touched.

Two differences from a scan with the same diff, both stated in the run's
`cull/v1:diff`:

- no `diff-flow`: which accesses a changed line's value reaches is a query on
  the database (`DiffFlow.ql`). Those sites get the label their place gives
  them (changed-function, near-change, ...), band 0 to 5, never band 1.
- a SARIF written before cull carried its call graph walks only
  the edges of the results' own call chains, so near-change can miss a
  neighbour; `call_graph` says which was used.

A SARIF that already carries a diff's bands is re-banded from its
`triageScore` (or, from an older SARIF, the band is taken back off `rank`).

## --feedback

The feedback is `cull-feedback/v1`, one JSON object per line, appended by the
consumer (a JSONL file, one verdict per line):

    {"schema": "cull-feedback/v1", "ts": 1780000000, "candidate_id": "…",
     "outcome": "confirmed|refuted|inconclusive", "match": "strong|weak|none",
     "stack_hash": "…", "category": "heap-buffer-overflow",
     "evidence": {"kind": "triage|coverage|targeted"}, "cull_run": "<db_sha256>"}

Per candidate the latest line wins (by `ts`, then file order):

- `confirmed` leaves the active list: the result is dropped from `results`
  and listed, with its stack hash, under the run's `cull/v1:feedback`.
- `refuted` moves the result below every result not refuted, keeping the
  order among themselves. Only with evidence: a line without
  `evidence.kind` (coverage: the sink ran with no matching crash; targeted:
  a targeted attempt exhausted its budget; triage) is ignored and counted.
- `inconclusive` changes nothing.

`position` and `confidence` are recomputed over the new order (confidence
depends on position, `cull.reach`); each result touched carries
`cull/v1.feedback` = {outcome, match, stack_hash, ts}. Nothing else is
rewritten, the input file is never modified, and a feedback line whose
`cull_run` differs from the SARIF's `db_sha256` still applies by
`candidate_id` (the id names a place, not a run) and is counted as from
another run.
"""
from __future__ import annotations

import hashlib
import json
from typing import Any, Dict, Iterable, List, Mapping, Optional, Set, Tuple

FEEDBACK_SCHEMA = "cull-feedback/v1"
OUTCOMES = ("confirmed", "refuted", "inconclusive")
EVIDENCE_KINDS = ("triage", "coverage", "targeted")


def read_feedback(lines: Iterable[str]) -> Tuple[Dict[str, Dict[str, Any]], Dict[str, int]]:
    """The latest usable line per candidate_id, and counts of what was skipped."""
    latest: Dict[str, Tuple[Tuple[float, int], Dict[str, Any]]] = {}
    skipped = {"malformed": 0, "schema": 0, "outcome": 0, "refuted_without_evidence": 0}
    for n, line in enumerate(lines):
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except ValueError:
            skipped["malformed"] += 1
            continue
        if not isinstance(obj, Mapping) or obj.get("schema") != FEEDBACK_SCHEMA \
                or not obj.get("candidate_id"):
            skipped["schema"] += 1
            continue
        if obj.get("outcome") not in OUTCOMES:
            skipped["outcome"] += 1
            continue
        if obj["outcome"] == "refuted" and \
                (obj.get("evidence") or {}).get("kind") not in EVIDENCE_KINDS:
            skipped["refuted_without_evidence"] += 1
            continue
        ts = obj.get("ts")
        key = (float(ts) if isinstance(ts, (int, float)) else 0.0, n)
        cid = str(obj["candidate_id"])
        if cid not in latest or key >= latest[cid][0]:
            latest[cid] = (key, dict(obj))
    return {cid: obj for cid, (_k, obj) in latest.items()}, skipped


def _cid(res: Mapping[str, Any]) -> str:
    props = res.get("properties") or {}
    return str((props.get("cull/v1") or {}).get("candidate_id")
               or (props.get("evidence") or {}).get("candidate_id") or "")


def rerank(doc: Dict[str, Any], feedback: Mapping[str, Mapping[str, Any]],
           feedback_sha256: str = None) -> Dict[str, Any]:
    """The SARIF document re-ranked; `doc` is not modified."""
    from .reach import confidence
    doc = json.loads(json.dumps(doc))
    run = doc["runs"][0]
    prov = ((run.get("properties") or {}).get("cull/v1:provenance") or {})
    this_run = prov.get("db_sha256")
    active, refuted, confirmed = [], [], []
    applied = {"confirmed": 0, "refuted": 0, "inconclusive": 0, "unmatched": 0,
               "other_run": 0}
    seen = set()
    for res in run.get("results") or []:
        cid = _cid(res)
        fb = feedback.get(cid)
        if not fb:
            active.append(res)
            continue
        seen.add(cid)
        applied[fb["outcome"]] += 1
        if this_run and fb.get("cull_run") and fb["cull_run"] != this_run:
            applied["other_run"] += 1
        bag = res.setdefault("properties", {}).setdefault("cull/v1", {})
        bag["feedback"] = {"outcome": fb["outcome"], "match": fb.get("match"),
                           "stack_hash": fb.get("stack_hash"), "ts": fb.get("ts")}
        if fb["outcome"] == "confirmed":
            confirmed.append({"candidate_id": cid, "stack_hash": fb.get("stack_hash"),
                              "category": fb.get("category"), "match": fb.get("match"),
                              "ts": fb.get("ts")})
        elif fb["outcome"] == "refuted":
            refuted.append(res)
        else:
            active.append(res)
    applied["unmatched"] = sum(1 for cid in feedback if cid not in seen)
    results = active + refuted
    for pos, res in enumerate(results, 1):
        bag = res.setdefault("properties", {}).setdefault("cull/v1", {})
        ev = res["properties"].get("evidence") or {}
        bag["position"] = pos
        bag["confidence"] = confidence(ev.get("verdict"), pos,
                                       bag.get("reach_tier", ev.get("reach_tier")))
        if (bag.get("feedback") or {}).get("outcome") == "refuted":
            bag["confidence"] = "low"
    run["results"] = results
    props = run.setdefault("properties", {})
    props["cull/v1:feedback"] = {"schema": FEEDBACK_SCHEMA, "sha256": feedback_sha256,
                                 "applied": applied, "confirmed": confirmed}
    return doc


def read_call_graph(run: Mapping[str, Any]) -> Tuple[List[Tuple[str, str]],
                                                     Dict[str, List[Tuple[int, int, str]]], str]:
    """(edges, spans, source) from the run's `cull/v1:call_graph`, or, when a
    SARIF has none, the edges along every result's call chain."""
    graph = (run.get("properties") or {}).get("cull/v1:call_graph")
    if isinstance(graph, Mapping) and graph.get("functions") is not None:
        files = list(graph.get("files") or [])
        names, spans = [], {}
        for row in graph["functions"]:
            name, fi, start, end = (str(row).split("\t") + ["-1", "0", "0"])[:4]
            names.append(name)
            fi, start, end = int(fi), int(start), int(end)
            if 0 <= fi < len(files) and 0 < start <= end:
                spans.setdefault(files[fi], []).append((start, end, name))
        edges = []
        for i, callees in enumerate(graph.get("calls") or []):
            for j in str(callees).split():
                if int(j) < len(names):
                    edges.append((names[i], names[int(j)]))
        return edges, spans, "scan"
    edges = set()
    for res in run.get("results") or []:
        chain = ((res.get("properties") or {}).get("cull/v1") or {}).get("call_chain") or []
        edges.update(zip(chain, chain[1:]))
    return sorted(edges), {}, "call-chains"


def _base(res: Mapping[str, Any]) -> Optional[float]:
    """The evidence's score before any diff band."""
    props = res.get("properties") or {}
    if isinstance(props.get("triageScore"), (int, float)):
        return float(props["triageScore"])
    if not isinstance(res.get("rank"), (int, float)):
        return None
    score = float(res["rank"]) / 100.0
    if (props.get("evidence") or {}).get("verdict") == "REPORT":
        return score                            # a proof is never banded
    prox = props.get("diffProximity")
    if prox:                                    # an older SARIF: take the band back off
        from .scoping import BANDS, band
        score = score * BANDS - (BANDS - 1 - band(prox))
    return min(1.0, max(0.0, score))


def _site(res: Mapping[str, Any]) -> tuple:
    ev = (res.get("properties") or {}).get("evidence") or {}
    loc = ev.get("location") or {}
    snip = ((((res.get("locations") or [{}])[0].get("physicalLocation") or {})
             .get("region") or {}).get("snippet") or {}).get("text") or ""
    return (loc.get("path") or "", loc.get("line") or 0, loc.get("column") or 0,
            ev.get("family") or "", loc.get("function") or "", snip)


def rediff(doc: Dict[str, Any], diff_text: str, diff_sha256: str = None) -> Dict[str, Any]:
    """The SARIF document re-ranked against `diff_text`; `doc` is not modified."""
    from . import scoping
    from .reach import confidence
    from .report import ORDER
    doc = json.loads(json.dumps(doc))
    run = doc["runs"][0]
    results = run.get("results") or []
    edges, spans, source = read_call_graph(run)
    changed = scoping.parse_unified_diff(diff_text)
    recs = []
    for res in results:
        ev = (res.get("properties") or {}).get("evidence") or {}
        loc = ev.get("location") or {}
        span = loc.get("function_span") or {}
        base = _base(res)
        recs.append({"path": loc.get("path"), "line": loc.get("line"),
                     "function": loc.get("function"), "verdict": ev.get("verdict"),
                     "function_line": span.get("start_line"),
                     "function_end_line": span.get("end_line"),
                     "triage": base, "triage_base": base})
    counts = scoping.apply(recs, changed, edges, spans)
    fns = sorted(scoping.changed_functions(recs, changed, spans))
    scored = sorted((i for i, r in enumerate(recs) if isinstance(r["triage"], (int, float))),
                    key=lambda i: (-recs[i]["triage"], _site(results[i]), i))
    tri_rank = {i: n for n, i in enumerate(scored, 1)}

    def key(i):
        v = recs[i]["verdict"]
        group = 0 if v == "REPORT" else 2 if v == "DROP" else 1
        if i in tri_rank:
            return (group, tri_rank[i], 0, ()) + (i,)
        return (group, 10 ** 9, ORDER.get(v, 9), _site(results[i]), i)
    order = sorted(range(len(results)), key=key)
    out = []
    for pos, i in enumerate(order, 1):
        res, rec = results[i], recs[i]
        props = res.setdefault("properties", {})
        prox = dict(rec["diff_proximity"])     # {label: null} when nothing touches it
        props["diffProximity"] = prox
        if isinstance(props.get("evidence"), dict):
            props["evidence"]["diff_proximity"] = prox
        props["triageRank"] = tri_rank.get(i)
        if rec["triage_base"] is not None:
            props["triageScore"] = round(float(rec["triage_base"]), 6)
        if rec["verdict"] == "REPORT":
            res["rank"] = 100.0
        elif isinstance(rec["triage"], (int, float)):
            res["rank"] = round(100.0 * float(rec["triage"]), 1)
        bag = props.setdefault("cull/v1", {})
        bag["position"] = pos
        bag["confidence"] = confidence(rec["verdict"], pos,
                                       bag.get("reach_tier", (props.get("evidence") or {})
                                               .get("reach_tier")))
        out.append(res)
    run["results"] = out
    rprops = run.setdefault("properties", {})
    prov = rprops.setdefault("cull/v1:provenance", {})
    prov["diff_sha256"] = diff_sha256
    rprops["cull/v1:diff"] = {
        "sha256": diff_sha256, "labels": counts, "changed_files": len(changed),
        "changed_functions": fns, "call_graph": source,
        "diff_flow": None,
        "note": "re-ranked by `cull rerank --diff` without the database: no result is "
                "labelled diff-flow (that needs DiffFlow.ql on the database)"}
    return doc


def main(sarif_path: str, feedback_path: str = None, out_path: str = None,
         diff_path: str = None) -> int:
    import sys
    with open(sarif_path) as fh:
        doc = json.load(fh)
    if diff_path:
        with open(diff_path, "rb") as fh:
            raw = fh.read()
        doc = rediff(doc, raw.decode("utf-8", errors="replace"), hashlib.sha256(raw).hexdigest())
    if feedback_path:
        with open(feedback_path, "rb") as fh:
            raw = fh.read()
        feedback, skipped = read_feedback(raw.decode("utf-8", errors="replace").splitlines())
        doc = rerank(doc, feedback, hashlib.sha256(raw).hexdigest())
        doc["runs"][0]["properties"]["cull/v1:feedback"]["skipped"] = skipped
    text = json.dumps(doc, indent=1) + "\n"
    if out_path:
        with open(out_path, "w") as fh:
            fh.write(text)
    else:
        sys.stdout.write(text)
    return 0
