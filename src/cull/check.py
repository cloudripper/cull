"""`cull check`: is this a bug-candidate SARIF a consumer can take as it is.

    cull check results.sarif [--json]

Exit 0 when it keeps the contract, 1 with the problems listed one per line,
2 when the file cannot be read as JSON. `check(doc)` is the same test as a
function, for a consumer that would rather import it than re-implement it
(a consumer's intake validator).

What it checks, all of it the bug-candidate contract:

- SARIF: version 2.1.0, a tool driver name, and per result a message, an
  artifact uri, an integer startLine and a logical location naming the
  function (`cull.report.check_bug_candidates`, what a consumer validator asks);
- the run: cull as the driver, the evidence schema cull.evidence with this
  major version, `cull/v1:provenance` with its boolean `degraded`;
- per result, the `cull/v1` bag: every key present (null, never absent),
  `position` 1, 2, 3 ... in result order, `confidence` high, medium or low,
  `reach_tier` harness, indirect, none-found or null, `call_chain` a list of
  names or null, `input_hints` a list of {value, encoding, hex, kind, why,
  tainted} or null;
- per result, the evidence record keeps its contract
  (`cull.evidence_record.validate`), its family is the result's ruleId, and
  `candidate_id` is the same in the bag, the record and
  `partialFingerprints.cullCandidateV1`, and is what the frozen formula gives
  for the record's rule, path, line and function.

A consumer's re-ranked SARIF (`cull rerank`) passes too: it keeps every one
of these.
"""
from __future__ import annotations

import hashlib
import json
import sys
from typing import Any, Dict, List, Mapping

from . import evidence_record as EV
from .report import check_bug_candidates

CHECK_SCHEMA = "cull-check/v1"

#: The per-result keys, in order: every one present, null when not established.
BAG_KEYS = ("candidate_id", "position", "reach_tier", "confidence", "sink_class", "access",
            "call_chain", "input_hints")
CONFIDENCE = ("high", "medium", "low")
REACH_TIERS = ("harness", "indirect", "none-found", None)
HINT_KEYS = ("value", "encoding", "hex", "kind", "why", "tainted")


def expected_candidate_id(ev: Mapping[str, Any]) -> str:
    """The frozen formula over an evidence record: sha256 of the UTF-8 of
    rule|path|line|function, first 16 hex digits."""
    loc = ev.get("location") or {}
    alert = ev.get("alert") or {}
    rule = alert.get("rule") or "cull/%s" % ev.get("family")
    key = "|".join(str(x) for x in (rule, loc.get("path") or "", loc.get("line") or 0,
                                    loc.get("function") or ""))
    return hashlib.sha256(key.encode("utf-8")).hexdigest()[:16]


def check(doc: Any) -> List[str]:
    """Every way `doc` breaks the contract, as "where: what"; empty when it
    keeps it. Never raises."""
    bad = ["sarif: %s" % p for p in check_bug_candidates(doc)]
    if not isinstance(doc, Mapping) or not doc.get("runs"):
        return bad
    run = doc["runs"][0] if isinstance(doc["runs"][0], Mapping) else {}
    if ((run.get("tool") or {}).get("driver") or {}).get("name") != "cull":
        return bad + ["runs[0].tool.driver.name: not cull"]
    props = run.get("properties") or {}
    schema = props.get("evidenceSchema") or {}
    major = EV.EVIDENCE_VERSION.split(".")[0] + "."
    if schema.get("name") != EV.EVIDENCE_SCHEMA or \
            not str(schema.get("version") or "").startswith(major):
        bad.append("runs[0].properties.evidenceSchema: want %s %sx"
                   % (EV.EVIDENCE_SCHEMA, major))
    prov = props.get("cull/v1:provenance")
    if not isinstance(prov, Mapping):
        bad.append("runs[0].properties.cull/v1:provenance: missing")
    elif not isinstance(prov.get("degraded"), bool):
        bad.append("runs[0].properties.cull/v1:provenance.degraded: not a boolean")
    for i, res in enumerate(run.get("results") or []):
        bad += _result(i, res)
    return bad


def _result(i: int, res: Any) -> List[str]:
    at = "runs[0].results[%d]" % i
    if not isinstance(res, Mapping):
        return [at + ": not an object"]
    bad = []
    props = res.get("properties") or {}
    bag = props.get("cull/v1")
    ev = props.get("evidence")
    if not isinstance(bag, Mapping):
        bad.append(at + ".properties.cull/v1: missing")
        bag = {}
    else:
        bad += ["%s.properties.cull/v1.%s: missing" % (at, k) for k in BAG_KEYS if k not in bag]
        if "position" in bag and bag["position"] != i + 1:
            bad.append("%s.properties.cull/v1.position: %r, want %d"
                       % (at, bag["position"], i + 1))
        if "confidence" in bag and bag["confidence"] not in CONFIDENCE:
            bad.append("%s.properties.cull/v1.confidence: %r" % (at, bag["confidence"]))
        if "reach_tier" in bag and bag["reach_tier"] not in REACH_TIERS:
            bad.append("%s.properties.cull/v1.reach_tier: %r" % (at, bag["reach_tier"]))
        chain = bag.get("call_chain")
        if chain is not None and not (isinstance(chain, list)
                                      and all(isinstance(f, str) for f in chain)):
            bad.append(at + ".properties.cull/v1.call_chain: not a list of names")
        hints = bag.get("input_hints")
        if hints is not None:
            if not isinstance(hints, list):
                bad.append(at + ".properties.cull/v1.input_hints: not a list")
            else:
                for j, h in enumerate(hints):
                    miss = [k for k in HINT_KEYS if not isinstance(h, Mapping) or k not in h]
                    if miss:
                        bad.append("%s.properties.cull/v1.input_hints[%d]: missing %s"
                                   % (at, j, ", ".join(miss)))
    if not isinstance(ev, Mapping):
        return bad + [at + ".properties.evidence: missing"]
    bad += ["%s.properties.evidence.%s" % (at, p) for p in EV.validate(ev)]
    if ev.get("family") and res.get("ruleId") != ev.get("family"):
        bad.append("%s.ruleId: %r, the evidence says %r" % (at, res.get("ruleId"), ev["family"]))
    ids = {"cull/v1": bag.get("candidate_id"), "evidence": ev.get("candidate_id"),
           "partialFingerprints": (res.get("partialFingerprints") or {}).get("cullCandidateV1")}
    if len(set(ids.values())) != 1:
        bad.append("%s: candidate_id differs: %s"
                   % (at, ", ".join("%s %s" % kv for kv in sorted(ids.items()))))
    want = expected_candidate_id(ev)
    if ev.get("candidate_id") != want:
        bad.append("%s.properties.evidence.candidate_id: %r, the formula gives %s"
                   % (at, ev.get("candidate_id"), want))
    return bad


def main(path: str, as_json: bool = False) -> int:
    try:
        with open(path, "rb") as fh:
            doc = json.loads(fh.read().decode("utf-8"))
    except (OSError, ValueError) as exc:
        sys.stderr.write("cull check: %s: %s\n" % (path, exc))
        return 2
    problems = check(doc)
    runs = doc.get("runs") if isinstance(doc, Mapping) else None
    n = len((runs[0] or {}).get("results") or []) if runs and isinstance(runs[0], Mapping) else 0
    if as_json:
        sys.stdout.write(json.dumps({"schema": CHECK_SCHEMA, "valid": not problems,
                                     "results": n, "problems": problems}, indent=1) + "\n")
    elif problems:
        sys.stdout.write("".join(p + "\n" for p in problems))
    else:
        sys.stdout.write("ok: %d result(s) keep the contract\n" % n)
    return 1 if problems else 0
