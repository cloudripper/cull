"""The candidate list by function: what a reviewer, human or model, reads.

cull's records are sites (one write, read, free or alert each). A reviewer
reads functions, so the list a pipeline or an analyst works through is the
functions in order of their evidence (measured on real CVE fixes: half the
CVE functions land in the top 50 of a few hundred). A function ranks
by its best record, then its next best, and so on (its best three), so of
two functions with the same best site the one with more strong sites comes
first. DROP records are proofs of safety and add nothing; a REPORT counts as
certain.

Each entry says which producers put records there (`cull-write`,
`cull-read`, `cull-lifetime`, or the stage name of another query set), so
agreement between independent producers is visible. It is a label, not a
weight, until it is measured.
"""
from typing import Any, Dict, List, Tuple

#: How many of a function's best scores decide its place.
DEPTH = 3


def producer(rec) -> str:
    if rec.get("layer2") == "codeql-external":
        return (rec.get("external") or {}).get("stage") or "external"
    if rec.get("layer2") == "codeql-lifetime":
        return "cull-lifetime"
    if rec.get("layer2") == "codeql-null":
        return "cull-null"
    if rec.get("layer2") == "codeql-integer":
        return "cull-integer"
    model = ((rec.get("state") or {}).get("extraction") or {}).get("model") or {}
    return "cull-read" if model.get("access") == "read" else "cull-write"


def _site_score(rec) -> float:
    if rec.get("verdict") == "REPORT":
        return 1.0
    t = rec.get("triage")
    return float(t) if isinstance(t, (int, float)) else 0.0


def functions(recs) -> List[Dict[str, Any]]:
    """Every function with a live candidate, best first."""
    groups: Dict[Tuple[str, str], List[Dict[str, Any]]] = {}
    for r in recs:
        if r.get("verdict") == "DROP":
            continue
        key = (r.get("path") or "", r.get("function") or "")
        groups.setdefault(key, []).append(r)
    rows = []
    for (path, fn), rs in groups.items():
        rs = sorted(rs, key=lambda r: (-_site_score(r), r.get("line") or 0))
        best = rs[0]
        scores = [_site_score(r) for r in rs[:DEPTH]]
        rows.append({
            "path": path, "function": fn or None,
            "span": {"start_line": best.get("function_line"),
                     "end_line": best.get("function_end_line")},
            "score": round(scores[0], 4),
            "scores": [round(x, 4) for x in scores],
            "tier": best.get("triage_tier_name"),
            "best": {"line": best.get("line"), "operation": best.get("operation"),
                     "verdict": best.get("verdict")},
            "producers": sorted({producer(r) for r in rs}),
            "records": len(rs),
            "reachability": _best_reach(rs),
            "diff_proximity": _best_prox(rs),
        })
    rows.sort(key=lambda x: ([-s for s in x["scores"]] + [0.0] * (DEPTH - len(x["scores"])),
                             x["path"], x["function"] or ""))
    for i, x in enumerate(rows, 1):
        x["rank"] = i
    return rows


_REACH = ("input", "entry-point", "harness")
_PROX = ("in-diff", "changed-function", "diff-flow", "near-change", "changed-file")


def _best_reach(rs):
    got = {c.get("reachability") for r in rs for c in ((r.get("flow") or {}).get("candidates") or [])}
    return next((x for x in _REACH if x in got), None)


def _best_prox(rs):
    got = {(r.get("diff_proximity") or {}).get("label") for r in rs}
    return next((x for x in _PROX if x in got), None)
