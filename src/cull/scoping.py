"""Scoping that ranks and never filters.

Two scopes a consumer asks about: is the write reachable from the harness, and is
it near the change that introduced the bug (delta mode). Both are
under-approximations. The call-graph walk does not resolve every indirect
call, so a function it fails to mark may still run; and the crash site of a
bug a diff introduces can sit well outside the diff (the diff shrinks a
buffer, the overflow is three calls away). A filter built on either discards
real bugs silently. So each becomes a field on the record and a weight on its
triage score, and every record stays in the list.

Harness reachability is already the `harness` label (`triage_evidence`).
This module adds diff proximity, from a unified diff:

    in-diff           the site's line is a line the diff added or changed
    changed-function  the enclosing function's span contains such a line
    near-change       the function is one or two call edges from a changed
                      function, either direction (`hops` says which)
    changed-file      the file is in the diff, the function is not near it
    None              nothing in the diff touches it

A changed function is known exactly from the database's function spans
(`FunctionSpans.ql`) when the scan has them, and otherwise from the spans the
records carry, which misses a changed function with no record of its own.

Delta mode orders by band first: the question a delta scan
answers is what the diff introduced, so every candidate in a changed
function comes before anything a call away, and so on out:

    band 0   in-diff or changed-function
    band 1   diff-flow: a value computed on a changed line reaches what
             decides this access (`cull.difflow`, `DiffFlow.ql`)
    band 2   near-change, one call
    band 3   near-change, two calls
    band 4   changed-file
    band 5   nothing in the diff touches it

The triage score becomes ((5 - band) + score) / 6: still in [0, 1], strict
between bands, the evidence tier's order inside one. A proof keeps 1.0.
Nothing is removed.
"""
import re
from typing import Dict, Iterable, List, Mapping, Optional, Set, Tuple

IN_DIFF = "in-diff"
CHANGED_FUNCTION = "changed-function"
NEAR_CHANGE = "near-change"
CHANGED_FILE = "changed-file"
DIFF_FLOW = "diff-flow"

#: Delta mode's bands, nearest the change first.
BAND = {IN_DIFF: 0, CHANGED_FUNCTION: 0, DIFF_FLOW: 1, (NEAR_CHANGE, 1): 2,
        (NEAR_CHANGE, 2): 3, CHANGED_FILE: 4, None: 5}
BANDS = 6

_HUNK = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")


def _norm(path: str) -> str:
    path = (path or "").strip().split("\t")[0]
    if path.startswith(("a/", "b/")):
        path = path[2:]
    while path.startswith("./"):
        path = path[2:]
    return path


def parse_unified_diff(text: str) -> Dict[str, Set[int]]:
    """{new-side path: lines the diff added or changed}. A deletion marks the
    line after the deletion point, so a removed guard still points at the
    code it guarded, and the line before it, so a removed reset or cleanup
    points at what it followed: a delta that deletes `c->hostkey = NULL;`
    after `FREE(c->hostkey)` turns that free into a double free, and without
    this it would be a context line, ranked behind every in-diff line. A deleted
    file is not a path here."""
    out: Dict[str, Set[int]] = {}
    path: Optional[str] = None
    line = 0
    pending_delete = False
    last_new = 0          # the new-side line just before, in this hunk (0: none yet)
    before = 0            # last_new when the current deletion run began
    for raw in text.splitlines():
        if raw.startswith("+++ "):
            target = raw[4:].strip()
            path = None if target == "/dev/null" else _norm(target)
            if path is not None:
                out.setdefault(path, set())
            continue
        if raw.startswith("--- ") or raw.startswith("diff ") or raw.startswith("index "):
            continue
        m = _HUNK.match(raw)
        if m:
            line = int(m.group(1))
            pending_delete = False
            last_new = before = 0
            continue
        if path is None or line == 0:
            continue
        if raw.startswith("+"):
            # a deletion followed by an addition is a replacement: only the
            # new lines are the change
            out[path].add(line)
            last_new = line
            line += 1
            pending_delete = False
        elif raw.startswith("-"):
            if not pending_delete:
                before = last_new
            pending_delete = True
        elif raw.startswith("\\"):
            continue
        else:
            if pending_delete:
                # a pure deletion: the lines on both sides of it
                out[path].add(line)
                if before:
                    out[path].add(before)
                pending_delete = False
            last_new = line
            line += 1
    return out


def _match(path: str, changed: Mapping[str, Set[int]]) -> Optional[str]:
    """The diff's path for a record's path. The two can be relative to
    different roots (the repository, the scanned tree), so a suffix on a
    path-component boundary is a match."""
    path = _norm(path)
    if path in changed:
        return path
    for p in changed:
        if path.endswith("/" + p) or p.endswith("/" + path):
            return p
    return None


def _span(rec) -> Optional[Tuple[int, int]]:
    a, b = rec.get("function_line"), rec.get("function_end_line")
    if isinstance(a, int) and isinstance(b, int) and b >= a:
        return a, b
    return None


def changed_functions(records: Iterable[Mapping], changed: Mapping[str, Set[int]],
                      spans: Optional[Mapping[str, List[Tuple[int, int, str]]]] = None) -> Set[str]:
    """The functions whose body holds a changed line: from the database's
    spans of every function when there are any, and from the records'."""
    out = set()
    for path, rows in (spans or {}).items():
        p = _match(path, changed)
        if p is None:
            continue
        for start, end, name in rows:
            if any(start <= ln <= end for ln in changed[p]):
                out.add(name)
    for r in records:
        p = _match(r.get("path") or "", changed)
        span = _span(r)
        if p is None or span is None or not r.get("function"):
            continue
        if any(span[0] <= ln <= span[1] for ln in changed[p]):
            out.add(r["function"])
    return out


def call_distance(edges: Iterable[Tuple[str, str]], sources: Set[str],
                  limit: int = 2) -> Dict[str, int]:
    """Hops from any changed function over the call graph, either direction,
    up to `limit`. The sources themselves are at 0."""
    adj: Dict[str, Set[str]] = {}
    for a, b in edges:
        adj.setdefault(a, set()).add(b)
        adj.setdefault(b, set()).add(a)
    dist = {f: 0 for f in sources}
    frontier = sorted(sources)
    for hop in range(1, limit + 1):
        nxt = []
        for f in frontier:
            for g in sorted(adj.get(f, ())):
                if g not in dist:
                    dist[g] = hop
                    nxt.append(g)
        frontier = nxt
    return dist


def proximity(rec, changed: Mapping[str, Set[int]], changed_fns: Set[str],
              dist: Mapping[str, int], flow=frozenset()) -> Dict[str, Optional[object]]:
    p = _match(rec.get("path") or "", changed)
    fn = rec.get("function")
    if p is not None and rec.get("line") in changed[p]:
        return {"label": IN_DIFF, "hops": 0}
    if fn in changed_fns and p is not None:
        return {"label": CHANGED_FUNCTION, "hops": 0}
    if (rec.get("path"), rec.get("line")) in flow:
        return {"label": DIFF_FLOW, "hops": None}
    hops = dist.get(fn) if fn else None
    if hops:
        return {"label": NEAR_CHANGE, "hops": hops}
    if p is not None:
        return {"label": CHANGED_FILE, "hops": None}
    return {"label": None, "hops": None}


def band(prox: Mapping) -> int:
    label = prox.get("label")
    if label == NEAR_CHANGE:
        return BAND.get((label, prox.get("hops")), BAND[(NEAR_CHANGE, 2)])
    return BAND.get(label, BAND[None])


def banded(score: float, prox: Mapping) -> float:
    """The delta-mode score: the band first, the evidence inside it."""
    return round(((BANDS - 1 - band(prox)) + float(score)) / BANDS, 4)


_SENTENCE = {IN_DIFF: "the diff changes this line",
             CHANGED_FUNCTION: "the diff changes the function this is in",
             CHANGED_FILE: "the diff changes this file, not this function or its neighbours",
             DIFF_FLOW: "a value computed on a changed line reaches what decides this access",
             None: "nothing in the diff touches this; ranked lower, not removed"}


def apply(records: List[dict], changed: Mapping[str, Set[int]],
          edges: Iterable[Tuple[str, str]] = (), spans=None, flow=frozenset()) -> Dict[str, int]:
    """Set `diff_proximity` on every record and put its triage score in its
    band. `flow` is the (path, line) of every access a changed line's value
    reaches (`cull.difflow`). Removes nothing. Returns the count per label."""
    fns = changed_functions(records, changed, spans)
    dist = call_distance(list(edges), fns)
    counts: Dict[str, int] = {}
    for r in records:
        prox = proximity(r, changed, fns, dist, flow)
        r["diff_proximity"] = prox
        key = prox["label"] or "none"
        counts[key] = counts.get(key, 0) + 1
        if prox["label"] == NEAR_CHANGE:
            sentence = "%d call(s) from a function the diff changes" % prox["hops"]
        else:
            sentence = _SENTENCE[prox["label"]]
        if isinstance(r.get("triage"), (int, float)) and r.get("verdict") != "REPORT":
            # the evidence's own score, before the band: `cull rerank --diff`
            # re-bands from it against another diff
            r.setdefault("triage_base", r["triage"])
            r["triage"] = banded(r["triage_base"], prox)
        r.setdefault("triage_reasons", [])
        if isinstance(r["triage_reasons"], list):
            r["triage_reasons"].append(sentence)
    return counts
