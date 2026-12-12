"""Call reachability from the harness: a tier and the call chain.

`reach_tier` says how the sink's function is reached from an entry point
(`--entry` when given, else `LLVMFuzzerTestOneInput` when the database has
it, else `main`; see resolve_entries):

    harness     a path through resolved direct calls
    indirect    a path only when function-pointer, virtual, address-taken
                and dispatch-table edges are followed too (CodeQL resolves
                those imprecisely; parsers dispatch exactly there)
    none-found  no path; not "unreachable": CodeQL's C/C++ call graph misses
                edges, so this ranks, it never filters
    null        no entry point is in the database: nothing to walk from

`call_chain` is the shortest such path, entry first, sink's function last;
null when none was found. Both are ranking and reading aids, never filters.
"""
from __future__ import annotations

from collections import deque
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

HARNESS, INDIRECT, NONE_FOUND = "harness", "indirect", "none-found"

#: libFuzzer's entry point. A fuzz target is entered only here; it never runs
#: another program's `main`.
FUZZ_ENTRIES = ("LLVMFuzzerTestOneInput",)
#: The entry candidates when --entry is not given (see resolve_entries).
DEFAULT_ENTRIES = ("LLVMFuzzerTestOneInput", "main")


def resolve_entries(explicit: Optional[Sequence[str]], nodes: Iterable[str]) -> List[str]:
    """The entry points to walk from: `explicit` when given; otherwise the
    fuzz entries present in the call graph, and `main` only when there are
    none. A project that builds several programs next to its fuzz harness
    (a server, a manager, CLI tools) has a `main` per program in the
    database; walking from those marked code the harness can never reach as
    harness-reached and ranked it ahead of the code it does reach."""
    if explicit:
        return list(explicit)
    present = set(nodes)
    fuzz = [e for e in FUZZ_ENTRIES if e in present]
    return fuzz or ["main"]


def _bfs(edges: Iterable[Tuple[str, str]], roots: Sequence[str]) -> Dict[str, Optional[str]]:
    succ: Dict[str, List[str]] = {}
    for a, b in edges:
        succ.setdefault(a, []).append(b)
    parent: Dict[str, Optional[str]] = {}
    todo = deque()
    for r in sorted(set(roots)):
        parent[r] = None
        todo.append(r)
    while todo:
        f = todo.popleft()
        for g in sorted(set(succ.get(f, ()))):
            if g not in parent:
                parent[g] = f
                todo.append(g)
    return parent


def _chain(parent: Dict[str, Optional[str]], fn: str) -> List[str]:
    out = [fn]
    while parent.get(out[-1]) is not None:
        out.append(parent[out[-1]])
    return list(reversed(out))


def annotate(recs, direct_edges, all_edges, entries) -> Dict[str, Any]:
    """Set `reach_tier` and `call_chain` on every record; a summary back."""
    nodes = {x for e in all_edges for x in e}
    roots = [e for e in entries if e in nodes]
    counts = {HARNESS: 0, INDIRECT: 0, NONE_FOUND: 0, None: 0}
    if not roots:
        for r in recs:
            r["reach_tier"], r["call_chain"] = None, None
        counts[None] = len(recs)
        return {"entries": [], "tiers": counts}
    direct = _bfs(direct_edges, roots)
    every = _bfs(all_edges, roots)
    for r in recs:
        fn = r.get("function")
        if fn and fn in direct:
            r["reach_tier"], r["call_chain"] = HARNESS, _chain(direct, fn)
        elif fn and fn in every:
            r["reach_tier"], r["call_chain"] = INDIRECT, _chain(every, fn)
        else:
            r["reach_tier"], r["call_chain"] = NONE_FOUND, None
        counts[r["reach_tier"]] += 1
    return {"entries": roots, "tiers": counts}


#: `confidence` from the list position and the reach tier (score_version 1):
#: a proof is high; otherwise high in the first 5 reached by direct calls,
#: medium in the first 20 reached at all, low below.
SCORE_VERSION = 1
HIGH_POSITION, MEDIUM_POSITION = 5, 20


def confidence(verdict: Optional[str], position: int, tier: Optional[str]) -> str:
    if verdict == "REPORT":
        return "high"
    if position <= HIGH_POSITION and tier == HARNESS:
        return "high"
    if position <= MEDIUM_POSITION and tier in (HARNESS, INDIRECT):
        return "medium"
    return "low"
