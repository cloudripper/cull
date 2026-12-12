"""Two flow sources reporting one sink are one candidate with two provenances.

It matters more than it sounds, for a reason a census of one project turned
up: a `--build-mode=none` CodeQL database holds 58.3%
of the write sinks that are in the source tree, and the tree-sitter walker holds
all of them with no paths at all. Run either alone and a scan is missing
something structural. Run both and, without merging, every sink they agree on is
reported twice.

The merge key is (uri, line), NOT (uri, line, column). Two engines that agree a
write is on line 552 of `deflate.c` are talking about the same write; they
routinely disagree about its column, because one points at the statement and the
other at the call, the assignment, or the argument. Keying on the column turns
agreement into duplication, which is the failure this exists to prevent. Two
genuinely different writes on one line are merged too, and that is the price:
one finding that names a line, rather than two findings that each claim a
different column of it and leave the reader to work out they are the same place.

Preference order decides which provenance leads, and richer wins: a candidate
with a path and an allocation carries more than one with neither. Everything both
sources knew survives on the merged candidate, and `extra["provenances"]` lists
every source that saw it, so a finding can say "two engines agree" instead of
appearing twice.
"""
from __future__ import annotations

from typing import Iterable, List, Mapping


# Best first, matching `sarif.REACH_ORDER`. A candidate two sources found is as
# reachable as the strongest claim either made.
_REACH_ORDER = ("input", "entry-point")


def _better_reach(a, b):
    """The stronger of two reachability tiers, or whichever exists."""
    if a is None:
        return b
    if b is None:
        return a
    return a if _REACH_ORDER.index(a) <= _REACH_ORDER.index(b) else b


def _richness(cand):
    """How much a candidate carries. Higher leads the merge.

    A path is worth more than an allocation because a path is what layer 1 exists
    to produce and what no other source can reconstruct; an allocation is worth
    more than neither because it is the capacity layer 2 could not resolve.
    """
    extra = cand.get("extra") or {}
    return (2 if cand.get("path") else 0) + (1 if extra.get("allocations") else 0)


def merge_candidates(streams: Iterable[Iterable[Mapping]]) -> List[Mapping]:
    """Merge candidate streams in PREFERENCE ORDER, best source first.

    Returns one candidate per (uri, line), in file order. Every stream is drained,
    including streams that yield nothing: a source that found nothing has still
    run, and its diagnostics are the caller's to report.
    """
    merged = {}
    order = []
    for stream in streams:
        for cand in stream:
            sink = cand.get("sink") or {}
            key = (sink.get("uri"), sink.get("start_line"))
            if key not in merged:
                out = dict(cand)
                out["extra"] = dict(cand.get("extra") or {})
                out["extra"]["provenances"] = [cand.get("provenance")]
                out["extra"]["candidate_ids"] = [cand.get("candidate_id")]
                out["extra"]["paths"] = ([list(cand["path"])] if cand.get("path") else [])
                merged[key] = out
                order.append(key)
                continue

            into = merged[key]
            extra = into["extra"]
            prov = cand.get("provenance")
            if prov not in extra["provenances"]:
                extra["provenances"].append(prov)
            if cand.get("candidate_id") not in extra["candidate_ids"]:
                extra["candidate_ids"].append(cand.get("candidate_id"))
            if cand.get("path"):
                path = list(cand["path"])
                if path not in extra["paths"]:
                    extra["paths"].append(path)

            # Allocation provenance is evidence, so it accumulates, and the
            # ambiguity rule survives the merge: two sources naming two different
            # allocations for one destination is exactly the case layer 2 must not
            # resolve by picking, so the merged candidate offers none.
            allocs = list(extra.get("allocations") or [])
            for alloc in ((cand.get("extra") or {}).get("allocations") or []):
                if alloc not in allocs:
                    allocs.append(alloc)
            extra["allocations"] = allocs
            extra["allocation"] = allocs[0] if len(allocs) == 1 else None
            extra["reachability"] = _better_reach(extra.get("reachability"),
                                                  (cand.get("extra") or {}).get("reachability"))

            if _richness(cand) > _richness(into):
                # The richer candidate leads: its path, its sink columns and its
                # provenance become the candidate's own, and what has already been
                # accumulated is carried over rather than dropped.
                keep = dict(extra)
                into.clear()
                into.update(cand)
                into["extra"] = dict(cand.get("extra") or {})
                into["extra"].update(keep)
            if not into.get("path") and extra["paths"]:
                into["path"] = extra["paths"][0]
    return [merged[k] for k in order]


def enrich_with_allocations(candidates, index):
    """Attach allocation provenance to candidates that no taint path reached.

    This is where most of the capacity actually comes from, and the reason is
    worth stating because the first version of the merge missed it entirely.

    A cull query pack answers two questions and they have different reach. The
    taint query fires only where an untrusted source reaches a write, which on a
    library is almost nowhere: zlib's inputs arrive as function parameters from
    callers CodeQL never sees, so the taint query found 11 candidates in the whole
    project. The allocation query has nothing to do with taint -- it fires on
    every write whose destination it can trace -- and found 202.

    Attaching allocations only to candidates the taint query produced therefore
    threw away 191 of 202 capacities, on a project where the walker had already
    found all 1856 of the sinks. The capacity is evidence about a WRITE, not about
    a path, and it belongs to whichever candidate names that write, whoever found
    it.

    `index` maps (uri, line, column) and (uri, line) to a list of allocation
    payloads; `SarifFlowSource.allocations` is one. Ambiguity survives: a write
    with several allocations gets all of them and a capacity of none.
    """
    for cand in candidates:
        sink = cand.get("sink") or {}
        extra = cand.setdefault("extra", {})
        if extra.get("allocations"):
            continue
        key3 = (sink.get("uri"), sink.get("start_line"), sink.get("start_column"))
        key2 = (sink.get("uri"), sink.get("start_line"))
        found = index.get(key3) or index.get(key2) or []
        if not found:
            continue
        allocs = list(found) if isinstance(found, list) else [found]
        extra["allocations"] = allocs
        extra["allocation"] = allocs[0] if len(allocs) == 1 else None
    return candidates


def enrich_with_reachability(candidates, index):
    """Tag candidates with the reachability tier a flow source established.

    Same rule as `enrich_with_allocations`, and for the same reason: reachability
    is a claim about a WRITE, and the source that proved it is often not the
    source that found the write. The walker finds every sink and proves nothing;
    the pack's two reachability queries prove things about a small subset. The
    subset is what layer 3's budget should be spent on, so the tag has to reach
    the candidates the walker produced.
    """
    for cand in candidates:
        sink = cand.get("sink") or {}
        extra = cand.setdefault("extra", {})
        found = index.get((sink.get("uri"), sink.get("start_line")))
        if found:
            extra["reachability"] = _better_reach(extra.get("reachability"), found)
    return candidates
