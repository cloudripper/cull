"""Layer 4, the half after composition: deduplicate, group by root cause, rank.

Three steps, in this order. Each of the three was measured against
the corpus before it was written, and two of the three turned out to be almost
nothing while the third turned out to be a trap.

**Deduplication is nearly a no-op, and that is a good sign.** Across 8 671
findings on six real projects there was exactly ONE exact positional duplicate.
Duplicates are supposed to be removed where they arise: `flowsources.merge`
already collapses two sources reporting one write into one candidate, and
`adapter.analyze_unit_candidates` already collapses two candidates at one write
into one record carrying both paths. By the time records reach here the work has
been done twice upstream. It is still done here, because a layer that assumes its
inputs are clean is a layer that reports the same bug twice the day they are not.

**The architecture's motivating example does not occur.** "One allocation reached
by five paths is one finding with five paths" -- measured, zero findings carry
more than one path to the same write, for the same reason: layer 2 groups by
write before layer 4 ever sees them.

**Grouping by allocation site is a trap.** It is the obvious root cause and it is
wrong most of the time. `redis/src/zmalloc.c:135 ztrymalloc_usable_internal` is
the allocation site of 157 findings across **92 distinct functions**; libpng's
`png_malloc_base` serves 32. Those are allocator wrappers, not root causes, and a
group that says "these 157 unrelated writes share a root cause" is worse than no
grouping at all, because it invites someone to fix one and think they fixed 157.

So an allocation site is treated as a root cause only when it serves FEW writing
functions. Measured at a threshold of three: 318 sites qualify and cover 1 142
findings, while 20 wrapper sites covering 429 findings are correctly left
ungrouped.
"""
from __future__ import annotations

import collections
import json
from typing import Any, Dict, List, Mapping

from .judge import DROP, ESCALATE, REPORT, UNDETERMINED, WITHHELD

#: An allocation site serving more than this many distinct writing functions is
#: plumbing, not a root cause. Three is deliberately low: a buffer written from
#: four different functions is already more likely to be a shared helper than a
#: single object with a single bug in it, and the cost of being wrong in this
#: direction is only a group that did not form.
MAX_FUNCTIONS_PER_ROOT = 3

#: Ranked worst first. Matches `report.ORDER`, and is repeated rather than
#: imported so that changing how findings SORT in a text report cannot silently
#: reorder the case files an analyst works through.
_VERDICT_RANK = {REPORT: 0, WITHHELD: 1, ESCALATE: 2, UNDETERMINED: 3, DROP: 4}

#: A stronger reachability claim outranks a weaker one, and both outrank none.
_REACH_RANK = {"input": 0, "entry-point": 1, None: 2}

#: The triage tier is the head of the list ranked by `compose_triage`: the
#: fraction of judged writes a reader is asked to look at first. One tenth,
#: because that is where the ranker was measured (1.5x to
#: 1.9x the base rate of the writes CVE fixes touched, against a shuffled
#: control of 0.8x to 1.4x). It is a rank, not a threshold: no score is
#: "high enough", the top tenth is simply first.
TIER_FRACTION = 0.10


def site_key(rec):
    """A total order on records: position, family, function, sink, and last
    the evidence record's canonical text, so two distinct records never tie
    and no order depends on the order records arrived in (
    determinism: same database in, same ranked list out)."""
    from .evidence_record import build
    return (rec.get("path") or "", rec.get("line") or 0, rec.get("col") or 0,
            str((rec.get("state") or {}).get("cwe") or rec.get("cwe") or ""),
            rec.get("function") or "", rec.get("sink_expr") or "",
            json.dumps(build(rec), sort_keys=True, default=str))


def mark_tier(records):
    """Give every judged record its `triage_rank` (1 is first) and set
    `triage_tier` on the top `TIER_FRACTION` of them. Records without a triage
    score (arithmetic decisions, failed calls) are neither ranked nor tiered:
    a REPORT needs no tier and an UNDETERMINED has nothing to rank by."""
    scored = [r for r in records if isinstance(r.get("triage"), (int, float))]
    scored.sort(key=lambda r: (-float(r["triage"]),) + site_key(r))
    n_tier = int(len(scored) * TIER_FRACTION + 0.999999) if scored else 0
    for i, r in enumerate(scored, 1):
        r["triage_rank"] = i
        r["triage_tier"] = i <= n_tier
    for r in records:
        r.setdefault("triage_rank", None)
        r.setdefault("triage_tier", False)
    return n_tier


def _position(rec):
    return (rec.get("path"), rec.get("line"), rec.get("col") or rec.get("column"))


def _model(rec):
    return ((rec.get("state") or {}).get("extraction") or {}).get("model") or {}


def _allocation(rec):
    for cand in ((rec.get("flow") or {}).get("candidates") or []):
        if cand.get("allocation"):
            return cand["allocation"]
    return None


def _reachability(rec):
    for cand in ((rec.get("flow") or {}).get("candidates") or []):
        if cand.get("reachability"):
            return cand["reachability"]
    return None


def deduplicate(records):
    """Drop records describing a write another record already describes.

    Keyed on (file, line, column) plus the sink text, because two different
    writes can share a line and must not be merged by it. The survivor is the one
    with the strongest verdict; anything the loser knew that the survivor did not
    is kept on `merged_from`, so a dropped record never takes evidence with it.
    """
    best: Dict[Any, Mapping] = {}
    order: List[Any] = []
    dropped = 0
    for rec in sorted(records, key=site_key):
        key = _position(rec) + (rec.get("sink_expr"),)
        if key not in best:
            best[key] = dict(rec)
            order.append(key)
            continue
        dropped += 1
        keep = best[key]
        loser = rec
        if _VERDICT_RANK.get(rec.get("verdict"), 9) < _VERDICT_RANK.get(keep.get("verdict"), 9):
            keep, loser = dict(rec), keep
            best[key] = keep
        seen = keep.setdefault("merged_from", [])
        seen.append({"verdict": loser.get("verdict"),
                     "route": loser.get("route"),
                     "candidate_ids": loser.get("candidate_ids")})
    return [best[k] for k in order], dropped


def _root_causes(records):
    """Which allocation sites are root causes, and which are just allocators."""
    functions = collections.defaultdict(set)
    for rec in records:
        alloc = _allocation(rec)
        if not alloc or not alloc.get("alloc_uri"):
            continue
        key = (alloc["alloc_uri"], alloc.get("alloc_line"))
        functions[key].add((rec.get("path"), rec.get("function")))
    return {k for k, v in functions.items() if len(v) <= MAX_FUNCTIONS_PER_ROOT}


def group(records):
    """Group records that share a root cause. Returns a list of groups.

    Two rules, strongest claim first:

    1. **The same allocation site**, where that site serves at most
       `MAX_FUNCTIONS_PER_ROOT` distinct writing functions. This is the case the
       architecture names -- one allocation, several writes reaching it -- and it
       spans functions, which is why it is tried first. Above the threshold the
       site is an allocator wrapper and the "shared root cause" is a lie.
    2. **The same destination object in the same function.** `state->lens`
       written at four places in `inflate()` is one buffer with four writes, and
       an analyst reads it once.

    A record matching neither is its own group of one. That is the common case
    and not a failure: most writes are simply unrelated to each other. Measured
    over zlib, libpng and redis with a flow source: 6 660 findings become 4 661
    groups, the largest holding 25.
    """
    roots = _root_causes(records)
    groups: Dict[Any, Dict[str, Any]] = {}
    order: List[Any] = []
    for rec in records:
        model = _model(rec)
        alloc = _allocation(rec)
        key = None
        kind = None
        if alloc and (alloc.get("alloc_uri"), alloc.get("alloc_line")) in roots:
            # Checked FIRST, because it is the stronger claim: it spans functions,
            # and it is the case grouping exists for ("one allocation
            # reached by five paths is one finding"). Ordering the destination
            # rule first hid it entirely -- a buffer allocated once and written
            # from three functions has a `dest_object` in each of them, so it
            # never reached this branch and never grouped.
            key = ("alloc", alloc["alloc_uri"], alloc.get("alloc_line"))
            kind = "the same allocation site"
        elif model.get("dest_object"):
            key = ("object", rec.get("path"), rec.get("function"), model["dest_object"])
            kind = "the same destination object in one function"
        else:
            key = ("single", id(rec))
            kind = "not grouped"
        if key not in groups:
            groups[key] = {"key": key, "why": kind, "records": []}
            order.append(key)
        groups[key]["records"].append(rec)
    out = [groups[k] for k in order]
    for g in out:
        g["size"] = len(g["records"])
        if g["size"] == 1:
            g["why"] = "not grouped"
    return out


def _rank_key(rec):
    """Worst first, and every component is something cull measured rather than
    guessed.

    Verdict first: a REPORT outranks everything, and a WITHHELD outranks an
    ESCALATE because nobody has judged it at all. Then reachability, because a
    write attacker data provably reaches is worth more of a reader's time than
    one nothing reaches. Then whether the capacity crossed a frame, because those
    are the findings a single-function tool could not have made. Then the score.
    """
    score = rec.get("probability")
    if score is None:
        score = 1.0 if rec.get("arith_verdict") == 1 else 0.0
    cross = 0 if (_allocation(rec) or {}).get("same_function") is False else 1
    # Within a verdict band the triage score orders, where there is one: on
    # real code the composed probability is close to a constant
    # and the triage score is the number that was
    # measured to rank. The probability stays as the tie-break.
    triage = rec.get("triage")
    return (_VERDICT_RANK.get(rec.get("verdict"), 9),
            _REACH_RANK.get(_reachability(rec), 2),
            cross,
            -float(triage) if isinstance(triage, (int, float)) else 0.0,
            -float(score)) + site_key(rec)


def rank(groups):
    """Order groups worst-first, and the records inside each group likewise.

    A group ranks as its worst member. A buffer with one REPORT and nine DROPs is
    a buffer with a problem, and burying it because nine of its ten writes are
    fine is the opposite of what ranking is for.
    """
    for g in groups:
        g["records"].sort(key=_rank_key)
        g["rank_key"] = _rank_key(g["records"][0])
        g["verdict"] = g["records"][0].get("verdict")
    return sorted(groups, key=lambda g: g["rank_key"])


def consolidate(records):
    """Deduplicate, group, rank. Returns (groups, stats)."""
    deduped, dropped = deduplicate(records)
    n_tier = mark_tier(deduped)
    grouped = rank(group(deduped))
    stats = {
        "records_in": len(records),
        "duplicates_dropped": dropped,
        "groups": len(grouped),
        "grouped_records": sum(g["size"] for g in grouped if g["size"] > 1),
        "groups_of_one": sum(1 for g in grouped if g["size"] == 1),
        "triage_ranked": sum(1 for r in deduped if r.get("triage_rank")),
        "triage_tier": n_tier,
    }
    return grouped, stats
