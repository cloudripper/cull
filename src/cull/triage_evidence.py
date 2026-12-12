"""Triage from the evidence alone: which refused writes an analyst should read
first, ranked by what the arithmetic could and could not establish.

Most real out-of-bounds CVEs are wrap and truncation bugs. On such a write the
sound arithmetic never says "escapes": there is no witness in the source. What
it says instead is exact, and it is the signal: the
allocation `malloc(n + 1)` can wrap in its type and nothing on the path bounds
`n`; the write's extent is a symbol nothing bounds; the capacity lives in
another frame; the pointer was advanced. A fix adds precisely the guard that
turns that refusal into a DROP. So the refusal reasons, weighted by whether
attacker data reaches the write, order the list an analyst works
through. This is a deterministic function of the record, with no corpus
behind it and no calibration to lose: every score can be read back into the
sentence that produced it.

`score(rec)` returns (score in [0, 1], tier, reasons). `score_records()` sets
`rec["triage"]` for records that have no judged score, plus
`rec["triage_tier_name"]` and `rec["triage_reasons"]`, so `consolidate.mark_tier`
and the ranking treat them like any other triage score.
"""
from __future__ import annotations

from typing import Any, Dict, List, Tuple

#: Tiers, best first. The names are what the report prints.
PROVEN = "proven"                 # REPORT: the arithmetic proved the escape
WRAP = "wrap-prone"               # the allocation or the extent can wrap, and nothing bounds it
UNBOUNDED = "unbounded-extent"    # capacity and extent are both expressed and do not compare
FRAME = "capacity-elsewhere"      # the destination's capacity is in another frame (a parameter)
COUNT_ADVANCED = "count-advanced"  # stepped by a count a call returned; nothing ties it to the buffer
ADVANCED = "advanced-pointer"     # the pointer moved by arithmetic; its offset is unknown here
AMBIGUOUS = "ambiguous-capacity"  # several origins with different capacities
UNRESOLVED = "unresolved"         # no capacity or no extent at all
MEMBER = "member-overrun"         # DROP for memory, but past the member the write names
FITS = "fits"                     # DROP: proven in bounds
CONTRACT_OVER = "exceeds-by-contract"  # the length handed to a callee exceeds the capacity
CONTRACT_FITS = "fits-by-contract"     # the length handed to a callee fits the capacity
INPUT_SIZED = "input-sized"       # gets, or a scanf %s / %[ with no width: the input sizes it
UNTERMINATED = "unterminated-bytes"  # a byte buffer a string comparison reads to a NUL it may lack
FIXED = "fixed-offset"            # one element at a constant offset into an unresolved object

_BASE = {PROVEN: 1.0, INPUT_SIZED: 0.85, WRAP: 0.80, UNTERMINATED: 0.65, CONTRACT_OVER: 0.75, CONTRACT_FITS: 0.05,
         COUNT_ADVANCED: 0.70, UNBOUNDED: 0.60, MEMBER: 0.50, FRAME: 0.40, ADVANCED: 0.35,
         AMBIGUOUS: 0.30, UNRESOLVED: 0.15, FIXED: 0.08, FITS: 0.0}

#: What reaching the write with attacker data is worth. "input" and
#: "entry-point" are about the VALUES that decide the write (its index,
#: length, offset, loop bound): a read of untrusted data reaches one, or a
#: caller's argument does (a public function's, or one reached by dispatch).
#: "harness" is about the FUNCTION only: the call graph reaches it from the
#: declared entry points, which says it runs, not that the attacker chooses
#: anything in it, so it ranks below both. Nothing known is not nothing (a
#: library scanned without its callers).
_REACH = {"input": 1.0, "entry-point": 0.9, "harness": 0.75, None: 0.55}


#: Alerts from other query sets (`cull.external`): no arithmetic behind them,
#: so their tier comes from the rule's own `security-severity`, then its
#: precision. The best of them ranks below cull's wrap-prone writes and above
#: a write whose capacity is in another frame.
_EXT_BANDS = [(9.0, "external-critical", 0.70), (7.0, "external-high", 0.55),
              (4.0, "external-medium", 0.40), (0.1, "external-low", 0.25),
              (0.0, "external-unrated", 0.15)]
_EXT_PRECISION = {"very-high": 1.0, "high": 0.9, "medium": 0.75, "low": 0.6}


def _score_external(rec) -> Tuple[float, str, List[str]]:
    from .external import MEMORY_CWES
    ex = rec.get("external") or {}
    sev = float(ex.get("severity") or 0.0)
    tier, base = next((t, b) for floor, t, b in _EXT_BANDS if sev >= floor)
    prec = ex.get("precision")
    s = base * _EXT_PRECISION.get(prec, 0.75)
    reasons = ["%s flags it (%s): security-severity %s, precision %s"
               % (ex.get("stage"), ex.get("rule"), sev or "none", prec or "none")]
    cwes = ex.get("cwes") or []
    if not any(c in MEMORY_CWES for c in cwes):
        s *= 0.5
        reasons.append("no memory-safety CWE on the rule (%s): the sanitizer does not trap it"
                       % (", ".join("CWE-" + c for c in cwes) or "no CWE"))
    reach = _reach(rec)
    s *= _REACH.get(reach, _REACH[None])
    reasons.append("a declared entry point (the harness) reaches this function" if reach == "harness"
                   else "no flow source showed attacker data reaching it")
    if rec.get("is_test_file"):
        s *= 0.5
        reasons.append("in test code")
    return round(min(1.0, s), 4), tier, reasons


def _model(rec) -> Dict[str, Any]:
    return ((rec.get("state") or {}).get("extraction") or {}).get("model") or {}


def _codes(rec) -> List[str]:
    return list(rec.get("refusal") or [])


def _reach(rec):
    best = None
    order = {"input": 3, "entry-point": 2, "harness": 1}
    for c in ((rec.get("flow") or {}).get("candidates") or []):
        r = c.get("reachability")
        if r in order and (best is None or order[r] > order[best]):
            best = r
    return best


def _int(v):
    if isinstance(v, bool):
        return None
    if isinstance(v, int):
        return v
    try:
        return int(str(v).strip())
    except (TypeError, ValueError):
        return None


def _fixed_offset_store(m) -> bool:
    """A store of one element at a constant offset: `p->len = n`, `*out = v`,
    `a[3] = x`. Nothing in the write (no index, no length, no moved pointer)
    decides where it lands, so it escapes its object only if the object is not
    what the pointer's type says. Real, but not where an analyst's hour goes
    first; it orders the list and changes no verdict."""
    if m.get("operation") not in ("field store", "pointer store", "indexed store"):
        return False
    if "advanced" in str(m.get("base_kind") or ""):
        return False
    wb = _int(m.get("write_bytes"))
    return _int(m.get("start_off")) is not None and wb is not None and 0 < wb <= 16


def score(rec) -> Tuple[float, str, List[str]]:
    if rec.get("layer2") == "codeql-external":
        return _score_external(rec)
    m = _model(rec)
    codes = _codes(rec)
    reasons: List[str] = []
    verdict = rec.get("verdict")
    av = rec.get("arith_verdict")
    if av == 1 or verdict == "REPORT":
        tier = PROVEN
        reasons.append("the arithmetic proves the write escapes its object")
    elif (av == 0 or verdict == "DROP") and m.get("member_overrun"):
        tier = MEMBER
        reasons.append("proven inside its aggregate, but past the end of the member it names: "
                       "the members after it are overwritten")
    elif av == 0 or verdict == "DROP":
        tier = FITS
        reasons.append("proven in bounds")
    elif isinstance(m.get("frontend_extent"), dict):
        # a frontend's tier (`cull.frontend`): proven against a size it inferred
        fe = m["frontend_extent"]
        tier = str(fe.get("tier") or "frontend-extent")
        reasons.append(fe.get("reason") or "proven against a size the front-end plugin inferred")
    elif m.get("extent_by_input"):
        tier = INPUT_SIZED
        reasons.append("nothing bounds the write: the input alone decides how many bytes "
                       "land in the destination")
    elif m.get("unterminated_bytes"):
        tier = UNTERMINATED
        reasons.append("a string comparison reads the byte buffer `%s` up to a NUL; the buffer "
                       "has a length of its own, and nothing here says a NUL ends it"
                       % m["unterminated_bytes"])
    elif m.get("contract_exceeds"):
        tier = CONTRACT_OVER
        reasons.append("the length `%s` handed to the callee with the buffer exceeds its "
                       "capacity `%s`; what the callee writes is its contract, not proven"
                       % (m.get("write_bytes"), m.get("cap_bytes")))
    elif m.get("contract_fits"):
        tier = CONTRACT_FITS
        reasons.append("the length handed to the callee fits the buffer's capacity; the "
                       "callee's contract is not proven, so this is not a DROP")
    elif (m.get("cap_wrap_prone") and not m.get("cap_constrained")) or m.get("extent_wrap_prone"):
        tier = WRAP
        if m.get("cap_wrap_prone") and not m.get("cap_constrained"):
            reasons.append("the allocation size `%s` can wrap in its type and no dominating "
                           "check or range bound rules it out" % m.get("cap_bytes"))
        if m.get("extent_wrap_prone"):
            reasons.append("the extent `%s` can wrap in its type" % m.get("write_bytes"))
    elif "count-advanced" in str(m.get("base_kind") or "").split("/"):
        # the 0.70 weight: 0.60 only tied the function's best line and moved
        # nothing; 0.70 puts the stepped-forward write at the head of its
        # function's card
        tier = COUNT_ADVANCED
        reasons.append("the pointer was stepped forward by a count a call returned, and nothing "
                       "compares that count with the buffer's length or tests for its end: the "
                       "callee alone decides where this access lands")
    elif "comparison_undecidable" in codes:
        tier = UNBOUNDED
        reasons.append("capacity `%s` and extent `%s` are both expressed and nothing bounds "
                       "the symbols that separate them" % (m.get("cap_bytes"), m.get("write_bytes")))
    elif "capacity_ambiguous" in codes:
        tier = AMBIGUOUS
        reasons.append("the destination has several origins with different capacities")
    elif m.get("base_kind") and "advanced" in str(m.get("base_kind")):
        tier = ADVANCED
        reasons.append("the destination pointer was moved by arithmetic on the way here; "
                       "its offset in its object is unknown")
    elif "capacity_unresolved" in codes and m.get("capacity_other_frame"):
        tier = FRAME
        reasons.append("the destination's allocation is sized in another function, in terms "
                       "the call does not bind to values here")
    elif "capacity_unresolved" in codes and str(m.get("base_kind") or "").startswith("parameter"):
        tier = FRAME
        reasons.append("the destination is a parameter whose object no caller in the "
                       "database allocates in view")
    elif "capacity_runtime_computed" in codes and m.get("write_bytes") is not None \
            and m.get("start_off") is not None:
        tier = FRAME
        reasons.append("the destination's size is computed at run time in a form the "
                       "arithmetic cannot compare with the extent `%s`" % m.get("write_bytes"))
    elif "capacity_unresolved" in codes or "write_length_unresolved" in codes \
            or "offset_unresolved" in codes:
        tier = UNRESOLVED
        reasons.append("no capacity, extent or offset could be established for this write")
    else:
        tier = UNRESOLVED
        reasons.append("refused: %s" % ", ".join(codes) if codes else "undecided")

    if tier in (FRAME, AMBIGUOUS) and m.get("member_array_bytes") \
            and (_int(m.get("start_off")) is None or _int(m.get("write_bytes")) is None):
        tier = UNBOUNDED
        reasons.append("the destination is a member array of %s bytes and nothing bounds the "
                       "index or length against it; the object around it is sized elsewhere"
                       % m["member_array_bytes"])
    if tier in (FRAME, AMBIGUOUS, UNRESOLVED) and _fixed_offset_store(m):
        tier = FIXED
        reasons.append("one element stored at the constant offset %s: it can only escape if "
                       "the pointer itself is wrong, which no index or length here decides"
                       % m.get("start_off"))

    if tier in _BASE:
        s = _BASE[tier]
    else:
        fe = m.get("frontend_extent") or {}
        s = float(fe.get("base", 0.5)) * float(fe.get("scale", 1.0))
        if fe.get("scale_reason"):
            reasons.append(fe["scale_reason"])
    reach = _reach(rec)
    if tier not in (FITS,):
        s *= _REACH.get(reach, _REACH[None])
        if reach == "input":
            reasons.append("untrusted input reaches this write")
        elif reach == "harness":
            reasons.append("a declared entry point (the harness) reaches this function")
        elif reach == "entry-point":
            reasons.append("a public entry point's data reaches this write")
        else:
            reasons.append("no flow source showed attacker data reaching it")
        if m.get("capacity_source") and tier != PROVEN:
            s *= 0.9
        if rec.get("is_test_file"):
            s *= 0.5
            reasons.append("in test code")
    if m.get("access") == "read":
        # the same arithmetic about a read (CWE-125): say what it is about
        reasons = [r.replace("the write", "the read").replace("this write", "this read")
                   .replace("nothing bounds the write", "nothing bounds the read")
                   for r in reasons]
    return round(min(1.0, s), 4), tier, reasons


def score_records(records) -> int:
    """Set `triage`, `triage_tier_name` and `triage_reasons` on every record
    that has no judged triage score. Returns how many were scored here."""
    n = 0
    for rec in records:
        if rec.get("layer2") in ("codeql-lifetime", "codeql-null", "codeql-integer"):
            # these families score their own tiers (`lifetime_evidence`,
            # `null_evidence`, `integer_evidence`)
            continue
        s, tier, reasons = score(rec)
        rec["triage_tier_name"] = tier
        rec["triage_reasons"] = reasons
        if not isinstance(rec.get("triage"), (int, float)):
            rec["triage"] = s
            rec["triage_source"] = "evidence"
            n += 1
    return n
