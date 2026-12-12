"""Layer 2 for integer overflow (CWE-190) and underflow (CWE-191), on the
CodeQL route.

`IntegerEvidence.ql` emits one object per integer arithmetic site whose
mathematical result the range analysis places outside the type it lands in
(its own type, or the narrower one it is converted to on the way to its
destination). The decision:

- REPORT when every value the result can take is outside the type
  (`definite`), no condition on its operands decides whether it runs, and
  the arithmetic is signed in its own type: a signed overflow (or
  underflow) whenever it executes, undefined behaviour that
  UndefinedBehaviorSanitizer traps. A definite result that only leaves the
  type on a conversion into a narrower one (`truncated-on-conversion`), or
  an unsigned wrap (`unsigned-wrap`), is defined behaviour and a candidate:
  `-(unsigned short)n` written to a 16-bit field is an idiom, not a bug.
- refused with a tier otherwise: `input-overflow` (an operand comes from
  input, nothing guards it, the result can leave the type), `extreme-value`
  (a constant at the type's limit reaches an operand), `random-overflow` (an
  operand comes from a random source), `guarded` (the analysis says it
  always leaves the type, but a condition on its operands, which it does not
  understand, decides whether it runs).

Signed overflow is undefined behaviour, which UndefinedBehaviorSanitizer
traps; unsigned wrap is defined and trapped only under
`-fsanitize=unsigned-integer-overflow`, so an unsigned candidate ranks lower.

`feeds` says what memory the result decides in its function (an
allocation's size, an index or pointer offset, a copy's length): that is
where an overflow becomes a crash AddressSanitizer reports. The scan keeps
only those sites unless `--with integer`; a site that feeds nothing ranks
lower when it is kept.
"""
from __future__ import annotations

import json
from typing import Any, Dict, List, Optional

from .codeql_evidence import canonical, function_source, is_test_path
from . import refusal as R

PROVEN = "proven"
TRUNCATED = "truncated-on-conversion"
UNSIGNED_WRAP = "unsigned-wrap"
INPUT = "input-overflow"
EXTREME = "extreme-value"
RANDOM = "random-overflow"
GUARDED = "guarded"

_BASE = {PROVEN: 1.0, INPUT: 0.65, TRUNCATED: 0.50, UNSIGNED_WRAP: 0.50, EXTREME: 0.50,
         RANDOM: 0.40, GUARDED: 0.15}
_UNSIGNED_FACTOR = 0.8
#: No memory sink takes the result in its function: UBSan's to trap, not ASan's.
_NO_SINK_FACTOR = 0.7
_FEEDS = {"allocation-size": "an allocation's size", "index": "an array index",
          "pointer-offset": "a pointer offset", "copy-length": "a copy's length"}
_REACH = {"input": 1.0, "entry-point": 0.9, "harness": 0.75, None: 0.55}   # as cull.triage_evidence
_TIER = {"input": INPUT, "extreme": EXTREME, "random": RANDOM}


def evidence_from_sarif(sarif: Dict[str, Any], unescape) -> List[Dict[str, Any]]:
    objs = []
    for run in sarif.get("runs") or []:
        for res in run.get("results") or []:
            if not str(res.get("ruleId", "")).endswith("/integer-evidence"):
                continue
            for part in unescape((res.get("message") or {}).get("text") or "").split("\n"):
                part = part.strip()
                if not part.startswith("{"):
                    continue
                try:
                    obj = json.loads(part)
                except ValueError:
                    continue
                if obj.get("role") == "integer-evidence":
                    objs.append(obj)
    return canonical(objs, lambda o: (o.get("path"), o.get("line"), o.get("col"),
                                      o.get("direction")))


def decide(ev: Dict[str, Any]):
    """(verdict 1 or None, tier, cwe, reasons, why) for one integer-evidence object."""
    over = ev.get("direction") == "overflow"
    cwe = "CWE-190" if over else "CWE-191"
    word = "overflows" if over else "underflows"
    rng = "[%s, %s]" % (ev.get("low"), ev.get("high"))
    typ = "%s [%s, %s]" % (ev.get("type"), ev.get("type_min"), ev.get("type_max"))
    op = ev.get("op_text")
    cert = ev.get("certainty")
    if cert == "definite" and ev.get("converted"):
        return (None, TRUNCATED, cwe,
                ["every value is outside its destination's type, reached on a conversion "
                 "into a narrower type: defined behaviour, not an overflow of the arithmetic"],
                "`%s` always lands outside %s: its result lies in %s and is converted into "
                "that narrower type, which truncates it" % (op, typ, rng))
    if cert == "definite" and not ev.get("arith_signed", ev.get("signed")):
        return (None, UNSIGNED_WRAP, cwe,
                ["every value is outside its unsigned type: a defined wrap"],
                "`%s` always wraps: its result lies in %s, outside %s; unsigned arithmetic "
                "wraps by definition" % (op, rng, typ))
    if cert == "definite":
        return (1, PROVEN, cwe,
                ["every value the result can take is outside its type"],
                "`%s` %s whenever it runs: its result lies in %s, outside %s, and no "
                "condition on its operands decides whether it runs" % (op, word, rng, typ))
    if cert == "guarded":
        return (None, GUARDED, cwe,
                ["the result is outside its type, but a condition on its operands decides "
                 "whether this runs, which the analysis does not follow"],
                "`%s` would %s (its result lies in %s, outside %s), but a condition on its "
                "operands decides whether it runs; if that condition can hold here, it %s"
                % (op, word.rstrip("s"), rng, typ, word))
    tier = _TIER.get(ev.get("origin"), RANDOM)
    source = {"input": "input", "extreme": "a constant at its type's limit",
              "random": "a random source"}.get(ev.get("origin"), "an unknown source")
    return (None, tier, cwe,
            ["an operand comes from %s and no comparison bounds it" % source],
            "`%s` can %s: an operand comes from %s, nothing on the way compares it, and the "
            "result can reach %s, outside %s" % (op, word.rstrip("s"), source, rng, typ))


def record_from_evidence(ev: Dict[str, Any], reachability: Optional[str] = None,
                         root: Optional[str] = None) -> Dict[str, Any]:
    from .adapter import ESCALATE, REPORT, ROUTE_ARITH, ROUTE_JEV
    verdict, tier, cwe, reasons, why = decide(ev)
    if ev.get("origin") == "input":
        reachability = "input"
    test = is_test_path(ev.get("path") or "")
    refusal = [] if verdict == 1 else [R.reason("integer_undecided", "integer.bounds", tier)]
    score = _BASE[tier] * _REACH.get(reachability, _REACH[None]) * (0.5 if test else 1.0)
    if verdict != 1 and not ev.get("signed") and tier != UNSIGNED_WRAP:
        score *= _UNSIGNED_FACTOR
        reasons.append("unsigned: the wrap is defined, and a sanitizer traps it only with "
                       "-fsanitize=unsigned-integer-overflow")
    reasons.append({"input": "untrusted input reaches this arithmetic",
                    "harness": "a declared entry point (the harness) reaches this function"}
                   .get(reachability, "no flow source showed attacker data reaching it"))
    if test:
        reasons.append("in test code")
    if tier == UNSIGNED_WRAP:
        score *= _UNSIGNED_FACTOR
        reasons.append("a sanitizer traps it only with -fsanitize=unsigned-integer-overflow")
    feeds = [k for k in (ev.get("feeds") or "").split(",") if k]
    if feeds:
        reasons.append("the result becomes %s in this function" %
                       " and ".join(_FEEDS.get(k, k) for k in feeds))
    elif "feeds" in ev:
        score *= _NO_SINK_FACTOR
        reasons.append("no allocation, index or copy in this function takes the result")
    model = {"operation": "integer %s" % ev.get("direction"), "operator": ev.get("operator"),
             "type": ev.get("type"), "signed": bool(ev.get("signed")),
             "converted": bool(ev.get("converted")), "arith_signed": bool(ev.get("arith_signed")),
             "type_min": ev.get("type_min"), "type_max": ev.get("type_max"),
             "low": ev.get("low"), "high": ev.get("high"), "direction": ev.get("direction"),
             "certainty": ev.get("certainty"), "origin": ev.get("origin"),
             "feeds": feeds or None}
    return {
        "cwe": cwe, "path": ev.get("path"), "function": ev.get("function"),
        "function_line": ev.get("function_line"), "function_end_line": ev.get("function_end_line"),
        "line": ev.get("line"), "col": ev.get("col"),
        "sink_expr": "%s (%s)" % (ev.get("op_text"), ev.get("type")),
        "operation": model["operation"], "mechanism": model["operation"],
        "position_match": "exact", "is_test_file": test, "parse_error": False,
        "arith_verdict": verdict, "route": ROUTE_ARITH if verdict is not None else ROUTE_JEV,
        "probability": None, "verdict": REPORT if verdict == 1 else ESCALATE,
        "layer3_skipped": None if verdict == 1 else
        "layer 3 asks no questions of the integer family; the tier is the reading",
        "why": why,
        "state": {"cwe": cwe, "extraction": {"model": model, "refusal": refusal, "notes": [],
                                             "sufficient": verdict == 1},
                  "bounds_checks_on_path": []},
        "function_source": function_source(root, ev.get("path"), ev.get("function_line"),
                                           ev.get("function_end_line")),
        "capacity_source": None, "refusal": [r.get("code") for r in refusal],
        "schema_valid": True, "schema_errors": [], "other_candidates": [], "candidate_ids": [],
        "layer2": "codeql-integer",
        "flow": {"source": "codeql", "provenance": None,
                 "candidates": [{"line": ev.get("line"), "column": ev.get("col"),
                                 "reachability": reachability}] if reachability else []},
        "triage": round(min(1.0, score), 4), "triage_source": "evidence",
        "triage_tier_name": tier, "triage_reasons": reasons,
    }


def records_from_evidence(objs, reach_fns=frozenset(), root=None) -> List[Dict[str, Any]]:
    return [record_from_evidence(o, "harness" if o.get("function") in reach_fns else None, root)
            for o in objs]
