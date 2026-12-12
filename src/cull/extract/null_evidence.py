"""Layer 2 for null dereference (CWE-476) and dereference of a result that may
be null (CWE-690), on the CodeQL route.

`NullEvidence.ql` emits one object per (dereference of a local pointer,
definition of it that may be null) where the definition reaches the
dereference with no non-null check between. The decision:

- REPORT when the definition is a null literal, every definition that
  reaches the dereference is one (`every`), and this function dereferences
  it (`direct`: `*p`, `p->f`, `p[i]`, `p->m()`, or a C library call that
  does): whenever the dereference runs with the pointer defined, it is null.
- refused with a tier otherwise: `null-into-callee` (every definition is a
  null literal, and it is handed to a callee that dereferences its parameter
  by CodeQL's summary, or as a format argument; the callee may test it
  first), `null-on-some-path` (a null literal reaches it on some path), `checked-elsewhere` (a result that may be null, this
  very value tested against null somewhere, but not on the way here: a test
  after the dereference, or on another branch), `callers-check` (most other
  calls to the callee test its result; this one does not),
  `unchecked-null-result` (a call that may return null, never tested; lower
  still when no other call to the callee tests its result either, the
  callee's null being a defensive branch its callers do not expect).

`NullFlowEvidence.ql` adds three shapes of NULL by data flow, refused with a
tier each:
`field-null-on-path` (a field set to NULL, dereferenced further along the same
function with no store or test between; 0.60), `null-argument` (a literal NULL
for a parameter the callee dereferences and never tests; 0.60) and
`null-after-link-step` (`p = q->next`, then `p` dereferenced with no NULL test;
0.15, since such walks are common and mostly safe by the list's invariant).
A fourth, `checked-after-use` (0.60): a parameter dereferenced, then tested for
NULL further on in the same function with nothing testing it first, so the
function's own test says it can be NULL. A fifth, `enum-as-pointer` (0.70): a
pointer made from a non-constant enum value and dereferenced, an error or
state code used as an address.

There is no DROP: a dereference no null definition reaches is not a record.
"""
from __future__ import annotations

import json
from typing import Any, Dict, List, Optional

from .codeql_evidence import canonical, function_source, is_test_path
from . import refusal as R

PROVEN = "proven"
INTO_CALLEE = "null-into-callee"
SOME_PATH = "null-on-some-path"
CHECKED_ELSEWHERE = "checked-elsewhere"
CALLERS_CHECK = "callers-check"
UNCHECKED = "unchecked-null-result"
FIELD_ON_PATH = "field-null-on-path"
NULL_ARG = "null-argument"
LINK_STEP = "null-after-link-step"
CHECKED_AFTER = "checked-after-use"
ENUM_PTR = "enum-as-pointer"

_BASE = {PROVEN: 1.0, INTO_CALLEE: 0.72, SOME_PATH: 0.70, CHECKED_ELSEWHERE: 0.60, CALLERS_CHECK: 0.58,
         UNCHECKED: 0.55, FIELD_ON_PATH: 0.60, NULL_ARG: 0.60, LINK_STEP: 0.15,
         CHECKED_AFTER: 0.60, ENUM_PTR: 0.70}
#: No other call to the callee tests its result (at least this many others).
_NEVER_TESTED_CALLS = 2
_NEVER_TESTED_FACTOR = 0.5
#: An allocator returns null only when memory runs out, which a fuzzing
#: harness under a sanitizer seldom reaches: ranked below the lookups
#: (`getenv`, `strchr`, `fopen`) whose null is an ordinary input away.
_ALLOCATORS = {"malloc", "calloc", "realloc", "aligned_alloc", "strdup", "strndup", "wcsdup"}
_ALLOC_FACTOR = 0.55
_REACH = {"input": 1.0, "entry-point": 0.9, "harness": 0.75, None: 0.55}   # as cull.triage_evidence


def evidence_from_sarif(sarif: Dict[str, Any], unescape) -> List[Dict[str, Any]]:
    objs = []
    for run in sarif.get("runs") or []:
        for res in run.get("results") or []:
            if not str(res.get("ruleId", "")).endswith("/null-evidence"):
                continue
            for part in unescape((res.get("message") or {}).get("text") or "").split("\n"):
                part = part.strip()
                if not part.startswith("{"):
                    continue
                try:
                    obj = json.loads(part)
                except ValueError:
                    continue
                if obj.get("role") == "null-evidence":
                    objs.append(obj)
    return canonical(objs, lambda o: (o.get("path"), o.get("line"), o.get("col"),
                                      o.get("source_line"), o.get("kind")))


def decide(ev: Dict[str, Any]):
    """(verdict 1 or None, tier, cwe, reasons, why) for one null-evidence object."""
    var, use, src = ev.get("var"), ev.get("use_text"), ev.get("source_text")
    line = ev.get("source_line")
    kind = ev.get("kind")
    if kind == "field-null-local":
        return (None, FIELD_ON_PATH, "CWE-476",
                ["`%s` is set to NULL on a path that reaches this dereference with no store "
                 "or NULL test between" % var],
                "`%s` is dereferenced here (`%s`); earlier in this function it was set to NULL "
                "(line %s: `%s`) on a path that reaches here, and nothing stores to it or "
                "tests it on the way" % (var, use, line, src))
    if kind == "null-arg":
        caller = ev.get("source_function") or "a caller"
        return (None, NULL_ARG, "CWE-476",
                ["`%s` passes NULL for `%s`, which this function dereferences and never tests"
                 % (caller, var)],
                "`%s` is dereferenced here (`%s`) and never tested against NULL in this "
                "function; `%s` passes a literal NULL for it (line %s: `%s`)"
                % (var, use, caller, line, src))
    if kind == "enum-as-pointer":
        return (None, ENUM_PTR, "CWE-476",
                ["a pointer is made from the enum value `%s` and dereferenced" % src],
                "`%s` is dereferenced here; it is the enum value `%s` cast to a pointer, an "
                "error or state code used as an address" % (use, src))
    if kind == "checked-after-use":
        return (None, CHECKED_AFTER, "CWE-476",
                ["`%s` is dereferenced here and only tested against NULL later in this function"
                 % var],
                "`%s` is dereferenced here (`%s`), and this function tests it against NULL "
                "further on (line %s: `%s`) with no test before this point: if it can be NULL "
                "there, it can be NULL here" % (var, use, line, src))
    if kind == "link-step":
        how = "here" if ev.get("direct") is not False else "by the callee it is passed to"
        return (None, LINK_STEP, "CWE-476",
                ["`%s` was stepped along a link field and is dereferenced %s with no NULL test"
                 % (var, how)],
                "`%s` takes a link field's value (line %s: `%s`), which is NULL at the end of "
                "the chain, and is dereferenced %s (`%s`) with no NULL test on the way"
                % (var, line, src, how, use))
    if ev.get("kind") == "literal":
        if ev.get("every") and ev.get("direct") is False:
            return (None, INTO_CALLEE, "CWE-476",
                    ["every definition of `%s` that reaches here sets it to null, and it is "
                     "handed to a callee that dereferences it, which may test it first" % var],
                    "`%s` is handed on here (`%s`); every definition of it that reaches this "
                    "point sets it to null (line %s: `%s`), and the callee dereferences that "
                    "parameter unless it tests it first" % (var, use, line, src))
        if ev.get("every"):
            return (1, PROVEN, "CWE-476",
                    ["every definition of `%s` that reaches this dereference sets it to null"
                     % var],
                    "`%s` is dereferenced here (`%s`); every definition of it that reaches this "
                    "point sets it to null (line %s: `%s`) and no non-null check is on the "
                    "way, so this is a null dereference" % (var, use, line, src))
        return (None, SOME_PATH, "CWE-476",
                ["a null assignment reaches this dereference on some path"],
                "`%s` is dereferenced here (`%s`); on some path it was set to null (line %s) "
                "and nothing checks it on the way; other definitions reach it too"
                % (var, use, line))
    callee = ev.get("callee") or "a call"
    if ev.get("checked_elsewhere"):
        return (None, CHECKED_ELSEWHERE, "CWE-690",
                ["`%s` can return null; this result is tested against null elsewhere, not on "
                 "the way here" % callee],
                "`%s` holds the result of `%s` (line %s), which can be null, and is "
                "dereferenced here (`%s`) with no non-null check on the way; the same value "
                "is tested against null elsewhere (after this, or on another branch)"
                % (var, callee, line, use))
    others, tested = _others(ev)
    if tested >= 2 and 2 * tested >= others:
        return (None, CALLERS_CHECK, "CWE-690",
                ["`%s` can return null; %d of the %d other calls to it test the result, this "
                 "one does not" % (callee, tested, others)],
                "`%s` holds the result of `%s` (line %s), which can be null, and is "
                "dereferenced here (`%s`) with no non-null check; %d of the %d other calls "
                "to `%s` test its result" % (var, callee, line, use, tested, others, callee))
    return (None, UNCHECKED, "CWE-690",
            ["`%s` can return null and the result is never tested" % callee],
            "`%s` holds the result of `%s` (line %s), which can be null, and is dereferenced "
            "here (`%s`) with no non-null check" % (var, callee, line, use))


def _others(ev: Dict[str, Any]):
    """(other calls to the callee, how many of them test its result); this one tests nothing."""
    calls, tested = ev.get("callee_calls"), ev.get("callee_tested")
    if not isinstance(calls, int) or not isinstance(tested, int):
        return 0, 0
    return max(0, calls - 1), tested


def record_from_evidence(ev: Dict[str, Any], reachability: Optional[str] = None,
                         root: Optional[str] = None) -> Dict[str, Any]:
    from .adapter import ESCALATE, REPORT, ROUTE_ARITH, ROUTE_JEV
    verdict, tier, cwe, reasons, why = decide(ev)
    test = is_test_path(ev.get("path") or "")
    refusal = [] if verdict == 1 else [R.reason("null_undecided", "null.relation", tier)]
    score = _BASE[tier] * _REACH.get(reachability, _REACH[None]) * (0.5 if test else 1.0)
    if tier in (UNCHECKED, CALLERS_CHECK) and (ev.get("callee") or "") in _ALLOCATORS:
        score *= _ALLOC_FACTOR
        reasons.append("an allocator returns null only when memory runs out")
    others, tested = _others(ev)
    if tier == UNCHECKED and others >= _NEVER_TESTED_CALLS and tested == 0:
        score *= _NEVER_TESTED_FACTOR
        reasons.append("none of the %d other calls to `%s` tests its result"
                       % (others, ev.get("callee")))
    reasons.append("a declared entry point (the harness) reaches this function"
                   if reachability == "harness" else
                   "no flow source showed attacker data reaching it")
    if test:
        reasons.append("in test code")
    model = {"operation": "null dereference" if cwe == "CWE-476" else "unchecked null result",
             "var": ev.get("var"), "kind": ev.get("kind"), "source_line": ev.get("source_line"),
             "source_text": ev.get("source_text"), "callee": ev.get("callee") or None,
             "every": bool(ev.get("every")), "direct": ev.get("direct"),
             "checked_elsewhere": bool(ev.get("checked_elsewhere")),
             "callee_calls": ev.get("callee_calls"), "callee_tested": ev.get("callee_tested")}
    return {
        "cwe": cwe, "path": ev.get("path"), "function": ev.get("function"),
        "function_line": ev.get("function_line"), "function_end_line": ev.get("function_end_line"),
        "line": ev.get("line"), "col": ev.get("col"),
        "sink_expr": "%s (null from line %s)" % (ev.get("use_text"), ev.get("source_line")),
        "operation": model["operation"], "mechanism": model["operation"],
        "position_match": "exact", "is_test_file": test, "parse_error": False,
        "arith_verdict": verdict, "route": ROUTE_ARITH if verdict is not None else ROUTE_JEV,
        "probability": None, "verdict": REPORT if verdict == 1 else ESCALATE,
        "layer3_skipped": None if verdict == 1 else
        "layer 3 asks no questions of the null family; the tier is the reading",
        "why": why,
        "state": {"cwe": cwe, "extraction": {"model": model, "refusal": refusal, "notes": [],
                                             "sufficient": verdict == 1},
                  "bounds_checks_on_path": []},
        "function_source": function_source(root, ev.get("path"), ev.get("function_line"),
                                           ev.get("function_end_line")),
        "capacity_source": None, "refusal": [r.get("code") for r in refusal],
        "schema_valid": True, "schema_errors": [], "other_candidates": [], "candidate_ids": [],
        "layer2": "codeql-null",
        "flow": {"source": "codeql", "provenance": None,
                 "candidates": [{"line": ev.get("line"), "column": ev.get("col"),
                                 "reachability": reachability}] if reachability else []},
        "triage": round(min(1.0, score), 4), "triage_source": "evidence",
        "triage_tier_name": tier, "triage_reasons": reasons,
    }


def records_from_evidence(objs, reach_fns=frozenset(), root=None) -> List[Dict[str, Any]]:
    return [record_from_evidence(o, "harness" if o.get("function") in reach_fns else None, root)
            for o in objs]
