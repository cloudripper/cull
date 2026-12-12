"""Layer 2 for the lifetime family (CWE-416 use after free, CWE-415 double
free), on the CodeQL route.

`LifetimeEvidence.ql` emits one object per (deallocation, later use of the
same value). "Same value" is the IR's value numbering, so a pointer that was
reassigned after the free is a different value and never a use; "later" is
the control-flow graph. The decision is a dominance argument:

- REPORT when the free is on every path to the use (dominates it), the freed
  value is the use's value, and the free is unconditional (a direct `free`,
  or a callee that frees its parameter on every path). Every path to the use
  passes the free, so the use is a use after free (or a second free).
- refused with a tier otherwise: `freed-on-some-path` (the free reaches the
  use on some path, the branch condition decides), `freed-in-callee` (a
  callee frees the argument on some of its paths), `passed-after-free` (the
  freed value is passed to a function or returned, not dereferenced here).

`OwnershipEvidence.ql` adds the ownership case: a function returns a field
of a long-lived object (a pointer it does not own) while a caller frees the
result (`borrowed-return`), the stronger form when it returns memory it
allocated on another path (`borrowed-return-mixed`): a getter that sometimes
hands back memory it owns and sometimes memory it allocated.

`LinkedEvidence.ql` adds the list case: a function that handles a linked
structure frees one of its nodes without unlinking it (`freed-while-linked`);
the list still points at the block, so its next walk reads it and its next
teardown frees it again.

`DanglingEvidence.ql` adds the case with no use in view: a place that
outlives the function (a field through a parameter or a global, `*param`, a
global) is freed and some path leaves the function without storing to it
(`dangling-after-free`). The next call frees it again or reads it: a field
like `c->hostkey` freed through a wrapper macro with its reset removed, or a
`freep`-style helper freeing `*p` without resetting it. The use-pairing query
has no record for either.

There is no DROP: a use the query did not pair with a free is simply not a
record.
"""
from __future__ import annotations

import json
from typing import Any, Dict, List, Optional, Tuple

from .codeql_evidence import canonical, function_source, is_test_path
from . import refusal as R

PROVEN = "proven"
SOME_PATH = "freed-on-some-path"
DANGLING = "dangling-after-free"
IN_CALLEE = "freed-in-callee"
PASSED = "passed-after-free"
BORROWED_MIXED = "borrowed-return-mixed"
BORROWED = "borrowed-return"
LINKED = "freed-while-linked"

_BASE = {PROVEN: 1.0, SOME_PATH: 0.70, DANGLING: 0.60, BORROWED_MIXED: 0.60, IN_CALLEE: 0.55,
         PASSED: 0.40, BORROWED: 0.40, LINKED: 0.50}
_REACH = {"input": 1.0, "entry-point": 0.9, "harness": 0.75, None: 0.55}   # as cull.triage_evidence
_DEREF = ("dereference", "index", "member", "free")
#: sites kept per kind; the totals say how many there were
SITES_MAX = 24
SITE_KINDS = ("store", "read", "free")


def sites(ev: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """The place's other access sites, from `DanglingEvidence.ql`'s "sites":
    {store, read, free: ["path:line", ...], totals: {kind: n}}, the free's own
    file first, then by path and line, at most SITES_MAX per kind. None when
    the query gave none (a `*p` place, or another query's record)."""
    raw = ev.get("sites")
    if not isinstance(raw, dict):
        return None
    home = ev.get("path")
    own = (home, ev.get("line"))          # the free itself is in the query's "free" list
    counts = raw.get("counts") if isinstance(raw.get("counts"), dict) else {}
    out: Dict[str, Any] = {"totals": {}}
    for kind in SITE_KINDS:
        got = set()
        for s in str(raw.get(kind) or "").split(","):
            path, _, ln = s.strip().rpartition(":")
            if path and ln.isdigit():
                got.add((path, int(ln)))
        mine = kind == "free" and own in got
        if mine:
            got.discard(own)
        ordered = sorted(got, key=lambda x: (x[0] != home, x[0], x[1]))
        out[kind] = ["%s:%d" % x for x in ordered[:SITES_MAX]]
        # the query lists at most its own cap per place; its count is the whole
        total = counts.get(kind) if isinstance(counts.get(kind), int) else len(ordered) + mine
        out["totals"][kind] = max(len(ordered), total - mine)
    return out


def evidence_from_sarif(sarif: Dict[str, Any], unescape) -> List[Dict[str, Any]]:
    """Every free-evidence object in a SARIF log produced by cull's lifetime pack."""
    objs = []
    for run in sarif.get("runs") or []:
        for res in run.get("results") or []:
            if not str(res.get("ruleId", "")).endswith("free-evidence"):
                continue
            text = unescape((res.get("message") or {}).get("text") or "")
            for part in text.split("\n"):
                part = part.strip()
                if not part.startswith("{"):
                    continue
                try:
                    obj = json.loads(part)
                except ValueError:
                    continue
                if obj.get("role") != "free-evidence":
                    continue
                objs.append(obj)
    return canonical(objs, lambda o: (o.get("path"), o.get("line"), o.get("col"),
                                      o.get("free_line"), o.get("use_text"),
                                      o.get("freed_expr"), o.get("place")))


def decide(ev: Dict[str, Any]) -> Tuple[Optional[int], str, List[str], str]:
    """(verdict 1 or None, tier, reasons, why) for one free-evidence object."""
    kind = ev.get("use_kind")
    relation = ev.get("relation")
    always = bool(ev.get("always", True))
    via = ev.get("via") or ""
    place = ev.get("place")
    freed = place or ev.get("freed_expr")
    what = "freed again" if kind == "free" else "used"
    by = ("freed at line %d by `%s`" % (ev.get("free_line") or 0, ev.get("free_text")))
    if via and place:
        by += " (a call to `%s`, which frees %s%s)" % (
            via, place, "" if always else " on some of its paths")
    elif via:
        by += " (a call to `%s`, which frees its argument%s)" % (
            via, "" if always else " on some of its paths")
    if ev.get("use_place") and kind == "free":
        what = "freed again by the callee"
    reasons: List[str] = []
    if kind == "dangling":
        why = ("`%s` is freed at line %d by `%s`, and a path leaves %s() without storing to "
               "it: the place still holds the freed block, so the next free of it is a double "
               "free and the next read a use after free"
               % (place or ev.get("freed_expr"), ev.get("free_line") or 0, ev.get("free_text"),
                  ev.get("function") or "the function"))
        reasons.append("a place that outlives the function is freed and left dangling on a "
                       "path to its exit")
        return None, DANGLING, reasons, why
    if kind == "ownership":
        mixed = bool(ev.get("mixed"))
        why = ("%s() returns `%s`, a pointer the object still owns, at line %d, and %d of its %d "
               "call(s) free what it returns: the owner keeps the freed block, so its next read is "
               "a use after free and its own free a double free"
               % (ev.get("function") or "the function", place, ev.get("line") or 0,
                  ev.get("freeing_calls") or 0, ev.get("calls") or 0))
        if mixed:
            why += "; on another path it returns memory it allocated, which is why callers free it"
            reasons.append("returns a copy on one path and the owner's own pointer on another; "
                           "callers free the result")
            return None, BORROWED_MIXED, reasons, why
        reasons.append("returns a pointer the object owns, and a caller frees the result")
        return None, BORROWED, reasons, why
    if kind == "linked":
        why = ("%s() frees `%s`, a `%s` node, at line %d without unlinking it: no store to a "
               "link or a list head, and no call that unlinks it; the list still points at the "
               "freed block, so its next walk is a use after free and its next teardown a "
               "double free" % (ev.get("function") or "the function", ev.get("freed_expr"),
                                place, ev.get("free_line") or 0))
        reasons.append("a list node is freed by a function that handles the list, and nothing "
                       "unlinks it")
        return None, LINKED, reasons, why
    if kind == "argument-deref":
        if ev.get("deref_always", True):
            kind = "dereference"
            what = "dereferenced by the callee"
        else:
            why = ("`%s` is passed here after being %s to a callee that dereferences it on "
                   "some of its paths" % (freed, by))
            reasons.append("the callee dereferences the argument on some of its paths")
            return None, IN_CALLEE, reasons, why
    if kind in _DEREF and relation == "dominates" and always:
        why = ("`%s` is %s here after being %s; the free is on every path to this "
               "point and the value is the same, so this is a %s"
               % (freed, what, by, "double free" if kind == "free" else "use after free"))
        reasons.append("the free dominates the use and the freed value is the value used")
        return 1, PROVEN, reasons, why
    if kind in _DEREF and relation == "dominates" and not always and \
            via.endswith("(frees only when it succeeds)"):
        why = ("`%s` is %s here after being %s; the block is gone on the reallocation's "
               "success path and kept on its failure path, and no test on the result "
               "settles which path this is" % (freed, what, by))
        reasons.append("a reallocation frees only when it succeeds; the result is not tested")
        return None, SOME_PATH, reasons, why
    if kind in _DEREF and relation == "dominates" and not always:
        why = ("`%s` is %s here after being %s; whether that path freed it is decided "
               "inside the callee" % (freed, what, by))
        reasons.append("a callee frees the argument on some of its paths")
        return None, IN_CALLEE, reasons, why
    if kind in _DEREF:
        merged = "" if ev.get("same_value", True) else \
            "; the value here is a merge of paths, one of which carries the freed block"
        why = ("`%s` is %s here, and a path from being %s reaches this point; on the "
               "other paths it was not freed, so the branch condition decides%s"
               % (freed, what, by, merged))
        reasons.append("the free reaches the use on some path, not on every path")
        return None, SOME_PATH, reasons, why
    why = ("`%s` is %s to a call or returned here after being %s; not dereferenced "
           "at this point, so what the receiver does with it decides"
           % (freed, "passed" if kind == "argument" else "returned", by))
    reasons.append("the freed value is passed on, not dereferenced here")
    return None, PASSED, reasons, why


def record_from_evidence(ev: Dict[str, Any], reachability: Optional[str] = None,
                         cwe: str = "CWE-416", root: Optional[str] = None) -> Dict[str, Any]:
    from .adapter import ESCALATE, REPORT, ROUTE_ARITH, ROUTE_JEV
    verdict, tier, reasons, why = decide(ev)
    test = is_test_path(ev.get("path") or "")
    code = None if verdict == 1 else "lifetime_undecided"
    refusal = [] if verdict == 1 else [R.reason(code, "free.relation", tier)]
    kind = {"free": "double free", "dangling": "dangling after free",
            "ownership": "borrowed pointer freed by a caller",
            "linked": "list member freed while linked"}.get(ev.get("use_kind"),
                                                                   "use after free")
    state = {
        "cwe": "CWE-415" if ev.get("use_kind") == "free" else "CWE-416",
        "extraction": {
            "model": {
                "operation": kind, "freed_expr": ev.get("freed_expr"),
                "free_line": ev.get("free_line"), "free_text": ev.get("free_text"),
                "via": ev.get("via") or None, "always": bool(ev.get("always", True)),
                "use_kind": ev.get("use_kind"), "relation": ev.get("relation"),
                "place": ev.get("place"), "sites": sites(ev),
            },
            "refusal": refusal, "notes": [], "sufficient": verdict == 1,
        },
        "bounds_checks_on_path": [],
    }
    score = _BASE[tier] * _REACH.get(reachability, _REACH[None]) * (0.5 if test else 1.0)
    if reachability == "input":
        reasons.append("untrusted input reaches this function")
    elif reachability == "harness":
        reasons.append("a declared entry point (the harness) reaches this function")
    elif reachability == "entry-point":
        reasons.append("a public entry point's data reaches this function")
    else:
        reasons.append("no flow source showed attacker data reaching it")
    if test:
        reasons.append("in test code")
    cands = []
    if reachability:
        cands.append({"line": ev.get("line"), "column": ev.get("col"), "reachability": reachability})
    return {
        "cwe": cwe,
        "path": ev.get("path"),
        "function": ev.get("function"),
        "function_line": ev.get("function_line"),
        "function_end_line": ev.get("function_end_line"),
        "line": ev.get("line"),
        "col": ev.get("col"),
        "sink_expr": "%s (%s, freed at line %s)" % (ev.get("use_text"), ev.get("use_kind"),
                                                   ev.get("free_line")),
        "operation": kind,
        "mechanism": kind,
        "position_match": "exact",
        "is_test_file": test,
        "parse_error": False,
        "arith_verdict": verdict,
        "route": ROUTE_ARITH if verdict is not None else ROUTE_JEV,
        "probability": None,
        # a refused pair is not undetermined: its tier says what was
        # established and what a reader decides, so it goes to the escalate
        # band as it is, with the case file, and layer 3 asks it nothing
        "verdict": REPORT if verdict == 1 else ESCALATE,
        "layer3_skipped": None if verdict == 1 else
                          "layer 3 asks no questions of the lifetime family; the tier is the reading",
        "why": why,
        "state": state,
        "function_source": function_source(root, ev.get("path"), ev.get("function_line"),
                                           ev.get("function_end_line")),
        "capacity_source": None,
        "refusal": [r.get("code") for r in refusal],
        "schema_valid": True,
        "schema_errors": [],
        "other_candidates": [],
        "candidate_ids": [],
        "layer2": "codeql-lifetime",
        "flow": {"source": "codeql", "provenance": None, "candidates": cands},
        "triage": round(min(1.0, score), 4),
        "triage_source": "evidence",
        "triage_tier_name": tier,
        "triage_reasons": reasons,
    }


def records_from_evidence(objs: List[Dict[str, Any]],
                          reachability: Optional[Dict[Tuple[str, int], str]] = None,
                          cwe: str = "CWE-416", root: Optional[str] = None) -> List[Dict[str, Any]]:
    reachability = reachability or {}
    return [record_from_evidence(ev, reachability.get((ev.get("path"), ev.get("line"))), cwe, root)
            for ev in objs]
