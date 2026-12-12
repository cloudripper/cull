"""Evidence-based triage: a deterministic order over refused writes."""
import _testpacks  # noqa: F401  (the tests' pack configuration)
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from cull.triage_evidence import (ADVANCED, COUNT_ADVANCED, FITS, FIXED, FRAME, PROVEN,  # noqa: E402
                                  UNBOUNDED, UNRESOLVED, WRAP, score, score_records)


def rec(verdict=None, av=None, codes=(), model=None, reach=None, test=False):
    return {"verdict": verdict, "arith_verdict": av, "refusal": list(codes),
            "is_test_file": test,
            "state": {"extraction": {"model": model or {}}},
            "flow": {"candidates": [{"reachability": reach}] if reach else []}}


def test_tiers_order_as_the_evidence_says():
    proven = score(rec("REPORT", 1))
    wrap = score(rec(None, None, ["comparison_undecidable"],
                     {"cap_wrap_prone": True, "cap_constrained": False, "cap_bytes": "n + 1"}))
    unb = score(rec(None, None, ["comparison_undecidable"], {"cap_bytes": "n", "write_bytes": "m"}))
    frame = score(rec(None, None, ["capacity_unresolved"], {"base_kind": "parameter"}))
    adv = score(rec(None, None, ["capacity_unresolved"], {"base_kind": "advanced/local"}))
    fits = score(rec("DROP", 0))
    assert proven[1] == PROVEN and wrap[1] == WRAP and unb[1] == UNBOUNDED
    assert frame[1] == FRAME and adv[1] == ADVANCED and fits[1] == FITS
    assert proven[0] > wrap[0] > unb[0] > frame[0] > adv[0] > fits[0] == 0.0


def test_reachability_and_test_code_weigh_the_score():
    base = dict(codes=["comparison_undecidable"],
                model={"cap_wrap_prone": True, "cap_constrained": False, "cap_bytes": "n + 1"})
    none = score(rec(**base))
    entry = score(rec(reach="entry-point", **base))
    inp = score(rec(reach="input", **base))
    assert inp[0] > entry[0] > none[0]
    assert "untrusted input reaches this write" in inp[2]
    t = score(rec(test=True, reach="input", **base))
    assert t[0] == round(inp[0] * 0.5, 4) and "in test code" in t[2]


def test_a_guarded_wrap_is_not_wrap_prone_triage():
    # the fix's guard made cap_constrained True and the arithmetic decided DROP
    fixed = rec("DROP", 0, [], {"cap_wrap_prone": True, "cap_constrained": True})
    assert score(fixed)[1] == FITS


def test_score_records_fills_only_unjudged_records():
    a = rec(None, None, ["comparison_undecidable"], {"cap_wrap_prone": True})
    b = rec(None, None, ["comparison_undecidable"], {"cap_wrap_prone": True})
    b["triage"] = 0.123                          # a judged score stays
    n = score_records([a, b])
    assert n == 1
    assert a["triage_source"] == "evidence" and isinstance(a["triage"], float)
    assert b["triage"] == 0.123 and b.get("triage_source") is None
    assert a["triage_tier_name"] == WRAP and a["triage_reasons"]


def test_harness_reachability_walks_the_call_graph_and_ranks_below_value_reachability():
    from cull.extract.codeql_evidence import mark_harness_reach, reachable_functions
    edges = [("main", "parse"), ("parse", "decode"), ("decode", "write_row"), ("other", "decode"),
             ("LLVMFuzzerTestOneInput", "parse")]
    r = reachable_functions(edges, ["LLVMFuzzerTestOneInput"])
    assert r == {"LLVMFuzzerTestOneInput", "parse", "decode", "write_row"}
    assert "other" not in r and "main" not in r
    a = {"function": "write_row", "line": 3, "col": 1, "flow": {"candidates": []}}
    b = {"function": "other", "line": 9, "col": 1, "flow": {"candidates": []}}
    c = {"function": "decode", "line": 5, "col": 1, "flow": {"candidates": [{"reachability": "input"}]}}
    assert mark_harness_reach([a, b, c], r) == 1
    assert a["flow"]["candidates"][0]["reachability"] == "harness"
    assert b["flow"]["candidates"] == [] and c["flow"]["candidates"][0]["reachability"] == "input"
    base = dict(codes=["comparison_undecidable"],
                model={"cap_wrap_prone": True, "cap_constrained": False, "cap_bytes": "n + 1"})
    inp = score(rec(reach="input", **base))[0]
    harness = score(rec(reach="harness", **base))[0]
    entry = score(rec(reach="entry-point", **base))[0]
    # the harness label is about the function; input and entry-point about the write's values
    assert inp > entry > harness > score(rec(**base))[0]


def test_one_element_at_a_constant_offset_ranks_below_every_write_an_index_decides():
    # `client->width = w` through a parameter: nothing in the write picks where it lands
    member = score(rec(None, None, ["capacity_unresolved"],
                       {"operation": "field store", "base_kind": "parameter", "start_off": "359504",
                        "write_bytes": 4, "capacity_other_frame": True}))
    deref = score(rec(None, None, ["capacity_unresolved"],
                      {"operation": "pointer store", "base_kind": "parameter", "start_off": 0,
                       "write_bytes": 8}))
    # `buf[i] = x` into an object sized elsewhere, and a store through a moved pointer
    indexed = score(rec(None, None, ["capacity_unresolved"],
                        {"operation": "indexed store", "base_kind": "parameter", "start_off": "i",
                         "write_bytes": 1}))
    moved = score(rec(None, None, ["capacity_unresolved"],
                      {"operation": "pointer store", "base_kind": "advanced/local", "start_off": 0,
                       "write_bytes": 1}))
    unresolved = score(rec(None, None, ["offset_unresolved"], {"operation": "pointer store"}))
    assert member[1] == FIXED and deref[1] == FIXED
    assert indexed[1] == FRAME and moved[1] == ADVANCED and unresolved[1] == UNRESOLVED
    assert indexed[0] > moved[0] > unresolved[0] > member[0] > 0.0
    # a verdict is never touched: a fixed-offset store the arithmetic decided stays where it was
    assert score(rec("DROP", 0, [], {"operation": "field store", "start_off": 4,
                                       "write_bytes": 4}))[1] == FITS


def test_a_pointer_stepped_by_an_unchecked_callee_count_ranks_above_unbounded_and_advanced():
    """WriteEvidence's `count-advanced` base kind: the loop that moved the
    pointer is bounded by a count a call returned, compared only with
    constants. It outranks an unbounded extent and a plain advanced pointer,
    and stays below a wrap-prone allocation and any proof."""
    kind = {"base_kind": "advanced/count-advanced/parameter"}
    counted = score(rec(None, None, ["capacity_unresolved"], kind, reach="harness"))
    assert counted[1] == COUNT_ADVANCED
    assert any("count a call returned" in r for r in counted[2])
    # the same read with an undecidable comparison is still the count's tier
    assert score(rec(None, None, ["comparison_undecidable"], kind))[1] == COUNT_ADVANCED
    plain = score(rec(None, None, ["capacity_unresolved"], {"base_kind": "advanced/parameter"},
                      reach="harness"))
    unb = score(rec(None, None, ["comparison_undecidable"], {"cap_bytes": "n", "write_bytes": "m"},
                    reach="harness"))
    wrap = score(rec(None, None, ["comparison_undecidable"],
                     {"cap_wrap_prone": True, "cap_constrained": False, "cap_bytes": "n + 1"},
                     reach="harness"))
    assert plain[1] == ADVANCED and unb[1] == UNBOUNDED and wrap[1] == WRAP
    assert wrap[0] > counted[0] > unb[0] > plain[0]
    # a proof decides, whatever moved the pointer
    assert score(rec("DROP", 0, (), kind))[1] == FITS
    assert score(rec("REPORT", 1, (), kind))[1] == PROVEN
