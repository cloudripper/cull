"""The ranked list, where the verdict cannot place a write.
Run: python3 tests/test_triage_surface.py   (also a pytest module)

On real code the composed verdict is close to a
constant, while `compose_triage` ranks the writes CVE
fixes touched about twice as far up the list as chance. So every judged record
carries a triage score, the top tenth is the tier a reader looks at first, the
consolidated case files are ordered by it inside a verdict band, the case file
says what the number is and is not, and escalation spends its budget there
first. These tests pin that surface without a network call.
"""
import _testpacks  # noqa: F401  (the tests' pack configuration)
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "src"))

from cull import casefile, escalate                                    # noqa: E402
from cull.compose import compose_triage                                # noqa: E402
from cull.consolidate import consolidate, mark_tier, rank, group      # noqa: E402
from cull.report import render_json, render_text                       # noqa: E402
import json                                                            # noqa: E402


def _rec(i, triage=None, verdict="ESCALATE", prob=0.5, answers=None):
    state = {"extraction": {"sufficient": False, "confidence": "low", "missing": [],
                            "refusal": [], "notes": "", "model": {"dest_object": "b%d" % i}},
             "sink": {"expr": "b[i] = 0;", "operation": "indexed store"},
             "bounds_checks_on_path": [], "flow_path": [], "suspected_cwe": "CWE-787",
             "language": "c", "source": {"expr": None, "origin": None}}
    r = {"path": "f.c", "line": 10 + i, "col": 1, "function": "g%d" % i, "function_line": 1,
         "sink_expr": "b[i] = 0;", "operation": "indexed store", "mechanism": "indexed store",
         "verdict": verdict, "route": "jev", "probability": prob, "composed_p": prob,
         "arith_verdict": None, "why": "why", "is_test_file": False, "parse_error": False,
         "position_match": None, "state": state, "function_source": "void g(){}",
         "answers": answers}
    if triage is not None:
        r["triage"] = triage
    return r


def test_the_triage_composition_is_influence_times_reach_times_constraint():
    assert abs(compose_triage({"attacker_influences_write": 0.8, "write_reachable": 0.5,
                               "extent_constrained_by_check": 0.5}) - 0.2) < 1e-9
    # without the constraint question the term is neutral, never the pinned one
    assert abs(compose_triage({"attacker_influences_write": 0.8, "write_reachable": 0.5,
                               "bounds_check_adequate": 0.07}) - 0.4) < 1e-9


def test_the_tier_is_the_top_tenth_by_rank_and_unscored_records_are_outside_it():
    recs = [_rec(i, triage=i / 20.0) for i in range(20)] + [_rec(99), _rec(98, verdict="REPORT")]
    n = mark_tier(recs)
    assert n == 2
    ranked = sorted((r for r in recs if r.get("triage_rank")), key=lambda r: r["triage_rank"])
    assert [r["line"] for r in ranked[:2]] == [29, 28]
    assert all(r["triage_tier"] for r in ranked[:2]) and not any(r["triage_tier"] for r in ranked[2:])
    assert recs[-1]["triage_rank"] is None and recs[-1]["triage_tier"] is False


def test_the_ranked_case_files_order_by_triage_inside_a_verdict_band():
    low, high, report = _rec(1, triage=0.1, prob=0.9), _rec(2, triage=0.9, prob=0.1), \
        _rec(3, verdict="REPORT", prob=0.99)
    groups, stats = consolidate([low, high, report])
    order = [g["records"][0]["line"] for g in groups]
    assert order == [13, 12, 11]                # REPORT first, then by triage, not by P
    assert stats["triage_ranked"] == 2 and stats["triage_tier"] == 1


def test_the_case_file_says_what_the_score_is_and_is_not():
    r = _rec(1, triage=0.42)
    mark_tier([r])
    doc = casefile.render(r, r["function_source"])
    assert "## Triage: rank 1, in the tier to read first" in doc
    assert "a probability that this write is out of bounds" in doc and "0.4200" in doc
    plain = casefile.render(_rec(2), "void g(){}")
    assert "## Triage" not in plain


def test_escalation_spends_its_budget_on_the_tier_first():
    recs = [_rec(i, triage=t) for i, t in enumerate((0.2, 0.9, 0.5, 0.1, 0.7, 0.3, 0.8, 0.4, 0.6, 0.05))]
    mark_tier(recs)
    ready, refused = escalate.prepare(recs)
    assert not refused
    assert ready[0].record["triage"] == 0.9 and ready[0].record["triage_tier"]
    assert [c.record["triage"] for c in ready[:3]] == [0.9, 0.8, 0.7]
    text = escalate.summarise(ready, refused)
    assert "triage tier first       : 1 case(s)" in text


def test_the_text_and_json_reports_carry_the_rank():
    recs = [_rec(1, triage=0.3), _rec(2, triage=0.6)]
    mark_tier(recs)
    meta = {"version": "x", "cwe": "CWE-787", "root": "/r", "files": 1, "units": 2,
            "candidates": 2, "arith": 0, "arith_report": 0, "arith_fits": 0, "refused": 2,
            "layer3": "jev", "floor": False, "errors": [],
            "verdict_counts": {"REPORT": 0, "WITHHELD": 0, "ESCALATE": 2, "UNDETERMINED": 0, "DROP": 0},
            "consolidation": {"groups": 2, "grouped_records": 0, "duplicates_dropped": 0,
                              "triage_ranked": 2, "triage_tier": 1}}
    text = render_text(recs, meta)
    assert "triage=0.60 #1 TIER" in text and "triage=0.30 #2" in text
    assert "triage tier         : 1 of 2 judged finding(s)" in text
    doc = json.loads(render_json(recs, meta))
    got = {f["line"]: (f["triage"], f["triage_rank"], f["triage_tier"]) for f in doc["findings"]}
    assert got == {11: (0.3, 2, False), 12: (0.6, 1, True)}


def _tests():
    return sorted((n, f) for n, f in globals().items() if n.startswith("test_") and callable(f))


if __name__ == "__main__":
    failed = 0
    for name, fn in _tests():
        try:
            fn()
            print("ok   %s" % name)
        except AssertionError as exc:
            failed += 1
            print("FAIL %s\n     %s" % (name, exc))
        except Exception as exc:
            failed += 1
            print("ERROR %s\n     %s: %s" % (name, type(exc).__name__, exc))
    print("\n%d test(s), %d failed" % (len(_tests()), failed))
