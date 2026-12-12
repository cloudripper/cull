"""The provenance gate: when a verdict is calibrated, and what happens when it is not.
Run: python3 tests/test_registry.py   (also a pytest module)

Every band in this project was fitted on
Juliet, to states from the tree-sitter walker and the C extractor, answered by
`jev-1.13.0`. Applying those numbers to evidence from a different pipeline is a
claim about a distribution nobody has observed, and section 5 lists four figures
this project stated without hedging and then retracted.
"""
import _testpacks  # noqa: F401  (the tests' pack configuration)
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "src"))

import cull.report as R                                              # noqa: E402
from cull.judge import WITHHELD, _walker_provenance                  # noqa: E402
from cull.registry import calibration_id, describe                   # noqa: E402

WALKER = _walker_provenance()


def test_the_measured_pipeline_is_calibrated():
    assert calibration_id(WALKER, None, "jev-1.13.0") == "juliet-v3"
    # A point release of the same judge is the same calibration target.
    assert calibration_id(WALKER, None, "jev-1.13.0-20260101") == "juliet-v3"


def test_a_different_flow_source_is_not():
    prov = dict(WALKER, flow_source="codeql")
    assert calibration_id(prov, None, "jev-1.13.0") is None
    assert "codeql" in describe(prov, None, "jev-1.13.0")


def test_a_capacity_from_another_frame_is_not():
    """Disqualifying on its own, even when the walker found the sink. A capacity
    established by a taint engine over paths it happened to find is not the field
    juliet-v3 was fitted against."""
    assert calibration_id(WALKER, "codeql", "jev-1.13.0") is None
    assert "capacity from codeql" in describe(WALKER, "codeql", "jev-1.13.0")


def test_a_different_judge_model_is_not():
    assert calibration_id(WALKER, None, "jev-1.14.0") is None
    assert calibration_id(WALKER, None, "some-other-model") is None
    assert calibration_id(WALKER, None, "") is None


def test_a_changed_schema_version_is_not():
    assert calibration_id(dict(WALKER, schema_version="CWE-787 2.0.0"),
                          None, "jev-1.13.0") is None


def test_an_unknown_model_does_not_block_a_pre_flight_check():
    """A scan that has not reached layer 3 yet passes None and gets the
    calibration that WOULD apply; `Judge` re-checks with the model it got."""
    assert calibration_id(WALKER, None, None) == "juliet-v3"


def test_rubbish_provenance_is_uncalibrated_not_a_crash():
    for bad in (None, [], "tree-sitter", 7):
        assert calibration_id(bad, None, "jev-1.13.0") is None


def test_min_confidence_can_never_hide_a_withheld_finding():
    """Filtering on the probability would use the very band cull just declined to
    apply, turning "nobody has judged this" into a clean bill of health."""
    recs = [{"verdict": WITHHELD, "probability": 0.01, "arith_verdict": None},
            {"verdict": "DROP", "probability": 0.01, "arith_verdict": None}]
    kept, suppressed = R.filter_findings(recs, 0.2)
    assert [r["verdict"] for r in kept] == [WITHHELD]
    assert suppressed == 1


def test_withheld_ranks_with_what_must_be_looked_at():
    """A verdict cull declined to compose is closer to "look at this" than to
    "this is fine", so it must not sort below DROP."""
    assert R.ORDER[WITHHELD] < R.ORDER["DROP"]
    assert R.ORDER[WITHHELD] < R.ORDER["UNDETERMINED"]
    assert R.ORDER["REPORT"] < R.ORDER[WITHHELD]


def test_withheld_appears_in_the_summary():
    counts = R.summary([{"verdict": WITHHELD}])
    assert counts[WITHHELD] == 1


def _tests():
    return [(k, v) for k, v in sorted(globals().items())
            if k.startswith("test_") and callable(v)]


if __name__ == "__main__":
    failed = 0
    for name, fn in _tests():
        try:
            fn()
            print("ok   %s" % name)
        except AssertionError as exc:
            failed += 1
            print("FAIL %s\n     %s" % (name, exc))
    print("\n%d test(s), %d failed" % (len(_tests()), failed))
    raise SystemExit(1 if failed else 0)
