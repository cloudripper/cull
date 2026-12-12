"""The shipped decision bands keep their shape.
Run: python3 tests/test_thresholds.py   (also a pytest module)

`cull.judge.thresholds.PER_SHAPE` is a table of fitted numbers; these tests
check the invariants every band must keep, and the fallback for a shape the
table does not name.
"""
import _testpacks  # noqa: F401  (the tests' pack configuration)
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "src"))

from cull.judge import thresholds as T                                 # noqa: E402



def test_every_band_keeps_an_escalate_gap():
    """drop_below < report_at, always. Collapsing them onto one point would not
    be a threshold change, it would abolish the escalation tier for that shape."""
    for shape, (drop, report) in T.PER_SHAPE.items():
        assert drop < report, "%s has an empty ESCALATE band" % shape


def test_an_unknown_shape_falls_back_to_the_global_bands():
    """A shape that never cleared its own noise floor has no evidence for a line
    of its own, and inventing one would be a claim with nothing behind it."""
    assert T.bands({"sink": {"operation": "something cull has never seen"}}) == \
        (T.GLOBAL_DROP_BELOW, T.GLOBAL_REPORT_AT)
    assert T.bands({}) == (T.GLOBAL_DROP_BELOW, T.GLOBAL_REPORT_AT)
    assert T.bands(None) == (T.GLOBAL_DROP_BELOW, T.GLOBAL_REPORT_AT)


def test_a_fitted_shape_gets_its_own_band():
    drop, report = T.bands({"sink": {"operation": "bulk byte copy"}})
    assert (drop, report) != (T.GLOBAL_DROP_BELOW, T.GLOBAL_REPORT_AT)
    assert 0.0 < drop < report < 1.0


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
