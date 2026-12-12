"""Layer 5, end to end, without a network: a fake backend stands in for the
model. Run: python3 tests/test_escalation.py   (also a pytest module)

What is pinned: the escalate band is prepared, prioritised (triage tier first),
sent within a budget of cases or tokens, and every record comes back saying
what happened to it -- a determination under bands the output calls
provisional, "cannot tell" with the error when the call failed, or why it was
not sent. The report and the case file show the same thing.
"""
import _testpacks  # noqa: F401  (the tests' pack configuration)
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "src"))

from cull import casefile, escalate                                    # noqa: E402
from cull.consolidate import mark_tier                                 # noqa: E402
from cull.report import render_json, render_text                       # noqa: E402
from test_triage_surface import _rec                                   # noqa: E402


class FakeBackend:
    name = "fake"

    def __init__(self, script):
        self.script = script          # line -> (p_oob, p_settled) or Exception
        self.seen = []

    def determine(self, document):
        line = int(document.split(":")[1].split(",")[0])   # "f.c:11, column 1"
        self.seen.append(line)
        got = self.script[line]
        if isinstance(got, Exception):
            raise got
        return {"answers": {"out_of_bounds": {"probability": got[0]},
                            "settled": {"probability": got[1]}}, "model": "fake-1"}


def test_the_bands_are_read_only_when_the_model_says_the_file_settles_it():
    rd = escalate.read_determination
    assert rd({"out_of_bounds": {"probability": 0.95}, "settled": {"probability": 0.95}}) == escalate.OUT_OF_BOUNDS
    assert rd({"out_of_bounds": {"probability": 0.05}, "settled": {"probability": 0.95}}) == escalate.IN_BOUNDS
    assert rd({"out_of_bounds": {"probability": 0.95}, "settled": {"probability": 0.5}}) == escalate.CANNOT_TELL
    assert rd({"out_of_bounds": {"probability": 0.5}, "settled": {"probability": 0.95}}) == escalate.CANNOT_TELL
    assert rd(None) == escalate.CANNOT_TELL


def test_the_band_is_sent_tier_first_within_the_budget_and_everything_says_what_happened():
    recs = [_rec(i, triage=t) for i, t in enumerate((0.2, 0.9, 0.5, 0.1, 0.7, 0.3, 0.8, 0.4, 0.6, 0.05))]
    mark_tier(recs)
    nosrc = _rec(50, triage=0.95)
    nosrc.pop("function_source")
    recs.append(nosrc)
    be = FakeBackend({11: (0.95, 0.95), 16: (0.02, 0.97), 14: RuntimeError("boom"), 18: (0.5, 0.99)})
    stats = escalate.escalate(recs, be, budget_cases=4)
    assert be.seen == [11, 16, 14, 18]                    # 0.9, 0.8, 0.7, 0.6: tier first, then rank
    assert stats["sent"] == 4 and stats["not_sent_budget"] == 6 and stats["refused"] == 1
    assert stats["failed"] == 1
    assert stats["determinations"] == {escalate.OUT_OF_BOUNDS: 1, escalate.IN_BOUNDS: 1,
                                       escalate.CANNOT_TELL: 2}
    by = {r["line"]: r["escalation"] for r in recs}
    assert by[11]["determination"] == escalate.OUT_OF_BOUNDS and by[11]["model"] == "fake-1"
    assert by[14]["determination"] == escalate.CANNOT_TELL and "boom" in by[14]["error"]
    assert by[12]["not_sent"] == "outside the budget"
    assert "function_source" in by[60]["not_sent"]
    assert by[11]["bands"] == escalate.PROVISIONAL_BANDS


def test_a_token_budget_cuts_the_same_order():
    recs = [_rec(i, triage=t) for i, t in enumerate((0.2, 0.9, 0.5))]
    mark_tier(recs)
    one = escalate.Case(recs[1], recs[1]["function_source"]).estimated_tokens
    be = FakeBackend({11: (0.95, 0.95), 12: (0.95, 0.95), 10: (0.95, 0.95)})
    stats = escalate.escalate(recs, be, budget_tokens=one)
    assert be.seen == [11] and stats["sent"] == 1 and stats["not_sent_budget"] == 2


def test_the_report_and_the_case_file_show_the_determination():
    recs = [_rec(1, triage=0.9), _rec(2, triage=0.1)]
    mark_tier(recs)
    be = FakeBackend({11: (0.95, 0.95)})
    stats = escalate.escalate(recs, be, budget_cases=1)
    meta = {"version": "x", "cwe": "CWE-787", "root": "/r", "files": 1, "units": 2,
            "candidates": 2, "arith": 0, "arith_report": 0, "arith_fits": 0, "refused": 2,
            "layer3": "jev", "floor": False, "errors": [],
            "verdict_counts": {"REPORT": 0, "WITHHELD": 0, "ESCALATE": 2, "UNDETERMINED": 0, "DROP": 0},
            "escalation": stats}
    text = render_text(recs, meta)
    assert "escalation: out of bounds  (P(out of bounds)=0.95, P(settled)=0.95, fake-1; provisional bands)" in text
    assert "escalation: not sent (outside the budget)" in text
    assert "escalated to layer 5: 1 sent to fake" in text
    doc = json.loads(render_json(recs, meta))
    assert doc["escalation"]["sent"] == 1
    assert doc["findings"][0]["escalation"]["determination"] == "out of bounds"
    md = casefile.render(recs[0], recs[0]["function_source"])
    assert "## Escalation: out of bounds" in md and "PROVISIONAL" in md
    md2 = casefile.render(recs[1], recs[1]["function_source"])
    assert "## Escalation: not sent" in md2 and "outside the budget" in md2


def test_the_jev_backend_degrades_to_a_stated_reason_without_a_key():
    be = escalate.JevBackend()
    why = be.availability()
    assert why is None or "TYPESAFE_API_KEY" in why or "typesafe-sdk" in why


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
