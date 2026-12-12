"""`--dropped-out` (the audit trail of what cull ruled out) and
`--exit-zero` (a finished scan with REPORTs is not a failed step)."""
import _testpacks  # noqa: F401  (the tests' pack configuration)
import json
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "src"))

from test_budget import FREE, WRITE                     # noqa: E402
from test_staged import _scan                           # noqa: E402

FITS = dict(WRITE, sink_text="memcpy(buf, src, 10)", length_expr="10", line=4, col=5)
EV = {"write": [WRITE, FITS], "free": [FREE]}


def _lines(path):
    return [json.loads(l) for l in open(path)]


def test_the_left_out_records_are_written_with_why():
    out = os.path.join(tempfile.mkdtemp(), "dropped.jsonl")
    rc, text, _ = _scan(evidence=EV, fmt="sarif-bug-candidates", extra=["--dropped-out", out])
    run = json.loads(text)["runs"][0]
    rows = _lines(out)
    fits = [o for o in rows if o["reason"] == "proven-fits"]
    assert len(fits) == run["properties"]["provenFitsOmitted"] >= 1
    assert fits[0]["line"] == 4 and fits[0]["verdict"] == "DROP" and fits[0]["why"]
    assert all(o["schema"] == "cull-dropped/v1" and len(o["candidate_id"]) == 16 for o in rows)
    shown = {r["properties"]["cull/v1"]["candidate_id"] for r in run["results"]}
    assert not shown & {o["candidate_id"] for o in rows}, "a record is shown or dropped, not both"
    meta = run["properties"]["cull/v1:dropped"]
    assert meta["records"] == len(rows) and meta["by_reason"]["proven-fits"] == len(fits)
    # in the JSON the proof is shown, so it is not left out
    rc, text, _ = _scan(evidence=EV, fmt="json", extra=["--dropped-out", out])
    assert not [o for o in _lines(out) if o["reason"] == "proven-fits"]
    assert json.loads(text)["dropped_out"]["path"] == out


def test_without_the_option_the_sarif_says_none():
    rc, text, _ = _scan(evidence=EV, fmt="sarif-bug-candidates")
    assert json.loads(text)["runs"][0]["properties"]["cull/v1:dropped"] is None


def test_exit_zero_keeps_a_report_from_failing_the_step():
    rc, text, _ = _scan(evidence=EV, fmt="sarif-bug-candidates")
    assert rc == 1 and '"level": "error"' in text           # a REPORT, like a linter
    rc, text, _ = _scan(evidence=EV, fmt="sarif-bug-candidates", extra=["--exit-zero"])
    assert rc == 0 and '"level": "error"' in text
