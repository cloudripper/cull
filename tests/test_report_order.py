"""The analyst's order: every report format lists proofs first, then every
finding a person must decide by triage rank whatever its verdict label, then
what was proven in bounds; SARIF carries the rank in its own `rank` field."""
import _testpacks  # noqa: F401  (the tests' pack configuration)
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "src"))

from cull.report import render_json, render_sarif, render_text, _sortkey  # noqa: E402


def _r(line, verdict, rank=None, triage=None):
    return {"path": "a.c", "line": line, "col": 1, "function": "f", "function_line": 1,
            "sink_expr": "x[%d] = 0" % line, "operation": "indexed store",
            "mechanism": "indexed store", "verdict": verdict, "route": "arith",
            "arith_verdict": 1 if verdict == "REPORT" else 0 if verdict == "DROP" else None,
            "probability": None, "why": "w", "is_test_file": False, "parse_error": False,
            "position_match": "exact", "state": {"extraction": {"model": {}}},
            "triage": triage, "triage_rank": rank, "triage_tier_name": "wrap-prone" if rank else None}


RECS = [_r(10, "DROP"), _r(20, "UNDETERMINED", rank=2, triage=0.5),
        _r(30, "ESCALATE", rank=3, triage=0.4), _r(40, "REPORT"),
        _r(50, "UNDETERMINED", rank=1, triage=0.8)]
META = {"version": "t", "cwe": "memory", "root": "/r", "root_uri": "file:///r/",
        "layer3": "x", "floor": True, "files": 1, "units": 1, "candidates": 5, "arith": 2,
        "arith_report": 1, "arith_fits": 1, "refused": 3,
        "verdict_counts": {"REPORT": 1, "WITHHELD": 0, "ESCALATE": 1, "UNDETERMINED": 2, "DROP": 1}}


def test_the_order_is_proofs_then_rank_then_drops():
    got = [r["line"] for r in sorted(RECS, key=_sortkey)]
    assert got == [40, 50, 20, 30, 10]


def test_json_findings_follow_the_order():
    doc = json.loads(render_json(RECS, META))
    assert [f["line"] for f in doc["findings"]] == [40, 50, 20, 30, 10]


def test_text_is_one_numbered_list_in_the_order():
    text = render_text(RECS, META)
    rows = [l for l in text.splitlines() if l[:6].strip().rstrip(".").isdigit()]
    assert [int(l.split(":")[1]) for l in rows] == [40, 50, 20, 30, 10]
    assert rows[0].lstrip().startswith("1.")


def test_sarif_carries_the_rank():
    doc = json.loads(render_sarif(RECS, META))
    res = doc["runs"][0]["results"]
    assert [r["locations"][0]["physicalLocation"]["region"]["startLine"] for r in res] == [40, 50, 20, 30, 10]
    assert res[0]["rank"] == 100.0 and res[1]["rank"] == 80.0
    assert res[1]["properties"]["triageRank"] == 1
