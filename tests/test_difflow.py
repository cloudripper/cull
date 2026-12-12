"""Flow from the diff's changed lines (`cull.difflow`, `DiffFlow.ql`)."""
import _testpacks  # noqa: F401  (the tests' pack configuration)
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "src"))

from cull import difflow as DF                       # noqa: E402
from cull.flowsources.sarif import unescape_message  # noqa: E402
from test_staged import _scan                        # noqa: E402


def test_the_changed_lines_become_a_predicate():
    text = DF.qll({"src/a.c": {12, 3}, "b.c": set(), 'we"ird.c': {1}})
    assert 'path = "src/a.c" and line in [3, 12]' in text
    assert 'we\\"ird.c' in text and '"b.c"' not in text
    assert "none()" in DF.qll({})


def test_the_temporary_pack_holds_the_lines_and_the_query():
    query, tmp = DF.prepare({"src/a.c": {7}})
    try:
        assert os.path.basename(query) == "DiffFlow.ql" and os.path.exists(query)
        got = open(os.path.join(os.path.dirname(query), "ChangedLines.qll")).read()
        assert 'line in [7]' in got
    finally:
        import shutil
        shutil.rmtree(tmp)


def test_the_sites_are_read_back():
    doc = {"runs": [{"results": [
        {"ruleId": "cull/cpp/cwe-787/diff-flow",
         "message": {"text": '{{"role": "diff-flow", "path": "a.c", "line": 5}}'}},
        {"ruleId": "cull/cpp/cwe-787/call-edge", "message": {"text": "{{}}"}}]}]}
    assert DF.sites(doc, unescape_message) == {("a.c", 5)}


def test_a_delta_scan_ranks_the_write_a_changed_line_reaches(tmp_path):
    diff = tmp_path / "d.patch"
    diff.write_text("--- a/b.c\n+++ b/b.c\n@@ -3,1 +3,1 @@\n-x\n+y\n")
    rc, text, _ = _scan(extra=["--diff", str(diff)])
    doc = json.loads(text)
    write = [f for f in doc["findings"] if f["operation"].startswith("bulk")][0]
    assert write["diff_proximity"]["label"] == "diff-flow"
    fates = {s["stage"]: s["fate"] for s in doc["analysis"]["stages"]}
    assert fates["diff-flow"] == "landed"
