"""`cull check`: the bug-candidate contract as one command and one function,
so a consumer imports it instead of re-implementing it."""
import _testpacks  # noqa: F401  (the tests' pack configuration)
import copy
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(os.path.dirname(HERE), "src")
sys.path.insert(0, HERE)
sys.path.insert(0, SRC)

from cull import check as C                             # noqa: E402
from cull import rerank as RR                           # noqa: E402
from test_null_integer import EVIDENCE                  # noqa: E402
from test_staged import _scan                           # noqa: E402

_DOC = []


def _sarif():
    if not _DOC:
        _DOC.append(json.loads(_scan(evidence=EVIDENCE, fmt="sarif-bug-candidates")[1]))
    return copy.deepcopy(_DOC[0])


def test_what_cull_writes_and_what_rerank_writes_keep_the_contract():
    doc = _sarif()
    assert C.check(doc) == []
    ids = [r["properties"]["cull/v1"]["candidate_id"] for r in doc["runs"][0]["results"]]
    fb, _ = RR.read_feedback([json.dumps({"schema": "cull-feedback/v1", "ts": 1,
                                          "candidate_id": ids[0], "outcome": "confirmed"})])
    assert C.check(RR.rerank(RR.rediff(doc, "--- a/a.c\n+++ b/a.c\n@@ -3 +3 @@\n-x\n+y\n",
                                       None), fb)) == []


def test_each_break_is_named():
    doc = _sarif()
    res = doc["runs"][0]["results"]
    del res[0]["properties"]["cull/v1"]["input_hints"]
    res[1]["properties"]["cull/v1"]["position"] = 7
    res[1]["properties"]["cull/v1"]["confidence"] = "certain"
    res[2]["properties"]["evidence"]["candidate_id"] = "0" * 16
    del res[3]["properties"]["evidence"]["guards"]
    res[4]["properties"]["evidence"]["location"]["line"] += 1
    del doc["runs"][0]["properties"]["cull/v1:provenance"]["degraded"]
    got = C.check(doc)
    want = ["results[0].properties.cull/v1.input_hints: missing",
            "results[1].properties.cull/v1.position: 7, want 2",
            "results[1].properties.cull/v1.confidence: 'certain'",
            "results[2]: candidate_id differs",
            "results[3].properties.evidence.guards",
            "results[4].properties.evidence.candidate_id",      # the formula no longer agrees
            "cull/v1:provenance.degraded: not a boolean"]
    for w in want:
        assert any(w in p for p in got), (w, got)
    other = _sarif()
    other["runs"][0]["tool"]["driver"]["name"] = "CodeQL"
    assert C.check(other) == ["runs[0].tool.driver.name: not cull"]
    assert C.check({"version": "2.0.0"}) == ["sarif: version"]


def test_the_formula_is_the_frozen_one():
    ev = {"family": "CWE-787", "alert": None,
          "location": {"path": "src/chunk.c", "line": 88, "function": "copy_chunk"}}
    assert C.expected_candidate_id(ev) == "d6145ac3250782fb"


def test_exit_codes_and_json():
    tmp = tempfile.mkdtemp()
    good, bad, junk = (os.path.join(tmp, n) for n in ("good.sarif", "bad.sarif", "junk"))
    doc = _sarif()
    json.dump(doc, open(good, "w"))
    doc["runs"][0]["results"][0]["properties"]["cull/v1"]["position"] = 0
    json.dump(doc, open(bad, "w"))
    open(junk, "w").write("{not json")
    env = dict(os.environ, PYTHONPATH=SRC)

    def run(*args):
        p = subprocess.run([sys.executable, "-m", "cull", "check"] + list(args), env=env,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        return p.returncode, p.stdout
    rc, out = run(good)
    assert rc == 0 and out.startswith("ok:")
    rc, out = run(bad)
    assert rc == 1 and "position: 0, want 1" in out
    rc, out = run(bad, "--json")
    got = json.loads(out)
    assert rc == 1 and got["schema"] == "cull-check/v1" and not got["valid"] and got["problems"]
    assert run(junk)[0] == 2
