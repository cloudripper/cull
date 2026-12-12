"""`cull rerank`: a consumer's feedback re-orders a bug-candidate SARIF with
no CodeQL anywhere: confirmed leaves the list, refuted (with evidence) goes
to the end, inconclusive changes nothing, positions and confidence follow."""
import _testpacks  # noqa: F401  (the tests' pack configuration)
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(os.path.dirname(HERE), "src")
sys.path.insert(0, HERE)
sys.path.insert(0, SRC)

from cull import rerank as RR                           # noqa: E402
from test_null_integer import EVIDENCE                  # noqa: E402
from test_staged import _scan                           # noqa: E402


def _sarif():
    rc, text, _ = _scan(evidence=EVIDENCE, fmt="sarif-bug-candidates")
    return json.loads(text)


def _ids(doc):
    return [r["properties"]["cull/v1"]["candidate_id"] for r in doc["runs"][0]["results"]]


def _fb(cid, outcome, ts=1, kind="coverage", **kw):
    obj = {"schema": "cull-feedback/v1", "ts": ts, "candidate_id": cid, "outcome": outcome,
           "match": "strong", "stack_hash": "h-" + cid, "evidence": {"kind": kind}}
    obj.update(kw)
    return json.dumps(obj)


def test_confirmed_leaves_refuted_sinks_inconclusive_stays():
    doc = _sarif()
    ids = _ids(doc)
    assert len(ids) >= 4
    lines = [_fb(ids[0], "confirmed"), _fb(ids[1], "refuted"), _fb(ids[2], "inconclusive")]
    fb, skipped = RR.read_feedback(lines)
    out = RR.rerank(doc, fb)
    new = _ids(out)
    assert ids[0] not in new
    assert new[-1] == ids[1] and new[0] == ids[2]
    res = out["runs"][0]["results"]
    assert [r["properties"]["cull/v1"]["position"] for r in res] == list(range(1, len(res) + 1))
    assert res[-1]["properties"]["cull/v1"]["confidence"] == "low"
    assert res[-1]["properties"]["cull/v1"]["feedback"]["outcome"] == "refuted"
    meta = out["runs"][0]["properties"]["cull/v1:feedback"]
    assert meta["confirmed"][0]["candidate_id"] == ids[0]
    assert meta["applied"]["confirmed"] == 1 and meta["applied"]["refuted"] == 1
    assert _ids(doc) == ids, "the input document is not modified"


def test_refuted_needs_evidence_and_the_latest_line_wins():
    doc = _sarif()
    ids = _ids(doc)
    fb, skipped = RR.read_feedback([_fb(ids[0], "refuted", kind=None), "not json",
                                    _fb(ids[1], "refuted", ts=1), _fb(ids[1], "inconclusive", ts=2)])
    assert skipped["refuted_without_evidence"] == 1 and skipped["malformed"] == 1
    assert ids[0] not in fb and fb[ids[1]]["outcome"] == "inconclusive"
    assert _ids(RR.rerank(doc, fb)) == ids


def test_rerank_runs_without_codeql():
    doc = _sarif()
    ids = _ids(doc)
    tmp = tempfile.mkdtemp()
    sarif, feedback, out = (os.path.join(tmp, n) for n in ("in.sarif", "fb.jsonl", "out.sarif"))
    json.dump(doc, open(sarif, "w"))
    open(feedback, "w").write(_fb(ids[0], "confirmed") + "\n" + _fb("0" * 16, "refuted") + "\n")
    env = dict(os.environ, PYTHONPATH=SRC, CULL_CODEQL_HOME=os.path.join(tmp, "none"), PATH="/usr/bin:/bin")
    rc = subprocess.run([sys.executable, "-m", "cull", "rerank", sarif, "--feedback", feedback,
                         "-o", out], env=env).returncode
    assert rc == 0
    got = json.load(open(out))
    assert ids[0] not in _ids(got)
    assert got["runs"][0]["properties"]["cull/v1:feedback"]["applied"]["unmatched"] == 1
    assert got["runs"][0]["properties"]["cull/v1:feedback"]["sha256"]


# ------------------------------------------------------------------ --diff

def _view(doc):
    """What a delta scan decides per result, in order."""
    return [(r["properties"]["cull/v1"]["candidate_id"], r["properties"]["cull/v1"]["position"],
             r["properties"]["cull/v1"]["confidence"], r.get("rank"),
             r["properties"]["triageRank"], r["properties"]["diffProximity"],
             r["properties"]["evidence"]["diff_proximity"])
            for r in doc["runs"][0]["results"]]


def _patch(text):
    path = os.path.join(tempfile.mkdtemp(), "d.patch")
    open(path, "w").write(text)
    return path


IN_PARSE = "--- a/a.c\n+++ b/a.c\n@@ -3,1 +3,1 @@\n-x\n+y\n"
ELSEWHERE = "--- a/c.c\n+++ b/c.c\n@@ -1,1 +1,1 @@\n-x\n+y\n"


def test_rerank_diff_gives_what_a_delta_scan_gives():
    """The same bands, order, positions, confidence and ranks as `cull scan
    --diff` on the database, from the SARIF of a scan without one; and a
    SARIF already banded for one diff re-bands for another."""
    full = _sarif()
    for text in (IN_PARSE, ELSEWHERE):
        rc, scanned, _ = _scan(evidence=EVIDENCE, fmt="sarif-bug-candidates",
                               extra=["--diff", _patch(text)])
        scanned = json.loads(scanned)
        got = RR.rediff(full, text, "sha")
        assert _view(got) == _view(scanned)
        assert _view(RR.rediff(scanned, IN_PARSE, "sha")) == _view(RR.rediff(full, IN_PARSE, "sha"))
    assert [v[5] for v in _view(got)] != [v[5] for v in _view(RR.rediff(full, IN_PARSE, "sha"))]
    assert sorted(_ids(got)) == sorted(_ids(full)), "candidate_id is never touched"
    run = got["runs"][0]["properties"]
    assert run["cull/v1:provenance"]["diff_sha256"] == "sha"
    assert run["cull/v1:diff"]["call_graph"] == "scan" and run["cull/v1:diff"]["diff_flow"] is None
    assert full["runs"][0]["properties"]["cull/v1:provenance"]["diff_sha256"] is None


def test_near_change_walks_the_scans_call_graph_and_old_sarifs_fall_back():
    full = _sarif()
    graph = full["runs"][0]["properties"]["cull/v1:call_graph"]
    names = [f.split("\t")[0] for f in graph["functions"]]
    # parse calls g: a change in parse puts g's results one call away
    graph["calls"][names.index("parse")] = str(names.index("g"))
    got = RR.rediff(full, IN_PARSE, None)
    fn = {r["properties"]["evidence"]["location"]["function"]: r["properties"]["diffProximity"]
          for r in got["runs"][0]["results"]}
    assert fn["g"] == {"label": "near-change", "hops": 1}
    assert fn["parse"]["label"] in ("in-diff", "changed-function")
    # a SARIF from before triageScore and the call graph: the band comes off
    # rank, and the edges come from the call chains
    old = RR.rediff(_sarif(), IN_PARSE, None)
    for r in old["runs"][0]["results"]:
        r["properties"].pop("triageScore", None)
    old["runs"][0]["properties"].pop("cull/v1:call_graph")
    again = RR.rediff(old, ELSEWHERE, None)
    assert again["runs"][0]["properties"]["cull/v1:diff"]["call_graph"] == "call-chains"
    assert _ids(again) == _ids(RR.rediff(_sarif(), ELSEWHERE, None))


def test_rerank_diff_and_feedback_from_the_command_line():
    doc = _sarif()
    tmp = tempfile.mkdtemp()
    sarif, fb, out = (os.path.join(tmp, n) for n in ("in.sarif", "fb.jsonl", "out.sarif"))
    json.dump(doc, open(sarif, "w"))
    banded = RR.rediff(doc, ELSEWHERE, None)
    first = _ids(banded)[0]
    open(fb, "w").write(_fb(first, "confirmed") + "\n")
    env = dict(os.environ, PYTHONPATH=SRC, PATH="/usr/bin:/bin")
    rc = subprocess.run([sys.executable, "-m", "cull", "rerank", sarif, "--diff",
                         _patch(ELSEWHERE), "--feedback", fb, "-o", out], env=env).returncode
    assert rc == 0
    got = json.load(open(out))
    assert _ids(got) == _ids(banded)[1:]
    props = got["runs"][0]["properties"]
    assert props["cull/v1:provenance"]["diff_sha256"] and props["cull/v1:feedback"]["sha256"]
    rc = subprocess.run([sys.executable, "-m", "cull", "rerank", sarif], env=env,
                        stderr=subprocess.DEVNULL).returncode
    assert rc == 2
