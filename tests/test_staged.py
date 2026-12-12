"""Every analysis runs in stages, with or without a budget.

One `database analyze` of the whole pack used to fail the scan when any query
failed: on ImageMagick6 the flow-step queries passed CodeQL's 2 GiB result-set
limit and took the write evidence, the reachability and the call graph down
with them. Now a failed or stopped optional stage is dropped and said to be,
and only the evidence stage failing fails the scan."""
import _testpacks  # noqa: F401  (the tests' pack configuration)
import json
import os
import stat
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(os.path.dirname(HERE), "src")
sys.path.insert(0, HERE)

from test_budget import FAKE, FREE, TREE, WRITE  # noqa: E402


def _scan(fail="", slow="", extra=(), fmt="json", evidence=None):
    tmp = tempfile.mkdtemp()
    home = os.path.join(tmp, "cq")
    os.makedirs(home)
    exe = os.path.join(home, "codeql")
    with open(exe, "w") as fh:
        fh.write(FAKE)
    os.chmod(exe, os.stat(exe).st_mode | stat.S_IEXEC)
    tree = os.path.join(tmp, "src")
    os.makedirs(tree)
    for name, text in TREE.items():
        with open(os.path.join(tree, name), "w") as fh:
            fh.write(text)
    out = os.path.join(tmp, "out")
    argv = [sys.executable, "-m", "cull", "scan", "--codeql-db", os.path.join(tmp, "db"),
            "--build", "true", "--format", fmt, "--min-confidence", "0", "--quiet",
            "--out", out] + list(extra)
    env = dict(os.environ, PYTHONPATH=SRC, CULL_CODEQL_HOME=home, FAKE_FAIL=fail, FAKE_SLOW=slow,
               FAKE_EVIDENCE=json.dumps(evidence or {"write": [WRITE], "free": [FREE]}))
    t0 = time.monotonic()
    rc = subprocess.run(argv + [tree], env=env, check=False).returncode
    took = time.monotonic() - t0
    text = open(out).read() if os.path.exists(out) else ""
    return rc, text, took


def test_every_stage_lands_and_the_result_says_complete():
    rc, text, _ = _scan()
    doc = json.loads(text)
    stages = doc["analysis"]["stages"]
    assert [s["fate"] for s in stages] == ["landed"] * len(stages) and len(stages) == 9
    # writes and reads, the input hints, lifetime, then null dereference and
    # integer overflow: in the order they ran
    assert [s["stage"] for s in stages][-4:] == ["input-hints", "free-evidence",
                                                 "null-evidence", "integer-evidence"]
    assert not doc["analysis"]["degraded"] and doc["budget"] is None


def test_a_failed_optional_stage_is_dropped_and_the_scan_goes_on():
    rc, text, _ = _scan(fail="TaintedWriteSteps.ql")
    doc = json.loads(text)
    fates = {s["stage"]: s["fate"] for s in doc["analysis"]["stages"]}
    assert fates["flow-steps"] == "failed" and fates["write-evidence"] == "landed"
    assert doc["analysis"]["degraded"]
    # the evidence that landed is all there: the write and the free
    ops = {f["operation"] for f in doc["findings"]}
    assert "use after free" in ops and any(o.startswith("bulk") for o in ops)


def test_the_evidence_stage_failing_still_fails_the_scan():
    rc, text, _ = _scan(fail="WriteEvidence.ql")
    assert rc == 2


def test_a_stage_timeout_stops_a_slow_optional_stage_only():
    rc, text, took = _scan(slow="EntryPointReach.ql", extra=["--stage-timeout", "3"])
    doc = json.loads(text)
    fates = {s["stage"]: s["fate"] for s in doc["analysis"]["stages"]}
    assert fates["reachability"] == "timed-out" and fates["write-evidence"] == "landed"
    assert took < 60


def test_every_sarif_says_a_degraded_result_where_a_consumer_looks():
    rc, text, _ = _scan(fail="EntryWriteSteps.ql", fmt="sarif-bug-candidates")
    run = json.loads(text)["runs"][0]
    notes = run["invocations"][0]["toolExecutionNotifications"]
    assert "degraded result" in notes[0]["message"]["text"] and "flow-steps failed" in notes[0]["message"]["text"]
    assert run["properties"]["analysis"]["degraded"]


def test_without_flow_steps_leaves_the_stage_out_and_is_not_degraded():
    rc, text, _ = _scan(extra=["--without", "flow-steps"])
    doc = json.loads(text)
    fates = {s["stage"]: s["fate"] for s in doc["analysis"]["stages"]}
    assert fates["flow-steps"] == "left-out" and fates["write-evidence"] == "landed"
    assert not doc["analysis"]["degraded"]
    assert all(not f.get("flow_steps") for f in doc["findings"])


def test_optional_stages_are_capped_by_default():
    from cull.cli import _stage_timeout
    from cull.budget import DEFAULT_STAGE_TIMEOUT

    class A:
        stage_timeout = None
    assert _stage_timeout(A) == DEFAULT_STAGE_TIMEOUT
    A.stage_timeout = 0
    assert _stage_timeout(A) is None
    A.stage_timeout = 5
    assert _stage_timeout(A) == 5.0
    rc, text, _ = _scan()
    assert json.loads(text)["run_provenance"]["stage_timeout"] == DEFAULT_STAGE_TIMEOUT
