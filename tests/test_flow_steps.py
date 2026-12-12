"""Flow steps preserved: the source-to-operand paths behind the
`input` and `entry-point` labels reach the record, the evidence record and
the bug-candidate SARIF as `codeFlows`. The fixture is real CodeQL 2.25.6
output (`tests/fixtures/flowsteps/README.md`)."""
import _testpacks  # noqa: F401  (the tests' pack configuration)
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(os.path.dirname(HERE), "src")
sys.path.insert(0, SRC)

from cull import evidence_record as EV                                   # noqa: E402
from cull.extract.codeql_evidence import pick_flow_steps                # noqa: E402
from cull.flowsources.sarif import SarifFlowSource                      # noqa: E402
from cull.report import check_bug_candidates                            # noqa: E402

FIX = os.path.join(HERE, "fixtures", "flowsteps")
SARIF = os.path.join(FIX, "flowsteps.sarif")


def _reader():
    r = SarifFlowSource(SARIF, root=FIX)
    list(r.candidates(FIX, "CWE-787"))
    return r


def test_the_reader_keeps_the_steps_by_write():
    steps = _reader().flow_steps
    assert set(steps) == {("flow.c", 7), ("flow.c", 17), ("flow.c", 18), ("flow.c", 25)}
    via_callee = steps[("flow.c", 7)][0]
    assert via_callee["reachability"] == "input" and via_callee["operand"] == "len"
    assert via_callee["steps"][0]["start_line"] == 15           # the read()
    assert via_callee["steps"][-1]["start_line"] == 7           # memcpy's len
    assert steps[("flow.c", 25)][0]["reachability"] == "entry-point"


def test_the_pick_is_bounded_and_ordered_whatever_the_input_order():
    def p(reach, n, tag):
        return {"reachability": reach, "operand": tag, "source": "s",
                "steps": [{"uri": "a.c", "start_line": i, "start_column": 1,
                           "end_column": 1, "message": ""} for i in range(n)]}
    paths = [p("entry-point", 1, "e"), p("input", 5, "long"), p("input", 2, "short"),
             p("input", 3, "mid"), p("input", 4, "four"), p("input", 2, "short")]
    got = pick_flow_steps(paths)
    assert [x["operand"] for x in got] == ["short", "mid", "four", "long"]
    assert pick_flow_steps(list(reversed(paths))) == got


def _scan(fmt):
    tmp = tempfile.mkdtemp()
    out = os.path.join(tmp, "out")
    env = dict(os.environ, PYTHONPATH=SRC)
    subprocess.run([sys.executable, "-m", "cull", "scan", "--from-sarif", SARIF,
                    "--cwe", "CWE-787", "--format", fmt, "--min-confidence", "0", "--quiet",
                    "--out", out, FIX], env=env, check=False)
    with open(out) as fh:
        return fh.read()


def test_the_evidence_record_carries_the_steps():
    doc = json.loads(_scan("json"))
    by_line = {f["line"]: f["evidence"] for f in doc["findings"]}
    ev = by_line[7]
    assert EV.validate(ev) == [] and ev["reachability"] == "input"
    first = ev["flow_steps"][0]
    assert first["operand"] == "len" and first["steps"][0]["line"] == 15
    assert all(set(s) == {"path", "line", "column", "message"} for s in first["steps"])
    assert by_line[25]["flow_steps"][0]["reachability"] == "entry-point"


def test_the_bug_candidate_sarif_has_code_flows():
    doc = json.loads(_scan("sarif-bug-candidates"))
    assert check_bug_candidates(doc) == []
    flows = {r["locations"][0]["physicalLocation"]["region"]["startLine"]: r.get("codeFlows")
             for r in doc["runs"][0]["results"]}
    cf = flows[7][0]
    locs = cf["threadFlows"][0]["locations"]
    assert locs[0]["location"]["physicalLocation"]["region"]["startLine"] == 15
    assert locs[-1]["location"]["physicalLocation"]["region"]["startLine"] == 7
    assert "reaches `len`" in cf["message"]["text"]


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
