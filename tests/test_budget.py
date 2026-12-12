"""A hard wall-clock budget with a defined degraded result.

A stand-in `codeql` executable plays the engine: each query writes its
evidence, and a query named in FAKE_SLOW sleeps far past any budget. The
scan must finish inside the cap, kill what outran it, keep what landed, and
say in every format that the result is degraded; in delta mode a missing
write evidence falls back to the text route over the changed files."""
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
sys.path.insert(0, SRC)

from cull.budget import Budget, merge_sarif                             # noqa: E402

FAKE = r'''#!/usr/bin/env python3
import json, os, sys, time
args = sys.argv[1:]
if args[:1] == ["version"]:
    print("CodeQL command-line toolchain release 2.25.6."); sys.exit(0)
if args[:2] == ["database", "create"]:
    db = args[2]; os.makedirs(db, exist_ok=True)
    open(os.path.join(db, "codeql-database.yml"), "w").write("x: 1\n"); sys.exit(0)
if args[:2] == ["database", "analyze"]:
    out = [a.split("=", 1)[1] for a in args if a.startswith("--output=")][0]
    queries = [os.path.basename(a) for a in args if a.endswith(".ql") or a.endswith(".qls")
               or a.endswith("cpp-cwe787") or a.endswith("cpp-cwe416")]
    for q in queries:
        if q in os.environ.get("FAKE_SLOW", "").split(","):
            time.sleep(120)
        if q in os.environ.get("FAKE_FAIL", "").split(","):
            sys.stderr.write("A fatal error occurred: Result set is larger than the limit of 2GiB\n")
            sys.exit(2)
    results = []
    ev = json.loads(os.environ["FAKE_EVIDENCE"])
    def res(rule, obj):
        text = json.dumps(obj).replace("{", "{{").replace("}", "}}")
        return {"ruleId": rule, "message": {"text": text}, "locations": [{"physicalLocation": {
            "artifactLocation": {"uri": obj.get("path", "a.c")},
            "region": {"startLine": obj.get("line", 1)}}}]}
    for q in queries:
        if q in ("WriteEvidence.ql", "cpp-cwe787"):
            results += [res("cull/cpp/cwe-787/write-evidence", o) for o in ev["write"]]
        if q in ("LifetimeEvidence.ql", "cpp-cwe416"):
            results += [res("cull/cpp/cwe-416/free-evidence", o) for o in ev["free"]]
        if q in ("CallGraph.ql", "cpp-cwe787"):
            results += [res("cull/cpp/cwe-787/call-edge", {"caller": "main", "callee": "parse"})]
        if q == "DanglingEvidence.ql":
            results += [res("cull/cpp/cwe-416/dangling-free-evidence", o)
                        for o in ev.get("dangling", [])]
        if q == "NullEvidence.ql":
            for o in ev.get("null", []):
                results.append(res("cull/cpp/cwe-476/null-evidence", o))
        if q == "InputHints.ql":
            for o in ev.get("hints", []):
                results.append(res("cull/cpp/cwe-787/input-hint", o))
        if q == "IntegerEvidence.ql":
            for o in ev.get("integer", []):
                results.append(res("cull/cpp/cwe-190/integer-evidence", o))
        if q == "DiffFlow.ql":
            # the changed lines arrive in the temporary pack beside the query
            qdir = [os.path.dirname(a) for a in args if a.endswith("DiffFlow.ql")][0]
            if '"b.c"' in open(os.path.join(qdir, "ChangedLines.qll")).read():
                results += [res("cull/cpp/cwe-787/diff-flow", {"path": "a.c", "line": 5})]
        if q in ("FunctionSpans.ql", "cpp-cwe787"):
            results += [res("cull/cpp/cwe-787/function-span",
                            {"function": "parse", "path": "a.c", "start": 2, "end": 6}),
                        res("cull/cpp/cwe-787/function-span",
                            {"function": "g", "path": "b.c", "start": 2, "end": 6})]
    rules = []
    for q in queries:
        if q.endswith(".qls"):
            # another query set: one alert inside parse(), one in no function
            rid = "fake/" + q[:-4]
            rules.append({"id": rid, "shortDescription": {"text": "fake " + q},
                          "properties": {"security-severity": "8.1", "precision": "high",
                                         "tags": ["security", "external/cwe/cwe-190"]}})
            for line in (4, 99):
                results.append({"ruleId": rid, "message": {"text": "multiplication may overflow"},
                                "locations": [{"physicalLocation": {"artifactLocation": {"uri": "a.c"},
                                               "region": {"startLine": line, "startColumn": 5}}}]})
    json.dump({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "CodeQL",
               "semanticVersion": "2.25.6", "rules": rules}}, "results": results}]}, open(out, "w"))
    sys.exit(0)
sys.exit(2)
'''

WRITE = {"role": "write-evidence", "kind": "bulk", "callee": "memcpy",
         "sink_text": "memcpy(buf, src, 65)", "function": "parse", "function_line": 1,
         "function_end_line": 20, "path": "a.c", "line": 5, "col": 3, "dest_expr": "buf",
         "base_expr": "buf", "offset_expr": "0",
         "capacities": [{"kind": "declared-array", "storage": "stack", "cap_bytes": 64,
                         "elem_size": 1, "decl": "buf: char[64]", "trailing": False,
                         "same_function": True}],
         "length_expr": "65", "length_bounds": None, "source_expr": "src",
         "index_expr": None, "store_size": None, "guards": []}
FREE = {"role": "free-evidence", "path": "b.c", "function": "g", "function_line": 1,
        "function_end_line": 9, "line": 6, "col": 5, "use_text": "*p",
        "use_kind": "dereference", "freed_expr": "p", "free_line": 4,
        "free_text": "free(p)", "via": "", "always": True, "relation": "dominates",
        "same_value": True}

TREE = {"a.c": "#include <string.h>\nvoid parse(const char *src)\n{\n    char buf[64];\n"
               "    memcpy(buf, src, 65);\n}\n",
        "b.c": "#include <stdlib.h>\nvoid g(char *p)\n{\n    free(p);\n    char c = *p;\n}\n"}
DIFF = "--- a/a.c\n+++ b/a.c\n@@ -5,1 +5,1 @@\n-x\n+y\n"


def _scan(slow="", budget=20, fmt="json", diff=False):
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
            "--build", "true", "--budget", str(budget), "--format", fmt,
            "--min-confidence", "0", "--quiet", "--out", out]
    if diff:
        with open(os.path.join(tmp, "d.patch"), "w") as fh:
            fh.write(DIFF)
        argv += ["--diff", os.path.join(tmp, "d.patch")]
    env = dict(os.environ, PYTHONPATH=SRC, CULL_CODEQL_HOME=home, FAKE_SLOW=slow,
               FAKE_EVIDENCE=json.dumps({"write": [WRITE], "free": [FREE]}))
    t0 = time.monotonic()
    subprocess.run(argv + [tree], env=env, check=False)
    took = time.monotonic() - t0
    with open(out) as fh:
        text = fh.read()
    return text, took


def test_everything_lands_inside_the_budget():
    text, took = _scan()
    doc = json.loads(text)
    assert not doc["budget"]["degraded"]
    assert [s["fate"] for s in doc["budget"]["stages"]] == ["landed"] * 9
    assert {f["evidence"]["family"] for f in doc["findings"]} == {"CWE-787", "CWE-416"}


def test_a_slow_optional_stage_is_killed_and_the_rest_kept():
    text, took = _scan(slow="TaintedBufferWrite.ql", budget=12)
    doc = json.loads(text)
    assert took < 12 + 3                            # the cap held, with process start-up
    fates = {(s["family"], s["stage"]): s["fate"] for s in doc["budget"]["stages"]}
    assert fates[("CWE-787", "write-evidence")] == "landed"
    assert fates[("CWE-787", "reachability")] == "timed-out"
    assert fates[("CWE-416", "free-evidence")] == "landed"    # its reserve held
    assert doc["budget"]["degraded"]
    assert {f["evidence"]["family"] for f in doc["findings"]} == {"CWE-787", "CWE-416"}


def test_the_input_hints_keep_their_share_when_flow_steps_run_long():
    """CWE-787's slowest optional stage cannot take the hints' share: they
    run next, before lifetime, null and integer, and land."""
    text, took = _scan(slow="TaintedWriteSteps.ql", budget=20)
    doc = json.loads(text)
    fates = {(s["family"], s["stage"]): s["fate"] for s in doc["budget"]["stages"]}
    assert fates[("CWE-787", "flow-steps")] == "timed-out"
    assert fates[("CWE-787", "input-hints")] == "landed"
    assert fates[("CWE-416", "free-evidence")] == "landed"
    order = [s["stage"] for s in doc["budget"]["stages"]]
    assert order.index("input-hints") < order.index("free-evidence") < order.index("null-evidence")
    assert took < 25


def test_full_mode_keeps_whatever_landed():
    text, took = _scan(slow="WriteEvidence.ql", budget=10)
    doc = json.loads(text)
    assert took < 10 + 3
    assert {f["evidence"]["family"] for f in doc["findings"]} == {"CWE-416"}
    assert doc["budget"]["degraded"] and doc["budget"]["fallback"] is None


def test_delta_mode_falls_back_to_the_changed_files():
    text, took = _scan(slow="WriteEvidence.ql", budget=10, diff=True)
    doc = json.loads(text)
    assert took < 10 + 3
    assert "tree-sitter" in doc["budget"]["fallback"]
    writes = [f for f in doc["findings"] if f["evidence"]["family"] == "CWE-787"]
    assert writes and all(f["path"] == "a.c" for f in writes)
    assert any(f["verdict"] == "REPORT" for f in writes)      # 65 bytes into 64, by text


def test_the_bug_candidate_sarif_says_it_is_degraded():
    text, _ = _scan(slow="TaintedBufferWrite.ql", budget=12, fmt="sarif-bug-candidates")
    run = json.loads(text)["runs"][0]
    notes = run["invocations"][0]["toolExecutionNotifications"]
    assert "degraded" in notes[0]["message"]["text"] and run["properties"]["budget"]["degraded"]


def test_the_clock_and_the_merge():
    now = [100.0]
    b = Budget(100, clock=lambda: now[0])
    b.reserve = 25
    now[0] += 40
    assert b.remaining(core=True) == 55.0 and b.remaining() == 30.0
    now[0] += 100
    assert b.remaining() == 0.0 and not b.degraded()
    b.record("CWE-787", "call-graph", "skipped")
    assert b.degraded()
    merged = merge_sarif([{"runs": [{"tool": {"driver": {"name": "CodeQL", "rules": [{"id": "x"}]}},
                                     "results": [1]}]},
                          {"runs": [{"tool": {"driver": {"rules": [{"id": "x"}, {"id": "y"}]}},
                                     "results": [2, 3]}]}])
    assert merged["runs"][0]["results"] == [1, 2, 3]
    assert [r["id"] for r in merged["runs"][0]["tool"]["driver"]["rules"]] == ["x", "y"]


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
