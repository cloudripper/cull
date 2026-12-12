"""Same database in, same ranked list out. A ranking that drifts between
runs makes a result unreproducible. The order of results in CodeQL's SARIF depends on the
evaluator's threads and Python's string hashing changes per process, so the
test feeds one set of evidence in shuffled orders to fresh processes with
different hash seeds and requires byte-identical output in every format."""
import _testpacks  # noqa: F401  (the tests' pack configuration)
import json
import os
import re
import random
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(os.path.dirname(HERE), "src")


def _write(path, line, col, fn, length, cap=64, **kw):
    ev = {"role": "write-evidence", "kind": "bulk", "callee": "memcpy",
          "sink_text": "memcpy(buf, src, %s)" % length, "function": fn,
          "function_line": 1, "function_end_line": 90, "path": path, "line": line,
          "col": col, "dest_expr": "buf", "base_expr": "buf", "offset_expr": "0",
          "capacities": [{"kind": "declared-array", "storage": "stack", "cap_bytes": cap,
                          "elem_size": 1, "decl": "buf: char[%d]" % cap, "trailing": False,
                          "same_function": True}],
          "length_expr": length, "length_bounds": None, "source_expr": "src",
          "index_expr": None, "store_size": None, "guards": []}
    ev.update(kw)
    return ev


def _free(path, line, fn, free_line, relation="reaches", use_text="*p"):
    return {"role": "free-evidence", "path": path, "function": fn, "function_line": 1,
            "function_end_line": 90, "line": line, "col": 5, "use_text": use_text,
            "use_kind": "dereference", "freed_expr": "p", "free_line": free_line,
            "free_text": "free(p)", "via": "", "always": True, "relation": relation,
            "same_value": True}


def _evidence():
    objs = []
    # many writes with the same tier and score: ties everywhere
    for i in range(12):
        objs.append(_write("src/%s.c" % "abc"[i % 3], 10 + i % 4, 3 + i, "f%d" % (i % 5), "n"))
    objs += [_write("src/a.c", 20, 3, "g", "65"),          # REPORT
             _write("src/a.c", 21, 3, "g", "8"),           # DROP
             _write("src/a.c", 22, 3, "g", "n"),           # one site, two readings:
             _write("src/a.c", 22, 3, "g", "n", guards=[{"lhs": "n", "op": "<", "rhs": "9",
                                                          "holds": True}])]
    objs += [_free("src/b.c", 30, "h", 28), _free("src/b.c", 30, "h", 29),
             _free("src/b.c", 31, "h", 28, relation="dominates"),
             _free("src/c.c", 40, "k", 38, use_text="p[1]")]
    return objs


def _sarif(objs, seed):
    rnd = random.Random(seed)
    objs = list(objs)
    rnd.shuffle(objs)
    results = []
    for o in objs:
        rule = "cull/cpp/cwe-787/write-evidence" if o["role"] == "write-evidence" \
            else "cull/cpp/cwe-416/free-evidence"
        # escaped as CodeQL escapes a message: SARIF's doubled braces, and brackets
        text = json.dumps(o).replace("{", "{{").replace("}", "}}") \
            .replace("[", "\\[").replace("]", "\\]")
        results.append({"ruleId": rule, "message": {"text": text},
                        "locations": [{"physicalLocation": {
                            "artifactLocation": {"uri": o["path"]},
                            "region": {"startLine": o["line"], "startColumn": o["col"]}}}]})
    return {"version": "2.1.0", "runs": [{
        "tool": {"driver": {"name": "CodeQL", "semanticVersion": "2.25.6"}},
        "results": results}]}


def _run(tmp, seed, fmt, extra=()):
    sarif = os.path.join(tmp, "in-%d.sarif" % seed)
    with open(sarif, "w") as fh:
        json.dump(_sarif(_evidence(), seed), fh)
    out = os.path.join(tmp, "out-%d.%s" % (seed, fmt))
    env = dict(os.environ, PYTHONHASHSEED=str(seed * 7919 + 1), PYTHONPATH=SRC)
    subprocess.run([sys.executable, "-m", "cull", "scan", "--from-sarif", sarif,
                    "--cwe", "memory", "--format", fmt, "--min-confidence", "0", "--quiet",
                    "--out", out] + list(extra) + [tmp],
                   env=env, check=False, cwd=tmp)
    with open(out) as fh:
        text = fh.read()
    # the file names differ between the runs, and so does the run's wall time
    # (`run_provenance.seconds`, the one field that is not a function of the input)
    text = re.sub(r'"seconds": [0-9.]+', '"seconds": 0', text)
    return text.replace("in-%d.sarif" % seed, "in.sarif").replace("out-%d." % seed, "out.")


def test_three_runs_give_the_same_list_in_every_format():
    with tempfile.TemporaryDirectory() as tmp:
        for fmt in ("json", "sarif-bug-candidates", "text", "cases"):
            outs = [_run(tmp, seed, fmt) for seed in (1, 4, 7)]  # 4 flips which duplicate comes first
            assert outs[0] == outs[1] == outs[2], fmt


def test_the_list_is_the_evidence_not_an_empty_success():
    with tempfile.TemporaryDirectory() as tmp:
        doc = json.loads(_run(tmp, 1, "json"))
        verdicts = [f["verdict"] for f in doc["findings"]]
        assert verdicts[0] == "REPORT" and "DROP" in verdicts
        assert {f["evidence"]["family"] for f in doc["findings"]} >= {"CWE-787", "CWE-416"}
        assert len(doc["findings"]) >= 15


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
