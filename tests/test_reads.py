"""Out-of-bounds reads (CWE-125): loads and bulk sources run
through the same capacity, offset and extent arithmetic as writes. The
fixture is real CodeQL 2.25.6 output over `tests/fixtures/reads/reads.c`."""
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
from cull.extract.codeql_evidence import build_state, record_from_evidence  # noqa: E402
from cull.report import check_bug_candidates                            # noqa: E402

FIX = os.path.join(HERE, "fixtures", "reads")
SARIF = os.path.join(FIX, "reads.sarif")


def _scan(fmt):
    tmp = tempfile.mkdtemp()
    out = os.path.join(tmp, "out")
    subprocess.run([sys.executable, "-m", "cull", "scan", "--from-sarif", SARIF,
                    "--cwe", "CWE-787", "--format", fmt, "--min-confidence", "0", "--quiet",
                    "--out", out, FIX], env=dict(os.environ, PYTHONPATH=SRC), check=False)
    with open(out) as fh:
        return fh.read()


def _reads():
    doc = json.loads(_scan("json"))
    return [f for f in doc["findings"] if f["evidence"]["family"] == "CWE-125"]


def test_every_bad_read_is_proven_and_no_good_one_is():
    reads = _reads()
    proven = {f["function"] for f in reads if f["verdict"] == "REPORT"}
    assert proven == {"bad_index", "bad_bulk_source", "bad_heap", "bad_pointer_arith",
                      "bad_memcmp"}
    for f in reads:
        if f["function"].startswith("good_") or f["function"] == "not_reads":
            assert f["verdict"] == "DROP", (f["function"], f["why"])


def test_an_address_or_a_sizeof_operand_is_not_a_read():
    got = {f["sink_expr"] for f in _reads() if f["function"] == "not_reads"}
    assert got == {"m[2][3]"}


def test_a_byte_buffer_compared_as_a_string_ranks_and_a_char_string_is_not_read():
    reads = _reads()
    by_fn = {}
    for f in reads:
        by_fn.setdefault(f["function"], []).append(f)
    for fn in ("byte_strcmp", "byte_strstr"):
        assert [f["triage_tier_name"] for f in by_fn[fn]] == ["unterminated-bytes"], fn
        assert by_fn[fn][0]["verdict"] == "UNDETERMINED"
    # strncmp's count, 4 of the 8 bytes: in bounds (checked with the good_ ones above)
    assert len(by_fn["good_byte_strncmp"]) == 1
    assert "char_strcmp" not in by_fn
    # through a project's own comparison macro: its string type
    assert "macro_strcmp" not in by_fn


def test_the_heartbleed_shape_ranks_first_with_its_steps():
    reads = _reads()
    hb = [f for f in reads if f["function"] == "heartbleed" and f["verdict"] != "DROP"]
    assert len(hb) == 1
    f = hb[0]
    assert f["triage_rank"] == 1 and f["triage_tier_name"] == "unbounded-extent"
    ev = f["evidence"]
    assert ev["reachability"] == "input"
    assert ev["write"]["deciding_operands"] == [{"role": "length", "expr": "payload"}]
    assert ev["flow_steps"][0]["operand"] == "payload"
    assert "untrusted input reaches this read" in f["triage_reasons"]
    assert EV.validate(ev) == []


def test_the_sentence_says_read():
    by_fn = {f["function"]: f for f in _reads() if f["verdict"] == "REPORT"}
    assert by_fn["bad_bulk_source"]["why"].startswith("reads 32 bytes from a 16-byte object")


def test_bug_candidates_carry_cwe_125():
    doc = json.loads(_scan("sarif-bug-candidates"))
    assert check_bug_candidates(doc) == []
    rules = {r["id"] for r in doc["runs"][0]["tool"]["driver"]["rules"]}
    assert "CWE-125" in rules
    res = [r for r in doc["runs"][0]["results"] if r["ruleId"] == "CWE-125"]
    assert sum(r["level"] == "error" for r in res) == 5


def test_the_state_of_a_read():
    ev = {"role": "write-evidence", "kind": "indexed load", "callee": "", "sink_text": "a[i]",
          "function": "f", "function_line": 1, "function_end_line": 5, "path": "a.c",
          "line": 3, "col": 12, "dest_expr": "a", "base_expr": "a", "offset_expr": "0",
          "capacities": [{"kind": "declared-array", "storage": "stack", "cap_bytes": 40,
                          "elem_size": 4, "decl": "a: int[10]", "trailing": False,
                          "same_function": True}],
          "length_expr": None, "source_expr": None, "index_expr": "i", "index_bounds": None,
          "store_size": 4, "guards": []}
    st = build_state(ev)
    assert st["suspected_cwe"] == "CWE-125"
    assert st["extraction"]["model"]["access"] == "read"
    assert st["extraction"]["model"]["start_off"] == "4*i"
    rec = record_from_evidence(dict(ev, index_expr="10"))
    assert rec["verdict"] == "REPORT" and rec["why"].startswith("reads 4 bytes starting at offset 40")


def test_a_string_source_placed_before_its_buffer():
    base = {"role": "write-evidence", "callee": "strcpy", "sink_text": "strcpy(dest, data)",
            "function": "f", "function_line": 1, "function_end_line": 9, "path": "a.c",
            "line": 5, "col": 18, "dest_expr": "data", "base_expr": "dataBuffer",
            "offset_expr": "-8",
            "capacities": [{"kind": "declared-array", "storage": "stack", "cap_bytes": 100,
                            "elem_size": 1, "decl": "dataBuffer: char[100]", "trailing": False,
                            "same_function": True}],
            "length_expr": None, "source_expr": None, "index_expr": None, "store_size": None,
            "guards": []}
    under = record_from_evidence(dict(base, kind="string read"))
    assert under["verdict"] == "REPORT" and under["state"]["suspected_cwe"] == "CWE-125"
    m = under["state"]["extraction"]["model"]
    assert m["write_bytes"] == "strlen(data) + 1"
    # in place, the length is a symbol nothing bounds: refused, never DROP
    inside = record_from_evidence(dict(base, kind="string read", offset_expr="0"))
    assert inside["verdict"] is None
    wide = build_state(dict(base, kind="wnstring read", length_expr="n", offset_expr="0"))
    wm = wide["extraction"]["model"]
    assert wm["write_bytes"] == "4*wcslen(data) + 4" and wm["write_bytes_upper"] == "4*n"


def test_a_byte_buffer_compared_as_a_string():
    from cull.triage_evidence import UNTERMINATED, INPUT_SIZED, UNBOUNDED, _BASE, score
    ev = {"role": "write-evidence", "kind": "compare read", "callee": "strcmp",
          "sink_text": "strcmp(b->data, \"magic\")", "function": "f", "function_line": 1,
          "function_end_line": 4, "path": "a.c", "line": 3, "col": 12, "dest_expr": "b->data",
          "base_expr": "b->data", "offset_expr": "0", "capacities": [], "length_expr": None,
          "source_expr": None, "index_expr": None, "store_size": None, "guards": []}
    rec = record_from_evidence(ev)
    m = rec["state"]["extraction"]["model"]
    assert rec["state"]["suspected_cwe"] == "CWE-125" and m["access"] == "read"
    assert m["write_bytes"] == "strlen(b->data) + 1" and m["unterminated_bytes"] == "b->data"
    # read up to a NUL nothing puts there: neither proven nor a DROP
    assert rec["verdict"] is None
    _, tier, why = score(rec)
    assert tier == UNTERMINATED and "byte buffer `b->data`" in why[0]
    assert _BASE[UNBOUNDED] < _BASE[UNTERMINATED] < _BASE[INPUT_SIZED]
    # strncmp: the count bounds the read, and the count against the capacity
    # is the arithmetic's question, as for a memcmp
    n = build_state(dict(ev, kind="ncompare read", callee="strncmp", length_expr="4"))
    assert n["extraction"]["model"]["write_bytes_upper"] == 4
    assert "unterminated_bytes" not in n["extraction"]["model"]
    # a fit by the count is a DROP; a count past the end is not a proof (it may stop earlier)
    cap = [{"kind": "declared-array", "storage": "stack", "cap_bytes": 8, "elem_size": 1,
            "decl": "tag: unsigned char[8]", "trailing": False, "same_function": True}]
    nev = dict(ev, kind="ncompare read", callee="strncmp", dest_expr="tag", base_expr="tag",
               capacities=cap)
    assert record_from_evidence(dict(nev, length_expr="4"))["verdict"] == "DROP"
    assert record_from_evidence(dict(nev, length_expr="12"))["verdict"] is None
    # a string copy's source is not flagged
    assert "unterminated_bytes" not in build_state(dict(ev, kind="string read"))["extraction"]["model"]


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
