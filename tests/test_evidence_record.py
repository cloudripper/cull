"""The evidence record: one versioned shape for both families,
every key present, what was not established null, and the JSON report
carrying it on every finding."""
import _testpacks  # noqa: F401  (the tests' pack configuration)
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))

from cull import evidence_record as EV                                   # noqa: E402
from cull.extract import lifetime_evidence as L                         # noqa: E402
from cull.extract.codeql_evidence import record_from_evidence          # noqa: E402
from cull.report import render_json                                     # noqa: E402


def _write_ev(**kw):
    base = {
        "role": "write-evidence", "kind": "bulk", "callee": "memcpy",
        "sink_text": "memcpy(buf + off, src, n)", "function": "parse", "function_line": 10,
        "function_end_line": 40, "path": "src/a.c", "line": 22, "col": 3,
        "dest_expr": "buf + off", "base_expr": "buf", "offset_expr": "off",
        "offset_symbols": [], "capacities": [
            {"kind": "declared-array", "storage": "stack", "cap_bytes": 64, "elem_size": 1,
             "decl": "buf: char[64]", "trailing": False, "same_function": True}],
        "capacity_symbols": [], "length_expr": "n", "length_bounds": None,
        "length_symbols": [], "source_expr": "src", "index_expr": None, "index_bounds": None,
        "index_symbols": [], "store_size": None,
        "guards": [{"lhs": "n", "op": "<", "rhs": "128", "holds": True}],
    }
    base.update(kw)
    return base


def _free_ev(**kw):
    ev = {"role": "free-evidence", "path": "src/b.c", "function": "g", "function_line": 3,
          "function_end_line": 12, "line": 9, "col": 5, "use_text": "*p",
          "use_kind": "dereference", "freed_expr": "p", "free_line": 7,
          "free_text": "free(p)", "via": "", "always": False, "relation": "reaches",
          "same_value": True}
    ev.update(kw)
    return ev


def test_a_write_record_keeps_the_contract():
    rec = record_from_evidence(_write_ev(), reachability="input")
    got = EV.build(rec)
    assert EV.validate(got) == []
    assert got["schema"] == "cull.evidence" and got["version"] == EV.EVIDENCE_VERSION
    assert got["family"] == "CWE-787" and got["lifetime"] is None
    assert got["location"] == {"path": "src/a.c", "line": 22, "column": 3, "function": "parse",
                               "function_span": {"start_line": 10, "end_line": 40}}
    assert got["reachability"] == "input"
    w = got["write"]
    assert w["capacity"] == {"bytes": 64, "same_frame": True, "runtime": False}
    assert w["extent"]["bytes"] == "n" and w["offset"]["start"] == "off"
    assert w["deciding_operands"] == [{"role": "length", "expr": "n"},
                                      {"role": "source", "expr": "src"},
                                      {"role": "offset", "expr": "off"}]
    assert got["guards"] == [{"text": "n < 128", "holds": True}]


def test_what_was_not_established_is_null_not_absent():
    rec = record_from_evidence(_write_ev(capacities=[], function_end_line=None))
    got = EV.build(rec)
    assert EV.validate(got) == []
    assert got["write"]["capacity"]["bytes"] is None
    assert got["location"]["function_span"]["end_line"] is None
    assert "capacity_unresolved" in got["refusal"]
    assert got["reachability"] is None


def test_constant_offsets_and_literals_are_not_deciding_operands():
    rec = record_from_evidence(_write_ev(kind="cpy", callee="strcpy", offset_expr="0",
                                         source_expr="__strlit(5)", length_expr=None))
    assert EV.build(rec)["write"]["deciding_operands"] == []
    rec = record_from_evidence(_write_ev(kind="indexed store", callee=None, offset_expr="0",
                                         index_expr="i", store_size=4, length_expr=None,
                                         source_expr=None))
    assert EV.build(rec)["write"]["deciding_operands"] == [{"role": "index", "expr": "i"}]


def test_a_lifetime_record_keeps_the_contract():
    got = EV.build(L.record_from_evidence(_free_ev(), reachability="harness"))
    assert EV.validate(got) == []
    assert got["family"] == "CWE-416" and got["write"] is None
    assert got["lifetime"]["free_line"] == 7 and got["lifetime"]["always"] is False
    assert got["tier"] and got["reachability"] == "harness"
    assert got["location"]["function_span"] == {"start_line": 3, "end_line": 12}
    dbl = EV.build(L.record_from_evidence(_free_ev(use_kind="free", use_text="free(p)")))
    assert dbl["family"] == "CWE-415" and EV.validate(dbl) == []


def test_the_best_reachability_label_wins():
    rec = {"flow": {"candidates": [{"reachability": "harness"},
                                   {"reachability": "entry-point"}]}}
    assert EV.reachability(rec) == "entry-point"
    assert EV.reachability({}) is None


def test_the_validator_names_what_is_broken():
    good = EV.build(record_from_evidence(_write_ev()))
    assert "schema" in EV.validate(dict(good, schema="other"))
    assert "version" in EV.validate(dict(good, version="2.0.0"))
    assert "version" not in EV.validate(dict(good, version="1.7.0"))    # minor bumps are compatible
    broken = json.loads(json.dumps(good))
    del broken["write"]["offset"]
    broken["location"]["line"] = "22"
    assert set(EV.validate(broken)) >= {"write.offset", "location.line"}
    assert EV.validate(None) == ["<root>"]
    assert "lifetime" in EV.validate(dict(good, lifetime={}))


def test_the_json_report_carries_the_record_and_its_version():
    recs = [record_from_evidence(_write_ev()), L.record_from_evidence(_free_ev())]
    meta = {"version": "t", "cwe": "memory", "root": "/r", "layer3": "off", "floor": True,
            "files": 1, "units": 1, "candidates": 2, "arith": 0, "refused": 2,
            "verdict_counts": {}}
    doc = json.loads(render_json(recs, meta))
    assert doc["evidence_schema"] == {"name": "cull.evidence", "version": EV.EVIDENCE_VERSION}
    assert [EV.validate(f["evidence"]) for f in doc["findings"]] == [[], []]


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
