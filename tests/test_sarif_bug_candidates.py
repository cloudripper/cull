"""`--sarif-bug-candidates`: SARIF a consumer ledger ingests as it is.
Every result passes the consumer's checks, the CWE is the rule id, the
evidence sentence is the message, and a proof that a write fits is left out
and counted rather than silently dropped."""
import _testpacks  # noqa: F401  (the tests' pack configuration)
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))

from cull import evidence_record as EV                                   # noqa: E402
from cull.cli import build_parser                                        # noqa: E402
from cull.extract import lifetime_evidence as L                         # noqa: E402
from cull.extract.codeql_evidence import record_from_evidence          # noqa: E402
from cull.report import RENDERERS, check_bug_candidates, render_sarif_bug_candidates  # noqa: E402

META = {"version": "t", "cwe": "memory", "root": "/r", "root_uri": "file:///r/",
        "command_line": "cull scan --sarif-bug-candidates /r"}


def _write(line, cap, length, **kw):
    ev = {"role": "write-evidence", "kind": "bulk", "callee": "memcpy",
          "sink_text": "memcpy(buf, src, %s)" % length, "function": "parse",
          "function_line": 1, "function_end_line": 60, "path": "src/a.c", "line": line,
          "col": 3, "dest_expr": "buf", "base_expr": "buf", "offset_expr": "0",
          "capacities": [{"kind": "declared-array", "storage": "stack", "cap_bytes": cap,
                          "elem_size": 1, "decl": "buf: char[%d]" % cap, "trailing": False,
                          "same_function": True}],
          "length_expr": length, "length_bounds": None, "source_expr": "src",
          "index_expr": None, "store_size": None, "guards": []}
    ev.update(kw)
    return record_from_evidence(ev)


def _recs():
    fits = _write(10, 64, "8")                  # DROP: proven in bounds
    over = _write(20, 64, "65")                 # REPORT
    open_ = _write(30, 64, "n")                 # refused: n is unbounded
    open_["triage"], open_["triage_rank"], open_["triage_tier_name"] = 0.7, 1, "unbounded-extent"
    uaf = L.record_from_evidence(
        {"role": "free-evidence", "path": "src/b.c", "function": "g", "function_line": 3,
         "function_end_line": 12, "line": 9, "col": 5, "use_text": "*p",
         "use_kind": "dereference", "freed_expr": "p", "free_line": 7,
         "free_text": "free(p)", "via": "", "always": True, "relation": "reaches",
         "same_value": True})
    uaf["triage_rank"] = 2
    return [fits, over, open_, uaf]


def test_every_result_passes_the_consumers_checks():
    doc = json.loads(render_sarif_bug_candidates(_recs(), META))
    assert check_bug_candidates(doc) == []
    assert doc["version"] == "2.1.0" and doc["runs"][0]["tool"]["driver"]["name"] == "cull"


def test_the_cwe_is_the_rule_id_and_the_evidence_sentence_the_message():
    recs = _recs()
    doc = json.loads(render_sarif_bug_candidates(recs, META))
    res = doc["runs"][0]["results"]
    assert [r["ruleId"] for r in res] == ["CWE-787", "CWE-787", "CWE-416"]
    assert {r["id"] for r in doc["runs"][0]["tool"]["driver"]["rules"]} == {"CWE-787", "CWE-416"}
    assert all(res[i]["ruleIndex"] == [x["id"] for x in doc["runs"][0]["tool"]["driver"]["rules"]]
               .index(res[i]["ruleId"]) for i in range(len(res)))
    report = recs[1]
    assert res[0]["message"]["text"].endswith(report["why"])
    assert "parse()" in res[0]["message"]["text"]
    assert res[0]["level"] == "error" and res[0]["rank"] == 100.0
    loc = res[0]["locations"][0]
    assert loc["logicalLocations"][0] == {"name": "parse", "fullyQualifiedName": "parse",
                                          "kind": "function"}
    assert loc["physicalLocation"]["region"]["startLine"] == 20


def test_the_evidence_record_rides_along():
    res = json.loads(render_sarif_bug_candidates(_recs(), META))["runs"][0]["results"]
    for r in res:
        assert EV.validate(r["properties"]["evidence"]) == []
    assert res[1]["properties"]["tier"] == "unbounded-extent" and res[1]["rank"] == 70.0


def test_a_proof_of_fit_is_left_out_and_counted():
    doc = json.loads(render_sarif_bug_candidates(_recs(), META))
    assert all(r["locations"][0]["physicalLocation"]["region"]["startLine"] != 10
               for r in doc["runs"][0]["results"])
    assert doc["runs"][0]["properties"]["provenFitsOmitted"] == 1


def test_a_member_overrun_is_a_candidate_even_as_a_drop():
    rec = _write(40, 64, "8")
    rec["triage_tier_name"] = "member-overrun"
    doc = json.loads(render_sarif_bug_candidates([rec], META))
    assert len(doc["runs"][0]["results"]) == 1


def test_the_checker_catches_what_the_consumer_rejects():
    doc = json.loads(render_sarif_bug_candidates(_recs(), META))
    res = doc["runs"][0]["results"][0]
    res["locations"][0]["physicalLocation"]["region"]["startLine"] = "20"
    res["locations"][0]["logicalLocations"] = []
    del res["message"]["text"]
    got = check_bug_candidates(doc)
    assert any(g.endswith("startLine") for g in got)
    assert any(g.endswith("logicalLocations") for g in got)
    assert any(g.endswith("message.text") for g in got)
    assert check_bug_candidates({"version": "2.0.0"}) == ["version"]


def test_the_flag_and_the_format_are_one_mode():
    ap = build_parser()
    assert ap.parse_args(["scan", "--sarif-bug-candidates", "x"]).format == "sarif-bug-candidates"
    assert ap.parse_args(["scan", "--format", "sarif-bug-candidates", "x"]).format \
        == "sarif-bug-candidates"
    assert ap.parse_args(["scan", "x"]).format == "text"
    assert "sarif-bug-candidates" in RENDERERS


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
