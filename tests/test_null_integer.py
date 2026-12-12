"""Null dereference (CWE-476/690) and integer overflow/underflow (CWE-190/191):
their own families in memory mode, each an optional stage after writes,
reads and lifetime, their records built and scored by their own modules.

A REPORT is a proof: a dereference every reaching definition of which is a
null literal; an arithmetic result every value of which is outside its type,
with no condition on its operands deciding whether it runs. Anything else is a
candidate in a tier, never a REPORT."""
import _testpacks  # noqa: F401  (the tests' pack configuration)
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "src"))

from cull import evidence_record as EV                    # noqa: E402
from cull.extract import integer_evidence as I            # noqa: E402
from cull.extract import null_evidence as N               # noqa: E402
from cull.report import check_bug_candidates              # noqa: E402
from test_budget import FREE, WRITE                       # noqa: E402
from test_staged import _scan                             # noqa: E402

SPAN = {"function": "parse", "function_line": 2, "function_end_line": 6}
NULL_LIT = dict(SPAN, role="null-evidence", path="a.c", line=4, col=5, var="p", use_text="* ...",
                kind="literal", source_line=3, source_text="0", callee="", every=True, direct=True,
                checked_elsewhere=False)
NULL_CALL = dict(NULL_LIT, line=5, kind="call", source_text="call to getenv", callee="getenv",
                 every=False)
INT_DEF = dict(SPAN, role="integer-evidence", path="a.c", line=5, col=9, op_text="... + ...",
               operator="+", type="int", signed=True, type_min="-2147483648",
               type_max="2147483647", low="2147483648", high="2147483648",
               direction="overflow", certainty="definite", origin="extreme", converted=False,
               arith_signed=True, feeds="index")
INT_INPUT = dict(INT_DEF, line=4, low="-2147483647", high="4294967294", certainty="possible",
                 origin="input", type="unsigned int", signed=False, feeds="allocation-size")
#: an overflow no allocation, index or copy takes: UBSan's, not ASan's
INT_UB = dict(INT_INPUT, line=6, col=3, feeds="")
EVIDENCE = {"write": [WRITE], "free": [FREE], "null": [NULL_LIT, NULL_CALL],
            "integer": [INT_DEF, INT_INPUT, INT_UB]}


def _findings(doc, layer):
    return [f for f in doc["findings"] if f["evidence"]["family"] in layer]


def test_a_null_literal_on_every_reaching_path_is_a_report_and_a_lookup_is_a_candidate():
    rc, text, _ = _scan(evidence=EVIDENCE)
    doc = json.loads(text)
    nulls = _findings(doc, ("CWE-476", "CWE-690"))
    by = {f["line"]: f for f in nulls}
    assert by[4]["verdict"] == "REPORT" and by[4]["evidence"]["family"] == "CWE-476"
    assert by[5]["verdict"] != "REPORT" and by[5]["triage_tier_name"] == "unchecked-null-result"
    assert by[5]["evidence"]["family"] == "CWE-690" and by[5]["evidence"]["null"]["callee"] == "getenv"
    assert all(EV.validate(f["evidence"]) == [] for f in nulls)


def test_a_definite_overflow_is_a_report_and_an_input_one_a_ranked_candidate():
    rc, text, _ = _scan(evidence=EVIDENCE)
    doc = json.loads(text)
    ints = {f["line"]: f for f in _findings(doc, ("CWE-190", "CWE-191"))}
    assert ints[5]["verdict"] == "REPORT"
    assert ints[4]["verdict"] != "REPORT" and ints[4]["triage_tier_name"] == "input-overflow"
    ev = ints[4]["evidence"]
    assert EV.validate(ev) == [] and ev["integer"]["origin"] == "input" and ev["write"] is None
    assert ev["reachability"] == "input"
    assert sum(1 for f in _findings(doc, ("CWE-476", "CWE-190")) if f["verdict"] == "REPORT") == 2
    fams = {f["function"]: f["producers"] for f in doc["functions"]}
    assert {"cull-null", "cull-integer"} <= set(fams["parse"])


def test_without_leaves_a_family_out():
    rc, text, _ = _scan(evidence=EVIDENCE, extra=["--without", "integer"])
    doc = json.loads(text)
    assert not _findings(doc, ("CWE-190", "CWE-191")) and _findings(doc, ("CWE-476",))
    assert "integer-evidence" not in [s["stage"] for s in doc["analysis"]["stages"]]


def test_a_failed_family_stage_degrades_and_the_rest_stays():
    rc, text, _ = _scan(evidence=EVIDENCE, fail="IntegerEvidence.ql")
    doc = json.loads(text)
    fates = {s["stage"]: s["fate"] for s in doc["analysis"]["stages"]}
    assert fates["integer-evidence"] == "failed" and fates["null-evidence"] == "landed"
    assert doc["analysis"]["degraded"] and _findings(doc, ("CWE-476",))


def test_the_bug_candidate_sarif_names_the_new_cwes_and_passes_the_consumer_check():
    rc, text, _ = _scan(evidence=EVIDENCE, fmt="sarif-bug-candidates")
    doc = json.loads(text)
    assert check_bug_candidates(doc) == []
    rules = {r["id"]: r for r in doc["runs"][0]["tool"]["driver"]["rules"]}
    assert {"CWE-476", "CWE-690", "CWE-190"} <= set(rules)
    assert rules["CWE-476"]["shortDescription"]["text"] == "CWE-476: NULL pointer dereference"


def test_the_case_files_say_what_was_proven_and_carry_no_write_arithmetic():
    rc, text, _ = _scan(evidence=EVIDENCE, fmt="cases")
    null_case = text[text.index("# null dereference in parse()"):]
    null_case = null_case[:null_case.index("\n---\n")]
    assert "## The null definition and the dereference" in null_case
    assert "## The arithmetic" not in null_case and "every definition" in null_case
    int_case = text[text.index("# integer overflow in parse()"):]
    int_case = int_case[:int_case.index("\n---\n")] if "\n---\n" in int_case else int_case
    assert "## The integer arithmetic" in int_case and "## Guards on the path" not in int_case


def test_decide_is_a_proof_only_when_it_says_so():
    assert N.decide(NULL_LIT)[0] == 1
    assert N.decide(dict(NULL_LIT, every=False))[1] == N.SOME_PATH
    # a null only handed to a callee (a reference out-parameter is not even that,
    # the query drops it) is a candidate: the callee may test it
    assert N.decide(dict(NULL_LIT, direct=False))[:2] == (None, N.INTO_CALLEE)
    assert N.decide(dict(NULL_CALL, checked_elsewhere=True))[1] == N.CHECKED_ELSEWHERE
    assert I.decide(INT_DEF)[0] == 1
    assert I.decide(dict(INT_DEF, certainty="guarded"))[:2] == (None, I.GUARDED)
    assert I.decide(dict(INT_DEF, direction="underflow"))[2] == "CWE-191"
    # a definite truncation on conversion, and a definite unsigned wrap, are defined
    # behaviour: candidates, never proofs (`-(unsigned short)n` to a 16-bit field)
    assert I.decide(dict(INT_DEF, converted=True))[:2] == (None, I.TRUNCATED)
    assert I.decide(dict(INT_DEF, arith_signed=False, signed=False))[:2] == (None, I.UNSIGNED_WRAP)
    # checked-elsewhere is this very value tested somewhere else; most other calls
    # testing the callee's result is its own tier; a callee nobody tests ranks lowest
    assert N.decide(dict(NULL_CALL, callee_calls=5, callee_tested=3))[1] == N.CALLERS_CHECK
    assert N.decide(dict(NULL_CALL, callee_calls=5, callee_tested=1))[1] == N.UNCHECKED
    never = N.record_from_evidence(dict(NULL_CALL, callee_calls=9, callee_tested=0))
    assert never["triage"] < N.record_from_evidence(NULL_CALL)["triage"]
    assert N.record_from_evidence(dict(NULL_CALL, callee_calls=5, callee_tested=3))["triage"] \
        > N.record_from_evidence(NULL_CALL)["triage"]
    # an allocator's null ranks below a lookup's
    alloc = N.record_from_evidence(dict(NULL_CALL, callee="malloc"))
    lookup = N.record_from_evidence(NULL_CALL)
    assert alloc["triage"] < lookup["triage"]
    # an unsigned wrap ranks below a signed overflow of the same tier
    signed = I.record_from_evidence(dict(INT_INPUT, signed=True))
    assert I.record_from_evidence(INT_INPUT)["triage"] < signed["triage"]


def test_integer_split_keeps_memory_feeding_sites_by_default():
    rc, text, _ = _scan(evidence=EVIDENCE)
    ints = {f["line"]: f for f in _findings(json.loads(text), ("CWE-190", "CWE-191"))}
    assert set(ints) == {4, 5}
    assert ints[4]["evidence"]["integer"]["feeds"] == ["allocation-size"]
    rc, text, _ = _scan(evidence=EVIDENCE, extra=["--with", "integer"])
    doc = json.loads(text)
    ints = {f["line"]: f for f in _findings(doc, ("CWE-190", "CWE-191"))}
    assert set(ints) == {4, 5, 6}
    # the same tier ranks lower when nothing in the function takes the result
    assert ints[6]["triage"] < ints[4]["triage"]
    assert "integer" in doc["run_provenance"]["classes"]


def test_candidate_id_is_stable_and_names_the_place():
    ids = []
    for _ in range(2):
        rc, text, _ = _scan(evidence=EVIDENCE)
        doc = json.loads(text)
        ids.append([f["evidence"]["candidate_id"] for f in doc["findings"]])
    assert ids[0] == ids[1] and all(len(i) == 16 for i in ids[0])
    rec = {"path": "a.c", "line": 5, "function": "parse", "cwe": "CWE-190"}
    assert EV.candidate_id(rec) == EV.candidate_id(dict(rec, col=9, triage=0.1))
    assert EV.candidate_id(rec) != EV.candidate_id(dict(rec, line=6))


def test_run_provenance_is_complete_in_json_and_sarif():
    rc, text, _ = _scan(evidence=EVIDENCE)
    prov = json.loads(text)["run_provenance"]
    for k in ("cull_version", "codeql_version", "pack_sha256", "db_sha256", "diff_sha256",
              "entry", "classes", "evidence_version", "escalate", "dropped", "degraded",
              "seconds"):
        assert k in prov, k
    assert prov["pack_sha256"] and prov["classes"][:2] == ["memory-safety", "null"]
    assert prov["classes"][2] == "integer-memory" and prov["degraded"] is False
    rc, text, _ = _scan(evidence=EVIDENCE, fmt="sarif-bug-candidates")
    run = json.loads(text)["runs"][0]
    assert run["properties"]["cull/v1:provenance"]["pack_sha256"] == prov["pack_sha256"]
    res = run["results"][0]
    assert res["properties"]["cull/v1"]["candidate_id"] == \
        res["properties"]["evidence"]["candidate_id"] == res["partialFingerprints"]["cullCandidateV1"]


def test_candidate_id_formula_is_frozen():
    """Consumers recompute the id (and may check that the two agree):
    sha256 over UTF-8 "rule|path|line|function", first 16 hex digits; rule is
    cull/<family> or another query set's rule id; a missing path or function
    is "", a missing line 0. Changing any of this breaks every consumer."""
    assert EV.candidate_id({"path": "src/chunk.c", "line": 88, "function": "copy_chunk",
                            "cwe": "CWE-787"}) == "d6145ac3250782fb"
    assert EV.candidate_id({"path": "a.c", "line": 5, "function": "f", "cwe": "CWE-476",
                            "external": {"rule": "cpp/missing-null-test"}}) == "d4f879f70c6b4d8e"
    assert EV.candidate_id({"cwe": "CWE-787"}) == "c57b4e446f10fa75"


def test_null_by_flow_shapes_are_candidates_with_their_own_tiers():
    """NullFlowEvidence.ql's kinds: a field set NULL on a path in the same
    function and a literal NULL argument rank with the null family's
    candidates; a dereference after a link step ranks far lower (such walks
    are common and mostly safe by the list's invariant). None is a proof."""
    base = dict(NULL_LIT, every=False, checked_elsewhere=False, callee="")
    field = N.decide(dict(base, kind="field-null-local", var="c.buf", source_text="... = ..."))
    arg = N.decide(dict(base, kind="null-arg", var="ms", source_function="caller"))
    step = N.decide(dict(base, kind="link-step", var="mpe", direct=False))
    assert [t[:3] for t in (field, arg, step)] == [
        (None, N.FIELD_ON_PATH, "CWE-476"), (None, N.NULL_ARG, "CWE-476"),
        (None, N.LINK_STEP, "CWE-476")]
    assert "caller" in arg[4] and "by the callee" in step[4]
    rec = {k: N.record_from_evidence(dict(base, kind=k, var="v"))["triage"]
           for k in ("field-null-local", "null-arg", "link-step")}
    assert rec["field-null-local"] == rec["null-arg"] > rec["link-step"]
    assert N.record_from_evidence(dict(NULL_CALL))["triage"] > rec["link-step"]


def test_checked_after_use_is_a_candidate_ranked_with_the_flow_shapes():
    """A parameter dereferenced, then tested for NULL later in the same
    function. The function's own test says it can be NULL; not a proof."""
    base = dict(NULL_LIT, every=False, checked_elsewhere=False, callee="")
    got = N.decide(dict(base, kind="checked-after-use", var="ms", use_text="ms->magwarn",
                        source_line=12, source_text="ms"))
    assert got[:3] == (None, N.CHECKED_AFTER, "CWE-476")
    assert "line 12" in got[4] and "further on" in got[4]
    rec = N.record_from_evidence(dict(base, kind="checked-after-use", var="v"))
    assert rec["triage"] == N.record_from_evidence(dict(base, kind="null-arg", var="v"))["triage"]


def test_enum_as_pointer_ranks_above_the_flow_shapes():
    """An enum value cast to a pointer and dereferenced; not a proof."""
    base = dict(NULL_LIT, every=False, checked_elsewhere=False, callee="")
    got = N.decide(dict(base, kind="enum-as-pointer", var="result", use_text="*(int *)result",
                        source_text="result"))
    assert got[:3] == (None, N.ENUM_PTR, "CWE-476")
    rec = N.record_from_evidence(dict(base, kind="enum-as-pointer", var="v"))
    assert rec["triage"] > N.record_from_evidence(dict(base, kind="null-arg", var="v"))["triage"]
