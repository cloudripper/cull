"""Layer 2 for the lifetime family: decide(), the SARIF reader and the record."""
import _testpacks  # noqa: F401  (the tests' pack configuration)
import html
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from cull.extract import lifetime_evidence as L  # noqa: E402


def _ev(**kw):
    ev = {"role": "free-evidence", "path": "src/a.c", "function": "f", "function_line": 3,
          "line": 9, "col": 5, "use_text": "*p", "use_kind": "dereference",
          "freed_expr": "p", "free_line": 7, "free_text": "free(p)", "via": "",
          "always": True, "relation": "dominates", "same_value": True}
    ev.update(kw)
    return ev


def test_dominating_direct_free_is_proven():
    v, tier, reasons, why = L.decide(_ev())
    assert v == 1 and tier == L.PROVEN
    assert "use after free" in why and "every path" in why


def test_second_free_is_a_double_free():
    v, tier, _, why = L.decide(_ev(use_kind="free", use_text="free(p)"))
    assert v == 1 and tier == L.PROVEN and "double free" in why


def test_index_and_member_uses_count_as_dereferences():
    for kind in ("index", "member"):
        v, tier, _, _ = L.decide(_ev(use_kind=kind))
        assert (v, tier) == (1, L.PROVEN), kind


def test_free_on_some_path_is_refused_with_the_branch_condition():
    v, tier, reasons, why = L.decide(_ev(relation="reaches"))
    assert v is None and tier == L.SOME_PATH
    assert "branch condition decides" in why and "merge" not in why


def test_merged_value_is_named_in_the_why():
    v, tier, _, why = L.decide(_ev(relation="reaches", same_value=False))
    assert (v, tier) == (None, L.SOME_PATH) and "merge of paths" in why


def test_callee_that_frees_on_some_paths_is_refused_in_callee():
    v, tier, _, why = L.decide(_ev(via="release", always=False))
    assert (v, tier) == (None, L.IN_CALLEE)
    assert "inside the callee" in why and "on some of its paths" in why


def test_callee_that_always_frees_is_proven_and_named():
    v, tier, _, why = L.decide(_ev(via="release", always=True))
    assert (v, tier) == (1, L.PROVEN) and "a call to `release`" in why


def test_argument_deref_always_is_a_dereference_by_the_callee():
    v, tier, _, why = L.decide(_ev(use_kind="argument-deref", deref_always=True))
    assert (v, tier) == (1, L.PROVEN) and "dereferenced by the callee" in why


def test_argument_deref_on_some_callee_paths_is_in_callee():
    v, tier, reasons, _ = L.decide(_ev(use_kind="argument-deref", deref_always=False))
    assert (v, tier) == (None, L.IN_CALLEE)
    assert any("dereferences the argument on some" in r for r in reasons)


def test_passed_or_returned_is_not_a_use_here():
    v, tier, _, why = L.decide(_ev(use_kind="argument"))
    assert (v, tier) == (None, L.PASSED) and "passed" in why
    v, tier, _, why = L.decide(_ev(use_kind="return"))
    assert (v, tier) == (None, L.PASSED) and "returned" in why


def test_place_free_names_the_place_and_the_callee():
    ev = _ev(use_text="buf", freed_expr="call to ctx_drop", free_text="call to ctx_drop",
             via="ctx_drop", place="the member buf of c", use_kind="index")
    v, tier, _, why = L.decide(ev)
    assert (v, tier) == (1, L.PROVEN)
    assert why.startswith("`the member buf of c` is used here")
    assert "a call to `ctx_drop`, which frees the member buf of c)" in why


def test_call_use_that_frees_the_place_again_is_a_double_free():
    ev = _ev(use_text="call to ctx_drop", use_kind="free", use_place="the member buf of c",
             freed_expr="buf")
    v, tier, _, why = L.decide(ev)
    assert (v, tier) == (1, L.PROVEN)
    assert "freed again by the callee" in why and "double free" in why


def test_passed_wins_over_dominance():
    # A dominating free before a call is still not a dereference at this point.
    v, tier, _, _ = L.decide(_ev(use_kind="argument", relation="dominates"))
    assert (v, tier) == (None, L.PASSED)


def _sarif(objs, rule="cull/free-evidence"):
    text = "\n".join(html.escape(json.dumps(o)) for o in objs)
    return {"runs": [{"results": [{"ruleId": rule, "message": {"text": text}}]}]}


def test_sarif_reader_keeps_free_evidence_and_dedups():
    a = _ev()
    b = _ev(line=12, use_text="p[1]", use_kind="index")
    other = dict(_ev(), role="write-evidence")
    sarif = _sarif([a, a, b, other])
    out = L.evidence_from_sarif(sarif, html.unescape)
    assert [o["line"] for o in out] == [9, 12]
    assert all(o["role"] == "free-evidence" for o in out)


def test_sarif_reader_ignores_other_rules_and_bad_json():
    sarif = _sarif([_ev()], rule="cull/write-evidence")
    assert L.evidence_from_sarif(sarif, html.unescape) == []
    sarif = {"runs": [{"results": [{"ruleId": "x/free-evidence",
                                    "message": {"text": "{not json"}}]}]}
    assert L.evidence_from_sarif(sarif, html.unescape) == []


def test_proven_record_reports_with_full_score():
    r = L.record_from_evidence(_ev(), reachability="input")
    assert r["verdict"] == "REPORT" and r["arith_verdict"] == 1
    assert r["refusal"] == [] and r["state"]["extraction"]["sufficient"]
    assert r["state"]["cwe"] == "CWE-416" and r["operation"] == "use after free"
    assert r["layer2"] == "codeql-lifetime" and r["triage_tier_name"] == L.PROVEN
    assert r["triage"] == 1.0
    assert "untrusted input" in " ".join(r["triage_reasons"])
    assert r["flow"]["candidates"][0]["reachability"] == "input"
    assert "freed at line 7" in r["sink_expr"]


def test_double_free_record_carries_cwe_415():
    r = L.record_from_evidence(_ev(use_kind="free"))
    assert r["state"]["cwe"] == "CWE-415" and r["operation"] == "double free"


def test_refused_record_has_the_tier_and_goes_to_the_escalate_band():
    r = L.record_from_evidence(_ev(relation="reaches"))
    assert r["verdict"] == "ESCALATE" and r["arith_verdict"] is None
    assert "lifetime family" in r["layer3_skipped"]
    assert r["refusal"] == ["lifetime_undecided"]
    assert r["state"]["extraction"]["refusal"][0]["code"] == "lifetime_undecided"
    assert r["triage_tier_name"] == L.SOME_PATH
    assert r["triage"] == round(0.70 * 0.55, 4)
    assert r["flow"]["candidates"] == []
    assert "no flow source" in " ".join(r["triage_reasons"])


def test_scores_order_by_tier_reach_and_test_code():
    proven = L.record_from_evidence(_ev(), "entry-point")["triage"]
    some = L.record_from_evidence(_ev(relation="reaches"), "entry-point")["triage"]
    callee = L.record_from_evidence(_ev(via="g", always=False), "entry-point")["triage"]
    passed = L.record_from_evidence(_ev(use_kind="argument"), "entry-point")["triage"]
    assert proven > some > callee > passed
    in_test = L.record_from_evidence(_ev(path="tests/t.c"), "entry-point")
    assert in_test["is_test_file"] and in_test["triage"] == round(proven / 2, 4)
    assert "in test code" in in_test["triage_reasons"]


def test_records_from_evidence_looks_reachability_up_by_path_and_line():
    objs = [_ev(), _ev(line=12)]
    rs = L.records_from_evidence(objs, {("src/a.c", 12): "harness"})
    assert rs[0]["flow"]["candidates"] == []
    assert rs[1]["flow"]["candidates"][0]["reachability"] == "harness"
    assert rs[1]["triage"] == 0.75


def test_a_dangling_place_is_refused_with_its_own_tier():
    """DanglingEvidence.ql: a place that outlives the function is freed and a path
    leaves without resetting it."""
    ev = _ev(use_kind="dangling", use_text="c->hostkey", place="c->hostkey",
             relation="exits", free_line=473, line=473,
             free_text="call to expression", freed_expr="c->hostkey",
             function="rekey")
    v, tier, reasons, why = L.decide(ev)
    assert v is None and tier == L.DANGLING
    assert "c->hostkey" in why and "double free" in why and "rekey()" in why
    rec = L.record_from_evidence(ev, reachability="harness")
    assert rec["operation"] == "dangling after free" and rec["verdict"] == "ESCALATE"
    assert rec["triage_tier_name"] == L.DANGLING
    some = L.record_from_evidence(_ev(relation="reaches"), reachability="harness")["triage"]
    callee = L.record_from_evidence(_ev(via="release", always=False), reachability="harness")["triage"]
    assert some > rec["triage"] > callee


def test_sarif_reader_takes_the_dangling_rule_too():
    obj = _ev(use_kind="dangling", place="*p", use_text="*p", relation="exits")
    sarif = {"runs": [{"results": [
        {"ruleId": "cull/cpp/cwe-416/dangling-free-evidence", "message": {"text": json.dumps(obj)}},
        {"ruleId": "cull/cpp/cwe-416/free-evidence", "message": {"text": json.dumps(_ev())}}]}]}
    got = L.evidence_from_sarif(sarif, lambda t: t)
    assert sorted(o["use_kind"] for o in got) == ["dangling", "dereference"]


def test_the_free_evidence_stage_runs_the_dangling_query():
    from cull import budget
    stage = dict((s, q) for s, q, _ in budget.STAGES["CWE-416"])["free-evidence"]
    assert stage == ["LifetimeEvidence.ql", "DanglingEvidence.ql", "OwnershipEvidence.ql",
                     "LinkedEvidence.ql"]


def test_a_list_node_freed_while_linked_is_its_own_undecided_tier():
    """LinkedEvidence.ql's record: never a REPORT, tier freed-while-linked,
    scored between dangling and borrowed, and the model names the kind."""
    from cull.extract import lifetime_evidence as L
    ev = {"role": "free-evidence", "path": "src/l.c", "line": 33, "col": 13, "function": "drop",
          "function_line": 28, "function_end_line": 37, "use_text": "n", "use_kind": "linked",
          "free_line": 33, "free_text": "call to free", "freed_expr": "n", "place": "item",
          "relation": "linked", "always": False}
    verdict, tier, reasons, why = L.decide(ev)
    assert verdict is None and tier == L.LINKED
    assert "without unlinking" in why and "drop()" in why
    assert L._BASE[L.BORROWED] < L._BASE[L.LINKED] < L._BASE[L.DANGLING]
    rec = L.record_from_evidence(ev)
    assert rec["triage_tier_name"] == L.LINKED
    assert rec["state"]["extraction"]["model"]["operation"] == "list member freed while linked"


def test_a_dangling_place_carries_its_other_sites_capped_home_file_first():
    """1.9.0: DanglingEvidence.ql's "sites" (every other access of the field or
    global) reach the record and the evidence: the stages a use after free
    needs, for a consumer that traces inputs through them."""
    from cull import evidence_record as EV
    many = ",".join("src/b.c:%d" % n for n in range(100, 140))
    ev = _ev(use_kind="dangling", place="s->key", use_text="s->key", relation="exits",
             sites={"store": "src/b.c:40,src/a.c:12,src/a.c:12", "read": many + ",src/a.c:30",
                    "free": "", "junk": "x"})
    got = L.sites(ev)
    assert got["store"] == ["src/a.c:12", "src/b.c:40"]          # deduped, the free's file first
    assert got["read"][0] == "src/a.c:30" and len(got["read"]) == L.SITES_MAX
    assert got["totals"] == {"store": 2, "read": 41, "free": 0}
    assert got["free"] == []
    rec = L.record_from_evidence(ev, reachability="harness")
    out = EV.build(rec)
    assert EV.validate(out) == []
    assert out["lifetime"]["place"] == "s->key" and out["lifetime"]["sites"] == got
    # the query lists the place's sites once, the free itself among them, at
    # most its own cap: cull drops the free's line and takes the totals from
    # the query's counts
    capped = _ev(use_kind="dangling", place="s->key", relation="exits",
                 sites={"store": "src/a.c:2", "read": "", "free": "src/a.c:9,src/c.c:5",
                        "counts": {"store": 350, "read": 0, "free": 2}})
    got = L.sites(capped)
    assert got["free"] == ["src/c.c:5"]
    assert got["totals"] == {"store": 350, "read": 0, "free": 1}
    # a `*p` place, and a use pairing, have no sites
    assert L.sites(_ev(use_kind="dangling", place="*p", sites=None)) is None
    assert EV.build(L.record_from_evidence(_ev()))["lifetime"]["sites"] is None


def test_a_borrowed_pointer_freed_by_a_caller_has_its_own_tiers():
    """W5 (list-ownership, recall 0 before): OwnershipEvidence.ql's return of a
    pointer the object owns, while a caller frees the result. The mixed form
    (a copy on another path) ranks with a dangling place; the plain getter
    below it."""
    ev = _ev(use_kind="ownership", place="n->content", use_text="n->content", relation="returned",
             line=16, free_line=16, function="get_content", mixed=True, freeing_calls=2, calls=5,
             always=False)
    v, tier, reasons, why = L.decide(ev)
    assert v is None and tier == L.BORROWED_MIXED
    assert "get_content() returns `n->content`" in why and "2 of its 5" in why and "allocated" in why
    plain = L.decide(dict(ev, mixed=False))
    assert plain[1] == L.BORROWED and "allocated" not in plain[3]
    rec = L.record_from_evidence(ev, reachability="harness")
    assert rec["operation"] == "borrowed pointer freed by a caller" and rec["verdict"] == "ESCALATE"
    low = L.record_from_evidence(dict(ev, mixed=False), reachability="harness")
    dang = L.record_from_evidence(_ev(use_kind="dangling", place="s->k", relation="exits"),
                                  reachability="harness")
    assert rec["triage"] == dang["triage"] > low["triage"]
