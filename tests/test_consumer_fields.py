"""What a consumer (a consumer's intake) reads per result and per run, decided by
cull rather than guessed downstream: reach_tier, call_chain, confidence,
sink_class, access, why, position, one degraded flag, and a candidate_id
whose formula is frozen."""
import _testpacks  # noqa: F401  (the tests' pack configuration)
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "src"))

from cull import evidence_record as EV                    # noqa: E402
from cull import reach as RCH                             # noqa: E402
from test_null_integer import EVIDENCE                    # noqa: E402
from test_staged import _scan                             # noqa: E402

BAG = ("candidate_id", "position", "reach_tier", "confidence", "sink_class", "access",
       "call_chain", "input_hints")


def test_reach_tiers_rank_only_and_the_chain_starts_at_the_entry():
    recs = [{"function": f} for f in ("parse", "decode", "orphan", "LLVMFuzzerTestOneInput")]
    direct = [("LLVMFuzzerTestOneInput", "main_loop"), ("main_loop", "parse")]
    every = direct + [("parse", "decode")]          # decode only through a pointer
    got = RCH.annotate(recs, direct, every, ["LLVMFuzzerTestOneInput", "main"])
    by = {r["function"]: r for r in recs}
    assert by["parse"]["reach_tier"] == "harness"
    assert by["parse"]["call_chain"] == ["LLVMFuzzerTestOneInput", "main_loop", "parse"]
    assert by["decode"]["reach_tier"] == "indirect"
    assert by["decode"]["call_chain"][-2:] == ["parse", "decode"]
    assert by["orphan"]["reach_tier"] == "none-found" and by["orphan"]["call_chain"] is None
    assert by["LLVMFuzzerTestOneInput"]["call_chain"] == ["LLVMFuzzerTestOneInput"]
    assert len(recs) == 4 and got["entries"] == ["LLVMFuzzerTestOneInput"]
    # no entry point in the database: nothing established, null
    recs = [{"function": "parse"}]
    RCH.annotate(recs, direct, every, ["no_such_entry"])
    assert recs[0]["reach_tier"] is None and recs[0]["call_chain"] is None


def test_confidence_is_a_function_of_verdict_position_and_tier():
    c = RCH.confidence
    assert c("REPORT", 400, "none-found") == "high"
    assert c("ESCALATE", 5, "harness") == "high" and c("ESCALATE", 6, "harness") == "medium"
    assert c("ESCALATE", 20, "indirect") == "medium" and c("ESCALATE", 21, "harness") == "low"
    assert c("ESCALATE", 1, "none-found") == "low" and c("ESCALATE", 1, None) == "low"


def test_sink_class_in_asan_words():
    sc = EV.sink_class
    assert sc({}, "CWE-787", {"storage": "heap block"}) == "heap-buffer-overflow"
    assert sc({}, "CWE-125", {"storage": "stack array"}) == "stack-buffer-overflow"
    assert sc({}, "CWE-787", {"storage": "global array"}) == "global-buffer-overflow"
    assert sc({}, "CWE-787", {"storage": "struct member"}) is None
    assert sc({}, "CWE-416", {}) == "heap-use-after-free" and sc({}, "CWE-415", {}) == "double-free"
    assert sc({}, "CWE-476", {}) == "segv" and sc({}, "CWE-690", {}) == "segv"
    assert sc({}, "CWE-190", {"feeds": ["allocation-size"]}) == "heap-buffer-overflow"
    assert sc({}, "CWE-190", {"feeds": ["index"]}) is None
    assert sc({"external": {"cwes": ["416"]}}, "CWE-416", {}) == "heap-use-after-free"
    assert EV.access({}, "CWE-787") == "write" and EV.access({}, "CWE-125") == "read"
    assert EV.access({}, "CWE-416") is None


def test_candidate_id_formula_is_frozen():
    """Consumers recompute it and check the two agree: sha256 over the UTF-8 of
    rule|path|line|function, first 16 hex digits; a missing path or function
    is "", a missing line 0."""
    assert EV.candidate_id({"path": "src/chunk.c", "line": 88, "function": "copy_chunk",
                            "cwe": "CWE-787"}) == "d6145ac3250782fb"
    assert EV.candidate_id({"path": "a.c", "line": 5, "function": "f", "cwe": "CWE-476",
                            "external": {"rule": "cpp/missing-null-test"}}) == "d4f879f70c6b4d8e"
    assert EV.candidate_id({"cwe": "CWE-787"}) == "c57b4e446f10fa75"


def test_the_sarif_bag_is_complete_ordered_and_null_never_absent():
    rc, text, _ = _scan(evidence=EVIDENCE, fmt="sarif-bug-candidates")
    run = json.loads(text)["runs"][0]
    results = run["results"]
    assert [r["properties"]["cull/v1"]["position"] for r in results] == \
        list(range(1, len(results) + 1))
    for r in results:
        bag = r["properties"]["cull/v1"]
        assert all(k in bag for k in BAG), sorted(set(BAG) - set(bag))
        assert bag["confidence"] in ("high", "medium", "low")
        ev = r["properties"]["evidence"]
        assert EV.validate(ev) == [] and ev["version"] == "1.9.0"
        assert ev["why"] and r["message"]["text"].endswith(ev["why"])
        if ev["verdict"] == "REPORT":
            assert bag["confidence"] == "high"
    prov = run["properties"]["cull/v1:provenance"]
    assert prov["degraded"] is False and prov["score_version"] == 1
    assert set(prov["reach_tiers"]) == {"harness", "indirect", "none-found", "null"}


def test_input_hints_escape_and_order():
    from cull import hints as H
    assert H.escape(b'IHDR') == "IHDR" and H.escape(b'\x89PNG') == "\\x89PNG"
    assert H.escape(b'a"b\\') == 'a\\"b\\\\'
    objs = [{"function": "parse", "path": "a.c", "line": 3, "kind": "text", "value": "IHDR",
             "width": 8, "tainted": True},
            {"function": "parse", "path": "a.c", "line": 4, "kind": "int", "value": "20568",
             "width": 2, "tainted": True},
            {"function": "parse", "path": "a.c", "line": 5, "kind": "int", "value": "0",
             "width": 4, "tainted": True},
            {"function": "parse", "path": "a.c", "line": 6, "kind": "int", "value": "60",
             "width": 1, "tainted": False},
            {"function": "main", "path": "m.c", "line": 9, "kind": "text", "value": "-v",
             "width": 8, "tainted": False}]
    by = H.by_function(objs)
    recs = [{"function": "parse", "call_chain": ["main", "parse"]}, {"function": "other"}]
    assert H.annotate(recs, by) == 1
    hs = recs[0]["input_hints"]
    vals = [h["value"] for h in hs]
    assert vals[0] == "IHDR" and set(vals[1:3]) == {"XP", "PX"}      # 0x5058 both orders
    assert "<" in vals and "-v" in vals and "00000000" not in [h["hex"] for h in hs]
    assert all(h["encoding"] == "text" and bytes.fromhex(h["hex"]).decode() == h["value"]
               for h in hs)
    raw = H.by_function([{"function": "f", "path": "a.c", "line": 1, "kind": "int",
                          "value": str(0x89504E47), "width": 4, "tainted": True},
                         {"function": "f", "path": "a.c", "line": 2, "kind": "text",
                          "value": 'a"b', "width": 8, "tainted": True}])["f"]
    be = [h for h in raw if h["hex"] == "89504e47"][0]
    assert be["encoding"] == "escaped" and be["value"] == "\\x89PNG"
    q = [h for h in raw if h["kind"] == "text"][0]
    assert q["encoding"] == "text" and q["value"] == 'a"b' and q["hex"] == "612262"
    assert vals.index("<") > vals.index("XP") and recs[1]["input_hints"] == []
    assert "input reaches" in recs[0]["input_hints"][0]["why"]


def test_input_hints_reach_the_sarif_bag():
    ev = dict(EVIDENCE, hints=[{"role": "input-hint", "function": "parse", "path": "a.c", "line": 3, "kind": "text",
                                "value": "IHDR", "width": 8, "tainted": True}])
    rc, text, _ = _scan(evidence=ev, fmt="sarif-bug-candidates")
    res = json.loads(text)["runs"][0]["results"]
    parse = [r for r in res if r["properties"]["evidence"]["location"]["function"] == "parse"]
    assert parse and all(r["properties"]["cull/v1"]["input_hints"][0]["value"] == "IHDR"
                         for r in parse)
    rc, text, _ = _scan(evidence=ev, fmt="sarif-bug-candidates",
                        extra=["--without", "input-hints"])
    res = json.loads(text)["runs"][0]["results"]
    assert all(r["properties"]["cull/v1"]["input_hints"] is None for r in res)


def test_entries_prefer_the_fuzz_entry_over_other_programs_main():
    # A project that builds a server and a manager next to its fuzz harness has
    # a `main` per program; the harness never runs them, so walking from them
    # marks code the harness cannot reach as harness-reached.
    from cull.reach import resolve_entries
    graph = {"LLVMFuzzerTestOneInput", "json_parse", "main", "init_udprelay"}
    assert resolve_entries(None, graph) == ["LLVMFuzzerTestOneInput"]
    assert resolve_entries(None, {"main", "parse"}) == ["main"]          # no harness: main
    assert resolve_entries(["main", "worker"], graph) == ["main", "worker"]   # --entry wins
    edges = [("LLVMFuzzerTestOneInput", "json_parse"), ("main", "init_udprelay")]
    recs = [{"function": "json_parse"}, {"function": "init_udprelay"}]
    RCH.annotate(recs, edges, edges, resolve_entries(None, graph))
    assert recs[0]["reach_tier"] == "harness"
    assert recs[1]["reach_tier"] == "none-found"
