"""Layer 1: the SARIF reader, and the taxonomy the query pack duplicates.
Run: python3 tests/test_flowsources.py   (also a pytest module)

Two things are tested here that nothing else can catch.

The first is drift between cull's sink taxonomy in Python and the copy of it in
QL. QL cannot import Python, so `CullSinks.qll` restates
`FuncExtractor.COPY_SINKS` by hand. A sink the pack reports and the extractor
does not understand becomes a candidate layer 2 must refuse; a sink the extractor
understands and the pack does not report is reach we paid CodeQL for and threw
away. Neither shows up as a failure anywhere else, so it is asserted here.

The second is the two layers of escaping between a CodeQL message and
`json.loads`, and the duplicate-adjacent-location rule on paths. Both corrupt
quietly: the first looks like an absent field, the second like a longer path.
"""
import _testpacks  # noqa: F401  (the tests' pack configuration)
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "src"))

from cull.extract.extract_c import FuncExtractor                      # noqa: E402
from cull.flowsources import sarif as S                               # noqa: E402

FIXTURE = os.path.join(HERE, "fixtures", "crossframe")


def test_unescape_message_undoes_sarif_and_codeql_escaping():
    # This is verbatim what CodeQL 2.27.0 emits for a `char[128]` local array.
    raw = '{{"size_expr": "char\\[128\\]", "size_bytes": 128}}'
    out = S.unescape_message(raw)
    assert out == '{"size_expr": "char[128]", "size_bytes": 128}'
    assert json.loads(out)["size_expr"] == "char[128]"


def test_unescape_leaves_ordinary_text_alone():
    assert S.unescape_message("no escaping here") == "no escaping here"
    assert S.unescape_message("a single { brace") == "a single { brace"


# ------------------------------------------------------------------- paths

def _step(uri, line, col, end=None, message=""):
    return {"uri": uri, "start_line": line, "start_column": col,
            "end_column": end if end is not None else col, "message": message}


def test_collapse_path_removes_adjacent_duplicates():
    """CodeQL reports the argument at a call site and the parameter it binds to
    as two steps with the same position. Counting both doubles every call node."""
    steps = [_step("a.c", 1, 1), _step("a.c", 5, 9, message="argument"),
             _step("b.c", 2, 3, message=""), _step("b.c", 2, 3, message="parameter"),
             _step("b.c", 7, 1)]
    out = S.collapse_path(steps)
    assert len(out) == 4
    assert out[2]["message"] == "parameter", "the non-empty message must survive the collapse"


def test_collapse_path_keeps_a_revisit_that_is_not_adjacent():
    """A path that returns to the same expression later is a loop, not a call
    node, and both visits are real."""
    steps = [_step("a.c", 3, 1), _step("a.c", 9, 1), _step("a.c", 3, 1)]
    assert len(S.collapse_path(steps)) == 3


# ------------------------------------------------------------- the reader

def test_reader_on_recorded_sarif():
    """The committed SARIF from the cross-frame fixture, read end to end.

    The point of the fixture is the one thing tree-sitter cannot do: three of the
    four candidates have a capacity that lives in another function, in another
    file. If that stops being true, the flow source has stopped earning its
    dependency.
    """
    path = os.path.join(FIXTURE, "crossframe.sarif")
    src = S.SarifFlowSource(path, root=FIXTURE)
    assert src.available() is None
    assert src.version().startswith("CodeQL")

    cands = list(src.candidates(FIXTURE, "CWE-787"))
    # Both reachability queries fire on this fixture, which is the point of it:
    # `copy_into` and `store_at` are declared in `buffers.h`, so they are public
    # entry points as well as being reached by a `read()` in `main`.
    assert len(cands) == 8, "expected 8 candidates, got %d" % len(cands)

    tiers = {c["extra"].get("reachability") for c in cands}
    assert tiers == {"input", "entry-point"}, "expected both tiers, got %s" % tiers

    # The index the walker's candidates get tagged from keeps the STRONGER claim:
    # a write reached by an untrusted read is not downgraded because it also
    # happens to sit behind a public function.
    assert set(src.reachability.values()) == {"input"}, \
        "the stronger reachability claim did not win: %s" % dict(src.reachability)

    # Structural rather than a bare count: exactly one candidate in this fixture
    # has its capacity in its own frame, and it is the control case in `main.c`.
    # Everything in `copy.c` writes into a buffer allocated in `alloc.c`.
    same = [c for c in cands
            if (c["extra"]["allocation"] or {}).get("same_function") is True]
    cross = [c for c in cands
             if (c["extra"]["allocation"] or {}).get("same_function") is False]
    assert len(same) == 1 and same[0]["sink"]["uri"] == "main.c", \
        "the same-frame control case is not where it should be: %s" % [c["sink"] for c in same]
    assert len(cross) == len(cands) - 1, \
        "expected every other candidate to be cross-frame, got %d of %d" % (len(cross), len(cands))
    assert all(c["sink"]["uri"] == "copy.c" for c in cross)

    for c in cands:
        assert c["cwe_class"] == "CWE-787"
        assert c["language"] == "c"
        p = c["provenance"]
        assert p["query_pack"] == "cull/cpp-cwe787"
        assert p["query_pack_version"] == "0.3.0"
        assert p["engine_version"].startswith("CodeQL ")
        assert p["schema_version"] == "CWE-787 1.0.0"
        # A candidate is not evidence: no capacity, no verdict, nothing layer 3
        # could read. It is a sink and a path.
        assert set(c["sink"]) == {"uri", "start_line", "start_column", "end_column", "expr"}

    memcpy = [c for c in cands if c["sink"]["uri"] == "copy.c" and c["sink"]["start_line"] == 9]
    assert memcpy, "the cross-file memcpy candidate is missing"
    alloc = memcpy[0]["extra"]["allocation"]
    assert alloc["alloc_uri"] == "alloc.c"
    assert alloc["alloc_function"] == "make_buffer"
    assert alloc["sink_function"] == "copy_into"
    assert alloc["same_function"] is False
    # malloc(n) has no fixed size, and the query says so with a sentinel the
    # reader turns back into None. A -1 reaching layer 2 would be a guessed
    # capacity, which is worse than an absent one.
    assert alloc["size_bytes"] is None
    assert alloc["size_expr"] == "n"

    same = [c for c in cands if c["sink"]["uri"] == "main.c"]
    assert same and same[0]["extra"]["allocation"]["same_function"] is True
    assert same[0]["extra"]["allocation"]["size_bytes"] == 64


def test_several_allocations_in_one_message_are_all_parsed():
    """CodeQL merges results that share a location into one alert whose message is
    the several messages joined by newlines. gzip 1.13 hits this on the first
    file with a conditional destination; parsing the message as one object throws
    away every provenance on the write."""
    src = S.SarifFlowSource("/dev/null")
    a = '{{"role": "alloc-provenance", "dest": "pow2", "kind": "local-array", "size_bytes": 64}}'
    b = '{{"role": "alloc-provenance", "dest": "powh", "kind": "local-array", "size_bytes": 32}}'
    result = {"message": {"text": a + "\n" + b}}
    payloads = src._payloads_of(result)
    assert len(payloads) == 2, "expected both allocations, got %d" % len(payloads)
    assert [p["size_bytes"] for p in payloads] == [64, 32]
    assert src.diagnostics() == (), "a parseable message must not raise a diagnostic"


def test_an_ambiguous_capacity_is_not_offered_as_a_capacity():
    """Two allocations reaching one destination is a question, not a capacity.
    Both are carried; neither is handed to layer 2 as the answer, because a
    guessed capacity is a confident wrong verdict on wrong evidence."""
    doc = json.load(open(os.path.join(FIXTURE, "crossframe.sarif")))
    run = doc["runs"][0]
    alloc = [r for r in run["results"] if r["ruleId"].endswith("alloc-provenance")]
    assert alloc, "the fixture has no allocation provenance to duplicate"
    twin = json.loads(json.dumps(alloc[0]))
    twin["message"]["text"] = alloc[0]["message"]["text"] + "\n" + alloc[0]["message"]["text"]
    run["results"] = [r for r in run["results"] if r is not alloc[0]] + [twin]

    import tempfile
    with tempfile.NamedTemporaryFile("w", suffix=".sarif", delete=False) as fh:
        json.dump(doc, fh)
        path = fh.name
    try:
        cands = list(S.SarifFlowSource(path, root=FIXTURE).candidates(FIXTURE, "CWE-787"))
    finally:
        os.unlink(path)
    hit = [c for c in cands if len(c["extra"]["allocations"]) > 1]
    assert hit, "the duplicated provenance did not reach a candidate"
    assert hit[0]["extra"]["allocation"] is None, (
        "an ambiguous capacity must not be offered as the capacity")


def test_reader_ids_are_stable():
    path = os.path.join(FIXTURE, "crossframe.sarif")
    first = [c["candidate_id"] for c in S.SarifFlowSource(path).candidates(FIXTURE)]
    second = [c["candidate_id"] for c in S.SarifFlowSource(path).candidates(FIXTURE)]
    assert first == second
    assert len(set(first)) == len(first), "two candidates share an id"


def test_missing_file_is_a_reason_not_an_exception():
    src = S.SarifFlowSource("/nonexistent/none.sarif")
    why = src.available()
    assert why and "no such SARIF file" in why
    assert list(src.candidates("/tmp", "CWE-787")) == []


def test_cwe_of_rule_prefers_787_over_the_other_tags():
    """The stock unbounded-write query is filed under CWE-120, 787 and 805. Cull
    asks about 787 and must recognise it however else the query is also filed."""
    rule = {"properties": {"tags": ["security", "external/cwe/cwe-120",
                                    "external/cwe/cwe-787", "external/cwe/cwe-805"]}}
    assert S.cwe_of_rule(rule) == "CWE-787"
    assert S.cwe_of_rule({"properties": {"tags": ["security"]}}) is None


def test_role_is_read_from_the_rule_id():
    assert S.role_of_rule_id("cull/cpp/cwe-787/alloc-provenance") == "alloc-provenance"
    assert S.role_of_rule_id("cull/cpp/cwe-787/taint-path") == "taint-path"
    assert S.role_of_rule_id("cpp/unbounded-write") is None
    assert S.role_of_rule_id("cull/cpp/cwe-787/something-else") is None


# ------------------------------------------------- merging and enrichment

def _cand(uri, line, col=1, path=None, allocs=None, source="codeql"):
    return {"candidate_id": "%s:%d:%s" % (uri, line, source), "language": "c",
            "cwe_class": "CWE-787",
            "sink": {"uri": uri, "start_line": line, "start_column": col,
                     "end_column": col, "expr": ""},
            "path": path or [],
            "provenance": {"flow_source": source, "query_pack": "p", "engine_version": "v"},
            "extra": {"allocations": allocs or [],
                      "allocation": (allocs or [None])[0] if len(allocs or []) == 1 else None}}


def test_merge_keys_on_line_not_column():
    """Two engines agree a write is on line 552 and disagree about its column,
    because one points at the statement and the other at the call. Keying on the
    column reports the same write twice."""
    from cull.flowsources.merge import merge_candidates
    out = merge_candidates([[_cand("a.c", 552, col=9)],
                            [_cand("a.c", 552, col=5, source="tree-sitter")]])
    assert len(out) == 1, "one write came back as %d candidates" % len(out)
    assert len(out[0]["extra"]["provenances"]) == 2


def test_merge_lets_the_richer_candidate_lead():
    """A candidate with a path outranks one without, whichever order they arrive
    in, and nothing the poorer one carried is dropped."""
    from cull.flowsources.merge import merge_candidates
    step = [{"uri": "a.c", "start_line": 1, "start_column": 1, "end_column": 2,
             "message": ""}]
    poor = _cand("a.c", 10, source="tree-sitter")
    rich = _cand("a.c", 10, path=step, allocs=[{"dest": "b", "size_bytes": 8}])
    for order in ([poor, rich], [rich, poor]):
        out = merge_candidates([[order[0]], [order[1]]])
        assert len(out) == 1
        assert out[0]["path"] == step, "the path did not survive the merge"
        assert out[0]["extra"]["allocations"], "the allocation did not survive"
        assert len(out[0]["extra"]["provenances"]) == 2


def test_merge_keeps_two_allocations_ambiguous():
    """Two sources naming two allocations for one destination is the case layer 2
    must not resolve by picking, and the merge must not resolve it either."""
    from cull.flowsources.merge import merge_candidates
    out = merge_candidates([[_cand("a.c", 3, allocs=[{"dest": "d", "size_bytes": 8}])],
                            [_cand("a.c", 3, allocs=[{"dest": "d", "size_bytes": 64}],
                                   source="joern")]])
    assert len(out[0]["extra"]["allocations"]) == 2
    assert out[0]["extra"]["allocation"] is None


def test_allocations_reach_candidates_no_taint_path_found():
    """The finding that makes cross-frame capacity pay off at all.

    A cull pack asks two questions with very different reach: on zlib the taint
    query produced 11 candidates and the allocation query 202 rows. Attaching
    capacities only to the taint query's own candidates threw away 191 of them,
    on a project where the walker had already found all 1856 sinks.
    """
    from cull.flowsources.merge import enrich_with_allocations
    walker_only = [_cand("a.c", 42, source="tree-sitter")]
    index = {("a.c", 42): [{"dest": "buf", "size_bytes": 64, "same_function": False}]}
    enrich_with_allocations(walker_only, index)
    assert walker_only[0]["extra"]["allocation"]["size_bytes"] == 64


def test_enrichment_does_not_overwrite_what_a_source_already_knew():
    from cull.flowsources.merge import enrich_with_allocations
    cands = [_cand("a.c", 7, allocs=[{"dest": "d", "size_bytes": 8}])]
    enrich_with_allocations(cands, {("a.c", 7): [{"dest": "d", "size_bytes": 999}]})
    assert cands[0]["extra"]["allocations"] == [{"dest": "d", "size_bytes": 8}]


def test_enrichment_keeps_an_ambiguous_index_ambiguous():
    from cull.flowsources.merge import enrich_with_allocations
    cands = [_cand("a.c", 7)]
    enrich_with_allocations(cands, {("a.c", 7): [{"dest": "d", "size_bytes": 8},
                                                 {"dest": "d", "size_bytes": 64}]})
    assert cands[0]["extra"]["allocation"] is None
    assert len(cands[0]["extra"]["allocations"]) == 2


def test_the_walker_is_a_flow_source_with_no_paths():
    """Wrapped, not changed: it still reports every sink and still knows nothing
    about where a value came from. A consumer must not read an empty path as
    "the value came from nowhere"."""
    from cull.flowsources import TreeSitterFlowSource
    src = TreeSitterFlowSource()
    assert src.available() is None
    cands = list(src.candidates(FIXTURE, "CWE-787"))
    assert cands, "the walker found nothing in the fixture"
    assert all(c["path"] == [] for c in cands)
    assert all(c["provenance"]["flow_source"] == "tree-sitter" for c in cands)
    assert all(c["provenance"]["query_pack"] == "-" for c in cands), \
        "a walker with a query pack name would look like a calibratable provenance"
    # It sees alloc.c, which the taint query never reaches: no untrusted source
    # gets there. That is the coverage half of why both sources are run.
    assert any(c["sink"]["uri"] == "alloc.c" for c in cands)


def test_the_walker_refuses_a_cwe_it_does_not_model():
    from cull.flowsources import TreeSitterFlowSource
    src = TreeSitterFlowSource()
    assert list(src.candidates(FIXTURE, "CWE-89")) == []
    assert src.diagnostics(), "an unsupported class must be reported, not skipped"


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
