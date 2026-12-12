"""Consolidation and the case file.
Run: python3 tests/test_casefile.py   (also a pytest module)

The interesting requirement: a case file must be
**actionable without opening the source**, which is testable: the document has to
contain the source, and every claim it makes has to be backed by something in the
document rather than by a line number the reader is expected to go and resolve.
"""
import _testpacks  # noqa: F401  (the tests' pack configuration)
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "src"))

from cull import casefile, escalate                                    # noqa: E402
from cull.consolidate import MAX_FUNCTIONS_PER_ROOT, consolidate, deduplicate, group  # noqa: E402
from cull.extract.adapter import analyze_unit                          # noqa: E402
from cull.judge import WITHHELD                                        # noqa: E402

SRC = ("void copy_into_small_buffer(const char *source)\n"
       "{\n"
       "    char buffer[10];\n"
       "    memcpy(buffer, source, 20);\n"
       "}\n")


def _record(source=SRC, function="copy_into_small_buffer"):
    unit = {"path": "fixed_overflow.c", "abspath": "/fixed_overflow.c",
            "function": function, "function_line": 1, "source": source,
            "is_test_file": False, "parse_error": False,
            "candidates": [{"line": 4, "col": 5, "kind": "call to memcpy",
                            "expr": "memcpy(buffer, source, 20);", "callee": "memcpy"}],
            "n_writes": 1, "n_allocations": 0}
    return analyze_unit(unit)


# ------------------------------------------------------------ deduplication

def test_deduplication_keeps_the_stronger_verdict_and_loses_nothing():
    a = dict(_record(), verdict="DROP", route="jev", candidate_ids=["a"])
    b = dict(_record(), verdict="REPORT", route="arith", candidate_ids=["b"])
    out, dropped = deduplicate([a, b])
    assert dropped == 1 and len(out) == 1
    assert out[0]["verdict"] == "REPORT"
    assert out[0]["merged_from"], "the dropped record took its evidence with it"
    assert out[0]["merged_from"][0]["candidate_ids"] == ["a"]


def test_two_different_writes_on_one_line_are_not_duplicates():
    a = dict(_record(), sink_expr="memcpy(a, s, 4);")
    b = dict(_record(), sink_expr="memcpy(b, s, 4);")
    out, dropped = deduplicate([a, b])
    assert dropped == 0 and len(out) == 2


# --------------------------------------------------------------- grouping

def _with_alloc(uri, line, fn, path, function, dest=None):
    rec = _record(function=function)
    rec["path"] = path
    rec["flow"] = {"source": "codeql", "provenance": {},
                   "candidates": [{"allocation": {"alloc_uri": uri, "alloc_line": line,
                                                  "alloc_function": fn,
                                                  "same_function": False}}]}
    if dest is not None:
        rec["state"]["extraction"]["model"]["dest_object"] = dest
    return rec


def test_the_same_buffer_in_one_function_is_one_group():
    a = _record(); b = _record()
    for r in (a, b):
        r["state"]["extraction"]["model"]["dest_object"] = "state->lens"
    groups = group([a, b])
    assert len(groups) == 1 and groups[0]["size"] == 2
    assert "destination object" in groups[0]["why"]


def test_an_allocator_wrapper_is_not_a_root_cause():
    """`ztrymalloc_usable_internal` is the allocation site of 157 findings across
    92 distinct functions. Grouping them would tell a reader that fixing one fixes
    157, which is false and worse than not grouping at all."""
    recs = [_with_alloc("zmalloc.c", 135, "ztrymalloc", "f%d.c" % i, "fn%d" % i)
            for i in range(MAX_FUNCTIONS_PER_ROOT + 2)]
    groups = group(recs)
    assert len(groups) == len(recs), "an allocator wrapper was treated as a root cause"
    assert all(g["why"] == "not grouped" for g in groups)


def test_a_buffer_shared_by_a_few_functions_is_a_root_cause():
    recs = [_with_alloc("alloc.c", 9, "make_buffer", "f%d.c" % i, "fn%d" % i)
            for i in range(MAX_FUNCTIONS_PER_ROOT)]
    groups = group(recs)
    assert len(groups) == 1 and groups[0]["size"] == MAX_FUNCTIONS_PER_ROOT
    assert "allocation site" in groups[0]["why"]


def test_a_group_ranks_as_its_worst_member():
    """A buffer with one REPORT and nine DROPs is a buffer with a problem.
    Burying it because nine of its ten writes are fine is the opposite of what
    ranking is for."""
    bad = dict(_record(), verdict="REPORT")
    good = [dict(_record(), verdict="DROP") for _ in range(9)]
    for r in [bad] + good:
        r["state"]["extraction"]["model"]["dest_object"] = "buf"
    groups, _stats = consolidate(good + [bad])
    assert groups[0]["verdict"] == "REPORT"
    assert groups[0]["records"][0]["verdict"] == "REPORT"


# ------------------------------------------------- the case file's contract

def test_a_case_file_is_actionable_without_opening_the_source():
    """Actionable without opening the source, as an assertion."""
    rec = _record()
    doc = casefile.render(rec, rec["function_source"])
    assert "char buffer[10];" in doc, "the function source is not in the case file"
    assert "memcpy(buffer, source, 20);" in doc, "the write is not quoted"
    for needed in ("## Verdict", "## The write", "## The arithmetic",
                   "## Provenance", "## The function"):
        assert needed in doc, "a case file with no %r section" % needed
    assert casefile.missing_fields(rec, rec["function_source"]) == []


def test_a_case_file_without_the_source_says_it_is_incomplete():
    rec = _record()
    doc = casefile.render(rec, None)
    assert "Not included" in doc and "actionable without opening the source" in doc
    assert "function_source" in casefile.missing_fields(rec, None)


def test_a_case_file_names_where_a_cross_frame_capacity_came_from():
    rec = _record()
    rec["state"]["extraction"]["model"]["capacity_source"] = "codeql"
    rec["state"]["extraction"]["model"]["capacity_same_function"] = False
    doc = casefile.render(rec, rec["function_source"])
    assert "ANOTHER FRAME" in doc
    assert "codeql" in doc


def test_a_withheld_verdict_explains_itself_and_keeps_its_probability():
    rec = dict(_record(), verdict=WITHHELD, route="jev", composed_p=0.44,
               calibration_note="no calibration for this provenance (flow source codeql)")
    doc = casefile.render(rec, rec["function_source"])
    assert "No verdict" in doc
    assert "0.44" in doc, "a withheld verdict must keep its raw probability"
    assert "flow source codeql" in doc


def test_a_refused_case_lists_its_machine_readable_causes():
    rec = _record("void f(char *dst, const char *src) { strcpy(dst, src); }", "f")
    doc = casefile.render(rec, rec["function_source"])
    assert "Why it was not settled" in doc
    assert "destination_unresolved" in doc


# ------------------------------------------------------ the layer-5 consumer

def test_escalation_refuses_a_case_with_a_hole_in_it():
    """The same rule as layer 2, one tier up: a document with a field missing
    goes nowhere rather than inviting the model to guess what belonged there."""
    rec = _record()
    rec["function_source"] = None
    ready, refused = escalate.prepare([rec])
    assert not ready and len(refused) == 1
    assert "function_source" in refused[0].blocking
    assert "cannot work without" in refused[0].why_not()


def test_escalation_accepts_a_complete_case_and_prices_it():
    ready, refused = escalate.prepare([_record()])
    assert len(ready) == 1 and not refused
    assert ready[0].estimated_tokens > 100
    assert ready[0].why_not() is None


def test_a_failed_escalation_is_a_stated_failure_not_a_verdict():
    """Layer 5 escalation. What must hold: a call that fails is
    never silent and never a determination. It comes back `cannot tell` with
    the error on the record, where the report shows it."""
    ready, _ = escalate.prepare([_record()])

    class Broken:
        name = "broken"

        def determine(self, document):
            raise RuntimeError("no model here")

    got = escalate.send(ready[0], Broken())
    assert got["determination"] == escalate.CANNOT_TELL and "no model here" in got["error"]
    assert ready[0].record["escalation"] is got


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
        except Exception as exc:
            failed += 1
            print("ERROR %s\n     %s: %s" % (name, type(exc).__name__, exc))
    print("\n%d test(s), %d failed" % (len(_tests()), failed))
    raise SystemExit(1 if failed else 0)


# ------------------------------------------------------------ the lifetime family

LIFETIME_SRC = "static void f(char *p)\n{\n    free(p);\n    p[0] = 1;\n}\n"


def _lifetime_record(relation="dominates", via="", always=True):
    from cull.extract import lifetime_evidence as L
    ev = {"role": "free-evidence", "path": "src/a.c", "function": "f", "function_line": 3,
          "line": 9, "col": 5, "use_text": "p[0]", "use_kind": "index", "freed_expr": "p",
          "free_line": 7, "free_text": "free(p)", "via": via, "always": always,
          "relation": relation, "same_value": True}
    rec = L.record_from_evidence(ev, reachability="input")
    rec["function_source"] = LIFETIME_SRC
    rec["flow"]["provenance"] = {"source": "codeql", "engine_version": "2.27.0",
                                 "query_pack": "cpp-cwe416", "query_pack_version": "0.1",
                                 "layer2": "codeql free evidence"}
    return rec


def test_a_proven_lifetime_case_file_says_what_was_freed_and_by_whom():
    rec = _lifetime_record()
    doc = casefile.render(rec, LIFETIME_SRC, cwe="CWE-416")
    assert "# use after free in f()" in doc
    assert "## Verdict: REPORT" in doc and "Settled by dominance" in doc
    assert "## The free and the use" in doc and "## The arithmetic" not in doc
    assert "| what was freed | p |" in doc and "line 7, `free(p)`" in doc
    assert "every path to this use passes it" in doc
    assert "## The use" in doc and "p[0] (index, freed at line 7)" in doc
    assert "| layer 2 | codeql free evidence |" in doc
    assert "free(p);" in doc, "the function source is not in the case file"
    assert casefile.missing_fields(rec, LIFETIME_SRC) == []


def test_a_refused_lifetime_case_file_carries_its_tier_and_escalates():
    rec = _lifetime_record(via="release", always=False)
    doc = casefile.render(rec, LIFETIME_SRC, cwe="CWE-416")
    assert "## Verdict: ESCALATE" in doc and "Tier `freed-in-callee`" in doc
    assert "a call to `release`, which frees on some of its paths" in doc
    assert "`lifetime_undecided`" in doc
    assert "Layer 3 asks no questions of this family" in doc
    ready, refused = escalate.prepare([rec], cwe="CWE-416")
    assert len(ready) == 1 and not refused


def test_a_lifetime_escalation_is_read_in_the_family_words():
    rec = _lifetime_record(relation="reaches")

    class Backend:
        name = "fake"

        def determine(self, document, cwe="CWE-787"):
            assert cwe == "CWE-416" and "already freed" not in document  # the question is not in the file
            return {"answers": {"out_of_bounds": {"probability": 0.95},
                                "settled": {"probability": 0.95}}, "model": "fake-1"}

    escalate.escalate([rec], Backend(), cwe="CWE-416")
    assert rec["escalation"]["determination"] == escalate.USE_AFTER_FREE
    line = escalate.analyst_line(rec)
    assert "P(after free)=0.95" in line
    doc = casefile.render(rec, LIFETIME_SRC, cwe="CWE-416")
    assert "P(this use touches memory already freed): 0.95" in doc
    assert "use after free at 0.9, not after free below 0.1" in doc
