"""What real C does to layer 2, as tests.
Run: python3 tests/test_realcode.py   (also a pytest module)

Every case here is either taken from a real project in cull's corpus or reduced
from one after it broke something. Juliet is template-generated and uniform; real
code is not, and the failures that matter came from ordinary functions nobody
would flag as unusual.

The rule for adding a case: it must have been observed, not imagined. A test for
a construct that no real project writes measures nothing and has to be maintained
anyway.
"""
import _testpacks  # noqa: F401  (the tests' pack configuration)
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "src"))

from cull.extract import refusal as R                                  # noqa: E402
from cull.extract.adapter import analyze_unit_candidates              # noqa: E402
from cull.extract.decision import decide                               # noqa: E402
from cull.extract.extract_c import extract                             # noqa: E402
from cull.extract.schema import schema_for                             # noqa: E402


def _codes(state):
    return set(R.codes_of(state))


# ------------------------------------------------------- termination on real code

def test_self_referential_length_terminates():
    """git `compat/mingw.c:read_yes_no_answer`, reduced.

    `answer_len` is `strlen(answer)`; resolving that strlen looks for a terminator
    store to `answer`; the terminator's index is `answer_len`. Before the
    re-entrancy guard this fanned out until it did not finish in five minutes, and
    `cull scan` on git looked hung. Five minutes is not "slow": a scanner that
    does that on one file of 641 is a scanner nobody runs twice.
    """
    src = """
static int read_yes_no_answer(void)
{
\tchar answer[1024];
\tif (fgets(answer, sizeof(answer), stdin)) {
\t\tsize_t answer_len = strlen(answer);
\t\tint got_full_line = 0, c;
\t\tif (answer_len >= 2 && answer[answer_len-2] == '\\r') {
\t\t\tanswer[answer_len-2] = '\\0';
\t\t\tgot_full_line = 1;
\t\t} else if (answer_len >= 1 && answer[answer_len-1] == '\\n') {
\t\t\tanswer[answer_len-1] = '\\0';
\t\t\tgot_full_line = 1;
\t\t}
\t} else
\t\treturn 0;
\treturn -1;
}
"""
    start = time.time()
    state = extract(src)
    elapsed = time.time() - start
    assert elapsed < 5.0, "took %.1fs; the evaluation cycle is back" % elapsed
    assert state["sink"]["expr"], "the write was not located"
    assert state["extraction"]["model"]["cap_bytes"] == 1024


def test_mutual_definition_cycle_terminates():
    """Two names defined in terms of each other. Not from one project in
    particular: it is the same cycle, shorter, and it is the shape the guard has
    to be keyed on rather than the specific functions involved."""
    src = """
void f(char *p) {
    size_t a = strlen(p);
    size_t b = a + 1;
    a = b - 1;
    p[b] = '\\0';
    memcpy(p, "x", a);
}
"""
    start = time.time()
    extract(src)
    assert time.time() - start < 5.0


def test_a_long_function_does_not_take_minutes():
    """sqlite and git both carry 1000-line functions. Real code is not Juliet's
    30 lines, and an analysis that is quadratic in statement count is fine at 30
    and unusable at 1000."""
    body = "\n".join("    buf[%d] = (char)(i + %d);" % (i % 64, i) for i in range(1200))
    src = "void big(int i) {\n    char buf[64];\n%s\n}" % body
    start = time.time()
    state = extract(src)
    elapsed = time.time() - start
    assert elapsed < 20.0, "1200 statements took %.1fs" % elapsed
    assert state["sink"]["expr"]


# -------------------------------------------------------------- refusal causes

def test_every_refusal_carries_a_known_code():
    """A refusal with no code cannot be counted, and a code outside the vocabulary
    cannot be compared across runs. Both make the refusal rate meaningless."""
    cases = [
        "void f(char *d, const char *s, unsigned n) { memcpy(d, s, n); }",
        "void f(unsigned n) { char *p = malloc(n); memset(p, 0, n); }",
        "int f(int a) { return a + 1; }",
        "void f(int i) { char b[8]; b[i] = 0; }",
        "void f(struct s *p, const char *q) { strcpy(p->name, q); }",
        "void f(void) { char b[4]; memcpy(b, \"xxxxxxxx\", 8); }",
    ]
    for src in cases:
        state = extract(src)
        codes = _codes(state)
        assert codes <= set(R.ALL), "unknown code(s) %s" % (codes - set(R.ALL))
        model = state["extraction"].get("model")
        # A state with no model at all is the schema's business, not decide()'s;
        # `no_write_sink_found` is the code and there is nothing to settle.
        settled = model is not None and decide(model) is not None
        if settled:
            assert not codes, "a settled state carries refusal codes: %s" % codes
        else:
            assert codes, "an unsettled state carries no refusal code: %s" % src


def test_the_dominant_real_code_cause_is_named():
    """The single most common shape in real C: a function that writes through a
    pointer it did not allocate. It must come back as `destination_unresolved` and
    not as some generic failure, because that code is what says a flow source
    could fix it."""
    state = extract("void f(char *dst, const char *src) { strcpy(dst, src); }")
    assert R.DEST_UNRESOLVED in _codes(state)


def test_struct_member_capacity_is_symbolic_not_missing():
    """libpng, curl and git all write into struct members constantly. The struct
    is declared in a header the extractor never sees, so the capacity is the
    symbolic `sizeof(p->name)` rather than a number: expressed, not resolved, and
    those must not collapse into the same refusal."""
    state = extract("void f(struct s *p, const char *q) { strcpy(p->name, q); }")
    model = state["extraction"]["model"]
    assert model["cap_bytes"] is not None, "a member capacity should be expressed"
    assert "sizeof" in str(model["cap_bytes"])
    assert R.CAPACITY_UNRESOLVED not in _codes(state)


def test_budget_exhaustion_is_a_refusal_not_a_crash():
    from cull.extract.extract_c import FuncExtractor
    saved = FuncExtractor.EVAL_BUDGET
    try:
        FuncExtractor.EVAL_BUDGET = 1
        state = extract("void f(void) { char b[64]; int n = 4 + 4; memcpy(b, \"x\", n); }")
        assert R.BUDGET_EXHAUSTED in _codes(state)
        assert state["extraction"]["sufficient"] is False, \
            "a state that stopped early must not claim it saw everything"
        assert schema_for("CWE-787").validate(state) == [], \
            "a budget refusal must still be a well-formed state"
    finally:
        FuncExtractor.EVAL_BUDGET = saved


# ------------------------------------------------------------- the schema gate

def test_a_function_with_no_write_is_not_well_formed_evidence():
    """`make_buffer()` in the cross-frame fixture, and every allocator wrapper in
    every real project. There is no write, so there is no numeric model, so there
    is nothing `decide()` could read and nothing layer 3 could judge. Sending it
    to a model spends a request to learn that it is not a write."""
    state = extract("char *make_buffer(size_t n) { return malloc(n); }")
    errors = schema_for("CWE-787").validate(state)
    assert errors, "an allocation-only function passed schema validation"
    assert "extraction.model" in errors


def test_an_incomplete_state_is_still_well_formed():
    """The distinction the schema turns on. A capacity the extractor could not
    establish is correct and incomplete; it goes to layer 3, which is what layer 3
    is for. Confusing the two either floods layer 3 with rubbish or starves it."""
    state = extract("void f(char *dst, const char *src) { strcpy(dst, src); }")
    assert schema_for("CWE-787").validate(state) == []
    assert state["extraction"]["sufficient"] is False
    assert R.DEST_UNRESOLVED in _codes(state)


def test_validate_never_raises_on_rubbish():
    schema = schema_for("CWE-787")
    for bad in (None, [], "state", 7, {}, {"extraction": None}, {"extraction": {"model": 3}}):
        out = schema.validate(bad)
        assert isinstance(out, list) and out, "validate accepted %r" % (bad,)


# ------------------------------------------------ designated sinks and capacity

def _unit(src, function="f", line=1, candidates=None):
    return {"path": "x.c", "abspath": "/x.c", "function": function,
            "function_line": line, "source": src, "is_test_file": False,
            "candidates": candidates or [], "n_writes": 1, "n_allocations": 0,
            "parse_error": False}


def test_designating_a_sink_picks_that_write_not_the_riskiest():
    """A function with two writes, where the flow source reached the SAFE one.

    Without designation the extractor reports its own favourite, which is the
    overflowing write, and the finding then claims a path that never reached it.
    That is not a better finding, it is a wrong one.
    """
    src = """void f(int n) {
    char small[4];
    char big[64];
    memcpy(small, "xxxxxxxx", 8);
    memcpy(big, "x", 1);
}"""
    undirected = extract(src)
    assert "small" in undirected["sink"]["expr"]

    directed = extract(src, designated={"line": 5, "expr": 'memcpy(big, "x", 1);'})
    assert "big" in directed["sink"]["expr"], \
        "the designated sink was ignored: got %r" % directed["sink"]["expr"]
    assert decide(directed["extraction"]["model"]) == 0


def test_an_unmatched_designation_says_so_rather_than_pretending():
    src = 'void f(void) { char b[8]; memcpy(b, "x", 1); }'
    state = extract(src, designated={"line": 99, "expr": "nothing like this"})
    assert R.DESIGNATION_UNMATCHED in _codes(state)
    assert state["sink"]["expr"], "it should still describe the write it did analyse"


def test_supplied_capacity_is_refused_for_a_different_destination():
    """The guard that stops a capacity being attached to the wrong object. Layer 1
    resolved `other`; this write targets `dst`; applying it anyway would be a
    confident verdict on a number about a different buffer."""
    src = "void f(char *dst, const char *src, unsigned n) { memcpy(dst, src, n); }"
    state = extract(src, supplied={"capacity": {"dest": "other", "size_bytes": 8,
                                                "origin": "codeql"}})
    assert state["extraction"]["model"]["cap_bytes"] is None
    assert R.SUPPLIED_MISMATCH in _codes(state)


def test_supplied_capacity_never_overrides_a_local_one():
    """Local evidence is the object as this code sees it, and every threshold was
    fitted against it. A cross-frame number fills a hole; it does not overwrite."""
    src = 'void f(void) { char b[64]; memcpy(b, "x", 1); }'
    state = extract(src, supplied={"capacity": {"dest": "b", "size_bytes": 8,
                                                "origin": "codeql"}})
    assert state["extraction"]["model"]["cap_bytes"] == 64
    assert state["extraction"]["model"]["capacity_source"] is None


def test_a_cross_frame_symbolic_capacity_does_not_capture_local_names():
    """The bug this catches is silent and wrong in the dangerous direction.

    `make_buffer(size_t n)` allocates `n` bytes; `copy_into(..., size_t n)` writes
    `n` bytes. They are different variables with the same spelling. Unqualified,
    `Sym` keys a monomial by its text, the two unify, and `n <= n` comes out
    settled: a clean bill of health for a write whose bound nobody checked.
    """
    src = "void copy_into(char *dst, const char *src, unsigned n) { memcpy(dst, src, n); }"
    state = extract(src, supplied={"capacity": {
        "dest": "dst", "size_bytes": None, "size_expr": "n", "origin": "codeql",
        "same_function": False, "alloc_function": "make_buffer"}})
    model = state["extraction"]["model"]
    assert model["cap_bytes"] != model["write_bytes"], \
        "the two frames' `n` unified: %r" % model["cap_bytes"]
    assert decide(model) is None, "an uncomparable pair must not settle"


def test_supplied_capacity_is_recorded_as_such():
    src = "void f(char *dst, const char *src) { memcpy(dst, src, 100); }"
    state = extract(src, supplied={"capacity": {
        "dest": "dst", "size_bytes": 16, "origin": "codeql", "same_function": False,
        "kind": "call to malloc", "alloc_function": "make", "alloc_uri": "a.c",
        "alloc_line": 9}})
    model = state["extraction"]["model"]
    assert model["cap_bytes"] == 16
    assert model["capacity_source"] == "codeql"
    assert model["capacity_same_function"] is False
    # 100 bytes into 16 is a finding, and it is one cull could not have made
    # without a capacity from another frame: it is in another function, in another file.
    assert decide(model) == 1


def test_two_allocations_for_one_destination_supply_nothing():
    """Ambiguity is a question, not a capacity. Resolving it by taking the first
    would put back the guess the whole layer exists to refuse."""
    from cull.extract.adapter import _supplied_from
    group = [{"allocations": [{"dest": "d", "size_bytes": 8},
                              {"dest": "d", "size_bytes": 64}]}]
    assert _supplied_from(group) is None
    one = [{"allocations": [{"dest": "d", "size_bytes": 8}], "rule_id": "cull/cpp/x"}]
    assert _supplied_from(one)["capacity"]["size_bytes"] == 8


def test_one_record_per_candidate_when_layer_one_named_them():
    src = """void f(int n) {
    char a[4];
    char b[8];
    memcpy(a, "xxxxxxxx", 8);
    memcpy(b, "x", 1);
}"""
    unit = _unit(src, candidates=[{"line": 4, "col": 5, "kind": "call to memcpy",
                                   "expr": 'memcpy(a, "xxxxxxxx", 8);', "callee": "memcpy"},
                                  {"line": 5, "col": 5, "kind": "call to memcpy",
                                   "expr": 'memcpy(b, "x", 1);', "callee": "memcpy"}])
    assert len(analyze_unit_candidates(unit)) == 1, "no flow means one record"

    unit["flow"] = {"source": "codeql", "provenance": {},
                    "candidates": [{"candidate_id": "a", "line": 4, "allocations": []},
                                   {"candidate_id": "b", "line": 5, "allocations": []}]}
    recs = analyze_unit_candidates(unit)
    assert len(recs) == 2, "two reached writes must be two records, got %d" % len(recs)
    assert {r["state"]["sink"]["expr"].split("(")[1][0] for r in recs} == {"a", "b"}


def test_two_paths_to_one_write_are_one_record():
    src = 'void f(void) { char b[8]; memcpy(b, "x", 1); }'
    unit = _unit(src, candidates=[{"line": 1, "col": 27, "kind": "call to memcpy",
                                   "expr": 'memcpy(b, "x", 1);', "callee": "memcpy"}])
    unit["flow"] = {"source": "codeql", "provenance": {},
                    "candidates": [{"candidate_id": "p1", "line": 1, "allocations": []},
                                   {"candidate_id": "p2", "line": 1, "allocations": []}]}
    recs = analyze_unit_candidates(unit)
    assert len(recs) == 1
    assert recs[0]["candidate_ids"] == ["p1", "p2"]


# ------------------------------------------- eval-only machinery stays in eval

def test_a_function_named_fix_is_not_refused_in_production():
    """libpng: `g = fix(gammad);`. An ordinary call to an ordinary function.

    The blinding assertion is a Juliet corpus-integrity check: it catches a
    /* FLAW */ marker that survived comment stripping, which on the labelled
    corpus would mean the answer key leaked into the evidence. On unlabelled code
    there is no answer key, so there is nothing to leak -- and a
    case-insensitive `\bFIX\b` over real C refuses working functions.
    This machinery is for evaluation only.
    """
    src = ("void gama_modification_init(gama_modification *me, double gammad) {\n"
           "    char buf[32];\n"
           "    double g = fix(gammad);\n"
           "    memcpy(buf, &g, sizeof(g));\n"
           "}")
    state = extract(src)
    assert state["sink"]["expr"], "a function named fix() was refused"
    assert R.INTERNAL_ERROR not in _codes(state)


def test_the_eval_path_still_asserts():
    """The guarantee has to survive where it means something. A marker that
    escaped comment stripping on the LABELLED corpus is still a hard failure."""
    # A marker sitting in the CODE after comment stripping, which is exactly what
    # the check exists to catch: an annotation whose comment did not close, so the
    # stripper left it behind as though it were source.
    leaked = "void f(void) { int FLAW = 1; char b[4]; b[FLAW] = 0; }"
    try:
        from cull.extract.extract_c import blind
        blind(leaked, strict=True)
        raised = False
    except AssertionError:
        raised = True
    assert raised, "strict blinding no longer catches a surviving annotation"


def test_a_parse_recovery_artifact_is_not_reported_as_a_function():
    """tree-sitter recovering from a macro-qualified declaration turns a later
    `else if (...) { ... }` into a function definition named `if`. 38 of 16270
    units across the corpus were these: findings about a statement that is not a
    write, in a function that does not exist."""
    from cull import discover as D
    import tempfile
    src = """int ZEXPORT compress2(Bytef *dest, uLongf *destLen) {
    return 0;
}
static void g(char *p) {
    if (p) { p[0] = 1; }
    else if (p) { p[1] = 2; }
}
"""
    with tempfile.NamedTemporaryFile("w", suffix=".c", delete=False) as fh:
        fh.write(src)
        path = fh.name
    try:
        units, err = D.scan_file(path, "t.c")
    finally:
        os.unlink(path)
    assert err is None
    names = {u["function"] for u in units}
    assert not (names & {"if", "else", "for", "while"}), \
        "a parse-recovery artifact was reported as a function: %s" % names


# ------------------------------------ what is worth analysing, and what is not

def test_a_bare_struct_field_store_is_not_a_write_sink():
    """`stream.avail_out = 0;` is not an out-of-bounds write and cannot become one.

    `x.f = v` writes exactly `sizeof(f)` bytes at offset 0 of `f`: the compiler
    placed the field, the store is the field's own width, and it cannot land
    outside it. Discovery used to treat every `field_expression` on an
    assignment's left as a sink, which across seven real projects was 47 858 of
    69 888 candidates -- 68.5% of everything cull looked at -- for ZERO findings,
    and 69% of all layer-2 refusals.

    The genuine member overflow, `memcpy(&s.member, src, sizeof(s))`, is a CALL
    and is covered by COPY_SINKS. This is about the bare assignment only.
    """
    from cull import discover as D
    import tempfile
    src = """void f(z_stream *strm, char *dest) {
    strm->avail_out = 0;
    strm->next_out = dest;
}
"""
    with tempfile.NamedTemporaryFile("w", suffix=".c", delete=False) as fh:
        fh.write(src)
        path = fh.name
    try:
        units, err = D.scan_file(path, "t.c")
    finally:
        os.unlink(path)
    assert err is None
    kinds = {c["kind"] for u in units for c in u["candidates"]}
    assert "struct-member store" not in kinds, \
        "a bare field assignment came back as a write sink: %s" % kinds


def test_a_store_through_a_pointer_is_still_a_write_sink():
    """`*p = v` stays. A pointer can be past the end of its object, so the offset
    is exactly the thing layer 2 exists to check. Only the bare field assignment
    was dropped."""
    from cull import discover as D
    import tempfile
    with tempfile.NamedTemporaryFile("w", suffix=".c", delete=False) as fh:
        fh.write("void f(char *p, int i) { *p = 1; p[i] = 2; }\n")
        path = fh.name
    try:
        units, err = D.scan_file(path, "t.c")
    finally:
        os.unlink(path)
    kinds = {c["kind"] for u in units for c in u["candidates"]}
    assert "store through a pointer" in kinds
    assert "indexed store" in kinds


def test_member_overflow_through_memcpy_is_still_found():
    """The real member overflow: a whole aggregate written into one member of it.
    Dropping the bare assignment must not touch this."""
    # The form Juliet's struct_overrun family actually uses, and the form real C
    # uses: the member itself as the destination argument. The discover change
    # dropped field expressions as an assignment's LEFT SIDE; a field expression
    # as a CALL ARGUMENT was never a store sink and is untouched.
    src = ("void f(void) { memmove(structCharVoid.charFirst, SRC_STR, "
           "sizeof(structCharVoid)); }")
    state = extract(src)
    assert state["sink"]["expr"], "the member overflow was not located"
    model = state["extraction"]["model"]
    # `>` when the struct's declaration is visible and the extractor can prove the
    # member is strictly smaller; `>=` when it is not, which is the honest answer
    # for a snippet with no declaration in scope. Either establishes the member
    # relation, which is the capability under test.
    assert model["relation"] in ("write_bytes > cap_bytes", "write_bytes >= cap_bytes"), \
        "a write of the whole aggregate into one member should be a finding: %r" % model


# ----------------------------------------------------- reachability tiers

def test_the_two_reachability_tiers_stay_distinct():
    """"An untrusted read reaches this write" and "a caller could steer it" are
    different claims. Collapsing them makes a library and an application look
    alike, which is what made the stock taint signal unusable as a filter:
    libpng scored 0 tainted writes and 70 entry-point-reachable ones."""
    from cull.flowsources import sarif as S
    assert S.role_of_rule_id("cull/cpp/cwe-787/entry-reach") == S.ROLE_ENTRY_REACH
    assert S.REACH_ORDER.index(S.REACH_INPUT) < S.REACH_ORDER.index(S.REACH_ENTRY), \
        "an untrusted read is the stronger claim and must rank first"


def test_the_stronger_reachability_claim_wins_a_merge():
    from cull.flowsources.merge import _better_reach
    assert _better_reach("entry-point", "input") == "input"
    assert _better_reach("input", "entry-point") == "input"
    assert _better_reach(None, "entry-point") == "entry-point"
    assert _better_reach("entry-point", None) == "entry-point"
    assert _better_reach(None, None) is None


def test_reachability_reaches_candidates_the_walker_found():
    """Same rule as allocations: the claim is about a WRITE, and the source that
    proved it is usually not the source that found it. The walker finds every
    sink and proves nothing."""
    from cull.flowsources.merge import enrich_with_reachability
    cands = [{"sink": {"uri": "png.c", "start_line": 42}, "extra": {}}]
    enrich_with_reachability(cands, {("png.c", 42): "entry-point"})
    assert cands[0]["extra"]["reachability"] == "entry-point"


# ------------------------------------------------- address-of destinations

def test_an_address_of_destination_resolves():
    """`memcpy(&arr[2], src, n)`. 27.1% of copy-sink calls in real C take an
    `&expression` destination.

    `resolve_target` looked for `&` under `unary_expression`, where tree-sitter-c
    never puts it: `&x` and `*x` are both `pointer_expression`, and
    `unary_expression` is only `-`, `+`, `!` and `~`. The branch had never once
    executed, so every one of those calls came back with no destination at all.
    """
    state = extract('void f(void) { char a[8]; memcpy(&a[2], "xxxxxxxx", 8); }')
    model = state["extraction"]["model"]
    assert model["cap_bytes"] == 8, "the destination object was not resolved"
    assert model["start_off"] == 2, "the offset the & denotes was lost"
    # 8 bytes at offset 2 of an 8-byte array is two bytes past the end.
    assert decide(model) == 1, "a provable overrun through &arr[i] was not settled"
    assert R.DEST_UNRESOLVED not in _codes(state)


def test_address_of_a_member_resolves_to_that_member():
    state = extract('void f(void) { struct s v; memcpy(&v.first, "xx", 8); }')
    model = state["extraction"]["model"]
    assert model["cap_bytes"] is not None
    assert "sizeof" in str(model["cap_bytes"]), \
        "a member capacity should be the symbolic sizeof of the member: %r" % model["cap_bytes"]
    assert R.DEST_UNRESOLVED not in _codes(state)


def test_a_dereference_destination_still_resolves():
    """`*p = v` was never broken -- the store path already handled it, including
    the offset. The fix must not disturb it."""
    inside = extract("void f(void) { char b[8]; char *p = b; *p = 1; }")
    assert inside["extraction"]["model"]["cap_bytes"] == 8
    assert inside["extraction"]["model"]["start_off"] == 0
    past = extract("void f(void) { char b[8]; char *p = b + 9; *p = 1; }")
    assert past["extraction"]["model"]["start_off"] == 9, \
        "an offset past the end of the object was lost"


def test_a_scalar_address_of_is_one_object_of_its_size():
    """`memcpy(&x, src, 4)` for an `int x` was once refused as "a guessed capacity".
    It is not a guess: a declared scalar is one object of exactly its type's
    size, the same way `int buffer[10]` is 40 bytes. It is also what every
    `read(fd, &hdr, sizeof hdr)` and `f(&x)` in real code writes into, which is
    why 156 of the 171 summary candidates with an unknown extent on LibVNC were
    stores through a pointer to one of these."""
    state = extract("void f(const char *q) { int x; memcpy(&x, q, 4); }")
    assert R.DEST_UNRESOLVED not in _codes(state)
    assert state["extraction"]["model"]["cap_bytes"] == 4
    assert decide(state["extraction"]["model"]) == 0
    state = extract("void f(const char *q) { int x; memcpy(&x, q, 8); }")
    assert decide(state["extraction"]["model"]) == 1


def test_an_unknown_typedef_scalar_resolves_to_a_symbolic_size():
    """`sizeof(png_uint_32)` is a constant this function cannot evaluate, not a
    guess: the destination resolves, and a comparison against it that does not
    close stays refused rather than decided."""
    state = extract("void f(const char *q) { png_uint_32 x; memcpy(&x, q, 4); }")
    assert R.DEST_UNRESOLVED not in _codes(state)
    # the capacity is keyed by the object (`sizeof(x)`), which is what
    # `sizeof(x)` in an extent evaluates to, so `memcpy(&x, q, sizeof(x))`
    # unifies; a 4-byte write into a type of unknown size still does not close
    assert "sizeof(x)" in str(state["extraction"]["model"]["cap_bytes"])
    assert decide(state["extraction"]["model"]) is None


# ---------------------------------------------- guard relevance
#
# Measurement located the layer 2 gap: on the
# writes a CVE fix touched, `bounds_checks_on_path` differs between the vulnerable
# and the fixed function in 58% of cases while the MODEL block -- what `decide()`,
# the bands and consolidation read -- differs in at most 3%. The fix's whole signal
# was in prose only layer 3 sees. These cases are that promotion, and the first two
# are `LibVNC/libvncserver@c5ba3fee85a7` reduced to its shape.

def test_a_check_on_the_index_constrains_the_extent():
    state = extract("void f(struct M msg){ char buffer[256]; "
                    "if (msg.sct.length > 1024) return; buffer[msg.sct.length] = 0; }")
    model = state["extraction"]["model"]
    assert model["extent_expressions"] == ["msg.sct.length"]
    assert model["extent_constrained"] is True
    assert [g["constrains_extent"] for g in state["bounds_checks_on_path"]] == [True]


def test_a_check_on_a_sibling_field_does_not():
    """The pair the rule was measured on. `switch (msg.type)` and
    `buffer[msg.sct.length]` share the name `msg` and nothing else; crediting that
    as a bound is how a relevance mark becomes noise."""
    state = extract("void f(struct M msg){ char buffer[256]; "
                    "switch (msg.type) { case 1: buffer[msg.sct.length] = 0; } }")
    model = state["extraction"]["model"]
    assert model["extent_expressions"] == ["msg.sct.length"]
    assert model["extent_constrained"] is False
    assert all(not g["constrains_extent"] for g in state["bounds_checks_on_path"])


def test_a_constant_extent_is_not_reported_as_unconstrained():
    """`memcpy(dst, src, 4)` reaches exactly 4 bytes. There is nothing for a check
    to constrain, and saying "unconstrained" about it would put 4-byte copies in
    the same bucket as an attacker-controlled length."""
    state = extract("void f(const char *s){ char d[16]; memcpy(d, s, 4); }")
    assert state["extraction"]["model"]["extent_constrained"] is None


def test_the_length_is_judged_even_when_the_destination_is_not():
    """An unresolved destination does not make the EXTENT unknowable. `memcpy(p,
    s, n)` into a parameter reaches `n` bytes and nothing bounds `n` here, which
    is true and worth saying whatever `p` turns out to point at. Keeping the two
    separate is the point: the capacity is layer 1's question, the extent is
    this function's."""
    state = extract("void f(char *p, const char *s, int n){ memcpy(p, s, n); }")
    model = state["extraction"]["model"]
    assert model["dest_object"] is None
    assert model["extent_expressions"] == ["n"]
    assert model["extent_constrained"] is False


def test_a_write_with_nothing_symbolic_about_it_has_no_extent():
    """627 of 927 writes on the real corpus report None. A store through a
    parameter pointer with no index and no length has no extent expression for a
    check to constrain, and inventing "unconstrained" for it would put it in the
    same bucket as an attacker-controlled length."""
    state = extract("void f(int *state){ *state = 3; }")
    assert state["extraction"]["model"]["extent_constrained"] is None


def test_the_relevant_guard_is_marked_among_irrelevant_ones():
    """The reason this is per-guard and not just a model flag: on real code a write
    sits under several dominating checks and one of them is the bound. An unmarked
    list buries it."""
    state = extract("void f(char *s, int n){ char d[16]; if (!s) return; "
                    "if (n > 16) return; memcpy(d, s, n); }")
    marked = [g for g in state["bounds_checks_on_path"] if g["constrains_extent"]]
    assert len(marked) == 1
    assert "n > 16" in marked[0]["stmt"]


# --------------------------------------------- block scope (real code)
#
# 40 of 925 real writes (4.3%) have a destination
# declared more than once in the same function, and 43.5% of corpus functions
# declare SOME name twice. `HandleRFBServerMessage` is 643 lines with four
# `char *buffer` and one `char buffer[256]`, and cull reported the CVE's write
# into `malloc(len + 1)` as a 256-byte STACK ARRAY. A wrong capacity is worse
# than no capacity. Juliet's template functions declare each name once, so
# nothing here could ever have surfaced there.

_TWO_BUFFERS = """void f(int n, const char *s) {
  { char *buffer = malloc(n + 1); buffer[n] = 0; }
  { char buffer[256]; memcpy(buffer, s, 512); }
}"""


def test_a_write_binds_to_the_declaration_in_its_own_block():
    state = extract(_TWO_BUFFERS, "CWE-787", False,
                    designated={"line": None, "expr": "buffer[n] = 0;"})
    model = state["extraction"]["model"]
    assert model["storage"] == "heap block", model["storage"]
    assert model["cap_bytes"] is None or "n" in str(model["cap_bytes"])


def test_its_sibling_binds_to_the_other_one():
    state = extract(_TWO_BUFFERS, "CWE-787", False,
                    designated={"line": None, "expr": "memcpy(buffer, s, 512);"})
    model = state["extraction"]["model"]
    assert model["storage"] == "stack array"
    assert model["cap_bytes"] == 256


def test_an_assignment_in_another_block_is_not_a_reaching_definition():
    """The second half of the bug, and the one `mutually_exclusive` misses. Two
    `case` blocks of one switch are textually ordered and not exclusive, so
    `buffer = malloc(a)` in one was supplying the capacity for a write to a
    DIFFERENT `buffer` in another."""
    src = """void f(int a, int b) {
      switch (a) {
        case 1: { char *buffer = malloc(a); buffer[0] = 0; break; }
        case 2: { char *buffer = malloc(b); buffer[b] = 0; break; }
      }
    }"""
    state = extract(src, "CWE-787", False,
                    designated={"line": None, "expr": "buffer[b] = 0;"})
    cap = str(state["extraction"]["model"]["cap_bytes"])
    assert "a" not in cap.replace("malloc", ""), cap


def test_one_declaration_is_unaffected():
    """Every Juliet function. A name declared once resolves to it, so the 707
    measured states do not move."""
    state = extract("void f(const char *s){ char buffer[10]; memcpy(buffer, s, 20); }")
    assert state["extraction"]["model"]["cap_bytes"] == 10


# ------------------------------------- the wrap argument
#
# In-frame, `malloc(n + 1)` then `b[n] = 0` is the
# same `n` on both sides and fits in unbounded integers; what can make that lie
# is fixed-width arithmetic, `n + 1` wrapping to 0. `decide()` refused every
# such write before ("the product may have wrapped", `cap_is_computed`) and
# never used the guard a real fix adds to close the argument. These are the
# cases the rule was built against, and each negative one is a hole it had at
# some point during construction.

def _wrap(src, sink):
    state = extract(src, "CWE-787", False, designated={"line": None, "expr": sink})
    return decide(state["extraction"]["model"]), state


def test_an_upper_bound_on_an_unsigned_symbol_closes_the_wrap_argument():
    v, _ = _wrap("void f(unsigned n){ if (n > 1024) return; char *b = malloc(n + 1); b[n] = 0; }", "b[n] = 0;")
    assert v == 0


def test_with_the_guard_a_symbolic_escape_is_a_proof():
    v, _ = _wrap("void f(unsigned n){ if (n > 1024) return; char *b = malloc(n + 1); b[n + 1] = 0; }", "b[n + 1] = 0;")
    assert v == 1


def test_without_a_guard_a_wrap_prone_size_is_still_refused():
    v, st = _wrap("void f(unsigned n){ char *b = malloc(n + 1); b[n] = 0; }", "b[n] = 0;")
    assert v is None
    assert st["extraction"]["model"]["symbolic_relation"] == "fits"
    assert R.CAPACITY_RUNTIME in _codes(st)


def test_a_lower_bound_is_not_an_upper_bound():
    """`if (length > 0)` mentions the symbol and bounds it from BELOW. Crediting
    it decided ten CWE680 Juliet cases -- the integer-overflow class this rule
    exists for -- as safe."""
    v, _ = _wrap("void f(unsigned n){ if (n > 0) { char *b = malloc(n + 1); b[n] = 0; } }", "b[n] = 0;")
    assert v is None


def test_a_signed_symbol_needs_a_lower_bound_too():
    """`int n = -1` passes `n > 1024`; `malloc(n + 1)` is `malloc(0)`; `b[n]`
    writes at offset -1. An unknown type is treated as signed for the same
    reason: `msg.sct.length` is `uint32_t` in a header cull never reads."""
    assert _wrap("void f(int n){ if (n > 1024) return; char *b = malloc(n + 1); b[n] = 0; }", "b[n] = 0;")[0] is None
    assert _wrap("void f(int n){ if (n < 0 || n > 1024) return; char *b = malloc(n + 1); b[n] = 0; }", "b[n] = 0;")[0] == 0
    assert _wrap("void f(struct M *m){ if (m->len > 1024) return; char *b = malloc(m->len + 1); b[m->len] = 0; }", "b[m->len] = 0;")[0] is None


def test_a_bound_against_a_variable_bounds_nothing():
    v, _ = _wrap("void f(unsigned n, unsigned m){ if (n > m) return; char *b = malloc(n + 1); b[n] = 0; }", "b[n] = 0;")
    assert v is None


def test_the_guard_survives_definition_substitution():
    """The extractor folds `n = read_u32()` into the capacity, rendering it as
    `read_u32() + 1`; the guard was written against `n`. The allocation's own
    argument text keeps the connection."""
    v, _ = _wrap("void f(void){ unsigned n = read_u32(); if (n > 1024) return; char *b = malloc(n + 1); b[n] = 0; }", "b[n] = 0;")
    assert v == 0


def test_the_same_symbol_with_no_arithmetic_needs_no_guard():
    v, _ = _wrap("void f(unsigned n, const char *s){ char *b = malloc(n); memcpy(b, s, n); }", "memcpy(b, s, n);")
    assert v == 0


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
