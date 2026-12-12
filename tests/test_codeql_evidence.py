"""Layer 2 from CodeQL write evidence: the rendered-expression parser, the
state and model built from an evidence object, and the wrap argument on
structured guards and range bounds. Each test is one evidence object of the
shape `WriteEvidence.ql` emits, hand-written, with the verdict `decide()`
must give on it."""
import _testpacks  # noqa: F401  (the tests' pack configuration)
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from cull.extract.codeql_evidence import (build_state, parse, record_from_evidence,   # noqa: E402
                                          wrap_prone)
from cull.extract.decision import decide                                            # noqa: E402


def ev(**kw):
    base = {
        "role": "write-evidence", "kind": "bulk", "callee": "memcpy",
        "sink_text": "memcpy(buf, src, n)", "function": "f", "function_line": 1,
        "path": "src/a.c", "line": 5, "col": 3, "dest_expr": "buf", "base_expr": "buf",
        "offset_expr": "0", "offset_symbols": [], "capacities": [], "capacity_symbols": [],
        "length_expr": None, "length_bounds": None, "length_symbols": [],
        "source_expr": None, "index_expr": None, "index_bounds": None, "index_symbols": [],
        "store_size": None, "guards": [],
    }
    base.update(kw)
    return base


def arr(n, elem=1, storage="stack", trailing=False, same=True):
    return {"kind": "declared-array", "storage": storage, "cap_bytes": n, "elem_size": elem,
            "decl": "buf: char[%d]" % n, "trailing": trailing, "same_function": same}


def alloc(size_expr, mult=1, cap_bytes=None, bounds=None, same=True):
    return {"kind": "allocation", "storage": "heap", "size_expr": size_expr,
            "size_bounds": bounds, "size_mult": mult, "cap_bytes": cap_bytes, "elem_size": 1,
            "decl": "call to malloc at src/a.c:3", "trailing": False, "same_function": same}


def bounds(lo, hi, size=4, unsigned=True):
    return {"lower": lo, "upper": hi, "type_size": size, "unsigned": unsigned}


def verdict(e):
    return decide(build_state(e)["extraction"]["model"])


# ---------------------------------------------------------------- parsing

def test_the_renderers_language_parses_to_linear_forms():
    assert parse("(0) + (2) * 4").sym.render() == "8"
    assert parse("n + 1").sym.terms == {"n": 1, "": 1}
    assert parse("msg.sct.length").sym.terms == {"msg.sct.length": 1}
    assert parse("p->len * 2 + 3").sym.terms == {"p->len": 2, "": 3}
    p = parse("__cast<size_t>(n) + 1")
    assert p.sym.terms == {"n": 1, "": 1} and p.casts == [("size_t", "n")]
    assert parse("strlen(s) + 1").sym.terms == {"strlen(s)": 1, "": 1}
    assert parse("(a * b)").sym.terms == {"(a * b)": 1}
    assert parse("-x").sym.terms == {"x": -1}
    assert parse("0x10").sym.render() == "16"
    two = parse("? + ?").sym
    assert len(two.terms) == 2                      # two unknowns do not merge
    assert parse("f(...)").sym is not None
    assert parse("").sym is None and parse(None).sym is None


# ------------------------------------------------------------- capacities

def test_a_declared_array_decides_both_ways():
    fits = ev(capacities=[arr(64)], length_expr="64", length_bounds=bounds(64, 64, 8))
    assert verdict(fits) == 0
    over = ev(capacities=[arr(64)], length_expr="65", length_bounds=bounds(65, 65, 8))
    assert verdict(over) == 1
    st = build_state(over)
    assert st["extraction"]["sufficient"] and st["extraction"]["model"]["risk"] == "escapes"


def test_an_offset_moves_the_write():
    # memcpy(buf + 60, src, 8) into char buf[64]
    e = ev(capacities=[arr(64)], dest_expr="(buf + 60)", offset_expr="(0) + (60) * 1",
           length_expr="8", length_bounds=bounds(8, 8, 8))
    assert verdict(e) == 1
    e["offset_expr"] = "(0) + (56) * 1"
    assert verdict(e) == 0


def test_no_capacity_and_several_capacities_both_refuse():
    none = ev(length_expr="8", length_bounds=bounds(8, 8, 8))
    st = build_state(none)
    assert decide(st["extraction"]["model"]) is None
    assert any(r["code"] == "capacity_unresolved" for r in st["extraction"]["refusal"])
    two = ev(capacities=[arr(64), alloc("n")], length_expr="8", length_bounds=bounds(8, 8, 8))
    st = build_state(two)
    assert decide(st["extraction"]["model"]) is None
    assert any(r["code"] == "capacity_ambiguous" for r in st["extraction"]["refusal"])
    assert st["extraction"]["model"]["cap_bytes"] is None


def test_a_trailing_array_member_has_no_declared_capacity():
    # struct { ...; char name[1]; } allocated with strlen extra: the declared 1
    # is not the capacity and the write must not be REPORTed against it
    e = ev(kind="cpy", callee="strcpy", sink_text="strcpy(e->name, s)", dest_expr="e->name",
           base_expr="e->name", capacities=[arr(1, storage="member", trailing=True)],
           source_expr="s")
    st = build_state(e)
    assert decide(st["extraction"]["model"]) is None
    assert any(r["code"] == "capacity_unresolved" for r in st["extraction"]["refusal"])


# ----------------------------------------------------------------- extents

def test_string_copies_from_a_literal_and_from_a_symbol():
    lit = ev(kind="cpy", callee="strcpy", sink_text='strcpy(buf, "hello")',
             capacities=[arr(6)], source_expr="__strlit(5)")
    assert verdict(lit) == 0
    lit["capacities"] = [arr(5)]
    assert verdict(lit) == 1
    sym = ev(kind="cpy", callee="strcpy", capacities=[arr(64)], source_expr="s")
    st = build_state(sym)
    assert st["extraction"]["model"]["write_bytes"] == "strlen(s) + 1"
    assert decide(st["extraction"]["model"]) is None


def test_a_bounded_formatted_write_uses_its_bound():
    e = ev(kind="snprintf", callee="snprintf", sink_text="snprintf(buf, 256, fmt, x)",
           capacities=[arr(81)], length_expr="256", length_bounds=bounds(256, 256, 8))
    assert verdict(e) == 1
    e["length_expr"], e["length_bounds"] = "81", bounds(81, 81, 8)
    assert verdict(e) == 0


def test_an_indexed_store_uses_the_index_and_the_element_size():
    e = ev(kind="indexed store", callee="", sink_text="a[i] = ...", dest_expr="a", base_expr="a",
           capacities=[arr(40, elem=4)], index_expr="9", index_bounds=bounds(9, 9),
           store_size=4)
    assert verdict(e) == 0
    e["index_expr"], e["index_bounds"] = "10", bounds(10, 10)
    assert verdict(e) == 1


def test_a_range_bound_on_the_index_proves_fits_only():
    # for (i = 0; i < 10; i++) a[i] = x;  with int a[10]: the analysis bounds i
    e = ev(kind="indexed store", callee="", sink_text="a[i] = ...", dest_expr="a", base_expr="a",
           capacities=[arr(40, elem=4)], index_expr="i", index_bounds=bounds(0, 9), store_size=4,
           index_symbols=[{"name": "i", "type": "int", "size": 4, "unsigned": False}])
    st = build_state(e)
    assert st["extraction"]["model"]["start_off_max"] == 36
    assert decide(st["extraction"]["model"]) == 0
    # bound 10 (one past): nothing is proven either way
    e["index_bounds"] = bounds(0, 10)
    assert verdict(e) is None
    # a bound the analysis could not keep (the type's whole range) proves nothing
    e["index_bounds"] = bounds(-2147483648, 2147483647, 4, False)
    assert build_state(e)["extraction"]["model"]["start_off_max"] is None


# ---------------------------------------------------------- the wrap argument

def test_wrap_prone_forms():
    assert wrap_prone(parse("n").sym) is False
    assert wrap_prone(parse("n + 1").sym) is True
    assert wrap_prone(parse("2 * n").sym) is True
    assert wrap_prone(parse("(a * b)").sym) is True
    assert wrap_prone(parse("64").sym) is None


def test_malloc_n_plus_one_then_b_n_is_refused_until_something_bounds_n():
    # LibVNC c5ba3fee85: buffer = malloc(length + 1); buffer[length] = 0
    e = ev(kind="indexed store", callee="", sink_text="buffer[length] = ...", dest_expr="buffer",
           base_expr="buffer", capacities=[alloc("length + 1")], index_expr="length",
           index_bounds=bounds(0, 4294967295), store_size=1,
           index_symbols=[{"name": "length", "type": "unsigned int", "size": 4, "unsigned": True}],
           capacity_symbols=[{"name": "length", "type": "unsigned int", "size": 4, "unsigned": True}])
    st = build_state(e)
    m = st["extraction"]["model"]
    assert m["cap_wrap_prone"] is True and not m["cap_constrained"]
    assert decide(m) is None
    # the fix: if (length > 1<<20) return;  a dominating bound rules the wrap out
    e["guards"] = [{"lhs": "length", "op": ">", "rhs": "1048576", "holds": False, "line": 4}]
    m = build_state(e)["extraction"]["model"]
    assert m["cap_constrained"] is True and decide(m) == 0
    # or the range analysis proved the size stayed below its type's maximum
    e["guards"] = []
    e["capacities"] = [alloc("length + 1", bounds=bounds(1, 1048577, 8))]
    m = build_state(e)["extraction"]["model"]
    assert m["cap_constrained"] is True and decide(m) == 0
    # a widening cast before the + 1 on a 32-bit unsigned: no wrap on LP64
    e["capacities"] = [alloc("__cast<size_t>(length) + 1")]
    m = build_state(e)["extraction"]["model"]
    assert m["cap_wrap_prone"] is False and decide(m) == 0


def test_not_equal_to_the_type_maximum_bounds_only_the_plus_one_form():
    base = dict(kind="indexed store", callee="", sink_text="b[n] = ...", dest_expr="b",
                base_expr="b", index_expr="n", index_bounds=bounds(0, 4294967295), store_size=1,
                index_symbols=[{"name": "n", "type": "unsigned int", "size": 4, "unsigned": True}],
                capacity_symbols=[{"name": "n", "type": "unsigned int", "size": 4, "unsigned": True}],
                guards=[{"lhs": "n", "op": "==", "rhs": "UINT_MAX", "holds": False, "line": 2}])
    one = ev(capacities=[alloc("n + 1")], **base)
    assert verdict(one) == 0
    two = ev(capacities=[alloc("n + 2")], **base)
    assert verdict(two) is None


def test_a_cross_frame_allocation_compares_constants_only():
    e = ev(capacities=[alloc("n", same=False)], length_expr="n",
           length_bounds=bounds(0, 4294967295, 8))
    st = build_state(e)
    assert st["extraction"]["model"]["capacity_source"] == "codeql"
    assert decide(st["extraction"]["model"]) is None
    e = ev(capacities=[alloc("64", cap_bytes=64, same=False)], length_expr="8",
           length_bounds=bounds(8, 8, 8))
    assert verdict(e) == 0


def _bind(frm, to, **sym):
    b = {"from": frm, "to": to, "symbols": []}
    if sym:
        b["symbols"] = [dict(name=to, **sym)]
    return b


def test_a_cross_frame_symbolic_capacity_is_refused_unless_the_call_binds_its_names():
    # `p = xmalloc(n)` where the wrapper's `n` is this frame's `k`: `p[k]` escapes
    e = ev(kind="indexed store", callee=None, index_expr="k", store_size=1,
           capacities=[alloc("n", same=False) | {"binding": [_bind("n", "k", type="size_t",
                                                                     size=8, unsigned=True)]}])
    st = build_state(e)
    m = st["extraction"]["model"]
    assert m["cap_bytes"] == "k" and m["capacity_rebound"] is True
    assert decide(m) == 1
    # the same wrapper called with `k + 8` for a write at `k - 1` never reads the
    # callee's `k` as the caller's: no binding for the name, no capacity
    e = ev(kind="indexed store", callee=None, index_expr="(k - 1)", store_size=1,
           capacities=[alloc("(k + 4)", same=False) | {"binding": [_bind("b", "d")]}])
    st = build_state(e)
    m = st["extraction"]["model"]
    assert m["cap_bytes"] is None and m["capacity_other_frame"] is True
    assert "capacity_unresolved" in [r["code"] for r in st["extraction"]["refusal"]]
    assert decide(m) is None
    # no binding at all (a global carried it): refused the same way
    e = ev(capacities=[alloc("n", same=False)], length_expr="n")
    assert build_state(e)["extraction"]["model"]["cap_bytes"] is None


def test_a_callers_guard_at_the_exit_call_reads_in_the_callees_names():
    from cull.extract.codeql_evidence import parse_relations
    b = [_bind("b", "d"), _bind("n", "len", type="size_t", size=8, unsigned=True)]
    ev_ = {"relations": [{"lhs": "n", "op": "!=", "rhs": None, "k": 0, "line": 7, "frame": "caller"},
                         {"lhs": "i", "op": "<", "rhs": "n", "k": 0, "line": 8, "frame": "caller"},
                         {"lhs": "m", "op": "<", "rhs": None, "k": 4, "line": 9, "frame": "caller"}]}
    rels = parse_relations(ev_, b)
    assert [(r["lhs"], r["op"], r["rhs"], r["k"]) for r in rels] == [("len", "!=", None, 0)]
    # `d[len - 1]` under the caller's `if (n == 0) return`: fits
    e = ev(kind="indexed store", callee=None, index_expr="(len - 1)", store_size=1,
           capacities=[alloc("n", same=False) | {"binding": b}], relations=ev_["relations"])
    assert verdict(e) == 0


def test_two_calls_with_different_bindings_are_two_capacities():
    from cull.extract.codeql_evidence import _dedupe
    a = alloc("n", same=False) | {"binding": [_bind("n", "8")]}
    b = alloc("n", same=False) | {"binding": [_bind("n", "k")]}
    assert len(_dedupe([a, b])) == 2
    assert len(_dedupe([a, dict(a)])) == 1


def test_guard_relations_settle_symbolic_comparisons_by_value():
    # `p = malloc(n); if (i < n) p[i] = 1`: fits; `if (i >= n) p[i]`: escapes
    lt = {"lhs": "i", "op": "<", "rhs": "n", "k": 0, "line": 4}
    ge = {"lhs": "i", "op": ">=", "rhs": "n", "k": 0, "line": 4}
    usym = [{"name": "i", "type": "size_t", "size": 8, "unsigned": True}]
    for rel, want in ((lt, 0), (ge, 1)):
        e = ev(kind="indexed store", callee=None, index_expr="i", store_size=1,
               capacities=[alloc("n")], relations=[rel], index_symbols=usym)
        assert verdict(e) == want, rel
    # a signed `i` with `i < n` alone: the start may be negative, so no DROP
    e = ev(kind="indexed store", callee=None, index_expr="i", store_size=1,
           capacities=[alloc("n")], relations=[lt])
    assert verdict(e) is None
    # ... unless a guard puts a floor under it
    e = ev(kind="indexed store", callee=None, index_expr="i", store_size=1,
           capacities=[alloc("n")],
           relations=[lt, {"lhs": "i", "op": ">=", "rhs": None, "k": 0, "line": 4}])
    assert verdict(e) == 0
    # `if (len <= n) memcpy(p, src, len)`: `len < n + 1`; the start is the constant 0
    e = ev(capacities=[alloc("n")], length_expr="len",
           relations=[{"lhs": "len", "op": "<", "rhs": "n", "k": 1, "line": 4}])
    assert verdict(e) == 0
    # a guard that does not cover the symbol says nothing
    e = ev(kind="indexed store", callee=None, index_expr="i", store_size=1,
           capacities=[alloc("n")], relations=[{"lhs": "j", "op": "<", "rhs": "n", "k": 0}])
    assert verdict(e) is None
    # a 4-byte element with `calloc(n, 4)`: the product can wrap, so the wrap
    # argument refuses before any relation is read (the corpus CVE class)
    e = ev(kind="indexed store", callee=None, index_expr="i", store_size=4,
           capacities=[alloc("n", mult=4)], relations=[lt])
    assert verdict(e) is None


def test_the_capacity_at_its_bounds_must_fit_the_targets_size_t():
    from cull.extract import extract_c as _X
    # `malloc(data * sizeof(int))` with `data` fixed at 1073741825, `i < data`:
    # 4294967300 bytes fits a 64-bit size_t and wraps a 32-bit one (Juliet CWE-680)
    e = ev(kind="indexed store", callee=None, index_expr="i", store_size=4,
           capacities=[alloc("data", mult=4, bounds=bounds(1073741825, 1073741825, 4, False))],
           index_symbols=[{"name": "i", "type": "size_t", "size": 8, "unsigned": True}],
           relations=[{"lhs": "i", "op": "<", "rhs": "data", "k": 0, "line": 3}])
    try:
        _X.set_target(64)
        assert verdict(e) == 0
        _X.set_target(32)
        st = build_state(e)
        assert st["extraction"]["model"]["cap_constrained"] is False
        assert decide(st["extraction"]["model"]) is None
        # a guard `n < 100` closes `n + 1` and `4 * n` on both widths; `n <= 2^30` closes
        # only `n + 1` on ILP32
        for cap_expr, mult, k, want in (("(n + 1)", 1, 100, True), ("n", 4, 100, True),
                                        ("(n + 1)", 1, (1 << 30) + 1, True), ("n", 4, (1 << 30) + 1, False)):
            e2 = ev(kind="indexed store", callee=None, index_expr="0", store_size=1,
                    capacities=[alloc(cap_expr, mult=mult)],
                    capacity_symbols=[{"name": "n", "type": "unsigned int", "size": 4, "unsigned": True}],
                    relations=[{"lhs": "n", "op": "<", "rhs": None, "k": k, "line": 2}])
            assert build_state(e2)["extraction"]["model"]["cap_constrained"] is want, (cap_expr, mult, k)
    finally:
        _X.set_target(64)


def test_a_drop_needs_the_start_nonnegative_too():
    # `data = buf - 8; for (i = 0; i < 100; i++) data[i] = c` ends inside the
    # 100-byte buffer and starts 8 bytes before it: never a DROP
    lt = {"lhs": "i", "op": "<", "rhs": None, "k": 100, "line": 3}
    e = ev(kind="indexed store", callee=None, index_expr="i", store_size=1,
           capacities=[arr(100) | {"base_offset": -8}], index_bounds=bounds(0, 99, 4, False),
           relations=[lt])
    st = build_state(e)
    m = st["extraction"]["model"]
    assert m["start_off"] == "i - 8" and m["start_off_min"] == -8
    assert decide(m) is None
    # with the pointer at +8 instead, the same loop fits
    e = ev(kind="indexed store", callee=None, index_expr="i", store_size=1,
           capacities=[arr(100) | {"base_offset": 8}], index_bounds=bounds(0, 91, 4, False))
    assert verdict(e) == 0
    # `p[k - 1]` with `k` unsigned: refused until something floors `k` at 1
    usym = [{"name": "k", "type": "size_t", "size": 8, "unsigned": True}]
    e = ev(kind="indexed store", callee=None, index_expr="(k - 1)", store_size=1,
           capacities=[alloc("k")], index_symbols=usym)
    assert verdict(e) is None
    e = ev(kind="indexed store", callee=None, index_expr="(k - 1)", store_size=1,
           capacities=[alloc("k")], index_symbols=usym,
           relations=[{"lhs": "k", "op": "!=", "rhs": None, "k": 0, "line": 2}])
    assert verdict(e) == 0
    e = ev(kind="indexed store", callee=None, index_expr="(k - 1)", store_size=1,
           capacities=[alloc("k")],
           relations=[{"lhs": "k", "op": ">=", "rhs": None, "k": 1, "line": 2}])
    assert verdict(e) == 0
    # a constant negative start is an escape whatever the extent
    e = ev(capacities=[arr(100) | {"base_offset": -8}], length_expr="strlen(s)")
    assert verdict(e) == 1


def test_relations_bound_the_wrap_argument_and_stale_guards_do_not():
    # `if (n < 100) { p = malloc(n + 1); p[n] = 0; }`: the relation is on the very `n`
    e = ev(kind="indexed store", callee=None, index_expr="n", store_size=1,
           capacities=[alloc("(n + 1)")],
           capacity_symbols=[{"name": "n", "type": "size_t", "size": 8, "unsigned": True}],
           relations=[{"lhs": "n", "op": "<", "rhs": None, "k": 100, "line": 2}])
    st = build_state(e)
    assert st["extraction"]["model"]["cap_constrained"] is True
    assert st["extraction"]["model"]["unsigned_symbols"] == ["n"]
    assert decide(st["extraction"]["model"]) == 0
    # with the guard text present but no value-matched relation: not constrained
    e = ev(kind="indexed store", callee=None, index_expr="n", store_size=1,
           capacities=[alloc("(n + 1)")],
           capacity_symbols=[{"name": "n", "type": "size_t", "size": 8, "unsigned": True}],
           guards=[{"lhs": "n", "op": "<", "rhs": "100", "holds": True, "line": 2}],
           relations=[])
    st = build_state(e)
    assert st["extraction"]["model"]["cap_constrained"] is False
    assert decide(st["extraction"]["model"]) is None


# ------------------------------------------------------------------ records

def test_a_record_carries_the_scan_shape_and_no_function_text():
    e = ev(capacities=[arr(64)], length_expr="65", length_bounds=bounds(65, 65, 8),
           path="tests/x.c")
    rec = record_from_evidence(e, reachability="input")
    assert rec["verdict"] == "REPORT" and rec["arith_verdict"] == 1
    assert rec["is_test_file"] is True and rec["parse_error"] is False
    assert rec["function"] == "f" and rec["function_line"] == 1 and rec["line"] == 5
    assert rec["schema_valid"], rec["schema_errors"]
    assert rec["function_source"] is None and rec["layer2"] == "codeql"
    assert rec["flow"]["candidates"][0]["reachability"] == "input"
    assert "65" in rec["why"] and "64" in rec["why"]


# ---------------------------------------------------- provenance soundness

def test_an_allocation_of_another_aggregate_type_is_not_a_capacity():
    """curl: `rtsp = data->req.protop` (a void * field every protocol stores
    its own struct into); the provenance that reaches it is `&http_proxy`, a
    `struct HTTP` of 552 bytes, and `rtsp->CSeq_recv` sits at offset 560 of
    `struct RTSP`. The size of what reached the pointer says nothing about
    the object the pointer's type describes: refused, never REPORTed."""
    cap = {"kind": "scalar", "storage": "stack", "cap_bytes": 552, "elem_size": 552,
           "alloc_type": "HTTP", "base_type": "RTSP", "decl": "&http_proxy: HTTP at lib/http_proxy.c:104",
           "trailing": False, "same_function": False}
    e = ev(kind="field store", callee="", sink_text="rtsp->CSeq_recv = ...", dest_expr="rtsp->CSeq_recv",
           base_expr="rtsp", capacities=[cap], offset_expr="(0) + 560", store_size=8)
    st = build_state(e)
    assert decide(st["extraction"]["model"]) is None
    assert any("differs" in (r.get("detail") or "") for r in st["extraction"]["refusal"])
    # a byte buffer viewed as a struct is the normal case and still decides
    cap2 = dict(cap, alloc_type="char", base_type="RTSP", cap_bytes=600)
    e["capacities"] = [cap2]
    assert verdict(e) == 0
    e["capacities"] = [dict(cap2, cap_bytes=552)]
    assert verdict(e) == 1


def test_constant_equal_capacities_from_several_callers_are_one():
    caps = [dict(arr(64), same=False, decl="buf: char[64] at a.c:1"),
            dict(arr(64), same=False, decl="buf: char[64] at b.c:9")]
    e = ev(capacities=caps, length_expr="65", length_bounds=bounds(65, 65, 8))
    assert verdict(e) == 1
    e["capacities"] = [caps[0], dict(arr(128), same=False, decl="big: char[128] at c.c:3")]
    st = build_state(e)
    assert decide(st["extraction"]["model"]) is None
    assert any(r["code"] == "capacity_ambiguous" for r in st["extraction"]["refusal"])


def test_function_source_is_read_by_line_range(tmp_path):
    from cull.extract.codeql_evidence import function_source
    src = tmp_path / "a.c"
    src.write_text("int x;\nvoid f(void)\n{\n  return;\n}\nint y;\n")
    assert function_source(str(tmp_path), "a.c", 2, 5) == "void f(void)\n{\n  return;\n}\n"
    assert function_source(str(tmp_path), "a.c", 2, 99) is None
    assert function_source(str(tmp_path), "missing.c", 1, 2) is None
    assert function_source(None, "a.c", 1, 2) is None


# ------------------------------------------------------------------ lifetime

def test_lifetime_decides_by_dominance_and_the_same_value():
    from cull.extract.lifetime_evidence import decide, record_from_evidence
    base = {"role": "free-evidence", "path": "src/a.c", "line": 9, "col": 5, "function": "f",
            "function_line": 1, "function_end_line": 12, "free_line": 7, "free_text": "call to free",
            "freed_expr": "p", "via": "", "always": True, "use_text": "p", "use_kind": "index",
            "relation": "dominates"}
    v, tier, _, why = decide(base)
    assert v == 1 and tier == "proven" and "use after free" in why
    v, tier, _, why = decide(base | {"use_kind": "free"})
    assert v == 1 and tier == "proven" and "double free" in why
    v, tier, _, _ = decide(base | {"relation": "reaches"})
    assert v is None and tier == "freed-on-some-path"
    v, tier, _, _ = decide(base | {"via": "maybe_release", "always": False})
    assert v is None and tier == "freed-in-callee"
    v, tier, _, _ = decide(base | {"via": "release", "always": True})
    assert v == 1 and tier == "proven"
    v, tier, _, _ = decide(base | {"use_kind": "argument"})
    assert v is None and tier == "passed-after-free"
    rec = record_from_evidence(base, "input")
    assert rec["verdict"] == "REPORT" and rec["triage"] == 1.0 and rec["cwe"] == "CWE-416"
    assert rec["state"]["cwe"] == "CWE-416" and rec["refusal"] == []
    rec = record_from_evidence(base | {"relation": "reaches"}, None)
    assert rec["verdict"] == "ESCALATE" and rec["refusal"] == ["lifetime_undecided"]
    assert rec["triage_tier_name"] == "freed-on-some-path" and 0 < rec["triage"] < 1


# ---------------------------------------------------------------- callee contracts

def _contract_ev(length, cap, **kw):
    ev = {"role": "write-evidence", "kind": "callee", "callee": "read_rec",
          "contract": "read_rec hands it to rd_impl into the descriptor resp/resplen",
          "sink_text": "read_rec(o, c, b, %s)" % length, "function": "f", "function_line": 1,
          "function_end_line": 9, "path": "src/a.c", "line": 5, "col": 5,
          "dest_expr": "b", "base_expr": "b", "base_kind": "local", "offset_expr": "0",
          "offset_symbols": [],
          "capacities": [{"kind": "declared-array", "storage": "stack", "cap_bytes": cap,
                          "elem_size": 1, "decl": "b: char[%d]" % cap, "trailing": False,
                          "same_function": True}],
          "capacity_symbols": [], "length_expr": str(length), "length_bounds": None,
          "length_symbols": [], "source_expr": None, "index_expr": None, "index_bounds": None,
          "index_symbols": [], "store_size": None, "guards": [], "relations": []}
    ev.update(kw)
    return ev


def test_a_contract_that_exceeds_ranks_high_and_never_reports():
    from cull.triage_evidence import score, CONTRACT_OVER
    rec = record_from_evidence(_contract_ev(16, 4))
    assert rec["verdict"] is None and rec["arith_verdict"] is None
    assert "extent_by_contract" in rec["refusal"]
    m = rec["state"]["extraction"]["model"]
    assert m["contract_exceeds"] and not m["contract_fits"]
    s, tier, reasons = score(rec)
    assert tier == CONTRACT_OVER and "contract, not proven" in reasons[0]


def test_a_contract_that_fits_ranks_low_and_never_drops():
    from cull.triage_evidence import score, CONTRACT_FITS
    rec = record_from_evidence(_contract_ev(4, 4))
    assert rec["verdict"] is None
    s, tier, _ = score(rec)
    assert tier == CONTRACT_FITS and s < 0.1


def test_an_undecided_contract_keeps_its_ordinary_tier():
    from cull.triage_evidence import score, UNBOUNDED
    rec = record_from_evidence(_contract_ev("n", 4, length_symbols=[
        {"name": "n", "type_size": 8, "unsigned": True}]))
    assert rec["verdict"] is None
    assert "comparison_undecidable" in rec["refusal"] or "extent_by_contract" in rec["refusal"]
    _, tier, _ = score(rec)
    assert tier in (UNBOUNDED, "wrap-prone")


def _scanf_ev(width, cap=32):
    return ev(kind="scanf", callee="fscanf", scan_width=width, dest_expr="temp", base_expr="temp",
              sink_text="fscanf(..., temp, ...)", capacities=[arr(cap)])


def test_a_scanf_conversion_with_no_width_is_sized_by_the_input():
    from cull.triage_evidence import score, INPUT_SIZED
    rec = record_from_evidence(_scanf_ev(None))
    assert rec["verdict"] != "DROP" and rec["verdict"] != "REPORT"
    assert rec["state"]["extraction"]["model"]["extent_by_input"] is True
    s, tier, reasons = score(rec)
    assert tier == INPUT_SIZED and "input alone decides" in reasons[0]


def test_a_scanf_width_decides_both_ways():
    assert record_from_evidence(_scanf_ev(31))["verdict"] == "DROP"      # 31 + NUL fits 32
    assert record_from_evidence(_scanf_ev(40))["verdict"] == "REPORT"    # 41 bytes into 32


# ------------------------------------------------ the query packs' models

def test_a_size_checked_write_is_bounded_by_its_size_not_its_count():
    # _snwprintf_s(buf, 512, _TRUNCATE, ..) into wchar_t buf[512] on Windows:
    # 512 two-byte units fit 1024 bytes; `_TRUNCATE` is no length
    e = ev(kind="wchecked", callee="_snwprintf_s", capacities=[arr(1024, elem=2)],
           length_expr="512", length_bounds=bounds(512, 512, 8), wchar_bytes=2)
    assert verdict(e) == 0
    # the same size given as 1024 units is 2048 bytes: it escapes
    e = ev(kind="wchecked", callee="_snwprintf_s", capacities=[arr(1024, elem=2)],
           length_expr="1024", length_bounds=bounds(1024, 1024, 8), wchar_bytes=2)
    assert verdict(e) == 1
    # with no wchar_t in the program the unit is glibc's 4 bytes
    e = ev(kind="wchecked", callee="wcscpy_s", capacities=[arr(1024, elem=4)],
           length_expr="256", length_bounds=bounds(256, 256, 8))
    assert verdict(e) == 0
    e = ev(kind="checked", callee="strcpy_s", capacities=[arr(16)],
           length_expr="32", length_bounds=bounds(32, 32, 8))
    assert verdict(e) == 1


def test_an_allocator_that_may_return_another_block_gives_no_capacity():
    # a wrapper that returns malloc's block or one from a function table
    e = ev(capacities=[alloc("8", cap_bytes=8, same=False) | {"alt_source": "mixed_alloc"}],
           length_expr="16", length_bounds=bounds(16, 16, 8))
    st = build_state(e)
    assert st["extraction"]["model"]["cap_bytes"] is None
    assert "capacity_unresolved" in [r["code"] for r in st["extraction"]["refusal"]]
    assert decide(st["extraction"]["model"]) is None
    # the same wrapper with every path its own allocation still decides
    e = ev(capacities=[alloc("8", cap_bytes=8, same=False) | {"alt_source": None}],
           length_expr="16", length_bounds=bounds(16, 16, 8))
    assert verdict(e) == 1


def test_one_name_with_two_values_does_not_cancel():
    # p = alloc(n); n = other; memcpy(p + 32, s, n)
    e = ev(capacities=[alloc("n")], length_expr="n", offset_expr="32",
           rebound_names=["n"])
    m = build_state(e)["extraction"]["model"]
    assert m["cap_bytes"] == "n@capacity"
    assert decide(m) is None
    # the name unchanged between the two: the offset alone proves the escape
    e = ev(capacities=[alloc("n")], length_expr="n", offset_expr="32")
    assert verdict(e) == 1
