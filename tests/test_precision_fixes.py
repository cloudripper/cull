"""The two mechanical layer-1 bugs behind 32 of the 40 false REPORTs measured
on real code. Each test states the shape from the corpus
that produced the false REPORT and asserts the write is now refused (an
undecided verdict), never decided the other way."""
import _testpacks  # noqa: F401  (the tests' pack configuration)
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from cull.extract.decision import decide                               # noqa: E402
from cull.extract.extract_c import extract                             # noqa: E402


def _verdict(src, sink):
    st = extract(src, "CWE-787", False, designated={"line": None, "expr": sink})
    m = st["extraction"]["model"]
    return decide(m), m, st


def test_a_subscript_on_an_array_of_pointers_is_a_pointer_not_a_slice():
    """gpac applications/testapps/dmbrs/main.c: `u8 *ts[12] = {ts0, ...}` and
    `memset(ts[k], 0xFF, 204)`. `ts[k]` is the pointer stored in the array;
    it was read as 204 bytes at offset 8k of the 96-byte pointer array and
    REPORTed 25 times in one checkout."""
    src = ("typedef unsigned char u8;\n"
           "void f(void) { u8 ts0[204], ts1[204]; u8 *ts[2] = { ts0, ts1 };\n"
           "  memset(ts[1], 0xFF, 204); }")
    v, m, st = _verdict(src, "memset(ts[1], 0xFF, 204);")
    assert v is None
    assert m["cap_bytes"] is None
    # the pointer array itself, written as a whole, is still 16 bytes
    src2 = ("typedef unsigned char u8;\n"
            "void g(void) { u8 ts0[204]; u8 *ts[2] = { ts0, ts0 };\n"
            "  memset(ts, 0, 24); }")
    v, m, st = _verdict(src2, "memset(ts, 0, 24);")
    assert v == 1 and m["cap_bytes"] == 16
    # an array of non-pointers indexed once is a slice, and a row of a
    # declared 2-D array is a ROW: `rows[3]` in `char rows[4][8]` starts at
    # 24, not at 3 (which decided this 9-byte memset FITS in 32)
    src3 = "void h(void) { char rows[4][8]; memset(rows[3], 0, 9); }"
    v, m, st = _verdict(src3, "memset(rows[3], 0, 9);")
    assert v == 1 and m["cap_bytes"] == 32 and m["start_off"] == 24
    src4 = "void i(void) { char rows[4][8]; memset(rows[3], 0, 8); rows[3][7] = 0; rows[3][8] = 0; }"
    v, m, st = _verdict(src4, "memset(rows[3], 0, 8);")
    assert v == 0 and m["start_off"] == 24
    v, m, st = _verdict(src4, "rows[3][7] = 0;")
    assert v == 0 and m["start_off"] == 31
    v, m, st = _verdict(src4, "rows[3][8] = 0;")
    assert v == 1 and m["start_off"] == 32
    src5 = "void j(void) { int m[2][3][4]; m[1][2][3] = 0; m[1][2][4] = 0; }"
    v, m, st = _verdict(src5, "m[1][2][3] = 0;")
    assert v == 0 and m["start_off"] == 92
    v, m, st = _verdict(src5, "m[1][2][4] = 0;")
    assert v == 1 and m["start_off"] == 96


def test_an_ambiguous_destination_carries_no_capacity_into_the_model():
    """libarchive tar/test/test_windows.c: `p1 = fp1` in one branch (fp1 is
    `malloc(l)`, the SOURCE) and `p1 = malloc(l + 4 + 1)` in another, then
    `memcpy(p1 + 4, fp1, l)`. The resolver flagged the definition ambiguous
    and the state refused it as `capacity_ambiguous`, but the model kept the
    first candidate's `l` and `decide()` REPORTed against it."""
    src = ("void f(unsigned long l, int type) {\n"
           "  char *fp1 = malloc(l); char *p1 = NULL;\n"
           "  if (type == 0) { p1 = fp1; }\n"
           "  else { p1 = malloc(l + 4 + 1); memcpy(p1 + 4, fp1, l); p1[l + 4] = 0; }\n"
           "}")
    for sink in ("memcpy(p1 + 4, fp1, l);", "p1[l + 4] = 0;"):
        v, m, st = _verdict(src, sink)
        assert v is None, sink
        assert m["cap_bytes"] is None and m["cap_at_least"] is None
        codes = [r.get("code") or r.get("kind") or str(r)
                 for r in st["extraction"].get("refusal", [])]
        assert any("ambiguous" in str(c) for c in codes), codes
    # one definition reaching the sink still decides
    src2 = "void g(void) { char *p1 = malloc(10); p1[10] = 0; }"
    v, m, st = _verdict(src2, "p1[10] = 0;")
    assert v == 1
