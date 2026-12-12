"""Function summaries: a callee's write, decided in the caller's frame.
Run: python3 tests/test_summaries.py   (also a pytest module)

`cull.extract.summaries`. Every earlier cross-frame attempt pulled a CAPACITY
down into the callee, where it names another frame's variables and can never
unify with the write. This is the other direction: the callee's write stated in
its parameters' terms and instantiated at the call, where the destination has a
size. Each case here is a shape real C has (`rfbReadExactTimeout`,
`ReadFromRFBServer`, `encodingName`), reduced.
"""
import _testpacks  # noqa: F401  (the tests' pack configuration)
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "src"))

from cull.extract.decision import decide                               # noqa: E402
from cull.extract.extract_c import extract                             # noqa: E402
from cull.extract.summaries import build_summaries_from_sources        # noqa: E402

READ_EXACT = ("int read_exact(int sock, char *buf, int len) { int n; while (len > 0) { "
              "n = read(sock, buf, len); if (n > 0) { buf += n; len -= n; } else return 0; } return 1; }")
READ_ALL = "int read_all(int sock, char *buf, int len) { return read_exact(sock, buf, len); }"
READ_BUF = ("int read_buf(struct C *c, char *out, unsigned n) { if (n <= c->buffered) { "
            "memcpy(out, c->ptr, n); return 1; } memcpy(out, c->ptr, c->buffered); "
            "out += c->buffered; n -= c->buffered; while (n > 0) { int i = read(c->sock, out, n); "
            "if (i <= 0) return 0; out += i; n -= i; } return 1; }")
SAFE_COPY = "void safe_copy(char *dst, const char *src, unsigned n, unsigned cap) { if (n > cap) return; memcpy(dst, src, n); }"
RAW_COPY = "void raw_copy(char *dst, const char *src, unsigned n) { memcpy(dst, src, n); }"
SET_FLAG = "void set_flag(int *out) { *out = 1; }"
CLEAR = "void dbuf_free(struct DynBuf *s) { memset(s, 0, sizeof(*s)); }"
NAME = "void name_of(char *buf, int len) { snprintf(buf, len, \"Bell\"); }"
FILL = "void fill(int *table, int n) { int i; for (i = 0; i < n; i++) table[i] = i * 2; }"
PACK = "void pack(char *buf, int pix) { *buf++ = (char)(pix >> 8); *buf++ = (char)pix; *buf = 0; }"
PACK_ROW = "void pack_row(char *buf, int w, int pix) { int x; for (x = 0; x < w; x++) { *buf++ = (char)(pix >> 8); *buf++ = (char)pix; } }"
AT = "void at(char *p, int k, const char *s, int n) { memcpy(p + k, s, n); }"
AT2 = "void at2(char *p, int k) { p[k] = 0; }"
DRAIN = "void drain(unsigned *p, int n, int v) { while (n > 0) { *p++ = v; n--; } }"
DRAIN2 = "void drain2(char *p, unsigned n) { while (n-- > 0) *p++ = 0; }"
BAD_LOOP = "void bad_loop(char *p, int n) { int i; for (i = 0; i < n; i++) { i++; p[i] = 0; } }"
SM = build_summaries_from_sources([READ_EXACT, READ_ALL, READ_BUF, SAFE_COPY, RAW_COPY, SET_FLAG, CLEAR, NAME,
                                   FILL, PACK, PACK_ROW, AT, AT2, DRAIN, DRAIN2, BAD_LOOP])


def _v(src, sink):
    st = extract(src, "CWE-787", False, designated={"line": None, "expr": sink}, summaries=SM)
    return decide(st["extraction"]["model"]), st["extraction"]["model"]


def test_the_lockstep_read_loop_is_summarized_as_at_most_its_count():
    sm = SM["read_exact"][0]
    assert sm["shape"] == "lockstep" and sm["dest_index"] == 1 and sm["bytes_text"] == "len"
    assert sm["upper_bound_only"]


def test_a_wrapper_of_a_wrapper_summarizes_at_the_fixpoint():
    assert SM["read_all"][0]["bytes_text"] == "len"


def test_the_buffered_reader_summarizes_through_its_negated_guard():
    """`if (n <= c->buffered) {...return}` then `memcpy(out, ..., c->buffered)`:
    on that path `c->buffered < n`, so the advance is bounded by the count."""
    assert "read_buf" in SM and SM["read_buf"][0]["shape"] == "lockstep"


def test_a_callee_write_fits_its_callers_buffer():
    v, m = _v("void f(int s){ char buf[64]; read_exact(s, buf, 64); }", "read_exact(s, buf, 64);")
    assert v == 0 and m["callee"] == "read_exact"


def test_an_upper_bound_summary_never_proves_an_escape():
    """The loop may stop early; the callee may return before writing. A summary
    is an upper bound on the write, so `fits` is a proof and `escapes` is not."""
    v, m = _v("void f(int s){ char buf[16]; read_exact(s, buf, 64); }", "read_exact(s, buf, 64);")
    assert v is None and m["symbolic_relation"] == "escapes" and m["callee_guarded"]
    v, _ = _v("void f(const char *s){ char d[8]; safe_copy(d, s, 100, sizeof d); }", "safe_copy(d, s, 100, sizeof d);")
    assert v is None


def test_an_unconditional_callee_write_proves_an_escape():
    v, _ = _v("void f(const char *s){ char d[8]; raw_copy(d, s, 100); }", "raw_copy(d, s, 100);")
    assert v == 1


def test_the_wrap_argument_applies_in_the_caller():
    v, _ = _v("void f(int s, unsigned n){ if (n > 4096) return; char *b = malloc(n + 1); read_exact(s, b, n); }", "read_exact(s, b, n);")
    assert v == 0
    v, _ = _v("void f(int s, unsigned n){ char *b = malloc(n + 1); read_exact(s, b, n); }", "read_exact(s, b, n);")
    assert v is None


def test_a_scalar_store_through_a_parameter_is_sized_by_the_pointee():
    assert SM["set_flag"][0]["bytes_text"] == "sizeof(int)"
    assert _v("void f(void){ int x; set_flag(&x); }", "set_flag(&x);")[0] == 0
    assert _v("void f(void){ char c; set_flag((int *)&c); }", "set_flag((int *)&c);")[0] == 1


def test_a_write_at_an_offset_into_a_parameter_keeps_the_offset_apart():
    """`memcpy(p + k, s, n)`: the caller adds `k` to where `p` points. A
    negative `k` is a write before the object, not a shorter one."""
    assert SM["at"][0]["offset_terms"] == {"k": 1} and SM["at"][0]["bytes_terms"] == {"n": 1}
    v, m = _v("void f(const char *s){ char b[10]; at(b, 4, s, 6); }", "at(b, 4, s, 6);")
    assert v == 0 and m["start_off"] == 4
    v, m = _v("void f(const char *s){ char b[10]; at(b, 5, s, 6); }", "at(b, 5, s, 6);")
    assert v == 1
    v, m = _v("void f(const char *s){ char b[10]; at(b, -1, s, 6); }", "at(b, -1, s, 6);")
    assert v == 1 and m["start_off"] == -1
    v, m = _v("void f(){ char b[10]; at2(b, 10); }", "at2(b, 10);")
    assert v == 1


def test_an_indexed_loop_store_into_a_parameter_is_an_upper_bound():
    sm = SM["fill"][0]
    assert sm["bytes_terms"] == {"n": 4} and sm["upper_bound_only"]
    v, m = _v("void f(){ int t[8]; fill(t, 8); }", "fill(t, 8);")
    assert v == 0
    v, m = _v("void f(){ int t[8]; fill(t, 9); }", "fill(t, 9);")
    assert v is None
    assert "bad_loop" not in SM                # the counter is touched in the body


def test_pointer_advance_stores_count_their_elements():
    assert SM["pack"][0]["shape"] == "advance" and SM["pack"][0]["bytes_terms"] == {"": 3}
    assert SM["pack_row"][0]["bytes_terms"] == {"w": 2}
    v, m = _v("void f(int px){ char b[3]; pack(b, px); }", "pack(b, px);")
    assert v == 0
    v, m = _v("void f(int px){ char b[2]; pack(b, px); }", "pack(b, px);")
    assert v is None                            # an upper bound never proves an escape
    v, m = _v("void f(int px){ char b[16]; pack_row(b, 8, px); }", "pack_row(b, 8, px);")
    assert v == 0
    v, m = _v("void f(int px){ char b[15]; pack_row(b, 8, px); }", "pack_row(b, 8, px);")
    assert v is None


def test_the_lockstep_loop_counts_elements_of_the_pointee_size():
    """`unsigned *p; *p++ = v; n--` drains `n` ELEMENTS: 4n bytes, not n."""
    assert SM["drain"][0]["shape"] == "lockstep" and SM["drain"][0]["bytes_terms"] == {"n": 4}
    assert SM["drain2"][0]["bytes_terms"] == {"n": 1}
    v, m = _v("void f(){ unsigned b[4]; drain(b, 4, 0); }", "drain(b, 4, 0);")
    assert v == 0
    v, m = _v("void f(){ unsigned b[4]; drain(b, 5, 0); }", "drain(b, 5, 0);")
    assert v is None


def _tests():
    return [(k, v) for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]


def test_a_compound_key_is_read_in_the_callers_frame():
    """`dbuf_free(&s->dbuf)` where the CALLER also has an `s`: the callee's
    `sizeof(*s)` must become `sizeof(s->dbuf)`, the destination's own size, and
    never be read as the caller's `s` (gpac/quickjs, nine false REPORTs)."""
    v, m = _v("struct W { int n; struct DynBuf dbuf; char pad[64]; };"
              "void f(struct W *s){ dbuf_free(&s->dbuf); }", "dbuf_free(&s->dbuf);")
    assert v == 0 and m["callee"] == "dbuf_free"
    assert m.get("write_bytes") == "sizeof(s->dbuf)"


def test_an_actual_that_is_arithmetic_is_not_spliced_into_a_symbol():
    v, m = _v("void g(struct DynBuf *a, int k){ dbuf_free(a + k); }", "dbuf_free(a + k);")
    assert v is None


def test_a_bounded_callee_write_is_an_upper_bound_only():
    """`snprintf(buf, len, "Bell")` writes at most `len`; a caller passing a
    `len` larger than its buffer has a bug only if the formatted text is that
    long, which the summary cannot know. So it proves "fits", never "escapes"."""
    assert SM["name_of"][0]["upper_bound_only"]
    v, m = _v("void f(){ char b[8]; name_of(b, 64); }", "name_of(b, 64);")
    assert v is None
    v, m = _v("void f(){ char b[8]; name_of(b, 8); }", "name_of(b, 8);")
    assert v == 0


def test_sizeof_a_local_scalar_is_its_size_through_a_cast():
    v, m = _v("void f(int s){ unsigned fill; read_exact(s, (char *)&fill, sizeof(fill)); }",
              "read_exact(s, (char *)&fill, sizeof(fill));")
    assert v == 0 and m["cap_bytes"] == 4 and m["write_bytes"] == 4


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
