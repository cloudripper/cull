"""Repository facts: declarations a function body cannot see, read from the
headers. Run: python3 tests/test_facts.py   (also a pytest module)

`cull.extract.facts`. Each case is a LibVNC shape reduced: `client->buffer`
declared `char buffer[RFB_BUFFER_SIZE]`, `msg.sct.length` declared `uint32_t`,
`sz_rfbProtocolVersionMsg` a macro. A fact is a declaration read verbatim, and
a name declared two ways is no fact at all.
"""
import _testpacks  # noqa: F401  (the tests' pack configuration)
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "src"))

from cull.extract.decision import decide                               # noqa: E402
from cull.extract.extract_c import extract                             # noqa: E402
from cull.extract.facts import build_facts_from_sources, eval_const    # noqa: E402

HEADER = """
#define RFB_BUFFER_SIZE (640*480)
#define sz_rfbProtocolVersionMsg 12
typedef unsigned int uint32_t;
typedef unsigned short uint16_t;
typedef struct { uint16_t x; uint16_t w; } rfbRectangle;
typedef struct { uint32_t length; } rfbServerCutTextMsg;
typedef struct _rfbClient { int sock; char buffer[RFB_BUFFER_SIZE]; int n;
#ifdef LIBVNCSERVER_HAVE_LIBZ
  int zlibStreamActive[4];
#endif
} rfbClient;
typedef char rfbProtocolVersionMsg[13];
#define sz_rfbServerCutTextMsg 8
typedef unsigned char uint8_t;
typedef unsigned long size_t;
typedef struct { uint8_t type; uint8_t pad1; uint16_t pad2; uint32_t length; } rfbSCT;
typedef union { uint8_t type; rfbSCT sct; } rfbServerToClientMsg;
struct addrinfo { int flags; int family; };
enum { E_A, E_B = 5, E_C };
struct Twice { int n; };
struct Twice { long n; };
"""
F = build_facts_from_sources([HEADER])


def _v(src, sink):
    st = extract(src, "CWE-787", False, designated={"line": None, "expr": sink}, facts=F)
    return decide(st["extraction"]["model"]), st["extraction"]["model"], st


def test_macros_and_enumerators_are_constants_and_a_redeclared_struct_is_not_a_fact():
    assert F["consts"]["RFB_BUFFER_SIZE"] == 307200
    assert F["consts"]["sz_rfbProtocolVersionMsg"] == 12
    assert F["consts"]["E_C"] == 6
    assert "Twice" not in F["structs"] and F["conflicts"]["Twice"] == 1
    assert eval_const("(1 << 4) + E_B", F["consts"]) == 21
    assert eval_const("x / 0", {"x": 1}) is None


def test_a_member_array_has_its_declared_capacity_through_a_pointer_parameter():
    v, m, st = _v("void f(rfbClient *client){ memcpy(client->buffer, client->buffer + 4, 3); }",
                  "memcpy(client->buffer, client->buffer + 4, 3);")
    assert m["cap_bytes"] == 307200 and v == 0
    v, m, st = _v("void f(rfbClient *client){ memset(client->buffer, 0, RFB_BUFFER_SIZE + 1); }",
                  "memset(client->buffer, 0, RFB_BUFFER_SIZE + 1);")
    assert v == 1


def test_sizeof_a_member_array_is_the_declared_size():
    v, m, st = _v("void f(rfbClient *client){ memset(client->buffer, 0, sizeof(client->buffer)); }",
                  "memset(client->buffer, 0, sizeof(client->buffer));")
    assert v == 0 and m["write_bytes"] == 307200


def test_a_macro_constant_sizes_a_local_array_and_its_index():
    v, m, st = _v("void f(){ char pv[sz_rfbProtocolVersionMsg + 1]; pv[sz_rfbProtocolVersionMsg] = 0; }",
                  "pv[sz_rfbProtocolVersionMsg] = 0;")
    assert v == 0 and m["cap_bytes"] == 13
    v, m, st = _v("void f(){ char pv[sz_rfbProtocolVersionMsg]; pv[sz_rfbProtocolVersionMsg] = 0; }",
                  "pv[sz_rfbProtocolVersionMsg] = 0;")
    assert v == 1


def test_a_local_shadows_a_macro():
    v, m, st = _v("void f(int sz_rfbProtocolVersionMsg){ char pv[4]; pv[sz_rfbProtocolVersionMsg] = 0; }",
                  "pv[sz_rfbProtocolVersionMsg] = 0;")
    assert v is None


def test_the_declared_unsigned_field_closes_the_wrap_argument():
    """A LibVNC CVE pair one fact short: `malloc(n + 1); b[n]` with an
    upper bound on `n` proves nothing while `n` might be negative, and
    `msg.sct.length` is `uint32_t` in a header. With the header, it decides."""
    src = ("void f(rfbServerToClientMsg msg){ char *b; if (msg.sct.length > 1024) return; "
           "b = malloc(msg.sct.length + 1); if (!b) return; b[msg.sct.length] = 0; }")
    v, m, st = _v(src, "b[msg.sct.length] = 0;")
    assert v == 0, (v, m)
    nohdr = extract(src, "CWE-787", False, designated={"line": None, "expr": "b[msg.sct.length] = 0;"})
    assert decide(nohdr["extraction"]["model"]) is None


def test_nothing_changes_without_facts():
    st = extract("void f(rfbClient *client){ memcpy(client->buffer, client->buffer + 4, 3); }",
                 "CWE-787", False, designated={"line": None, "expr": "memcpy(client->buffer, client->buffer + 4, 3);"})
    assert decide(st["extraction"]["model"]) is None


def test_a_field_under_ifdef_is_declared_and_has_its_capacity():
    v, m, st = _v("void f(rfbClient *client, int comp_ctl){ int stream_id = comp_ctl & 0x03; "
                  "client->zlibStreamActive[stream_id] = 0; }", "client->zlibStreamActive[stream_id] = 0;")
    assert m["cap_bytes"] == 16 and m["start_off_max"] == 12 and v == 0
    v, m, st = _v("void f(rfbClient *client, int comp_ctl){ int stream_id = comp_ctl & 0x07; "
                  "client->zlibStreamActive[stream_id] = 0; }", "client->zlibStreamActive[stream_id] = 0;")
    assert v is None                      # 0..7 into 4 elements: not proved either way


def test_a_checked_index_proves_fits_only_with_a_lower_bound():
    v, m, st = _v("void f(rfbClient *client, unsigned i){ if (i >= 4) return; client->zlibStreamActive[i] = 0; }",
                  "client->zlibStreamActive[i] = 0;")
    assert v == 0 and m["start_off_max"] == 12
    v, m, st = _v("void f(rfbClient *client, int i){ if (i >= 4) return; client->zlibStreamActive[i] = 0; }",
                  "client->zlibStreamActive[i] = 0;")
    assert v is None and m["start_off_max"] is None       # a negative i is not ruled out


def test_a_local_of_an_array_typedef_is_an_array():
    v, m, st = _v("void f(){ rfbProtocolVersionMsg pv; pv[sz_rfbProtocolVersionMsg] = 0; }",
                  "pv[sz_rfbProtocolVersionMsg] = 0;")
    assert v == 0 and m["cap_bytes"] == 13
    v, m, st = _v("void f(){ rfbProtocolVersionMsg pv; pv[13] = 0; }", "pv[13] = 0;")
    assert v == 1


def test_sizeof_a_struct_local_unifies_with_its_own_capacity():
    v, m, st = _v("void f(){ struct addrinfo hints; memset(&hints, 0, sizeof(hints)); }",
                  "memset(&hints, 0, sizeof(hints));")
    assert v == 0


def test_type_punning_into_a_union_fits_by_its_declared_lower_bound():
    """`((char *)&msg) + 1` filled with `sz - 1` bytes: the union is at least 8
    bytes (its largest member is), the write ends at byte 8, so it fits. One
    byte more and nothing is proved, since the union's true size is the ABI's."""
    src = "void f(int s){ rfbServerToClientMsg msg; read(s, ((char *)&msg) + 1, sz_rfbServerCutTextMsg - 1); }"
    v, m, st = _v(src, "read(s, ((char *)&msg) + 1, sz_rfbServerCutTextMsg - 1);")
    assert v == 0 and m["cap_at_least"] == 8 and m["start_off"] == 1
    src = "void f(int s){ rfbServerToClientMsg msg; read(s, ((char *)&msg) + 1, sz_rfbServerCutTextMsg); }"
    v, m, st = _v(src, "read(s, ((char *)&msg) + 1, sz_rfbServerCutTextMsg);")
    assert v is None


def test_a_pointer_cast_sets_the_arithmetic_unit():
    v, m, st = _v("void f(){ char b[8]; memset(((int *)b) + 1, 0, 4); }", "memset(((int *)b) + 1, 0, 4);")
    assert v == 0 and m["start_off"] == 4
    v, m, st = _v("void f(){ char b[8]; memset(((int *)b) + 1, 0, 5); }", "memset(((int *)b) + 1, 0, 5);")
    assert v == 1


def test_a_pointer_field_this_function_allocates_has_that_capacity():
    """LibVNC c2c4b81e6c, the CVE write itself: `client->desktopName =
    malloc((uint64_t)nameLength + 1)` then `client->desktopName[nameLength] = 0`.
    The vulnerable member has no bound on `nameLength` (uint32, so `+ 1` can
    wrap) and stays refused; the fixed member's `> 1<<20` guard closes it."""
    # a 64-bit field: `(uint64_t)x + 1` with a 32-bit `x` cannot wrap on the
    # 64-bit platform modelled (see the widening test), so the wrap argument
    # this test exercises needs an operand as wide as the cast
    hdr = ("typedef unsigned long uint64_t; typedef struct { uint64_t nameLength; } rfbServerInitMsg;"
           "typedef struct _rfbClientRec { char *desktopName; rfbServerInitMsg si; } rfbClientRec;")
    F2 = build_facts_from_sources([HEADER + hdr])

    def v2(src, sink):
        st = extract(src, "CWE-787", False, designated={"line": None, "expr": sink}, facts=F2)
        return decide(st["extraction"]["model"]), st["extraction"]["model"]

    vuln = ("int f(rfbClientRec *client){ client->desktopName = malloc((uint64_t)client->si.nameLength + 1); "
            "if (!client->desktopName) return 0; client->desktopName[client->si.nameLength] = 0; return 1; }")
    fixed = ("int f(rfbClientRec *client){ if (client->si.nameLength > 1<<20) return 0; "
             "client->desktopName = malloc((uint64_t)client->si.nameLength + 1); "
             "if (!client->desktopName) return 0; client->desktopName[client->si.nameLength] = 0; return 1; }")
    v, m = v2(vuln, "client->desktopName[client->si.nameLength] = 0;")
    assert v is None and m["cap_bytes"] == "client->si.nameLength + 1" and m["cap_constrained"] is False
    v, m = v2(fixed, "client->desktopName[client->si.nameLength] = 0;")
    assert v == 0 and m["cap_constrained"] is True
    over = fixed.replace("[client->si.nameLength] = 0", "[client->si.nameLength + 1] = 0")
    v, m = v2(over, "client->desktopName[client->si.nameLength + 1] = 0;")
    assert v == 1


def test_a_guard_matches_its_operand_through_a_cast_and_a_cast_is_not_a_symbol():
    """`malloc((uint64_t)len + 1)` under `if (len > 1<<20)`: the allocation's
    key carries the cast and the guard does not, and `uint64_t` is a type,
    not a value a check has to bound."""
    v, m, st = _v("void g(size_t len){ char *b; if (len > 1<<20) return; b = malloc((uint64_t)len + 1); b[len] = 0; }",
                  "b[len] = 0;")
    assert v == 0 and m["cap_constrained"] is True
    v, m, st = _v("void g(size_t len){ char *b = malloc((uint64_t)len + 1); b[len] = 0; }", "b[len] = 0;")
    assert v is None


def test_a_widening_cast_before_plus_one_cannot_wrap_on_a_64_bit_platform():
    """LibVNC 15bb719c03: `malloc((size_t)length + 1)` with `length` a
    `uint32_t`. Below 2^32 plus one cannot wrap a 64-bit size, so the write
    at `length` fits in both members (the CVE is 32-bit only). Without the
    cast, with a 64-bit operand, or with a signed one, the wrap argument
    stands and the write stays refused."""
    def v2(src, sink):
        st = extract(src, "CWE-787", False, designated={"line": None, "expr": sink}, facts=F)
        return decide(st["extraction"]["model"]), st["extraction"]["model"]
    body = "{ char *b; if (n > 0) { b = malloc(%s); if (b) { b[n] = 0; } } }"
    v, m = v2("void f(uint32_t n) " + body % "(size_t)n + 1", "b[n] = 0;")
    assert v == 0 and m["cap_wrap_prone"] is False
    v, m = v2("void f(uint32_t n) " + body % "n + 1", "b[n] = 0;")
    assert v is None and m["cap_wrap_prone"] is True
    v, m = v2("void f(size_t n) " + body % "(size_t)n + 1", "b[n] = 0;")
    assert v is None
    v, m = v2("void f(int n) " + body % "(size_t)n + 1", "b[n] = 0;")
    assert v is None


def test_on_a_32_bit_target_the_widening_cast_does_not_save_the_allocation():
    """LibVNC c2c4b81e6c as filed: `malloc((uint64_t)nameLength + 1)` is safe
    on LP64 and truncated by a 32-bit `size_t` on ILP32. `set_target(32)` is
    the platform the CVE exists on; the vulnerable member is refused there
    and the fixed member's guard still decides it."""
    from cull.extract import extract_c as X
    hdr = ("typedef unsigned long uint64_t; typedef struct { uint32_t nameLength; } rfbServerInitMsg;"
           "typedef struct _rfbClientRec { char *desktopName; rfbServerInitMsg si; } rfbClientRec;")
    F2 = build_facts_from_sources([HEADER + hdr])
    vuln = ("int f(rfbClientRec *client){ client->desktopName = malloc((uint64_t)client->si.nameLength + 1); "
            "if (!client->desktopName) return 0; client->desktopName[client->si.nameLength] = 0; return 1; }")
    fixed = ("int f(rfbClientRec *client){ if (client->si.nameLength > 1<<20) return 0; "
             "client->desktopName = malloc(client->si.nameLength + 1); "
             "if (!client->desktopName) return 0; client->desktopName[client->si.nameLength] = 0; return 1; }")
    sink = "client->desktopName[client->si.nameLength] = 0;"

    def v2(src):
        st = extract(src, "CWE-787", False, designated={"line": None, "expr": sink}, facts=F2)
        return decide(st["extraction"]["model"])
    assert (v2(vuln), v2(fixed)) == (0, 0)             # LP64: both in bounds
    X.set_target(32)
    try:
        assert (v2(vuln), v2(fixed)) == (None, 0)      # ILP32: refused, then closed by the guard
        assert X.POINTER_SIZE == 4 and X.SIZEOF["size_t"] == 4
    finally:
        X.set_target(64)
    assert X.SIZEOF["size_t"] == 8


def test_not_equal_to_the_type_maximum_bounds_only_the_plus_one_form():
    """LibVNC 15bb719c03 on ILP32: `if (length == SIZE_MAX) return;` before
    `malloc((size_t)length + 1)`. An unsigned value that is not its maximum is
    at most the maximum less one, which keeps `length + 1` from wrapping and
    keeps nothing else from it: `+ 4` and `* 2` under the same guard stay
    refused."""
    from cull.extract import extract_c as X
    F2 = build_facts_from_sources([HEADER + "#define SIZE_MAX 0xFFFFFFFFUL\n"])
    body = "{ char *buffer; if (length == SIZE_MAX) return; if (length>0) { buffer=malloc(%s); if (buffer!=NULL) { %s } } }"

    def v2(alloc, sink):
        st = extract("void f(uint32_t length) " + body % (alloc, sink), "CWE-787", False,
                     designated={"line": None, "expr": sink}, facts=F2)
        return decide(st["extraction"]["model"])
    X.set_target(32)
    try:
        assert v2("(size_t)length+1", "buffer[length]=0;") == 0
        assert v2("(size_t)length+4", "buffer[length+2]=0;") is None
        assert v2("(size_t)length*2", "buffer[length]=0;") is None
    finally:
        X.set_target(64)


def _tests():
    return sorted((n, f) for n, f in globals().items() if n.startswith("test_") and callable(f))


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
