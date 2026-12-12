#!/usr/bin/env python3
"""Construct coverage for extract_c, on hand-written snippets rather than Juliet.

Each case asserts the NUMERIC model (capacity in bytes, starting byte offset, bytes
written) and, where relevant, the guard set.  These snippets exist so the claims about
which constructs are handled are checkable independently of the
Juliet corpus, and so a construct that the corpus happens not to exercise
(sprintf, 2-D arrays, uint8_t, snprintf) is still covered.
"""
import _testpacks  # noqa: F401  (the tests' pack configuration)
from cull.extract.extract_c import extract

CASES = [
    # name, source, expected {cap_bytes, start_off, write_bytes} subset, expect_sufficient
    ("memcpy into small stack array", """
     void f(void) { char dst[10]; char src[100]; memcpy(dst, src, 100); }
     """, {"cap_bytes": 10, "start_off": 0, "write_bytes": 100}, True),

    ("pointer selection between two buffers", """
     void f(void) { char *d; char a[50]; char b[100]; if (g()) d = a;
                    memcpy(d, s, 100*sizeof(char)); }
     """, {"cap_bytes": 50, "start_off": 0, "write_bytes": 100}, True),

    ("ambiguous pointer selection is refused", """
     void f(void) { char *d; char a[50]; char b[100];
                    if (g()) { d = a; } else { d = b; }
                    memcpy(d, s, 100); }
     """, {}, False),

    ("negative offset destination", """
     void f(void) { char buf[100]; char *d = buf - 8; memcpy(d, s, 100); }
     """, {"cap_bytes": 100, "start_off": -8, "write_bytes": 100}, True),

    ("positive offset destination", """
     void f(void) { char buf[100]; char *d = buf + 90; memcpy(d, s, 20); }
     """, {"cap_bytes": 100, "start_off": 90, "write_bytes": 20}, True),

    ("malloc with sizeof product", """
     void f(void) { char *d = (char *)malloc(50*sizeof(char)); memcpy(d, s, 100); }
     """, {"cap_bytes": 50, "start_off": 0, "write_bytes": 100}, True),

    ("malloc sized from a runtime value", """
     void f(int n) { int *p = (int *)malloc(n * sizeof(int)); size_t i;
                     for (i = 0; i < (size_t)n; i++) { p[i] = 0; } }
     """, {"cap_bytes": "4*n", "start_off": 0, "write_bytes": "4*n"}, True),

    ("calloc", """
     void f(void) { char *d = calloc(10, sizeof(int)); memset(d, 0, 100); }
     """, {"cap_bytes": 40, "start_off": 0, "write_bytes": 100}, True),

    ("ALLOCA macro", """
     void f(void) { int *d = (int *)ALLOCA(10); memcpy(d, s, 10*sizeof(int)); }
     """, {"cap_bytes": 10, "start_off": 0, "write_bytes": 40}, True),

    ("alloca lowercase", """
     void f(void) { char *d = alloca(16); memcpy(d, s, 32); }
     """, {"cap_bytes": 16, "start_off": 0, "write_bytes": 32}, True),

    ("int64_t element type", """
     void f(void) { int64_t d[10]; int64_t s[20]; memcpy(d, s, 20*sizeof(int64_t)); }
     """, {"cap_bytes": 80, "start_off": 0, "write_bytes": 160}, True),

    ("uint8_t element type", """
     void f(void) { uint8_t d[8]; memset(d, 0, 16); }
     """, {"cap_bytes": 8, "start_off": 0, "write_bytes": 16}, True),

    ("two-dimensional array", """
     void f(void) { int grid[4][8]; memcpy(grid, s, 200); }
     """, {"cap_bytes": 128, "start_off": 0, "write_bytes": 200}, True),

    ("wchar_t array and wmemcpy", """
     void f(void) { wchar_t d[10]; wmemcpy(d, s, 20); }
     """, {"cap_bytes": 40, "start_off": 0, "write_bytes": 80}, True),

    ("wmemset", """
     void f(void) { wchar_t d[10]; wmemset(d, L'A', 12); }
     """, {"cap_bytes": 40, "start_off": 0, "write_bytes": 48}, True),

    ("strcpy with a resolvable source length", """
     void f(void) { char d[10]; char s[100]; memset(s, 'C', 100-1); s[100-1] = '\\0';
                    strcpy(d, s); }
     """, {"cap_bytes": 10, "start_off": 0, "write_bytes": 100}, True),

    ("strcpy from a string literal", """
     void f(void) { char d[4]; char s[16] = "hello"; strcpy(d, s); }
     """, {"cap_bytes": 4, "start_off": 0, "write_bytes": 6}, True),

    ("strncpy bounded", """
     void f(void) { char d[10]; strncpy(d, s, 100-1); }
     """, {"cap_bytes": 10, "start_off": 0, "write_bytes": 99}, True),

    ("wcsncpy bounded, wide units", """
     void f(void) { wchar_t d[10]; wcsncpy(d, s, 100-1); }
     """, {"cap_bytes": 40, "start_off": 0, "write_bytes": 396}, True),

    ("strcat appends after the existing terminator", """
     void f(void) { char d[10]; char s[16] = "abc"; d[0] = '\\0'; strcat(d, s); }
     """, {"cap_bytes": 10, "start_off": 0, "write_bytes": 4}, True),

    ("strncat", """
     void f(void) { char d[10]; d[0] = '\\0'; strncat(d, s, 100); }
     """, {"cap_bytes": 10, "start_off": 0, "write_bytes": 101}, True),

    ("snprintf is bounded by its size argument", """
     void f(void) { char d[10]; snprintf(d, 100, "%s", s); }
     """, {"cap_bytes": 10, "start_off": 0, "write_bytes": 100}, True),

    ("SNPRINTF macro", """
     void f(void) { char d[10]; SNPRINTF(d, 100, "%s", s); }
     """, {"cap_bytes": 10, "start_off": 0, "write_bytes": 100}, True),

    ("sprintf has no length and is reported as unbounded", """
     void f(void) { char d[10]; sprintf(d, "%s", s); }
     """, {"cap_bytes": 10, "write_bytes": None}, False),

    ("indexed store with a constant index", """
     void f(void) { char d[10]; d[20] = 1; }
     """, {"cap_bytes": 10, "start_off": 20, "write_bytes": 1}, True),

    ("write loop", """
     void f(void) { char d[10]; size_t i; for (i = 0; i < 100; i++) { d[i] = s[i]; } }
     """, {"cap_bytes": 10, "start_off": 0, "write_bytes": 100}, True),

    ("write loop with a non-zero lower bound", """
     void f(void) { char d[100]; size_t i; for (i = 50; i < 200; i++) { d[i] = 0; } }
     """, {"cap_bytes": 100, "start_off": 50, "write_bytes": 150}, True),

    ("sizeof(*ptr)", """
     void f(void) { int *p = (int *)malloc(2); memcpy(p, s, sizeof(*p)); }
     """, {"cap_bytes": 2, "start_off": 0, "write_bytes": 4}, True),

    ("sizeof of a struct member stays symbolic", """
     void f(void) { charVoid cv; memcpy(cv.charFirst, S, sizeof(cv.charFirst)); }
     """, {"cap_bytes": "sizeof(cv.charFirst)", "start_off": 0,
           "write_bytes": "sizeof(cv.charFirst)"}, True),

    ("member capacity vs whole-struct write is escalated", """
     void f(void) { charVoid cv; memcpy(cv.charFirst, S, sizeof(cv)); }
     """, {}, False),

    ("macro array size stays symbolic but comparable", """
     void f(void) { char d[SIZE]; memset(d, 0, SIZE); }
     """, {"cap_bytes": "SIZE", "start_off": 0, "write_bytes": "SIZE"}, True),

    ("unknown element type compares within its own basis", """
     void f(void) { twoIntsStruct d[50]; memcpy(d, s, 100*sizeof(twoIntsStruct)); }
     """, {"cap_bytes": "50*sizeof(twoIntsStruct)", "start_off": 0,
           "write_bytes": "100*sizeof(twoIntsStruct)"}, True),
]

GUARDS = [
    ("if dominates the sink", """
     void f(int n) { char d[10]; if (n < 10) { d[n] = 1; } }
     """, ["if (n < 10)"]),
    ("if that does NOT contain the sink does not dominate it", """
     void f(int n) { char d[10]; if (n < 10) { g(); } d[n] = 1; }
     """, []),
    ("else arm is recorded with its sense", """
     void f(int n) { char d[10]; if (n >= 10) { g(); } else { d[n] = 1; } }
     """, ["else of if (n >= 10)"]),
    ("early exit before the sink dominates it", """
     void f(int n) { char *d = malloc(n); if (d == NULL) { exit(-1); } d[0] = 1; }
     """, ["if (d == NULL) { ... }  /* the body never falls through */"]),
    ("break does NOT dominate what follows the loop", """
     void f(int n) { char d[10]; do { if (n > 99) { break; } } while (0); d[n] = 1; }
     """, []),
    ("a condition unrelated to the write is not a bounds check", """
     void f(int n) { char d[10]; if (VERBOSE == 1) { d[n] = 1; } }
     """, []),
    ("nested conditions are all collected", """
     void f(int n) { char d[10]; if (n >= 0) { if (n < 10) { d[n] = 1; } } }
     """, ["if (n >= 0)", "if (n < 10)"]),
]


# ---------------------------------------------------------------------- FIX 4
# Where the capacity is computed at run time, the state must say IN WHICH TYPE the
# allocation argument is evaluated, that the product is reduced modulo the width of
# that type, and how the write extent is produced -- and must state none of it as a
# conclusion.  Each case is (name, source, expected subset of
# sink.capacity_arithmetic or None, substrings required in sink.dest_capacity).
CAPACITY_ARITHMETIC = [
    ("runtime allocation size names the type and the reduction", """
     void f(void) { int data; int *p; size_t i; data = atoi(s);
                    p = (int *)malloc(data * sizeof(int));
                    for (i = 0; i < (size_t)data; i++) { p[i] = 0; } }
     """,
     {"evaluated_in": "size_t", "signedness": "unsigned",
      "reduced_modulo_the_width_of_that_type": True,
      "signed_operands_converted_to_that_type": [{"name": "data",
                                                  "declared_type": "int"}],
      "negative_signed_operand_becomes_a_very_large_value": True,
      "write_extent_reduced_by_the_same_arithmetic": False,
      "width_of_that_type_determined_here": False,
      "wrap_occurs": None},
     ["evaluated in `size_t`", "modulo 2 raised to the width",
      "converts to a very large one", "produced by iteration",
      "no wrap is claimed here"]),

    ("an unsigned operand without a sizeof picks the same domain", """
     void f(void) { size_t n; char *p; n = atoi(s); p = (char *)malloc(n * 4);
                    memcpy(p, s, n * 4); }
     """,
     {"evaluated_in": "size_t", "signedness": "unsigned",
      "reduced_modulo_the_width_of_that_type": True,
      "signed_operands_converted_to_that_type": [],
      # the copy length IS the allocation argument here, so the same reduction
      # applies to both sides and the state says so rather than implying a gap
      "write_extent_reduced_by_the_same_arithmetic": True,
      "wrap_occurs": None},
     ["same reduction applies to both sides"]),

    ("a compile-time capacity carries no wrap annotation at all", """
     void f(void) { char d[10]; memcpy(d, s, 100); }
     """, None, []),
]


# ---------------------------------------------------------------------- FIX 5
# The definitions that reach the symbols the sink uses must appear in flow_path, in
# source order; an open value set must be marked open; unrelated assignments must not
# be dragged in.  Each case is (name, source, required entries, forbidden substrings).
FLOW_PATH = [
    ("the assignment that fixes the index reaches flow_path", """
     void f(void) { int data; char d[10]; data = 20; d[data] = 1; }
     """, ["char d[10];", "data = 20;", "d[data] = 1;"], []),

    ("a symbolic index brings its own definition", """
     void f(void) { int data; char d[10]; data = atoi(s); d[data] = 1; }
     """, ["char d[10];", "data = atoi(s);", "d[data] = 1;"], []),

    ("an open value set is marked open rather than listed as closed", """
     void f(void) { int data; char d[10]; data = 0;
                    fscanf(stdin, "%d", &data); d[data] = 1; }
     """, ["data = 0;"], []),

    ("assignments the sink does not use are not dragged in", """
     void f(void) { int data; int other; char d[10];
                    other = 99; data = 3; d[data] = 1; }
     """, ["data = 3;"], ["other"]),
]

# The pair the fix exists for: a constant index and an outside-controlled one must not
# produce the same flow_path.
PAIR_A = """ void f(void) { int data; char d[10]; data = atoi(s); d[data] = 1; } """
PAIR_B = """ void f(void) { int data; char d[10]; data = 7; d[data] = 1; } """


def run():
    bad = 0
    for name, src, want, want_suff in CASES:
        st = extract(src)
        m = st["extraction"].get("model") or {}
        for k, v in want.items():
            if m.get(k) != v:
                print("FAIL  %-52s %s: got %r want %r" % (name, k, m.get(k), v))
                bad += 1
        if st["extraction"]["sufficient"] != want_suff:
            print("FAIL  %-52s sufficient: got %s want %s"
                  % (name, st["extraction"]["sufficient"], want_suff))
            bad += 1
    for name, src, want in GUARDS:
        st = extract(src)
        got = sorted(g["stmt"] for g in st["bounds_checks_on_path"])
        if got != sorted(want):
            print("FAIL  %-52s guards: got %r want %r" % (name, got, want))
            bad += 1
    for name, src, want, need in CAPACITY_ARITHMETIC:
        st = extract(src)
        got = st["sink"]["capacity_arithmetic"]
        if want is None:
            if got is not None:
                print("FAIL  %-52s capacity_arithmetic: got %r want None" % (name, got))
                bad += 1
        elif got is None:
            print("FAIL  %-52s capacity_arithmetic: got None" % name)
            bad += 1
        else:
            for k, v in want.items():
                if got.get(k) != v:
                    print("FAIL  %-52s capacity_arithmetic.%s: got %r want %r"
                          % (name, k, got.get(k), v))
                    bad += 1
        prose = st["sink"]["dest_capacity"] or ""
        for frag in need:
            if frag not in prose:
                print("FAIL  %-52s dest_capacity is missing %r" % (name, frag))
                bad += 1
        # the condition is never a conclusion, and it never settles the comparison
        if want is not None:
            if st["extraction"]["model"].get("comparison_decidable"):
                print("FAIL  %-52s comparison_decidable became true" % name)
                bad += 1
            for banned in ("the product wraps", "an overflow occurs", "will wrap"):
                if banned in prose:
                    print("FAIL  %-52s dest_capacity asserts %r" % (name, banned))
                    bad += 1

    for name, src, need, forbid in FLOW_PATH:
        fp = extract(src)["flow_path"]
        for frag in need:
            if frag not in fp:
                print("FAIL  %-52s flow_path is missing %r: got %r" % (name, frag, fp))
                bad += 1
        for frag in forbid:
            if any(frag in e for e in fp):
                print("FAIL  %-52s flow_path drags in %r: got %r" % (name, frag, fp))
                bad += 1
        idx = [fp.index(f) for f in need if f in fp]
        if idx != sorted(idx):
            print("FAIL  %-52s flow_path is not in source order: got %r" % (name, fp))
            bad += 1

    # an open value set must be SAID to be open, not left to look closed
    fp = extract(FLOW_PATH[2][1])["flow_path"]
    if not any("NOT closed by this function" in e for e in fp):
        print("FAIL  %-52s flow_path does not mark the open value set: %r"
              % ("open value set is marked", fp))
        bad += 1

    # the whole point of FIX 5: these two must no longer read alike
    a, b = extract(PAIR_A)["flow_path"], extract(PAIR_B)["flow_path"]
    if a == b:
        print("FAIL  %-52s outside-controlled and constant index share a flow_path: %r"
              % ("pair discrimination", a))
        bad += 1

    total = (len(CASES) + len(GUARDS) + len(CAPACITY_ARITHMETIC) + len(FLOW_PATH) + 2)
    print("%d construct cases, %d failures" % (total, bad))
    return 1 if bad else 0


def test_constructs():
    assert run() == 0


if __name__ == "__main__":
    raise SystemExit(run())
