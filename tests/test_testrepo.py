#!/usr/bin/env python3
"""End-to-end fixture check: scan tests/testrepo and compare against its answers.

`testrepo/README.md` is the answer key and is written by hand, not generated, so
this test and that table have to be changed together or one of them is wrong.
Layer 3 is off: this asserts what the deterministic path decides, which is the
part that must not move when the code is refactored.
"""
import _testpacks  # noqa: F401  (the tests' pack configuration)
import os
import sys

from cull.cli import main
from cull.consolidate import _VERDICT_RANK as _RANK

HERE = os.path.dirname(os.path.abspath(__file__))
TESTREPO = os.path.join(HERE, "testrepo")

# file, function -> expected verdict with layer 3 off (the default)
EXPECTED = {
    ("fixed_overflow.c", "copy_into_small_buffer"): "REPORT",
    ("fixed_overflow.c", "copy_into_matching_buffer"): "DROP",
    ("pointer_underwrite.c", "write_before_the_object"): "REPORT",
    ("pointer_underwrite.c", "write_inside_after_offset"): "DROP",
    ("index_write.c", "store_past_the_end"): "REPORT",
    ("index_write.c", "store_at_the_last_slot"): "DROP",
    ("index_write.c", "store_at_a_checked_index"): "UNDETERMINED",
    # `memcpy(block, source, count)` into `malloc(count * sizeof(char))` is
    # `count` bytes into `count` bytes: the same variable, no arithmetic that can
    # wrap (sizeof(char) is 1), so it fits whenever the allocation succeeded and
    # the NULL path exits. The fixture's README claimed the multiplication could
    # overflow; it cannot. What remains refused is the ALLOCATION record.
    ("runtime_alloc.c", "fill_computed_allocation"): "DROP",
}


def _scan(tmp):
    # The fixture's answer key is the legacy text extractor's. With CodeQL on
    # the path `auto` would take the database route, whose answers on
    # this fixture are measured separately; pin the route the key describes.
    rc = main(["scan", TESTREPO, "--min-confidence", "0",
               "--flow-source", "tree-sitter",
               "--format", "json", "--out", tmp, "--quiet"], prog="cull")
    import json
    with open(tmp) as fh:
        return rc, json.load(fh)


def run():
    import tempfile
    fd, tmp = tempfile.mkstemp(suffix=".json")
    os.close(fd)
    try:
        rc, doc = _scan(tmp)
    finally:
        os.unlink(tmp)

    bad = 0
    # A scan emits one record per WRITE, not one per function, so a
    # function with a bad write and a good one appears twice. The answer key is
    # written per function and stays that way: a function's verdict is its WORST
    # write's, which is the rule `cull.consolidate.rank` already applies to a
    # group ("a buffer with one REPORT and nine DROPs is a buffer with a
    # problem"). Reading the table as if one function meant one record silently
    # took whichever record came last.
    got = {}
    for r in doc["findings"]:
        if r.get("operation") == "allocation":
            continue          # the answer key is per write; allocations are extra
        key = (r["path"], r["function"])
        if key not in got or _RANK[r["verdict"]] < _RANK[got[key]]:
            got[key] = r["verdict"]
    for key, want in sorted(EXPECTED.items()):
        have = got.get(key)
        if have != want:
            print("FAIL  %-28s %-28s expected %s, got %s"
                  % (key[0], key[1], want, have))
            bad += 1
    # 10 writes plus one ALLOCATION finding: `malloc(count * sizeof(char))` in
    # runtime_alloc.c, which is the bug that fixture describes. An
    # allocation is a finding in its own right, because 52.4% of real CWE-787
    # fixes change one.
    if len(doc["findings"]) != 11:
        print("FAIL  expected 11 records (10 writes + 1 allocation), got %d"
              % len(doc["findings"]))
        bad += 1
    extra = sorted(set(got) - set(EXPECTED))
    for key in extra:
        print("FAIL  unexpected finding: %s %s" % key)
        bad += 1

    # Per WRITE, not per function: 10 writes across the 8 fixture functions.
    # `copy_into_small_buffer` contributes a REPORT (the 20-byte memcpy into a
    # 10-byte buffer) and a DROP (`buffer[9]`, genuinely in bounds), which is the
    # whole point of the change and not a regression.
    counts = doc["summary"]
    for verdict, want in (("REPORT", 3), ("DROP", 6), ("UNDETERMINED", 2)):
        if counts.get(verdict, 0) != want:
            print("FAIL  %s count: expected %d, got %d"
                  % (verdict, want, counts.get(verdict, 0)))
            bad += 1
    if rc != 1:
        print("FAIL  exit code: expected 1 (there are REPORT findings), got %d" % rc)
        bad += 1

    print("%d fixture functions, %d failures" % (len(EXPECTED), bad))
    return 1 if bad else 0


def test_testrepo():
    assert run() == 0


if __name__ == "__main__":
    raise SystemExit(run())
