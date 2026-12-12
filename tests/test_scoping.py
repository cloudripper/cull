"""Scoping that ranks and never filters: the diff's changed
lines, the functions they fall in, the call distance from those, and the
weight each puts on the triage score. Every record stays."""
import _testpacks  # noqa: F401  (the tests' pack configuration)
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))

from cull import evidence_record as EV                                   # noqa: E402
from cull import scoping as S                                            # noqa: E402
from cull.cli import build_parser                                        # noqa: E402

DIFF = """diff --git a/src/a.c b/src/a.c
index 1111111..2222222 100644
--- a/src/a.c
+++ b/src/a.c
@@ -10,6 +10,7 @@ int parse(char *p)
 ctx
 ctx
-    if (n > 64) return -1;
+    if (n > 128) return -1;
+    n += 1;
 ctx
 ctx
@@ -40,4 +41,3 @@ void other(void)
 ctx
-    check();
 ctx
 ctx
--- a/src/gone.c
+++ /dev/null
@@ -1,2 +0,0 @@
-x
-y
"""


def _r(fn, line, span, path="src/a.c", triage=0.8, verdict="ESCALATE"):
    return {"path": path, "function": fn, "line": line, "col": 1,
            "function_line": span[0], "function_end_line": span[1],
            "triage": triage, "verdict": verdict, "triage_reasons": ["tier"]}


def test_the_diff_gives_new_side_lines_and_deletion_points():
    got = S.parse_unified_diff(DIFF)
    # 12, 13 added (a replacement: the line before it stays unmarked); the pure
    # deletion of check() marks both sides of where it was, 41 and 42
    assert got == {"src/a.c": {12, 13, 41, 42}}


def test_a_removed_reset_points_at_the_free_before_it():
    """A delta that deletes the reset after a free: the free (now a double
    free) would otherwise be a context line, ranked behind every in-diff one."""
    d = """--- a/src/conn.c
+++ b/src/conn.c
@@ -469,11 +469,8 @@ static int rekey(struct conn *c,
         buf.ptr = buf.data;
         buf.ptr++; /* advance past type */
 
-        if(c->hostkey) {
+        if(c->hostkey)
             FREE(c, c->hostkey);
-            c->hostkey = NULL;
-            c->hostkey_len = 0;
-        }
 
         if(copy_string(c, &buf, &(c->hostkey),
"""
    got = S.parse_unified_diff(d)["src/conn.c"]
    assert got == {472, 473, 474}            # the changed if, the free (473), after it


def test_each_label_and_its_weight():
    recs = [_r("parse", 12, (9, 30)),                 # the changed line itself
            _r("parse", 20, (9, 30)),                 # same function, other line
            _r("helper", 5, (1, 8), path="src/b.c"),  # called by parse
            _r("deep", 3, (1, 4), path="src/c.c"),    # two calls away
            _r("far", 3, (1, 4), path="src/d.c"),     # three calls away
            _r("tail", 90, (80, 99)),                 # same file, not near
            _r("lonely", 3, (1, 4), path="src/e.c")]  # nothing
    edges = [("parse", "helper"), ("helper", "deep"), ("deep", "far")]
    counts = S.apply(recs, S.parse_unified_diff(DIFF), edges)
    labels = [(r["diff_proximity"]["label"], r["diff_proximity"]["hops"]) for r in recs]
    assert labels == [("in-diff", 0), ("changed-function", 0), ("near-change", 1),
                      ("near-change", 2), (None, None), ("changed-file", None), (None, None)]
    # the band first ((5 - band) + score) / 6, the evidence inside it
    assert [r["triage"] for r in recs] == [0.9667, 0.9667, 0.6333, 0.4667, 0.1333, 0.3, 0.1333]
    assert counts == {"in-diff": 1, "changed-function": 1, "near-change": 2,
                      "changed-file": 1, "none": 2}


def test_the_bands_are_strict_a_weak_changed_site_outranks_a_strong_far_one():
    near = _r("parse", 12, (9, 30), triage=0.05)
    far = _r("lonely", 3, (1, 4), path="src/e.c", triage=1.0)
    S.apply([near, far], S.parse_unified_diff(DIFF))
    assert near["triage"] > far["triage"] and 0.0 <= far["triage"] <= 1.0


def test_spans_see_a_changed_function_that_has_no_record():
    # only_spans() holds the changed lines but has no write, read or free of its
    # own; the database's spans still make it changed, and helper() near it
    recs = [_r("helper", 5, (1, 8), path="src/b.c")]
    spans = {"src/a.c": [(9, 30, "only_spans")]}
    S.apply(recs, S.parse_unified_diff(DIFF), [("only_spans", "helper")], spans)
    assert recs[0]["diff_proximity"] == {"label": "near-change", "hops": 1}
    assert S.changed_functions(recs, S.parse_unified_diff(DIFF), spans) == {"only_spans"}
    # without the spans the change is invisible to the walk
    recs = [_r("helper", 5, (1, 8), path="src/b.c")]
    S.apply(recs, S.parse_unified_diff(DIFF), [("only_spans", "helper")])
    assert recs[0]["diff_proximity"]["label"] is None


def test_a_site_a_changed_value_reaches_ranks_right_after_the_changed_functions():
    recs = [_r("helper", 5, (1, 8), path="src/b.c"),     # one call from parse()
            _r("sink", 7, (1, 9), path="src/f.c"),       # far, but the changed value reaches it
            _r("parse", 20, (9, 30))]                    # the changed function
    edges = [("parse", "helper")]
    S.apply(recs, S.parse_unified_diff(DIFF), edges, flow={("src/f.c", 7)})
    labels = [r["diff_proximity"]["label"] for r in recs]
    assert labels == ["near-change", "diff-flow", "changed-function"]
    assert recs[2]["triage"] > recs[1]["triage"] > recs[0]["triage"]


def test_nothing_is_removed_and_a_proof_keeps_its_score():
    recs = [_r("lonely", 3, (1, 4), path="src/e.c", triage=1.0, verdict="REPORT"),
            _r("lonely", 4, (1, 4), path="src/e.c", triage=None)]
    S.apply(recs, S.parse_unified_diff(DIFF))
    assert len(recs) == 2 and recs[0]["triage"] == 1.0 and recs[1]["triage"] is None
    assert "ranked lower, not removed" in recs[0]["triage_reasons"][-1]


def test_paths_match_across_roots():
    changed = {"lib/src/a.c": {5}}
    rec = _r("f", 5, (1, 9), path="src/a.c")
    S.apply([rec], changed)
    assert rec["diff_proximity"]["label"] == "in-diff"
    rec = _r("f", 5, (1, 9), path="xsrc/a.c")         # not a component boundary
    S.apply([rec], changed)
    assert rec["diff_proximity"]["label"] is None


def test_the_record_carries_it():
    rec = {"path": "src/a.c", "line": 12, "col": 1, "function": "parse",
           "function_line": 9, "function_end_line": 30, "verdict": "ESCALATE",
           "state": {"suspected_cwe": "CWE-787", "extraction": {"model": {}}}}
    assert EV.build(rec)["diff_proximity"] is None
    S.apply([rec], S.parse_unified_diff(DIFF))
    ev = EV.build(rec)
    assert ev["diff_proximity"] == {"label": "in-diff", "hops": 0}
    assert EV.validate(ev) == [] and ev["version"] == EV.EVIDENCE_VERSION


def test_the_flag_parses():
    assert build_parser().parse_args(["scan", "--diff", "d.patch", "x"]).diff == "d.patch"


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


def test_a_function_handed_out_by_address_is_near_the_change_but_not_called():
    from cull.extract.codeql_evidence import ALL_EDGES, call_edges_from_sarif, reachable_functions

    def res(obj):
        text = json.dumps(obj).replace("{", "{{").replace("}", "}}")
        return {"ruleId": "cull/cpp/cwe-787/call-edge", "message": {"text": text}}
    doc = {"runs": [{"results": [
        res({"caller": "main", "callee": "setup", "how": "direct"}),
        res({"caller": "setup", "callee": "cached_xform", "how": "address"}),
        res({"caller": "get_formatter", "callee": "from8to16", "how": "table"}),
        res({"caller": "old", "callee": "older"})]}]}
    from cull.flowsources.sarif import unescape_message
    calls = call_edges_from_sarif(doc, unescape_message)
    every = call_edges_from_sarif(doc, unescape_message, kinds=ALL_EDGES)
    assert ("setup", "cached_xform") not in calls and ("old", "older") in calls
    assert ("setup", "cached_xform") in every and ("get_formatter", "from8to16") in every
    # the harness walk keeps to calls: handing out an address is not running it
    assert "cached_xform" not in reachable_functions(calls, ["main"])
    # diff proximity follows it: a change to setup puts cached_xform one hop away
    recs = [_r("cached_xform", 50, (45, 60), path="x.c")]
    S.apply(recs, {"x.c": {12}}, every, {"x.c": [(10, 20, "setup"), (45, 60, "cached_xform")]})
    assert recs[0]["diff_proximity"] == {"label": "near-change", "hops": 1}
