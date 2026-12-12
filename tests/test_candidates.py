"""The candidate list by function (`cull.candidates`)."""
import _testpacks  # noqa: F401  (the tests' pack configuration)
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src"))
from cull import candidates as C  # noqa: E402


def _r(path, fn, triage, verdict="UNDETERMINED", layer2="codeql", access="write", stage=None):
    rec = {"path": path, "function": fn, "triage": triage, "verdict": verdict, "layer2": layer2,
           "line": 1, "state": {"extraction": {"model": {"access": access}}}}
    if stage:
        rec["external"] = {"stage": stage}
    return rec


def test_a_function_ranks_by_its_best_sites_and_drops_add_nothing():
    recs = [_r("a.c", "f", 0.6), _r("a.c", "f", 0.5), _r("a.c", "g", 0.6), _r("a.c", "g", 0.1),
            _r("a.c", "h", 0.9, verdict="DROP"), _r("a.c", "h", 0.2)]
    got = [(x["function"], x["rank"]) for x in C.functions(recs)]
    # f and g tie on their best site; f has the stronger second one
    assert got == [("f", 1), ("g", 2), ("h", 3)]


def test_a_report_counts_as_certain_and_producers_are_named():
    recs = [_r("a.c", "f", 0.1, verdict="REPORT"), _r("a.c", "g", 0.9),
            _r("a.c", "g", 0.3, access="read"), _r("a.c", "g", 0.2, layer2="codeql-lifetime"),
            _r("a.c", "g", 0.2, layer2="codeql-external", stage="acme-security")]
    fns = C.functions(recs)
    assert fns[0]["function"] == "f" and fns[0]["score"] == 1.0
    assert fns[1]["producers"] == ["acme-security", "cull-lifetime", "cull-read", "cull-write"]
