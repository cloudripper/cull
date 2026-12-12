"""Candidate packs: other query sets as candidates beside cull's own (`cull.external`).

Their alerts are mapped to the function that encloses them, never REPORT or
DROP, ranked on cull's scale from the rule's severity and precision, and a
set that fails takes only its own stage with it."""
import _testpacks  # noqa: F401  (the tests' pack configuration)
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "src"))

from cull import evidence_record as EV           # noqa: E402
from cull import triage_evidence as T            # noqa: E402
from cull import external as X                   # noqa: E402
from cull.report import check_bug_candidates     # noqa: E402
from test_staged import _scan                    # noqa: E402


def _alerts(doc):
    return [f for f in doc["findings"] if f["operation"].startswith("alert (")]


def test_an_alert_becomes_a_candidate_in_its_function():
    rc, text, _ = _scan(extra=["--extra-queries", "cpp-security-extended"])
    doc = json.loads(text)
    al = _alerts(doc)
    assert len(al) == 2
    inside = [f for f in al if f["line"] == 4][0]
    assert inside["function"] == "parse" and inside["verdict"] == "UNDETERMINED"
    assert inside["triage_tier_name"] == "external-high"
    assert [f for f in al if f["line"] == 99][0]["function"] is None
    fates = {(s["family"], s["stage"]): s["fate"] for s in doc["analysis"]["stages"]}
    assert fates[("external", "cpp-security-extended")] == "landed"
    assert doc["external"]["alerts"] == 2
    # cull's own verdicts are untouched by the alerts
    assert any(f["operation"].startswith("bulk") for f in doc["findings"])


def test_a_set_named_twice_runs_once_and_its_alerts_are_not_doubled():
    rc, text, _ = _scan(extra=["--extra-queries", "cpp-security-extended",
                               "--extra-queries", "cpp-security-extended"])
    assert len(_alerts(json.loads(text))) == 2


def test_a_failed_set_is_dropped_and_the_scan_goes_on():
    rc, text, _ = _scan(fail="cpp-security-experimental.qls",
                        extra=["--extra-queries", "cpp-security-experimental",
                               "--extra-queries", "cpp-security-extended"])
    doc = json.loads(text)
    fates = {s["stage"]: s["fate"] for s in doc["analysis"]["stages"]}
    assert fates["cpp-security-experimental"] == "failed" and fates["cpp-security-extended"] == "landed"
    assert doc["analysis"]["degraded"] and len(_alerts(doc)) == 2


def test_the_bug_candidate_sarif_carries_the_alert_and_passes_the_consumer_check():
    rc, text, _ = _scan(extra=["--extra-queries", "cpp-security-extended"], fmt="sarif-bug-candidates")
    doc = json.loads(text)
    assert check_bug_candidates(doc) == []
    got = [r for r in doc["runs"][0]["results"] if r["properties"]["evidence"]["alert"]]
    assert got and got[0]["ruleId"] == "CWE-190"
    ev = got[0]["properties"]["evidence"]
    assert EV.validate(ev) == [] and ev["alert"]["cwes"] == ["CWE-190"]


def _rec(sev, prec, cwes, reach=None, test=False):
    return {"layer2": "codeql-external", "is_test_file": test,
            "external": {"stage": "s", "rule": "r", "severity": sev, "precision": prec, "cwes": cwes},
            "flow": {"candidates": [{"reachability": reach}] if reach else []}}


def test_the_score_is_severity_times_precision_times_reach():
    s, tier, _ = T.score(_rec(8.1, "high", ["190"]))
    assert tier == "external-high" and s == round(0.55 * 0.9 * 0.55, 4)
    s2, tier2, _ = T.score(_rec(9.3, "very-high", ["787"], reach="harness"))
    assert tier2 == "external-critical" and s2 == round(0.70 * 1.0 * 0.75, 4)
    # the best external alert stays below a wrap-prone write at the same reach
    assert s2 < 0.80 * 0.75


def test_a_rule_with_no_memory_cwe_is_halved():
    mem, _, _ = T.score(_rec(7.5, "high", ["131"]))
    other, _, why = T.score(_rec(7.5, "high", ["22"]))
    assert other == round(mem / 2, 4) and any("sanitizer does not trap" in w for w in why)


def test_configured_names_references_and_paths_become_stages(tmp_path):
    suite = tmp_path / "my suite.qls"
    suite.write_text("- queries: .\n")
    got = X.stages(["cpp-code-scanning", str(suite), "codeql:acme/cpp-queries@1.0.0:s.qls",
                    "cpp-code-scanning"], defaults=False)
    assert [n for n, _ in got] == ["cpp-code-scanning", "extra-my-suite",
                                   "extra-acme-cpp-queries-1.0.0-s.qls"]
    assert got[0][1][0].endswith("qlpacks/standard/cpp-code-scanning.qls")
    assert got[2][1] == ["acme/cpp-queries@1.0.0:s.qls"]


def test_enclosing_picks_the_innermost_span():
    spans = {"a.c": [(1, 50, "outer"), (10, 20, "inner")]}
    assert X.enclosing(spans, "a.c", 15)[2] == "inner"
    assert X.enclosing(spans, "a.c", 30)[2] == "outer"
    assert X.enclosing(spans, "a.c", 60) is None and X.enclosing(spans, "b.c", 5) is None


def test_the_function_view_ranks_functions_and_names_their_producers():
    rc, text, _ = _scan(extra=["--extra-queries", "cpp-security-extended"])
    fns = json.loads(text)["functions"]
    assert [x["rank"] for x in fns] == list(range(1, len(fns) + 1))
    parse = [x for x in fns if x["function"] == "parse"][0]
    # cull's write and the alert agree on parse(); the label says so
    assert parse["producers"] == ["cpp-security-extended", "cull-write"] and parse["records"] >= 2
    # the span is the best record's: cull's write, whose evidence spans lines 1 to 20
    assert parse["span"] == {"start_line": 1, "end_line": 20}
    scores = [x["scores"] for x in fns]
    assert scores == sorted(scores, key=lambda v: [-s for s in v] + [0.0] * (3 - len(v)))


def test_the_text_report_lists_the_first_candidate_functions():
    rc, text, _ = _scan(extra=["--extra-queries", "cpp-security-extended"], fmt="text")
    assert "candidate functions" in text and "parse()" in text


def test_the_extra_query_cap_is_its_own_and_stage_timeout_does_not_loosen_it():
    from cull.cli import build_parser
    a = build_parser().parse_args(["scan", "--stage-timeout", "2700", "--extra-timeout", "60", "x"])
    assert a.stage_timeout == 2700 and a.extra_timeout == 60
    assert build_parser().parse_args(["scan", "x"]).extra_timeout is None
    assert X.DEFAULT_STAGE_TIMEOUT == 900.0


def test_a_pack_named_twice_runs_once():
    rc, text, _ = _scan(extra=["--extra-queries", "cpp-security-extended"])
    doc = json.loads(text)
    fates = {s["stage"]: s["fate"] for s in doc["analysis"]["stages"]}
    assert fates["cpp-security-extended"] == "landed" and len(_alerts(doc)) == 2
    assert doc["external"]["queries"] == ["cpp-security-extended"]
    # named twice, it still runs once
    rc, text, _ = _scan(extra=["--extra-queries", "cpp-security-extended", "--extra-queries", "cpp-security-extended"])
    assert len(_alerts(json.loads(text))) == 2


def test_the_published_suites_are_declared_not_copied():
    from cull import packs
    cfg = packs.resolve(packs.load(use_env=False, use_entry_points=False), fetch_missing=False)
    std = cfg.packs["cpp-security-extended"].path
    assert std.name == "cpp-security-extended.qls" and std.is_file()
    text = std.read_text()
    assert "from: codeql/cpp-queries" in text and "import: codeql-suites/" in text
    manifest = (std.parent / "qlpack.yml").read_text()
    assert "codeql/cpp-queries" in manifest and "codeql/java-queries" in manifest
    assert cfg.packs["java-security-extended"].default
    assert cfg.packs["cpp-security-and-quality"].path.name == "cpp-security-and-quality.qls"


def test_a_sanitizer_visible_cwe_beyond_memory_is_not_halved():
    div0, _, _ = T.score(_rec(7.5, "high", ["369"]))       # UBSan: division by zero
    uninit, _, _ = T.score(_rec(7.5, "high", ["908"]))     # MSan: uninitialised
    mem, _, _ = T.score(_rec(7.5, "high", ["131"]))
    assert div0 == mem == uninit


def test_an_alert_case_file_says_whose_alert_it_is_and_claims_no_arithmetic():
    rc, text, _ = _scan(extra=["--extra-queries", "cpp-security-extended"], fmt="cases")
    case = text[text.index("# fake/cpp-security-extended in parse()"):]
    case = case[:case.index("\n---\n")] if "\n---\n" in case else case
    assert "## The alert" in case and "| CWE | CWE-190 |" in case
    assert "## The arithmetic" not in case and "## Guards on the path" not in case
    assert "cpp-security-extended (another query set)" in case
    assert "void parse" in case        # the function comes with it


def test_top_functions_bounds_the_list_and_says_so():
    rc, text, _ = _scan(extra=["--extra-queries", "cpp-security-extended", "--top-functions", "1"])
    doc = json.loads(text)
    kept = {(f["path"], f["function"]) for f in doc["findings"] if f["verdict"] != "REPORT"}
    assert len(kept) <= 1 and len(doc["functions"]) >= 1
    assert doc["top_functions"]["n"] == 1 and doc["top_functions"]["records_omitted"] >= 1
    # every REPORT stays whatever the cap
    full = json.loads(_scan(extra=["--extra-queries", "cpp-security-extended"])[1])
    assert sum(f["verdict"] == "REPORT" for f in doc["findings"]) == \
        sum(f["verdict"] == "REPORT" for f in full["findings"])
    rc, text, _ = _scan(extra=["--extra-queries", "cpp-security-extended", "--top-functions", "1"], fmt="sarif-bug-candidates")
    run = json.loads(text)["runs"][0]
    assert run["properties"]["topFunctions"]["n"] == 1 and check_bug_candidates(json.loads(text)) == []


def test_the_digest_lists_functions_best_first_with_their_source():
    rc, text, _ = _scan(extra=["--extra-queries", "cpp-security-extended"], fmt="digest")
    assert text.startswith("# cull: candidate functions, best first")
    first = text.index("## 1. ")
    assert "`parse`" in text[first:first + 200] and "void parse" in text
    assert "| line | site | verdict | tier | why |" in text


def test_max_flow_paths_keeps_the_shortest():
    from cull.cli import _cap, build_parser
    a = build_parser().parse_args(["scan", "--max-flow-paths", "1", "x"])
    rec = {"flow_steps": [{"steps": [1, 2, 3]}, {"steps": [1]}, {"steps": [1, 2]}]}
    meta = {}
    kept = _cap(a, [rec], meta)
    assert kept[0]["flow_steps"] == [{"steps": [1]}] and meta["flow_paths_omitted"] == 2


def test_a_hang_libfuzzer_traps_is_not_halved():
    """ReDoS and other hangs: libFuzzer reports them past -timeout, so a
    fuzzing campaign counts them."""
    mem, _, _ = T.score(_rec(7.5, "high", ["131"]))
    for cwe in ("1333", "400", "835", "674", "407"):
        hang, _, why = T.score(_rec(7.5, "high", [cwe]))
        assert hang == mem, cwe
        assert not any("sanitizer does not trap" in w for w in why), cwe


