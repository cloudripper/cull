"""Candidate packs: other query sets as candidate producers.

cull's evidence packs answer one question per access with arithmetic. Other
query sets flag other bug shapes: allocation sizes that overflow, multiplications
cast too late, paths built from input, lifetimes of temporaries. Each candidate
pack (`cull.packs`: GitHub's standard suites and the example pack by default,
and any pack a configuration or `--extra-queries` adds) runs as its own
optional stage on the same database, and every alert becomes a candidate
record beside cull's:

* never REPORT and never DROP: cull's arithmetic did not examine it, so its
  verdict is UNDETERMINED and its reason says whose alert it is;
* mapped to the function that encloses it (from the call-graph stage of an
  evidence pack when one ran, otherwise from the parser);
* ranked on cull's scale by `triage_evidence` from the rule's own
  `security-severity` and `precision`, times the same reachability factor as
  everything else, and halved when no CWE on the rule is a memory-safety one;
* deduplicated by rule and location across packs.
"""
from __future__ import annotations

import bisect
import json
from typing import Any, Dict, List, Optional, Tuple

#: What an external stage may take unless --extra-timeout says otherwise
#: (--stage-timeout is for cull's own stages and does not apply here):
#: one third-party conversions query ran 35 minutes on curl without finishing.
DEFAULT_STAGE_TIMEOUT = 900.0

#: CWEs whose errors a sanitizer a fuzzing harness runs under can trap:
#: AddressSanitizer (bounds, lifetime, null, arithmetic that sizes memory),
#: UndefinedBehaviorSanitizer (overflow, conversion, shift, division by zero),
#: MemorySanitizer (uninitialised reads), LeakSanitizer (leaks), and libFuzzer
#: itself: a hang past -timeout and memory past -rss_limit_mb are crashes it
#: reports and a fuzzing scorer counts (resource exhaustion, algorithmic
#: complexity, ReDoS, infinite loop, unbounded recursion: 400, 407, 674, 835,
#: 1333: a ReDoS is a hang a fuzzer reports). An alert
#: whose rule names none of them ranks at half: it may be real, but no crash
#: will show it.
MEMORY_CWES = {"119", "120", "121", "122", "124", "125", "126", "127", "128", "129", "131",
               "134", "170", "190", "191", "193", "194", "195", "196", "197", "369", "401",
               "415", "416", "457", "468", "476", "562", "590", "676", "680", "681", "690",
               "704", "761", "762", "763", "786", "787", "788", "805", "806", "824", "825",
               "843", "908", "909", "1335",
               "400", "407", "674", "835", "1333"}


def stages(specs: List[str], language: str = "cpp",
           defaults: bool = True) -> List[Tuple[str, List[str]]]:
    """(stage name, [targets]) for each candidate pack to run: the configured
    defaults for `language` (unless `defaults` is false), then each of
    `specs` (a configured pack name, a pack reference, or a path)."""
    from . import packs
    cfg = packs.current()
    chosen = cfg.candidate_packs(language, specs)
    if not defaults:
        named = set(specs)
        chosen = [p for p in chosen if p.name in named or p.origin == "command line"]
    out, seen = [], set()
    for p in chosen:
        if p.name not in seen and p.targets():
            seen.add(p.name)
            out.append((p.name, p.targets()))
    return out


def function_spans(doc: Dict[str, Any], unescape) -> Dict[str, List[Tuple[int, int, str]]]:
    """path -> [(start, end, function)] sorted by start, from the
    `function-span` rows cull's call-graph stage emits."""
    spans: Dict[str, List[Tuple[int, int, str]]] = {}
    for run in doc.get("runs") or []:
        for res in run.get("results") or []:
            if not str(res.get("ruleId", "")).endswith("/function-span"):
                continue
            text = unescape((res.get("message") or {}).get("text") or "")
            try:
                obj = json.loads(text)
            except ValueError:
                continue
            spans.setdefault(obj["path"], []).append((int(obj["start"]), int(obj["end"]),
                                                      obj["function"]))
    for v in spans.values():
        v.sort()
    return spans


def enclosing(spans, path: str, line: int) -> Optional[Tuple[int, int, str]]:
    """The innermost function span in `path` that holds `line`."""
    rows = spans.get(path) or []
    i = bisect.bisect_right(rows, (line, 10 ** 9, "￿"))
    best = None
    for start, end, name in reversed(rows[:i]):
        if start <= line <= end:
            if best is None or start > best[0]:
                best = (start, end, name)
    return best


def _rules(run) -> Dict[str, Dict[str, Any]]:
    out = {}
    for ext in [(run.get("tool") or {}).get("driver") or {}] + ((run.get("tool") or {}).get("extensions") or []):
        for r in ext.get("rules") or []:
            out[r["id"]] = r
    return out


def _cwes(rule) -> List[str]:
    tags = ((rule.get("properties") or {}).get("tags") or [])
    return sorted({t.rsplit("-", 1)[-1].lstrip("0") for t in tags
                   if str(t).startswith("external/cwe/cwe-")})


def records_from_sarif(doc: Dict[str, Any], stage: str, spans, reach_fns=frozenset(),
                       root: Optional[str] = None, seen=None) -> List[Dict[str, Any]]:
    """One candidate record per alert of `doc` (an external stage's SARIF)."""
    from .extract.adapter import ROUTE_JEV, UNDETERMINED
    from .extract.codeql_evidence import function_source, is_test_path
    seen = set() if seen is None else seen
    out = []
    for run in doc.get("runs") or []:
        rules = _rules(run)
        for res in run.get("results") or []:
            rid = res.get("ruleId") or "?"
            locs = res.get("locations") or []
            if not locs:
                continue
            pl = locs[0].get("physicalLocation") or {}
            path = (pl.get("artifactLocation") or {}).get("uri")
            region = pl.get("region") or {}
            line = region.get("startLine")
            if not path or not isinstance(line, int):
                continue
            key = (rid, path, line)
            if key in seen:
                continue
            seen.add(key)
            rule = rules.get(rid) or {}
            props = rule.get("properties") or {}
            try:
                sev = float(props.get("security-severity") or 0.0)
            except (TypeError, ValueError):
                sev = 0.0
            cwes = _cwes(rule)
            fn = enclosing(spans, path, line)
            name = fn[2] if fn else None
            test = is_test_path(path)
            msg = ((res.get("message") or {}).get("text") or "").strip().replace("\n", " ")
            reach = "harness" if name and name in reach_fns else None
            cands = [{"line": line, "column": region.get("startColumn"), "reachability": reach}] \
                if reach else []
            out.append({
                "cwe": "CWE-%s" % cwes[0] if cwes else "external",
                "path": path, "function": name,
                "function_line": fn[0] if fn else None,
                "function_end_line": fn[1] if fn else None,
                "line": line, "col": region.get("startColumn"),
                "sink_expr": msg[:160], "operation": "alert (%s)" % stage, "mechanism": rid,
                "position_match": "exact", "is_test_file": test, "parse_error": False,
                "arith_verdict": None, "route": ROUTE_JEV, "probability": None,
                "verdict": UNDETERMINED,
                "layer3_skipped": "an alert from %s; cull's arithmetic did not examine it" % stage,
                "why": "%s: %s" % (rid, msg[:200]),
                "state": {"cwe": "CWE-%s" % cwes[0] if cwes else "external",
                          "extraction": {"model": {}, "refusal": [], "notes": [],
                                         "sufficient": False},
                          "bounds_checks_on_path": []},
                "function_source": function_source(root, path, fn[0], fn[1]) if fn and root else None,
                "capacity_source": None, "refusal": [], "schema_valid": True, "schema_errors": [],
                "other_candidates": [], "candidate_ids": [],
                "layer2": "codeql-external",
                "external": {"stage": stage, "rule": rid, "severity": sev,
                             "precision": props.get("precision"),
                             "problem_severity": props.get("problem.severity"),
                             "cwes": cwes, "name": rule.get("shortDescription", {}).get("text")
                             if isinstance(rule.get("shortDescription"), dict) else None},
                "flow": {"source": "codeql", "provenance": {"source": "codeql", "stage": stage},
                         "candidates": cands},
            })
    return out
