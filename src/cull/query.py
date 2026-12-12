"""Engine mode: one fixed question at a time, for a host with its own budget.

    cull templates --json
    cull query --db DB --template T [--params JSON] [--max-hits N] [--timeout S] [--src DIR] --json

A template is one of cull's own evidence queries with parameters that narrow
its answer; no QL is written or accepted here. `function` keeps the records
in that function; `sink` keeps those whose sink expression, callee or
operation mentions it (`memcpy`, `free`, `+`). The query runs on the
database under `--timeout`, its evidence goes through the same decision and
triage as `cull scan`, and the hits come back best first in one JSON
document:

    {"schema": "cull-query/v1", "status": "ok|unavailable|timeout|error",
     "template": T, "params": {...}, "hits": [...], "capped": bool,
     "total": N, "seconds": S, "error": null|"..."}

`unavailable` means no database or no CodeQL CLI (never an empty `ok`).
Each hit is the flat shape a SAST normalizer ingests (tool, rule_id,
severity, cwe, path, line, end_line, message) plus `properties["cull/v1"]`
and `properties.evidence`, as in the bug-candidate SARIF. Engine mode has no
call graph: `reach_tier` and `call_chain` are null. The exit status is 0
whenever a JSON answer was written, `timeout` included.
"""
from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
import time
from typing import Any, Dict, List, Mapping, Optional

from . import evidence_record as EV

QUERY_SCHEMA = "cull-query/v1"

#: name -> (pack, query file or files, families, extractor, question); the
#: lifetime template runs the dangling query too, as `cull scan` does, so a
#: dangling place comes back with its sites (evidence 1.9.0)
TEMPLATES = {
    "oob-write": ("CWE-787", "WriteEvidence.ql", ("CWE-787",), "write",
                  "Can input make a write in {function} leave its object?"),
    "oob-read": ("CWE-787", "WriteEvidence.ql", ("CWE-125",), "write",
                 "Can input make a read in {function} leave its object?"),
    "use-after-free": ("CWE-416", ("LifetimeEvidence.ql", "DanglingEvidence.ql",
                                  "OwnershipEvidence.ql", "LinkedEvidence.ql"),
                       ("CWE-416", "CWE-415"), "lifetime",
                       "Can {function} use or free a block after it is freed?"),
    "null-deref": ("CWE-476", "NullEvidence.ql", ("CWE-476", "CWE-690"), "null",
                   "Can {function} dereference a pointer that is null?"),
    "integer-overflow": ("CWE-190", "IntegerEvidence.ql", ("CWE-190", "CWE-191"), "integer",
                         "Can arithmetic in {function} leave its type?"),
}
PARAMS = ("function", "sink")


def templates() -> List[Dict[str, Any]]:
    return [{"name": name, "params": list(PARAMS), "question": q, "family": fams[0],
             "families": list(fams)}
            for name, (_pack, _query, fams, _ex, q) in TEMPLATES.items()]


def _records(extractor: str, doc: Mapping[str, Any], root: Optional[str]) -> List[Dict[str, Any]]:
    from .flowsources.sarif import unescape_message as un
    if extractor == "write":
        from .extract import codeql_evidence as M
        return M.records_from_evidence(M.evidence_from_sarif(doc, un), {}, "CWE-787", root=root)
    if extractor == "lifetime":
        from .extract import lifetime_evidence as M
        return M.records_from_evidence(M.evidence_from_sarif(doc, un), {}, "CWE-416", root=root)
    if extractor == "null":
        from .extract import null_evidence as M
    else:
        from .extract import integer_evidence as M
    return M.records_from_evidence(M.evidence_from_sarif(doc, un), frozenset(), root=root)


def _matches(rec: Mapping[str, Any], params: Mapping[str, Any]) -> bool:
    fn = params.get("function")
    if fn and rec.get("function") != fn:
        return False
    sink = params.get("sink")
    if sink:
        model = ((rec.get("state") or {}).get("extraction") or {}).get("model") or {}
        hay = " ".join(str(x) for x in (rec.get("sink_expr"), rec.get("operation"),
                                        model.get("callee"), model.get("operator")) if x)
        if str(sink) not in hay:
            return False
    return True


def _hit(rec: Mapping[str, Any], template: str, position: int) -> Dict[str, Any]:
    from .reach import confidence
    ev = EV.build(rec)
    fn = rec.get("function") or "<unknown>"
    return {
        "tool": "codeql", "rule_id": "cull/%s" % template,
        "severity": "error" if ev["verdict"] == "REPORT" else "warning",
        "cwe": [ev["family"]], "path": rec.get("path"), "line": rec.get("line"),
        "end_line": rec.get("line"),
        "message": "%s in %s(): %s" % (rec.get("mechanism") or ev["family"], fn,
                                       rec.get("why") or "candidate"),
        "properties": {
            "cull/v1": {"candidate_id": ev["candidate_id"], "position": position,
                        "reach_tier": None, "call_chain": None,
                        "confidence": confidence(ev["verdict"], position, None),
                        "sink_class": ev["sink_class"], "access": ev["access"],
                        "input_hints": None},
            "evidence": ev,
        },
    }


def _order(rec):
    t = rec.get("triage")
    return (0 if rec.get("verdict") == "REPORT" else 1,
            -float(t) if isinstance(t, (int, float)) else 0.0,
            rec.get("path") or "", rec.get("line") or 0, rec.get("col") or 0)


def run(db: Optional[str], template: str, params: Mapping[str, Any], max_hits: int = 100,
        timeout: Optional[float] = None, src: Optional[str] = None,
        threads: int = 0, ram: Optional[int] = None) -> Dict[str, Any]:
    t0 = time.monotonic()
    out = {"schema": QUERY_SCHEMA, "status": "ok", "template": template, "params": dict(params),
           "hits": [], "capped": False, "total": 0, "seconds": 0.0, "error": None}

    def done(status=None, error=None):
        if status:
            out["status"] = status
        out["error"] = error
        out["seconds"] = round(time.monotonic() - t0, 1)
        return out

    if template not in TEMPLATES:
        return done("error", "no template %r; `cull templates --json` lists them" % template)
    bad = sorted(set(params) - set(PARAMS))
    if bad:
        return done("error", "unknown parameter(s) %s; a template takes %s"
                    % (", ".join(bad), ", ".join(PARAMS)))
    if not db or not os.path.isfile(os.path.join(db, "codeql-database.yml")):
        return done("unavailable", "no CodeQL database at %s" % db)
    from .flowsources.codeql import CodeQLFlowSource, find_codeql, pack_dir
    exe = find_codeql()
    if not exe:
        return done("unavailable", "no CodeQL CLI (set CULL_CODEQL_HOME)")
    pack, query, fams, extractor, _q = TEMPLATES[template]
    if pack_dir(pack) is None:
        return done("unavailable", "no evidence pack is configured for %s; the template "
                    "runs that pack's queries (docs/extending.md)" % pack)
    tmp = tempfile.mkdtemp(prefix="cull-query-")
    try:
        srcq = CodeQLFlowSource(db_dir=db, threads=threads, ram=ram, stage_timeout=timeout)
        doc = srcq.analyze_stage(exe, db, pack, "query-" + template,
                                 [str(pack_dir(pack) / q) for q in
                                  ((query,) if isinstance(query, str) else query)],
                                 os.path.join(tmp, "q.sarif"), core=False)
        if doc is None:
            fate = (srcq.stage_log[-1]["fate"] if srcq.stage_log else "failed")
            return done("timeout" if fate == "timed-out" else "error",
                        "the query %s: %s" % (fate, "; ".join(srcq.diagnostics()[-3:])
                                              if hasattr(srcq, "diagnostics") else fate))
        recs = [r for r in _records(extractor, doc, src) if EV.family(r) in fams]
        from .triage_evidence import score_records
        score_records(recs)
        recs = sorted((r for r in recs if _matches(r, params)), key=_order)
        out["total"] = len(recs)
        out["capped"] = len(recs) > max_hits
        out["hits"] = [_hit(r, template, i) for i, r in enumerate(recs[:max_hits], 1)]
        return done()
    except Exception as e:                       # an answer, never a traceback
        return done("error", "%s: %s" % (type(e).__name__, e))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main_templates() -> int:
    sys.stdout.write(json.dumps(templates(), indent=1) + "\n")
    return 0


def main_query(a) -> int:
    try:
        params = json.loads(a.params) if a.params else {}
        if not isinstance(params, dict):
            raise ValueError("--params must be a JSON object")
    except ValueError as e:
        doc = {"schema": QUERY_SCHEMA, "status": "error", "template": a.template, "params": {},
               "hits": [], "capped": False, "total": 0, "seconds": 0.0,
               "error": "bad --params: %s" % e}
    else:
        doc = run(a.db, a.template, params, a.max_hits, a.timeout, a.src,
                  threads=a.jobs, ram=a.ram)
    try:
        sys.stdout.write(json.dumps(doc, indent=1) + "\n")
    except OSError:
        return 1
    return 0
