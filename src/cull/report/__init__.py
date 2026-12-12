"""Stage 5: findings out, as text for a human, JSON for a script, SARIF for a tool.

`score()` is the one number every format and the `--min-confidence` filter agree
on.  For the Jev route it is the composed probability.  For the arithmetic route
there is no probability -- the route either proved the write escapes or proved it
fits -- so it renders as 1.0 or 0.0, which is what makes one threshold work
across both routes.  That 1.0 is a proof, not a calibration, and nothing in this
file pretends otherwise.  An UNDETERMINED candidate has no score at all and is
never filtered out: it is an admission that the tool did not decide, and hiding
it would turn a refusal into a clean bill of health.
"""
import json
from collections import Counter, OrderedDict
from typing import Dict

from .. import evidence_record as EV
from ..extract.adapter import DROP, ESCALATE, REPORT, UNDETERMINED
from ..judge import WITHHELD

# WITHHELD ranks with the things a reader must look at, not with DROP. A verdict
# cull declined to compose is a candidate nobody has judged, which is closer to
# "look at this" than to "this is fine".
ORDER = {REPORT: 0, WITHHELD: 1, ESCALATE: 2, UNDETERMINED: 3, DROP: 4}


def score(rec):
    if rec.get("probability") is not None:
        return rec["probability"]
    if rec.get("arith_verdict") == 1:
        return 1.0
    if rec.get("arith_verdict") == 0:
        return 0.0
    return None


def filter_findings(recs, min_confidence):
    """`--min-confidence` hides low scores. It must never hide an ADMISSION.

    UNDETERMINED has no score and was always exempt. WITHHELD has one -- the
    composition ran -- but the band that would turn it into a verdict was not
    fitted to this evidence, so filtering on it would use the very threshold
    cull just declined to apply, and would turn "nobody has judged this" into a
    clean bill of health.
    """
    kept, suppressed = [], 0
    for r in recs:
        if r.get("verdict") == WITHHELD:
            kept.append(r)
            continue
        s = score(r)
        if s is not None and s < min_confidence:
            suppressed += 1
            continue
        kept.append(r)
    return kept, suppressed


def top_functions(recs, n):
    """`--top-functions N`: the records of the N best candidate functions
    (`cull.candidates.functions`), for a consumer that reads a bounded list,
    such as an agent given the bug-candidate SARIF. A REPORT is always kept.
    Returns (kept, how many records were left out, how many functions there
    were)."""
    from ..candidates import functions
    fns = functions(recs)
    top = {(f["path"], f["function"] or "") for f in fns[:n]}
    kept = [r for r in recs if r.get("verdict") == REPORT
            or ((r.get("path") or "", r.get("function") or "") in top)]
    return kept, len(recs) - len(kept), len(fns)


def summary(recs):
    """Verdict counts.  Always computed over EVERY analysed candidate, never over
    the filtered view: a summary that moved with `--min-confidence` would report
    fewer problems the higher the threshold was set, which is the opposite of
    what a summary is for."""
    c = Counter(r.get("verdict") or UNDETERMINED for r in recs)
    return OrderedDict((v, c.get(v, 0))
                       for v in (REPORT, WITHHELD, ESCALATE, UNDETERMINED, DROP))


def _escalation_line(r):
    from ..escalate import analyst_line
    return analyst_line(r)


def _sortkey(r):
    """The analyst's order: proofs first, then everything a person must decide,
    most likely first by triage rank (whatever its verdict label), then what
    was proven in bounds."""
    v = r.get("verdict")
    band = 0 if v == REPORT else 2 if v == DROP else 1
    rank = r.get("triage_rank")
    from ..consolidate import site_key
    return (band, rank if isinstance(rank, int) else 10 ** 9, ORDER.get(v, 9)) + site_key(r)


# ------------------------------------------------------------------------ text

def render_text(recs, meta, suppressed=0):
    out = []
    shown = sorted(recs, key=_sortkey)
    # one list, in the order an analyst works: the row number is the position
    for pos, r in enumerate(shown, 1):
        path = r["path"]
        if True:
            p = score(r)
            head = "%5d. %s:%d:%d  %s" % (pos, path, r["line"], r["col"], r["verdict"])
            if p is not None and r["route"] == "jev":
                head += "  P=%.3f" % p
            if isinstance(r.get("triage"), (int, float)):
                head += "  triage=%.2f #%s%s%s" % (r["triage"], r.get("triage_rank") or "?",
                                                    " TIER" if r.get("triage_tier") else "",
                                                    (" [%s]" % r["triage_tier_name"])
                                                    if r.get("triage_tier_name") else "")
            if r.get("verdict") == WITHHELD:
                head += "  (verdict withheld)"
            out.append(head)
            out.append("      in %s()   %s" % (r["function"] or "?", r["mechanism"]))
            if r.get("frontend_location"):
                out.append("      at  : %s" % r["frontend_location"])
            out.append("      sink: %s" % (r["sink_expr"] or "(not located)"))
            out.append("      why : %s" % r["why"])
            if r.get("calibration_note") and r.get("verdict") == WITHHELD:
                out.append("      band: %s; the probability above is raw, the "
                           "REPORT/DROP lines were not fitted to this evidence"
                           % r["calibration_note"])
            route = {"arith": "arithmetic", "jev": "layer 3 (Jev)",
                     "none": "not decided"}.get(r["route"], r["route"])
            extra = ""
            if r.get("floored_from") is not None:
                extra = " (composed %.3f, floored to %.2f)" % (r["floored_from"], p)
            if r.get("layer3_skipped"):
                extra = " (%s)" % r["layer3_skipped"]
            if r.get("jev_error"):
                extra = " (layer 3 failed: %s)" % r["jev_error"]
            out.append("      route: %s%s" % (route, extra))
            esc = _escalation_line(r)
            if esc:
                out.append("      %s" % esc)
            flow = r.get("flow")
            if flow:
                for c in flow["candidates"][:3]:
                    steps = len(c.get("path") or [])
                    if steps:
                        first = c["path"][0]
                        out.append("      flow : %s, %d step(s) from %s:%d"
                                   % (flow["source"], steps, first["uri"], first["start_line"]))
                    else:
                        out.append("      flow : %s, no path reported" % flow["source"])
                    allocs = c.get("allocations") or ([c["allocation"]] if c.get("allocation") else [])
                    if len(allocs) > 1:
                        # Several allocations reach this destination. That is not a
                        # capacity, it is a question, and it is reported as one.
                        out.append("      cap  : %d possible allocations, ambiguous: %s"
                                   % (len(allocs),
                                      "; ".join("%s at %s:%s" % (a.get("kind"), a.get("alloc_uri"),
                                                                 a.get("alloc_line"))
                                                for a in allocs[:3])))
                    for alloc in allocs[:1] if len(allocs) == 1 else []:
                        # A global or a field has no declaring function, and
                        # printing `in None()` for one reads as a bug in cull
                        # rather than as the fact that it is at file scope.
                        fn = alloc.get("alloc_function")
                        where = "%s:%s%s" % (alloc.get("alloc_uri"), alloc.get("alloc_line"),
                                             " in %s()" % fn if fn else ", file scope")
                        size = alloc.get("size_bytes")
                        if size is not None:
                            size = "%d bytes" % size
                        elif alloc.get("size_expr"):
                            # An incomplete array type (`extern uch window[]`) or a
                            # run-time malloc size: where it came from is known and
                            # how big it is is not, and those are different facts.
                            size = "size unresolved, from %s" % alloc["size_expr"]
                        else:
                            size = "size unresolved"
                        # Whether the capacity is in this frame is the whole point
                        # of asking CodeQL: a capacity from another frame is one
                        # the single-function extractor could not have had.
                        frame = "same frame" if alloc.get("same_function") else "ANOTHER FRAME"
                        out.append("      cap  : %s, %s, %s (%s)"
                                   % (alloc.get("kind"), size, where, frame))
                tier = next((c.get("reachability") for c in flow["candidates"]
                             if c.get("reachability")), None)
                if tier:
                    out.append("      reach: attacker data reaches this write (%s)" % tier)
                prov = flow.get("provenance") or {}
                out.append("      prov : %s %s via %s"
                           % (prov.get("query_pack"), prov.get("query_pack_version"),
                              prov.get("engine_version")))
            for p in (r.get("flow_steps") or [])[:2]:
                st = p.get("steps") or []
                out.append("      steps: %s, %d step(s) from %s at %s:%s to `%s`"
                           % (p.get("reachability"), len(st), p.get("source"),
                              st[0]["uri"] if st else "?", st[0]["start_line"] if st else "?",
                              p.get("operand")))
            prox = r.get("diff_proximity")
            if prox:
                out.append("      diff : %s%s" % (prox.get("label") or "not near the change",
                                                  " (%s call(s))" % prox["hops"]
                                                  if prox.get("hops") else ""))
            if r.get("other_candidates"):
                more = ", ".join("%d:%d %s" % (c["line"], c["col"], c["kind"])
                                 for c in r["other_candidates"][:4])
                out.append("      other candidate writes in this function: %s" % more)
            out.append("")

    s = meta["verdict_counts"]
    out.append("summary")
    out.append("  flow source         : %s" % meta.get("flow_source", "tree-sitter"))
    tiers = meta.get("reachable") or {}
    if tiers:
        out.append("  reachable candidates: %s"
                   % ", ".join("%d from %s" % (n, t) for t, n in sorted(tiers.items())))
    if meta.get("layer3_not_asked"):
        out.append("  not asked (--layer3-scope reachable): %d"
                   % meta["layer3_not_asked"])
    if meta.get("flow_candidates") is not None and meta.get("layer2") != "codeql":
        out.append("  layer 1 candidates  : %d  (%d with a capacity from another frame)"
                   % (meta["flow_candidates"], meta.get("cross_frame", 0)))
    if meta.get("unlocated_candidates"):
        out.append("  candidates cull could not place in a function: %d"
                   % meta["unlocated_candidates"])
    if meta.get("layer2") == "codeql" or meta.get("families"):
        # the CodeQL route reads the database, not files and functions one by one
        if meta.get("evidence_writes") is not None and not meta.get("families"):
            out.append("  records from the database: %d" % meta["evidence_writes"])
        for fam, counts in (meta.get("families") or {}).items():
            out.append("  %-20s: %s" % (fam, ", ".join("%s %d" % kv for kv in counts.items() if kv[1])))
    else:
        out.append("  files scanned       : %d" % meta["files"])
        out.append("  functions analysed  : %d" % meta["units"])
        out.append("  candidate sinks     : %d" % meta["candidates"])
    out.append("  decided by arithmetic: %d  (exceeds %d, fits %d)"
               % (meta["arith"], meta["arith_report"], meta["arith_fits"]))
    out.append("  refused to layer 3  : %d" % meta["refused"])
    if meta.get("jev_requests") is not None:
        out.append("  layer 3 requests    : %d (%d failed)"
                   % (meta["jev_requests"], meta.get("jev_failures", 0)))
    for k, v in s.items():
        out.append("  %-20s: %d" % (k, v))
    if suppressed:
        out.append("  below --min-confidence, not shown: %d" % suppressed)
    cap = meta.get("top_functions")
    if cap:
        out.append("  --top-functions %d  : %d of %d candidate functions shown, %d record(s) left out"
                   % (cap["n"], min(cap["n"], cap["functions"]), cap["functions"],
                      cap["records_omitted"]))
    esc = meta.get("escalation") or {}
    if esc:
        out.append("  escalated to layer 5: %d sent to %s (%d failed), %d outside the budget, "
                   "%d refused; determinations %s; bands provisional: %s"
                   % (esc.get("sent", 0), esc.get("backend"), esc.get("failed", 0),
                      esc.get("not_sent_budget", 0), esc.get("refused", 0),
                      esc.get("determinations"), esc.get("bands")))
    con = meta.get("consolidation") or {}
    if con:
        out.append("  root-cause groups   : %d  (%d finding(s) grouped, %d duplicate(s) dropped)"
                   % (con.get("groups", 0), con.get("grouped_records", 0),
                      con.get("duplicates_dropped", 0)))
        if con.get("triage_ranked"):
            out.append("  triage tier         : %d of %d judged finding(s), the top tenth by "
                       "triage score; look there first (a rank, not a verdict)"
                       % (con.get("triage_tier", 0), con["triage_ranked"]))
    ana = analysis(meta)
    if ana and ana["degraded"] and not meta.get("budget"):
        out.append("  analysis            : DEGRADED: %s (the rest landed)"
                   % ", ".join("%s %s %s" % (s["family"], s["stage"], s["fate"])
                               for s in ana["stages"] if s["fate"] != "landed"))
    bud = meta.get("budget")
    if bud:
        out.append("  budget              : %.0fs cap, %.1fs spent, %s%s"
                   % (bud["seconds"], bud["elapsed"],
                      "DEGRADED: " if bud["degraded"] else "complete: ",
                      ", ".join("%s %s %s" % (s["family"], s["stage"], s["fate"])
                                for s in bud["stages"]) or "no staged analysis"))
        if bud.get("fallback"):
            out.append("                        fallback: %s" % bud["fallback"])
    if meta.get("diff_proximity"):
        out.append("  diff proximity      : %s (bands, nearest the change first; nothing removed)"
                   % ", ".join("%s %d" % kv for kv in sorted(meta["diff_proximity"].items())))
    tiers = meta.get("evidence_tiers") or {}
    if tiers:
        order = ["proven", "input-sized", "wrap-prone", "exceeds-by-contract", "count-advanced",
                 "unterminated-bytes",
                 "unbounded-extent", "capacity-elsewhere",
                 "advanced-pointer", "ambiguous-capacity", "unresolved", "fixed-offset", "member-overrun",
                 "fits-by-contract", "fits", "freed-on-some-path", "freed-in-callee", "passed-after-free",
                 "external-critical", "external-high", "external-medium", "external-low",
                 "external-unrated"]
        out.append("  evidence tiers      : " + ", ".join(
            "%s %d" % (t, tiers[t]) for t in order if tiers.get(t)))
        out.append("                        (read top-down: the first tiers are the likeliest)")
    fns = _functions(recs)
    if fns:
        out.append("  candidate functions : %d; the first ten (a reading order, not verdicts):"
                   % len(fns))
        for x in fns[:10]:
            out.append("    %3d  %s:%s %s()  %.3f %s [%s]"
                       % (x["rank"], x["path"], x["best"]["line"], x["function"] or "<file scope>",
                          x["score"], x["tier"] or "-", ", ".join(x["producers"])))
    if meta.get("errors"):
        out.append("  unreadable files    : %d" % len(meta["errors"]))
    prov = meta.get("provenance")
    if prov:
        out.append("  provenance          : %s %s, engine %s, schema %s"
                   % (prov.get("query_pack"), prov.get("query_pack_version"),
                      prov.get("engine_version"), prov.get("schema_version")))
        out.append("                        no calibration is fitted to this provenance, "
                   "so judged verdicts are withheld")
    for d in meta.get("diagnostics") or []:
        # A diagnostic must reach every output format. "0 findings" next to a
        # backend that failed is not a pass.
        out.append("  %s diagnostic: %s" % (meta.get("flow_source", "layer 1"), d))
    return "\n".join(out) + "\n"


# ------------------------------------------------------------------------ json

def render_json(recs, meta, suppressed=0):
    doc = {
        "tool": "cull",
        "version": meta["version"],
        "cwe": meta["cwe"],
        "root": meta["root"],
        "layer3": meta["layer3"],
        "floor": meta["floor"],
        "summary": dict(meta["verdict_counts"],
                        files=meta["files"], functions=meta["units"],
                        candidate_sinks=meta["candidates"],
                        decided_by_arithmetic=meta["arith"],
                        refused_to_layer3=meta["refused"],
                        suppressed_by_min_confidence=suppressed,
                        jev_requests=meta.get("jev_requests"),
                        jev_failures=meta.get("jev_failures"),
                        jev_input_tokens=meta.get("jev_input_tokens"),
                        jev_output_tokens=meta.get("jev_output_tokens"),
                        jev_model=meta.get("jev_model")),
        "errors": meta.get("errors", []),
        "flow_source": meta.get("flow_source", "tree-sitter"),
        "provenance": meta.get("provenance"),
        "run_provenance": meta.get("run_provenance"),
        "flow_diagnostics": meta.get("diagnostics") or [],
        "consolidation": meta.get("consolidation") or {},
        "escalation": meta.get("escalation") or {},
        "evidence_schema": {"name": EV.EVIDENCE_SCHEMA, "version": EV.EVIDENCE_VERSION},
        "diff_proximity": meta.get("diff_proximity"),
        "diff_changed_functions": meta.get("diff_changed_functions"),
        "budget": meta.get("budget"),
        "analysis": analysis(meta),
        "external": meta.get("external"),
        "top_functions": meta.get("top_functions"),
        "flow_paths_omitted": meta.get("flow_paths_omitted"),
        "dropped_out": meta.get("dropped_out"),
        "functions": _functions(recs),
        "findings": [],
    }
    doc["summary"]["layer1_candidates"] = meta.get("flow_candidates")
    doc["summary"]["cross_frame_candidates"] = meta.get("cross_frame", 0)
    doc["summary"]["unlocated_candidates"] = meta.get("unlocated_candidates", 0)
    from ..frontend import report_keys
    fe_rec, fe_meta = report_keys(meta)
    for r in sorted(recs, key=_sortkey):
        doc["findings"].append({
            "path": r["path"], "line": r["line"], "column": r["col"],
            "function": r["function"], "function_line": r["function_line"],
            "sink_expr": r["sink_expr"], "operation": r["operation"],
            "mechanism": r["mechanism"], "verdict": r["verdict"],
            "route": r["route"], "score": score(r),
            "probability": r.get("probability"),
            "composed_p": r.get("composed_p"),
            "triage": r.get("triage"),
            "triage_source": r.get("triage_source"),
            "triage_tier_name": r.get("triage_tier_name"),
            "triage_reasons": r.get("triage_reasons"),
            "triage_rank": r.get("triage_rank"),
            "triage_tier": bool(r.get("triage_tier")),
            "diff_proximity": r.get("diff_proximity"),
            "escalation": r.get("escalation"),
            "floored_from": r.get("floored_from"),
            "arith_verdict": r["arith_verdict"],
            "why": r["why"],
            "is_test_file": r["is_test_file"],
            "parse_error": r["parse_error"],
            "position_match": r["position_match"],
            "layer3_skipped": r.get("layer3_skipped"),
            "jev_error": r.get("jev_error"),
            "answers": r.get("answers"),
            "calibration": r.get("calibration"),
            "calibration_note": r.get("calibration_note"),
            "other_candidates": r.get("other_candidates", []),
            "function_source": r.get("function_source"),
            "flow": r.get("flow"),
            # the contract (`cull.evidence_record`); `state` is layer 2's own
            "evidence": EV.build(r),
            "state": r["state"],
        })
        # what the scan's frontend asks to carry (`cull.frontend`)
        doc["findings"][-1].update({k: r.get(k) for k in fe_rec})
    doc.update({k: meta.get(k) for k in fe_meta})
    return json.dumps(doc, indent=1) + "\n"


# ----------------------------------------------------------------------- sarif

_LEVEL = {REPORT: "error", WITHHELD: "warning", ESCALATE: "warning",
          UNDETERMINED: "note", DROP: "none"}


def render_sarif(recs, meta, suppressed=0):
    """SARIF 2.1.0.  One rule per verdict class, because the verdict is what a
    consumer filters on; the CWE, the route and the probability ride along in
    `properties` so nothing is lost in translation."""
    cwe = meta["cwe"]
    rules, rule_index = [], {}
    lifetime = cwe in ("CWE-416", "CWE-415")
    for v, desc in ((REPORT, "A use of a pointer after the free of its block, proven by "
                             "dominance." if lifetime else
                             "A write that the analysis decided lands outside its "
                             "destination object."),
                    (ESCALATE, "A (use, free) pair the analysis could not settle; the tier "
                               "says what was established." if lifetime else
                               "A write the analysis could not settle; it needs a "
                               "human, and the probability says how urgently."),
                    (UNDETERMINED, "A write the arithmetic refused and layer 3 did "
                                   "not run for. Not a clean result."),
                    (DROP, "A write the analysis decided stays inside its "
                           "destination object.")):
        rid = "cull/%s/%s" % (cwe, v.lower())
        rule_index[v] = len(rules)
        rules.append({
            "id": rid,
            "name": "OutOfBoundsWrite%s" % v.title(),
            "shortDescription": {"text": "%s: %s" % (cwe, v)},
            "fullDescription": {"text": desc},
            "defaultConfiguration": {"level": _LEVEL[v]},
            "properties": {"tags": ["security", cwe], "precision": "medium"},
        })

    results = []
    for r in sorted(recs, key=_sortkey):
        v = r["verdict"] or UNDETERMINED
        msg = "%s in %s(): %s" % (r["mechanism"], r["function"] or "?", r["why"])
        res = {
            "ruleId": "cull/%s/%s" % (cwe, v.lower()),
            "ruleIndex": rule_index[v],
            "level": _LEVEL[v],
            "message": {"text": msg},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": r["path"], "uriBaseId": "SRCROOT"},
                    "region": {"startLine": r["line"], "startColumn": r["col"],
                               "snippet": {"text": r["sink_expr"] or ""}},
                },
                "logicalLocations": [{"name": r["function"] or "?",
                                      "kind": "function"}],
            }],
            "partialFingerprints": {
                "ccSastSinkV1": "%s:%s:%s" % (r["path"], r["function"], r["sink_expr"]),
            },
            "properties": {
                "verdict": v, "route": r["route"], "score": score(r),
                "probability": r.get("probability"),
                "composedP": r.get("composed_p"),
                "arithVerdict": r["arith_verdict"],
                "cwe": (r.get("state") or {}).get("cwe") or cwe,
                "triageRank": r.get("triage_rank"),
                "triageTier": r.get("triage_tier_name"),
                "triageReasons": r.get("triage_reasons"),
            },
        }
        _sarif_frontend(res, r)
        # SARIF's own priority field, 0 to 100: a REPORT is 100, the rest their triage score
        if v == REPORT:
            res["rank"] = 100.0
        elif isinstance(r.get("triage"), (int, float)):
            res["rank"] = round(100.0 * float(r["triage"]), 1)
        if v == DROP:
            res["kind"] = "pass"
        results.append(res)

    doc = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/"
                   "Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "cull",
                "version": meta["version"],
                "rules": rules,
            }},
            "originalUriBaseIds": {"SRCROOT": {"uri": meta["root_uri"]}},
            "invocations": [{
                "executionSuccessful": True,
                "commandLine": meta.get("command_line", "cull scan"),
                "properties": {"layer3": meta["layer3"], "floor": meta["floor"],
                               "jevRequests": meta.get("jev_requests"),
                               "budget": meta.get("budget"),
                               "analysis": analysis(meta)},
            }],
            "results": results,
        }],
    }
    return json.dumps(doc, indent=1) + "\n"


# ------------------------------------------------- sarif: bug candidates

_CWE_NAME = {"CWE-787": "Out-of-bounds write", "CWE-416": "Use after free",
             "CWE-415": "Double free", "CWE-125": "Out-of-bounds read",
             "CWE-476": "NULL pointer dereference",
             "CWE-690": "Unchecked return value to NULL pointer dereference",
             "CWE-190": "Integer overflow or wraparound", "CWE-191": "Integer underflow"}


def _is_bug_candidate(r):
    """Everything but a proof that the write fits. A DROP that runs past the
    member it names (`member-overrun`) stays: it overwrites its neighbours."""
    return r.get("verdict") != DROP or r.get("triage_tier_name") == "member-overrun"


def render_sarif_bug_candidates(recs, meta, suppressed=0):
    """SARIF 2.1.0 for a consumer that takes each result as a bug candidate
    (a consumer's ledger): one rule per CWE with the CWE as its id, the evidence
    sentence as the message, the enclosing function as a logical location,
    and the evidence record (`cull.evidence_record`) under `properties`.
    Ordered as every other format; `rank` is the triage score. Proven-fits
    records are left out and counted in the run's properties."""
    from ..reach import confidence
    results, rules, rule_index = [], [], {}
    shown = sorted(recs, key=_sortkey)
    omitted = 0
    position = 0
    for r in shown:
        if not _is_bug_candidate(r):
            omitted += 1
            continue
        position += 1
        ev = EV.build(r)
        cwe = ev["family"]
        if cwe not in rule_index:
            rule_index[cwe] = len(rules)
            rules.append({
                "id": cwe,
                "name": _CWE_NAME.get(cwe, cwe).title().replace(" ", "").replace("-", ""),
                "shortDescription": {"text": "%s: %s" % (cwe, _CWE_NAME.get(cwe, cwe))},
                "helpUri": "https://cwe.mitre.org/data/definitions/%s.html"
                           % cwe.split("-")[-1] if cwe.startswith("CWE-") else None,
                "properties": {"tags": ["security"] + (["external/cwe/%s" % cwe.lower()]
                                                       if cwe.startswith("CWE-") else [])},
            })
            if rules[-1]["helpUri"] is None:
                del rules[-1]["helpUri"]
        fn = r.get("function") or "<unknown>"
        why = r.get("why") or r.get("mechanism") or "candidate"
        region = {"startLine": int(r.get("line") or 1)}
        if isinstance(r.get("col"), int) and r["col"] > 0:
            region["startColumn"] = r["col"]
        if r.get("sink_expr"):
            region["snippet"] = {"text": r["sink_expr"]}
        res = {
            "ruleId": cwe,
            "ruleIndex": rule_index[cwe],
            "level": "error" if r.get("verdict") == REPORT else "warning",
            "message": {"text": "%s in %s(): %s" % (r.get("mechanism") or cwe, fn, why)},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": r.get("path") or ""},
                    "region": region,
                },
                "logicalLocations": [{"name": fn, "fullyQualifiedName": fn,
                                      "kind": "function"}],
            }],
            "partialFingerprints": {
                "cullSiteV1": "%s:%s:%s:%s" % (r.get("path"), fn, r.get("line"), r.get("col")),
                "cullCandidateV1": ev["candidate_id"],
            },
            "properties": {
                "cull/v1": {"candidate_id": ev["candidate_id"],
                            "position": position,
                            "reach_tier": ev["reach_tier"],
                            "confidence": confidence(ev["verdict"], position, ev["reach_tier"]),
                            "sink_class": ev["sink_class"],
                            "access": ev["access"],
                            "call_chain": ev["call_chain"],
                            "input_hints": ev["input_hints"]},
                "verdict": ev["verdict"], "tier": ev["tier"],
                "triageRank": r.get("triage_rank"),
                # the evidence's score before any diff band, so `cull rerank
                # --diff` can band it against a new diff without CodeQL
                "triageScore": _base_score(r),
                "reachability": ev["reachability"],
                "diffProximity": ev["diff_proximity"],
                "evidence": ev,
            },
        }
        _sarif_frontend(res, r)
        if ev["flow_steps"]:
            res["codeFlows"] = [_code_flow(p) for p in ev["flow_steps"]]
        if r.get("verdict") == REPORT:
            res["rank"] = 100.0
        elif isinstance(r.get("triage"), (int, float)):
            res["rank"] = round(100.0 * float(r["triage"]), 1)
        results.append(res)
    doc = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/"
                   "Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "cull",
                "version": meta.get("version"),
                "informationUri": "https://github.com/cloudripper/cull",
                "rules": rules,
            }},
            "originalUriBaseIds": {"SRCROOT": {"uri": meta.get("root_uri")}}
            if meta.get("root_uri") else {},
            "invocations": [_bug_invocation(meta)],
            "results": results,
            "properties": {
                "evidenceSchema": {"name": EV.EVIDENCE_SCHEMA, "version": EV.EVIDENCE_VERSION},
                "provenFitsOmitted": omitted,
                "budget": meta.get("budget"),
                "analysis": analysis(meta),
                "belowMinConfidence": suppressed,
                "topFunctions": meta.get("top_functions"),
                "flowPathsOmitted": meta.get("flow_paths_omitted"),
                "cull/v1:provenance": _provenance(meta),
                "cull/v1:call_graph": call_graph(meta.get("_call_graph")),
                # `--dropped-out`: where the left-out records went, and how many
                "cull/v1:dropped": meta.get("dropped_out"),
            },
        }],
    }
    return json.dumps(doc, indent=1) + "\n"


def _base_score(r):
    s = r.get("triage_base", r.get("triage"))
    return round(float(s), 6) if isinstance(s, (int, float)) else None


CALL_GRAPH_VERSION = 1


def call_graph(graph):
    """The scan's call graph and function spans, compact, for re-ranking
    against a diff without the database (`cull rerank --diff`). Every edge
    kind the diff walk takes (direct, pointer, virtual, address, table).

        files      [path, ...]
        functions  ["name\\tfile index or -1\\tstart line\\tend line", ...]
        calls      one string per function, "i j k": the indexes it calls

    One string per function keeps an indented SARIF near one line per
    function. null when the scan had no call graph."""
    if not graph:
        return None
    edges, spans = graph
    if not edges and not spans:
        return None
    files, file_ix, names, name_ix, rows = [], {}, [], {}, {}

    def fn(name, path=None, start=None, end=None):
        if name not in name_ix:
            name_ix[name] = len(names)
            names.append(name)
            rows[name] = [-1, 0, 0]
        if path is not None and rows[name][0] < 0:
            if path not in file_ix:
                file_ix[path] = len(files)
                files.append(path)
            rows[name] = [file_ix[path], int(start or 0), int(end or 0)]
        return name_ix[name]

    for path in sorted(spans or {}):
        for start, end, name in sorted(spans[path]):
            fn(name, path, start, end)
    calls: Dict[int, set] = {}
    for a, b in sorted(edges or ()):
        calls.setdefault(fn(a), set()).add(fn(b))
    return {"version": CALL_GRAPH_VERSION, "files": files,
            "functions": ["%s\t%d\t%d\t%d" % ((n,) + tuple(rows[n])) for n in names],
            "calls": [" ".join(str(j) for j in sorted(calls.get(i, ())))
                      for i in range(len(names))]}


def _provenance(meta):
    """The run's provenance, with its one `degraded` flag always present:
    a stage cut by the budget or dropped by its cap, or a fallback route."""
    prov = dict(meta.get("run_provenance") or {})
    bud = meta.get("budget") or {}
    prov["degraded"] = bool(prov.get("degraded") or bud.get("degraded")
                            or (analysis(meta) or {}).get("degraded"))
    return prov


def _functions(recs):
    from ..candidates import functions
    return functions(recs)


def analysis(meta):
    """Every analysis stage's fate and whether anything was dropped, with or
    without a budget: a stage that failed or was stopped is not in the result,
    and a reader must be told."""
    stages = meta.get("analysis_stages") or []
    if not stages:
        return None
    # a stage left out on request (`--without`) is a choice, not a degradation
    return {"stages": stages,
            "degraded": any(s["fate"] not in ("landed", "left-out") for s in stages)}


def _code_flow(path):
    """One evidence-record flow path as a SARIF codeFlow: source first, the
    deciding operand last."""
    locs = []
    for s in path["steps"]:
        region = {"startLine": int(s["line"] or 1)}
        if isinstance(s.get("column"), int) and s["column"] > 0:
            region["startColumn"] = s["column"]
        loc = {"physicalLocation": {"artifactLocation": {"uri": s["path"]}, "region": region}}
        if s.get("message"):
            loc["message"] = {"text": s["message"]}
        locs.append({"location": loc})
    return {"message": {"text": "%s reaches `%s` from %s"
                        % (path["reachability"], path["operand"], path["source"])},
            "threadFlows": [{"locations": locs}]}


def _bug_invocation(meta):
    inv = {"executionSuccessful": True, "commandLine": meta.get("command_line", "cull scan")}
    bud = meta.get("budget")
    if bud and bud.get("degraded"):
        # the run finished on time with less than a full analysis: say so
        # where a SARIF consumer looks for it, not only in properties
        cut = [s for s in bud["stages"] if s["fate"] != "landed"]
        text = "degraded result under a %.0fs budget: %s" % (
            bud["seconds"], ", ".join("%s %s %s" % (s["family"], s["stage"], s["fate"])
                                      for s in cut) or "nothing cut")
        if bud.get("fallback"):
            text += "; fallback: %s" % bud["fallback"]
        inv["toolExecutionNotifications"] = [{"level": "warning", "message": {"text": text}}]
        return inv
    ana = analysis(meta)
    if ana and ana["degraded"]:
        cut = [s for s in ana["stages"] if s["fate"] != "landed"]
        inv["toolExecutionNotifications"] = [{"level": "warning", "message": {
            "text": "degraded result: %s; the other stages landed"
                    % ", ".join("%s %s %s" % (s["family"], s["stage"], s["fate"]) for s in cut)}}]
    return inv


def check_bug_candidates(doc):
    """What the consumer's SARIF validator asks of each result, as a list of
    problems (empty means it passes): version 2.1.0, a tool driver name, and
    per result a message text, an artifact uri, an integer startLine and a
    logical location naming the function."""
    bad = []
    if not isinstance(doc, dict) or doc.get("version") != "2.1.0":
        bad.append("version")
        return bad
    for i, run in enumerate(doc.get("runs") or []):
        if not ((run.get("tool") or {}).get("driver") or {}).get("name"):
            bad.append("runs[%d].tool.driver.name" % i)
        for j, res in enumerate(run.get("results") or []):
            at = "runs[%d].results[%d]" % (i, j)
            if not (res.get("message") or {}).get("text"):
                bad.append(at + ".message.text")
            locs = res.get("locations") or []
            if not locs:
                bad.append(at + ".locations")
                continue
            phys = locs[0].get("physicalLocation") or {}
            if not (phys.get("artifactLocation") or {}).get("uri"):
                bad.append(at + ".artifactLocation.uri")
            line = (phys.get("region") or {}).get("startLine")
            if not isinstance(line, int) or isinstance(line, bool):
                bad.append(at + ".region.startLine")
            logical = locs[0].get("logicalLocations") or []
            if not any(l.get("name") for l in logical):
                bad.append(at + ".logicalLocations")
    if not doc.get("runs"):
        bad.append("runs")
    return bad


def render_cases(recs, meta, suppressed=0):
    """Layer 4's consolidated output: one case file per finding, worst first.

    Grouped by root cause and ranked, because a reader works through this in
    order and should meet the buffer with a problem before the 157 writes that
    share an allocator with it.
    """
    from ..consolidate import consolidate
    from .. import casefile

    groups, stats = consolidate(recs)
    out = []
    out.append("# cull case files")
    out.append("")
    out.append("%d finding(s) in %d group(s); %d duplicate(s) dropped."
               % (stats["records_in"], stats["groups"], stats["duplicates_dropped"]))
    out.append("")
    for i, g in enumerate(groups, 1):
        if g["size"] > 1:
            out.append("---")
            out.append("")
            out.append("# Group %d: %d writes sharing %s" % (i, g["size"], g["why"]))
            out.append("")
        for rec in g["records"]:
            out.append("---")
            out.append("")
            out.append(casefile.render(rec, rec.get("function_source"),
                                       meta.get("cwe", "CWE-787")))
    return "\n".join(out) + "\n"


#: How many candidate functions the digest lists when --top-functions does not say.
DIGEST_FUNCTIONS = 25


def render_digest(recs, meta, suppressed=0):
    """The list by function, for a reader that works through it in order (a
    person, or an agent handed it as a bug-candidate report): per function its
    rank, why it ranks there, its best sites and its source, once. The case
    files (`--format cases`) have the whole evidence per site."""
    from ..candidates import functions
    fns = functions(recs)
    n = (meta.get("top_functions") or {}).get("n") or DIGEST_FUNCTIONS
    by_fn = {}
    for r in recs:
        by_fn.setdefault((r.get("path") or "", r.get("function") or ""), []).append(r)
    out = ["# cull: candidate functions, best first", ""]
    changed = meta.get("diff_changed_functions")
    if changed is not None:
        out.append("Delta scan: the diff changes %d function(s): %s. Functions it changes, "
                   "and those it reaches, rank first; nothing is left out for being far "
                   "from it." % (len(changed), ", ".join("`%s`" % c for c in changed) or "none"))
    else:
        out.append("Full scan: no diff; ranked by the evidence and by whether attacker data "
                   "reaches each site.")
    out.append("")
    out.append("%d of %d candidate functions below. Each site's verdict is cull's: REPORT is "
               "a proof, anything else is a candidate whose tier says what the arithmetic "
               "could not establish." % (min(n, len(fns)), len(fns)))
    for f in fns[:n]:
        rs = sorted(by_fn.get((f["path"], f["function"] or ""), []),
                    key=lambda r: (-(1.0 if r.get("verdict") == REPORT else
                                     float(r.get("triage") or 0.0)), r.get("line") or 0))
        span = f.get("span") or {}
        out += ["", "## %d. `%s` in %s:%s-%s" % (f["rank"], f["function"] or "(file scope)",
                                                 f["path"], span.get("start_line"),
                                                 span.get("end_line")), ""]
        out.append("- score %s, tier `%s`; reachability %s; diff proximity %s; from %s"
                   % (f["score"], f.get("tier"), f.get("reachability") or "not shown",
                      f.get("diff_proximity") or "none", ", ".join(f.get("producers") or [])))
        best = rs[0] if rs else {}
        for why in (best.get("triage_reasons") or [])[:4]:
            out.append("  - %s" % why)
        out += ["", "| line | site | verdict | tier | why |", "|---|---|---|---|---|"]
        for r in rs[:3]:
            out.append("| %s | `%s` | %s | %s | %s |" % (
                r.get("line"), str(r.get("sink_expr") or r.get("operation") or "")
                .replace("|", "\\|").replace("\n", " ")[:80],
                r.get("verdict"), r.get("triage_tier_name"),
                str(r.get("why") or "").replace("|", "\\|").replace("\n", " ")[:300]))
        if len(rs) > 3:
            out.append("")
            out.append("%d more site(s) in this function." % (len(rs) - 3))
        src = next((r.get("function_source") for r in rs if r.get("function_source")), None)
        if src:
            out += ["", "```c", src.rstrip("\n"), "```"]
    return "\n".join(out) + "\n"


def _sarif_frontend(res, r):
    """A frontend's location for the record (`cull.frontend`): SARIF's own
    `address` object, and its properties."""
    fs = r.get("frontend_sarif")
    if not fs:
        return
    if fs.get("address"):
        res["locations"][0]["physicalLocation"]["address"] = fs["address"]
    res["properties"].update(fs.get("properties") or {})


RENDERERS = {"text": render_text, "json": render_json, "sarif": render_sarif,
             "sarif-bug-candidates": render_sarif_bug_candidates,
             "cases": render_cases, "digest": render_digest}
