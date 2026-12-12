"""Stages 2 and 3: the adapter, and the arithmetic decision.

Stage 2 hands each analysis unit's function text to `extract_c.extract()` and
staples the provenance discovery found (file, line, column, function name) onto
the state that comes back.

Stage 3 applies `cull.extract.decision.decide()` -- the one copy
of the procedure -- to
`state["extraction"]["model"]`.  It answers 1 (a byte provably lands outside the
object), 0 (every byte provably lands inside it) or None (this state does not
settle it, escalate).  There is no case id, no answer key and no label anywhere
in this path.

One state per function
----------------------
`extract()` emits exactly one state per function and chooses the sink itself, by
rank: a write that provably escapes outranks one that is
merely unprovable, which outranks one that provably fits.  So a function with
four candidate writes is analysed once and reported against its riskiest write.
The other candidates are carried on the finding as `other_candidates` with their
own line and column, and the extractor's own notes name the writes it could not
characterise.  Forcing a separate analysis per candidate would need `extract()`
to accept a designated sink, which would change its behaviour on the 707-case
corpus; it does not, and this does not ask it to.
"""
import re

from . import refusal as R
from .extract_c import FuncExtractor, extract, extract_allocations, one_line
from .decision import decide
from .schema import schema_for

ROUTE_ARITH = "arith"
ROUTE_JEV = "jev"
ROUTE_NONE = "none"

REPORT = "REPORT"
ESCALATE = "ESCALATE"
DROP = "DROP"
UNDETERMINED = "UNDETERMINED"


def _norm(s):
    return re.sub(r"\s+", "", one_line(s or ""))


def match_candidate(sink_expr, candidates):
    """Which discovered candidate is the sink `extract()` selected.

    Exact text first, then containment either way (a write loop is quoted as its
    `for` header plus the store), then the longest common prefix of the two
    normalised strings.  Returns (candidate, how) and never fails: an unmatched
    sink falls back to the first candidate, flagged, so the finding still has a
    position and the reader is told it is approximate.
    """
    if not candidates:
        return None, "none"
    want = _norm(sink_expr)
    if not want:
        return candidates[0], "fallback"
    for c in candidates:
        if _norm(c["expr"]) == want:
            return c, "exact"
    for c in candidates:
        got = _norm(c["expr"])
        if got and (got in want or want in got):
            return c, "contained"
    best, score = None, 0
    for c in candidates:
        got = _norm(c["expr"])
        n = 0
        for a, b in zip(got, want):
            if a != b:
                break
            n += 1
        if n > score:
            best, score = c, n
    if best is not None and score >= 8:
        return best, "prefix"
    return candidates[0], "fallback"


def analyze_unit_candidates(unit, cwe="CWE-787"):
    """One record per candidate layer 1 reached, instead of one per function.

    `analyze_unit()` analyses a function and lets `extract()` pick the riskiest
    write in it. That is the right behaviour when nothing else knows anything: it
    is a scan, and the worst write is the one to report. It is the WRONG
    behaviour once a flow source has said which writes are reachable from an
    untrusted source, because then a function with four writes has one that
    matters and three that do not, and reporting the extractor's favourite
    answers a question nobody asked.

    So when a unit carries layer 1's candidates, each one is extracted on its own
    terms: its sink designated, and the capacity layer 1 resolved for THAT
    destination supplied to it. Candidates that land on the same write are one
    record carrying every path that reached it, because two paths to one write is
    one finding with two paths, not two findings.
    """
    flow = unit.get("flow")
    if not flow or not flow.get("candidates"):
        return analyze_every_write(unit, cwe)

    first_line = unit["function_line"]
    by_sink = {}
    for cand in flow["candidates"]:
        # The flow source speaks in file lines and `extract()` sees only the
        # function's own text, so every designated position is rebased here. A
        # candidate outside the function is layer 1 and layer 2 disagreeing about
        # where the function is, and is reported rather than clamped.
        rel = cand["line"] - first_line + 1
        by_sink.setdefault(rel, []).append(cand)

    out = []
    for rel in sorted(by_sink):
        group = by_sink[rel]
        rec = analyze_unit(unit, cwe,
                           designated={"line": rel, "expr": group[0].get("expr")},
                           supplied=_supplied_from(group))
        rec["flow"] = {"source": flow.get("source"),
                       "provenance": flow.get("provenance"),
                       "candidates": group}
        rec["candidate_ids"] = [c.get("candidate_id") for c in group]
        out.append(rec)
    return out


def analyze_every_write(unit, cwe="CWE-787"):
    """One record per write the walker found, when no flow source named any.

    This path once returned ONE record per function and let `extract()`
    pick the write it judged riskiest. That cost: on 63 real CVE fix pairs the write cull described was the write the fix
    touched **11.1% of the time**, and for 30 of the 63 pairs layer 2 emitted a
    byte-identical state for the vulnerable and the fixed function -- the same
    object under two labels, which no judge and no threshold can separate.

    The walker already finds every write (`discover.candidates_in_function`), and
    `extract()` takes a `designated` sink, so this path analyses each write the
    walker finds, as the `codeql`, `sarif` and `all` routes do.

    What it costs, measured on the real corpus: 7.3 writes per function, so a
    tree-sitter scan produces about seven times the records and, at
    `--layer3-scope all`, about seven times the layer 3 requests. That is the
    price of asking about the write that is actually vulnerable instead of the
    one that looked worst.

    A function with fewer than two writes is analysed exactly as before, so every
    committed Juliet figure is untouched: a single-write function has nothing to
    choose between, and designating its only write would change the code path
    that 707 measured states came through for no gain.
    """
    allocs = analyze_allocations(unit, cwe)
    writes = list((unit.get("candidates") or [])[:unit.get("n_writes") or 0])
    if unit.get("summaries"):
        # The walker's candidate list was built in pass one, before any summary
        # existed, so a call to a summarized callee is not in it. Enumerate those
        # here, or every function with two or more writes -- every CVE function
        # -- never sees its `ReadFromRFBServer(...)` calls as writes at all.
        # Measured on LibVNC: 266 such sites repo-wide and 0 inside the corpus
        # functions until this was added.
        try:
            fe = FuncExtractor(unit["source"], cwe, unit["is_test_file"],
                               summaries=unit["summaries"], facts=unit.get("facts"))
            fe.extract()
            for w in fe.candidate_writes():
                if w.get("flavour") != "summary":
                    continue
                writes.append({"kind": "call to %s" % w["fname"], "callee": w["fname"],
                               "line": unit["function_line"] + w["node"].start_point[0],
                               "col": w["node"].start_point[1] + 1,
                               "end_line": unit["function_line"] + w["node"].end_point[0],
                               "expr": w["stmt"], "in_loop": False, "via_summary": True})
        except Exception:
            pass
        unit = dict(unit, candidates=list(unit.get("candidates") or [])
                    + [w for w in writes if w.get("via_summary")])
    if len(writes) < 2:
        # Also the `n_writes == 0` case, where `discover.scan_file` put
        # ALLOCATIONS in `candidates` because it found no writes. Designating one
        # of those would pin the extractor to a statement that is not a write.
        return [analyze_unit(unit, cwe)] + allocs
    first = unit["function_line"]
    out = []
    for w in writes:
        # `extract()` sees the function's own text; the walker speaks in file
        # lines. Same rebasing as the flow-source branch above.
        rec = analyze_unit(unit, cwe,
                           designated={"line": w["line"] - first + 1,
                                       "expr": w.get("expr")})
        rec["designated"] = True
        out.append(rec)
    return out + allocs


def analyze_allocations(unit, cwe="CWE-787"):
    """One record per allocation in this function, beside the write records.

    Measured: **33 of 63 real CWE-787 fixes (52.4%) change an
    allocation call or a size variable, not a write**, and for 21 of 63 cull
    identifies no write to attach the fix to. The overflowing write is often in
    another function, or inside a library call cull never sees, so a pipeline
    that only models writes cannot describe half of this class.

    These records never replace a write record and never change which write a
    function reports. They are additional findings about a different KIND of
    statement, and they carry a verdict of None: nothing here proves a later
    write overflows the buffer, and claiming otherwise would be the guess layer 2
    exists to refuse. What they carry is the evidence -- the size expression, the
    arithmetic that can carry it out of range, and whether any dominating check
    constrains it.
    """
    out = []
    for state in extract_allocations(unit["source"], cwe, unit["is_test_file"]):
        model = (state.get("extraction") or {}).get("model") or {}
        cand, how = match_candidate((state.get("sink") or {}).get("expr"),
                                    unit["candidates"])
        rec = {
            "path": unit["path"],
            "function": unit["function"],
            "function_line": unit["function_line"],
            "line": cand["line"] if cand else unit["function_line"],
            "col": cand["col"] if cand else 1,
            "sink_expr": (state.get("sink") or {}).get("expr"),
            "operation": "allocation",
            "mechanism": "allocation size",
            "position_match": how,
            "is_test_file": unit["is_test_file"],
            "parse_error": unit["parse_error"],
            "arith_verdict": None,
            "route": ROUTE_JEV,
            "probability": None,
            "verdict": None,
            "why": None,
            "state": state,
            "function_source": unit.get("source"),
            "capacity_source": None,
            "refusal": R.codes_of(state),
            "schema_valid": True,
            "schema_errors": [],
            "other_candidates": [],
            "kind": "allocation",
        }
        rec["why"] = why(rec)
        out.append(rec)
    return out


def _supplied_from(group):
    """The evidence layer 1 can hand layer 2 for one write, or None.

    A capacity is passed on only when every candidate that reached this write
    agrees on exactly one allocation. Two candidates naming two different
    allocations is the ambiguity `SarifFlowSource` already refuses to resolve,
    and resolving it here by taking the first would put the guess back.
    """
    allocs = []
    for cand in group:
        for alloc in (cand.get("allocations") or []):
            if alloc not in allocs:
                allocs.append(alloc)
    if len(allocs) != 1:
        return None
    alloc = dict(allocs[0])
    # `.get("rule_id", "")` is not enough: a tree-sitter candidate carries the key
    # with a null value, so the default never applies and the split raised.
    rule_id = group[0].get("rule_id") or ""
    alloc["origin"] = rule_id.split("/")[0] or "flow source"
    return {"capacity": alloc}


def analyze_unit(unit, cwe="CWE-787", designated=None, supplied=None):
    """Stage 2 + stage 3 for one function.  Never raises: `extract()` never does,
    and everything after it reads plain dicts."""
    state = extract(unit["source"], cwe, unit["is_test_file"], designated, supplied,
                    summaries=unit.get("summaries"), facts=unit.get("facts"))

    # The layer boundary, enforced rather than described. A state that is well formed and incomplete is the normal output
    # of layer 2 and goes on to layer 3 with its refusal codes; a state that is
    # not well formed goes nowhere, because asking a model about a state with no
    # sink and no model block spends a request to learn nothing. On Juliet this
    # fires on zero of 707 states; on real code it is the functions where no write
    # of a recognised form was found at all.
    schema = schema_for(cwe)
    schema_errors = list(schema.validate(state)) if schema else []
    if schema_errors:
        ex = state.setdefault("extraction", {})
        ex.setdefault("refusal", []).append(
            R.reason(R.SCHEMA_INVALID, schema_errors[0],
                     "not well formed against %s %s: %s"
                     % (cwe, getattr(schema, "version", "?"),
                        ", ".join(schema_errors[:4]))))
        ex["sufficient"] = False

    sink = state.get("sink") or {}
    model = (state.get("extraction") or {}).get("model") or {}
    cand, how = match_candidate(sink.get("expr"), unit["candidates"])
    verdict = decide(model)

    rec = {
        "path": unit["path"],
        "function": unit["function"],
        "function_line": unit["function_line"],
        "line": cand["line"] if cand else unit["function_line"],
        "col": cand["col"] if cand else 1,
        "sink_expr": sink.get("expr") or (cand["expr"] if cand else None),
        "operation": sink.get("operation") or (cand["kind"] if cand else None),
        "mechanism": mechanism_of(state, cand),
        "position_match": how,
        "is_test_file": unit["is_test_file"],
        "parse_error": unit["parse_error"],
        "arith_verdict": verdict,
        "route": ROUTE_ARITH if verdict is not None else ROUTE_JEV,
        "probability": None,
        "verdict": None,
        "why": None,
        "state": state,
        # The enclosing function's text, carried on the finding rather than
        # looked up later. The case file includes it, and a case file must be
        # actionable WITHOUT opening the source; a renderer that has to go back
        # to disk for it cannot honour that when the scan and the reading happen
        # on different machines.
        "function_source": unit.get("source"),
        "capacity_source": ((state.get("extraction") or {}).get("model") or {})
                           .get("capacity_source"),
        "refusal": R.codes_of(state),
        "schema_valid": not schema_errors,
        "schema_errors": schema_errors,
        "other_candidates": [c for c in unit["candidates"] if c is not cand],
    }
    if verdict == 1:
        rec["verdict"] = REPORT
    elif verdict == 0:
        rec["verdict"] = DROP
    rec["why"] = why(rec)
    return rec


def mechanism_of(state, cand):
    """A production mechanism label: what kind of write this is, from the state.

    The eval's mechanism taxonomy (`index_write`, `off_by_one`,
    `int_overflow_alloc`, `element_size_confusion`) is derived from Juliet ground
    truth and cannot be computed on unlabelled code.  What CAN be computed is the
    shape of the write, which is what this reports.
    """
    model = (state.get("extraction") or {}).get("model") or {}
    op = model.get("operation") or (state.get("sink") or {}).get("operation")
    if not op and cand:
        op = cand["kind"]
    return op or "unknown write"


# --------------------------------------------------------------- explanations

def _bytes(v):
    """A byte count as English: a number when the model resolved one, the
    symbolic expression verbatim when it did not."""
    if v is None or isinstance(v, bool):
        return None
    if isinstance(v, int):
        return "%d byte%s" % (v, "" if v == 1 else "s")
    return "%s bytes" % v


def _obj(v):
    if v is None or isinstance(v, bool):
        return None
    if isinstance(v, int):
        return "a %d-byte object" % v
    return "an object of %s bytes" % v


def why(rec):
    """One short sentence of evidence: capacity, write length, offset, guards."""
    state = rec["state"]
    ex = state.get("extraction") or {}
    model = ex.get("model") or {}
    cap, off, wl = model.get("cap_bytes"), model.get("start_off"), model.get("write_bytes")
    guards = state.get("bounds_checks_on_path") or []
    bits = []
    read = model.get("access") == "read"
    noun, verb, prep = ("read", "reads", "from") if read else ("write", "writes", "into")

    if model.get("relation") == "write_bytes > cap_bytes":
        bits.append("the write is the size of the whole aggregate but targets one "
                    "member of it, so it is larger than its destination")
    elif wl is not None and cap is not None:
        piece = "%s %s" % (verb, _bytes(wl))
        if off not in (None, 0):
            piece += " starting at offset %s" % off
        piece += " %s %s" % (prep, _obj(cap))
        bits.append(piece)
    elif ex.get("missing"):
        bits.append("no comparison is possible: missing %s" % ", ".join(ex["missing"][:2]))

    if isinstance(off, int) and off < 0 and cap is not None:
        # with no object in view the offset is the pointer's, not the object's
        bits.append("the %s begins %d bytes before the object" % (noun, -off))
    if model.get("capacity_runtime_computed"):
        bits.append("the destination size is computed at run time and this function "
                    "does not bound it, so capacity and length are not comparable here")
    cmps = [g for g in guards
            if g.get("dominates_sink") and g.get("kind") == "comparison"]
    nulls = [g for g in guards
             if g.get("dominates_sink") and g.get("kind") == "null_check"]
    if cmps:
        bits.append("guarded by %s" % one_line(cmps[0].get("stmt") or "")[:90])
    elif nulls:
        bits.append("the only check that dominates the %s is a NULL check, which " % noun +
                    "bounds nothing")
    elif rec["arith_verdict"] == 1:
        bits.append("no bounds check on the path constrains it")

    if not bits:
        bits.append(one_line(ex.get("notes") or "no usable evidence")[:140])
    return "; ".join(bits)
