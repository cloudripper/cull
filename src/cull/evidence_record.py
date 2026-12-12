"""The evidence record: the contract a consumer reads, versioned.

`rec["state"]` is layer 2's working state. It holds what `decide()` reads and
whatever the extractor found useful to keep, and it changes whenever the
arithmetic does. A consumer outside cull (a patch step, a script
that crafts an input) cannot build on that. This module projects every record
onto one fixed shape and names its version, so a field that moves is a
version bump a consumer can see, not a silent `None`.

The shape, for both families:

    schema            "cull.evidence"
    version           EVIDENCE_VERSION, semver: a new optional field is a
                      minor bump, a removed or retyped field a major one
    candidate_id      sha256(rule | path | line | function)[:16], the rule
                      being "cull/<family>" or another query set's rule id:
                      the same place under the same rule has the same id on
                      every rerun of the same source (since 1.6.0)
    family            "CWE-787", "CWE-125" (since 1.3.0), "CWE-416",
                      "CWE-415", "CWE-476" or "CWE-690", "CWE-190" or
                      "CWE-191" (since 1.5.0), or an alert's CWE
    verdict           REPORT, ESCALATE, UNDETERMINED, WITHHELD or DROP
    tier              the triage tier name, or null
    why               the evidence sentence, template text, never model
                      output (since 1.7.0)
    location          path, line, column, function, and the enclosing
                      function's span {start_line, end_line}
    reachability      "input", "entry-point", "harness" or null: the best
                      label any flow source gave this site. A ranking field,
                      never a filter
    reach_tier        "harness" (a path from an entry point through direct
                      calls), "indirect" (only through function-pointer,
                      virtual, address or table edges), "none-found", or
                      null when no entry point is in the database
                      (`cull.reach`; since 1.7.0). Ranks, never filters
    call_chain        [entry, ..., the sink's function], the shortest path
                      of that tier; null when none was found (since 1.7.0)
    sink_class        the crash a sanitizer reports, in AddressSanitizer's
                      words: heap-, stack- or global-buffer-overflow (a
                      write or read whose object's storage is known),
                      heap-use-after-free, double-free, segv (a null
                      dereference); an integer overflow that sizes an
                      allocation is heap-buffer-overflow; null when the
                      storage or the crash is not known (since 1.7.0)
    access            "read" or "write" for an out-of-bounds access, else
                      null (since 1.7.0)
    input_hints       [{value, encoding, hex, kind, why, tainted}]: constants
                      the functions on the call chain compare input against;
                      hex the exact bytes, value them as text or, when not
                      printable, libFuzzer-escaped (`cull.hints`); null when
                      the input-hints stage did not run (since 1.8.0)
    diff_proximity    {label, hops} under `--diff` (`cull.scoping`: in-diff,
                      changed-function, near-change, changed-file, null),
                      null without a diff. Since 1.1.0; a ranking field too
    flow_steps        [{reachability, operand, source, steps: [{path, line,
                      column, message}]}]: how the data gets from its source to
                      the operand that decides the write, at most four paths,
                      `input` first and shortest first. Empty when no path is
                      known. Since 1.2.0
    refusal           the refusal codes: what was not established
    guards            the dominating conditions: {text, holds}
    write             CWE-787 and CWE-125, else null (for a read it is the
                      access: the object read from and how far):
        operation, dest_object, storage, access ("write" or "read")
        capacity      {bytes, same_frame, runtime}: bytes is an int when the
                      capacity is constant, a linear form ("n + 1") when it is
                      not, null when it was not established
        extent        {bytes, upper}: the bytes written, and an upper bound
                      when only that is known
        offset        {start, min, max}: where the write starts in the object
        deciding_operands  [{role, expr}], role in index, length, source,
                      offset: the values that decide whether the write stays
                      in its object
    lifetime          CWE-416 / CWE-415 only, else null:
        freed_expr, free_line, free_text, use_kind, always, via,
        place (the place left dangling, `p->f`, `g`, `*p`; null for a
        use pairing), sites (for a dangling place named by a field or a
        global: {store, read, free: ["path:line", ...], totals: {kind:
        n}}, every other access of that field or global in non-test code,
        the free's file first, at most 24 per kind; an address taken
        counts as a store; null otherwise) (both since 1.9.0)
    null              CWE-476 / CWE-690 only, else null (since 1.5.0):
        var, kind ("literal" or "call"), source_line, source_text,
        callee, every (each reaching definition is a null literal),
        direct (this function dereferences it; false when a callee
        does),
        checked_elsewhere (this definition's value is tested against
        null somewhere, not on the way to the dereference),
        callee_calls, callee_tested (calls to the callee in the
        database, and how many test the result; null for a literal)
    integer           CWE-190 / CWE-191 only, else null (since 1.5.0):
        operator, type, signed, converted (into a narrower type than
        the arithmetic's), arith_signed, type_min, type_max, low, high
        (the bounds on the mathematical result), direction, certainty
        ("definite", "guarded", "possible"), origin ("input",
        "extreme", "random", "none"), feeds (what memory the result
        decides in its function: "allocation-size", "index",
        "pointer-offset", "copy-length"; null for none; since 1.6.0)
    alert             an alert from another query set (`--extra-queries`,
                      `cull.external`), else null: {stage, rule, name,
                      severity, precision, cwes}. Its `write` has every
                      value null: cull's arithmetic did not examine it.
                      Since 1.4.0

Every key is always present. A value the analysis did not establish is null,
never absent and never guessed: the same rule `extract.schema` applies to
layer 2's state.
"""
from typing import Any, Dict, List, Mapping, Optional, Sequence

EVIDENCE_SCHEMA = "cull.evidence"
EVIDENCE_VERSION = "1.9.0"

# best first; the same order the SARIF reader keeps (`flowsources.sarif`)
_REACH_ORDER = ("input", "entry-point", "harness")

_TOP = ("schema", "version", "candidate_id", "family", "verdict", "tier", "why", "location",
        "reachability", "reach_tier", "call_chain", "sink_class", "access", "input_hints",
        "refusal", "guards", "write", "lifetime", "null", "integer", "alert")
_LOCATION = ("path", "line", "column", "function", "function_span")
_WRITE = ("operation", "dest_object", "storage", "capacity", "extent", "offset",
          "deciding_operands")
_LIFETIME = ("freed_expr", "free_line", "free_text", "use_kind", "always", "via", "place",
             "sites")
_ALERT = ("stage", "rule", "name", "severity", "precision", "cwes")
_NULL = ("var", "kind", "source_line", "source_text", "callee", "every", "direct",
         "checked_elsewhere",
         "callee_calls", "callee_tested")
_INTEGER = ("operator", "type", "signed", "converted", "arith_signed", "type_min", "type_max",
            "low", "high", "direction", "certainty", "origin", "feeds")
#: family -> the part of the record that carries its evidence
_PART = {"CWE-416": "lifetime", "CWE-415": "lifetime", "CWE-476": "null", "CWE-690": "null",
         "CWE-190": "integer", "CWE-191": "integer"}
_PARTS = {"lifetime": _LIFETIME, "null": _NULL, "integer": _INTEGER}


def reachability(rec: Mapping[str, Any]) -> Optional[str]:
    """The best reachability label any flow source put on this record."""
    labels = [c.get("reachability") for c in ((rec.get("flow") or {}).get("candidates") or [])]
    for label in _REACH_ORDER:
        if label in labels:
            return label
    return None


def family(rec: Mapping[str, Any]) -> str:
    state = rec.get("state") or {}
    return state.get("cwe") or state.get("suspected_cwe") or rec.get("cwe") or "CWE-787"


def _guards(state: Mapping[str, Any]) -> List[Dict[str, Any]]:
    return [{"text": g.get("stmt"), "holds": g.get("holds_as")}
            for g in state.get("bounds_checks_on_path") or []]


def _write(model: Mapping[str, Any]) -> Dict[str, Any]:
    return {
        "operation": model.get("operation"),
        "access": model.get("access") or "write",
        "dest_object": model.get("dest_object"),
        "storage": model.get("storage"),
        "capacity": {
            "bytes": model.get("cap_bytes"),
            "same_frame": model.get("capacity_same_function"),
            "runtime": bool(model.get("capacity_runtime_computed")),
        },
        "extent": {"bytes": model.get("write_bytes"), "upper": model.get("write_bytes_upper")},
        "offset": {"start": model.get("start_off"), "min": model.get("start_off_min"),
                   "max": model.get("start_off_max")},
        "deciding_operands": [dict(o) for o in model.get("deciding_operands") or []],
    }


def _flow(path: Mapping[str, Any]) -> Dict[str, Any]:
    return {"reachability": path.get("reachability"), "operand": path.get("operand"),
            "source": path.get("source"),
            "steps": [{"path": s.get("uri"), "line": s.get("start_line"),
                       "column": s.get("start_column"), "message": s.get("message") or None}
                      for s in path.get("steps") or []]}


def _lifetime(model: Mapping[str, Any]) -> Dict[str, Any]:
    return {k: model.get(k) for k in _LIFETIME}


def rule_id(rec: Mapping[str, Any]) -> str:
    """cull's family as `cull/<family>`, or another query set's rule id."""
    ext = rec.get("external")
    if ext and ext.get("rule"):
        return str(ext["rule"])
    return "cull/%s" % family(rec)


def candidate_id(rec: Mapping[str, Any]) -> str:
    """A place under a rule, stable across reruns on the same source (`cull.provenance`)."""
    import hashlib
    key = "|".join(str(x) for x in (rule_id(rec), rec.get("path") or "", rec.get("line") or 0,
                                    rec.get("function") or ""))
    return hashlib.sha256(key.encode("utf-8")).hexdigest()[:16]


_STORAGE_CLASS = {"heap block": "heap-buffer-overflow", "heap": "heap-buffer-overflow",
                  "stack array": "stack-buffer-overflow", "stack": "stack-buffer-overflow",
                  "global array": "global-buffer-overflow", "global": "global-buffer-overflow"}
_CWE_CLASS = {"CWE-416": "heap-use-after-free", "CWE-415": "double-free", "CWE-476": "segv",
              "CWE-690": "segv", "CWE-122": "heap-buffer-overflow",
              "CWE-121": "stack-buffer-overflow"}


def sink_class(rec: Mapping[str, Any], fam: str, model: Mapping[str, Any]) -> Optional[str]:
    """The crash AddressSanitizer reports for this sink, or None when not known."""
    if rec.get("external"):
        cwes = ["CWE-%s" % c for c in (rec["external"].get("cwes") or [])]
        return next((_CWE_CLASS[c] for c in cwes if c in _CWE_CLASS), None)
    if fam in ("CWE-787", "CWE-125"):
        return _STORAGE_CLASS.get(model.get("storage"))
    if fam in ("CWE-190", "CWE-191"):
        return "heap-buffer-overflow" if "allocation-size" in (model.get("feeds") or []) else None
    return _CWE_CLASS.get(fam)


def access(rec: Mapping[str, Any], fam: str) -> Optional[str]:
    if rec.get("external"):
        return None
    return {"CWE-787": "write", "CWE-125": "read"}.get(fam)


def build(rec: Mapping[str, Any]) -> Dict[str, Any]:
    """The evidence record for one scan record."""
    state = rec.get("state") or {}
    model = (state.get("extraction") or {}).get("model") or {}
    fam = family(rec)
    # an alert's family is its rule's CWE; its evidence is the empty write
    part = "write" if rec.get("external") else _PART.get(fam, "write")
    refusal = rec.get("refusal")
    if refusal is None:
        refusal = [r.get("code") for r in (state.get("extraction") or {}).get("refusal") or []]
    return {
        "schema": EVIDENCE_SCHEMA,
        "version": EVIDENCE_VERSION,
        "candidate_id": candidate_id(rec),
        "family": fam,
        "verdict": rec.get("verdict") or "UNDETERMINED",
        "tier": rec.get("triage_tier_name"),
        "why": rec.get("why") or None,
        "location": {
            "path": rec.get("path"),
            "line": rec.get("line"),
            "column": rec.get("col"),
            "function": rec.get("function"),
            "function_span": {"start_line": rec.get("function_line"),
                              "end_line": rec.get("function_end_line")},
        },
        "reachability": reachability(rec),
        "reach_tier": rec.get("reach_tier"),
        "call_chain": list(rec["call_chain"]) if rec.get("call_chain") else None,
        "sink_class": sink_class(rec, fam, model),
        "access": access(rec, fam),
        "input_hints": [dict(h) for h in rec["input_hints"]]
        if isinstance(rec.get("input_hints"), list) else None,
        "diff_proximity": dict(rec["diff_proximity"]) if rec.get("diff_proximity") else None,
        "flow_steps": [_flow(p) for p in rec.get("flow_steps") or []],
        "refusal": [c for c in refusal if c],
        "guards": _guards(state),
        "write": _write(model) if part == "write" else None,
        "lifetime": _lifetime(model) if part == "lifetime" else None,
        "null": {k: model.get(k) for k in _NULL} if part == "null" else None,
        "integer": {k: model.get(k) for k in _INTEGER} if part == "integer" else None,
        "alert": _alert(rec.get("external")) if rec.get("external") else None,
    }


def _alert(ex: Mapping[str, Any]) -> Dict[str, Any]:
    out = {k: ex.get(k) for k in _ALERT}
    out["cwes"] = ["CWE-%s" % c for c in ex.get("cwes") or []]
    return out


def validate(obj: Any) -> Sequence[str]:
    """Paths that are missing or of the wrong kind; empty means the record
    keeps the contract. Never raises."""
    if not isinstance(obj, Mapping):
        return ["<root>"]
    bad = [k for k in _TOP if k not in obj]
    if obj.get("schema") != EVIDENCE_SCHEMA:
        bad.append("schema")
    if not str(obj.get("version") or "").startswith(EVIDENCE_VERSION.split(".")[0] + "."):
        bad.append("version")
    loc = obj.get("location")
    if not isinstance(loc, Mapping):
        bad.append("location")
    else:
        bad += ["location.%s" % k for k in _LOCATION if k not in loc]
        if not isinstance(loc.get("line"), int):
            bad.append("location.line")
        span = loc.get("function_span")
        if not isinstance(span, Mapping) or "start_line" not in span or "end_line" not in span:
            bad.append("location.function_span")
    if not isinstance(obj.get("refusal"), list):
        bad.append("refusal")
    if not isinstance(obj.get("guards"), list):
        bad.append("guards")
    part = "write" if obj.get("alert") is not None else _PART.get(obj.get("family"), "write")
    keys = _WRITE if part == "write" else _PARTS[part]
    body = obj.get(part)
    if not isinstance(body, Mapping):
        bad.append(part)
    else:
        bad += ["%s.%s" % (part, k) for k in keys if k not in body]
        if part == "write" and not isinstance(body.get("deciding_operands"), list):
            bad.append("write.deciding_operands")
    for other in ("write", "lifetime", "null", "integer"):
        if other != part and obj.get(other) is not None:
            bad.append(other)
    al = obj.get("alert")
    if al is not None:
        if not isinstance(al, Mapping):
            bad.append("alert")
        else:
            bad += ["alert.%s" % k for k in _ALERT if k not in al]
    return sorted(set(bad), key=bad.index)
