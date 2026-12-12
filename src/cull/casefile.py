"""The case file: what layer 5 consumes, whether layer 5 is a person or a model.

The contract is the unusual one:

> **Both consume the same case file.** That is the contract: there is no separate
> human format and no separate model format, so whatever is good enough for a
> person to act on is what the model gets, and a change that helps one cannot
> quietly starve the other.

So a case file is one document, in Markdown, and both readers get that document.
Not a JSON payload with a rendered view beside it: two artifacts drift, and the
drift always runs the same way, with the human view accumulating the context that
makes a case understandable while the model keeps being handed the fields.

What it must carry, from the same section:

> the evidence object, the per-question probabilities, the composed verdict or
> its withholding, the provenance, and the raw source of the enclosing function.

The last one is the point: a case file must be **actionable without opening
the source**, so the source comes with it. A case
file that says "writes 64 bytes into a 16-byte object at line 412" and leaves the
reader to go and find line 412 has not done its job, and neither has one that
hands a model a line number it cannot resolve.

Two rules the format follows, both of which cost words and are worth them:

**Every claim names where it came from.** A capacity says whether this function
established it or another frame did, and which. A probability says which question
produced it and what that question asked. A verdict says which band decided it,
or that no band was applied and why.

**Absence is written down.** A refused case says what is missing and gives the
machine-readable code for it. A withheld verdict says what would have to be
measured. A model asked to reason about evidence cannot tell the difference
between a field that is absent and a field that is empty unless the document
does, and neither can a person.
"""
from __future__ import annotations

import json
from typing import Mapping

from .extract import refusal as R
from .judge import WITHHELD
from .judge.schemas import build_questions

#: What each per-question probability was an answer to. Rendered beside the
#: number, because a bare `bounded_by_construction: 0.03` is not something a
#: reader can check and is not something a model can reason about either.
_QUESTION_TEXT_CACHE: dict = {}


def _questions(cwe):
    if cwe not in _QUESTION_TEXT_CACHE:
        try:
            _QUESTION_TEXT_CACHE[cwe] = build_questions(cwe)
        except ValueError:
            _QUESTION_TEXT_CACHE[cwe] = {}
    return _QUESTION_TEXT_CACHE[cwe]


def _fmt(value):
    if value is None:
        return "not established"
    if isinstance(value, bool):
        return "yes" if value else "no"
    return str(value)


def _bytes(value):
    if value is None:
        return "not established"
    if isinstance(value, int):
        return "%d byte%s" % (value, "" if value == 1 else "s")
    return "%s bytes" % value


def _allocation(rec):
    for cand in ((rec.get("flow") or {}).get("candidates") or []):
        if cand.get("allocation"):
            return cand["allocation"]
    return None


def _reachability(rec):
    for cand in ((rec.get("flow") or {}).get("candidates") or []):
        if cand.get("reachability"):
            return cand["reachability"]
    return None


def is_lifetime(rec):
    """A record of the lifetime family (use after free, double free)."""
    return rec.get("layer2") == "codeql-lifetime" or \
        ((rec.get("state") or {}).get("cwe") in ("CWE-416", "CWE-415"))


def family_of(rec):
    """`null`, `integer`, `lifetime`, or `access` (a write or a read)."""
    return {"codeql-null": "null", "codeql-integer": "integer"}.get(
        rec.get("layer2"), "lifetime" if is_lifetime(rec) else "access")


def is_alert(rec):
    """A record from another query set (`cull.external`): an alert, not an
    access cull's arithmetic examined."""
    return rec.get("layer2") == "codeql-external"


def _verdict_block(rec, out):
    verdict = rec.get("verdict")
    out.append("## Verdict: %s" % (verdict or "none"))
    out.append("")
    if is_lifetime(rec):
        if rec.get("arith_verdict") == 1:
            out.append("Settled by dominance, not by judgment: the free is on every path to "
                       "this use, on every path through the callee that frees, and the value "
                       "here is the freed value. There is no probability here and no "
                       "threshold was applied.")
        else:
            out.append("**Not settled.** Tier `%s`: %s" % (rec.get("triage_tier_name"),
                                                             _fmt(rec.get("why"))))
            out.append("")
            out.append("Layer 3 asks no questions of this family; the tier and the source "
                       "below are what a reader (or layer 5) decides from.")
        out.append("")
        _triage_block(rec, out)
        _escalation_block(rec, out)
        return
    if family_of(rec) in ("null", "integer"):
        if rec.get("arith_verdict") == 1:
            out.append("Settled, not judged: %s. There is no probability here and no threshold "
                       "was applied." % ("every definition of the pointer that reaches this "
                                         "dereference sets it to null, and no non-null check is "
                                         "on the way" if family_of(rec) == "null" else
                                         "the range analysis places every value this result "
                                         "can take outside its type, and no condition on its "
                                         "operands decides whether it runs"))
        else:
            out.append("**Not settled.** Tier `%s`: %s" % (rec.get("triage_tier_name"),
                                                             _fmt(rec.get("why"))))
            out.append("")
            out.append("Layer 3 asks no questions of this family; the tier and the source "
                       "below are what a reader (or layer 5) decides from.")
        out.append("")
        _triage_block(rec, out)
        _escalation_block(rec, out)
        return
    if rec.get("route") == "arith":
        out.append("Settled by the arithmetic, not by judgment. %s"
                   % ("A byte provably lands outside the destination object."
                      if rec.get("arith_verdict") == 1
                      else "Every byte provably lands inside the destination object."))
        out.append("")
        out.append("There is no probability here and no threshold was applied. This is a "
                   "proof over byte counts, so no calibration governs it and none can "
                   "invalidate it.")
    elif verdict == WITHHELD:
        out.append("**No verdict.** A probability was computed and the band that would "
                   "turn it into a verdict was not fitted to evidence like this, so cull "
                   "declines to apply one.")
        out.append("")
        out.append("- composed probability: %s" % _fmt(rec.get("composed_p")))
        out.append("- why no band applies: %s" % _fmt(rec.get("calibration_note")))
        out.append("")
        out.append("A band fitted to other evidence is "
                   "a claim about a distribution nobody has observed. Read the "
                   "per-question answers below and decide yourself.")
    elif rec.get("probability") is not None:
        band = rec.get("bands") or {}
        out.append("- composed probability: %.4f" % rec["probability"])
        if rec.get("floored_from") is not None:
            out.append("- floored from %.4f, because the arithmetic refused this case and "
                       "a refusal is never dropped" % rec["floored_from"])
        if band:
            out.append("- band applied: REPORT at %s, DROP below %s%s"
                       % (band.get("report_at"), band.get("drop_below"),
                          " (fitted for this write shape)" if band.get("per_shape")
                          else " (global)"))
        out.append("- calibration: %s" % _fmt(rec.get("calibration_note")))
    else:
        out.append("Not decided. %s" % _fmt(rec.get("layer3_skipped") or rec.get("jev_error")
                                            or "no judgment was made"))
    out.append("")
    _triage_block(rec, out)
    _escalation_block(rec, out)


def _escalation_block(rec, out):
    """What layer 5 said about THIS document, when it was sent one."""
    e = rec.get("escalation")
    if not e:
        return
    out.append("## Escalation: %s" % (e.get("determination") or "not sent"))
    out.append("")
    if e.get("not_sent"):
        out.append("Not sent to layer 5: %s." % e["not_sent"])
        out.append("")
        return
    a = e.get("answers") or {}
    out.append("- backend: %s (%s)" % (_fmt(e.get("backend")), _fmt(e.get("model"))))
    out.append("- P(%s): %s"
               % (_labels(rec)[2], _fmt((a.get("out_of_bounds") or {}).get("probability"))))
    out.append("- P(the case file settles it either way): %s"
               % _fmt((a.get("settled") or {}).get("probability")))
    b = e.get("bands") or {}
    out.append("- read as `%s` under PROVISIONAL bands (%s at %s, %s below %s, "
               "only when settled at %s); no measurement backs them yet"
               % (e.get("determination"), _labels(rec)[0], b.get("out_of_bounds_at"),
                  _labels(rec)[1], b.get("in_bounds_below"), b.get("settled_at")))
    if e.get("error"):
        out.append("- layer 5 failed: %s" % e["error"])
    out.append("")


def _labels(rec):
    """The family's words for the two determinations and the first question."""
    from .escalate import family_labels
    return family_labels("CWE-416" if is_lifetime(rec) else "CWE-787")


def _triage_block(rec, out):
    """Where this write sits in the list, when a verdict could not place it.

    The verdict above answers "is this out of bounds", and on real code that
    question is mostly unanswerable from the evidence.
    The triage score answers a different one, "is this worth looking at first",
    from the parts of the evidence that do vary; it is measured to rank about
    twice as well as chance at the head of the list.
    """
    t = rec.get("triage")
    if not isinstance(t, (int, float)):
        return
    out.append("## Triage: %s%s" % (
        ("rank %d" % rec["triage_rank"]) if rec.get("triage_rank") else "unranked",
        ", in the tier to read first" if rec.get("triage_tier") else ""))
    out.append("")
    if rec.get("triage_source") == "evidence":
        out.append("- triage score: %.4f, from the evidence: tier `%s`"
                   % (t, rec.get("triage_tier_name")))
        for why in rec.get("triage_reasons") or []:
            out.append("  - %s" % why)
        if family_of(rec) in ("null", "integer"):
            out.append("- what it is: a deterministic order over this scan's candidates by "
                       "what the evidence established and whether attacker data reaches them "
                       "(`cull.extract.%s_evidence`); every score reads back into the "
                       "sentences above" % family_of(rec))
            out.append("- what it is not: a probability that this %s"
                       % ("pointer is null here" if family_of(rec) == "null"
                          else "arithmetic leaves its type"))
        elif is_alert(rec):
            out.append("- what it is: a deterministic order from the rule's own "
                       "security-severity and precision and whether a declared entry point "
                       "reaches the function (`cull.triage_evidence`)")
            out.append("- what it is not: a check by cull; its arithmetic did not examine "
                       "this line")
        elif is_lifetime(rec):
            out.append("- what it is: a deterministic order over this scan's (use, free) pairs "
                       "by how the free reaches the use and whether attacker data reaches it "
                       "(`cull.extract.lifetime_evidence`); every score reads back into the "
                       "sentences above")
            out.append("- what it is not: a probability that this use touches freed memory")
        else:
            out.append("- what it is: a deterministic order over this scan's writes by what the "
                       "arithmetic could not establish and whether attacker data reaches the "
                       "write (`cull.triage_evidence`); every score reads back into the "
                       "sentences above")
            out.append("- what it is not: a probability that this write is out of bounds")
        out.append("")
        return
    out.append("- triage score: %.4f, the product of `attacker_influences_write`, "
               "`write_reachable` and `extent_constrained_by_check`" % t)
    out.append("- what it is: an ORDER over this scan's judged writes, measured to put "
               "the writes CVE fixes touched about twice as far up the list as chance")
    out.append("- what it is not: a probability that this write is out of bounds; no "
               "band turns it into a verdict and none should")
    out.append("")


def render(rec, source=None, cwe="CWE-787"):
    """One case file, as Markdown. `source` is the enclosing function's text."""
    out = []
    where = "%s:%s" % (rec.get("path"), rec.get("line"))
    out.append("# %s in %s()" % (rec.get("mechanism") or "write", rec.get("function") or "?"))
    out.append("")
    out.append("%s, column %s. %s." % (where, rec.get("col") or rec.get("column"),
                                       rec.get("operation") or "write"))
    out.append("")
    if rec.get("frontend_note"):
        out.append(rec["frontend_note"])
        out.append("")
    _verdict_block(rec, out)

    if is_alert(rec):
        _alert(rec, out)
        _guards_and_flow(rec, rec.get("state") or {}, out, cwe)
        _function(rec, source, out)
        return "\n".join(out) + "\n"
    if family_of(rec) in ("null", "integer"):
        model = ((rec.get("state") or {}).get("extraction") or {}).get("model") or {}
        out += ["## %s" % ("The dereference" if family_of(rec) == "null" else "The site"), "",
                "```c", rec.get("sink_expr") or "", "```", "", _fmt(rec.get("why")), ""]
        (_null_part if family_of(rec) == "null" else _integer_part)(model, out)
        _guards_and_flow(rec, rec.get("state") or {}, out, cwe)
        _function(rec, source, out)
        return "\n".join(out) + "\n"

    out.append("## The use" if is_lifetime(rec) else "## The write")
    out.append("")
    out.append("```c")
    out.append(rec.get("sink_expr") or "(the sink expression was not located)")
    out.append("```")
    out.append("")
    out.append(_fmt(rec.get("why")))
    out.append("")

    state = rec.get("state") or {}
    model = (state.get("extraction") or {}).get("model") or {}
    if is_lifetime(rec):
        _free_and_use(rec, model, out)
    else:
        _arithmetic(rec, model, out)

    codes = R.codes_of(state)
    if codes:
        out.append("### Why it was not settled")
        out.append("")
        for code in codes:
            out.append("- `%s` — %s" % (code, R.DESCRIPTIONS.get(code, "")))
        out.append("")

    _guards_and_flow(rec, state, out, cwe)
    _function(rec, source, out)
    return "\n".join(out) + "\n"


def _function(rec, source, out):
    out.append("## The function")
    out.append("")
    if source:
        out.append("`%s`, from line %s." % (rec.get("path"), rec.get("function_line")))
        out.append("")
        out.append("```c")
        out.append(source.rstrip("\n"))
        out.append("```")
    else:
        out.append("**Not included.** This case file is incomplete: the exit criterion for "
                   "a case file is that it is actionable without opening the source, and "
                   "this one requires opening `%s`." % rec.get("path"))
    out.append("")


def _alert(rec, out):
    """Another query set's alert: whose it is and what the rule says, and no
    arithmetic, because none was done."""
    ex = rec.get("external") or {}
    out.append("## The alert")
    out.append("")
    out.append("> %s" % _fmt(rec.get("sink_expr")))
    out.append("")
    out.append("| | |")
    out.append("|---|---|")
    out.append("| query set | %s |" % _fmt(ex.get("stage")))
    out.append("| rule | `%s`%s |" % (_fmt(ex.get("rule")),
                                     " (%s)" % ex["name"] if ex.get("name") else ""))
    out.append("| CWE | %s |" % (", ".join("CWE-" + c for c in ex.get("cwes") or [])
                                 or "none on the rule"))
    out.append("| security-severity | %s |" % _fmt(ex.get("severity") or None))
    out.append("| precision | %s |" % _fmt(ex.get("precision")))
    out.append("")
    out.append("cull's arithmetic did not examine this line: the alert is the rule's "
               "claim, not a measurement. The function below is what a reader checks it "
               "against.")
    out.append("")


def _null_part(model, out):
    out += ["## The null definition and the dereference", "", "| | |", "|---|---|",
            "| pointer | %s |" % _fmt(model.get("var")),
            "| set at | line %s, `%s` |" % (_fmt(model.get("source_line")),
                                          _fmt(model.get("source_text"))),
            "| why it may be null | %s |" % ("a null literal" if model.get("kind") == "literal"
                                            else "`%s` can return null" % model.get("callee")),
            "| every definition reaching the dereference is null | %s |" % _fmt(model.get("every")),
            "| dereferenced in this function (not a callee) | %s |" % _fmt(model.get("direct")),
            "| this value tested against null elsewhere | %s |"
            % _fmt(model.get("checked_elsewhere"))]
    if model.get("callee_calls") is not None:
        out.append("| calls to `%s` that test its result | %s of %s |"
                   % (model.get("callee"), _fmt(model.get("callee_tested")),
                      _fmt(model.get("callee_calls"))))
    out.append("")


def _integer_part(model, out):
    out += ["## The integer arithmetic", "", "| | |", "|---|---|",
            "| operator | `%s` |" % _fmt(model.get("operator")),
            "| lands in | %s, [%s, %s]%s |" % (_fmt(model.get("type")), _fmt(model.get("type_min")),
                                                _fmt(model.get("type_max")),
                                                "" if model.get("signed") else
                                                " (unsigned: the wrap is defined)"),
            "| the result lies in | [%s, %s] |" % (_fmt(model.get("low")), _fmt(model.get("high"))),
            "| leaves the type | %s, %s |" % (_fmt(model.get("direction")),
                                             _fmt(model.get("certainty"))),
            "| where an operand comes from | %s |" % _fmt(model.get("origin")), ""]


def _free_and_use(rec, model, out):
    """The lifetime family's middle section: what was freed, where, by whom, and how the use relates to it."""
    out.append("## The free and the use")
    out.append("")
    out.append("| | |")
    out.append("|---|---|")
    out.append("| what was freed | %s |" % _fmt(model.get("freed_expr")))
    out.append("| freed at | line %s, `%s` |" % (_fmt(model.get("free_line")), _fmt(model.get("free_text"))))
    via = model.get("via")
    if via:
        out.append("| through | a call to `%s`, which frees %s |"
                   % (via, "on every path through it" if model.get("always")
                      else "on some of its paths"))
    else:
        out.append("| through | the deallocation itself%s |"
                   % ("" if model.get("always") else " (a reallocation: only when it succeeds)"))
    out.append("| the use | %s |" % _fmt(model.get("use_kind")))
    out.append("| the free on the way here | %s |"
               % ("every path to this use passes it" if model.get("relation") == "dominates"
                  else "some path to this use passes it; others do not"))
    out.append("| operation | %s |" % _fmt(model.get("operation")))
    out.append("")


def _arithmetic(rec, model, out):
    out.append("## The arithmetic")
    out.append("")
    out.append("| | |")
    out.append("|---|---|")
    out.append("| destination | %s |" % _fmt(model.get("dest_object")))
    out.append("| capacity | %s |" % _bytes(model.get("cap_bytes")))
    out.append("| first byte written at | %s |" % _fmt(model.get("start_off")))
    out.append("| bytes written | %s |" % _bytes(model.get("write_bytes")))
    out.append("| storage | %s |" % _fmt(model.get("storage")))
    out.append("| capacity computed at run time | %s |"
               % _fmt(model.get("capacity_runtime_computed")))
    if model.get("capacity_source"):
        out.append("| capacity established by | %s, in %s |"
                   % (model["capacity_source"],
                      "this function" if model.get("capacity_same_function")
                      else "ANOTHER FRAME"))
    else:
        out.append("| capacity established by | this function |")
    out.append("| comparison settles it | %s |" % _fmt(model.get("comparison_decidable")))
    out.append("")


def _guards_and_flow(rec, state, out, cwe):
    # an alert has no guard analysis behind it: say nothing rather than "none found"
    no_guards = is_alert(rec) or family_of(rec) in ("null", "integer")
    guards = [] if no_guards else (state.get("bounds_checks_on_path") or [])
    if not no_guards:
        out.append("## Guards on the path to this write")
        out.append("")
    if not guards and not no_guards:
        out.append("None found. That is not the same as none existing: it means no check "
                   "dominating this statement was recognised here.")
    for g in guards:
        if isinstance(g, Mapping):
            # `constrains` is already a sentence beginning "constrains `x`", so
            # it is rendered as written rather than introduced again.
            out.append("- `%s` — %s; holds as %s; dominates the sink: %s"
                       % (g.get("stmt"), _fmt(g.get("constrains")),
                          _fmt(g.get("holds_as")), _fmt(g.get("dominates_sink"))))
        else:
            out.append("- %s" % g)
    if not no_guards:
        out.append("")

    flow = rec.get("flow") or {}
    alloc = _allocation(rec)
    reach = _reachability(rec)
    if flow or alloc:
        out.append("## How attacker data gets here")
        out.append("")
        if reach:
            out.append("Reachable: %s." % {
                "input": "an untrusted read reaches this write",
                "harness": "a declared entry point (the harness) reaches this function; "
                           "that it runs, not that the attacker chooses its values",
            }.get(reach, "a caller of this library's public API can steer this write"))
        else:
            out.append("No flow source established that attacker data reaches this %s. "
                       % ("line" if is_alert(rec) else "write") +
                       "That is an absence of evidence, not evidence of absence.")
        out.append("")
        for cand in (flow.get("candidates") or [])[:4]:
            path = cand.get("path") or []
            if path:
                out.append("- path of %d step(s), from `%s:%s`:"
                           % (len(path), path[0].get("uri"), path[0].get("start_line")))
                for step in path:
                    out.append("    - `%s:%s` %s" % (step.get("uri"), step.get("start_line"),
                                                     step.get("message") or ""))
        if alloc:
            out.append("")
            out.append("The destination was allocated elsewhere:")
            out.append("")
            out.append("- %s at `%s:%s`%s"
                       % (_fmt(alloc.get("kind")), alloc.get("alloc_uri"),
                          alloc.get("alloc_line"),
                          " in %s()" % alloc["alloc_function"]
                          if alloc.get("alloc_function") else ", at file scope"))
            out.append("- size: %s" % (_bytes(alloc.get("size_bytes"))
                                       if alloc.get("size_bytes") is not None
                                       else "not a fixed size; from `%s`"
                                            % _fmt(alloc.get("size_expr"))))
            out.append("- same frame as the write: %s" % _fmt(alloc.get("same_function")))
        out.append("")

    answers = rec.get("answers") or {}
    if answers:
        out.append("## What layer 3 was asked, and what it answered")
        out.append("")
        qs = _questions(cwe)
        for qid, ans in answers.items():
            prob = ans.get("probability") if isinstance(ans, Mapping) else ans
            out.append("**%s** — %s" % (qid, (qs.get(qid) or {}).get("instructions", "")))
            out.append("")
            out.append("> %s" % _fmt(prob))
            if isinstance(ans, Mapping) and ans.get("rationale"):
                out.append(">")
                out.append("> %s" % ans["rationale"])
            out.append("")

    # No flow source means the walker, which is a provenance rather than an
    # absence: reporting it as "not established" would make the one pipeline every
    # committed number was measured on look like the unknown case.
    from .judge import _walker_provenance
    prov = flow.get("provenance") or _walker_provenance()
    out.append("## Provenance")
    out.append("")
    out.append("| | |")
    out.append("|---|---|")
    out.append("| flow source | %s |" % _fmt(prov.get("flow_source") or prov.get("source")))
    if prov.get("layer2"):
        out.append("| layer 2 | %s |" % prov["layer2"])
    out.append("| engine | %s |" % _fmt(prov.get("engine_version")))
    out.append("| query pack | %s |"
               % ("%s (another query set)" % (rec.get("external") or {}).get("stage")
                  if is_alert(rec) else "none; the walker is the question"
                  if prov.get("query_pack") in (None, "-")
                  else "%s %s" % (prov.get("query_pack"), prov.get("query_pack_version"))))
    out.append("| evidence schema | %s |" % _fmt(prov.get("schema_version")))
    if rec.get("route") == "arith":
        out.append("| calibration | not applicable: settled by proof, no band applied |")
    else:
        out.append("| calibration | %s |"
                   % _fmt(rec.get("calibration") or rec.get("calibration_note")
                          or "no judgment was made, so none was consulted"))
    out.append("")



def missing_fields(rec, source=None):
    """What a case file for this record could not say, as dotted paths.

    The format's own QA. A case file is a promise that a reader needs nothing
    else, and this is the list of places that promise is not kept for one record.
    `cull.escalate` refuses to send a case whose list is non-empty in the fields
    layer 5 cannot work without.
    """
    gaps = []
    if not source:
        gaps.append("function_source")
    if not rec.get("sink_expr"):
        gaps.append("sink.expr")
    state = rec.get("state") or {}
    if not ((state.get("extraction") or {}).get("model")):
        gaps.append("extraction.model")
    if not rec.get("verdict"):
        gaps.append("verdict")
    if rec.get("route") == "jev" and not rec.get("answers") and not rec.get("layer3_skipped") \
            and not rec.get("jev_error"):
        gaps.append("answers")
    return gaps


def as_json(rec, source=None):
    """The same case, as data, for tooling that needs fields rather than prose.

    NOT a second format: it carries no claim the Markdown does not, and layer 5
    consumes the Markdown. It exists so a pipeline can filter and route cases
    without parsing prose, which is a different job from acting on one.
    """
    return json.dumps({"case": rec, "function_source": source,
                       "missing": missing_fields(rec, source)},
                      indent=1, default=str)
