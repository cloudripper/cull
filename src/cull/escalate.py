"""Layer 5: the escalate band, from case file to determination.

`prepare()` is the input side: it takes a case, checks that the document
contains everything layer 5 would need, and prices it. `escalate()` is the
rest: prioritise (the triage tier first), send within a budget, and write each
determination back onto its record, where the report and the case file show it.
What a model says here is read under bands stated as provisional in every
output; nothing has been measured against them yet, and until something is,
a determination is a reading and not a verdict.

A format with no consumer is a guess. A person and a model consume the SAME
case file, which is a real constraint only if
something actually tries to consume it and can fail. So this module does the one
thing that can fail: it takes a case, checks that the document contains
everything layer 5 would need, and reports what it would send and what that would
cost. `prepare()` REFUSES a case that is missing a field layer 5 cannot work
without, rather than sending a document with a hole in it and letting the model
guess what belonged there -- which is the same failure layer 2 refuses for, one
tier up.

A backend is anything with `name` and `determine(document) -> {"answers", "model"}`;
`JevBackend` is the one that exists, over the client layer 3 uses.
"""
from __future__ import annotations

from typing import Dict

from . import casefile

#: Fields a case cannot be escalated without. Shorter than the list of things a
#: case file carries, because most of them can honestly be absent: a case with no
#: guards and no flow path is still a case, and saying so is informative. These
#: five are different -- without them the document is not about anything.
REQUIRED = ("function_source", "sink.expr", "extraction.model", "verdict")

#: Rough characters per token, for reporting cost before anything is spent. Not a
#: tokeniser: layer 5 has no model fixed yet, and an estimate that says which
#: order of magnitude a run costs is what a decision needs.
_CHARS_PER_TOKEN = 3.6


class Case:
    """One prepared case: the document, its gaps, and what sending it would cost."""

    def __init__(self, record, source=None, cwe="CWE-787"):
        self.record = record
        self.source = source
        self.cwe = cwe
        self.document = casefile.render(record, source, cwe)
        self.missing = list(casefile.missing_fields(record, source))
        self.blocking = [m for m in self.missing if m in REQUIRED]

    @property
    def ready(self):
        return not self.blocking

    @property
    def estimated_tokens(self):
        return int(len(self.document) / _CHARS_PER_TOKEN)

    def why_not(self):
        if self.ready:
            return None
        return ("this case is missing %s, which layer 5 cannot work without"
                % ", ".join(self.blocking))


def prepare(records, sources=None, cwe="CWE-787"):
    """Turn records into cases. Returns (ready, refused).

    `sources` maps a record's path to the enclosing function's text. A record
    whose source is absent is refused rather than sent, because the exit
    criterion for a case file is that it is actionable WITHOUT opening the
    source: a case file that omits it has failed that test, and shipping it
    anyway would quietly redefine the criterion as "actionable if you also have
    the repository".
    """
    sources = sources or {}
    ready, refused = [], []
    for rec in records:
        source = sources.get(id(rec)) or rec.get("function_source")
        case = Case(rec, source, cwe)
        (ready if case.ready else refused).append(case)
    # Prioritisation, because refusal volume is the cost centre: the triage
    # tier goes first, then the rest of the ranked list, then what has no
    # rank. A budget that runs out has then been spent where the measured
    # ranker says the CVEs are.
    ready.sort(key=_priority)
    return ready, refused


def _priority(case):
    rec = case.record
    t = rec.get("triage")
    return (0 if rec.get("triage_tier") else 1,
            -float(t) if isinstance(t, (int, float)) else 1.0,
            rec.get("path") or "", rec.get("line") or 0)


def summarise(ready, refused):
    """What escalating this batch would involve, before anything is spent."""
    tokens = sum(c.estimated_tokens for c in ready)
    lines = []
    lines.append("cases ready to escalate : %d" % len(ready))
    lines.append("cases refused           : %d" % len(refused))
    if ready:
        lines.append("estimated input tokens  : %d (about %d per case)"
                     % (tokens, tokens // max(1, len(ready))))
        tier = [c for c in ready if c.record.get("triage_tier")]
        if tier:
            lines.append("triage tier first       : %d case(s), %d estimated input tokens"
                         % (len(tier), sum(c.estimated_tokens for c in tier)))
    causes: Dict[str, int] = {}
    for case in refused:
        for gap in case.blocking:
            causes[gap] = causes.get(gap, 0) + 1
    for gap, n in sorted(causes.items(), key=lambda kv: -kv[1]):
        lines.append("  refused for a missing %-18s %d" % (gap, n))
    return "\n".join(lines) + "\n"


#: What a determination can say. The bands that produce the first two from the
#: model's probabilities are PROVISIONAL: stated in every output, fitted to
#: nothing, and not yet measured. "cannot tell" is the
#: honest default and the only reading a failed call gets.
OUT_OF_BOUNDS = "out of bounds"
IN_BOUNDS = "in bounds"
CANNOT_TELL = "cannot tell"
PROVISIONAL_BANDS = {"out_of_bounds_at": 0.9, "in_bounds_below": 0.1, "settled_at": 0.9}


#: The lifetime family's words for the same two determinations.
USE_AFTER_FREE = "use after free"
NOT_AFTER_FREE = "not after free"


def family_labels(cwe="CWE-787"):
    """(positive determination, negative determination, the first question in words)."""
    if cwe in ("CWE-416", "CWE-415"):
        return (USE_AFTER_FREE, NOT_AFTER_FREE, "this use touches memory already freed")
    return (OUT_OF_BOUNDS, IN_BOUNDS, "this write can put a byte outside its destination")


def read_determination(answers, bands=PROVISIONAL_BANDS, cwe="CWE-787"):
    """The label the two probabilities map to under the provisional bands. A
    model that is not sure the file settles it says so, whatever it thinks."""
    positive, negative, _ = family_labels(cwe)
    p = (answers or {}).get("out_of_bounds", {}).get("probability")
    s = (answers or {}).get("settled", {}).get("probability")
    if p is None or s is None or s < bands["settled_at"]:
        return CANNOT_TELL
    if p >= bands["out_of_bounds_at"]:
        return positive
    if p < bands["in_bounds_below"]:
        return negative
    return CANNOT_TELL


class JevBackend:
    """The reasoning tier over the same client layer 3 uses: the case file is
    the state, `jev_client.ESCALATION_QUESTIONS` the questions."""
    name = "jev"

    def __init__(self, model=None):
        from .judge.jev_client import DEFAULT_MODEL
        self.model = model or DEFAULT_MODEL

    def availability(self):
        from .judge.jev_client import live_status
        return live_status()

    def determine(self, document, cwe="CWE-787"):
        from .judge.jev_client import jev_escalation
        resp = jev_escalation(document, model=self.model, live=True, cwe=cwe)
        if resp.get("__stub__"):
            raise RuntimeError("layer 5 unavailable: %s" % resp.get("note"))
        return {"answers": resp["answers"], "model": resp.get("model") or self.model}


def send(case, backend):
    """Send one prepared case to `backend` and write the outcome onto its
    record as `escalation`. Never raises: a failed call is a determination of
    "cannot tell" carrying the error, which is what the report shows."""
    rec = case.record
    out = {"backend": getattr(backend, "name", "?"), "model": None, "answers": None,
           "determination": CANNOT_TELL, "bands": dict(PROVISIONAL_BANDS),
           "estimated_tokens": case.estimated_tokens, "error": None}
    try:
        try:
            got = backend.determine(case.document, cwe=case.cwe)
        except TypeError:                             # a backend that takes only the document
            got = backend.determine(case.document)
        out["answers"] = got.get("answers")
        out["model"] = got.get("model")
        out["determination"] = read_determination(out["answers"], cwe=case.cwe)
    except Exception as exc:                          # noqa: BLE001 - one bad call is not fatal
        out["error"] = "%s: %s" % (type(exc).__name__, exc)
    rec["escalation"] = out
    return out


def escalate(records, backend, budget_cases=None, budget_tokens=None, cwe="CWE-787"):
    """The escalate band, end to end: prepare, prioritise, send within a budget.

    Batching and prioritisation are the same act: `prepare()` orders the ready
    cases with the triage tier first, and the budget (cases, tokens, or both)
    cuts that order. What the budget leaves out is recorded as not sent, with
    its rank, so a reader can see what a larger budget would have bought.
    """
    ready, refused = prepare(records, cwe=cwe)
    sent, skipped, spent = [], [], 0
    for case in ready:
        if budget_cases is not None and len(sent) >= budget_cases:
            skipped.append(case)
            continue
        if budget_tokens is not None and spent + case.estimated_tokens > budget_tokens:
            skipped.append(case)
            continue
        send(case, backend)
        spent += case.estimated_tokens
        sent.append(case)
    for case in skipped:
        case.record["escalation"] = {"backend": getattr(backend, "name", "?"),
                                     "determination": None, "error": None,
                                     "not_sent": "outside the budget",
                                     "estimated_tokens": case.estimated_tokens}
    for case in refused:
        case.record["escalation"] = {"backend": getattr(backend, "name", "?"),
                                     "determination": None, "error": None,
                                     "not_sent": case.why_not(),
                                     "estimated_tokens": case.estimated_tokens}
    counts: Dict[str, int] = {}
    for case in sent:
        d = case.record["escalation"]["determination"]
        counts[d] = counts.get(d, 0) + 1
    return {"sent": len(sent), "not_sent_budget": len(skipped), "refused": len(refused),
            "estimated_tokens": spent, "failed": sum(1 for c in sent if c.record["escalation"]["error"]),
            "determinations": counts, "backend": getattr(backend, "name", "?"),
            "bands": dict(PROVISIONAL_BANDS)}


def analyst_line(rec):
    """One line for the text report."""
    e = rec.get("escalation")
    if not e:
        return None
    if e.get("not_sent"):
        return "escalation: not sent (%s)" % e["not_sent"]
    if e.get("error"):
        return "escalation: %s (layer 5 failed: %s)" % (e["determination"], e["error"])
    a = e.get("answers") or {}
    p = (a.get("out_of_bounds") or {}).get("probability")
    s = (a.get("settled") or {}).get("probability")
    from .casefile import is_lifetime
    what = "after free" if is_lifetime(rec) else "out of bounds"
    return ("escalation: %s  (P(%s)=%s, P(settled)=%s, %s; provisional bands)"
            % (e["determination"], what,
               "%.2f" % p if p is not None else "?", "%.2f" % s if s is not None else "?",
               e.get("model") or e.get("backend")))



