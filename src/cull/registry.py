"""Which provenances have a calibration behind them, and what to do when none does.

The rule this module enforces:

> When `calibration_id()` returns None, cull reports the raw per-question
> probabilities and WITHHOLDS the calibrated verdict. Not a verdict with a
> warning attached, and not a verdict with widened bands: no verdict.

Every threshold in this project -- the 0.5 report line,
the 0.2 drop line, the 0.2 floor -- was fitted on Juliet, to states produced by
the tree-sitter walker and the C extractor, answered by `jev-1.13.0`. Applying
those numbers to evidence from a different pipeline is a claim about a
distribution nobody has observed. Section 5 lists four figures this project
stated without hedging and then had to retract; an unrecognised provenance is
that situation again with the noise floor unknown rather than merely unread.

What is and is not gated
------------------------
**The arithmetic route is never gated.** `decide()` does not return a
probability, it returns a proof: a byte provably lands outside the object, or
every byte provably lands inside it. There is no threshold in that path and no
calibration to invalidate, so a REPORT or a DROP from the arithmetic stands
whatever produced the evidence. Gating it would withhold the one kind of verdict
that needs no corpus at all.

**The judged route is gated.** `compose()` turns narrow probabilities into one
number and the bands turn that number into REPORT, ESCALATE or DROP. The
composition itself is untuned -- no constant in it came from a corpus -- but the
BANDS did, so the probability survives and the band does not.

That split is why moving `--flow-source` off its cautious default became safe:
on a CodeQL-driven scan the arithmetic still decides what it can prove, and only
the judged verdicts are withheld.

What this gate does NOT catch, measured
---------------------------------------
Every condition below is about the PIPELINE. None is about the CORPUS, and a
measurement shows the difference matters:
on 63 real CVE fix pairs, with the flow source, schema and judge model all
matching `juliet-v3` exactly, the judged route scores at chance (AUC 0.4997 to
0.5145 over three repeats) and the `juliet-v3` bands report 48 of 63 functions
that were already fixed. `calibration_id()` returns "juliet-v3" for that scan and
is not wrong to: it is the pipeline the numbers were fitted on. It is the code
that changed.

This is documented and deliberately NOT gated. Cull cannot tell at scan time
whether it is looking at a benchmark or a shipping project, so a fifth condition
for "is this Juliet-like" would be a condition nothing can evaluate -- a gate
that never fires, which is worse than a limit written down. Read a calibrated
judged verdict as "this provenance matches what was fitted", never as "this
number was measured on code like yours".
"""
from __future__ import annotations

from typing import Mapping

#: The one calibration that exists. Fitted on Juliet, on states from the
#: tree-sitter walker and the C extractor, answered by `jev-1.13.0`
#: . Every field here is
#: part of the identity: change any of them and the numbers describe something
#: else.
JULIET_V3 = {
    "id": "juliet-v3",
    "cwe_class": "CWE-787",
    "flow_source": "tree-sitter",
    "schema_version": "CWE-787 1.0.0",
    "judge_model": "jev-1.13.0",
    "corpus": "Juliet Test Suite for C/C++ v1.3, 559 held-out cases",
    "note": "fitted on Juliet, whose flow paths never leave the frame",
}

CALIBRATIONS = (JULIET_V3,)


def calibration_id(provenance, capacity_source=None, judge_model=None):
    """The calibration fitted to exactly this provenance, or None.

    Deliberately strict. Four conditions, and each one is a way the evidence can
    stop being the thing the thresholds were measured on:

    * **the flow source.** Candidates from CodeQL are selected differently from
      candidates the walker found, and a different candidate population is a
      different distribution of probabilities.
    * **the capacity's origin.** A capacity supplied by layer 1 comes from
      another frame, established by a taint engine over paths it happened to
      find. That is not the field `juliet-v3` was fitted against even when the
      walker found the sink, so `capacity_source` being set is disqualifying on
      its own.
    * **the schema version.** A changed required field invalidates every
      threshold fitted against the old one (section 5).
    * **the judge model.** The probabilities are that model's; another model's
      are differently distributed even where they are better.

    `judge_model` is compared only when the caller knows it. A scan that has not
    reached layer 3 yet passes None, and gets the calibration that WOULD apply if
    the expected model answered; `Judge` re-checks with the model it actually got.
    """
    if not isinstance(provenance, Mapping):
        return None
    if capacity_source:
        return None
    for cal in CALIBRATIONS:
        if provenance.get("flow_source") != cal["flow_source"]:
            continue
        if provenance.get("schema_version") != cal["schema_version"]:
            continue
        if judge_model is not None and not _model_matches(judge_model,
                                                          cal["judge_model"]):
            continue
        return cal["id"]
    return None


def _model_matches(got, want):
    """`jev-1.13.0` against whatever the API reported.

    A prefix match on the family and minor version: `jev-1.13.0-20260101` is the
    same calibration target and `jev-1.14.0` is not. A model string cull cannot
    recognise at all does not match, because "unknown" is not "the one we fitted".
    """
    if not got:
        return False
    return str(got).startswith(str(want))


def describe(provenance, capacity_source=None, judge_model=None):
    """One line saying why a verdict is or is not calibrated, for the report."""
    found = calibration_id(provenance, capacity_source, judge_model)
    if found:
        return "calibrated: %s" % found
    bits = []
    src = (provenance or {}).get("flow_source")
    if src and src != JULIET_V3["flow_source"]:
        bits.append("flow source %s" % src)
    if capacity_source:
        bits.append("capacity from %s" % capacity_source)
    schema = (provenance or {}).get("schema_version")
    if schema and schema != JULIET_V3["schema_version"]:
        bits.append("schema %s" % schema)
    if judge_model is not None and not _model_matches(judge_model,
                                                      JULIET_V3["judge_model"]):
        bits.append("judge %s" % (judge_model or "unknown"))
    if not bits:
        bits.append("provenance not recognised")
    return "no calibration for this provenance (%s)" % ", ".join(bits)
