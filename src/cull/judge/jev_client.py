"""Layer 3 boundary: the ONLY place a real network call happens.
Set TYPESAFE_API_KEY in your environment (never in code, never in a chat).
A live call requires ALL THREE: live=True from the caller, the SDK installed,
and a key in the environment. Anything missing degrades to a stub with a
reason, and calibrate.py falls back to SYNTHETIC answers.
"""
import os

DEFAULT_MODEL = "jev-latest"


def _stub(reason):
    return {"__stub__": True, "answers": None, "note": reason}


def live_status():
    """Why a live call is unavailable, or None if it is available.
    Pure capability check: never makes a network call."""
    try:
        import typesafe_sdk  # noqa: F401
    except ImportError:
        return "typesafe-sdk not installed (pip install typesafe-sdk)"
    if not os.environ.get("TYPESAFE_API_KEY"):
        return "TYPESAFE_API_KEY not set"
    return None


def _to_question(spec):
    """schemas.py emits plain dicts; the SDK wants typed question objects."""
    from typesafe_sdk import Choice, Noul, Score
    kind = spec["type"]
    if kind == "noul":
        return Noul(instructions=spec["instructions"], **({"criteria": spec["criteria"]} if "criteria" in spec else {}))
    if kind == "score":
        return Score(instructions=spec["instructions"], criteria=spec["criteria"])
    if kind == "choice":
        return Choice(instructions=spec["instructions"], criteria=spec["criteria"])
    raise ValueError(f"unknown question type {kind!r}")


#: Layer 5's questions, over the WHOLE case file rather than the evidence
#: object: the document a person would read, given to the model as text. Two
#: probabilities, both narrow. Neither is a verdict; `cull.escalate` reads them
#: under bands it states as provisional.
ESCALATION_QUESTIONS = {
    "out_of_bounds": {
        "type": "noul",
        "instructions": "This is a case file about one write in a C function: the "
                        "arithmetic cull could establish, the guards on the path, the "
                        "per-question judgments and the function's source. Reading "
                        "everything, including the source, how likely is it that this "
                        "write can put at least one byte outside its destination "
                        "object for some input the program accepts?"},
    "settled": {
        "type": "noul",
        "instructions": "How likely is it that the case file contains enough to settle "
                        "the question above either way, without facts that are not in "
                        "it (the size of an object declared elsewhere, the range of a "
                        "value produced elsewhere)?"},
}


#: The same two questions for the lifetime family. The first keeps the key
#: `out_of_bounds` so one determination reader serves both families; what it
#: asks is the family's question.
ESCALATION_QUESTIONS_LIFETIME = {
    "out_of_bounds": {
        "type": "noul",
        "instructions": "This is a case file about one use of a pointer in a C function "
                        "after a free of the block it may point to: which free, on which "
                        "paths, whether the value is the same, the tier cull assigned and "
                        "the function's source. Reading everything, including the source, "
                        "how likely is it that this use reads, writes or frees memory that "
                        "was already freed, for some input the program accepts?"},
    "settled": {
        "type": "noul",
        "instructions": "How likely is it that the case file contains enough to settle "
                        "the question above either way, without facts that are not in "
                        "it (what a callee does on its other paths, whether a caller "
                        "tests the result first)?"},
}


def escalation_questions(cwe="CWE-787"):
    return ESCALATION_QUESTIONS_LIFETIME if cwe in ("CWE-416", "CWE-415") else ESCALATION_QUESTIONS


def jev_escalation(document, model=DEFAULT_MODEL, live=False, cwe="CWE-787"):
    """Layer 5: the case file as the state, the family's escalation questions
    as the questions. Same client, same key, same degradation to a stub."""
    return jev_call({"case_file": document}, escalation_questions(cwe), model=model, live=live)


def jev_call(state, questions, model=DEFAULT_MODEL, live=False):
    if not live:
        return _stub("live call not requested (pass --live)")
    why = live_status()
    if why:
        return _stub(why)
    from typesafe_sdk import TypeSafeClient
    with TypeSafeClient() as client:
        resp = client.system_one(
            state=state,
            questions={k: _to_question(v) for k, v in questions.items()},
            model=model,
        )
    answers = {qid: {"probability": a.noul} for qid, a in resp.nouls.items()}
    answers.update({qid: {"score": a.score, "confidence": a.confidence} for qid, a in resp.scores.items()})
    return {"answers": answers, "model": getattr(resp, "model", None)}
