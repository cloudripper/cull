"""Stage 4: ask Jev about the candidates the arithmetic refused.

The question set is `cull.judge.schemas.build_questions`, which ships the CA
wording selected by the v3 experiment, and the composition is
`cull.compose.compose`.  Both are imported unchanged; nothing here
re-words a question or re-weights a factor.

What is deliberately NOT here: blinding, and the leak gate.
------------------------------------------------------------
Blinding and the leak gate exist because an evaluation corpus is
LABELLED.  A Juliet state carries `_bad` in a function name, `CWE121` in a file
name and a `/* FLAW */` marker three lines above the sink, and a model that reads
any of those is answering from the answer key rather than from the evidence.  The
gates measure and remove that channel so the reported accuracy means something.

Real code has no answer key.  There is nothing to leak, so there is nothing to
gate, and blinding a production payload would only delete evidence the judgment
needs.  Do not port either mechanism into this path: if it ever seems necessary,
what has actually happened is that labelled code is being scanned, and the place
to fix that is the corpus, not the scanner.

One consequence, recorded rather than left implicit: the eval withheld
`extraction.model` from the transmitted payload because two
features of its JSON rendering were over the leak gate's threshold on a labelled
corpus.  Production transmits the whole state, model block included, which is the
"maximal production pipeline" that section says would.
"""
import threading
import time

from .schemas import build_questions
from .jev_client import jev_call, live_status
from ..compose import compose, compose_triage
from ..registry import calibration_id, describe
from .thresholds import bands

# The measured decision bands (cull/compose/__init__.py).
REPORT_AT = 0.5
DROP_BELOW = 0.2

# The floor: never drop a candidate the arithmetic refused.
# Measured on 559 held-out cases: false negatives at the drop line return to
# 0/191, precision and recall are untouched, and escalations go 61 -> 101.
FLOOR_P = 0.2

_tl = threading.local()
_wrapped = False


def _install_usage_probe():
    """Count tokens without touching jev_client: wrap the SDK method the client
    calls and stash the raw response per thread.  A missing SDK just means no
    usage numbers."""
    global _wrapped
    if _wrapped:
        return
    try:
        import typesafe_sdk
    except ImportError:
        return
    orig = typesafe_sdk.TypeSafeClient.system_one

    def probe(self, *a, **kw):
        resp = orig(self, *a, **kw)
        _tl.last = resp
        return resp

    typesafe_sdk.TypeSafeClient.system_one = probe
    _wrapped = True


def _transient_types():
    try:
        import typesafe_sdk
    except ImportError:
        return ()
    return (typesafe_sdk.TypeSafeRateLimitError,
            typesafe_sdk.TypeSafeAPIConnectionError,
            typesafe_sdk.TypeSafeAPITimeoutError,
            typesafe_sdk.TypeSafeInternalServerError)


def availability():
    """None when a live call can be made, otherwise why it cannot."""
    return live_status()


class Judge:
    """Layer 3 over a batch of refused candidates."""

    def __init__(self, cwe="CWE-787", floor=True, jobs=4, attempts=4):
        self.questions = build_questions(cwe)
        self.floor = floor
        self.jobs = max(1, jobs)
        self.attempts = max(1, attempts)
        self.requests = 0
        self.failures = 0
        self.input_tokens = 0
        self.output_tokens = 0
        self.model = None
        self._lock = threading.Lock()
        _install_usage_probe()

    def _one(self, rec):
        transient = _transient_types()
        delay, last = 5.0, None
        for attempt in range(self.attempts):
            _tl.last = None
            try:
                resp = jev_call(rec["state"], self.questions, live=True)
                if resp.get("__stub__"):
                    raise RuntimeError("layer 3 unavailable: %s" % resp.get("note"))
                return resp, getattr(_tl, "last", None)
            except transient as exc:        # noqa: E722 - tuple may be empty
                last = exc
                if attempt == self.attempts - 1:
                    raise
                time.sleep(delay)
                delay *= 2
        raise last

    def judge(self, rec):
        """Fill `probability`, `verdict` and the layer-3 bookkeeping on one record."""
        try:
            resp, raw = self._one(rec)
            probs = {k: v["probability"] for k, v in resp["answers"].items()
                     if "probability" in v}
            p = compose(probs)
            rec["answers"] = resp["answers"]
            rec["composed_p"] = p
            # How much this write is worth a reader's time, when the verdict
            # cannot settle it. Measured on real code
            # at about twice chance at the head of the list; not a probability
            # of vulnerability, and `consolidate.rank` orders by it.
            rec["triage"] = compose_triage(probs)
            if self.floor and p < FLOOR_P:
                rec["floored_from"] = p
                p = FLOOR_P
            rec["probability"] = p
            # The bands are calibrated; the composition is not tuned to anything.
            # So a provenance with no calibration keeps its probability and loses
            # its verdict, rather than getting a band fitted to other evidence.
            model = self.model or (raw.model if raw is not None and
                                   getattr(raw, "model", None) else None) \
                or resp.get("model")
            cal = calibration_id(((rec.get("flow") or {}).get("provenance")
                                  or rec.get("provenance") or _walker_provenance()),
                                 rec.get("capacity_source"), model)
            rec["calibration"] = cal
            rec["calibration_note"] = describe(
                ((rec.get("flow") or {}).get("provenance")
                 or rec.get("provenance") or _walker_provenance()),
                rec.get("capacity_source"), model)
            if cal is None:
                rec["verdict"] = WITHHELD
            else:
                # Per-shape bands where the shape earned one, global bands
                # otherwise. Both are part of THIS calibration, which is why they
                # are only reached once `calibration_id` has said it applies.
                drop_below, report_at = bands(rec.get("state"))
                rec["bands"] = {"drop_below": drop_below, "report_at": report_at,
                                "per_shape": (drop_below, report_at)
                                != (DROP_BELOW, REPORT_AT)}
                rec["verdict"] = (REPORT if p >= report_at
                                  else (DROP if p < drop_below else ESCALATE))
            rec["jev_error"] = None
            with self._lock:
                self.requests += 1
                if raw is not None and getattr(raw, "usage", None) is not None:
                    self.input_tokens += raw.usage.input_tokens
                    self.output_tokens += raw.usage.output_tokens
                if raw is not None and getattr(raw, "model", None):
                    self.model = raw.model
                elif resp.get("model"):
                    self.model = resp["model"]
        except Exception as exc:            # noqa: BLE001 - one bad call is not fatal
            rec["jev_error"] = "%s: %s" % (type(exc).__name__, exc)
            rec["verdict"] = UNDETERMINED
            rec["probability"] = None
            with self._lock:
                self.failures += 1
        return rec

    def run(self, recs):
        if not recs:
            return recs
        if self.jobs == 1:
            for r in recs:
                self.judge(r)
            return recs
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=self.jobs) as ex:
            list(ex.map(self.judge, recs))
        return recs


REPORT = "REPORT"
ESCALATE = "ESCALATE"
DROP = "DROP"
UNDETERMINED = "UNDETERMINED"
# A probability was computed and the BAND that turns it into a verdict was not
# fitted to this evidence: not a verdict with a
# warning attached and not a widened band. No verdict.
WITHHELD = "WITHHELD"


def _walker_provenance():
    """What a record carries when no flow source ran: the tree-sitter path.

    A default rather than an assumption. `cull scan` without a flow source IS the
    walker, and that is the pipeline `juliet-v3` was fitted to, so a scan that
    predates layer 1 keeps the verdicts it has always had.
    """
    from ..contracts import SCHEMA_VERSIONS
    return {"flow_source": "tree-sitter", "query_pack": "-",
            "query_pack_version": "-", "enricher": None, "enricher_version": None,
            "schema_version": "CWE-787 %s" % SCHEMA_VERSIONS.get("CWE-787", "?")}


def mark_unavailable(recs, reason):
    """Layer 3 off (the default), no key, or no SDK: every refused candidate says so, in the
    output, rather than being silently dropped or silently reported."""
    for r in recs:
        r["verdict"] = UNDETERMINED
        r["probability"] = None
        r["route"] = "none"
        r["jev_error"] = None
        r["layer3_skipped"] = reason
    return recs
