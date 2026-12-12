"""A hard wall-clock budget with a defined degraded result.

A consumer's loop must never block on analysis, and killing CodeQL from outside
leaves nothing usable: one `database analyze` writes its SARIF at the end or
not at all. So under `--budget` the analysis runs in stages, most useful
first, each its own `database analyze` with its own SARIF, and a stage that
would outrun the clock is killed and dropped. What landed is merged and
triaged as usual. The stages, per family:

    CWE-787   write-evidence   the records themselves (core)
              reachability     the taint and entry-point labels
              call-graph       harness reachability, diff call distance
              allocation       allocation provenance (the legacy route's)
              flow-steps       the source-to-operand paths behind the labels
    CWE-416   free-evidence    the records themselves (core)
    CWE-476   null-evidence    null dereference, CWE-690 too (optional for the scan)
    CWE-190   integer-evidence integer overflow and underflow (optional for the scan)

The degraded result, per mode, when the clock runs out:

    full mode    whatever landed: records without reachability rank on their
                 tiers alone; a family whose core stage did not land has no
                 records, and the output says so
    delta mode   the same, and when the write evidence did not land, the
                 text route over the files the diff changes (tree-sitter,
                 seconds, no database) is the CWE-787 result

Every format carries `budget`: the cap, the time spent, each stage's fate
and whether the result is degraded. A degraded result is never presented as
a complete one.
"""
import time
from typing import Any, Dict, List, Optional

#: The cap on each optional stage when `--stage-timeout` is not given: a stage
#: that outruns it is dropped and the result says it is degraded, so a scan
#: always returns. Long enough for reachability on the largest corpus project;
#: flow steps ran past 28 minutes on c-blosc2 with no end in sight. The core
#: evidence stage is never capped by it (only `--budget` bounds that).
DEFAULT_STAGE_TIMEOUT = 1800.0

#: Seconds kept back from CodeQL for cull's own triage and output, at least.
PYTHON_RESERVE = 5.0
#: The share of the budget the CWE-787 family leaves for the CWE-416 core
#: stage while it runs its optional stages, in memory mode.
FAMILY_RESERVE = 0.25
#: The share CWE-787's optional stages also leave for the input-hints stage,
#: which runs next (before lifetime, null and integer): a fuzzer's dictionary
#: should not depend on how long flow steps took.
HINTS_RESERVE = 0.10

STAGES = {
    "CWE-787": [("write-evidence", ["WriteEvidence.ql"], True),
                ("reachability", ["TaintedBufferWrite.ql", "EntryPointReach.ql"], False),
                ("call-graph", ["CallGraph.ql", "FunctionSpans.ql"], False),
                ("allocation", ["DestinationAllocation.ql"], False),
                ("flow-steps", ["TaintedWriteSteps.ql", "EntryWriteSteps.ql"], False)],
    "CWE-416": [("free-evidence", ["LifetimeEvidence.ql", "DanglingEvidence.ql",
                                  "OwnershipEvidence.ql", "LinkedEvidence.ql"], True)],
    # run after the two families above, each its own optional stage
    "CWE-476": [("null-evidence", ["NullEvidence.ql", "NullFlowEvidence.ql"], True)],
    "CWE-190": [("integer-evidence", ["IntegerEvidence.ql"], True)],
}


class Budget:
    def __init__(self, seconds: float, clock=time.monotonic):
        self.seconds = float(seconds)
        self._clock = clock
        self.start = clock()
        self.reserve = 0.0            # seconds held back for work still to come
        self.stages: List[Dict[str, Any]] = []
        self.fallback: Optional[str] = None

    def elapsed(self) -> float:
        return self._clock() - self.start

    def remaining(self, core: bool = False) -> float:
        """Seconds a CodeQL step may take now. Only the database build
        (`core`), which every family needs, may use the family reserve;
        nothing may use the Python reserve."""
        left = self.seconds - self.elapsed() - min(PYTHON_RESERVE, 0.1 * self.seconds)
        if not core:
            left -= self.reserve
        return max(0.0, left)

    def record(self, family: str, stage: str, fate: str, seconds: float = 0.0) -> None:
        """`fate`: landed, timed-out, skipped (no time left), failed."""
        self.stages.append({"family": family, "stage": stage, "fate": fate,
                            "seconds": round(seconds, 1)})

    def degraded(self) -> bool:
        return self.fallback is not None or any(s["fate"] not in ("landed", "left-out")
                                                 for s in self.stages)

    def summary(self) -> Dict[str, Any]:
        return {"seconds": self.seconds, "elapsed": round(self.elapsed(), 1),
                "degraded": self.degraded(), "stages": list(self.stages),
                "fallback": self.fallback}


def merge_sarif(docs: List[Dict[str, Any]]) -> Dict[str, Any]:
    """One SARIF log from several stage logs of one pack: the first run's
    tool and properties, every run's results. The readers split results by
    the role at the end of the rule id, so which stage a result came from
    does not matter to them."""
    docs = [d for d in docs if d and d.get("runs")]
    if not docs:
        return {"version": "2.1.0", "runs": []}
    base = docs[0]
    run = dict(base["runs"][0])
    results = []
    rules, seen_rules = [], set()
    for d in docs:
        for r in d.get("runs") or []:
            results.extend(r.get("results") or [])
            for rule in ((r.get("tool") or {}).get("driver") or {}).get("rules") or []:
                if rule.get("id") not in seen_rules:
                    seen_rules.add(rule.get("id"))
                    rules.append(rule)
    tool = dict(run.get("tool") or {})
    driver = dict(tool.get("driver") or {})
    driver["rules"] = rules
    tool["driver"] = driver
    run["tool"] = tool
    run["results"] = results
    return dict(base, runs=[run])
