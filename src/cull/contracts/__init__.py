"""The layer boundaries, as types. No implementations live here.

This module is the part of cull's layer contracts a type checker can read. Every name below is a `typing.Protocol` or a
`TypedDict`: importing this package pulls in nothing, runs nothing, and calls
nothing. A component satisfies a protocol structurally, by having the members,
so an adapter does not import anything from here in order to be one.

The load-bearing rule, restated where it is enforced: **evidence is keyed by CWE
class, not by language.** `EvidenceSchema` is parameterised by `cwe_class` alone.
A Rust extractor and a C extractor for CWE-787 fill the same shape. Language is
carried on the candidate and decides how the shape gets populated, never what is
in it. That is what makes layers 3 and 4 reusable across languages, and it is why
`cull.judge.schemas.build_questions` takes a CWE and nothing else.

Nothing in `cull.discover`, `cull.extract`, `cull.judge`, `cull.compose` or
`cull.report` imports this package today. These are the contracts the next
adapters are built against; the tree-sitter path predates them and follows
the same terms.
"""
from __future__ import annotations

from typing import (Any, Iterator, Mapping, Optional, Protocol, Sequence, Tuple,
                    TypedDict, runtime_checkable)

__all__ = [
    "PathStep", "SinkLocation", "Provenance", "Candidate",
    "FlowSource", "Enricher", "EvidenceSchema", "Registry",
    "CWE787_REQUIRED", "CWE787_OPTIONAL", "CWE787_MODEL_REQUIRED",
    "CWE787_MODEL_OPTIONAL", "CWE89_REQUIRED", "CWE89_OPTIONAL",
    "SCHEMA_VERSIONS",
]


# --------------------------------------------------------------------- data

class PathStep(TypedDict):
    """One location on an inter-procedural flow path, in SARIF terms.

    `message` is the engine's own label for the step and may be the empty string.
    Columns are 1-based, like SARIF's and like `cull.discover`'s.

    CodeQL emits DUPLICATE ADJACENT LOCATIONS at call nodes: the argument at the
    call site and the parameter it binds to are reported as two steps with the
    same `uri`, `start_line` and `start_column`. A reader that counts steps, or
    that pairs steps into edges, must collapse runs of adjacent locations that
    agree on `(uri, start_line, start_column)` before doing either. Path length
    is not a reliable quantity until it has.
    """
    uri: str
    start_line: int
    start_column: int
    end_column: int
    message: str


class SinkLocation(TypedDict):
    """Where the write or the query happens, and the text of it."""
    uri: str
    start_line: int
    start_column: int
    end_column: int
    expr: str


class Provenance(TypedDict):
    """What produced a finding. Every finding carries one. An unrecognised
    provenance means the
    calibrated verdict is WITHHELD, not that it is assumed to apply."""
    flow_source: str          # `FlowSource.name`, e.g. "codeql", "tree-sitter"
    engine_version: str       # the engine's own version string, verbatim
    query_pack: str           # pack identity, e.g. "cull/cpp-cwe787"
    query_pack_version: str   # pack version, verbatim
    enricher: Optional[str]   # `Enricher.name`, or None when none ran
    enricher_version: Optional[str]
    schema_version: str       # `EvidenceSchema.version` the evidence validated against


class Candidate(TypedDict):
    """What a `FlowSource` yields: a sink plus the path that reaches it.

    `path` is ordered source-first, sink-last, and may be empty for a source
    that has no inter-procedural story to tell (the tree-sitter fallback). It is
    NOT evidence: layer 2 turns it into evidence.
    """
    candidate_id: str
    language: str             # "c", "cpp", "python", "rust", ...
    cwe_class: str            # "CWE-787", "CWE-89", ...
    sink: SinkLocation
    path: Sequence[PathStep]
    provenance: Provenance
    extra: Mapping[str, Any]  # engine-specific, never read by layers 3 or 4


# ---------------------------------------------------------------- protocols

@runtime_checkable
class FlowSource(Protocol):
    """Layer 1. Produces candidates with inter-procedural paths.

    Language and tool specific by design. `available()` returns None when the
    backend can run and a human-readable reason when it cannot; a source that
    cannot run must say so rather than yield nothing, because a backend that
    fails quietly is indistinguishable from a clean codebase.

    `candidates()` must not raise for analysis failure. It reports failure by
    yielding nothing and having `diagnostics()` non-empty.
    """

    name: str
    languages: Tuple[str, ...]
    cwe_classes: Tuple[str, ...]

    def available(self) -> Optional[str]: ...

    def version(self) -> str: ...

    def candidates(self, root: str, cwe_class: str) -> Iterator[Candidate]: ...

    def diagnostics(self) -> Sequence[str]: ...


@runtime_checkable
class Enricher(Protocol):
    """Layer 2, the language-specific half. Optional.

    Takes a candidate and the source text it points into, and returns the
    evidence fields that the flow source did not supply and that the CWE class's
    question set asks about. The return is merged into the evidence object; it
    must use the schema's own field names and must not invent new ones.

    It is OPTIONAL because it is not always needed. For CWE-89 in Python an
    enricher may return `{}`: a taint engine already reports the source
    expression, the sink expression and the sanitizers on the path, which is
    everything the CWE-89 question set reads. For CWE-787 in C it does nearly all
    the work, because no taint engine reports a destination capacity.

    An enricher that cannot establish a field omits it. It never guesses: an
    absent field is a refusal, a wrong field is a confident wrong verdict.
    """

    name: str
    version: str
    language: str
    cwe_class: str

    def enrich(self, candidate: Candidate, source: str) -> Mapping[str, Any]: ...


@runtime_checkable
class EvidenceSchema(Protocol):
    """Layer 2's output contract. Versioned, one per CWE class, language-free.

    `required` and `optional` are dotted field paths into the evidence object.
    `validate()` returns the dotted paths that are missing or malformed and
    returns an EMPTY sequence when the object may go to layer 3. It never raises
    and never repairs. A non-empty return is layer 2 refusing: the candidate goes
    to escalation as raw source, not to the judge with holes in it.

    `version` changes whenever a required field is added, removed or redefined,
    and a version change invalidates every threshold fitted against the old one.
    """

    cwe_class: str
    version: str
    required: Tuple[str, ...]
    optional: Tuple[str, ...]

    def validate(self, evidence: Mapping[str, Any]) -> Sequence[str]: ...


@runtime_checkable
class Registry(Protocol):
    """Resolves `(language, cwe_class)` to the components that handle it.

    `flow_sources()` returns them in preference order, best first, and may return
    several: layer 2 merges duplicate hits across sources. An empty return means
    the pair is not supported, which is reported, not silently skipped.

    `calibration_id()` is the provenance gate. It returns the identifier of the
    calibration that was fitted to evidence of exactly this provenance, or None
    when there is none, in which case layer 4 emits per-question probabilities
    and WITHHOLDS the composed verdict.
    """

    def flow_sources(self, language: str, cwe_class: str) -> Sequence[FlowSource]: ...

    def enricher(self, language: str, cwe_class: str) -> Optional[Enricher]: ...

    def schema(self, cwe_class: str) -> Optional[EvidenceSchema]: ...

    def calibration_id(self, provenance: Provenance) -> Optional[str]: ...


# ------------------------------------------------------- the two field sets
#
# Derived from the code, not designed here.  CWE-787 is what
# `cull.extract.extract_c.FuncExtractor.extract()` emits and what
# `cull.extract.decision.decide()` and the CWE-787 questions in
# `cull.judge.schemas.build_questions` read.  CWE-89 is what the CWE-89
# questions read.

CWE787_REQUIRED: Tuple[str, ...] = (
    "suspected_cwe",
    "language",
    "is_test_file",
    "source.expr",
    "source.origin",
    "sink.expr",
    "sink.operation",
    "sink.dest_capacity",
    "sink.write_length_expr",
    "flow_path",
    "bounds_checks_on_path",
    "extraction.sufficient",
    "extraction.confidence",
    "extraction.missing",
    "extraction.model",
)

CWE787_OPTIONAL: Tuple[str, ...] = (
    "sink.capacity_arithmetic",
    "extraction.notes",
    "function_name",
)

# `extraction.model` is the numeric half.  `decide()` reads cap_bytes, start_off,
# write_bytes, capacity_runtime_computed and relation, and reads
# write_bytes_upper only when asked for the upper bound.
CWE787_MODEL_REQUIRED: Tuple[str, ...] = (
    "cap_bytes",
    "start_off",
    "write_bytes",
    "capacity_runtime_computed",
    "comparison_decidable",
)

CWE787_MODEL_OPTIONAL: Tuple[str, ...] = (
    "write_bytes_upper",
    "dest_object",
    "storage",
    "operation",
    "risk",
    "relation",
    "unbounded_symbols",
)

CWE89_REQUIRED: Tuple[str, ...] = (
    "suspected_cwe",
    "language",
    "is_test_file",
    "source.expr",
    "source.origin",
    "sink.expr",
    "sink.operation",
    "flow_path",
    "sanitizers_on_path",
)

CWE89_OPTIONAL: Tuple[str, ...] = (
    "extraction.notes",
)

# Bumping any of these invalidates every threshold fitted against the old value.
SCHEMA_VERSIONS: Mapping[str, str] = {
    "CWE-787": "1.0.0",
    "CWE-89": "1.0.0",
}
