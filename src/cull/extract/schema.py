"""The evidence schemas, as something that runs.

`cull.contracts` declares `EvidenceSchema` as a protocol and lists the field
paths. This module is the implementation layer 2 is actually checked against,
enforced at the layer boundary rather than described.

What validation is, and what it is not
--------------------------------------
`validate()` answers ONE question: is this object a well-formed CWE-787 state.
It does not answer whether the state settles anything.

Those are routinely confused and the difference decides what happens to a
candidate. A state whose `sink.dest_capacity` is null is CORRECT AND INCOMPLETE:
the extractor looked, could not establish the capacity, and said so. That is the
normal output of layer 2 on real code, it carries a machine-readable refusal
code, and it is exactly what layer 3 is for. A state with no `extraction` block
at all, or with `sink` missing, is BROKEN: nothing downstream can read it, and
asking a model about it spends a request to learn nothing.

So: nullable evidence fields must be PRESENT and may be null. Envelope fields
must be present, non-null and of the right type. A non-empty return means the
state does not go to layer 3, which for a broken state is the point, and for an
incomplete one would be a bug in this file.
"""
from __future__ import annotations

from typing import Any, Mapping, Sequence, Tuple

from ..contracts import (CWE89_OPTIONAL, CWE89_REQUIRED, CWE787_MODEL_REQUIRED,
                         CWE787_OPTIONAL, CWE787_REQUIRED, SCHEMA_VERSIONS)


def _get(obj, dotted):
    """(found, value) for a dotted path. `found` distinguishes an absent key from
    a key whose value is None, which is the whole distinction this module turns
    on."""
    cur = obj
    for part in dotted.split("."):
        if not isinstance(cur, Mapping) or part not in cur:
            return False, None
        cur = cur[part]
    return True, cur


class _Schema:
    """Shared machinery. Subclasses supply the field sets and the type rules."""

    cwe_class = ""
    required: Tuple[str, ...] = ()
    optional: Tuple[str, ...] = ()
    #: paths that must be present AND non-null, with the type they must have
    envelope: Mapping[str, Any] = {}

    @property
    def version(self):
        return SCHEMA_VERSIONS.get(self.cwe_class, "unknown")

    def validate(self, evidence) -> Sequence[str]:
        """Dotted paths that are missing or malformed. Empty means well formed.

        Never raises and never repairs, including on input that is not a mapping
        at all: a caller that hands this a None gets `["<root>"]` back, not a
        `TypeError` from inside the validator.
        """
        if not isinstance(evidence, Mapping):
            return ["<root>"]
        bad = []
        for path in self.required:
            found, _ = _get(evidence, path)
            if not found:
                bad.append(path)
        for path, kinds in self.envelope.items():
            found, value = _get(evidence, path)
            if not found:
                if path not in bad:
                    bad.append(path)
                continue
            if value is None or not isinstance(value, kinds):
                bad.append(path)
        return bad


class CWE787Schema(_Schema):
    """Out-of-bounds writes. The class the C extractor emits."""

    cwe_class = "CWE-787"
    required = CWE787_REQUIRED
    optional = CWE787_OPTIONAL
    envelope = {
        "suspected_cwe": str,
        "language": str,
        "is_test_file": bool,
        "flow_path": (list, tuple),
        "bounds_checks_on_path": (list, tuple),
        "extraction.sufficient": bool,
        "extraction.missing": (list, tuple),
        # The numeric model is what `decide()` reads and nothing else. A state
        # without it cannot be routed at all, so its absence is structural.
        "extraction.model": Mapping,
    }

    def validate(self, evidence) -> Sequence[str]:
        bad = list(super().validate(evidence))
        found, model = _get(evidence, "extraction.model")
        if found and isinstance(model, Mapping):
            for key in CWE787_MODEL_REQUIRED:
                if key not in model:
                    bad.append("extraction.model.%s" % key)
        return bad


class CWE89Schema(_Schema):
    """SQL injection. No capacity, no numeric model, and no arithmetic stage:
    whether a sanitizer neutralises an injection is a semantic judgment, so every
    candidate goes to layer 3 and there is nothing for `decide()` to read."""

    cwe_class = "CWE-89"
    required = CWE89_REQUIRED
    optional = CWE89_OPTIONAL
    envelope = {
        "suspected_cwe": str,
        "language": str,
        "is_test_file": bool,
        "flow_path": (list, tuple),
        "sanitizers_on_path": (list, tuple),
    }


SCHEMAS = {"CWE-787": CWE787Schema(), "CWE-89": CWE89Schema()}


def schema_for(cwe_class):
    """The schema for a CWE class, or None when cull models no evidence for it.

    None is not an error and must not be treated as one: it means the pair is
    unsupported, which is reported rather than silently skipped.
    """
    return SCHEMAS.get(cwe_class)
