"""The tree-sitter walker, as a `FlowSource`.

`cull.discover` came first and predates the layer-1 protocol: `cull scan` called
it directly, and it was the only way candidates were ever produced. It is now
a fallback flow source, which is a demotion in preference and not in
usefulness.

It is the weakest source and it is the only one that always runs. It needs no
engine, no database and no build, it sees every file on disk including the ones a
`--build-mode=none` extraction drops, and it reports no path at all. That last
part is the whole reason CodeQL exists in this project, and the first part is the
reason this still ships: on gzip 1.13 a no-build CodeQL database contains 58.3%
of the write sinks the source tree holds, so a
run with CodeQL alone is a run that cannot see two fifths of the sinks. Merging
the two is how a scan gets both the inter-procedural paths and the coverage.

What it cannot do is unchanged by the wrapping: every candidate has an empty
path, and a capacity that lives in another frame stays invisible to it.
"""
from __future__ import annotations

import hashlib
from pathlib import Path
from typing import List

from .. import discover as D
from ..contracts import SCHEMA_VERSIONS


class TreeSitterFlowSource:
    """Every write sink in every file, one function at a time, no paths."""

    name = "tree-sitter"
    languages = ("c",)
    cwe_classes = ("CWE-787",)

    def __init__(self, extensions=D.DEFAULT_EXTENSIONS, include=(), exclude=(), jobs=1):
        self.extensions = tuple(extensions)
        self.include = tuple(include)
        self.exclude = tuple(exclude)
        self.jobs = jobs
        self._diagnostics: List[str] = []
        #: analysis units built along the way, kept so a caller that wants the
        #: function bodies does not have to parse every file a second time.
        self.units = []

    # -- protocol ----------------------------------------------------------

    def available(self):
        try:
            import tree_sitter                      # noqa: F401
            import tree_sitter_c                    # noqa: F401
        except Exception as exc:
            return "tree-sitter is not importable: %s: %s" % (type(exc).__name__, exc)
        return None

    def version(self):
        try:
            import tree_sitter
            return "tree-sitter %s" % getattr(tree_sitter, "__version__", "?")
        except Exception:
            return "unknown"

    def diagnostics(self):
        return tuple(self._diagnostics)

    def candidates(self, root, cwe_class="CWE-787"):
        why = self.available()
        if why:
            self._diagnostics.append(why)
            return
        if cwe_class not in self.cwe_classes:
            self._diagnostics.append(
                "tree-sitter discovery models CWE-787 only, not %s" % cwe_class)
            return
        root = Path(root)
        provenance = {
            "flow_source": self.name,
            "engine_version": self.version(),
            # No query asked the question: the walker IS the question. Recording a
            # pack name here would make this look like a provenance a calibration
            # could be keyed to independently of the walker's own version.
            "query_pack": "-",
            "query_pack_version": "-",
            "enricher": None,
            "enricher_version": None,
            "schema_version": "%s %s" % (cwe_class,
                                         SCHEMA_VERSIONS.get(cwe_class, "unknown")),
        }
        files = list(D.iter_files(root, self.extensions, self.include, self.exclude))
        for abspath, rel in files:
            units, err = D.scan_file(abspath, rel)
            if err:
                self._diagnostics.append("%s: %s" % (rel, err))
                continue
            for unit in units:
                self.units.append(unit)
                for cand in unit["candidates"]:
                    yield {
                        "candidate_id": self._id(rel, cand),
                        "language": "c",
                        "cwe_class": cwe_class,
                        "sink": {"uri": rel, "start_line": cand["line"],
                                 "start_column": cand["col"],
                                 "end_column": cand["col"], "expr": cand["expr"]},
                        # Empty, and not because nothing was found: this source has
                        # no inter-procedural story to tell. `Candidate.path` allows
                        # it, and layer 2 must not read an empty path as "the value
                        # came from nowhere".
                        "path": [],
                        "provenance": dict(provenance),
                        "extra": {"kind": cand["kind"], "callee": cand.get("callee"),
                                  "in_loop": cand.get("in_loop"),
                                  "function": unit["function"],
                                  "function_line": unit["function_line"],
                                  "allocations": [], "allocation": None},
                    }

    # -- internals ---------------------------------------------------------

    @staticmethod
    def _id(rel, cand):
        digest = hashlib.sha1()
        digest.update(("tree-sitter|%s|%d|%d|%s"
                       % (rel, cand["line"], cand["col"], cand["kind"])).encode("utf-8"))
        return digest.hexdigest()[:16]
