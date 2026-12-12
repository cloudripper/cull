"""Layer 1: flow sources. What produces candidates, and with what fidelity.

Layer 1 is split in two. This package is
the first half: things that answer "where might a write go wrong, and what path
reaches it". It does not decide anything, it does not read source text, and it
never produces evidence. That is layer 2's job.

Two sources live here:

* `sarif.SarifFlowSource` reads a SARIF file somebody else produced. This is the
  primary CI path, not a convenience: a pipeline that already runs CodeQL should
  hand over the SARIF it has rather than build a second database.
* `codeql.CodeQLFlowSource` drives the CodeQL CLI to produce that SARIF itself,
  then reads it with the same reader. Drive and ingest differ in where the SARIF
  came from and in nothing else, which is why the second is written in terms of
  the first.

* `treesitter.TreeSitterFlowSource` wraps the walker in `cull.discover`: the
  weakest source and the only one that always runs. No engine, no database, no
  build, every file on disk, and no path whatever.

`merge.merge_candidates` puts them together. Running CodeQL alone misses the
sinks a no-build database drops -- 41.7% of them on gzip 1.13 -- and running
tree-sitter alone misses every path, so the useful configuration is both, merged,
which is what `--flow-source all` does.
"""
from .sarif import SarifFlowSource, read_sarif
from .codeql import CodeQLFlowSource, pack_dir
from .treesitter import TreeSitterFlowSource
from .merge import (enrich_with_allocations, enrich_with_reachability,
                    merge_candidates)

__all__ = ["SarifFlowSource", "read_sarif", "CodeQLFlowSource", "pack_dir",
           "TreeSitterFlowSource", "merge_candidates", "enrich_with_allocations",
           "enrich_with_reachability"]
