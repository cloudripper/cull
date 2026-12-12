"""cull: point it at a repository, get memory-safety findings.

The engine, each stage a subpackage or module here:

    discover    walk the tree, parse C, enumerate candidate write sinks
    flowsources drive CodeQL (or read its SARIF): databases, packs, stages
    extract     turn the evidence the packs emit into records, and settle
                what the arithmetic can prove
    judge       an optional narrow judgment on what the arithmetic refused
    compose     turn the narrow judgments into one probability
    report      text, JSON, case files and SARIF 2.1.0

Query packs and front-end plugins are not part of the engine: `packs` loads
them from configuration, and `frontend` is the plugin interface.
"""

__version__ = "1.0.0"
