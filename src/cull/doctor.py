"""`cull doctor`: which backends are here, at what version, and what each enables.

The last section is the one that matters operationally. Cull's thresholds were
fitted to evidence from ONE pipeline (`cull.registry`), so a
user needs to know, before a scan rather than after it, whether the combination
they are about to run has a calibration behind it. A backend being present is
not the same as its output being calibrated, and this is where the difference is
stated out loud.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

from . import __version__
from .flowsources.codeql import find_codeql, pack_dir

# The one calibration that exists. It was fitted on Juliet, to states produced by
# the tree-sitter walker and the C extractor, answered by jev-1.13.0
#. Nothing else in this project has a fitted
# threshold, and saying so is the point of this table.
CALIBRATIONS = (
    {
        "cwe": "CWE-787",
        "flow_source": "tree-sitter",
        "query_pack": "-",
        "enricher": "c-oob-write",
        "judge": "jev-1.13.0",
        "id": "juliet-v3",
        "note": "fitted on Juliet, whose paths never leave the frame",
    },
)


def _tree_sitter():
    try:
        import tree_sitter
        import tree_sitter_c  # noqa: F401  # the grammar, not just the binding
    except Exception as exc:                       # pragma: no cover - import shape
        return None, "absent (%s)" % type(exc).__name__
    return getattr(tree_sitter, "__version__", "?"), None


def _typesafe():
    try:
        import typesafe                            # noqa: F401
    except Exception:
        return None, "absent"
    version = getattr(sys.modules["typesafe"], "__version__", "?")
    if not os.environ.get("TYPESAFE_API_KEY"):
        return version, "present, but TYPESAFE_API_KEY is not set"
    return version, None


def pack_version(pack):
    """The query pack's version, read from its manifest rather than restated here.

    A version this file hardcoded would drift from the pack the moment the pack
    changed, and it is the version a calibration is keyed to: a wrong one here
    would tell a user their provenance is calibrated when it is not.
    """
    if pack is None:
        return None
    manifest = pack / "qlpack.yml"
    if not manifest.is_file():
        return None
    for line in manifest.read_text().splitlines():
        if line.startswith("version:"):
            return line.split(":", 1)[1].strip()
    return None


def _codeql():
    exe = find_codeql()
    if exe is None:
        return None, None, "absent"
    from . import engine
    try:
        version = engine.codeql_version(exe) or "?"
    except Exception:                              # pragma: no cover - engine shape
        version = "?"
    return exe, version, None


def packs_report():
    """`cull packs`: every configured pack and front-end plugin, and where
    the configuration came from."""
    from . import packs as _packs
    from .frontend import available
    cfg = _packs.current()
    out = ["configuration: %s" % " < ".join(cfg.sources), ""]
    rows = [("name", "kind", "language/families", "default", "source")] + _packs.describe(cfg)
    widths = [max(len(r[i]) for r in rows) for i in range(4)]
    for r in rows:
        out.append("  " + "  ".join(r[i].ljust(widths[i]) for i in range(4)) + "  " + r[4])
    if cfg.home is not None:
        out += ["", "home: %s%s" % (cfg.home, " (offline)" if cfg.offline else "")]
    fes = available()
    out += ["", "front-end plugins: %s" % (", ".join(sorted(fes)) or "none")]
    return "\n".join(out) + "\n"


def report():
    """The doctor report as text. Never raises: a probe that fails is a row that
    says so, not a traceback."""
    rows = []

    ts_version, ts_why = _tree_sitter()
    rows.append(("tree-sitter-c", ts_version or "-", "absent" if ts_why else "present",
                 ts_why or "layer 1 fallback: single-function discovery, no paths"))

    exe, ql_version, ql_why = _codeql()
    if ql_why:
        rows.append(("codeql", "-", "absent",
                     "runs every query pack. Put it on PATH or set CULL_CODEQL_HOME; "
                     "cull does not ship it"))
    else:
        rows.append(("codeql", ql_version, "present",
                     "runs the configured query packs (%s)" % exe))
    from . import packs as _packs
    cfg = _packs.current()
    for fam in ("CWE-787", "CWE-416", "CWE-476", "CWE-190"):
        pack = pack_dir(fam)
        has_pack = pack is not None and (Path(pack) / "qlpack.yml").is_file()
        rows.append(("evidence " + fam, (pack_version(pack) if has_pack else None) or "-",
                     "present" if has_pack else "none",
                     "%s at %s" % (cfg.evidence_pack(fam).name, pack) if has_pack
                     else ("no evidence pack configured: writes are decided on the text route"
                           if fam == "CWE-787" else
                           "no evidence pack configured: the family's stages do not run")))
    n_cand = sum(1 for p in cfg.packs.values() if p.kind == "candidates")
    n_def = sum(1 for p in cfg.packs.values() if p.kind == "candidates" and p.default)
    rows.append(("candidate packs", "-", "present" if n_cand else "none",
                 "%d configured, %d run by default (`cull packs` lists them)" % (n_cand, n_def)))

    from .frontend import doctor_rows
    fe_rows = doctor_rows()
    rows.extend(fe_rows or [("front-end plugins", "-", "none",
                             "would add `--from NAME`: a package registered under the "
                             "cull.frontends entry points, or a [frontends] entry in a "
                             "configuration")])

    ts_sdk, sdk_why = _typesafe()
    rows.append(("typesafe-sdk", ts_sdk or "-", "absent" if sdk_why == "absent" else "present",
                 sdk_why if sdk_why and sdk_why != "absent"
                 else ("layer 3: narrow judgment on refused candidates"
                       if ts_sdk else "layer 3 unavailable: every refusal reports UNDETERMINED")))

    width = max(len(r[0]) for r in rows)
    out = ["cull %s" % __version__, ""]
    for name, version, state, note in rows:
        out.append("  %-*s  %-9s %-8s %s" % (width, name, version, state, note))

    out.append("")
    out.append("  calibration")
    for cal in CALIBRATIONS:
        out.append("    %-8s %s + %s, answered by %s -> %s"
                   % (cal["cwe"], cal["flow_source"], cal["enricher"], cal["judge"], cal["id"]))
        out.append("             %s" % cal["note"])
    out.append("    %-8s any CodeQL evidence pack -> NONE. Judged verdicts on its"
               % "CWE-787")
    out.append("             candidates are withheld: no calibration covers that provenance.")
    out.append("")
    return "\n".join(out) + "\n"
