"""Flow from the diff's changed lines (delta scan).

A diff that introduces a bug often changes how a value is computed (a length
parsed differently, a guard removed) while the write that overflows sits
calls away. `DiffFlow.ql` follows taint from every expression on a changed
line to the values that decide each write or read cull models (its index,
length, offset or loop bound), with the same extra steps the reachability
queries take. A site it reaches is `diff-flow` in `cull.scoping`, the band
right after the changed functions themselves.

The query needs the changed lines, and CodeQL has no input but the
database, so the pack is copied to a temporary directory with the lines
written into `ChangedLines.qll`, and the query runs from there.
"""
import json
import shutil
import tempfile
from pathlib import Path
from typing import Dict, Mapping, Set, Tuple

from .flowsources.codeql import pack_dir


def _quote(s: str) -> str:
    return '"%s"' % s.replace("\\", "\\\\").replace('"', '\\"')


def qll(changed: Mapping[str, Set[int]]) -> str:
    """`ChangedLines.qll` holding the diff's lines."""
    parts = ["  path = %s and line in [%s]" % (_quote(p), ", ".join(str(n) for n in sorted(lines)))
             for p, lines in sorted(changed.items()) if lines]
    body = "\n  or\n".join(parts) if parts else "  none()"
    return ("/** The diff's changed lines, written by cull.difflow. */\n"
            "predicate changedLine(string path, int line) {\n%s\n}\n" % body)


def prepare(changed: Mapping[str, Set[int]]) -> Tuple[str, str]:
    """A temporary copy of cull's CWE-787 pack with the changed lines in it.
    Returns (the query to run, the directory to remove afterwards)."""
    src = pack_dir("CWE-787")
    if src is None:
        raise ValueError("no evidence pack is configured for CWE-787")
    tmp = tempfile.mkdtemp(prefix="cull-diffflow-")
    dst = Path(tmp) / Path(src).name
    shutil.copytree(str(src), str(dst),
                    ignore=shutil.ignore_patterns(".cache", "*.qlx", "__pycache__"))
    (dst / "ChangedLines.qll").write_text(qll(changed))
    return str(dst / "DiffFlow.ql"), tmp


def sites(doc, unescape) -> Set[Tuple[str, int]]:
    """The (path, line) of every access a changed line's value reaches."""
    out = set()
    for run in (doc or {}).get("runs") or []:
        for res in run.get("results") or []:
            if not str(res.get("ruleId", "")).endswith("/diff-flow"):
                continue
            try:
                obj = json.loads(unescape((res.get("message") or {}).get("text") or ""))
            except ValueError:
                continue
            out.add((obj["path"], int(obj["line"])))
    return out
