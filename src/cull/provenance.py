"""Stable identity for a candidate, and what a run was made of.

`candidate_id` names a place: the rule (cull's family, or another query
set's rule), the file relative to the scanned root, the line and the
enclosing function. It does not depend on the run, the order, the score or
the column, so a consumer keys dedup and feedback on it across reruns on the
same source. Two records at the same place under the same rule share it.

`run_provenance` is what a consumer compares first when two runs disagree:
the versions, the digests of the packs, the database and the diff, the
classes that ran, whether a model was consulted, what was dropped and
whether the result is degraded. `db_sha256` digests the database's source
archive by member name and content (not the directory's bytes), so the
same sources extracted twice hash the same. `seconds` is the one field
that differs between identical runs.
"""
from __future__ import annotations

import hashlib
import os
import zipfile
from typing import Any, Dict, Iterable, Mapping, Optional

from . import evidence_record as EV
from .reach import SCORE_VERSION

_QUERY_SUFFIXES = (".ql", ".qll", ".qls", ".yml")


rule_id = EV.rule_id
candidate_id = EV.candidate_id


def _digest_members(items: Iterable[tuple]) -> str:
    h = hashlib.sha256()
    for name, data_digest in sorted(items):
        h.update(name.encode("utf-8") + b"\0" + data_digest.encode("ascii") + b"\n")
    return h.hexdigest()


def _dir_items(root: str, prefix: str) -> list:
    items = []
    if os.path.isfile(root):
        with open(root, "rb") as fh:
            return [(prefix + os.path.basename(root), hashlib.sha256(fh.read()).hexdigest())]
    for base, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if not d.startswith(".") and d != "__pycache__")
        for f in files:
            if f.endswith(_QUERY_SUFFIXES) and not f.endswith(".lock.yml"):
                p = os.path.join(base, f)
                with open(p, "rb") as fh:
                    items.append((prefix + os.path.relpath(p, root).replace(os.sep, "/"),
                                  hashlib.sha256(fh.read()).hexdigest()))
    return items


def pack_sha256(queries_dir: Optional[str] = None) -> Optional[str]:
    """Every query, library, suite and pack file the scan's packs hold, by
    path and content: `queries_dir` alone when given, otherwise every
    configured pack (`cull.packs`). A pack given by reference contributes
    the reference; the engine resolves its content."""
    if queries_dir:
        items = _dir_items(queries_dir, "")
        return _digest_members(items) if items else None
    from . import packs
    items = []
    for p in packs.current().packs.values():
        if p.path is not None and os.path.exists(str(p.path)):
            # a suite file's meaning includes its pack's manifest and siblings
            root = str(p.path.parent) if p.path.is_file() else str(p.path)
            items.extend(_dir_items(root, p.name + ":"))
        elif p.target:
            items.append((p.name + ":ref", hashlib.sha256(p.target.encode()).hexdigest()))
    return _digest_members(items) if items else None


def db_sha256(db_dir: Optional[str]) -> Optional[str]:
    """The database's source archive, member by member: the same sources hash the same."""
    if not db_dir:
        return None
    zpath = os.path.join(db_dir, "src.zip")
    if not os.path.isfile(zpath):
        return None
    try:
        with zipfile.ZipFile(zpath) as z:
            items = [(i.filename, hashlib.sha256(z.read(i)).hexdigest())
                     for i in z.infolist() if not i.is_dir()]
    except (OSError, zipfile.BadZipFile):
        return None
    return _digest_members(items)


def file_sha256(path: Optional[str]) -> Optional[str]:
    if not path or not os.path.isfile(path):
        return None
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def classes(a) -> list:
    without = set(getattr(a, "without", None) or [])
    with_ = set(getattr(a, "with_", None) or [])
    out = ["memory-safety"]
    if "null" not in without:
        out.append("null")
    if "integer" not in without:
        out.append("integer" if "integer" in with_ else "integer-memory")
    out += ["extra:%s" % q for q in getattr(a, "extra_queries", None) or []]
    return out


def run_provenance(a, meta: Mapping[str, Any], recs, seconds: float) -> Dict[str, Any]:
    from . import __version__
    from .report import analysis
    flow = meta.get("provenance") or {}
    bud = meta.get("budget") or {}
    ana = analysis(meta) or {}
    return {
        "cull_version": __version__,
        "codeql_version": flow.get("engine_version"),
        "pack_sha256": pack_sha256(),
        "db_sha256": db_sha256(getattr(a, "codeql_db", None)),
        "diff_sha256": file_sha256(getattr(a, "diff", None)),
        "entry": list(getattr(a, "entry", None) or ["LLVMFuzzerTestOneInput", "main"]),
        "classes": classes(a),
        "evidence_version": EV.EVIDENCE_VERSION,
        "escalate": int(getattr(a, "escalate", None) or 0),
        "dropped": sum(1 for r in recs if r.get("verdict") == "DROP"),
        "degraded": bool(bud.get("degraded") or ana.get("degraded")),
        "score_version": SCORE_VERSION,
        # records per reach tier; "null" counts the ones with no entry point to walk from
        "reach_tiers": {("null" if k is None else k): v for k, v in
                        ((meta.get("reach_tiers") or {}).get("tiers") or {}).items()} or None,
        "stage_timeout": getattr(a, "stage_timeout", None),
        "seconds": round(float(seconds), 1),
    }
