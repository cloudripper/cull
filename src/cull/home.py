"""The cull home: every pack and front-end plugin a scan needs, in one
relocatable directory, and `cull.lock`, the record of exactly what is in it.

    <home>/
      cull.lock         JSON: every pack and plugin, its source, its pin, its hashes
      packs/<slug>/     CodeQL packs (offline scans pass packs/ as --additional-packs)
      site/             Python wheels unpacked (offline runs put it on sys.path)
      site-src/<slug>/  Python source trees of front-end plugins
      codeql/           CodeQL's package and compile caches (--common-caches)

Every path the lock records is relative to the home, so the directory can be
copied or mounted anywhere. The home is chosen by `--home DIR`, else
`CULL_HOME`, else `~/.cull`.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

LOCK_NAME = "cull.lock"
LOCK_VERSION = 1
#: never copied into the home, never hashed
SKIP_DIRS = {".git", "__pycache__", ".pytest_cache"}
#: CodeQL's per-pack folder: only its `libraries` (a compiled registry pack's
#: embedded dependencies) is content; the rest is CodeQL's working state
CODEQL_DIR = ".codeql"
#: files a CodeQL tool writes into a pack, left out of its content hash
_TOOL_FILES = {"codeql-pack.lock.yml"}


class HomeError(RuntimeError):
    """The home is missing something a run needs."""


def default_home() -> Path:
    return Path(os.environ.get("CULL_HOME") or Path.home() / ".cull").expanduser()


def resolve_home(arg: Optional[str]) -> Path:
    return (Path(arg).expanduser() if arg else default_home()).resolve()


def packs_dir(home: Path) -> Path:
    return Path(home) / "packs"


def site_dir(home: Path) -> Path:
    return Path(home) / "site"


def caches_dir(home: Path) -> Path:
    return Path(home) / "codeql"


# -- hashing -----------------------------------------------------------------

def file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _files(root: Path, skip_tool_files: bool) -> Iterable[Path]:
    for base, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        if Path(base).name == CODEQL_DIR:
            dirs[:] = [d for d in dirs if d == "libraries"]
            continue                       # its own files are working state
        for f in sorted(files):
            if f.endswith((".pyc", ".pyo", ".qlx")):
                continue
            if skip_tool_files and f in _TOOL_FILES and Path(base) == Path(root):
                continue
            yield Path(base) / f


def tree_sha256(path: Path, skip_tool_files: bool = True) -> str:
    """The content of a file, or of a directory by relative path and content."""
    path = Path(path)
    if path.is_file():
        return file_sha256(path)
    h = hashlib.sha256()
    for f in _files(path, skip_tool_files):
        rel = f.relative_to(path).as_posix()
        h.update(rel.encode() + b"\0" + file_sha256(f).encode() + b"\n")
    return h.hexdigest()


def record_sha256(site: Path, dist_info: str) -> str:
    """The files one unpacked wheel installed, by its RECORD."""
    rec = Path(site) / dist_info / "RECORD"
    h = hashlib.sha256()
    names = []
    for line in rec.read_text(encoding="utf-8").splitlines():
        name = line.split(",", 1)[0]
        if name and not name.endswith("/RECORD") and not name.endswith((".pyc",)):
            names.append(name)
    for name in sorted(names):
        p = Path(site) / name
        h.update(name.encode() + b"\0" + (file_sha256(p) if p.is_file() else "missing").encode()
                 + b"\n")
    return h.hexdigest()


# -- the lock ----------------------------------------------------------------

def empty_lock() -> Dict[str, Any]:
    from . import __version__
    return {"lock_version": LOCK_VERSION, "cull_core": __version__, "codeql": None,
            "packs": [], "frontends": []}


def read_lock(path: Path) -> Dict[str, Any]:
    try:
        doc = json.loads(Path(path).read_text(encoding="utf-8"))
    except OSError:
        raise HomeError("no lock at %s: run `cull fetch` first" % path)
    except ValueError as e:
        raise HomeError("%s is not a valid lock: %s" % (path, e))
    if doc.get("lock_version") != LOCK_VERSION:
        raise HomeError("%s is lock version %r; this cull-core reads version %d"
                        % (path, doc.get("lock_version"), LOCK_VERSION))
    return doc


def write_lock(path: Path, doc: Dict[str, Any]) -> None:
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    tmp = Path(str(path) + ".tmp")
    tmp.write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def lock_path(home: Path) -> Path:
    return Path(home) / LOCK_NAME


# -- the leak check ------------------------------------------------------------

def leak_check(home: Path, strict: bool, extra_secrets: Iterable[str] = ()) -> Tuple[List[str], List[str]]:
    """(errors, warnings) for everything written under the home.

    A credential cull knows of (from the environment or a credentials file)
    found anywhere in the home is always an error. Token-shaped strings, and
    the home's own absolute path outside the CodeQL caches (which makes the
    home not relocatable), are warnings, or errors under `strict`."""
    from . import auth
    home = Path(home).resolve()
    known = [s.encode() for s in set(auth.secrets()) | set(extra_secrets) if len(s) >= 6]
    abs_home = str(home).encode()
    errors: List[str] = []
    warnings: List[str] = []
    for base, dirs, files in os.walk(home):
        dirs[:] = [d for d in dirs if d != "__pycache__"]
        in_cache = Path(base).resolve().is_relative_to(caches_dir(home).resolve()) \
            if hasattr(Path, "is_relative_to") else str(Path(base).resolve()).startswith(
                str(caches_dir(home).resolve()))
        for f in files:
            p = Path(base) / f
            try:
                data = p.read_bytes()
            except OSError:
                continue
            rel = p.relative_to(home).as_posix()
            if any(s in data for s in known):
                errors.append("%s holds a credential from this environment" % rel)
                continue
            shapes = auth.token_shaped(data)
            if shapes:
                warnings.append("%s holds token-shaped text (%s)" % (rel, ", ".join(shapes)))
            if not in_cache and abs_home in data:
                warnings.append("%s holds the home's absolute path; the home is not "
                                "relocatable" % rel)
    if strict:
        errors.extend(warnings)
        warnings = []
    return errors, warnings


# -- the offline check --------------------------------------------------------

def check(home: Path, strict: bool = False, lock: Optional[Path] = None,
          codeql: Optional[str] = None) -> Tuple[List[str], List[str]]:
    """(problems, notes) for an offline run from `home`. Problems are things
    a scan would miss; with `strict` the CodeQL engine, every pack's
    dependencies and the leak check are verified too."""
    home = Path(home)
    problems: List[str] = []
    notes: List[str] = []
    if not home.is_dir():
        return ["no cull home at %s: run `cull fetch --home %s`" % (home, home)], notes
    try:
        doc = read_lock(lock or lock_path(home))
    except HomeError as e:
        return [str(e)], notes
    from . import qlpack
    for e in doc.get("packs") or []:
        root = home / e["root"]
        target = home / e["path"]
        if not target.exists():
            problems.append("pack %s: %s is missing" % (e["name"], e["path"]))
            continue
        got = tree_sha256(root)
        if got != e.get("installed_sha256"):
            problems.append("pack %s: %s changed since `cull fetch` (sha256 %s, locked %s)"
                            % (e["name"], e["root"], got[:12], str(e.get("installed_sha256"))[:12]))
        api = (qlpack.read(qlpack.find_root(target, root) or root).get("cull") or {}).get("api")
        if api is not None and api not in qlpack.SUPPORTED_PACK_API:
            problems.append("pack %s: cull api %r; this cull-core reads %s"
                            % (e["name"], api, ", ".join(map(str, qlpack.SUPPORTED_PACK_API))))
    from . import packs as P
    try:
        P.check_conflicts([(e["name"], e["source"], home / e["root"], e.get("kind"),
                            e.get("families") or []) for e in doc.get("packs") or []
                           if (home / e["root"]).exists()])
    except P.PackError as ex:
        problems.append(str(ex))
    for e in doc.get("frontends") or []:
        problems.extend(_check_python(home, e, e["name"]))
        for r in e.get("requires") or []:
            problems.extend(_check_python(home, r, "%s (requires %s)" % (e["name"], r["source"])))
    if not problems:
        problems.extend(_check_plugins(home, doc))
    if strict:
        from .flowsources.codeql import find_codeql
        exe = codeql or find_codeql()
        if exe is None:
            problems.append("no CodeQL engine: set CULL_CODEQL_HOME or put codeql on PATH")
        else:
            from . import engine
            ver = engine.codeql_version(exe)
            if doc.get("codeql") and ver and ver != doc["codeql"]:
                problems.append("CodeQL is %s; the home was fetched with %s, whose bundled "
                                "packs the lock pins" % (ver, doc["codeql"]))
            for e in doc.get("packs") or []:
                why = engine.resolve_queries(exe, home, home / e["path"])
                if why:
                    problems.append("pack %s does not resolve offline: %s" % (e["name"], why))
        errs, warns = leak_check(home, strict=True)
        problems.extend("leak check: " + x for x in errs + warns)
    return problems, notes


def _check_python(home: Path, e: Dict[str, Any], label: str) -> List[str]:
    out = []
    for rel in e.get("python_path") or []:
        if not (home / rel).is_dir():
            out.append("front-end plugin %s: %s is missing" % (label, rel))
    if e.get("dist_info"):
        di = site_dir(home) / e["dist_info"]
        if not (di / "RECORD").is_file():
            out.append("front-end plugin %s: site/%s is missing" % (label, e["dist_info"]))
        elif record_sha256(site_dir(home), e["dist_info"]) != e.get("installed_sha256"):
            out.append("front-end plugin %s: its files in site/ changed since `cull fetch`" % label)
    elif e.get("root"):
        root = home / e["root"]
        if not root.exists():
            out.append("front-end plugin %s: %s is missing" % (label, e["root"]))
        elif tree_sha256(root) != e.get("installed_sha256"):
            out.append("front-end plugin %s: %s changed since `cull fetch`" % (label, e["root"]))
    return out


def _check_plugins(home: Path, doc: Dict[str, Any]) -> List[str]:
    """Every locked front-end plugin imports and speaks a supported API."""
    from . import frontend
    out = []
    add_python_paths(home, doc)
    for e in doc.get("frontends") or []:
        try:
            frontend.check_class(e["name"], frontend.import_ref(e["entry"]))
        except Exception as ex:                      # noqa: BLE001 - reported, not raised
            out.append("front-end plugin %s (%s) does not load: %s" % (e["name"], e["entry"], ex))
    return out


def add_python_paths(home: Path, doc: Dict[str, Any]) -> List[str]:
    """Put the home's Python paths first on sys.path; return them."""
    import sys
    paths = []
    if site_dir(home).is_dir():
        paths.append(str(site_dir(home)))
    for e in doc.get("frontends") or []:
        for item in [e] + list(e.get("requires") or []):
            for rel in item.get("python_path") or []:
                p = str(Path(home) / rel)
                if p not in paths:
                    paths.append(p)
    for p in reversed(paths):
        if p not in sys.path:
            sys.path.insert(0, p)
    return paths
