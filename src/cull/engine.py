"""Every CodeQL command cull runs goes through `argv()`: it adds the home's
caches and packs, and authentication on standard input, so no caller has to
remember them and no credential lands on a command line.

With a home in use (`--home`, `CULL_HOME`, an offline run, or a fetched
remote source):

* `--common-caches=<home>/codeql`: CodeQL's package and compile caches live
  in the home;
* `--additional-packs=<home>/packs` (merged with any the caller passed) on the
  commands that resolve packs.
"""
from __future__ import annotations

import os
import subprocess
from pathlib import Path
from typing import List, Optional, Sequence, Tuple

from . import auth

_HOME: Optional[Path] = None

#: subcommands that take --common-caches, and the ones that also resolve
#: packs or download them (additional packs, authentication)
_CACHES = {("database", "analyze"), ("database", "create"), ("pack", "download"),
           ("pack", "install"), ("query", "compile"), ("resolve", "queries"),
           ("resolve", "packs"), ("query", "run"), ("version",)}
_RESOLVES = {("database", "analyze"), ("pack", "install"),
             ("query", "compile"), ("resolve", "queries"), ("resolve", "packs"),
             ("query", "run")}
#: subcommands that may download packs, so take authentication on stdin
_AUTH = _RESOLVES | {("database", "create"), ("pack", "download")}


def set_home(home: Optional[Path]) -> None:
    global _HOME
    _HOME = Path(home) if home else None


def home() -> Optional[Path]:
    return _HOME


def _sub(argv: Sequence[str]) -> Tuple[str, ...]:
    words = [a for a in argv[1:3] if not a.startswith("-")]
    if words[:1] == ["version"]:
        return ("version",)
    return tuple(words[:2])


def argv(cmd: Sequence[str], extra_packs: Sequence[str] = ()) -> Tuple[List[str], Optional[bytes]]:
    """(the full argv, the bytes for standard input) for a CodeQL command."""
    out = list(cmd)
    sub = _sub(out)
    packs: List[str] = []
    rest = []
    for a in out:
        if a.startswith("--additional-packs="):
            packs.extend(x for x in a.split("=", 1)[1].split(os.pathsep) if x)
        else:
            rest.append(a)
    out = rest
    packs.extend(extra_packs)
    if _HOME is not None:
        if sub in _CACHES and not any(a.startswith("--common-caches=") for a in out):
            out.append("--common-caches=%s" % (_HOME / "codeql"))
        if sub in _RESOLVES and (_HOME / "packs").is_dir():
            packs.append(str(_HOME / "packs"))
    if packs and sub in _RESOLVES:
        seen = []
        for p in packs:
            if p not in seen:
                seen.append(p)
        out.append("--additional-packs=%s" % os.pathsep.join(seen))
    stdin = None
    if sub in _AUTH:
        flags, stdin = auth.codeql_auth()
        out.extend(flags)
    return out, stdin


def run(cmd: Sequence[str], timeout: Optional[float] = None,
        extra_packs: Sequence[str] = ()) -> subprocess.CompletedProcess:
    """Run a CodeQL command to completion with home and auth applied; the
    captured output is masked."""
    full, stdin = argv(cmd, extra_packs)
    proc = subprocess.run(full, input=stdin if stdin is not None else b"",
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)
    proc.stdout = auth.mask((proc.stdout or b"").decode("utf-8", "replace"))
    proc.stderr = auth.mask((proc.stderr or b"").decode("utf-8", "replace"))
    return proc


def last_line(text: str) -> str:
    """The lines of a CodeQL error worth showing: every ERROR or fatal line
    (warnings left out), else the last line."""
    lines = [ln.strip() for ln in (text or "").strip().splitlines() if ln.strip()]
    errs = [ln for ln in lines if not ln.startswith("WARNING")
            and ("ERROR" in ln or "rror:" in ln or "fatal" in ln.lower())]
    if errs:
        return " | ".join(dict.fromkeys(errs[-4:]))
    return lines[-1] if lines else ""


def codeql_version(exe: str) -> Optional[str]:
    try:
        proc = run([exe, "version", "--format=terse"], timeout=120)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return last_line(proc.stdout) or None if proc.returncode == 0 else None


def resolve_queries(exe: str, home_dir: Path, target: Path) -> Optional[str]:
    """None when CodeQL resolves `target`'s queries from the home, else why not."""
    try:
        proc = run([exe, "resolve", "queries", str(target), "--format=json"], timeout=600)
    except (OSError, subprocess.TimeoutExpired) as e:
        return str(e)
    if proc.returncode != 0:
        return last_line(proc.stderr) or "exit %d" % proc.returncode
    return None
