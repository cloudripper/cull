"""Read what cull needs from a CodeQL pack manifest, without a YAML library.

From `qlpack.yml` (or `codeql-pack.yml`): `name`, `version`, the names under
`dependencies`, and the `cull:` block a pack uses to say how cull runs it::

    name: acme/cull-cpp-cwe787
    version: 1.2.0
    cull:
      api: 1                    # the pack contract version; cull-core 1.x reads 1
      kind: evidence            # or candidates
      language: cpp
      families: [CWE-787]
      default: true

From `codeql-pack.lock.yml`: each resolved dependency and its version.

Only the flat shapes above are read: scalars, `[a, b]` lists and `- a` block
lists. Anything else in the file is ignored.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional

#: the `cull:` block keys cull reads
CULL_KEYS = ("api", "kind", "language", "families", "default")
#: the pack contract versions this cull-core reads
SUPPORTED_PACK_API = (1,)


def _scalar(text: str) -> Any:
    t = text.strip()
    if "#" in t and not t.startswith(("'", '"')):
        t = t.split(" #", 1)[0].strip()
    if len(t) >= 2 and t[0] == t[-1] and t[0] in "'\"":
        return t[1:-1]
    if t.startswith("[") and t.endswith("]"):
        return [_scalar(x) for x in t[1:-1].split(",") if x.strip()]
    low = t.lower()
    if low in ("true", "yes"):
        return True
    if low in ("false", "no"):
        return False
    if low in ("null", "~", ""):
        return None
    try:
        return int(t)
    except ValueError:
        return t


def _blocks(text: str) -> Dict[str, List[str]]:
    """Top-level key -> its indented body lines (and the inline value as line 0)."""
    out: Dict[str, List[str]] = {}
    key = None
    for raw in text.splitlines():
        line = raw.rstrip()
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if not line.startswith((" ", "\t", "-")) and ":" in line:
            key, _, rest = line.partition(":")
            key = key.strip().strip("'\"")
            out[key] = [rest]
        elif key is not None:
            out[key].append(line)
    return out


def _mapping(lines: List[str]) -> Dict[str, Any]:
    """An indented block of `k: v` (with `- x` lists under a key)."""
    out: Dict[str, Any] = {}
    indent = None
    cur = None
    for line in lines[1:]:
        lead = len(line) - len(line.lstrip())
        body = line.strip()
        if indent is None:
            indent = lead
        if lead == indent and ":" in body and not body.startswith("- "):
            k, _, v = body.partition(":")
            cur = k.strip().strip("'\"")
            out[cur] = _scalar(v) if v.strip() else None
        elif body.startswith("- ") and cur is not None:
            if not isinstance(out.get(cur), list):
                out[cur] = []
            out[cur].append(_scalar(body[2:]))
    return out


def manifest(pack_dir: Path) -> Optional[Path]:
    for fn in ("qlpack.yml", "codeql-pack.yml"):
        p = Path(pack_dir) / fn
        if p.is_file():
            return p
    return None


def find_root(path: Path, stop: Optional[Path] = None) -> Optional[Path]:
    """The nearest directory at or above `path` holding a pack manifest, not
    climbing above `stop`."""
    p = Path(path)
    p = p if p.is_dir() else p.parent
    stop = Path(stop).resolve() if stop else None
    while True:
        if manifest(p):
            return p
        if stop is not None and p.resolve() == stop:
            return None
        if p.parent == p:
            return None
        p = p.parent


def read(pack_dir: Path) -> Dict[str, Any]:
    """{"name", "version", "dependencies": [names], "cull": {...}} (empty when absent)."""
    m = manifest(pack_dir)
    if m is None:
        return {}
    b = _blocks(m.read_text(encoding="utf-8", errors="replace"))
    out: Dict[str, Any] = {}
    for k in ("name", "version", "defaultSuiteFile"):
        if k in b:
            out[k] = _scalar(b[k][0])
            if out[k] is not None:
                out[k] = str(out[k])
    out["dependencies"] = sorted(_mapping(b["dependencies"])) if "dependencies" in b else []
    cull = _mapping(b["cull"]) if "cull" in b else {}
    out["cull"] = {k: v for k, v in cull.items() if k in CULL_KEYS}
    out["cull_unknown"] = sorted(k for k in cull if k not in CULL_KEYS)
    return out


def locked_dependencies(pack_dir: Path) -> Dict[str, str]:
    """{dependency: version} from the pack's `codeql-pack.lock.yml`."""
    p = Path(pack_dir) / "codeql-pack.lock.yml"
    if not p.is_file():
        return {}
    out: Dict[str, str] = {}
    cur = None
    in_deps = False
    for raw in p.read_text(encoding="utf-8", errors="replace").splitlines():
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        lead = len(raw) - len(raw.lstrip())
        body = raw.strip()
        if lead == 0:
            in_deps = body.startswith("dependencies:")
            continue
        if not in_deps:
            continue
        if body.endswith(":") and lead <= 2:
            cur = body[:-1].strip().strip("'\"")
        elif body.startswith("version:") and cur:
            out[cur] = str(_scalar(body.partition(":")[2]))
    return out


def pack_names(root: Path) -> Dict[str, str]:
    """{CodeQL pack name: manifest path relative to `root`} for every pack in
    the tree, leaving out `.codeql` (a compiled pack's embedded libraries)."""
    import os
    out: Dict[str, str] = {}
    root = Path(root)
    base_dir = root if root.is_dir() else root.parent
    for base, dirs, files in os.walk(base_dir):
        dirs[:] = sorted(d for d in dirs if d not in (".git", ".codeql", "__pycache__"))
        for fn in ("qlpack.yml", "codeql-pack.yml"):
            if fn in files:
                name = read(Path(base)).get("name")
                if name:
                    out.setdefault(name, (Path(base) / fn).relative_to(base_dir).as_posix())
    return out
