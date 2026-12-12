"""`cull fetch`: bring every configured pack and front-end plugin into the
home, pinned, hashed and recorded in `cull.lock`, then check the home for
leaked credentials.

    cull fetch [--home DIR] [--config FILE ...] [--lock FILE] [--locked] [--strict]

* every remote source must be pinned (`cull.sources`); an unpinned one stops
  the fetch before anything is downloaded;
* `--locked`: the lock must already describe exactly this configuration, and
  every byte fetched must match the hash it records; the lock is not
  rewritten;
* `--strict`: warnings are errors (a pack with dependencies but no CodeQL to
  pin them, a front-end plugin with no source, token-shaped text or an
  absolute path in the home).

Exit codes: 0 done; 2 a configuration error; 3 a fetch failed or did not
match the lock; 4 the leak check failed.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
import urllib.error
import urllib.request
import zipfile
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlsplit

from . import auth, home as H, qlpack
from .sources import Source, SourceError

DEFAULT_INDEX = "https://pypi.org/simple/"
TIMEOUT = 300


class FetchError(RuntimeError):
    """A source could not be fetched, or did not match its pin or the lock."""


# -- downloads ---------------------------------------------------------------

class _DropAuthOnRedirect(urllib.request.HTTPRedirectHandler):
    """Never carry a credential to another host on a redirect."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new is not None and urlsplit(newurl).hostname != urlsplit(req.full_url).hostname:
            new.remove_header("Authorization")
        return new


_OPENER = urllib.request.build_opener(_DropAuthOnRedirect())


def _get(url: str, headers: Optional[Dict[str, str]] = None) -> bytes:
    hdrs = {"User-Agent": "cull-core"}
    hdrs.update(auth.http_headers(url))
    hdrs.update(headers or {})
    req = urllib.request.Request(url, headers=hdrs)
    try:
        with _OPENER.open(req, timeout=TIMEOUT) as resp:
            return resp.read()
    except urllib.error.HTTPError as e:
        raise FetchError("GET %s: HTTP %d%s" % (auth.mask(url), e.code,
                                               " (check credentials)" if e.code in (401, 403, 404)
                                               else ""))
    except (urllib.error.URLError, OSError) as e:
        raise FetchError("GET %s: %s" % (auth.mask(url), getattr(e, "reason", e)))


def _download(url: str, want_sha256: Optional[str], dest: Path,
              headers: Optional[Dict[str, str]] = None) -> str:
    data = _get(url, headers)
    import hashlib
    got = hashlib.sha256(data).hexdigest()
    if want_sha256 and got != want_sha256:
        raise FetchError("%s: sha256 %s does not match the pin %s" % (auth.mask(url), got, want_sha256))
    dest.write_bytes(data)
    return got


# -- archives ----------------------------------------------------------------

def _safe_name(name: str) -> bool:
    p = Path(name)
    return not (p.is_absolute() or ".." in p.parts or name.startswith(("/", "\\")))


def _extract_tar(path: Path, dest: Path) -> None:
    with tarfile.open(path) as tf:
        for m in tf.getmembers():
            if not _safe_name(m.name) or not (m.isfile() or m.isdir()):
                raise FetchError("%s: refusing archive member %r (links, devices and paths "
                                 "outside the archive are not extracted)" % (path.name, m.name))
        for m in tf.getmembers():
            target = dest / m.name
            if m.isdir():
                target.mkdir(parents=True, exist_ok=True)
            else:
                target.parent.mkdir(parents=True, exist_ok=True)
                with tf.extractfile(m) as src, open(target, "wb") as out:
                    shutil.copyfileobj(src, out)


def _single_top(d: Path) -> Path:
    items = [p for p in d.iterdir()]
    return items[0] if len(items) == 1 and items[0].is_dir() else d


def install_wheel(wheel: Path, site: Path) -> Tuple[str, Dict[str, str], Optional[str]]:
    """Unpack a pure-Python wheel into `site`. Returns (dist-info directory,
    {front-end plugin name: "module:attr"} from its entry points, version)."""
    with zipfile.ZipFile(wheel) as zf:
        names = zf.namelist()
        bad = [n for n in names if not _safe_name(n)]
        if bad:
            raise FetchError("%s: refusing member %r" % (wheel.name, bad[0]))
        dist_info = sorted({n.split("/")[0] for n in names if n.split("/")[0].endswith(".dist-info")})
        if len(dist_info) != 1:
            raise FetchError("%s is not a wheel (no single .dist-info)" % wheel.name)
        di = dist_info[0]
        meta = zf.read(di + "/WHEEL").decode("utf-8", "replace")
        if "Root-Is-Purelib: true" not in meta:
            raise FetchError("%s is not a pure-Python wheel; the home holds pure-Python "
                             "front-end plugins only" % wheel.name)
        site.mkdir(parents=True, exist_ok=True)
        for n in names:
            if n.endswith("/"):
                continue
            rel = n
            parts = n.split("/")
            if parts[0].endswith(".data"):
                if len(parts) > 2 and parts[1] in ("purelib", "platlib"):
                    rel = "/".join(parts[2:])
                else:
                    continue             # scripts, headers, data: not needed to import
            target = site / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(n) as src, open(target, "wb") as out:
                shutil.copyfileobj(src, out)
        entries = _entry_points_txt(site / di / "entry_points.txt")
        version = None
        md = site / di / "METADATA"
        if md.is_file():
            for line in md.read_text(encoding="utf-8", errors="replace").splitlines():
                if line.startswith("Version:"):
                    version = line.split(":", 1)[1].strip()
                    break
    return di, entries, version


def _entry_points_txt(path: Path) -> Dict[str, str]:
    out, section = {}, None
    if not path.is_file():
        return out
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1].strip()
        elif "=" in line and section == "cull.frontends":
            k, _, v = line.partition("=")
            out[k.strip()] = v.strip()
    return out


def pyproject_entries(root: Path) -> Tuple[Dict[str, str], Optional[str]]:
    """({name: ref} of `cull.frontends` entry points, version) from a source
    tree's pyproject.toml."""
    from .packs import _toml
    pp = Path(root) / "pyproject.toml"
    if not pp.is_file():
        return {}, None
    with open(pp, "rb") as fh:
        doc = _toml.load(fh)
    proj = doc.get("project") or {}
    eps = ((proj.get("entry-points") or {}).get("cull.frontends") or {})
    return {str(k): str(v) for k, v in eps.items()}, proj.get("version")


# -- the Python index ----------------------------------------------------------

class _Links(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links: List[str] = []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            for k, v in attrs:
                if k == "href" and v:
                    self.links.append(v)


def _canon(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _pick_wheel(src: Source) -> Tuple[str, Optional[str]]:
    """(wheel URL, its sha256 from the index) for pypi:name==version."""
    raw_index = os.environ.get("CULL_PYPI_INDEX_URL") or os.environ.get("PIP_INDEX_URL") \
        or DEFAULT_INDEX
    index, hdrs = auth.split_userinfo(raw_index)
    page = urljoin(index.rstrip("/") + "/", _canon(src.location) + "/")
    hdrs = dict(hdrs, Accept="application/vnd.pypi.simple.v1+json, text/html;q=0.1")
    body = _get(page, hdrs)
    files: List[Tuple[str, Optional[str]]] = []
    try:
        doc = json.loads(body)
        for f in doc.get("files") or []:
            files.append((urljoin(page, f["url"]), (f.get("hashes") or {}).get("sha256")))
    except ValueError:
        parser = _Links()
        parser.feed(body.decode("utf-8", "replace"))
        for href in parser.links:
            url, _, frag = href.partition("#")
            sha = frag.split("=", 1)[1] if frag.startswith("sha256=") else None
            files.append((urljoin(page, url), sha))
    want = _canon(src.location)
    pure = []
    for url, sha in files:
        fn = Path(urlsplit(url).path).name
        if not fn.endswith(".whl"):
            continue
        parts = fn[:-4].split("-")
        if len(parts) < 5 or _canon(parts[0]) != want or parts[1] != src.pin:
            continue
        if parts[-1] == "any" and parts[-2] == "none" and parts[-3] in ("py3", "py2.py3"):
            pure.append((url, sha))
    if not pure:
        raise FetchError("%s: the index has no pure-Python wheel of %s %s"
                         % (src.raw, src.location, src.pin))
    return pure[0][0], pure[0][1]


# -- git -----------------------------------------------------------------------

def _git(args: List[str], url: str, cwd: Optional[Path] = None) -> None:
    env = auth.git_env(url)
    proc = subprocess.run(["git"] + args, cwd=str(cwd) if cwd else None,
                          env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if proc.returncode != 0:
        msg = auth.mask((proc.stderr or b"").decode("utf-8", "replace")).strip().splitlines()
        words = [a for i, a in enumerate(args)
                 if not a.startswith("-") and not (i and args[i - 1] == "-c")]
        text = "git %s: %s" % (words[0] if words else "", msg[-1] if msg else
                               "exit %d" % proc.returncode)
        if env.get("GIT_CONFIG_COUNT") != os.environ.get("GIT_CONFIG_COUNT"):
            text += (" (credentials were sent to this host; an invalid or expired token makes "
                     "GitHub refuse even a public repository)")
        raise FetchError(text)


def resolve_tag(src: Source) -> str:
    """The commit a git source's tag points to, from `git ls-remote`. A name
    that is only a branch is refused: branches move by design, so they are
    not a pin. An annotated tag resolves to the commit it tags."""
    tag = src.git_tag
    env = auth.git_env(src.location)
    proc = subprocess.run(["git", "ls-remote", src.location, "refs/tags/" + tag,
                           "refs/tags/%s^{}" % tag, "refs/heads/" + tag],
                          env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if proc.returncode != 0:
        msg = auth.mask((proc.stderr or b"").decode("utf-8", "replace")).strip().splitlines()
        raise FetchError("%s: git ls-remote: %s" % (src.raw, msg[-1] if msg else
                                                   "exit %d" % proc.returncode))
    refs = {}
    for line in proc.stdout.decode("utf-8", "replace").splitlines():
        sha, _, ref = line.partition("\t")
        refs[ref.strip()] = sha.strip()
    peeled = refs.get("refs/tags/%s^{}" % tag)
    direct = refs.get("refs/tags/" + tag)
    if peeled or direct:
        return peeled or direct
    if "refs/heads/" + tag in refs:
        raise FetchError("%s: %s is a branch, not a tag; a branch moves, so pin a tag or a "
                         "40-hex commit" % (src.raw, tag))
    raise FetchError("%s: the repository has no tag %s" % (src.raw, tag))


def _git_checkout(src: Source, work: Path, commit: Optional[str] = None) -> Path:
    commit = commit or src.pin
    repo = work / "repo"
    repo.mkdir()
    _git(["init", "-q"], src.location, repo)
    try:
        _git(["fetch", "-q", "--depth", "1", src.location, commit], src.location, repo)
    except FetchError:
        _git(["fetch", "-q", src.location], src.location, repo)     # servers that refuse a sha
    try:
        _git(["-c", "advice.detachedHead=false", "checkout", "-q", commit], src.location, repo)
    except FetchError as e:
        raise FetchError("%s: commit %s is not in the repository (%s)" % (src.raw, commit, e))
    head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=str(repo), stdout=subprocess.PIPE)
    if head.stdout.decode().strip() != commit:
        raise FetchError("%s: checked out %s, not the pinned commit" % (src.raw, head.stdout.decode().strip()))
    shutil.rmtree(repo / ".git", ignore_errors=True)
    return repo


# -- one source -----------------------------------------------------------------

def _within(base: Path, sub: Optional[str], raw: str) -> Path:
    p = base / sub if sub else base
    if not p.exists():
        raise FetchError("%s: %s is not in the fetched source" % (raw, sub))
    return p


def _materialise(src: Source, work: Path, codeql: Optional[str]) -> Tuple[Path, str]:
    """Fetch `src` into `work`; (the fetched file or directory, what it resolved to)."""
    if src.kind == "file":
        p = src.local_path()
        if not p.exists():
            raise FetchError("%s: %s does not exist" % (src.raw, p))
        return p, "file"
    if src.kind == "codeql":
        if codeql is None:
            raise FetchError("%s: fetching a CodeQL pack needs the CodeQL CLI (set "
                             "CULL_CODEQL_HOME)" % src.raw)
        from . import engine
        # `@=` is an exact version: a bare `@x.y.z` is a range to CodeQL
        proc = engine.run([codeql, "pack", "download", "%s@=%s" % (src.location, src.pin),
                           "--dir=%s" % (work / "dl")], timeout=TIMEOUT)
        if proc.returncode != 0:
            raise FetchError("%s: codeql pack download: %s" % (src.raw, engine.last_line(proc.stderr)))
        got = work / "dl" / src.location / src.pin
        if got.is_dir():
            return got, src.pin
        other = sorted(x.name for x in (work / "dl" / src.location).iterdir()) \
            if (work / "dl" / src.location).is_dir() else []
        if other:
            raise FetchError("%s: the registry gave %s %s, not the pinned version"
                             % (src.raw, src.location, ", ".join(other)))
        # CodeQL does not download a pack its own bundle carries, whatever the
        # version asked for: take the bundle's copy when it is the pinned one
        bundled = Path(codeql).resolve().parent / "qlpacks" / src.location
        vers = sorted(x.name for x in bundled.iterdir()) if bundled.is_dir() else []
        if src.pin in vers:
            return bundled / src.pin, src.pin
        if vers:
            raise FetchError("%s: this CodeQL bundle carries %s %s, and CodeQL does not "
                             "download other versions of a pack it bundles; pin %s, or fetch "
                             "with a CodeQL bundle that carries %s"
                             % (src.raw, src.location, ", ".join(vers), vers[-1], src.pin))
        raise FetchError("%s: codeql pack download left nothing at %s/%s"
                         % (src.raw, src.location, src.pin))
    if src.kind == "git":
        commit = resolve_tag(src) if src.git_tag else src.pin
        return _within(_git_checkout(src, work, commit), src.subpath, src.raw), commit
    if src.kind == "tarball":
        tgz = work / "pack.tgz"
        _download(src.location, src.pin, tgz)
        out = work / "x"
        out.mkdir()
        _extract_tar(tgz, out)
        return _within(_single_top(out), src.subpath, src.raw), src.pin
    if src.kind == "wheel":
        whl = work / Path(urlsplit(src.location).path).name
        _download(src.location, src.pin, whl)
        return whl, src.pin
    if src.kind == "pypi":
        url, sha = _pick_wheel(src)
        whl = work / Path(urlsplit(url).path).name
        got = _download(url, sha, whl)
        return whl, got
    raise FetchError("%s: unknown source kind" % src.raw)


def _replace(dst: Path, src: Path) -> None:
    if dst.exists():
        shutil.rmtree(dst) if dst.is_dir() else dst.unlink()
    dst.parent.mkdir(parents=True, exist_ok=True)
    if src.is_dir():
        shutil.copytree(src, dst, ignore=shutil.ignore_patterns(*H.SKIP_DIRS, "*.pyc"))
    else:
        dst.mkdir(parents=True)
        shutil.copy2(src, dst / src.name)


def _unpack_wheel_tree(whl: Path, dest: Path) -> None:
    """A Python-packaged CodeQL pack: the wheel's files, as a tree."""
    dest.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(whl) as zf:
        for n in zf.namelist():
            if not _safe_name(n):
                raise FetchError("%s: refusing member %r" % (whl.name, n))
        zf.extractall(dest)


class Fetcher:
    def __init__(self, home: Path, codeql: Optional[str], strict: bool,
                 note: Callable[[str], None], old: Dict[str, Any], locked: bool):
        self.home = Path(home)
        self.codeql = codeql
        self.strict = strict
        self.note = note
        self.warnings: List[str] = []
        self.old = old
        self.locked = locked
        self._done: Dict[Tuple[str, str], Dict[str, Any]] = {}

    def warn(self, msg: str) -> None:
        if self.strict:
            raise FetchError(msg + " (--strict)")
        self.warnings.append(msg)
        self.note("cull fetch: warning: " + msg)

    def _locked_sha(self, section: str, raw: str) -> Optional[str]:
        for e in self.old.get(section) or []:
            if e.get("source") == raw:
                return e.get("sha256")
            for r in e.get("requires") or []:
                if r.get("source") == raw:
                    return r.get("sha256")
        return None

    def _verify_resolved(self, section: str, src: Source, resolved: str) -> None:
        """--locked: a tag must still point to the commit the lock recorded."""
        if not self.locked or not src.git_tag:
            return
        for e in self.old.get(section) or []:
            for item in [e] + list(e.get("requires") or []):
                if item.get("source") == src.raw and item.get("resolved") not in (None, resolved):
                    raise FetchError("%s: tag %s now points to %s; the lock has %s (--locked). "
                                     "A tag that moves is not the same pin: fetch without "
                                     "--locked to take the new commit"
                                     % (src.raw, src.git_tag, resolved[:12],
                                        str(item.get("resolved"))[:12]))

    def _verify(self, section: str, src: Source, sha: str) -> None:
        if not self.locked:
            return
        want = self._locked_sha(section, src.raw)
        if want is None:
            raise FetchError("%s is not in the lock (--locked)" % src.raw)
        if want != sha:
            raise FetchError("%s: content sha256 %s, the lock has %s (--locked)"
                             % (src.raw, sha[:12], want[:12]))

    # -- packs --

    def pack(self, src: Source) -> Dict[str, Any]:
        """Fetch a pack source into packs/<slug>/; the lock fields for it."""
        key = ("pack", src.identity())
        if key in self._done:
            return self._done[key]
        self.note("cull fetch: %s" % src.raw)
        with tempfile.TemporaryDirectory(prefix="cull-fetch-") as tmp:
            got, resolved = _materialise(src, Path(tmp), self.codeql)
            self._verify_resolved("packs", src, resolved)
            root_rel = "packs/" + src.slug()
            root = self.home / root_rel
            if src.kind in ("wheel", "pypi"):
                if root.exists():
                    shutil.rmtree(root)
                _unpack_wheel_tree(got, root)
                sha = H.file_sha256(got)
            else:
                _replace(root, got)
                sha = H.tree_sha256(root)
        self._verify("packs", src, sha)
        out = {"source": src.raw, "resolved": resolved, "root": root_rel, "sha256": sha}
        self._done[key] = out
        return out

    def install(self, src: Source) -> Dict[str, Any]:
        """Pin and cache the dependencies of a fetched pack source (after every
        pack is in the home and none collide)."""
        out = self._done[("pack", src.identity())]
        if "installed_sha256" not in out:
            root = self.home / out["root"]
            out["dependencies"] = self._install_deps(root, src)
            out["installed_sha256"] = H.tree_sha256(root)
        return out

    def _install_deps(self, root: Path, src: Source) -> Dict[str, Dict[str, str]]:
        """`codeql pack install` for every pack in the tree that has dependencies,
        so they are pinned and cached in the home. {pack dir: {dep: version}}."""
        out: Dict[str, Dict[str, str]] = {}
        for base, dirs, files in os.walk(root):
            dirs[:] = [d for d in dirs if d not in H.SKIP_DIRS and d != H.CODEQL_DIR]
            if "qlpack.yml" not in files and "codeql-pack.yml" not in files:
                continue
            info = qlpack.read(Path(base))
            if not info.get("dependencies"):
                continue
            rel = Path(base).relative_to(root).as_posix() or "."
            if (Path(base) / H.CODEQL_DIR / "libraries").is_dir():
                # a compiled pack from a registry carries its dependencies,
                # pinned by its own lock: installing would re-resolve them
                out[rel] = dict(sorted(qlpack.locked_dependencies(Path(base)).items()))
                continue
            if self.codeql is None:
                self.warn("%s: pack %s has dependencies (%s) and no CodeQL is here to pin "
                          "them" % (src.raw, info.get("name") or rel,
                                    ", ".join(info["dependencies"])))
                continue
            from . import engine
            proc = engine.run([self.codeql, "pack", "install", str(base)], timeout=TIMEOUT)
            if proc.returncode != 0:
                raise FetchError("%s: codeql pack install %s: %s"
                                 % (src.raw, rel, engine.last_line(proc.stderr)))
            deps = qlpack.locked_dependencies(Path(base))
            # a dependency the CodeQL bundle provides is not in CodeQL's lock:
            # record the version the bundle carries (the lock's `codeql` pins it)
            bundled = Path(self.codeql).resolve().parent / "qlpacks"
            for d in info["dependencies"]:
                if d in deps:
                    continue
                vers = sorted(x.name for x in (bundled / d).iterdir()) \
                    if (bundled / d).is_dir() else []
                if vers:
                    deps[d] = "%s (bundled)" % vers[-1]
                else:
                    self.warn("%s: dependency %s of %s did not resolve to a version"
                              % (src.raw, d, info.get("name") or rel))
            out[rel] = dict(sorted(deps.items()))
        return out

    # -- Python --

    def python(self, src: Source, section: str = "frontends") -> Dict[str, Any]:
        """Fetch a Python source (a front-end plugin or one it requires)."""
        key = ("python", src.identity())
        if key in self._done:
            return self._done[key]
        self.note("cull fetch: %s" % src.raw)
        with tempfile.TemporaryDirectory(prefix="cull-fetch-") as tmp:
            got, resolved = _materialise(src, Path(tmp), self.codeql)
            self._verify_resolved(section, src, resolved)
            if got.is_file() and got.suffix == ".whl":
                sha = H.file_sha256(got)
                self._verify(section, src, sha)
                di, entries, version = install_wheel(got, H.site_dir(self.home))
                out = {"source": src.raw, "resolved": resolved, "sha256": sha,
                       "dist_info": di, "installed_sha256": H.record_sha256(H.site_dir(self.home), di),
                       "python_path": [], "entries": entries, "version": version}
            elif got.is_dir():
                root_rel = "site-src/" + src.slug()
                root = self.home / root_rel
                _replace(root, got)
                sha = H.tree_sha256(root)
                self._verify(section, src, sha)
                entries, version = pyproject_entries(root)
                pp = root_rel + "/src" if (root / "src").is_dir() else root_rel
                out = {"source": src.raw, "resolved": resolved, "sha256": sha, "root": root_rel,
                       "installed_sha256": sha, "python_path": [pp], "entries": entries,
                       "version": version}
            else:
                raise FetchError("%s is neither a wheel nor a source directory" % src.raw)
        self._done[key] = out
        return out


# -- the whole configuration ---------------------------------------------------

def fetch(cfg, home: Path, lock_file: Optional[Path] = None, locked: bool = False,
          strict: bool = False, note: Callable[[str], None] = lambda m: None) -> Dict[str, Any]:
    """Fetch everything `cfg` names into `home` and return the lock. Raises
    FetchError (exit 3) or LeakError (exit 4)."""
    from .flowsources.codeql import find_codeql
    from . import engine, packs
    home = Path(home).resolve()
    home.mkdir(parents=True, exist_ok=True)
    engine.set_home(home)
    lock_file = Path(lock_file) if lock_file else H.lock_path(home)
    old: Dict[str, Any] = {}
    if locked:
        old = H.read_lock(lock_file)
    elif lock_file.is_file():
        try:
            old = H.read_lock(lock_file)
        except H.HomeError:
            old = {}
    codeql = find_codeql()
    if codeql is None:
        msg = "no CodeQL engine here: codeql: sources cannot be fetched and pack dependencies " \
              "are not pinned"
        if strict:
            raise FetchError(msg + " (--strict)")
        note("cull fetch: warning: " + msg)
    f = Fetcher(home, codeql, strict, note, old, locked)
    doc = H.empty_lock()
    doc["codeql"] = engine.codeql_version(codeql) if codeql else None

    for p in cfg.packs.values():
        if p.source is None:
            continue                       # an ad-hoc command-line pack: nothing to fetch
        got = f.pack(p.source)
        sub = "/".join(x for x in (p.source.inner_path(), p.subpath) if x)
        target = (home / got["root"] / sub) if sub else home / got["root"]
        # a single file fetched from file: sits inside its directory
        if p.source.kind == "file" and p.source.local_path().is_file():
            target = home / got["root"] / p.source.local_path().name
            if sub:
                raise FetchError("pack %s: path= needs a directory source" % p.name)
        if not target.exists():
            raise FetchError("pack %s: %s is not in %s" % (p.name, sub, p.source.raw))
        resolved = packs.describe_pack_files(p, target, home / got["root"])
        doc["packs"].append(dict(got, name=p.name, subpath=p.subpath,
                                 path=target.relative_to(home).as_posix(), **resolved))
    # every pack is in the home: refuse collisions before CodeQL sees them
    packs.check_conflicts([(e["name"], e["source"], home / e["root"], e["kind"], e["families"])
                           for e in doc["packs"]])
    by_source = {p.source.raw: p.source for p in cfg.packs.values() if p.source is not None}
    for e in doc["packs"]:
        got = f.install(by_source[e["source"]])
        e["dependencies"] = got["dependencies"]
        e["installed_sha256"] = got["installed_sha256"]

    for spec in cfg.frontends.values():
        if spec.source is None:
            f.warn("front-end plugin %s has no source, so the home cannot carry it; an "
                   "offline run will not have it" % (spec.name or spec.entry))
            continue
        got = f.python(spec.source)
        reqs = []
        for r in spec.requires:
            rg = f.python(r)
            reqs.append({k: rg[k] for k in ("source", "resolved", "sha256", "installed_sha256",
                                            "python_path", "dist_info", "root", "version")
                         if k in rg})
        entries = {spec.name: spec.entry} if spec.entry else dict(got["entries"])
        if spec.name and not spec.entry:
            if spec.name not in entries:
                raise FetchError("front-end plugin %s: %s declares no cull.frontends entry "
                                 "point named %s (it has: %s); give entry = \"module:Class\""
                                 % (spec.name, spec.source.raw, spec.name,
                                    ", ".join(sorted(entries)) or "none"))
            entries = {spec.name: entries[spec.name]}
        if not entries:
            raise FetchError("%s declares no cull.frontends entry point; give name and "
                             "entry = \"module:Class\"" % spec.source.raw)
        for name, ref in sorted(entries.items()):
            base = {k: got[k] for k in ("source", "resolved", "sha256", "installed_sha256",
                                        "python_path", "dist_info", "root", "version")
                    if k in got}
            doc["frontends"].append(dict(base, name=name, entry=ref, requires=reqs))

    owners: Dict[str, str] = {}
    for e in doc["frontends"]:
        if e["name"] in owners and owners[e["name"]] != e["source"]:
            raise packs.PackError(
                "two front-end plugins are named %s: one from %s, one from %s. A name selects "
                "one plugin (`--from %s`); give one of them another name in its [[frontends]] "
                "entry, or drop it" % (e["name"], owners[e["name"]], e["source"], e["name"]))
        owners[e["name"]] = e["source"]
    H.add_python_paths(home, doc)
    from . import frontend
    for e in doc["frontends"]:
        try:
            cls = frontend.check_class(e["name"], frontend.import_ref(e["entry"]))
        except Exception as ex:                      # noqa: BLE001 - named in the error
            raise FetchError("front-end plugin %s (%s) does not load: %s" % (e["name"], e["entry"], ex))
        e["plugin_api"] = cls.plugin_api
        e["version"] = e.get("version") or getattr(cls, "version", None)

    if locked:
        _compare_locked(old, doc)
    errors, warnings = H.leak_check(home, strict)
    for w in warnings:
        note("cull fetch: warning: leak check: " + w)
    if errors:
        raise LeakError(errors)
    if not locked:
        H.write_lock(lock_file, doc)
    if lock_file.resolve() != H.lock_path(home).resolve():
        H.write_lock(H.lock_path(home), old if locked else doc)
    _clean_stale(home, doc)
    return doc


class LeakError(RuntimeError):
    def __init__(self, errors: List[str]):
        super().__init__("leak check failed:\n  " + "\n  ".join(errors))
        self.errors = errors


def _key(e: Dict[str, Any]) -> Tuple[str, str]:
    return (e.get("name") or "", e.get("source") or "")


def _compare_locked(old: Dict[str, Any], new: Dict[str, Any]) -> None:
    """--locked: the configuration and the lock must name the same packs and
    plugins from the same sources, resolved the same way."""
    probs = []
    for section in ("packs", "frontends"):
        a = {_key(e): e for e in old.get(section) or []}
        b = {_key(e): e for e in new.get(section) or []}
        for k in sorted(set(b) - set(a)):
            probs.append("%s %s (%s) is configured but not in the lock" % (section[:-1], k[0], k[1]))
        for k in sorted(set(a) - set(b)):
            probs.append("%s %s (%s) is in the lock but not configured" % (section[:-1], k[0], k[1]))
        for k in sorted(set(a) & set(b)):
            for fld in ("resolved", "sha256", "dependencies", "path", "entry"):
                if a[k].get(fld) != b[k].get(fld):
                    probs.append("%s %s: %s differs from the lock" % (section[:-1], k[0], fld))
    if probs:
        raise FetchError("the configuration does not match the lock (--locked):\n  "
                         + "\n  ".join(probs))


def _clean_stale(home: Path, doc: Dict[str, Any]) -> None:
    """Remove fetched trees the lock no longer names."""
    keep = {e["root"] for e in doc["packs"]}
    keep |= {e.get("root") for e in doc["frontends"] if e.get("root")}
    keep |= {r.get("root") for e in doc["frontends"] for r in e.get("requires") or [] if r.get("root")}
    for sub in ("packs", "site-src"):
        d = home / sub
        if d.is_dir():
            for child in d.iterdir():
                if "%s/%s" % (sub, child.name) not in keep:
                    shutil.rmtree(child, ignore_errors=True)
