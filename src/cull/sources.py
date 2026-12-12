"""Pinned sources for packs and front-end plugins.

Every pack and front-end plugin cull runs names where it comes from, and
every remote source is pinned, so the same configuration fetches the same
bytes everywhere:

    codeql:scope/pack@1.2.3                     a CodeQL registry pack, exact version
    git+https://host/repo.git@<40-hex sha>#path=sub/dir
    git+ssh://git@host/repo.git@<40-hex sha>#path=sub/dir
    git+file:///srv/mirror/repo.git@<sha>       a local mirror
    https://host/pack.tgz#sha256=<64 hex>       a pack tarball (.tgz, .tar.gz)
    pypi:name==1.2.3                            from the configured Python index
    https://host/name-1.2.3-py3-none-any.whl#sha256=<64 hex>
    file:relative/or/absolute                   a local folder or file

A source that carries credentials (a user or password in the URL, a token in
its query) is refused: credentials come from the environment or from files
(`cull.auth`), never from configuration.
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Optional
from urllib.parse import parse_qsl, urlsplit

KINDS = ("codeql", "git", "tarball", "pypi", "wheel", "file")

_SEMVER = re.compile(r"^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$")
_SHA1 = re.compile(r"^[0-9a-f]{40}$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_PACK = re.compile(r"^[a-z0-9][a-z0-9-]*/[a-z0-9][a-z0-9-]*$")
_PYNAME = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?$")
_SECRETISH = re.compile(r"(token|key|secret|passw|pwd|sig|auth|credential)", re.I)
_LOOPBACK = ("127.0.0.1", "localhost", "::1")


class SourceError(ValueError):
    """A source string that is malformed, unpinned or carries credentials."""


@dataclass(frozen=True)
class Source:
    raw: str
    kind: str
    #: codeql: "scope/pack"; pypi: the project name; git, tarball, wheel: the URL
    #: without the pin and fragment; file: the path as written
    location: str
    #: the pin: a version, a commit or a sha256 (file: has none, its content is hashed)
    pin: Optional[str] = None
    #: path inside the fetched source (git `#path=`, or a codeql `:path`)
    subpath: Optional[str] = None
    #: for file:, the directory relative paths resolve against
    base: Optional[str] = field(default=None, compare=False)

    @property
    def git_tag(self) -> Optional[str]:
        """The tag a git source is pinned to, or None when it is pinned to a
        commit. A tag is resolved to its commit at fetch time, and the lock
        records the commit."""
        if self.kind == "git" and self.pin and not _SHA1.match(self.pin):
            return self.pin
        return None

    @property
    def pinned(self) -> bool:
        return self.kind == "file" or bool(self.pin)

    def local_path(self) -> Path:
        """file: only: the path on this machine."""
        p = Path(os.path.expanduser(self.location))
        if not p.is_absolute() and self.base:
            p = Path(self.base) / p
        return p.resolve()

    def slug(self) -> str:
        """A directory name for this source inside the home."""
        import hashlib
        last = (self.subpath or self.location).rstrip("/").split("/")[-1] \
            if self.kind in ("git", "tarball") else self.location.rstrip("/").split("/")[-1]
        tail = re.sub(r"[^A-Za-z0-9._-]+", "-", last)[:40]
        digest = hashlib.sha256(self.identity().encode()).hexdigest()[:12]
        return "%s-%s-%s" % (self.kind, tail.strip("-.") or "src", digest)

    def identity(self) -> str:
        """What two sources must share to be the same fetch. A git or tarball
        `#path=` selects what is fetched into the home, so it is part of it:
        two paths in one repository at one commit are two fetches."""
        if self.kind == "file":
            return "file:" + str(self.local_path())
        ident = "%s:%s@%s" % (self.kind, self.location, self.pin)
        if self.kind in ("git", "tarball") and self.subpath:
            ident += "#path=" + self.subpath
        return ident

    def inner_path(self) -> Optional[str]:
        """A path inside the fetched tree that the source itself names (a
        `codeql:` source's `:path`); git and tarball `#path=` is applied when
        fetching instead."""
        return self.subpath if self.kind == "codeql" else None

    def version(self) -> Optional[str]:
        """The version the pin names, where it names one."""
        if self.kind in ("codeql", "pypi"):
            return self.pin
        if self.git_tag:
            return self.git_tag
        if self.kind == "wheel":
            parts = Path(urlsplit(self.location).path).name.split("-")
            return parts[1] if len(parts) > 2 else None
        return None


def _refuse_credentials(raw: str, url: str) -> None:
    u = urlsplit(url)
    if u.username or u.password or "@" in (u.netloc or "").split("/")[0] and u.scheme != "ssh":
        if u.scheme in ("https", "http", "file") or u.password:
            raise SourceError("source %r carries credentials in its URL; give them through "
                              "the environment or a file (docs/private-sources.md)" % _redact(raw))
    if u.password:
        raise SourceError("source %r carries a password; use an SSH agent or the "
                          "environment (docs/private-sources.md)" % _redact(raw))
    for k, _v in parse_qsl(u.query, keep_blank_values=True):
        if _SECRETISH.search(k):
            raise SourceError("source %r carries a credential-like query parameter %r; give "
                              "credentials through the environment (docs/private-sources.md)"
                              % (_redact(raw), k))


def _redact(raw: str) -> str:
    """The source for messages: user info (`//…@`) and every query value
    replaced, so a refused credential is never echoed back."""
    raw = re.sub(r"(//)[^/@\s]*@", r"\1***@", raw)
    return re.sub(r"([?&][^=&#\s]+=)[^&#\s]*", r"\1***", raw)


def _check_scheme(raw: str, url: str) -> None:
    u = urlsplit(url)
    if u.scheme == "https":
        return
    if u.scheme == "http" and (u.hostname or "") in _LOOPBACK:
        return
    raise SourceError("source %r: only https URLs are fetched (plain http only from this "
                      "machine)" % _redact(raw))


def _fragment(frag: str) -> Dict[str, str]:
    out = {}
    for part in filter(None, frag.split("&")):
        k, _, v = part.partition("=")
        out[k] = v
    return out


def parse(raw: str, base: Optional[str] = None) -> Source:
    """Parse and validate one source string. Raises SourceError, whose
    message never repeats a credential the source carried."""
    try:
        return _parse(raw, base)
    except SourceError as e:
        msg = str(e)
        if isinstance(raw, str) and raw.strip():
            msg = msg.replace(repr(raw.strip()), repr(_redact(raw.strip())))
            msg = msg.replace(raw.strip(), _redact(raw.strip()))
        raise SourceError(msg) from None


def _parse(raw: str, base: Optional[str] = None) -> Source:
    if not isinstance(raw, str) or not raw.strip():
        raise SourceError("a source must be a non-empty string")
    raw = raw.strip()
    if raw.startswith("codeql:"):
        spec = raw[len("codeql:"):]
        spec, _, sub = spec.partition(":")
        name, _, ver = spec.partition("@")
        if not _PACK.match(name):
            raise SourceError("source %r: a CodeQL pack is scope/name" % raw)
        if not ver:
            raise SourceError("source %r is not pinned: give codeql:%s@x.y.z" % (raw, name))
        if not _SEMVER.match(ver):
            raise SourceError("source %r: pin an exact version (x.y.z), not a range" % raw)
        return Source(raw, "codeql", name, ver, sub or None)
    if raw.startswith("pypi:"):
        spec = raw[len("pypi:"):]
        name, sep, ver = spec.partition("==")
        if not sep or not ver:
            raise SourceError("source %r is not pinned: give pypi:%s==x.y.z" % (raw, name))
        if not _PYNAME.match(name) or any(c in ver for c in "<>=!~*, "):
            raise SourceError("source %r: give one exact version" % raw)
        return Source(raw, "pypi", name, ver)
    if raw.startswith("file:"):
        loc = raw[len("file:"):]
        if loc.startswith("//"):
            loc = urlsplit(raw).path
        if not loc:
            raise SourceError("source %r names no path" % raw)
        return Source(raw, "file", loc, None, None, base)
    if raw.startswith("git+"):
        url = raw[len("git+"):]
        url, _, frag = url.partition("#")
        url, at, ref = url.rpartition("@")
        if ref.startswith("refs/tags/") and at:
            sha = ref[len("refs/tags/"):]
            if not _tag_ok(sha, allow_slash=True):
                raise SourceError("source %r: %r is not a valid tag name" % (raw, ref))
        elif not at or "/" in ref or ":" in ref:
            raise SourceError("source %r is not pinned: end the URL with @<40-hex commit> or "
                              "@<tag>" % raw)
        elif _SHA1.match(ref) or _tag_ok(ref):
            sha = ref
        else:
            raise SourceError("source %r: pin a full 40-hex commit or a tag (a name like v1.2.0; "
                              "@refs/tags/<name> for a tag with / in it)" % raw)
        scheme = urlsplit(url).scheme
        if scheme not in ("https", "ssh", "file", "http"):
            raise SourceError("source %r: git sources are git+https, git+ssh or git+file" % raw)
        if scheme in ("https", "http"):
            _check_scheme(raw, url)
        _refuse_credentials(raw, url)
        sub = _fragment(frag).get("path") or None
        _safe_subpath(raw, sub)
        return Source(raw, "git", url, sha, sub)
    if raw.startswith(("https://", "http://")):
        url, _, frag = raw.partition("#")
        _check_scheme(raw, url)
        _refuse_credentials(raw, url)
        name = Path(urlsplit(url).path).name
        if name.endswith(".whl"):
            kind = "wheel"
        elif name.endswith((".tgz", ".tar.gz")):
            kind = "tarball"
        else:
            raise SourceError("source %r: a URL source is a pack tarball (.tgz, .tar.gz) or "
                              "a wheel (.whl)" % raw)
        sha = _fragment(frag).get("sha256")
        if not sha:
            raise SourceError("source %r is not pinned: append #sha256=<64 hex>" % raw)
        if not _SHA256.match(sha):
            raise SourceError("source %r: #sha256= takes 64 lowercase hex digits" % raw)
        sub = _fragment(frag).get("path") or None
        _safe_subpath(raw, sub)
        return Source(raw, kind, url, sha, sub)
    raise SourceError("source %r: not one of codeql:, git+https/ssh/file, an https pack "
                      "tarball or wheel URL, pypi: or file:" % _redact(raw))


_TAG = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._+-]*$")


def _tag_ok(name: str, allow_slash: bool = False) -> bool:
    """A tag name git accepts and cull can tell from a URL: no `@`, `:`, `..`,
    spaces or control characters; `/` only in the `refs/tags/<name>` form."""
    if not name or ".." in name or name.endswith((".lock", "/", ".")) or "@" in name:
        return False
    parts = name.split("/") if allow_slash else [name]
    return all(_TAG.match(p) for p in parts)


def _safe_subpath(raw: str, sub: Optional[str]) -> None:
    if sub and (sub.startswith("/") or ".." in Path(sub).parts):
        raise SourceError("source %r: #path= must stay inside the source" % raw)


def derived_name(src: Source) -> str:
    """A name for a source given without one (CULL_PACKS, CULL_FRONTENDS)."""
    if src.kind in ("codeql", "pypi"):
        return src.location
    if src.subpath:
        return src.subpath.rstrip("/").split("/")[-1]
    tail = urlsplit(src.location).path if src.kind != "file" else src.location
    name = Path(tail.rstrip("/")).name
    for suf in (".git", ".tgz", ".tar.gz", ".whl"):
        if name.endswith(suf):
            name = name[:-len(suf)]
    if src.kind == "wheel":
        name = name.split("-")[0]
    return name or src.kind
