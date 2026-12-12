"""Query packs and front-end plugins: the extension contract cull-core owns.

cull-core ships the engine, one example pack and GitHub's standard suites
(declared, not copied). Everything else is configured, from a pinned source,
and works the same wherever cull runs: in place on a developer's machine,
fetched into a home (`cull fetch`), or offline from that home.

Configuration sources, merged in this order (a later entry with the same
`name` replaces an earlier one):

1. `cull/config/default.toml` inside the package;
2. every `cull.packs` entry point (a callable returning a mapping in the
   file's shape, or a path to a TOML file);
3. `CULL_CONFIG`: TOML files, separated by `os.pathsep`;
4. `CULL_PACKS` and `CULL_FRONTENDS`: space-separated `[name=]source` items;
5. `--config FILE` (repeatable).

An offline run (`--offline`) reads none of these: only the home's lock.

A configuration file::

    [[packs]]
    name = "acme-writes"
    source = "git+https://github.com/acme/cull-packs.git@<40-hex>#path=cpp-cwe787"
    path = "suites/evidence.qls"      # optional: a file or folder inside the source
    kind = "evidence"                 # optional when the pack's qlpack.yml has cull:
    families = ["CWE-787"]
    language = "cpp"
    default = true

    [[frontends]]
    name = "myformat"
    source = "pypi:acme-cull-myformat==1.4.0"
    entry = "acme_cull_myformat:Plugin"     # optional: else its cull.frontends entry point
    requires = ["pypi:lief==0.14.1"]        # optional: more pinned Python sources

A pack's own `qlpack.yml` may carry a `cull:` block (`api`, `kind`,
`language`, `families`, `default`); keys in the configuration win.
`docs/extending.md` is the user-facing guide.
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

try:                                    # Python 3.11+
    import tomllib as _toml
except ImportError:                     # pragma: no cover - 3.9 and 3.10
    import tomli as _toml               # type: ignore[no-redef]

from . import qlpack, sources as S

#: entry-point group a package uses to contribute packs
GROUP = "cull.packs"

#: environment variable naming extra configuration files
ENV = "CULL_CONFIG"
ENV_PACKS = "CULL_PACKS"
ENV_FRONTENDS = "CULL_FRONTENDS"

KINDS = ("candidates", "evidence")

#: the CWE classes whose records cull's evidence readers build
FAMILIES = ("CWE-787", "CWE-416", "CWE-415", "CWE-476", "CWE-690", "CWE-190", "CWE-191")

#: the family whose pack answers a class (CWE-415 shares CWE-416's, ...)
FAMILY_OF = {"CWE-787": "CWE-787", "CWE-125": "CWE-787",
             "CWE-416": "CWE-416", "CWE-415": "CWE-416",
             "CWE-476": "CWE-476", "CWE-690": "CWE-476",
             "CWE-190": "CWE-190", "CWE-191": "CWE-190"}

#: CodeQL language names cull accepts, and the database language each creates
LANGUAGES = {"cpp": "c-cpp", "c": "c-cpp", "c-cpp": "c-cpp",
             "java": "java-kotlin", "java-kotlin": "java-kotlin"}

_DEFAULT = Path(__file__).resolve().parent / "config" / "default.toml"

_PACK_KEYS = {"name", "source", "path", "kind", "language", "families", "default"}
_FRONTEND_KEYS = {"name", "source", "entry", "requires"}


class PackError(ValueError):
    """A configuration is malformed, unpinned, or names something that is not there."""


@dataclass
class Pack:
    name: str
    source: Optional[S.Source] = None
    #: a file or folder inside the source (`path =`)
    subpath: Optional[str] = None
    kind: Optional[str] = None
    language: Optional[str] = None
    families: Tuple[str, ...] = ()
    default: Optional[bool] = None
    origin: str = ""
    #: an ad-hoc command-line pack reference, handed to CodeQL as it is
    target: Optional[str] = None
    #: once resolved: what CodeQL analyses, and the root of the fetched source
    path: Optional[Path] = None
    root: Optional[Path] = None
    version: Optional[str] = None

    def targets(self) -> List[str]:
        """What CodeQL analyses. A pack folder means its `defaultSuiteFile`
        when it names one, as `codeql database analyze scope/pack` would; a
        folder with none means every query in it."""
        if self.path is not None:
            if self.path.is_dir() and self.kind != "evidence":
                suite = qlpack.read(self.path).get("defaultSuiteFile")
                if suite and (self.path / suite).is_file():
                    return [str(self.path / suite)]
            return [str(self.path)]
        return [self.target] if self.target else []


@dataclass
class FrontendSpec:
    name: Optional[str]
    source: Optional[S.Source] = None
    entry: Optional[str] = None
    requires: Tuple[S.Source, ...] = ()
    origin: str = ""


@dataclass
class Config:
    packs: Dict[str, Pack] = field(default_factory=dict)
    frontends: Dict[str, FrontendSpec] = field(default_factory=dict)
    sources: List[str] = field(default_factory=list)
    #: once resolved: front-end plugin name -> {"entry", "source", "version"}
    frontend_refs: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    home: Optional[Path] = None
    offline: bool = False
    resolved: bool = False

    # -- queries ----------------------------------------------------------

    def evidence_pack(self, cwe: str) -> Optional[Pack]:
        """The evidence pack configured for `cwe`'s family, or None."""
        fam = FAMILY_OF.get(cwe, cwe)
        found = None
        for p in self.packs.values():
            if p.kind == "evidence" and fam in {FAMILY_OF.get(f, f) for f in p.families}:
                found = p          # the last configured wins
        return found

    def evidence_dir(self, cwe: str) -> Optional[Path]:
        p = self.evidence_pack(cwe)
        if p is None or p.path is None:
            return None
        return p.path if p.path.is_dir() else p.path.parent

    def candidate_packs(self, language: str, names: Sequence[str] = ()) -> List[Pack]:
        """The default candidate packs for `language`, then every one named
        (named packs run whatever their `default`)."""
        lang = LANGUAGES.get(language, language)
        out, seen = [], set()
        for p in self.packs.values():
            if p.kind == "candidates" and p.default and \
                    LANGUAGES.get(p.language or "cpp", p.language) == lang:
                out.append(p)
                seen.add(p.name)
        for n in names:
            if n in seen:
                continue
            p = self.packs.get(n)
            if p is None:
                p = _adhoc(n, language, self.offline)
            elif p.kind != "candidates":
                raise PackError("pack %r is an evidence pack; --extra-queries takes candidate "
                                "packs, a suite, a query or a directory" % n)
            out.append(p)
            seen.add(p.name)
        return out

    def additional_packs_args(self, extra: Iterable[str] = ()) -> List[str]:
        dirs = [d for d in list(extra or ()) if d]
        return ["--additional-packs=%s" % os.pathsep.join(dirs)] if dirs else []


def _adhoc(spec: str, language: str, offline: bool) -> Pack:
    """A pack named on the command line that no configuration declares: a
    local query, directory or suite, or (online) a pinned CodeQL pack."""
    def clean(text: str) -> str:
        return "extra-" + (re.sub(r"[^A-Za-z0-9_.-]+", "-", text).strip("-") or "extra")

    p = Path(spec)
    if p.exists():
        return Pack(name=clean(p.stem), kind="candidates", language=language,
                    path=p.resolve(), origin="command line", default=False)
    if spec.startswith("codeql:"):
        if offline:
            raise PackError("--extra-queries %s: an offline run takes only packs in the home "
                            "or local paths" % spec)
        try:
            src = S.parse(spec)
        except S.SourceError as e:
            raise PackError(str(e))
        ref = "%s@%s%s" % (src.location, src.pin, ":" + src.subpath if src.subpath else "")
        return Pack(name=clean(spec[len("codeql:"):]), kind="candidates", language=language,
                    target=ref, origin="command line", default=False)
    raise PackError("no pack named %r is configured, and it is not a local path or a pinned "
                    "codeql:scope/pack@x.y.z (`cull packs` lists what is configured)" % spec)


# -- parsing ------------------------------------------------------------------

def _entry_points() -> Iterable[Any]:
    from importlib import metadata
    eps = metadata.entry_points()
    if hasattr(eps, "select"):
        return eps.select(group=GROUP)
    return eps.get(GROUP, [])           # Python 3.9


def _read_toml(path: Path) -> Dict[str, Any]:
    try:
        with open(path, "rb") as fh:
            return _toml.load(fh)
    except OSError as e:
        raise PackError("cannot read configuration %s: %s" % (path, e.strerror))
    except _toml.TOMLDecodeError as e:
        raise PackError("configuration %s is not valid TOML: %s" % (path, e))


def _source(raw: Any, base: Optional[Path], where: str) -> S.Source:
    try:
        return S.parse(raw, str(base) if base else None)
    except S.SourceError as e:
        raise PackError("%s: %s" % (where, e))


def _check_pack_fields(p: Pack, where: str) -> None:
    if p.kind is not None and p.kind not in KINDS:
        raise PackError("%s (%s): kind must be one of %s" % (where, p.name, ", ".join(KINDS)))
    if p.language is not None and p.language not in LANGUAGES:
        raise PackError("%s (%s): language %r is not one of %s"
                        % (where, p.name, p.language, ", ".join(sorted(LANGUAGES))))
    bad = [f for f in p.families if f not in FAMILY_OF]
    if bad:
        raise PackError("%s (%s): no evidence reader for %s" % (where, p.name, ", ".join(bad)))


def _merge(cfg: Config, data: Mapping[str, Any], base: Optional[Path], origin: str) -> None:
    unknown = set(data) - {"packs", "frontends"}
    if unknown:
        raise PackError("%s: unknown key(s) %s (a configuration has [[packs]] and [[frontends]])"
                        % (origin, ", ".join(sorted(unknown))))
    seen_packs: Dict[str, str] = {}
    seen_fes: Dict[str, str] = {}
    for i, raw in enumerate(data.get("packs") or []):
        where = "%s: packs #%d" % (origin, i + 1)
        if not isinstance(raw, Mapping):
            raise PackError("%s is not a table" % where)
        bad = set(raw) - _PACK_KEYS
        if bad:
            raise PackError("%s: unknown key(s) %s" % (where, ", ".join(sorted(bad))))
        name = raw.get("name")
        if not name:
            raise PackError("%s has no name" % where)
        if not raw.get("source"):
            raise PackError("%s (%s) has no source" % (where, name))
        sub = raw.get("path")
        if sub is not None and (str(sub).startswith("/") or ".." in Path(str(sub)).parts):
            raise PackError("%s (%s): path must stay inside the source" % (where, name))
        p = Pack(name=str(name), source=_source(raw["source"], base, "%s (%s)" % (where, name)),
                 subpath=str(sub) if sub else None, kind=raw.get("kind"),
                 language=raw.get("language"),
                 families=tuple(str(f) for f in (raw.get("families") or ())),
                 default=raw.get("default"), origin=origin)
        _check_pack_fields(p, where)
        if p.name in seen_packs:
            raise PackError("%s: pack %r is declared twice in one configuration (%s and #%d); "
                            "a later configuration may replace it, one configuration may not "
                            "say it twice" % (origin, p.name, seen_packs[p.name], i + 1))
        seen_packs[p.name] = "#%d" % (i + 1)
        cfg.packs[p.name] = p
    for i, raw in enumerate(data.get("frontends") or []):
        where = "%s: frontends #%d" % (origin, i + 1)
        if not isinstance(raw, Mapping):
            raise PackError("%s is not a table" % where)
        bad = set(raw) - _FRONTEND_KEYS
        if bad:
            raise PackError("%s: unknown key(s) %s" % (where, ", ".join(sorted(bad))))
        entry = raw.get("entry")
        if entry is not None and (not isinstance(entry, str) or ":" not in entry):
            raise PackError("%s: entry must be \"module:Class\"" % where)
        src = _source(raw["source"], base, where) if raw.get("source") else None
        if src is None and not entry:
            raise PackError("%s: give a source, an entry, or both" % where)
        name = raw.get("name")
        if name is None and src is None:
            raise PackError("%s: an entry without a source needs a name" % where)
        reqs = tuple(_source(r, base, "%s requires" % where) for r in (raw.get("requires") or ()))
        spec = FrontendSpec(name=str(name) if name else None, source=src, entry=entry,
                            requires=reqs, origin=origin)
        key = spec.name or src.raw
        if key in seen_fes:
            raise PackError("%s: front-end plugin %r is declared twice in one configuration "
                            "(%s and #%d)" % (origin, key, seen_fes[key], i + 1))
        seen_fes[key] = "#%d" % (i + 1)
        # a later layer replaces an earlier entry of the same name, or of the
        # same source when the earlier one had no name
        for old_key, old in list(cfg.frontends.items()):
            if spec.name and old.name == spec.name or (old.source and src and
                                                       old.source.raw == src.raw):
                del cfg.frontends[old_key]
        cfg.frontends[key] = spec


def _env_items(var: str) -> List[Tuple[Optional[str], str]]:
    out = []
    for item in (os.environ.get(var) or "").split():
        name, eq, rest = item.partition("=")
        if eq and not name.startswith(("codeql:", "pypi:", "file:", "git+", "http")) \
                and re.match(r"^[A-Za-z0-9][A-Za-z0-9._/-]*$", name):
            out.append((name, rest))
        else:
            out.append((None, item))
    return out


def _merge_env(cfg: Config) -> None:
    cwd = Path.cwd()
    packs = []
    for name, raw in _env_items(ENV_PACKS):
        src = _source(raw, cwd, ENV_PACKS)
        packs.append({"name": name or S.derived_name(src), "source": raw, "default": True})
    fes = []
    for name, raw in _env_items(ENV_FRONTENDS):
        _source(raw, cwd, ENV_FRONTENDS)
        fes.append(dict({"source": raw}, **({"name": name} if name else {})))
    if packs or fes:
        _merge(cfg, {"packs": packs, "frontends": fes}, cwd, "environment")
        cfg.sources.append("environment")


def load(files: Sequence[str] = (), use_env: bool = True,
         use_entry_points: bool = True) -> Config:
    """The configuration, parsed and validated but not resolved."""
    cfg = Config()
    _merge(cfg, _read_toml(_DEFAULT), _DEFAULT.parent, "built-in defaults")
    cfg.sources.append("built-in defaults")
    if use_entry_points:
        for ep in sorted(_entry_points(), key=lambda e: e.name):
            origin = "entry point %s" % ep.name
            try:
                got = ep.load()
                got = got() if callable(got) else got
            except Exception as e:                     # noqa: BLE001 - name the culprit
                raise PackError("%s did not load: %s" % (origin, e))
            if isinstance(got, (str, os.PathLike)):
                p = Path(got)
                _merge(cfg, _read_toml(p), p.parent, origin)
            elif isinstance(got, Mapping):
                _merge(cfg, got, None, origin)
            else:
                raise PackError("%s returned %s, not a mapping or a TOML path"
                                % (origin, type(got).__name__))
            cfg.sources.append(origin)
    if use_env and os.environ.get(ENV):
        for f in (x for x in os.environ[ENV].split(os.pathsep) if x):
            p = Path(f).resolve()
            _merge(cfg, _read_toml(p), p.parent, str(p))
            cfg.sources.append(str(p))
    if use_env:
        _merge_env(cfg)
    for f in files or ():
        p = Path(f).resolve()
        _merge(cfg, _read_toml(p), p.parent, str(p))
        cfg.sources.append(str(p))
    return cfg


# -- resolution ----------------------------------------------------------------

def check_conflicts(items: Sequence[Tuple[str, str, Path, Optional[str], Sequence[str]]]) -> None:
    """Raise PackError when packs that run together would collide.

    `items` is (entry name, source, root folder, kind, families) per pack.

    * Two different roots that declare the same CodeQL pack name: CodeQL takes
      every fetched pack on --additional-packs and refuses a name it finds
      twice, so cull refuses it first and says which entries clash. Several
      entries that share one source (one root) are fine.
    * Two evidence packs for the same family: which one feeds the proofs
      would be a guess.
    """
    by_name: Dict[str, Dict[str, List[str]]] = {}
    roots: Dict[str, List[Tuple[str, str]]] = {}
    for name, src, root, _kind, _fams in items:
        roots.setdefault(str(root), []).append((name, src))
    for root, users in roots.items():
        for pname in qlpack.pack_names(Path(root)):
            by_name.setdefault(pname, {})[root] = ["%s (%s)" % u for u in users]
    probs = []
    for pname, where in sorted(by_name.items()):
        if len(where) > 1:
            probs.append("CodeQL pack %s comes from more than one source: %s. CodeQL cannot "
                         "load two packs with one name in a run; keep one of them"
                         % (pname, "; ".join(", ".join(v) for v in where.values())))
    fams: Dict[str, List[str]] = {}
    for name, _src, _root, kind, families in items:
        if kind == "evidence":
            for f in {FAMILY_OF.get(x, x) for x in families}:
                if name not in fams.setdefault(f, []):
                    fams[f].append(name)
    for fam, names in sorted(fams.items()):
        if len(names) > 1:
            probs.append("evidence packs %s all claim %s; one family has one evidence pack. "
                         "Give each pack different families, or replace one by reusing its "
                         "name in a later configuration" % (" and ".join(names), fam))
    if probs:
        raise PackError("packs conflict:\n  " + "\n  ".join(probs))


def describe_pack_files(p: Pack, target: Path, root: Path) -> Dict[str, Any]:
    """Fill what the configuration left out from the pack's `cull:` block and
    validate it. Returns the lock fields (kind, language, families, default,
    version)."""
    man = qlpack.find_root(target, root) or (root if qlpack.manifest(root) else None)
    info = qlpack.read(man) if man else {}
    c = info.get("cull") or {}
    api = c.get("api")
    if api is not None and api not in qlpack.SUPPORTED_PACK_API:
        raise PackError("pack %s: its qlpack.yml says cull api %r; this cull-core reads %s"
                        % (p.name, api, ", ".join(map(str, qlpack.SUPPORTED_PACK_API))))
    kind = p.kind or c.get("kind") or "candidates"
    language = p.language or c.get("language") or "cpp"
    fams = p.families or tuple(str(f) for f in (c.get("families") or ()))
    default = p.default if p.default is not None else bool(c.get("default", False))
    probe = Pack(name=p.name, kind=kind, language=str(language), families=tuple(fams))
    _check_pack_fields(probe, "pack")
    if kind == "evidence" and not fams:
        raise PackError("pack %s is an evidence pack and names no families (in the "
                        "configuration or its qlpack.yml cull: block)" % p.name)
    if kind == "evidence" and not target.is_dir():
        raise PackError("pack %s: an evidence pack is a directory; its stages run files in it"
                        % p.name)
    return {"kind": kind, "language": str(language), "families": list(fams),
            "default": bool(default), "version": info.get("version")}


def _apply(p: Pack, fields: Mapping[str, Any], target: Path, root: Path) -> None:
    p.kind, p.language = fields["kind"], fields["language"]
    p.families, p.default = tuple(fields["families"]), fields["default"]
    p.version = fields.get("version")
    p.path, p.root = target, root


def _python_paths(paths: Iterable[str]) -> None:
    import sys
    for p in reversed(list(paths)):
        if p not in sys.path:
            sys.path.insert(0, p)


def resolve(cfg: Config, fetch_missing: bool = True, tolerate: bool = False,
            note=lambda m: None) -> Config:
    """Give every pack a local path and every front-end plugin an importable
    entry: `file:` sources in place, everything else from the home (fetched
    there now when `fetch_missing` and it is not there yet).

    With `tolerate`, a pack that cannot be resolved stays unresolved (for
    listings) instead of raising."""
    from . import engine, home as H
    if cfg.offline:
        cfg.resolved = True
        return cfg
    lock: Dict[str, Any] = {}
    remote = [p.source for p in cfg.packs.values() if p.source and p.source.kind != "file"]
    remote += [s.source for s in cfg.frontends.values()
               if s.source and not (s.source.kind == "file" and s.source.local_path().is_dir())]
    remote += [r for s in cfg.frontends.values() for r in s.requires]
    if remote or os.environ.get("CULL_HOME") or cfg.home is not None:
        cfg.home = cfg.home or H.resolve_home(None)
        engine.set_home(cfg.home)
        if H.lock_path(cfg.home).is_file():
            try:
                lock = H.read_lock(H.lock_path(cfg.home))
            except H.HomeError:
                lock = {}

    def from_lock(section: str, raw: str) -> Optional[Dict[str, Any]]:  # packs
        for e in lock.get(section) or []:
            if e.get("source") == raw:
                return e
        return None

    def missing() -> List[str]:
        out = []
        for p in cfg.packs.values():
            if p.source and p.source.kind != "file":
                e = from_lock("packs", p.source.raw)
                if e is None or not (cfg.home / e["root"]).exists():
                    out.append(p.source.raw)
        for spec in cfg.frontends.values():
            for src in list(spec.requires) + ([spec.source] if spec.source else []):
                if src.kind == "file" and src.local_path().is_dir():
                    continue
                e = _lock_python(lock, src.raw)
                if e is None or not _present(cfg.home, e):
                    out.append(src.raw)
        return out

    if fetch_missing and cfg.home is not None and missing():
        from . import auth, fetch as F
        bad = auth.check_env()
        if bad and not tolerate:
            raise PackError("; ".join(bad))
        note("cull: fetching %s into the home %s" % (", ".join(missing()), cfg.home))
        try:
            lock = F.fetch(cfg, cfg.home, note=note)
        except (F.FetchError, F.LeakError, H.HomeError) as ex:
            if not tolerate:
                raise PackError(str(ex))
        engine.set_home(cfg.home)

    def fetcher():
        raise PackError("not in the home %s: run `cull fetch`" % cfg.home)

    for p in list(cfg.packs.values()):
        if p.source is None:
            continue
        try:
            if p.source.kind == "file":
                root = p.source.local_path()
                if not root.exists():
                    raise PackError("pack %s: %s does not exist" % (p.name, p.source.raw))
                target = root / p.subpath if p.subpath else root
                if not target.exists():
                    raise PackError("pack %s: %s is not in %s" % (p.name, p.subpath, root))
                pack_root = root if root.is_dir() else root.parent
            else:
                e = from_lock("packs", p.source.raw)
                if e is None or not (cfg.home / e["root"]).exists():
                    raise PackError("pack %s (%s) is not in the home %s: run `cull fetch`"
                                    % (p.name, p.source.raw, cfg.home))
                pack_root = cfg.home / e["root"]
                sub = "/".join(x for x in (p.source.inner_path(), p.subpath) if x)
                target = pack_root / sub if sub else pack_root
                if not target.exists():
                    raise PackError("pack %s: %s is not in %s" % (p.name, sub, p.source.raw))
            _apply(p, describe_pack_files(p, target, pack_root), target, pack_root)
        except PackError:
            if not tolerate:
                raise
        except Exception as ex:                     # a fetch failure
            if not tolerate:
                raise PackError("pack %s: %s" % (p.name, ex))

    resolved_packs = [p for p in cfg.packs.values() if p.root is not None]
    try:
        check_conflicts([(p.name, p.source.raw if p.source else "", p.root, p.kind, p.families)
                         for p in resolved_packs])
    except PackError:
        if not tolerate:
            raise

    owner: Dict[str, str] = {}
    for key, spec in cfg.frontends.items():
        try:
            for name, ref in _resolve_frontend(cfg, spec, lock, False, fetcher):
                src = ref.get("source") or ref.get("entry")
                if name in owner and owner[name] != src:
                    raise PackError("two front-end plugins are named %s: one from %s, one from "
                                    "%s. A name selects one plugin (`--from %s`); give one of "
                                    "them another name in its [[frontends]] entry, or drop it"
                                    % (name, owner[name], src, name))
                owner[name] = src
                cfg.frontend_refs[name] = ref
        except Exception as ex:                     # noqa: BLE001
            if not tolerate:
                raise PackError(str(ex) if isinstance(ex, PackError) else
                                "front-end plugin %s: %s" % (spec.name or key, ex))
    cfg.resolved = True
    return cfg


def _resolve_frontend(cfg: Config, spec: FrontendSpec, lock: Mapping[str, Any],
                      fetch_missing: bool, fetcher):
    paths: List[str] = []
    out: List[Tuple[str, Dict[str, Any]]] = []
    for r in spec.requires:
        paths += _python_source(cfg, r, lock, fetch_missing, fetcher)["paths"]
    if spec.source is None:
        _python_paths(paths)
        return [(spec.name, {"entry": spec.entry, "source": None, "version": None})]
    got = _python_source(cfg, spec.source, lock, fetch_missing, fetcher)
    paths += got["paths"]
    _python_paths(paths)
    entries = {spec.name: spec.entry} if spec.entry else dict(got["entries"])
    if spec.name and not spec.entry:
        if spec.name not in entries:
            raise PackError("front-end plugin %s: %s declares no cull.frontends entry point "
                            "named %s (it has: %s)" % (spec.name, spec.source.raw, spec.name,
                                                       ", ".join(sorted(entries)) or "none"))
        entries = {spec.name: entries[spec.name]}
    if not entries:
        raise PackError("%s declares no cull.frontends entry point; give name and entry"
                        % spec.source.raw)
    for name, ref in entries.items():
        out.append((name, {"entry": ref, "source": spec.source.raw, "version": got["version"]}))
    return out


def _lock_python(lock: Mapping[str, Any], raw: str) -> Optional[Dict[str, Any]]:
    """The lock's record of one Python source (a plugin's, or a requirement),
    with every plugin entry it provides."""
    found = None
    entries: Dict[str, str] = {}
    for e in lock.get("frontends") or []:
        if e.get("source") == raw:
            found = found or dict(e)
            entries[e["name"]] = e["entry"]
        for r in e.get("requires") or []:
            if r.get("source") == raw and found is None:
                found = dict(r)
    if found is not None:
        found["entries"] = entries
    return found


def _python_source(cfg: Config, src: S.Source, lock: Mapping[str, Any], fetch_missing: bool,
                   fetcher) -> Dict[str, Any]:
    """{"paths", "entries", "version"} for one Python source, online."""
    from . import fetch as F, home as H
    if src.kind == "file" and src.local_path().is_dir():
        root = src.local_path()
        entries, version = F.pyproject_entries(root)
        pp = root / "src" if (root / "src").is_dir() else root
        return {"paths": [str(pp)], "entries": entries, "version": version}
    e = _lock_python(lock, src.raw)
    if e is None or not _present(cfg.home, e):
        if not fetch_missing:
            raise PackError("%s is not in the home %s: run `cull fetch`" % (src.raw, cfg.home))
        e = fetcher().python(src)
    paths = [str(cfg.home / rel) for rel in e.get("python_path") or []]
    if e.get("dist_info"):
        paths.append(str(H.site_dir(cfg.home)))
    return {"paths": paths, "entries": e.get("entries") or {}, "version": e.get("version")}


def _present(home: Optional[Path], e: Mapping[str, Any]) -> bool:
    from . import home as H
    if home is None:
        return False
    if e.get("dist_info"):
        return (H.site_dir(home) / e["dist_info"]).is_dir()
    return bool(e.get("python_path")) and all((home / rel).exists() for rel in e["python_path"])


def load_offline(home: Path, lock: Optional[Path] = None) -> Config:
    """The configuration an offline run uses: the home's lock and nothing else."""
    from . import home as H
    home = Path(home).resolve()
    doc = H.read_lock(lock or H.lock_path(home))
    cfg = Config(home=home, offline=True, sources=["home %s" % home])
    for e in doc.get("packs") or []:
        p = Pack(name=e["name"], source=None, subpath=e.get("subpath"), kind=e["kind"],
                 language=e["language"], families=tuple(e.get("families") or ()),
                 default=bool(e.get("default")), origin="home",
                 path=home / e["path"], root=home / e["root"], version=e.get("version"))
        p.locked_source = e["source"]           # type: ignore[attr-defined]
        cfg.packs[p.name] = p
    H.add_python_paths(home, doc)
    for e in doc.get("frontends") or []:
        cfg.frontend_refs[e["name"]] = {"entry": e["entry"], "source": e["source"],
                                        "version": e.get("version")}
    cfg.resolved = True
    return cfg


# -- the process's configuration ----------------------------------------------

_CURRENT: Optional[Config] = None
_CURRENT_FILES: Tuple[str, ...] = ()


def configure(files: Sequence[str] = (), home: Optional[str] = None, offline: bool = False,
              lock: Optional[str] = None) -> Config:
    """Load (not resolve) the configuration for this process."""
    global _CURRENT, _CURRENT_FILES
    from . import engine, home as H
    if offline:
        if files:
            raise PackError("--offline reads only the home; --config is not used")
        h = H.resolve_home(home)
        if not h.is_dir():
            raise PackError("--offline: no cull home at %s (run `cull fetch --home %s`)" % (h, h))
        try:
            _CURRENT = load_offline(h, Path(lock) if lock else None)
        except H.HomeError as e:
            raise PackError(str(e))
        engine.set_home(h)
    else:
        _CURRENT = load(files)
        if home:
            _CURRENT.home = H.resolve_home(home)
            engine.set_home(_CURRENT.home)
    _CURRENT_FILES = tuple(files or ())
    return _CURRENT


def current() -> Config:
    """The process's configuration, loaded and resolved on first use (without
    fetching: an unfetched remote source stays unresolved)."""
    global _CURRENT
    if _CURRENT is None:
        configure(_CURRENT_FILES)
    if not _CURRENT.resolved:
        resolve(_CURRENT, fetch_missing=False, tolerate=True)
    return _CURRENT


def reset() -> None:
    """Forget the loaded configuration (tests)."""
    global _CURRENT, _CURRENT_FILES
    from . import engine
    _CURRENT, _CURRENT_FILES = None, ()
    engine.set_home(None)


def describe(cfg: Optional[Config] = None) -> List[Tuple[str, str, str, str, str]]:
    """Rows for `cull packs`: (name, kind, language or families, default, source)."""
    cfg = cfg or current()
    rows = []
    for p in cfg.packs.values():
        scope = ",".join(p.families) if p.kind == "evidence" else (p.language or "?")
        src = p.source.raw if p.source else getattr(p, "locked_source", None) or p.target or ""
        if p.path is None:
            src += "  (not fetched)"
        rows.append((p.name, p.kind or "?", scope, "yes" if p.default else "-", src))
    return rows
