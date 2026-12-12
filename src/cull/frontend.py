"""Front-end plugins: scanning something that is not C source, as C.

A front-end plugin turns an artifact cull cannot read directly into a
directory of C that compiles, and keeps the facts that C does not carry:
where each line came from, and which object sizes the plugin inferred rather
than read. cull builds and scans that C with its configured packs,
unchanged; the plugin has the last word on what a proof against an inferred
size means, and on where each record points.

A front-end plugin is a separate package. It is attached in either of two
ways, neither of which changes cull-core:

* registered under the entry-point group `cull.frontends`::

      [project.entry-points."cull.frontends"]
      myformat = "some_package.plugin:MyFormatPlugin"

* or named in a pack configuration (`cull.packs`)::

      [frontends]
      myformat = "some_package.plugin:MyFormatPlugin"

`cull scan --from myformat DIR` loads it. The class subclasses
:class:`Frontend`; cull calls, in order:

1. ``Frontend.open(path)``: read the directory, raise :class:`FrontendError`
   if it is not one this plugin wrote;
2. ``build_command()``: the command that compiles the C (traced into the
   CodeQL database), or ``None`` to use the scan's own ``--build``;
3. ``after_evidence(objs, recs, rebuild, note)``: once the write evidence is
   records, before triage: re-decide what rests on an inferred size;
   ``rebuild(ev)`` makes a fresh record from one evidence object;
4. ``finish(recs, meta, note)``: after triage, the last word: verdicts,
   locations, and the plugin's summary into ``meta``.

What a plugin hands back to cull's reports is data on the records and in
``meta``, so the reports need no import of it:

* ``rec["frontend_location"]``: one line saying where the record is in the
  original artifact (text report, case file);
* ``rec["frontend_note"]``: a sentence for the case file;
* ``rec["frontend_sarif"]``: ``{"address": {...}, "properties": {...}}``,
  merged into the SARIF result (``address`` is SARIF's own object);
* the keys :attr:`Frontend.record_keys` and :attr:`Frontend.meta_keys` name
  are copied into the JSON report as they are;
* on the layer 2 model, ``frontend_extent``: ``{"tier", "base", "reason"}``
  and optionally ``"scale"`` and ``"scale_reason"``, which
  :mod:`cull.triage_evidence` ranks as that tier;
* :meth:`Frontend.refusal_descriptions`: the text for refusal codes the
  plugin adds.
"""
from __future__ import annotations

from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

GROUP = "cull.frontends"

#: the front-end plugin API this cull-core implements. A plugin declares the
#: version it was written against as the class attribute `plugin_api`; cull
#: loads it only when that version is in SUPPORTED_PLUGIN_APIS. The version
#: changes only when a hook's signature or meaning changes incompatibly;
#: hooks added later have defaults, so a plugin written for 1 keeps working.
PLUGIN_API = 1
SUPPORTED_PLUGIN_APIS = (1,)

#: what cull keeps in ``meta`` about the front-end plugin of a scan
META_KEY = "_frontend"


class FrontendError(ValueError):
    """The path is not something this plugin can scan, or no front-end plugin
    of that name is installed."""


class Frontend:
    """The base a front-end plugin subclasses. Every hook but :meth:`open` has a
    default that changes nothing."""

    #: the name `--from NAME` selects; set by the entry point's name
    name = ""
    #: the plugin API this plugin was written against (required; see PLUGIN_API).
    #: Deliberately not set here: a subclass must say it.
    plugin_api: Optional[int] = None
    #: the plugin's own version, shown by `cull version` when its
    #: distribution does not say
    version: Optional[str] = None
    #: per-record keys the JSON report carries as they are
    record_keys: Tuple[str, ...] = ()
    #: top-level ``meta`` keys the JSON report carries as they are
    meta_keys: Tuple[str, ...] = ()

    @classmethod
    def open(cls, path: str) -> "Frontend":
        raise NotImplementedError

    def build_command(self) -> Optional[str]:
        return None

    def after_evidence(self, objs: List[Dict[str, Any]], recs: List[Dict[str, Any]],
                       rebuild: Callable[[Dict[str, Any]], Dict[str, Any]],
                       note: Callable[[str], None]) -> None:
        return None

    def finish(self, recs: List[Dict[str, Any]], meta: Dict[str, Any],
               note: Callable[[str], None]) -> None:
        return None

    @classmethod
    def refusal_descriptions(cls) -> Dict[str, str]:
        return {}

    @classmethod
    def doctor_rows(cls) -> List[Tuple[str, str, str, str]]:
        """Rows for `cull doctor`: (tool, version, status, what it is for)."""
        return []


def _entry_points() -> Iterable[Any]:
    from importlib import metadata
    eps = metadata.entry_points()
    if hasattr(eps, "select"):
        return eps.select(group=GROUP)
    return eps.get(GROUP, [])           # Python 3.9


def import_ref(ref: str) -> Any:
    """The object a "module:attr" reference names."""
    import importlib
    mod, _, attr = ref.partition(":")
    obj = importlib.import_module(mod)
    for part in filter(None, attr.split(".")):
        obj = getattr(obj, part)
    return obj


class _Ref:
    """A configured or locked plugin, shaped like an entry point."""

    def __init__(self, name: str, ref: str, source: Optional[str] = None,
                 version: Optional[str] = None):
        self.name, self.value, self.source, self.version = name, ref, source, version

    def load(self) -> Any:
        return import_ref(self.value)


def check_class(name: str, cls: Any) -> type:
    """`cls` if it is a front-end plugin this cull-core can run, else FrontendError."""
    if not (isinstance(cls, type) and issubclass(cls, Frontend)):
        raise FrontendError("the %r front-end plugin is not a cull.frontend.Frontend" % name)
    api = getattr(cls, "plugin_api", None)
    if api is None:
        raise FrontendError("the %r front-end plugin declares no plugin_api; set the class "
                            "attribute plugin_api = %d (the API it was written against)"
                            % (name, PLUGIN_API))
    if api not in SUPPORTED_PLUGIN_APIS:
        raise FrontendError("the %r front-end plugin is written for plugin API %r; this "
                            "cull-core supports %s" % (name, api,
                                                       ", ".join(map(str, SUPPORTED_PLUGIN_APIS))))
    return cls


def available() -> Dict[str, Any]:
    """The front-end plugins by name, not yet imported. Online: the installed
    `cull.frontends` entry points, then the configured [[frontends]] (which
    win on a shared name). Offline: only the plugins the home's lock names."""
    from . import packs
    cfg = packs.current()
    found: Dict[str, Any] = {}
    if not cfg.offline:
        by_name: Dict[str, List[Any]] = {}
        for ep in _entry_points():
            if all(getattr(o, "value", None) != ep.value for o in by_name.get(ep.name, [])):
                by_name.setdefault(ep.name, []).append(ep)
        for name, eps in sorted(by_name.items()):
            found[name] = eps[0] if len(eps) == 1 else _Ambiguous(name, eps)
    for name, ref in cfg.frontend_refs.items():
        # a configured plugin replaces an installed entry point of the same name
        found[name] = _Ref(name, ref["entry"], ref.get("source"), ref.get("version"))
    return found


class _Ambiguous:
    """Two installed distributions register the same `cull.frontends` name:
    loading it is an error that names both, never a silent pick."""

    def __init__(self, name: str, eps: List[Any]):
        self.name, self.eps = name, eps
        self.value = " | ".join(e.value for e in eps)
        self.source = "ambiguous"
        self.version = None

    def load(self) -> Any:
        who = ["%s (%s)" % (e.value, getattr(getattr(e, "dist", None), "name", None)
                            or "an installed distribution") for e in self.eps]
        raise FrontendError("more than one installed package registers the front-end plugin "
                            "%r: %s. Uninstall one, or choose one with a [[frontends]] entry "
                            "named %s (entry = \"module:Class\")"
                            % (self.name, "; ".join(who), self.name))


def load_class(name: str) -> type:
    eps = available()
    if name not in eps:
        have = ", ".join(sorted(eps)) or "none"
        raise FrontendError("no front-end plugin named %r is installed (installed: %s); a "
                            "plugin is a package registered under the %r entry points or "
                            "a [[frontends]] entry in a configuration" % (name, have, GROUP))
    try:
        loaded = eps[name].load()
    except Exception as e:                           # noqa: BLE001 - say which plugin
        raise FrontendError("the %r front-end plugin does not import: %s" % (name, e))
    cls = check_class(name, loaded)
    cls.name = cls.name or name
    _register_refusals(cls)
    return cls


def describe(name: str, ep: Any) -> Dict[str, Any]:
    """{"name", "version", "source", "plugin_api", "error"} for `cull version`."""
    out: Dict[str, Any] = {"name": name, "version": getattr(ep, "version", None),
                           "source": getattr(ep, "source", None), "plugin_api": None}
    dist = getattr(ep, "dist", None)
    if dist is not None:
        out["version"] = out["version"] or dist.version
        out["source"] = out["source"] or "installed distribution %s" % dist.metadata["Name"]
    try:
        cls = check_class(name, ep.load())
        out["plugin_api"] = cls.plugin_api
        out["version"] = out["version"] or getattr(cls, "version", None)
    except Exception as e:                           # noqa: BLE001 - reported
        out["error"] = str(e)
    return out


def open_frontend(name: str, path: str) -> Frontend:
    """Load the front-end plugin `name` and open `path` with it."""
    fe = load_class(name).open(path)
    if not fe.name:
        fe.name = name
    return fe


def _register_refusals(cls: type) -> None:
    from .extract import refusal as R
    for code, text in (cls.refusal_descriptions() or {}).items():
        R.DESCRIPTIONS.setdefault(code, text)


def doctor_rows() -> List[Tuple[str, str, str, str]]:
    """Every installed plugin's doctor rows; a plugin that fails to load is a
    row that says so."""
    rows: List[Tuple[str, str, str, str]] = []
    for name, ep in sorted(available().items()):
        try:
            cls = ep.load()
            rows.extend(cls.doctor_rows() or [("front-end plugin " + name, "-", "present",
                                               "--from " + name)])
        except Exception as e:                       # noqa: BLE001 - doctor never raises
            rows.append(("front-end plugin " + name, "-", "broken", "did not load: %s" % e))
    return rows


def report_keys(meta: Dict[str, Any]) -> Tuple[Tuple[str, ...], Tuple[str, ...]]:
    """The (record keys, meta keys) the scan's plugin asks the JSON report to carry."""
    fe = meta.get(META_KEY)
    if fe is None:
        return (), ()
    return tuple(fe.record_keys), tuple(fe.meta_keys)
