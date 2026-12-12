# Writing a front-end plugin

A front-end plugin lets cull scan something it cannot read directly.

- **What it does.** It turns its input into a directory of C that compiles,
  and keeps the facts that C does not carry: where each line came from, and
  which object sizes it inferred rather than read.
- **What cull does.** cull builds and scans that C with the configured packs,
  unchanged.
- **What the plugin decides.** It has the last word on what a proof against
  an inferred size means, and on where each finding points.

```sh
cull scan --from myformat PATH
```

A plugin is ordinary Python, in its own package, under any licence, kept
wherever you keep code. cull-core never names one.

## The contract at a glance

| | |
|---|---|
| entry-point group | `cull.frontends` |
| base class | `cull.frontend.Frontend` |
| API version | `cull.frontend.PLUGIN_API` (currently `1`); a plugin declares `plugin_api = 1` |
| supported by this cull-core | `cull.frontend.SUPPORTED_PLUGIN_APIS` (`(1,)`) |
| discovery | entry points of installed distributions; `[[frontends]]` in configuration; offline: only the home's lock |

### The plugin API version

Every plugin class sets `plugin_api` to the API it was written against. cull
refuses to load a plugin that:

- sets no `plugin_api`, or
- sets a version not in `SUPPORTED_PLUGIN_APIS`.

The message names the plugin and the versions supported. `cull fetch` checks
this at fetch time, and `cull check --offline` checks it again.

The version changes only when a hook's signature or meaning changes
incompatibly. A hook added later gets a default that changes nothing, so a
plugin written for API 1 keeps working on every cull-core that lists 1.

## One plugin, or several

- **Selection is explicit.** A scan uses exactly the plugin `cull scan --from
  NAME` names, and no plugin without `--from`. cull does not look at a
  target's language, file type or contents to choose one. Two plugins for the
  same format coexist, and the user picks per scan.
- **Names are unique.** Your plugin's entry-point name is its `--from` name.
  If another source attaches a plugin with the same name, cull stops with an
  error naming both sources, at `cull fetch` and at a scan. The user resolves
  it by giving one a different `name` in its `[[frontends]]` entry.
- **Configuration wins over installation.** A `[[frontends]]` entry replaces
  an installed entry point of the same name. A later configuration layer
  replaces an earlier one's entry of the same name. One layer may not declare
  a name twice.
- **One `--from` per scan.** Giving `--from` twice is an error. To scan a
  target with two plugins, run two scans.

So pick a specific entry-point name for your plugin (`acme-elf`, not
`binary`). One package may ship several plugins under different names.

## The interface

```python
from cull.frontend import Frontend, FrontendError

class MyFormatPlugin(Frontend):
    plugin_api = 1                     # required
    version = "1.4.0"                  # optional; the distribution's version wins
    record_keys = ("origin",)          # per-record keys the JSON report keeps
    meta_keys = ("myformat",)          # top-level keys the JSON report keeps

    @classmethod
    def open(cls, path):
        if not is_mine(path):
            raise FrontendError("%s was not written by myformat" % path)
        return cls(path)

    def build_command(self):
        return "make -C c-out"         # traced into the CodeQL database; None keeps --build

    def after_evidence(self, objs, recs, rebuild, note):
        ...                            # re-decide what rests on an inferred size

    def finish(self, recs, meta, note):
        for r in recs:
            r["frontend_location"] = where_in_original(r)
        meta["myformat"] = {"version": 1}

    @classmethod
    def refusal_descriptions(cls):
        return {"myformat-inferred-size": "the object size was inferred by myformat"}

    @classmethod
    def doctor_rows(cls):
        return [("myformat", cls.version or "-", "present", "--from myformat")]
```

### The hooks, in the order cull calls them

| when | call | what it is for |
|---|---|---|
| before the scan | `open(path)` (class method) | read PATH; raise `FrontendError` (exit 2) if this plugin did not write it |
| before the scan | `build_command()` | the command that compiles PATH's C. `None`, or an explicit `--build`, keeps the scan's own |
| after the write evidence becomes records, before triage | `after_evidence(objs, recs, rebuild, note)` | re-decide a verdict that rests on an inferred size; `rebuild(ev)` builds a fresh record from one evidence object |
| after triage | `finish(recs, meta, note)` | the last word: verdicts, locations, the plugin's summary in `meta` |
| on load | `refusal_descriptions()` (class method) | text for any refusal codes the plugin adds |
| `cull doctor` | `doctor_rows()` (class method) | `(tool, version, status, note)` rows |

`note(msg)` writes a progress line, which `--quiet` silences. Every hook but
`open` has a default that does nothing.

### What a plugin hands back

The plugin hands data back on the records and in `meta`. The reports read
that data and never import the plugin:

| on | key | read by |
|---|---|---|
| a record | `frontend_location`: one line, where the record is in the original | text report |
| a record | `frontend_note`: a sentence | case file |
| a record | `frontend_sarif`: `{"address": {...}, "properties": {...}}` | SARIF: `address` is SARIF 2.1.0's `physicalLocation.address`; `properties` merge into the result's |
| a record | the keys `record_keys` names | JSON findings |
| `meta` | the keys `meta_keys` names | JSON top level |
| the layer 2 model | `frontend_extent`: `{"tier", "base", "reason"}`, optionally `"scale"`, `"scale_reason"` | triage: ranks as `tier` with score `base × scale` |

A plugin never changes what the packs see: they run on the C it wrote. What
it changes is what cull claims about that C.

## Packaging

Register the class under `cull.frontends`. The entry point's name is what
`--from` selects:

```toml
# pyproject.toml
[project]
name = "acme-cull-myformat"
version = "1.4.0"
dependencies = []                      # see below

[project.entry-points."cull.frontends"]
myformat = "acme_cull_myformat:MyFormatPlugin"
```

Notes:

- **cull-core is not a dependency.** It is the host, so don't list it.
- **Requirements are not installed automatically.** `cull fetch` unpacks
  plugin wheels without their dependencies, so a home holds exactly what the
  lock names. List each dependency in the `[[frontends]]` entry's
  `requires`, pinned.
- **Pure Python.** The wheel must be `py3-none-any`: the home moves between
  machines.

## Attaching it

Any one of these works. None of them changes cull-core.

**Installed in the same environment** (development):
`pip install -e .`. The entry point is found.

**From a pinned source**, through configuration:

```toml
[[frontends]]
name = "myformat"
source = "pypi:acme-cull-myformat==1.4.0"     # any private index (CULL_PYPI_INDEX_URL)
requires = ["pypi:lief==0.14.1"]
```

or

```toml
[[frontends]]
source = "https://files.internal/whl/acme_cull_myformat-1.4.0-py3-none-any.whl#sha256=<hex>"
```

or a source tree (its `pyproject.toml` entry points are read; `src/` goes on
`sys.path` when present):

```toml
[[frontends]]
name = "myformat"
source = "git+ssh://git@git.internal/sec/cull-myformat.git@<40-hex>"
```

**By environment**:
`CULL_FRONTENDS="myformat=pypi:acme-cull-myformat==1.4.0"`.

**Already importable**, without a source (online only):

```toml
[[frontends]]
name = "myformat"
entry = "acme_cull_myformat:MyFormatPlugin"
```

After `cull fetch`, the plugin lives in the home (`site/` or `site-src/`).
`cull scan --offline --from myformat PATH` then loads it from there and
nowhere else.

## Testing

`tests/test_frontend.py` in cull-core drives a complete fake plugin through
every hook and every report format, with no CodeQL. Copy its shape.

`cull version --json` lists each plugin with its version, source and
`plugin_api`, or the error that stopped it loading. `cull check` reports any
plugin that fails to load.
