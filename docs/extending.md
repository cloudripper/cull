# Extending cull

cull-core owns one extension contract. Query packs and front-end plugins
come from a pinned **source** named in **configuration**, and work the same
wherever cull runs:

- in place, on a developer machine;
- fetched into a **home** by `cull fetch`;
- offline from that home (`--offline`).

No pack or plugin is listed in cull-core's code, so private ones attach
without changing core.

## Configuration

Configuration is TOML. These sources are merged in this order, and a later
entry with the same `name` replaces an earlier one:

1. the built-in defaults, `src/cull/config/default.toml`;
2. every `cull.packs` entry point an installed Python package registers (see
   [Shipping packs as a Python package](#shipping-packs-as-a-python-package));
3. `CULL_CONFIG`: one or more TOML files, separated by `:` (`;` on Windows),
   resolved against the working directory;
4. `CULL_PACKS` and `CULL_FRONTENDS`: space-separated shorthand (below);
5. `--config FILE` on the command line, repeatable.

An offline run reads none of these. It reads only the home's `cull.lock`
([The cull home](home.md)).

`file:` paths inside a configuration file resolve against that file's
directory.

### `[[packs]]`

```toml
[[packs]]
name = "acme-writes"                  # unique; what --extra-queries NAME selects
source = "git+https://github.com/acme/cull-packs.git@3f1c…(40 hex)#path=cpp-cwe787"
path = "suites/evidence.qls"          # optional: a file or folder inside the source
kind = "evidence"                     # candidates | evidence
families = ["CWE-787"]                # evidence: the families that read this pack
language = "cpp"                      # cpp | java (the database's CodeQL language)
default = true                        # candidates: run on every scan of `language`
```

Only `name` and `source` are required. Whatever the entry leaves out comes
from the pack's own `qlpack.yml` (below). Failing that, the defaults are
`kind = "candidates"`, `language = "cpp"` and `default = false`.

### `[[frontends]]`

```toml
[[frontends]]
name = "myformat"                     # what `cull scan --from myformat` selects
source = "pypi:acme-cull-myformat==1.4.0"
entry = "acme_cull_myformat:Plugin"   # optional: else the source's cull.frontends entry point
requires = ["pypi:lief==0.14.1"]      # optional: more pinned Python sources it imports
```

Without `entry`, cull reads the plugin's `cull.frontends` entry points: from
the wheel's `entry_points.txt`, or from a source tree's `pyproject.toml`.
Without `name`, every plugin the source declares is attached.

A `[[frontends]]` entry with only `name` and `entry` attaches a plugin already
importable in this Python. Online that works. `cull fetch` warns about it,
though, because a home cannot carry it.

Plugin wheels are unpacked without their dependencies, so list every
dependency other than cull-core in `requires`, each pinned.

### Sources

Every remote source is pinned. An unpinned one stops `cull fetch` (exit 2)
before anything is downloaded.

| form | pinned by | example |
|---|---|---|
| `codeql:scope/pack@x.y.z[:path]` | an exact version (cull asks CodeQL for `@=x.y.z`) | `codeql:acme/cpp-queries@2.1.0` |
| `git+https://host/repo.git@<sha or tag>[#path=dir]` | a full 40-hex commit, or a tag (resolved to its commit; the lock records the commit) | `git+https://github.com/acme/packs.git@v0.5.3#path=cpp` |
| `git+ssh://git@host/repo.git@<sha or tag>[#path=dir]` | a full 40-hex commit, or a tag | `git+ssh://git@gitlab.example/sec/packs.git@3f1c…` |
| `git+file:///path/repo.git@<sha or tag>` | a full 40-hex commit, or a tag | a local mirror |
| `https://host/pack.tgz#sha256=<hex>[&path=dir]` | the archive's sha256 | a pack tarball (`.tgz`, `.tar.gz`) |
| `pypi:name==x.y.z` | an exact version (the lock records the wheel's sha256) | `pypi:acme-cull-myformat==1.4.0` |
| `https://host/name-x.y.z-py3-none-any.whl#sha256=<hex>` | the wheel's sha256 | a plugin wheel |
| `file:path` | its content (the lock records the hash) | `file:../packs/mine`, `file:dist/plug.whl` |

The rules:

- **No credentials in a source.** A user or password in the URL, or a query
  parameter that looks like a token, key, secret, signature or auth value, is
  refused. Credentials come from the environment
  ([Private sources and authentication](private-sources.md)).
- **Tags, not branches.** A git source may pin a tag instead of a commit
  (`@v0.5.3`, or `@refs/tags/<name>` for a tag name containing `/`). `cull
  fetch` resolves the tag with `git ls-remote` (an annotated tag to the
  commit it tags), checks out that commit, and records the commit in
  `cull.lock`. Because a tag can be moved, `cull fetch --locked` fails
  (exit 3) when a tag no longer points to the commit the lock recorded;
  fetching without `--locked` takes the new commit and updates the lock. A
  name that is only a branch is refused (exit 3): branches move by design. A
  commit pin is the strictest form; a tag pin plus a committed lock gives the
  same reproducibility with a readable version.
- **HTTPS only.** Plain `http` is accepted only for `127.0.0.1` and
  `localhost`.
- **Archives are extracted safely.** Links, devices and any member path
  outside the archive are refused.
- **Packs the CodeQL bundle carries.** CodeQL never downloads a `codeql/`
  pack its bundle already carries, whatever version is asked for. So
  `codeql:codeql/cpp-queries@x.y.z` must pin the version the bundle carries,
  which cull then copies into the home. Any other version stops `cull fetch`
  with a message naming the bundled version.
- **Registry packs come compiled.** A registry pack comes with its
  dependencies inside (`.codeql/libraries`), pinned by its own lock. cull
  keeps them and records their versions.
- **Pure-Python plugins.** A plugin wheel must be pure Python
  (`*-none-any.whl`): the home is portable across machines.
- **`pypi:` uses your index.** It reads `CULL_PYPI_INDEX_URL`, else
  `PIP_INDEX_URL`, else `https://pypi.org/simple/`. It speaks the Simple API
  (JSON or HTML), so any private index (devpi, Artifactory, Nexus, a static
  directory) works.

### `CULL_PACKS` and `CULL_FRONTENDS`

Space-separated items, each `source` or `name=source`:

```sh
export CULL_PACKS="codeql:acme/cpp-queries@2.1.0 writes=git+ssh://git@git.example/sec/packs.git@3f1c…#path=cpp-cwe787"
export CULL_FRONTENDS="myformat=pypi:acme-cull-myformat==1.4.0"
```

A pack named this way runs by default (`default = true`). Everything else
about it comes from its `qlpack.yml` `cull:` block. Without a name, the name
derives from the source: the CodeQL pack or Python project name, the last
`#path=` segment, or the folder name.

### The `cull:` block in `qlpack.yml`

A pack can say how cull runs it, so a configuration only has to name it:

```yaml
name: acme/cull-cpp-cwe787
version: 1.2.0
dependencies:
  codeql/cpp-all: "*"
cull:
  api: 1              # the pack contract version; cull-core 1.x reads 1
  kind: evidence
  families: [CWE-787]
  language: cpp
  default: true
```

Keys in the configuration win over the block. A pack whose `api` this
cull-core does not read is refused, with a message saying which versions it
reads. CodeQL ignores the block.

## How packs and front-end plugins combine

These rules are deliberate and tested (`tests/test_packs.py`). Each conflict
is an error that names both sides. cull never makes a silent pick.

### Names and layers

- **One name, one entry.** Within one configuration layer (one file, the
  environment, or one entry point), a pack name or a front-end plugin name
  may appear once. Declaring it twice is an error.
- **Later layers replace earlier ones by name.** The layers are built-ins,
  then entry points, then `CULL_CONFIG`, then `CULL_PACKS`/`CULL_FRONTENDS`,
  then `--config`. A later layer that reuses a name replaces that entry. This
  is how you override a built-in, for example
  `name = "cpp-security-extended"` with `default = false`. A replaced pack
  keeps its original place in the run order.
- **Plugins from config replace installed ones.** A configured front-end
  plugin replaces an installed `cull.frontends` entry point of the same name.

### Several packs together

Any number of packs can be configured. In a scan:

- **Evidence packs run first**, family by family (out-of-bounds writes and
  reads, then use after free, null dereference, integer overflow).
- **Candidate packs run next**, each as its own stage: the default packs of
  the scan's language in the order they were first declared, then each
  `--extra-queries` pack in command-line order. A stage that fails takes only
  itself down.
- **All records are ranked as one list.** The same rule at the same location,
  reported by more than one pack, is kept once. The first pack in run order
  keeps it. Different rules at one location are all kept.
- **Shared sources are fetched once.** Several entries may share one source
  (one pack, several suites with `path =`); the home holds it once.
- **One CodeQL pack name, one source.** Two different sources that declare
  the same CodeQL pack name (in their `qlpack.yml`) are an error. That
  includes the same pack from a registry and from git. CodeQL refuses a pack
  name it finds twice on `--additional-packs`. cull refuses first, at
  `cull fetch` (exit 2), at a scan (exit 2) and in `cull check --offline`,
  and says which entries clash. Keep one.
- **One evidence pack per family.** Two evidence packs claiming the same
  family is an error. Split the families between them, or replace one by
  reusing its name in a later layer.
- **A pack folder runs its default suite.** A candidate pack whose `path` is
  a pack folder runs that pack's `defaultSuiteFile` when it names one, as
  `codeql database analyze scope/pack` would. Without one, it runs every
  query in the folder. Point `path` at a suite to choose another.

### Several front-end plugins together

- **Any number can be attached:** through `[[frontends]]`, `CULL_FRONTENDS`,
  installed entry points, or all three. They coexist.
- **A scan uses at most one,** the plugin `--from NAME` names. cull never
  chooses a plugin by language, file type or file contents. Two plugins that
  handle the same language or file type are not a conflict: you pick one per
  scan. Without `--from`, no plugin is used, however many are configured.
- **`--from` may be given once.** Giving it twice is an error (exit 2): run
  one scan per plugin.
- **A plugin name selects exactly one plugin.** Two plugins with the same
  name from different sources are an error (exit 2), at `cull fetch` and at
  a scan. Give one another `name` in its `[[frontends]]` entry, or drop it.
  Two installed distributions that register the same `cull.frontends` name
  are an error when that name is used, unless a `[[frontends]]` entry with
  that name picks one.
- **A source with several plugins attaches them all.** If its
  `[[frontends]]` entry has a `name`, only that plugin is attached.

## Candidate packs

A candidate pack is any CodeQL query, suite or pack whose results are
ordinary alerts. GitHub's suites and the example pack are candidate packs.
Every alert becomes a record in the ranked list:

- **Verdict.** `UNDETERMINED`, because cull's arithmetic did not examine it.
- **Location.** It is placed in its enclosing function, with that function's
  source.
- **Rank.** The rule's `@security-severity` times its `@precision`, times the
  same reachability factor as every other record. A rule with no
  memory-safety CWE tag ranks at half.
- **Duplicates.** The same rule at the same location is kept once, across
  packs.

`--extra-queries` takes:

- a configured name;
- a local query, suite or directory;
- online only, a pinned `codeql:scope/pack@x.y.z[:path]`.

A name that is none of these stops the scan with exit 2 before any database
is built. `--no-default-packs` runs only what is named.

GitHub's standard suites are built in. `cull/standard-suites`
(`src/cull/qlpacks/standard`) declares `codeql/cpp-queries` and
`codeql/java-queries` as dependencies and imports their suites:

- `cpp-security-extended` and `java-security-extended` run by default;
- `cpp-code-scanning`, `cpp-security-experimental`, `cpp-security-and-quality`
  and `java-security-and-quality` run on request.

The example pack (`src/cull/qlpacks/example-cpp`) is a starting point for your
own: three short taint-tracking queries and a `cull:` block.

## Evidence packs

An evidence pack feeds one of cull's evidence families. Records built from it
can be proven (`REPORT`/`DROP`), tiered and ranked. No evidence pack ships
with cull-core. With none configured:

- out-of-bounds writes are decided on the text route;
- use after free, null dereference and integer overflow do not run, and the
  scan says so.

An evidence pack is a directory, because the engine runs its queries in
stages, by file name. That way a slow or failing query takes down only its
own stage.

| family | stage | files | required |
|---|---|---|---|
| CWE-787 (with CWE-125) | write-evidence | `WriteEvidence.ql` | yes |
| | reachability | `TaintedBufferWrite.ql`, `EntryPointReach.ql` | optional |
| | call-graph | `CallGraph.ql`, `FunctionSpans.ql` | optional |
| | allocation | `DestinationAllocation.ql` | optional |
| | flow-steps | `TaintedWriteSteps.ql`, `EntryWriteSteps.ql` | optional |
| | input-hints | `InputHints.ql` | optional |
| | diff-flow (`--diff`) | `DiffFlow.ql`, which imports `ChangedLines.qll` | optional |
| CWE-416 (with CWE-415) | free-evidence | `LifetimeEvidence.ql`, `DanglingEvidence.ql`, `OwnershipEvidence.ql`, `LinkedEvidence.ql` | yes |
| CWE-476 (with CWE-690) | null-evidence | `NullEvidence.ql`, `NullFlowEvidence.ql` | yes |
| CWE-190 (with CWE-191) | integer-evidence | `IntegerEvidence.ql` | yes |

- **A required stage fails:** that family has no records.
- **An optional stage fails:** it is dropped, and the result says it is
  degraded.
- **input-hints and diff-flow:** skipped quietly when the pack lacks their
  query.

Each query reports one result per evidence object:

- **Rule id:** ends in the object's role, such as `.../write-evidence`,
  `.../free-evidence`, `.../null-evidence`, `.../integer-evidence`,
  `.../call-edge`, `.../function-span`, `.../taint-path`, `.../entry-reach`,
  `.../alloc-provenance`, `.../input-hint` or `.../diff-flow`.
- **Message text:** the object as JSON.

The readers define each object's fields:

| role | reader |
|---|---|
| write-evidence | `cull.extract.codeql_evidence` |
| free-evidence and the other lifetime roles | `cull.extract.lifetime_evidence` |
| null-evidence | `cull.extract.null_evidence` |
| integer-evidence | `cull.extract.integer_evidence` |
| taint-path, entry-reach, alloc-provenance, the flow steps | `cull.flowsources.sarif` |
| call-edge, function-span | `cull.extract.codeql_evidence`, `cull.external` |
| input-hint | `cull.hints` |
| diff-flow | `cull.difflow` |

The fixtures in `tests/` exercise every reader without CodeQL.
`tests/fixtures/evidence-pack` is a stub pack with each file name.

## Front-end plugins

See [Writing a front-end plugin](writing-a-front-end-plugin.md).

## Shipping packs as a Python package

A Python package can contribute configuration through a `cull.packs` entry
point. Return a mapping in the TOML file's shape, or a path to a TOML file;
its `file:` sources resolve against that file:

```toml
# acme-cull-packs/pyproject.toml
[project.entry-points."cull.packs"]
acme = "acme_cull_packs:config"
```

```python
# acme_cull_packs/__init__.py
from pathlib import Path

def config():
    return Path(__file__).parent / "cull.toml"
```

`cull fetch` copies those `file:` packs into the home like any other.

## Checking what is configured

```sh
cull packs                 # every pack: name, kind, language, default, source
cull version --json        # cull-core, CodeQL, each pack and plugin with version and source
cull check                 # every configured source parses and is pinned, every plugin loads
cull doctor                # CodeQL, each family's evidence pack, plugins
```
