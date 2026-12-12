# Changelog

## 1.0.0

Initial public release.

### Engine

- Builds a traced CodeQL database of a C or C++ project and returns one
  ranked list. It contains `REPORT` (a proof), refusals with a tier and the
  reasons written out, and `DROP` (proven safe).
- Evidence readers for out-of-bounds writes and reads (CWE-787/125), use
  after free and double free (CWE-416/415), null dereference (CWE-476/690),
  and integer overflow and underflow (CWE-190/191). Each family runs when an
  evidence pack for it is configured. Out-of-bounds writes fall back to a
  built-in text route when none is.
- Output as text, JSON, SARIF 2.1.0, Markdown case files or a digest.
- `--language java` runs the Java candidate packs on a Java database.

### Packs

- GitHub's standard security suites, `cpp-security-extended` and
  `java-security-extended`, run by default. They are declared as dependencies
  of the `cull/standard-suites` pack, not copied. The other published suites
  can be named with `--extra-queries`.
- `cull/example-cpp`, an example pack covering memory copies with unchecked
  lengths, integer overflow in an allocation size, and path traversal.
  `examples/vulnerable-sample` trips all three.
- Candidate packs produce alerts that are ranked beside cull's own records.
  `--no-default-packs` runs only the packs named on the command line.

### Extension contract

- Packs and front-end plugins come from `[[packs]]` and `[[frontends]]`
  configuration entries. They can also come from `CULL_CONFIG`, from
  `CULL_PACKS` / `CULL_FRONTENDS` (space-separated `[name=]source`), from
  `cull.packs` entry points, or from a `cull:` block in a pack's
  `qlpack.yml`.
- Every remote source is pinned:
  - `codeql:scope/pack@x.y.z[:path]`
  - `git+https` or `git+ssh` at a 40-hex commit or a tag, with `#path=`;
    a tag is resolved to its commit, the lock records the commit, and
    `--locked` fails if the tag has moved; branches are refused; several
    packs from one repository at one commit are separate packs
  - a pack tarball or wheel URL with `#sha256=`
  - `pypi:name==x.y.z`
  - `file:`

  Unpinned sources and sources that carry credentials are refused.
- Credentials come from the environment or from files only, and are masked
  in all output:
  - `CULL_GITHUB_TOKEN(_FILE)`, else `GITHUB_TOKEN`
  - `CULL_REGISTRIES_AUTH(_FILE)`
  - `NETRC`, which is a path to a netrc file
  - an SSH agent for `git+ssh`
- `cull fetch --home --lock --locked --strict` writes a relocatable home and
  `cull.lock`, then runs a leak check.
- `cull check --offline` and `cull scan --offline` load only from the home.
  CodeQL's package and compile caches live in the home.
- Front-end plugin API 1: the `cull.frontends` entry-point group and the
  `cull.frontend.Frontend` interface. `cull scan --from NAME` selects a
  plugin.
- Explicit combination rules. A later configuration layer replaces an entry
  of the same name. These are errors:
  - two sources of one CodeQL pack name;
  - two evidence packs for one family;
  - two front-end plugins with one name.
- `cull version --json` lists cull-core, CodeQL, and each pack and front-end
  plugin with its version and source.

### License

Apache License 2.0.
