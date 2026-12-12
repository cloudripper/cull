# The cull home, the lock and offline scans

`cull fetch` brings every configured pack and front-end plugin into one
directory, the **home**, and records exactly what it fetched in `cull.lock`.

- **Offline.** An offline run loads only from the home and needs no network
  and no credentials.
- **Relocatable.** Every path the lock records is relative to the home, so it
  can be copied or mounted anywhere: built in one image, used in another.

## Where the home is

`--home DIR`, else the `CULL_HOME` environment variable, else `~/.cull`.

```
<home>/
  cull.lock          JSON: every pack and plugin, its source, its pin, its hashes
  packs/<slug>/      CodeQL packs, one folder per source
  site/              pure-Python wheels, unpacked
  site-src/<slug>/   front-end plugin source trees (from file: or git)
  codeql/            CodeQL's package and compile caches (--common-caches)
```

An online scan uses the home too:

- **When.** Whenever `--home` or `CULL_HOME` is given, or the configuration
  names a remote source.
- **Remote sources not yet fetched.** The scan runs `cull fetch` into the
  home first.
- **`file:` sources.** They are used in place.

## `cull fetch`

```sh
cull fetch [--home DIR] [--config FILE ...] [--lock FILE] [--locked] [--strict]
```

`cull fetch`:

1. loads the configuration (built-ins, `cull.packs` entry points,
   `CULL_CONFIG`, `CULL_PACKS`, `CULL_FRONTENDS`, `--config`) and refuses any
   unpinned or credential-bearing source;
2. fetches each source once, into `packs/`, `site/` or `site-src/`;
3. runs `codeql pack install` for every pack with dependencies, so they are
   pinned and cached in `<home>/codeql`. Dependencies the CodeQL bundle
   provides are recorded with the version the bundle carries;
4. imports every front-end plugin from the home and checks its plugin API
   version;
5. runs the [leak check](#the-leak-check);
6. writes `cull.lock`, unless `--locked`.

| flag | effect |
|---|---|
| `--lock FILE` | read and write the lock here (for example a copy committed in your repository); the home always gets its own copy at `<home>/cull.lock` |
| `--locked` | the lock must exist and describe exactly this configuration: same packs and plugins, same sources, same pins, same content hashes and dependency versions, and every git tag still pointing to the commit the lock recorded. Anything else exits 3. The lock is not rewritten |
| `--strict` | warnings are errors: no CodeQL to pin pack dependencies, a dependency that does not resolve, a front-end plugin with no source, token-shaped text or the home's absolute path in the home |

| exit | meaning |
|---|---|
| 0 | fetched; the lock was written (or matched, with `--locked`) |
| 2 | a configuration error: bad TOML, an unknown key, an unpinned or credential-bearing source |
| 3 | a fetch failed (download, git, hash mismatch, a plugin that does not load), `--locked` with no lock or a mismatch, or a `--strict` warning |
| 4 | the leak check failed |

A typical pipeline:

```sh
# once, on a machine with network and credentials; commit cull/cull.lock
cull fetch --home /tmp/h --lock cull/cull.lock

# every image build
CULL_GITHUB_TOKEN_FILE=/run/secrets/gh NETRC=/run/secrets/netrc \
  cull fetch --home /opt/cull --lock cull/cull.lock --locked --strict
cull check --offline --strict --home /opt/cull
```

## `cull.lock`

```json
{
 "lock_version": 1,
 "cull_core": "1.0.0",
 "codeql": "2.27.6",
 "packs": [
  {"name": "writes", "source": "git+https://…@<sha>#path=cpp-cwe787",
   "resolved": "<sha>", "sha256": "…", "installed_sha256": "…",
   "root": "packs/git-cpp-cwe787-…", "path": "packs/git-cpp-cwe787-…", "subpath": null,
   "kind": "evidence", "language": "cpp", "families": ["CWE-787"], "default": true,
   "version": "1.2.0", "dependencies": {".": {"codeql/cpp-all": "12.4.2 (bundled)"}}}
 ],
 "frontends": [
  {"name": "myformat", "entry": "acme_cull_myformat:Plugin",
   "source": "pypi:acme-cull-myformat==1.4.0", "resolved": "<wheel sha256>",
   "sha256": "…", "installed_sha256": "…", "dist_info": "acme_cull_myformat-1.4.0.dist-info",
   "python_path": [], "plugin_api": 1, "version": "1.4.0", "requires": []}
 ]
}
```

The fields that matter:

- `sha256`: the fetched content. For an archive or wheel, the file; for a
  tree, every file by relative path and content.
- `installed_sha256`: what an offline run verifies.
- `codeql`: the engine version the home was fetched with. Because bundled
  dependencies are pinned through it, `cull check --offline --strict`
  compares it with the CodeQL present.

## Offline runs

```sh
cull check --offline [--strict] [--home DIR] [--lock FILE]
cull scan  --offline [--home DIR] [--lock FILE] ... PATH
cull version --json --offline [--home DIR]
```

An offline run loads **only** from the home:

- **Packs:** from the lock. The engine runs them with
  `--additional-packs=<home>/packs` and `--common-caches=<home>/codeql`.
- **Front-end plugins:** from the lock. `site/` and the plugins'
  `site-src/` paths go first on `sys.path`.
- **Ignored:** the built-in configuration, `CULL_CONFIG`, `CULL_PACKS`,
  `CULL_FRONTENDS`, entry points, and plugins installed in the Python
  environment. `--config` with `--offline` is an error.

`cull check --offline` verifies, and lists every problem it finds:

- the home and its lock exist, and the lock version is one this cull-core
  reads;
- every pack's files are present and unchanged since `cull fetch`;
- every pack's `cull: api` is supported;
- no two packs from different sources declare the same CodeQL pack name, and
  no family has two evidence packs;
- every front-end plugin's files are present and unchanged, and the plugin
  imports with a supported plugin API.

With `--strict` it also checks:

- a CodeQL engine is present, at the version in the lock;
- every pack resolves offline (`codeql resolve queries` against the home);
- the leak check passes, warnings included.

| `cull check --offline` exit | meaning |
|---|---|
| 0 | the home has everything an offline run needs |
| 1 | something is missing or changed; each problem on stderr |
| 2 | no home, or no lock |

`cull scan --offline` runs the same check (without `--strict`) before
anything else, and **exits 2** if anything is missing, listing what. A scan
that ran keeps the usual codes: 0, or 1 when there is a `REPORT`
(`--exit-zero` turns that off).

### CodeQL's caches

With a home in use, every CodeQL command cull runs gets
`--common-caches=<home>/codeql`. CodeQL keeps its downloaded packages and
compiled query plans there.

The hashes never include `<home>/codeql`. Inside pack folders they skip
`.codeql/`, `*.qlx` and the root `codeql-pack.lock.yml`, which CodeQL writes.
So precompiling into the home is safe, and so is letting scans fill the
cache:

```sh
codeql query compile --threads=0 --common-caches=/opt/cull/codeql \
  --additional-packs=/opt/cull/packs /opt/cull/packs/*/
```

cull never downloads or ships CodeQL itself. Install the bundle and point
`CULL_CODEQL_HOME` at it.

## The leak check

It runs after every `cull fetch` and reads every file under the home:

| finding | result |
|---|---|
| a credential from this environment (`CULL_GITHUB_TOKEN*`, `GITHUB_TOKEN`, `CULL_REGISTRIES_AUTH*`, a netrc password used, or the base64 forms of these) | error, exit 4 |
| token-shaped text (`ghp_…`, `github_pat_…`, `x-access-token:…`) | warning; error with `--strict` |
| the home's own absolute path, outside `<home>/codeql` (the home is not relocatable) | warning; error with `--strict` |

The offending file is named; the secret is not.
