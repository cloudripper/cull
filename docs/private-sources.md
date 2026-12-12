# Private sources and authentication

Private and closed-source packs and front-end plugins are the normal case.
Every source form works against private hosts:

- a GitHub or GHES container registry;
- a private git server over HTTPS or SSH;
- an internal file server;
- a private Python index.

The rule: **credentials come from the environment or from files, never from
configuration**. A source that carries one (`https://user:pass@…`,
`https://TOKEN@…`, `?access_token=…`) is refused when the configuration loads.

## Where credentials come from

| variable | holds | used for |
|---|---|---|
| `CULL_GITHUB_TOKEN` | a GitHub token (PAT or app token) | CodeQL registry packs on ghcr.io; git and downloads on GitHub hosts |
| `CULL_GITHUB_TOKEN_FILE` | a path to a file holding that token | the same, when secrets arrive as files |
| `GITHUB_TOKEN` | a GitHub token | the fallback when neither of the above is set |
| `CULL_GITHUB_HOSTS` | space-separated extra hosts | a GHES host the GitHub token is also sent to |
| `CULL_REGISTRIES_AUTH` | `<registry_url>=<token>[,…]` (CodeQL's own format, not JSON) | CodeQL packs on GHES container registries |
| `CULL_REGISTRIES_AUTH_FILE` | a path to a file holding that string | the same, as a file |
| `NETRC` | a path to a netrc file (default `~/.netrc`) | basic authentication for git over HTTPS and cull's downloads to any other host |
| `SSH_AUTH_SOCK` and your SSH config | an SSH agent | `git+ssh://` sources |
| `CULL_PYPI_INDEX_URL` (else `PIP_INDEX_URL`) | the Python index for `pypi:` sources | a `user:password@` in it becomes a header, never a logged URL |

The token is read from `CULL_GITHUB_TOKEN`, else `CULL_GITHUB_TOKEN_FILE`,
else `GITHUB_TOKEN`. A file is read once, when it is needed.

### `NETRC` and the `_FILE` variables are paths

`NETRC`, `CULL_GITHUB_TOKEN_FILE` and `CULL_REGISTRIES_AUTH_FILE` each hold the
**path** of a file. The secret goes in the file, never in the variable. With
BuildKit, for example, mount the netrc text as a secret file and point
`NETRC` at it:

```dockerfile
RUN --mount=type=secret,id=netrc,target=/run/secrets/netrc \
    NETRC=/run/secrets/netrc cull fetch --home /opt/cull --locked --strict
```

`cull fetch` checks these variables before it does anything (exit 2):

- A value that is not a readable file is an error.
- A value that looks like the secret itself (netrc text such as
  `machine … login … password …`, a token, `url=token` pairs) gets its own
  error telling you to write it to a file and set the variable to the file's
  path.

Neither message repeats the value, and the value is masked in all output.

## How each tool receives them

| tool | how | where the secret never goes |
|---|---|---|
| CodeQL (`pack download`, `pack install`, `database analyze`, `resolve`, `query compile`) | `--github-auth-stdin`, or `--registries-auth-stdin` when registries are configured (the GitHub token then joins the list as `https://ghcr.io/v2/`), with the value on standard input | the command line (visible in `ps`) |
| git over HTTPS | an `http.<url>.extraheader` set through `GIT_CONFIG_COUNT` / `GIT_CONFIG_KEY_n` / `GIT_CONFIG_VALUE_n` in the git child's environment: the GitHub token for GitHub hosts, the netrc entry for others | `.git/config`, `~/.gitconfig`, the command line |
| git over SSH | your SSH agent and SSH config, unchanged | |
| cull's own downloads (tarballs, wheels, the Python index) | an `Authorization` header: the GitHub token (bearer) for GitHub hosts, else the netrc entry for the host (basic) | any other host: the header is dropped when a redirect leaves the host |

The GitHub token goes only to github.com and its download hosts
(`api.github.com`, `codeload.github.com`, `raw.githubusercontent.com`,
`objects.githubusercontent.com`, `ghcr.io`), plus any listed in
`CULL_GITHUB_HOSTS`. It is never sent to an arbitrary host.

## Nothing reaches disk or logs

- **Nothing written.** No credential is written to the home, `cull.lock`,
  git configuration or a temporary file.
- **Output masked.** Every value read from these variables and files is
  replaced with `***` in all of cull's output: progress, errors, CodeQL's and
  git's messages, `cull version`. That covers the token itself and the
  base64 forms cull builds from it.
- **Checked after every fetch.** The leak check runs after every `cull fetch`
  ([The cull home](home.md#the-leak-check)). It fails (exit 4) if any of
  these values appears anywhere in the home.

So it is safe to set secrets only while `cull fetch` runs, for example as
BuildKit secret files. `cull check --offline` and `cull scan --offline` need
no credentials.

## Recipes

**A private CodeQL pack on ghcr.io**

```sh
export CULL_GITHUB_TOKEN_FILE=/run/secrets/gh_token      # read:packages
export CULL_PACKS="codeql:acme/cull-cpp-cwe787@1.2.0"
cull fetch --home /opt/cull
```

**Packs on a GHES registry and ghcr.io at once**

```sh
export CULL_REGISTRIES_AUTH_FILE=/run/secrets/registries
# the file: https://containers.ghe.example/v2/=ghp_xxx
export CULL_GITHUB_TOKEN_FILE=/run/secrets/gh_token      # joins as ghcr.io's entry
```

**A private GitHub repository, pinned by commit**

```toml
[[packs]]
name = "writes"
source = "git+https://github.com/acme/cull-packs.git@<40-hex>#path=cpp-cwe787"
```

**A self-hosted git server over SSH**

```toml
[[packs]]
name = "lifetime"
source = "git+ssh://git@git.internal/sec/cull-packs.git@<40-hex>#path=cpp-cwe416"
```

Run with an SSH agent (`ssh-add`), or a deploy key in your SSH config.

**An internal file server with netrc**

```
# /run/secrets/netrc
machine files.internal login ci password <secret>
```

```toml
[[packs]]
name = "extra"
source = "https://files.internal/packs/extra-2.0.0.tgz#sha256=<hex>"
```

```sh
NETRC=/run/secrets/netrc cull fetch --home /opt/cull
```

**A front-end plugin from a private index**

```sh
export CULL_PYPI_INDEX_URL=https://pypi.internal/simple/
export NETRC=/run/secrets/netrc          # machine pypi.internal …
export CULL_FRONTENDS="myformat=pypi:acme-cull-myformat==1.4.0"
```

The index can be any Simple-API server: devpi, Artifactory, Nexus, or a
static directory of HTML pages.
