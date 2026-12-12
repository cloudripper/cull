# cull

A memory-safety finding engine for C and C++ that uses CodeQL as its reader.
Point it at a project. It builds a traced CodeQL database, runs the
configured query packs, and gives you one ranked list. It records what it can
prove, and ranks what it cannot, with the reasons written out.

The rule that makes the output trustworthy: cull calls something a bug
(`REPORT`) or in bounds (`DROP`) only when it can show why. Everything else
comes out with a tier and a sentence. A guess is never presented as a verdict.

cull is the engine plus two extension points:

- **Query packs**, loaded from configuration. GitHub's standard security
  suites and one small example pack run by default. Add your own packs, public
  or private, without changing core.
- **Front-end plugins**, which turn something cull cannot read directly into C
  it can scan, and place each finding back in the original.

The docs cover [extending cull](docs/extending.md),
[private sources and authentication](docs/private-sources.md),
[the cull home, the lock and offline scans](docs/home.md), and
[writing a front-end plugin](docs/writing-a-front-end-plugin.md).

## Install

The Python package is named `cull-core`; it installs the `cull` command and
the `cull` module.

```sh
pip install "cull-core @ git+https://github.com/cloudripper/cull@v1.0.0"
#   or, from a checkout: pip install -e .
export CULL_CODEQL_HOME=/opt/codeql    # an unpacked CodeQL bundle, installed by you
cull doctor                            # what is present and what each part enables
```

cull does not ship or download CodeQL. Get the bundle from GitHub and accept
its terms (see [Licence](#licence)).

## First run

The repository carries a deliberately vulnerable toy archive extractor,
[`examples/vulnerable-sample`](examples/vulnerable-sample). It has one bug of
each class the example pack covers:

```sh
cull scan --build make --format text examples/vulnerable-sample
```

cull traces `make` into a CodeQL database and runs every default pack for the
language: GitHub's `cpp-security-extended` suite and the example pack. It
also decides the C writes with its own arithmetic, then prints one list. In
that list:

| function | bug | found by |
|---|---|---|
| `read_entry` | `memcpy` length read from the archive, never checked | `cull-example/cpp/unchecked-copy-length` |
| `read_index` | archive count multiplied into a `malloc` size, which can wrap | `cull-example/cpp/overflowing-allocation-size` |
| `extract_entry` | archive entry name used as a file path (`../` escapes) | `cull-example/cpp/path-traversal`, and GitHub's `cpp/path-injection` |

Each finding carries its enclosing function's source. `--format json`,
`sarif`, `cases` (Markdown case files) and `digest` give the same list for a
pipeline, CI or a reader. The exit code is 1 when there is a `REPORT`;
`--exit-zero` turns that off.

## What you get

| verdict | meaning |
|---|---|
| `REPORT` | a proof: the bytes do not fit, the free is on every path to the use, every definition reaching a dereference is null, or signed arithmetic always leaves its type |
| `UNDETERMINED` / `ESCALATE`, with a tier | what was established and what was not (`wrap-prone`, `unbounded-extent`, `capacity-elsewhere`, `unresolved`, `freed-on-some-path`, ...), ranked by how likely the finding is and whether input reaches it |
| `DROP` | proven safe (in bounds) |

An alert from a candidate pack (GitHub's suites, the example pack, or yours)
is never `REPORT` or `DROP`, because cull's arithmetic did not examine it. It
is ranked in the same list by the rule's own severity and precision, and by
reachability.

## How it works

| stage | what it does | where |
|---|---|---|
| read | CodeQL runs the configured packs on a traced database. **Evidence packs** emit one evidence object per write, free/use pair, null dereference or integer site. **Candidate packs** emit ordinary alerts | `src/cull/flowsources/`, `src/cull/packs.py` |
| decide | the evidence becomes one typed state; an arithmetic procedure answers "provably escapes", "provably fits", or "refuse, and here is why". With no evidence pack for out-of-bounds writes, a tree-sitter reader of each function feeds the same arithmetic | `src/cull/extract/` |
| judge | optional: narrow questions to an external model about what the arithmetic refused (`--jev`, the `jev` extra) | `src/cull/judge/` |
| rank | deterministic triage tiers from the evidence, weighted by reachability; root-cause grouping | `src/cull/triage_evidence.py`, `src/cull/consolidate.py` |
| ship | text, JSON, SARIF 2.1.0, case files | `src/cull/report/`, `src/cull/casefile.py` |

The evidence readers for out-of-bounds writes and reads (CWE-787/125), use
after free and double free (CWE-416/415), null dereference (CWE-476/690) and
integer overflow (CWE-190/191) are part of core. The evidence packs that feed
them are not: configure one per family, and `cull doctor` shows which families
have one. A family without a pack does not run, and the scan says so.

## Configuration in brief

```toml
# cull.toml, passed with --config cull.toml or CULL_CONFIG=cull.toml
[[packs]]
name = "my-write-evidence"
source = "git+https://github.com/acme/cull-packs.git@<40-hex commit>#path=cpp-cwe787"
kind = "evidence"                  # or say it in the pack's qlpack.yml cull: block
families = ["CWE-787"]

[[packs]]
name = "acme-cpp-security"
source = "codeql:acme/cpp-security-queries@2.1.0"
default = true

[[frontends]]
name = "myformat"
source = "pypi:acme-cull-myformat==1.4.0"
```

Or, without a file: `CULL_PACKS="codeql:acme/cpp-security-queries@2.1.0"` and
`CULL_FRONTENDS="myformat=pypi:acme-cull-myformat==1.4.0"`.

Every remote source is pinned (an exact version, a commit, or a sha256).
Credentials come only from the environment or files (`CULL_GITHUB_TOKEN_FILE`,
`CULL_REGISTRIES_AUTH_FILE`, `NETRC`, an SSH agent). Neither the configuration
nor the home ever holds one.

```sh
cull fetch --home /opt/cull --locked --strict   # everything into a relocatable home + cull.lock
cull check --offline --strict --home /opt/cull  # is everything there?
cull scan --offline --home /opt/cull ...        # no network, nothing outside the home
cull version --json                             # cull, CodeQL, every pack and plugin
```

## Repository

```
src/cull/                  the engine
src/cull/packs.py          pack and front-end plugin configuration
src/cull/sources.py        pinned sources; fetch.py, home.py, auth.py: cull fetch,
                           the home and lock, credentials
src/cull/frontend.py       the front-end plugin interface
src/cull/config/           the built-in configuration
src/cull/qlpacks/standard  GitHub's standard suites, as pack dependencies
src/cull/qlpacks/example-cpp  the example pack
examples/vulnerable-sample a tiny vulnerable project for a first run
tests/                     unit tests and fixtures (no CodeQL needed)
docs/                      extending, private sources, the home, writing a front-end plugin
```

## Licence

Apache License 2.0. The text is in [`LICENSE`](LICENSE); see also
[`NOTICE`](NOTICE).

The CodeQL CLI is not part of cull and is not open source. You get it
from GitHub and accept its terms, which restrict its use on code that is not
open source and forbid redistributing it. cull detects and invokes it, and
never ships or downloads it. GitHub's query packs are referenced as
dependencies, not copied.
