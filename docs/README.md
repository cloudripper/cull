# cull-core documentation

| page | what it covers |
|---|---|
| [Extending cull](extending.md) | the configuration (`[[packs]]`, `[[frontends]]`), pinned sources, `CULL_PACKS` / `CULL_FRONTENDS`, the `cull:` block in `qlpack.yml`, candidate and evidence packs |
| [Private sources and authentication](private-sources.md) | private registries, repositories, indexes and file servers; where credentials come from and how each tool receives them |
| [The cull home, the lock and offline scans](home.md) | `cull fetch`, `cull.lock`, `--locked`, `--strict`, the leak check, `cull check --offline`, `cull scan --offline`, CodeQL's caches |
| [Writing a front-end plugin](writing-a-front-end-plugin.md) | the `cull.frontends` entry-point group, the `Frontend` interface, the plugin API version, packaging and testing |

Private and closed-source packs and plugins are the normal case. Nothing
needs to be on public PyPI or in a public repository: every source form takes
credentials from the environment, and a fetched home runs with no network at
all.
