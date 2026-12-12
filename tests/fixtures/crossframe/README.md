# Cross-frame fixture

Three C cases, deliberately split across files, for the CodeQL flow source. What
each one is for:

| case | files | what it proves |
|---|---|---|
| 1, cross-file copy | `main.c` allocates via `alloc.c`, `copy.c` writes | the destination of the `memcpy` is a parameter; its capacity exists only in another translation unit. `alloc-provenance` must report `same_function: false` and name `alloc.c`. |
| 2, same frame | `main.c` only | the control. A local `char buf[64]` written by `strcpy` in the same function, which the tree-sitter walker already resolves. `alloc-provenance` must report `same_function: true`. |
| 3, cross-file index | `main.c`, `alloc.c`, `copy.c` | an untrusted index stored through a function in another file, so the index taint and the allocation are both inter-procedural. |

There is no build system here on purpose. The database is built with
`--build-mode=none`, so the fixture must work without a compiler ever running.
