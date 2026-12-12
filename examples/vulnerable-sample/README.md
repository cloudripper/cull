# vulnerable-sample

A deliberately vulnerable toy archive extractor (`unpack.c`) so that a first
`cull scan` finds something. It has one bug from each class the example pack
covers:

| function | bug | example query |
|---|---|---|
| `read_entry` | `memcpy` length read from the archive, never checked against the 256-byte destination | `cull-example/cpp/unchecked-copy-length` |
| `read_index` | entry count from the archive multiplied into a `malloc` size, which can wrap | `cull-example/cpp/overflowing-allocation-size` |
| `extract_entry` | entry name from the archive joined to the output directory, so `../` escapes it | `cull-example/cpp/path-traversal` |

```sh
cull scan --build make --format text examples/vulnerable-sample
```

Do not use this code for anything else.
