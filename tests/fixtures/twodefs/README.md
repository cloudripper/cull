# twodefs

`twice.c` built twice under one traced CodeQL 2.25.6 database (`build.sh`:
once with `-DPROBE_A`, once without), the way configure compiles each probe
program at the same `conftest.c` path. CodeQL then has one function `probe`
with two definitions, at lines 6–14 and 19–27. `twodefs.sarif` is
`NullEvidence.ql` and `WriteEvidence.ql` over that database, with the pack
locations stripped.

Each definition has a null dereference and an indexed store and load; every
record must name the definition it is in, one row per record. Before 0.4.4
each record came out once per definition, and the parsers kept the span that
sorted first as text.
