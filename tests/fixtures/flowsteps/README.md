# flowsteps

`flow.c` and `api.h` built with `gcc -c flow.c` under a traced CodeQL 2.25.6
database, analysed with a CWE-787 evidence pack. `flowsteps.sarif` keeps the
write evidence, the reachability labels, the call edges and the flow steps
(`taint-steps`, `entry-steps`), with the pack locations stripped.

What it shows: a length read by `read()` reaching the index `body[n]` and,
through `copy_len`, the `memcpy` length; a public function's `n` (declared
in `api.h`) reaching its `memcpy`.
