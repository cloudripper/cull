# reads

`reads.c` built with `gcc -c reads.c` under a traced CodeQL 2.25.6 database,
analysed with a CWE-787 evidence pack after the read kinds (CWE-125) were
added. `reads.sarif` keeps the evidence, the input labels, their steps and
the call edges, with the pack locations stripped.

The `bad_*` functions each read outside their object (index, heap block,
pointer arithmetic, a memcpy source, a memcmp operand) and must be proven;
the `good_*` ones must not be; `heartbleed` is the unbounded length read
from input, which must rank first among the refusals with its steps;
`not_reads` holds an address-of and a `sizeof` operand that are not reads.

Regenerated 2026-10-24 for the comparison reads: `byte_strcmp` and
`byte_strstr` compare a byte buffer as a string (tier `unterminated-bytes`),
`good_byte_strncmp` is bounded in bounds (DROP), `char_strcmp` and
`macro_strcmp` (through a project macro) are not reads.
The other records are unchanged.
