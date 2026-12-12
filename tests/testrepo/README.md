# testrepo: a fixture with known answers

Four small C files, written for this fixture and not copied from any corpus.
Every function is either a bug or the safe sibling of one, and the expected
verdict for each is below, so one command checks the whole tool end to end.

```sh
cull scan . --min-confidence 0
```

`../test_testrepo.py` asserts the table below, so the two have to change together.

Nothing here is compiled or run. The files exist to be parsed.

## Expected verdicts

One record per **write**, not per function. The tree-sitter path analyses every
write the walker finds instead of letting the extractor pick the riskiest one, so `copy_into_small_buffer` appears twice: the overflowing `memcpy`
and the in-bounds `buffer[9]` are separate findings with separate verdicts. A
function's verdict, where one is quoted, is its worst write's.

| file | function | route | default (layer 3 off) | with `--jev` | why |
|---|---|---|---|---|---|
| `fixed_overflow.c` | `copy_into_small_buffer` | arithmetic | REPORT | REPORT | 20 bytes into a 10-byte array |
| `fixed_overflow.c` | `copy_into_matching_buffer` | arithmetic | DROP | DROP | 20 bytes into a 20-byte array |
| `pointer_underwrite.c` | `write_before_the_object` | arithmetic | REPORT | REPORT | the destination pointer is `buffer - 4`, so the write starts 4 bytes before the object |
| `pointer_underwrite.c` | `write_inside_after_offset` | arithmetic | DROP | DROP | `buffer + 4`, 4 bytes, into 16 |
| `index_write.c` | `store_past_the_end` | arithmetic | REPORT | REPORT | `slots[12]` on `char slots[10]` |
| `index_write.c` | `store_at_the_last_slot` | arithmetic | DROP | DROP | `slots[9]` on `char slots[10]` |
| `index_write.c` | `store_at_a_checked_index` | refused | UNDETERMINED | ESCALATE or DROP | the index is `atoi()` output, bounded by a runtime check the arithmetic does not evaluate |
| `runtime_alloc.c` | `fill_computed_allocation` | arithmetic | DROP | DROP | `count` bytes into `malloc(count * sizeof(char))`: the same variable, no arithmetic that can wrap, so the write fits whenever the allocation succeeded. The earlier claim that `count * sizeof(char)` can overflow was wrong; `sizeof(char)` is 1. The allocation record itself stays refused |

An **allocation** is also a finding in its own right, because 52.4%
of real CWE-787 fixes change one rather than a write.
`runtime_alloc.c` therefore yields an eleventh record, `malloc(count *
sizeof(char))`, which is the bug that file was written to describe: the size is
computed at run time from `atoi()` output with a multiplication that can carry
it out of range, and nothing dominating it constrains the result.

Counts for the whole directory: **3 REPORT, 6 DROP, 2 refused** -- eleven records
from 8 functions and 10 candidate write sinks. The two extra DROPs are the
NUL-terminating stores in `fixed_overflow.c` (`buffer[9]` and `buffer[19]`),
which are in bounds and are now decided rather than listed as unselected writes
beside a verdict about a different statement.

Exit code is **1**, because there are REPORT findings.

## The two refused cases, and what layer 3 is expected to do with them

`store_at_a_checked_index` is safe and `fill_computed_allocation` is not
(`count * sizeof(char)` is `int` arithmetic that can overflow, and `memcpy`
then copies `count` bytes into whatever was actually reserved). The arithmetic
stage refuses both, for the reasons in the table, and that refusal is correct:
neither question is settled by the byte counts alone.

With `--floor` on, which is the default, a refused candidate can never come back
as DROP, so the honest expectation is:

* `store_at_a_checked_index` -> ESCALATE, a safe case that costs a human a look.
  That is the measured price of the floor (escalations went from 61 to 101 per
  559 cases, and false negatives at the drop line went to 0/191).
* `fill_computed_allocation` -> REPORT if layer 3 sees the overflow, ESCALATE if
  it is unsure. Either is an acceptable outcome; DROP would not be.

Run `--no-floor` to see what layer 3 says without the floor.

## Checking a change

```sh
# arithmetic only, no key, no network
cull scan . --min-confidence 0

# the same thing as machine-readable records
cull scan . --format json --min-confidence 0 --out /tmp/f.json

# the whole test suite, including the assertion over the table above
python3 ../run_tests.py

# the full pipeline, which costs 2 API requests
cull scan . --min-confidence 0
```
