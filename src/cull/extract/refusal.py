"""Why layer 2 refused, as codes rather than as prose.

Cull's notes are written for a person and they are good at that: they say which
object, which name, which line. They are useless for counting. "the destination
object data has no size visible in this function" and "the destination object buf
has no size visible in this function" are the same cause and two different
strings, so a refusal breakdown built by grepping notes measures string variety.

The refusal rate on a real repository is only useful BROKEN DOWN BY CAUSE,
and that cannot be answered without a closed vocabulary. This is
the vocabulary. Every refusal carries one of these codes, the field it is about,
and the prose for the human reader alongside, not instead.

The codes are stable identifiers, not display strings. Renaming one invalidates
every breakdown measured against the old name, the same way renaming a schema
field invalidates a threshold, so add rather than rename.
"""
from __future__ import annotations

# The destination object could not be identified at all: the write goes through a
# pointer whose reaching definitions this function does not contain. This is the
# dominant cause on real C and the one a flow source exists to answer.
DEST_UNRESOLVED = "destination_unresolved"

# The destination is known and its size is not: an `extern` array of incomplete
# type, a parameter, a member whose struct is in a header.
CAPACITY_UNRESOLVED = "capacity_unresolved"

# Several reaching definitions with different capacities. Not a missing answer, a
# question with more than one, which is why it is never resolved by picking.
CAPACITY_AMBIGUOUS = "capacity_ambiguous"

# The capacity is expressed but computed at run time from a value this function
# does not bound, so it cannot be compared here. `int_overflow_alloc` lives here.
CAPACITY_RUNTIME = "capacity_runtime_computed"

# How many bytes the statement writes is not expressed by the statement.
LENGTH_UNRESOLVED = "write_length_unresolved"

# The first byte written is at an offset this function cannot pin down, usually an
# index whose value set is not closed here. `index_write` lives here.
OFFSET_UNRESOLVED = "offset_unresolved"

# Capacity and extent are both expressed and the comparison still does not close,
# because at least one free symbol is unbounded here.
COMPARISON_UNDECIDABLE = "comparison_undecidable"

# No write of any recognised form was found in the function.
NO_SINK = "no_write_sink_found"

# There is no function definition to analyse: a fragment, a macro body, a
# declaration.
NO_FUNCTION = "no_function_parsed"

# The parser reported syntax errors, usually preprocessor conditionals or macros
# it could not resolve. Analysis continues on what parsed, and says so.
PARSE_ERROR = "parse_error"

# Evaluation hit its budget. The function is not refused because it is hard, it is
# refused because it is expensive, and those are different facts.
BUDGET_EXHAUSTED = "analysis_budget_exhausted"

# Layer 1 designated a sink this extractor does not recognise as a write. The
# state describes a DIFFERENT write, and nothing downstream may assume otherwise.
DESIGNATION_UNMATCHED = "designated_sink_not_found"

# Layer 1 supplied a capacity for an expression that is not this write's
# destination, so it was not applied.
SUPPLIED_MISMATCH = "supplied_capacity_mismatch"

# The state is not well formed against its CWE class's evidence schema. Distinct
# from every code above: those are states that are correct and incomplete, this is
# a state that is broken.
SCHEMA_INVALID = "schema_invalid"

# The extractor raised and the failure was contained.
INTERNAL_ERROR = "internal_error"

#: The extent is a callee's contract (it hands the buffer and this length on
#: to a sink, a table entry or a descriptor), not a write this analysis sees.
EXTENT_BY_CONTRACT = "extent_by_contract"

ALL = (
    DEST_UNRESOLVED, CAPACITY_UNRESOLVED, CAPACITY_AMBIGUOUS, CAPACITY_RUNTIME,
    LENGTH_UNRESOLVED, OFFSET_UNRESOLVED, COMPARISON_UNDECIDABLE, NO_SINK,
    NO_FUNCTION, PARSE_ERROR, BUDGET_EXHAUSTED, DESIGNATION_UNMATCHED,
    SUPPLIED_MISMATCH, SCHEMA_INVALID, INTERNAL_ERROR,
)

# What a person should read when they see the code, one line each. Kept here so
# that a report and a breakdown cannot describe the same code differently.
DESCRIPTIONS = {
    DEST_UNRESOLVED: "the destination is a pointer this function does not define",
    CAPACITY_UNRESOLVED: "the destination object has no size visible here",
    CAPACITY_AMBIGUOUS: "several reaching definitions with different capacities",
    CAPACITY_RUNTIME: "the capacity is computed at run time and not bounded here",
    LENGTH_UNRESOLVED: "the statement does not express how many bytes it writes",
    OFFSET_UNRESOLVED: "the first byte written is at an offset not pinned down here",
    COMPARISON_UNDECIDABLE: "capacity and extent are expressed but do not compare",
    NO_SINK: "no write of a recognised form in this function",
    NO_FUNCTION: "no function definition parsed",
    PARSE_ERROR: "the parser reported syntax errors",
    BUDGET_EXHAUSTED: "evaluation hit its budget and stopped",
    DESIGNATION_UNMATCHED: "layer 1's designated sink is not a write this extractor knows",
    SUPPLIED_MISMATCH: "layer 1's capacity is for a different expression",
    SCHEMA_INVALID: "the state is not well formed against its evidence schema",
    INTERNAL_ERROR: "the extractor raised and the failure was contained",
    EXTENT_BY_CONTRACT: "the extent is the length handed to a callee with the buffer, a "
                        "contract rather than a write seen here",
    "lifetime_undecided": "the free reaches this use on some path, inside a callee, or the "
                          "value is only passed on; the tier says which",
    "null_undecided": "a null definition reaches this dereference on some path, or the "
                      "value is a result that may be null; the tier says which",
    "integer_undecided": "the result may leave its type, not on every execution, or a "
                         "condition on its operands decides whether it runs; the tier says "
                         "which",
}


def reason(code, field=None, detail=None):
    """One refusal record. `field` is the dotted evidence path it is about."""
    out = {"code": code}
    if field:
        out["field"] = field
    if detail:
        out["detail"] = detail
    return out


def codes_of(state):
    """Every refusal code on a state, in order, deduplicated."""
    seen, out = set(), []
    for r in ((state.get("extraction") or {}).get("refusal") or []):
        code = r.get("code")
        if code and code not in seen:
            seen.add(code)
            out.append(code)
    return out
