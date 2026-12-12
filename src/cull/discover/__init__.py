"""Stage 1: find the C files, and find the candidate write sinks inside them.

`extract()` analyses one function
that somebody else has already found; this module is what finds them.

The sink taxonomy is NOT re-declared here.  `FuncExtractor.COPY_SINKS` and
`FuncExtractor.ALLOCATORS` are imported from `extract_c`, so a sink the extractor
understands is a sink this walker looks for, and the two cannot fall out of step.

What counts as a candidate:

  * a call to one of the COPY_SINKS names (the memcpy / strcpy / sprintf /
    wcscpy / memset family, plus the buffer-filling readers read/recv/fgets);
  * an assignment whose left side is a subscript (`buf[i] = x`), a dereference
    (`*p = x`) or a struct member (`s.m = x`);
  * such a store inside a `for`, which is a write loop;
  * a call to one of the ALLOCATORS, kept aside and used as the candidate only
    for a function that contains no write at all -- the same rule `extract_c`
    applies when it picks a sink.

Positions are 1-based line and column in the ORIGINAL file.  Comments are masked
with spaces of equal length before parsing (`extract_c._mask_comments`), which
leaves every byte offset where it was, so a position computed on the masked text
is a position in the file on disk.
"""
import fnmatch
import os
from pathlib import Path

import tree_sitter_c
from tree_sitter import Language, Parser

from ..extract.extract_c import (FuncExtractor, _mask_comments, one_line,
                                 stmt_of, walk)

_LANG = Language(tree_sitter_c.language())
_PARSER = Parser(_LANG)

DEFAULT_EXTENSIONS = (".c", ".h")

# Directories that are never source under analysis.
_SKIP_DIRS = {".git", ".hg", ".svn", "node_modules", "__pycache__",
              ".mypy_cache", ".pytest_cache", "build", "CMakeFiles"}

# Path fragments that make a file test code.  `is_test_file` is a field of the
# extracted state and one CA question asks whether the sink is reachable and not
# test-only, so getting it wrong in either direction costs something.
_TEST_MARKERS = ("/test/", "/tests/", "/testcases/", "/testsuite/",
                 "_test.", "test_", "/gtest/", "/unittest")

# What counts as a store sink, and what deliberately does not.
#
# A BARE `s.field = v` is NOT here, and that omission is the single biggest thing
# separating cull's candidate volume from its candidate value. `x.f = v` writes
# exactly `sizeof(f)` bytes at offset 0 of `f`: the compiler placed the field, the
# store is the field's own width, and it cannot land outside it. Measured over
# seven real projects it was 47 858 of 69 888 candidates -- 68.5% of everything
# cull looked at -- and it produced ZERO findings, because there are none to
# produce. It also accounted for 69% of all layer-2 refusals, every one of them a
# state with a capacity and no write length, which is the shape
# `bounded_by_construction` cannot answer.
#
# The genuine member overflow is `memcpy(&s.member, src, sizeof(s))`: a whole
# aggregate written into one member of it. That is a CALL, it is covered by
# COPY_SINKS, and `extract_c` models it as the `write_bytes > cap_bytes` relation.
# Dropping the bare assignment does not touch it.
#
# `*p = v` STAYS. A store through a pointer writes at wherever the pointer points,
# and a pointer can be past the end of its object; the offset is exactly what
# layer 2 is for.
_STORE_LHS = {"subscript_expression": "indexed store",
              "pointer_expression": "store through a pointer"}


def looks_like_test(relpath):
    p = "/" + relpath.replace(os.sep, "/").lower()
    return any(m in p for m in _TEST_MARKERS)


def iter_files(root, extensions=DEFAULT_EXTENSIONS, include=(), exclude=()):
    """Yield (absolute path, path relative to root) for every source file.

    `include`/`exclude` are glob patterns matched against the relative path and
    against the bare file name, so both `--include 'src/*.c'` and
    `--include '*.c'` do what they look like they do.
    """
    root = Path(root)
    if root.is_file():
        cand = [(root, root.name)]
    else:
        cand = []
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = sorted(d for d in dirnames
                                 if d not in _SKIP_DIRS and not d.startswith("."))
            for fn in sorted(filenames):
                ap = Path(dirpath) / fn
                cand.append((ap, os.path.relpath(str(ap), str(root))))
    for ap, rel in cand:
        if extensions and ap.suffix not in extensions:
            continue
        posix = rel.replace(os.sep, "/")
        if include and not any(fnmatch.fnmatch(posix, g) or fnmatch.fnmatch(ap.name, g)
                               for g in include):
            continue
        if exclude and any(fnmatch.fnmatch(posix, g) or fnmatch.fnmatch(ap.name, g)
                           for g in exclude):
            continue
        yield ap, posix


def _callee_name(node, src):
    fn = node.child_by_field_name("function")
    if fn is None:
        return None
    if fn.type == "identifier":
        return src[fn.start_byte:fn.end_byte].decode("utf-8", "replace")
    if fn.type == "parenthesized_expression":
        inner = [c for c in fn.children if c.type not in ("(", ")")]
        if len(inner) == 1 and inner[0].type == "identifier":
            return src[inner[0].start_byte:inner[0].end_byte].decode("utf-8", "replace")
    return None


def _fn_name(node, src):
    d = node.child_by_field_name("declarator")
    while d is not None and d.type != "identifier":
        nd = d.child_by_field_name("declarator")
        if nd is None:
            break
        d = nd
    if d is not None and d.type == "identifier":
        return src[d.start_byte:d.end_byte].decode("utf-8", "replace")
    return None


def _quote(node, src):
    """The statement the extractor would quote for this sink, or the node."""
    st = stmt_of(node)
    n = st if st is not None else node
    return one_line(src[n.start_byte:n.end_byte].decode("utf-8", "replace"))


def _in_loop(node, fn_node):
    n = node.parent
    while n is not None and n != fn_node:
        if n.type in ("for_statement", "while_statement", "do_statement"):
            return n
        n = n.parent
    return None


def candidates_in_function(fn_node, masked):
    """Every candidate write sink in one function, in source order."""
    writes, allocs = [], []
    for n in walk(fn_node):
        if n.type == "call_expression":
            name = _callee_name(n, masked)
            if name in FuncExtractor.COPY_SINKS:
                writes.append(_cand(n, masked, fn_node, "call to %s" % name, name))
            elif name in FuncExtractor.ALLOCATORS:
                allocs.append(_cand(n, masked, fn_node, "allocation", name))
        elif n.type == "assignment_expression":
            lhs = n.child_by_field_name("left")
            if lhs is not None and lhs.type in _STORE_LHS:
                writes.append(_cand(n, masked, fn_node, _STORE_LHS[lhs.type], None))
    writes.sort(key=lambda c: (c["line"], c["col"]))
    allocs.sort(key=lambda c: (c["line"], c["col"]))
    return writes, allocs


def _cand(node, masked, fn_node, kind, callee):
    loop = _in_loop(node, fn_node)
    if loop is not None and kind == "indexed store":
        kind = "write loop"
    return {"kind": kind, "callee": callee,
            "line": node.start_point[0] + 1, "col": node.start_point[1] + 1,
            "end_line": node.end_point[0] + 1,
            "expr": _quote(node, masked),
            "in_loop": loop is not None}


# A `function_definition` whose name is one of these is not a function. It is what
# tree-sitter's error recovery produces from a macro-qualified declaration it could
# not parse: `local void f(void)` and `int ZEXPORT g(...)` leave the parser
# resynchronising mid-file, and an `else if (...) { ... }` a few lines later comes
# back as a function definition named `if`. 38 of 16270 units across cull's
# six-project corpus were these, every one of them a finding about a statement that
# is not a write in a function that does not exist.
_NOT_A_FUNCTION_NAME = {"if", "else", "for", "while", "switch", "do", "return",
                        "sizeof", "case", "default", "goto", "break", "continue"}


def scan_file(abspath, relpath):
    """One file -> a list of analysis units, one per function that has a candidate.

    Each unit carries the function's ORIGINAL source text (the extractor does its
    own comment blinding), the function name, and every candidate found in it.
    """
    try:
        raw = Path(abspath).read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        return [], "%s: %s" % (type(exc).__name__, exc)
    masked_text, _ = _mask_comments(raw)
    masked = masked_text.encode()
    original = raw.encode()
    tree = _PARSER.parse(masked)
    units = []
    for n in walk(tree.root_node):
        if n.type != "function_definition":
            continue
        if n.child_by_field_name("body") is None:
            continue                      # a declaration, not a definition
        name = _fn_name(n, masked)
        if name in _NOT_A_FUNCTION_NAME:
            continue
        writes, allocs = candidates_in_function(n, masked)
        cands = writes or allocs
        if not cands:
            continue
        units.append({
            "path": relpath,
            "abspath": str(abspath),
            "function": name,
            "function_line": n.start_point[0] + 1,
            "source": original[n.start_byte:n.end_byte].decode("utf-8", "replace"),
            "is_test_file": looks_like_test(relpath),
            "candidates": cands,
            "n_writes": len(writes),
            "n_allocations": len(allocs),
            # the FUNCTION's own parse, not the file's: a translation unit
            # full of preprocessor conditionals almost always has an error
            # somewhere, which says nothing about the function in hand.
            "parse_error": bool(n.has_error),
        })
    return units, None


def function_spans(root, include=(), exclude=(),
                   extensions=(".c", ".h", ".cc", ".cpp", ".cxx", ".hpp")):
    """path -> [(first line, last line, function)] for every function defined
    under `root`, sorted by first line: the extent `cull.external` maps an
    alert to when no call-graph stage ran. Paths are relative to `root`, as
    CodeQL's SARIF writes them. C++ files are parsed with the C grammar, so a
    function it cannot read is left out rather than guessed."""
    spans = {}
    for abspath, rel in iter_files(Path(root), tuple(extensions), tuple(include), tuple(exclude)):
        try:
            raw = Path(abspath).read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        masked, _ = _mask_comments(raw)
        tree = _PARSER.parse(masked.encode())
        rows = []
        for n in walk(tree.root_node):
            if n.type != "function_definition" or n.child_by_field_name("body") is None:
                continue
            name = _fn_name(n, masked.encode())
            if not name or name in _NOT_A_FUNCTION_NAME:
                continue
            rows.append((n.start_point[0] + 1, n.end_point[0] + 1, name))
        if rows:
            spans[str(rel).replace("\\", "/")] = sorted(rows)
    return spans


def unit_span(unit):
    """The first and last line of the function an analysis unit describes."""
    first = unit["function_line"]
    return first, first + unit["source"].count("\n")


def units_at_lines(abspath, relpath, lines):
    """The analysis units whose function encloses any of `lines`.

    A flow source names a sink by position, and layer 2 analyses a function. This
    is the join between the two, and it is here rather than in the flow source
    because finding a function body is tree-sitter's job and nothing else in cull
    parses C.

    Each returned unit carries `matched_lines`: the subset of `lines` that landed
    inside it. A line that lands in no function -- a write at file scope through
    a macro, a position into a header cull did not parse -- is reported in the
    second return value, because a candidate the engine found and cull silently
    dropped is exactly the kind of loss that makes "0 findings" a lie.
    """
    units, err = scan_file(abspath, relpath)
    if err:
        return [], sorted(set(lines)), err
    wanted = sorted(set(lines))
    keep, matched = [], set()
    for u in units:
        first, last = unit_span(u)
        hits = [ln for ln in wanted if first <= ln <= last]
        if hits:
            u = dict(u)
            u["matched_lines"] = hits
            keep.append(u)
            matched.update(hits)
    return keep, [ln for ln in wanted if ln not in matched], None
