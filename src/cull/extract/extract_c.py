#!/usr/bin/env python3
"""cull layer-2 evidence extractor for C -- AST based.

Replaces an earlier regex extractor, which produced 0 usable states out of 111.  Everything here is driven off the tree-sitter-c concrete
syntax tree; regex is used only to tokenise *inside* a node that the AST already located
(number literal suffixes, string escapes).

Design in one paragraph
-----------------------
The function text is blinded (every comment is removed, and the removal is asserted),
parsed, and turned into a small symbol table of *objects* -- arrays, allocations and
pointers -- each carrying a symbolic BYTE capacity.  Every write in the body is
enumerated from the AST (call sinks, indexed stores, struct-member stores, and write
loops), scored, and one is selected as THE sink.  The destination of that write is
resolved by reaching-definition analysis over pointer assignments, including offsets
(`data = dataBuffer - 8`).  The capacity reported is always the capacity of the object
that reaching-definition analysis says is written -- never "the first array in the
function".  Guards are the conditions that DOMINATE the sink, computed from the AST
ancestor chain plus preceding-sibling early exits, and filtered to those that mention a
value the write actually depends on.  Anything unresolved becomes an explicit null plus
an entry in `extraction.missing`; nothing is guessed.

Non-goals / deliberate refusals
-------------------------------
* No Juliet knowledge.  No annotation, description, label or ground-truth field is read;
  the extractor is handed a string of C and nothing else.  There is no rule anywhere in
  this file that keys off a Juliet family, file name or function name.
* No constant folding of `if (STATIC_CONST_FIVE == 5)` style wrappers.  Those macros are
  not visible in the function, so their value is genuinely unknown here.  Dead-branch
  elimination is not needed: reaching-definition analysis already gives a unique
  destination whenever only one branch assigns the pointer, and correctly reports
  AMBIGUOUS when two branches assign different objects.
* Sizes that live in a header (`sizeof(twoIntsStruct)`, `sizeof(charVoid)`,
  `CHAR_ARRAY_SIZE`) are NOT invented.  They are carried as symbolic byte terms, which
  still permits `50*sizeof(T)` vs `100*sizeof(T)` to be compared.

ABI assumption
--------------
Byte counts for primitive types assume the LP64 ABI with 4-byte `wchar_t` (Linux/glibc).
Every capacity string that depends on it says so.  On Windows `wchar_t` is 2 bytes and
those numbers would halve; that is recorded in `extraction.notes`, not hidden.
"""

from __future__ import annotations

import json
import os
import re
import sys
from . import facts as facts_mod
from . import refusal
from . import refusal as R
from typing import Any, Dict, List, Optional, Tuple

from tree_sitter import Language, Parser
import tree_sitter_c

_LANG = Language(tree_sitter_c.language())
_PARSER = Parser(_LANG)

# --------------------------------------------------------------------------- ABI

# Only types whose size is fixed by the ABI.  Project types (twoIntsStruct, charVoid)
# are deliberately absent: their size is not knowable from a single function body.
SIZEOF: Dict[str, int] = {
    "char": 1, "signed char": 1, "unsigned char": 1, "_Bool": 1, "bool": 1,
    "short": 2, "short int": 2, "unsigned short": 2,
    "int": 4, "unsigned": 4, "unsigned int": 4, "signed int": 4,
    "long": 8, "unsigned long": 8, "long int": 8,
    "long long": 8, "unsigned long long": 8,
    "float": 4, "double": 8, "long double": 16,
    "wchar_t": 4,
    "int8_t": 1, "uint8_t": 1, "int16_t": 2, "uint16_t": 2,
    "int32_t": 4, "uint32_t": 4, "int64_t": 8, "uint64_t": 8,
    "size_t": 8, "ssize_t": 8, "ptrdiff_t": 8, "intptr_t": 8, "uintptr_t": 8,
}
ABI_NOTE = ("byte counts for primitive types assume the LP64 ABI with a 4-byte wchar_t; "
            "on a 2-byte-wchar_t target every wide byte count below halves")

#: The target's pointer and `size_t` width in bytes. 8 is the LP64 default
#: every committed figure was measured on. `set_target(32)` models an ILP32
#: platform, where a 64-bit sum handed to `malloc(size_t)` is truncated and
#: the widening-cast argument (`_widened`) does not hold; several LibVNC CVEs
#: are exactly that and exist only there. `CULL_TARGET_BITS=32` in the
#: environment does the same for the evaluation scripts.
POINTER_SIZE = 8


def set_target(bits: int) -> None:
    """Model a 64-bit (default) or a 32-bit target."""
    global POINTER_SIZE
    width = 8 if int(bits) == 64 else 4
    POINTER_SIZE = width
    for t in ("size_t", "ssize_t", "ptrdiff_t", "intptr_t", "uintptr_t", "long",
              "unsigned long", "long int"):
        SIZEOF[t] = width


if os.environ.get("CULL_TARGET_BITS"):
    set_target(int(os.environ["CULL_TARGET_BITS"]))

# Monomial keys that are known to be >= 0, which lets the symbolic comparator decide
# inequalities it otherwise could not.
_NONNEG_PREFIXES = ("sizeof(", "strlen(", "wcslen(", "strnlen(")

# --------------------------------------------------------------------- blinding


def _mask_comments(src: str) -> Tuple[str, int]:
    """Blank every comment, preserving offsets and line structure.

    Returns (blinded_source, number_of_comments_removed).  String and character
    literals are respected so a "/*" inside a literal is not mistaken for a comment.
    """
    out: List[str] = []
    i, n, removed = 0, len(src), 0
    while i < n:
        c = src[i]
        if c in '"\'':
            q = c
            out.append(c)
            i += 1
            while i < n:
                if src[i] == "\\" and i + 1 < n:
                    out.append(src[i:i + 2])
                    i += 2
                    continue
                out.append(src[i])
                if src[i] == q:
                    i += 1
                    break
                i += 1
            continue
        if c == "/" and i + 1 < n and src[i + 1] == "/":
            j = src.find("\n", i)
            j = n if j < 0 else j
            out.append(" " * (j - i))
            i = j
            removed += 1
            continue
        if c == "/" and i + 1 < n and src[i + 1] == "*":
            j = src.find("*/", i + 2)
            j = n if j < 0 else j + 2
            chunk = src[i:j]
            out.append("".join(ch if ch == "\n" else " " for ch in chunk))
            i = j
            removed += 1
            continue
        out.append(c)
        i += 1
    return "".join(out), removed


_LEAK = re.compile(r"\bFLAW\b|\bFIX\b|POTENTIAL\s+FLAW|INCIDENTAL", re.I)


def _blank_literals(src: str) -> str:
    """Blank string/char literal bodies, so the blinding check looks only at code."""
    out, i, n = [], 0, len(src)
    while i < n:
        c = src[i]
        if c in '"\'':
            q = c
            out.append(c)
            i += 1
            while i < n:
                if src[i] == "\\" and i + 1 < n:
                    out.append("  ")
                    i += 2
                    continue
                if src[i] == q:
                    out.append(q)
                    i += 1
                    break
                out.append(" ")
                i += 1
            continue
        out.append(c)
        i += 1
    return "".join(out)


def blind(src: str, strict: bool = False) -> Tuple[str, int]:
    """Strip every comment, and under `strict`, assert no Juliet annotation survived.

    The check runs over the code with string literals blanked, so a program that
    legitimately contains the word FIX inside a string is not rejected, while any
    /* FLAW */ / /* FIX */ / /* POTENTIAL FLAW */ marker that escaped the stripper
    (for example because its closing `*​/` is missing) still fails loudly.

    **`strict` is off by default, and it has to be, because this is an EVAL-ONLY
    check.** Production needs no blinding, since
    real code has no labels to leak. Asserting on it there does not protect
    anything, it only converts working code into refusals: libpng contains
    `g = fix(gammad);`, an ordinary call to an ordinary function, and a
    case-insensitive `\bFIX\b` refused every function around it. Five of them in
    cull's corpus.

    Evaluation passes `strict=True`, which is where the
    guarantee belongs: on the labelled corpus, where a surviving marker would mean
    the answer key leaked into the evidence. On unlabelled code there is no answer
    key, so there is nothing to leak and nothing to guard.
    """
    blinded, removed = _mask_comments(src)
    if strict:
        leak = _LEAK.search(_blank_literals(blinded))
        assert leak is None, (
            "blinding failed: annotation text %r survived comment stripping"
            % leak.group(0))
    assert len(blinded) == len(src), "blinding changed source length"
    return blinded, removed


# ------------------------------------------------------------- symbolic bytes


class Sym:
    """A linear form over monomials, in BYTES.

    terms maps a monomial key to an integer coefficient.  The key "" is the constant
    term.  Other keys are opaque source-level strings such as `sizeof(twoIntsStruct)`,
    `strlen(source)` or `data`.  This is what makes `50*sizeof(T)` and `100*sizeof(T)`
    comparable without knowing T.
    """

    __slots__ = ("terms",)

    def __init__(self, terms: Optional[Dict[str, int]] = None):
        self.terms = {k: v for k, v in (terms or {}).items() if v != 0}

    # -- constructors
    @staticmethod
    def const(v: int) -> "Sym":
        return Sym({"": int(v)})

    @staticmethod
    def mono(key: str, coeff: int = 1) -> "Sym":
        return Sym({key: coeff})

    # -- algebra
    def __add__(self, o: "Sym") -> "Sym":
        t = dict(self.terms)
        for k, v in o.terms.items():
            t[k] = t.get(k, 0) + v
        return Sym(t)

    def __sub__(self, o: "Sym") -> "Sym":
        t = dict(self.terms)
        for k, v in o.terms.items():
            t[k] = t.get(k, 0) - v
        return Sym(t)

    def __neg__(self) -> "Sym":
        return Sym({k: -v for k, v in self.terms.items()})

    def scale(self, k: int) -> "Sym":
        return Sym({m: v * k for m, v in self.terms.items()})

    def mul(self, o: "Sym") -> Optional["Sym"]:
        a, b = self.as_int(), o.as_int()
        if a is not None:
            return o.scale(a)
        if b is not None:
            return self.scale(b)
        return None            # non-linear product: not representable, never guessed

    def div(self, o: "Sym") -> Optional["Sym"]:
        b = o.as_int()
        if b in (None, 0):
            return None
        a = self.as_int()
        if a is not None:
            return Sym.const(a // b)
        if all(v % b == 0 for v in self.terms.values()):
            return Sym({k: v // b for k, v in self.terms.items()})
        return None

    # -- queries
    def as_int(self) -> Optional[int]:
        if not self.terms:
            return 0
        if set(self.terms) == {""}:
            return self.terms[""]
        return None

    def is_const(self) -> bool:
        return self.as_int() is not None

    def nonneg_basis(self) -> bool:
        return all(k == "" or k.startswith(_NONNEG_PREFIXES) for k in self.terms)

    def sign(self) -> Optional[int]:
        """-1 / 0 / +1 when decidable, else None."""
        v = self.as_int()
        if v is not None:
            return (v > 0) - (v < 0)
        if self.nonneg_basis():
            nz = [v for k, v in self.terms.items() if k != ""]
            c = self.terms.get("", 0)
            if all(x > 0 for x in nz) and c >= 0:
                return 1
            if all(x < 0 for x in nz) and c <= 0:
                return -1
        return None

    def cmp(self, o: "Sym") -> Optional[int]:
        """Compare self with o: -1 / 0 / +1, or None when undecidable."""
        return (self - o).sign()

    def render(self) -> str:
        if not self.terms:
            return "0"
        out = ""
        # positive terms first so a linear form reads "40 - 4*data", never
        # "-4*data + 40"
        order = sorted(self.terms,
                       key=lambda x: (self.terms[x] < 0, x == "", x))
        for k in order:
            v = self.terms[k]
            mag = ("%d" % abs(v)) if k == "" else (
                k if abs(v) == 1 else "%d*%s" % (abs(v), k))
            if not out:
                out = ("-" if v < 0 else "") + mag
            else:
                out += (" - " if v < 0 else " + ") + mag
        return out or "0"

    def describe(self) -> str:
        v = self.as_int()
        if v is None:
            return "%s bytes" % self.render()
        return "1 byte" if v == 1 else "%d bytes" % v

    def to_json(self) -> Any:
        v = self.as_int()
        return v if v is not None else self.render()

    def __repr__(self) -> str:
        return "Sym(%s)" % self.render()


UNKNOWN = None  # an unresolved Sym is simply None everywhere below


# ------------------------------------------------------------------- AST utils


def T(node, src: bytes) -> str:
    return src[node.start_byte:node.end_byte].decode("utf-8", "replace")


def _tail_identifier(text: Optional[str]) -> str:
    """The object an expression writes into: `state->lens[order[i++]]` -> `lens`.

    What a taint engine calls the destination and what this extractor calls it are
    the same object spelled at different levels: the engine resolved the object,
    the extractor quoted the expression that reaches it.

    Everything from the first subscript on is dropped BEFORE the trailing
    identifier is taken, and that order matters. `state->lens[order[state->have++]]`
    ends in `have`, which is the index, not the buffer; matching on it rejected
    every indexed store in zlib's inflate tables. Cut the subscript first and the
    same expression reduces to `lens`, which is what the engine named.
    """
    if not text:
        return ""
    head = str(text).split("[", 1)[0]
    names = re.findall(r"[A-Za-z_]\w*", head)
    return names[-1] if names else ""


def _norm_expr(text: Optional[str]) -> str:
    """Compare two spellings of the same expression without caring about layout.

    Layer 1 and this extractor quote the same write differently: CodeQL renders a
    call as `call to memcpy` and a store as `... = ...`, and where it does quote
    source it keeps its own spacing. Everything that matches across the two is
    matched on whitespace-free text, so `memcpy(dst, src, n)` and
    `memcpy(dst,src,n)` are one expression and not two.
    """
    if not text:
        return ""
    return re.sub(r"\s+", "", text).strip()


def one_line(s: str) -> str:
    return re.sub(r"\s+", " ", s).strip()


def unparen(s: str) -> str:
    """Drop ONE balanced outer paren pair.  `strip("()")` would turn
    `(data >= 0 && data < (10))` into `data >= 0 && data < (10` -- a corrupted
    condition, which is how a guard string stops being quotable evidence."""
    t = s.strip()
    while len(t) >= 2 and t[0] == "(" and t[-1] == ")":
        depth = 0
        ok = True
        for i, ch in enumerate(t):
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0 and i != len(t) - 1:
                    ok = False
                    break
        if not ok:
            break
        t = t[1:-1].strip()
    return t


def walk(node):
    stack = [node]
    while stack:
        n = stack.pop()
        yield n
        stack.extend(reversed(n.children))


def ancestors(node):
    p = node.parent
    while p is not None:
        yield p
        p = p.parent


def find_function(root, src: bytes):
    """The outermost function_definition; falls back to the whole tree."""
    for n in walk(root):
        if n.type == "function_definition":
            return n
    return None


_STOP = ("expression_statement", "declaration", "return_statement")
_CONTROL = ("if_statement", "for_statement", "while_statement", "do_statement",
            "switch_statement", "compound_statement", "function_definition",
            "condition_clause", "case_statement", "translation_unit")


def stmt_of(node):
    """The enclosing statement, for quoting a sink.

    Never returns a control-flow construct: a call that sits inside an `if`
    condition is quoted as the call itself, not as the whole `if (...) { ... }`.
    Quoting the enclosing construct is how the old extractor ended up printing
    function signatures instead of sinks.
    """
    n = node
    while n is not None:
        if n.type in _STOP:
            return n
        if n.type in _CONTROL:
            return None
        n = n.parent
    return None


# ----------------------------------------------------------------- type names


def type_name_of(node, src: bytes) -> Optional[str]:
    if node is None:
        return None
    t = one_line(T(node, src))
    t = t.replace("const ", "").replace("volatile ", "").strip()
    return t or None


def elem_size_of(type_name: Optional[str]) -> Optional[Sym]:
    """Bytes per element of `type_name`, symbolic when the type is not ABI-fixed."""
    if not type_name:
        return None
    t = type_name.strip().rstrip("*").strip()
    t = re.sub(r"^(struct|union|enum)\s+", "", t)
    if t in SIZEOF:
        return Sym.const(SIZEOF[t])
    if t in ("void", ""):
        return None
    if re.fullmatch(r"[A-Za-z_]\w*", t):
        return Sym.mono("sizeof(%s)" % t)
    return None


# ================================================================== extractor


class FuncExtractor:
    """All analysis for one function body."""

    ALLOCATORS = {"malloc", "calloc", "realloc", "alloca", "ALLOCA", "_alloca",
                  "__builtin_alloca"}

    # name -> (dest_arg_index, kind)
    COPY_SINKS = {
        "memcpy": (0, "bulk"), "memmove": (0, "bulk"), "memset": (0, "bulk"),
        "wmemcpy": (0, "wbulk"), "wmemmove": (0, "wbulk"), "wmemset": (0, "wbulk"),
        "strcpy": (0, "cpy"), "wcscpy": (0, "wcpy"),
        "strncpy": (0, "ncpy"), "wcsncpy": (0, "wncpy"),
        "strcat": (0, "cat"), "wcscat": (0, "wcat"),
        "strncat": (0, "ncat"), "wcsncat": (0, "wncat"),
        "sprintf": (0, "sprintf"), "swprintf": (0, "wsprintf"),
        "snprintf": (0, "snprintf"), "SNPRINTF": (0, "snprintf"),
        "_snprintf": (0, "snprintf"), "_snwprintf": (0, "wsnprintf"),
        "vsprintf": (0, "sprintf"), "gets": (0, "gets"),
        "read": (1, "read"), "recv": (1, "read"),
        "fgets": (0, "fgets"), "memccpy": (0, "bulk"),
    }
    # The size-checked writes (C11 Annex K, Microsoft's secure CRT): argument 1
    # is the destination's size in elements and bounds what is written,
    # whatever the count says (`_TRUNCATE` is `(size_t)-1`, not a length).
    # Mirrors `cullCheckedUnit` in CullSinks.qll.
    COPY_SINKS.update({n: (0, "checked") for n in (
        "memcpy_s", "memmove_s", "memset_s", "strcpy_s", "strcat_s", "strncpy_s", "strncat_s",
        "sprintf_s", "vsprintf_s", "snprintf_s", "vsnprintf_s", "_snprintf_s", "_vsnprintf_s",
        "gets_s")})
    COPY_SINKS.update({n: (0, "wchecked") for n in (
        "wmemcpy_s", "wmemmove_s", "wcscpy_s", "wcscat_s", "wcsncpy_s", "wcsncat_s", "swprintf_s",
        "vswprintf_s", "_snwprintf_s", "_vsnwprintf_s")})

    INPUT_CALLS = {
        "recv": "network: bytes from a TCP peer",
        "recvfrom": "network: bytes from a UDP/TCP peer",
        "accept": "network: a connection from a remote client",
        "read": "an open file descriptor",
        "fgets": "process standard input or an open stream",
        "fread": "an open stream",
        "fscanf": "process standard input or an open stream",
        "scanf": "process standard input",
        "gets": "process standard input",
        "getenv": "the process environment",
        "rand": "the C library pseudo-random generator",
        "RAND32": "the C library pseudo-random generator",
        "RAND64": "the C library pseudo-random generator",
        "atoi": "a string-to-int conversion with no range limit",
        "atol": "a string-to-long conversion with no range limit",
        "strtol": "a string-to-long conversion",
        "socket": "a network socket",
    }

    def __init__(self, source: str, cwe: str = "CWE-787", is_test_file: bool = False,
                 designated: Optional[Dict[str, Any]] = None,
                 supplied: Optional[Dict[str, Any]] = None,
                 strict_blinding: bool = False,
                 summaries: Optional[Dict[str, List[Dict[str, Any]]]] = None,
                 facts: Optional[Dict[str, Any]] = None):
        """One function, and optionally what layer 1 already knows about it.

        `designated` names the sink layer 1 found, so that a function containing
        four writes is analysed against the ONE a flow source reached rather than
        against the riskiest this extractor can see on its own:

            {"line": <1-based line within `source`>, "expr": <source text or None>}

        `supplied` carries evidence this function cannot derive, today just the
        destination's capacity from another frame:

            {"capacity": {"size_bytes": int|None, "size_expr": str|None,
                          "dest": str|None, "kind": str|None,
                          "same_function": bool|None, "origin": str}}

        BOTH DEFAULT TO NONE AND NOTHING CHANGES WHEN THEY ARE. That is not a
        courtesy: the measured states reproduce byte for byte only because of it,
        every figure behind this extractor was measured through that behaviour, and a supplied-evidence path that altered the unsupplied one
        would silently move all of them.
        """
        self.raw = source
        self.cwe = cwe
        self.is_test_file = is_test_file
        self.designated = designated or None
        self.supplied = supplied or None
        #: callee name -> [summary], what other functions in this scan write into
        #: their parameters. See `summaries()` and `_geom_call`'s "summary" flavour.
        self.callee_summaries = summaries or {}
        #: the repository's declarations (`cull.extract.facts`): struct fields
        #: with their array bounds, typedefs, integer macros and enumerators.
        #: Read only where a function body cannot know: a member's capacity, a
        #: member's signedness, a bare name that is a constant.
        self.facts = facts or None
        self.supplied_used: Optional[str] = None
        self.designation_failed = False
        self._supply_mismatch: Dict[int, Any] = {}
        self.reasons: List[Dict[str, Any]] = []
        self._eval_active: set = set()
        self._eval_budget = self.EVAL_BUDGET
        self.budget_exhausted = False
        self.notes: List[str] = []
        self.missing: List[str] = []

        self.blinded, self.n_comments = blind(source, strict_blinding)
        self.src = self.blinded.encode()
        self.tree = _PARSER.parse(self.src)
        self.root = self.tree.root_node
        self.fn = find_function(self.root, self.src)
        self.body = self.fn.child_by_field_name("body") if self.fn else self.root
        self.fn_name = self._fn_name()

        self.objects: Dict[str, Dict[str, Any]] = {}   # declared arrays / allocations
        # Every declaration of every name, with the block it is scoped to. C lets
        # one function declare `buffer` five times in five sibling blocks, and
        # `self.objects` keeps exactly one of them -- for arrays the LAST, because
        # they assign, and for pointers and scalars the FIRST, because they
        # `setdefault`. Measured on the real corpus: 40 of 925 writes (4.3%) have
        # a destination declared more than once in the same function, and 43.5% of
        # functions declare SOME name twice. `HandleRFBServerMessage` is 643 lines
        # with four `char *buffer` and one `char buffer[256]`, and cull reported
        # the CVE's write into `malloc(len + 1)` as a 256-byte stack array. A
        # wrong capacity is worse than no capacity, so `_bind_scope` picks the
        # declaration actually in scope at the write before geometry runs.
        self._decls: Dict[str, List[Dict[str, Any]]] = {}
        #: name -> the block span of the declaration in force at the write being
        #: analysed. Set by `_bind_scope`, read by `reaching_defs`.
        self._scope_in_force: Dict[str, Tuple[int, int]] = {}
        self.scalars: Dict[str, List[Any]] = {}        # name -> [rhs nodes], in order
        self.ptr_defs: Dict[str, List[Any]] = {}       # name -> [(node, rhs node)]
        # Names whose value must NEVER be substituted: their address escapes, or they
        # are mutated by ++/--/op=, so the assignments this pass can see are not the
        # whole story.  Without this, `int data = -1; fscanf(stdin, "%d", &data);`
        # would fold to -1 and the extractor would emit a capacity of -4 bytes with
        # full confidence -- precisely the wrong-but-confident failure it exists to
        # avoid.
        self.opaque_names: set = set()
        self._stmt_pos: Optional[Dict[str, int]] = None
        # Why each opaque name is opaque, in words, so the prose renderer can say it
        # rather than silently omitting the symbol.  Keyed by name.
        self.opaque_reason: Dict[str, str] = {}
        self._build_symbols()

    # ------------------------------------------------------------- basics

    def txt(self, n) -> str:
        return T(n, self.src)

    def line(self, n) -> str:
        return one_line(self.txt(n))

    def _fn_name(self) -> Optional[str]:
        if not self.fn:
            return None
        d = self.fn.child_by_field_name("declarator")
        while d is not None and d.type != "identifier":
            nd = d.child_by_field_name("declarator")
            if nd is None:
                break
            d = nd
        return self.txt(d) if d is not None and d.type == "identifier" else None

    # ------------------------------------------------- symbol table building

    def _mark_opaque(self, text: str, reason: str) -> None:
        """Record every identifier in `text` as one whose value set is NOT closed by
        the assignments this pass can see, together with the C construct that makes it
        so.  The reason is rendered in the prose; see `symbol_provenance`."""
        for nm in re.findall(r"[A-Za-z_]\w*", text or ""):
            self.opaque_names.add(nm)
            self.opaque_reason.setdefault(nm, reason)

    def _build_symbols(self):
        for n in walk(self.body):
            if n.type == "unary_expression" and n.child(0) is not None \
                    and n.child(0).type == "&":
                arg = n.child_by_field_name("argument")
                if arg is not None:
                    self._mark_opaque(self.txt(arg), "its address is taken in this "
                                      "function, so a store through that pointer can "
                                      "change it without appearing as an assignment "
                                      "here")
            elif n.type == "pointer_expression" and n.child(0) is not None \
                    and n.child(0).type == "&":
                arg = n.child_by_field_name("argument")
                if arg is not None:
                    self._mark_opaque(self.txt(arg), "its address is taken in this "
                                      "function, so a store through that pointer can "
                                      "change it without appearing as an assignment "
                                      "here")
            elif n.type == "update_expression":
                arg = n.child_by_field_name("argument")
                if arg is not None:
                    self._mark_opaque(self.txt(arg), "it is incremented or decremented "
                                      "in this function, so its value at this write is "
                                      "not given by its assignments alone")
            elif n.type == "assignment_expression":
                op = None
                for c in n.children:
                    if not c.is_named and c.type.endswith("="):
                        op = c.type
                        break
                lhs = n.child_by_field_name("left")
                if op not in (None, "=") and lhs is not None:
                    self._mark_opaque(self.txt(lhs), "it is the target of a compound "
                                      "assignment in this function, so its value at "
                                      "this write depends on its prior value")
        for n in walk(self.body):
            if n.type == "declaration":
                self._decl(n)
            elif n.type == "assignment_expression":
                lhs = n.child_by_field_name("left")
                rhs = n.child_by_field_name("right")
                if lhs is not None and rhs is not None and lhs.type == "identifier":
                    name = self.txt(lhs)
                    self.ptr_defs.setdefault(name, []).append((n, rhs))
                    self.scalars.setdefault(name, []).append(rhs)
                elif lhs is not None and rhs is not None and lhs.type == "field_expression" \
                        and n.child_count == 3 and n.child(1).type == "=":
                    # `client->desktopName = malloc(n + 1)`: a pointer field
                    # defined here is followed like a local pointer, keyed by
                    # its chain text. Without this the write
                    # `client->desktopName[n] = 0` resolved to the FIELD and
                    # lost the allocation that is its capacity (LibVNC
                    # c2c4b81e6c, the CVE write itself).
                    self.ptr_defs.setdefault(re.sub(r"\s+", "", self.txt(lhs)), []).append((n, rhs))

    def _decl(self, decl):
        base_t = type_name_of(decl.child_by_field_name("type"), self.src)
        for child in decl.children:
            if child.type in ("init_declarator", "array_declarator",
                              "pointer_declarator", "identifier"):
                self._declarator(child, base_t, decl)

    def _scope_of(self, node):
        """The byte span of the block a declaration is scoped to.

        The innermost enclosing `compound_statement`, or the whole body for a
        parameter or a top-level declaration. A `for (int i = ...)` initialiser
        is scoped to the loop, which `for_statement` covers.
        """
        n = node
        while n is not None:
            if n.type in ("compound_statement", "for_statement"):
                return (n.start_byte, n.end_byte)
            n = n.parent
        return (self.body.start_byte, self.body.end_byte) if self.body is not None \
            else (0, 1 << 62)

    def _record_decl(self, name, rec, decl):
        """Keep every declaration of `name`, not just the one that won."""
        rec = dict(rec)
        rec["scope"] = self._scope_of(decl)
        self._decls.setdefault(name, []).append(rec)

    def _bind_scope(self, pos):
        """Point `self.objects` at the declarations in scope at byte `pos`.

        C scoping, at the granularity that matters here: among the declarations
        of a name, keep those whose block encloses `pos` and which appear before
        it, and take the innermost -- the smallest enclosing block, and the latest
        declaration within it. A name with one declaration resolves to that one,
        so every function Juliet contains is unaffected and the 707 committed
        states do not move.

        Falls back to the collected record when nothing is in scope, which is
        what a write above every declaration of its destination gets. Guessing an
        out-of-scope declaration is how the wrong capacity was reported in the
        first place.
        """
        for name, decls in self._decls.items():
            live = [d for d in decls
                    if d["scope"][0] <= pos <= d["scope"][1]
                    and d.get("decl_pos", -1) <= pos]
            if not live:
                continue
            # innermost block first, then the latest declaration inside it
            live.sort(key=lambda d: (d["scope"][1] - d["scope"][0],
                                     -(d.get("decl_pos") or 0)))
            best = dict(live[0])
            self._scope_in_force[name] = best.pop("scope")
            self.objects[name] = best

    def _declarator(self, node, base_t, decl):
        init = None
        d = node
        if node.type == "init_declarator":
            d = node.child_by_field_name("declarator")
            init = node.child_by_field_name("value")
        stars = 0
        while d is not None and d.type == "pointer_declarator":
            stars += 1
            d = d.child_by_field_name("declarator")
        if d is None:
            return
        arr_alias = facts_mod.array_of(self.facts, base_t) if self.facts and stars == 0 \
            and d.type == "identifier" else None
        if d.type == "array_declarator" or arr_alias:
            dims: List[Sym] = []
            cur = d
            while cur is not None and cur.type == "array_declarator":
                sz = cur.child_by_field_name("size")
                dims.append(self.eval_expr(sz) if sz is not None else None)
                cur = cur.child_by_field_name("declarator")
            if arr_alias:
                # `rfbProtocolVersionMsg pv;` with `typedef char
                # rfbProtocolVersionMsg[13]` in the header: an array of 13.
                base_t = arr_alias[0]
                for dtext in arr_alias[1]:
                    v = facts_mod.eval_const(dtext, self.facts.get("consts", {})) if dtext else None
                    dims.append(Sym.const(v) if v is not None else None)
            if cur is None or cur.type != "identifier":
                return
            name = self.txt(cur)
            esz = elem_size_of(base_t) if stars == 0 else Sym.const(POINTER_SIZE)
            n_elems: Optional[Sym] = Sym.const(1)
            for dm in dims:
                if dm is None or n_elems is None:
                    n_elems = None
                    break
                p = n_elems.mul(dm)
                n_elems = p
            cap = None
            if n_elems is not None and esz is not None:
                cap = n_elems.mul(esz)
            self.objects[name] = _rec = {
                "name": name, "kind": "array", "elem_type": base_t,
                "elem_size": esz, "n_elems": n_elems, "cap": cap,
                # `u8 *ts[12]`: the elements are pointers, so `ts[k]` is a
                # pointer VALUE, not a 204-byte slice of the 96-byte array.
                "elem_is_pointer": stars > 0,
                # the declared dimensions, outermost first, for the subscript
                # resolver: `rows[3]` in `char rows[4][8]` steps by a ROW (8),
                # not by an element (1). tree-sitter nests the declarator
                # innermost-last (`[8]` is the outer node), so the walk above
                # collected them last-dimension first; an array typedef's
                # dimensions come after the declarator's own.
                "dims": dims[::-1] if not arr_alias else
                (dims[:len(dims) - len(arr_alias[1])][::-1] + dims[len(dims) - len(arr_alias[1]):]),
                "storage": "stack array", "decl": self.line(decl),
                "decl_pos": decl.start_byte,
                "alloc_expr": None, "ndims": len(dims),
                "init": self.line(init) if init is not None else None,
            }
            self._record_decl(name, _rec, decl)
            return
        if d.type != "identifier":
            return
        name = self.txt(d)
        if stars > 0:
            rec = {"name": name, "kind": "pointer", "elem_type": base_t,
                   "elem_size": elem_size_of(base_t) if stars == 1 else Sym.const(POINTER_SIZE),
                   "n_elems": None, "cap": None, "storage": "pointer",
                   "decl": self.line(decl), "decl_pos": decl.start_byte,
                   "alloc_expr": None,
                   "ndims": 0, "init": None}
            self.objects.setdefault(name, rec)
            self._record_decl(name, rec, decl)
            if init is not None:
                self.ptr_defs.setdefault(name, []).insert(0, (node, init))
                self.scalars.setdefault(name, []).insert(0, init)
        else:
            if init is not None:
                self.scalars.setdefault(name, []).insert(0, init)
            _rec = {
                "name": name, "kind": "scalar", "elem_type": base_t,
                "elem_size": elem_size_of(base_t), "n_elems": None, "cap": None,
                "storage": "scalar", "decl": self.line(decl),
                "decl_pos": decl.start_byte,
                "alloc_expr": None, "ndims": 0,
                "init": self.line(init) if init is not None else None}
            self.objects.setdefault(name, _rec)
            self._record_decl(name, _rec, decl)

    # ------------------------------------------------- expression evaluation

    # Evaluation is bounded three ways, and each bound exists because real code
    # broke the extractor without it.
    #
    # `depth` stops a deep expression. It is not enough on its own: the recursion
    # FANS OUT, over every reaching definition of a name and every store to an
    # object, so a bounded depth still allows an exponential number of paths.
    #
    # `_eval_active` stops a CYCLE. git's `compat/mingw.c:read_yes_no_answer` is
    # 36 ordinary lines:
    #
    #     size_t answer_len = strlen(answer);
    #     if (answer_len >= 2 && answer[answer_len-2] == '\r')
    #             answer[answer_len-2] = '\0';
    #
    # Evaluating `answer_len` substitutes `strlen(answer)`; resolving that strlen
    # looks for a terminator store to `answer`; the terminator's index is
    # `answer_len`. Round it goes, fanning out at every turn. Unguarded, that one
    # function did not finish in five minutes, and `cull scan` on git looked hung
    # rather than slow. A value defined in terms of itself is not resolvable, so
    # re-entry returns None, which is the honest answer and also the fast one.
    #
    # `EVAL_BUDGET` is the backstop for the pathological input nobody has seen
    # yet. A scanner that runs forever on one file in a 641-file repository is a
    # scanner nobody runs twice, so exhausting the budget refuses THAT function,
    # with a machine-readable cause, and the scan goes on.
    EVAL_BUDGET = 200000

    def eval_expr(self, node, depth: int = 0) -> Optional[Sym]:
        """Evaluate a C expression to a symbolic BYTE/scalar value, or None."""
        if node is None or depth > 8:
            return None
        if self._eval_budget <= 0:
            self.budget_exhausted = True
            return None
        self._eval_budget -= 1
        key = node.id
        if key in self._eval_active:
            return None
        self._eval_active.add(key)
        try:
            return self._eval_expr(node, depth)
        finally:
            self._eval_active.discard(key)

    def _eval_expr(self, node, depth: int = 0) -> Optional[Sym]:
        if node is None or depth > 8:
            return None
        t = node.type
        try:
            if t == "number_literal":
                s = self.txt(node).strip().rstrip("uUlL")
                try:
                    return Sym.const(int(s, 0))
                except ValueError:
                    return None
            if t == "char_literal":
                return None
            if t in ("parenthesized_expression",):
                inner = [c for c in node.children if c.is_named]
                return self.eval_expr(inner[0], depth + 1) if inner else None
            if t == "cast_expression":
                return self.eval_expr(node.child_by_field_name("value"), depth + 1)
            if t == "unary_expression":
                op = node.child(0).type
                v = self.eval_expr(node.child_by_field_name("argument"), depth + 1)
                if v is None:
                    return None
                if op == "-":
                    return -v
                if op == "+":
                    return v
                return None
            if t == "sizeof_expression":
                return self._eval_sizeof(node, depth)
            if t == "binary_expression":
                a = self.eval_expr(node.child_by_field_name("left"), depth + 1)
                b = self.eval_expr(node.child_by_field_name("right"), depth + 1)
                op = self.txt(node.child_by_field_name("operator")) if \
                    node.child_by_field_name("operator") is not None else None
                if op is None:
                    for c in node.children:
                        if not c.is_named:
                            op = self.txt(c)
                            break
                if a is None or b is None or op is None:
                    return None
                if op == "+":
                    return a + b
                if op == "-":
                    return a - b
                if op == "*":
                    return a.mul(b)
                if op == "/":
                    return a.div(b)
                return None
            if t == "identifier":
                return self._eval_ident(node, depth)
            if t == "call_expression":
                return self._eval_call(node, depth)
            if t in ("field_expression", "subscript_expression", "pointer_expression"):
                return Sym.mono(one_line(self.txt(node)))
        except RecursionError:
            return None
        return None

    def _eval_sizeof(self, node, depth: int) -> Optional[Sym]:
        td = node.child_by_field_name("type")
        if td is not None:
            name = type_name_of(td, self.src)
            if name and name.endswith("*"):
                return Sym.const(POINTER_SIZE)
            s = elem_size_of(name)
            return s
        val = node.child_by_field_name("value")
        if val is None:
            inner = [c for c in node.children if c.is_named]
            val = inner[0] if inner else None
        if val is None:
            return None
        vt = one_line(self.txt(val))
        while vt.startswith("(") and vt.endswith(")"):
            vt = vt[1:-1].strip()
        # `wchar_t`, `int64_t`, `twoIntsStruct` are typedef names, so tree-sitter parses
        # `sizeof(wchar_t)` as sizeof over an *expression*, not a type_descriptor.  A
        # bare name that is not a local object is therefore a type name.
        if re.fullmatch(r"[A-Za-z_]\w*(\s+[A-Za-z_]\w*)*", vt) and vt not in self.objects:
            sz = elem_size_of(vt)
            if sz is not None:
                return sz
            return Sym.mono("sizeof(%s)" % vt)
        if re.fullmatch(r"[A-Za-z_]\w*\s*\*+", vt):
            return Sym.const(POINTER_SIZE)
        # sizeof(*p) -> pointee size of p when the declaration is visible
        m = re.fullmatch(r"\*\s*(\w+)", vt)
        if m and m.group(1) in self.objects:
            o = self.objects[m.group(1)]
            if o["kind"] == "pointer" and o["elem_size"] is not None:
                return o["elem_size"]
            if o["kind"] == "pointer":
                et = (o["elem_type"] or "").rstrip("*").strip()
                return Sym.mono("sizeof(%s)" % et) if et else None
        f = self._declared_field(vt)
        declared = facts_mod.field_capacity(self.facts, f, SIZEOF) if f else None
        if declared is not None:
            return Sym.const(declared)          # `sizeof(client->buffer)`, from the header
        if re.fullmatch(r"\w+", vt) and vt in self.objects:
            o = self.objects[vt]
            if o["kind"] == "array" and o["cap"] is not None:
                return o["cap"]
            if o["kind"] == "scalar" and o.get("elem_size") is not None \
                    and set(o["elem_size"].terms) <= {""}:
                # `read(fd, &hdr, sizeof(hdr))`: the destination resolves to
                # the 4 bytes of `hdr`, and the extent must be the same 4, not
                # a symbol that never unifies with them. Only when the size IS
                # a number: a struct local keeps `sizeof(<its name>)`, which is
                # what the member-of argument (`sizeof(s) > sizeof(s.m)`) reads.
                return o["elem_size"]
            if o["kind"] == "pointer":
                return Sym.const(POINTER_SIZE)
        return Sym.mono("sizeof(%s)" % vt)

    def _eval_ident(self, node, depth: int) -> Optional[Sym]:
        name = self.txt(node)
        if name in self.opaque_names:
            return Sym.mono(name)
        o = self.objects.get(name)
        # a local scalar with exactly one visible definition is substituted
        defs = self.scalars.get(name) or []
        if o is not None and o["kind"] == "scalar" and len(defs) == 1 and depth < 6:
            v = self.eval_expr(defs[0], depth + 1)
            if v is not None:
                return v
        if o is not None and o["kind"] == "scalar" and defs and depth < 6:
            vals = [self.eval_expr(d, depth + 1) for d in defs]
            vals = [v for v in vals if v is not None]
            keys = {v.render() for v in vals}
            if len(vals) == len(defs) and len(keys) == 1:
                return vals[0]
        if o is None and self.facts and name not in self._param_names() \
                and name in self.facts.get("consts", {}):
            # `sz_rfbProtocolVersionMsg`: a macro or enumerator the tree declares
            # once with an integer value. Locals and parameters shadow it.
            return Sym.const(self.facts["consts"][name])
        return Sym.mono(name)

    def _eval_call(self, node, depth: int) -> Optional[Sym]:
        f = node.child_by_field_name("function")
        if f is None:
            return None
        fname = one_line(self.txt(f))
        args = self.call_args(node)
        if fname in ("strlen", "wcslen") and args:
            resolved = self.resolve_strlen(args[0], fname == "wcslen")
            if resolved is not None:
                return resolved
            return Sym.mono("%s(%s)" % (fname, one_line(self.txt(args[0]))))
        return Sym.mono(one_line(self.txt(node)))

    def call_args(self, call) -> List[Any]:
        al = call.child_by_field_name("arguments")
        if al is None:
            return []
        return [c for c in al.children if c.is_named]

    # ----------------------------------------------------- string reasoning

    def resolve_strlen(self, arg, wide: bool) -> Optional[Sym]:
        """Characters (not bytes) in a locally prepared string, when determinable.

        Two general idioms are recognised, both extremely common in C:
          * an array initialised from a string literal;
          * `memset(b, c, N)` with a non-NUL fill followed by an explicit
            `b[M] = '\\0'` terminator, giving strlen == min(N, M).
        Anything else stays symbolic.
        """
        name = one_line(self.txt(arg))
        name = re.sub(r"^\(\s*\w+\s*\*\s*\)\s*", "", name)      # drop a cast
        if not re.fullmatch(r"\w+", name):
            return None
        o = self.objects.get(name)
        # (a) initialiser is a string literal
        if o is not None and o.get("init"):
            init = o["init"]
            m = re.fullmatch(r'L?"((?:[^"\\]|\\.)*)"', init.strip())
            if m:
                return Sym.const(len(re.sub(r"\\.", "X", m.group(1))))
        # (b) memset fill + explicit terminator
        fill: Optional[Sym] = None
        term: Optional[Sym] = None
        target = name
        for n in walk(self.body):
            if n.type == "call_expression":
                f = n.child_by_field_name("function")
                if f is None:
                    continue
                fn = one_line(self.txt(f))
                if fn not in ("memset", "wmemset"):
                    continue
                a = self.call_args(n)
                if len(a) != 3 or one_line(self.txt(a[0])) != target:
                    continue
                cv = one_line(self.txt(a[1]))
                if cv in ("0", "'\\0'", "L'\\0'"):
                    continue
                v = self.eval_expr(a[2])
                if v is not None:
                    fill = v if fill is None else fill
            elif n.type == "assignment_expression":
                l = n.child_by_field_name("left")
                r = n.child_by_field_name("right")
                if l is None or r is None or l.type != "subscript_expression":
                    continue
                base = l.child_by_field_name("argument")
                idx = l.child_by_field_name("index")
                if base is None or one_line(self.txt(base)) != target:
                    continue
                if one_line(self.txt(r)) not in ("'\\0'", "L'\\0'", "0"):
                    continue
                v = self.eval_expr(idx)
                if v is not None and (term is None or
                                      (v.cmp(term) or 0) < 0):
                    term = v
        if fill is not None and term is not None:
            c = fill.cmp(term)
            if c is not None:
                return fill if c <= 0 else term
        if fill is not None and term is None:
            return fill
        if term is not None and fill is None:
            # `b[0] = '\0';` with no fill anywhere is the "empty this buffer" idiom:
            # whatever else the array holds, its first byte is the terminator, so the
            # string length is 0.  Any other terminator index without a known fill
            # says nothing about the bytes before it, so it stays unresolved.
            if term.as_int() == 0:
                return Sym.const(0)
            return None
        return None

    # ------------------------------------------------- destination resolution

    def mutually_exclusive(self, a, b) -> bool:
        """True when a and b sit in opposite arms of the same if / switch case."""
        chain_a = {id(x): x for x in ancestors(a)}
        for anc in ancestors(b):
            if id(anc) not in chain_a:
                continue
            if anc.type == "if_statement":
                cons = anc.child_by_field_name("consequence")
                alt = anc.child_by_field_name("alternative")
                if cons is None or alt is None:
                    continue
                ina = self._inside(a, cons)
                inb = self._inside(b, cons)
                ja = self._inside(a, alt)
                jb = self._inside(b, alt)
                if (ina and jb) or (inb and ja):
                    return True
        return False

    @staticmethod
    def _inside(node, container) -> bool:
        if container is None:
            return False
        return (container.start_byte <= node.start_byte
                and node.end_byte <= container.end_byte)

    def reaching_defs(self, name: str, at) -> List[Tuple[Any, Any]]:
        """Definitions of `name` that can reach node `at`."""
        out = []
        # A definition OUTSIDE the block that declares the `name` in force here is
        # an assignment to a different variable that happens to share a spelling.
        # `mutually_exclusive` does not catch it: two `case` blocks of one switch
        # are textually ordered and not detected as exclusive, so
        # `buffer = malloc(rect.r.w)` in one case was reaching
        # `buffer[msg.sct.length]` in another and supplying its capacity. Measured
        # on the real corpus: 40 of 925 writes have a
        # destination declared more than once in the same function.
        scope = self._scope_in_force.get(name)
        for dnode, rhs in self.ptr_defs.get(name, []):
            if dnode.start_byte >= at.start_byte:
                continue                       # textually after the sink
            if scope is not None and not (scope[0] <= dnode.start_byte <= scope[1]):
                continue                       # a different object of the same name
            if self.mutually_exclusive(dnode, at):
                continue
            out.append((dnode, rhs))
        return out

    def resolve_target(self, expr_node, at, depth: int = 0
                       ) -> Optional[Dict[str, Any]]:
        """Resolve a destination expression to {object, offset(Sym), chain[str]}.

        Follows pointer assignment, casts and +/- pointer arithmetic.  Returns None
        when unresolved; raises nothing.
        """
        if expr_node is None or depth > 6:
            return None
        n = expr_node
        while n.type in ("parenthesized_expression",):
            k = [c for c in n.children if c.is_named]
            if not k:
                return None
            n = k[0]
        if n.type == "cast_expression":
            got = self.resolve_target(n.child_by_field_name("value"), at, depth + 1)
            ty = n.child_by_field_name("type")
            tt = one_line(self.txt(ty)) if ty is not None else ""
            if got is not None and re.fullmatch(r"(?:const\s+)?[A-Za-z_]\w*(?:\s+[A-Za-z_]\w*)*\s*\*", tt):
                # `((char *)&msg) + 1`: after a cast to `T *` the pointer steps
                # in units of T, not of the object it points into. Type punning
                # is exactly this, and it is where the LibVNC CVE functions
                # fill a message struct one byte past its first field.
                unit = elem_size_of(tt.replace("const", "").strip().rstrip("* ").strip())
                if unit is not None:
                    got = {**got, "unit": unit}
            return got
        if n.type == "pointer_expression":
            # `&expr` and `*expr` are BOTH `pointer_expression` in tree-sitter-c;
            # `unary_expression` is only `-`, `+`, `!` and `~`. This resolver used
            # to look for `&` under `unary_expression`, where it can never appear,
            # so the branch was dead and every `memcpy(&s.field, src, n)` came back
            # with no destination at all. That is 27.4% of all copy-sink calls
            # across six real projects, 1 319 of 4 818, and it was the largest
            # single contributor to `destination_unresolved`, the dominant refusal
            # cause on real code.
            #
            # `&expr` is the address OF that object: same object, same offset, so
            # it resolves to exactly what `expr` resolves to. `&arr[2]` is `arr` at
            # offset 2 * sizeof(elem), which `subscript_expression` already
            # computes, and `&s.field` is the member, which `field_expression`
            # already computes.
            op = n.child(0).type
            if op == "&":
                arg = n.child_by_field_name("argument")
                inner = arg
                while inner is not None and inner.type in ("parenthesized_expression", "cast_expression"):
                    inner = inner.child_by_field_name("value") if inner.type == "cast_expression" \
                        else next((c for c in inner.children if c.is_named), None)
                if inner is not None and inner.type == "identifier":
                    o = self.objects.get(self.txt(inner))
                    if o is not None and o["kind"] == "scalar" and o.get("elem_size") is not None:
                        # `&x` for a declared scalar is one object of exactly its
                        # type's size. Refusing this as "a guessed capacity" was wrong; it
                        # is no more a guess than `int buffer[10]` is 40 bytes,
                        # and it is what every `read(fd, &hdr, sizeof hdr)` and
                        # `f(&x)` in real code writes into. An unknown typedef
                        # resolves to a symbolic `sizeof(T)`, which is a constant
                        # this function cannot evaluate, not a guess.
                        cap = o["elem_size"] if set(o["elem_size"].terms) <= {""} \
                            else Sym.mono("sizeof(%s)" % self.txt(inner))
                        return {"object": o, "offset": Sym.const(0), "unit": o["elem_size"],
                                "cap": cap, "elem_type": o["elem_type"],
                                "storage": "scalar", "detail": o["decl"],
                                "chain": [o["decl"]], "ambiguous": False,
                                "null_also": False}
                return self.resolve_target(arg, at, depth + 1)
            return None
        if n.type == "unary_expression":
            return None
        if n.type == "binary_expression":
            op = None
            for c in n.children:
                if not c.is_named:
                    op = self.txt(c)
                    break
            if op not in ("+", "-"):
                return None
            base = self.resolve_target(n.child_by_field_name("left"), at, depth + 1)
            if base is None or base["offset"] is None:
                return None
            delta = self.eval_expr(n.child_by_field_name("right"))
            if delta is None:
                return None
            unit = base["unit"]
            if unit is None:
                return None
            step = delta.mul(unit)
            if step is None:
                return None
            off = base["offset"] + (step if op == "+" else -step)
            return {**base, "offset": off,
                    "chain": base["chain"] + [one_line(self.txt(n))]}
        if n.type == "subscript_expression":
            base = self.resolve_target(n.child_by_field_name("argument"),
                                       at, depth + 1)
            if base is None or base["unit"] is None \
                    or base["offset"] is None:
                return None
            idx = self.eval_expr(n.child_by_field_name("index"))
            if idx is None:
                return None
            obj = base.get("object") or {}
            k = base.get("subs", 0)                    # subscripts consumed so far
            subs = k + 1
            unit, next_unit = base["unit"], base["unit"]
            if obj.get("kind") == "array" and (obj.get("ndims") or 1) > 1:
                # A declared multi-dimensional array: the step of subscript k
                # is the element size times the dimensions inside it, and the
                # unit handed on for the next subscript (or for an element
                # store through this row) is one dimension smaller. `rows[3]`
                # in `char rows[4][8]` was placed at offset 3 (an element
                # step), which decided `memset(rows[3], 0, 9)` FITS in 32.
                def _prod(dims):
                    u = obj.get("elem_size")
                    for dm in dims:
                        u = u.mul(dm) if u is not None and dm is not None else None
                    return u
                dims = obj.get("dims") or []
                unit = _prod(dims[k + 1:])
                next_unit = _prod(dims[k + 2:])
                if unit is None or next_unit is None:
                    return None
            step = idx.mul(unit)
            if step is None:
                return None
            if obj.get("kind") == "array" and obj.get("elem_is_pointer") \
                    and subs >= (obj.get("ndims") or 1):
                # Every dimension consumed on an array of pointers: the result
                # is the pointer stored there, whose pointee this resolver does
                # not follow. `memset(ts[k], 0xFF, 204)` with `u8 *ts[12]` was
                # read as 204 bytes at offset 8k of the 96-byte pointer array
                # (25 of 40 false REPORTs on real code).
                return None
            return {**base, "offset": base["offset"] + step, "subs": subs,
                    "unit": next_unit,
                    "chain": base["chain"] + [one_line(self.txt(n))]}
        if n.type == "field_expression":
            return self._resolve_field(n, at, depth)
        if n.type == "call_expression":
            return self._resolve_alloc(n, None)
        if n.type != "identifier":
            return None

        name = self.txt(n)
        o = self.objects.get(name)
        if o is not None and o["kind"] == "array":
            return {"object": o, "offset": Sym.const(0), "unit": o["elem_size"],
                    "cap": o["cap"], "elem_type": o["elem_type"],
                    "storage": o["storage"],
                    "detail": o["decl"], "chain": [o["decl"]], "ambiguous": False,
                    "null_also": False}
        # pointer: follow reaching definitions
        defs = self.reaching_defs(name, at)
        cands: List[Dict[str, Any]] = []
        null_also = False
        for dnode, rhs in defs:
            rt = one_line(self.txt(rhs))
            if re.fullmatch(r"\(?\s*(\(\s*\w+\s*\*+\s*\)\s*)?(NULL|0)\s*\)?", rt):
                null_also = True
                continue
            r = self.resolve_target(rhs, dnode, depth + 1)
            if r is None:
                cands.append({"object": None, "offset": None, "unit": None,
                              "cap": None, "elem_type": None, "storage": None,
                              "detail": "%s = %s" % (name, rt),
                              "chain": ["%s = %s" % (name, rt)],
                              "ambiguous": False, "null_also": False})
                continue
            r = dict(r)
            r["chain"] = ["%s = %s" % (name, rt)] + r["chain"]
            cands.append(r)
        if not cands:
            if o is not None and o["kind"] == "pointer":
                return None
            return None
        # de-duplicate by (object identity, offset, capacity)
        uniq: Dict[str, Dict[str, Any]] = {}
        for c in cands:
            key = "%s|%s|%s" % (
                (c["object"] or {}).get("name"),
                c["offset"].render() if c["offset"] is not None else "?",
                c["cap"].render() if c["cap"] is not None else "?")
            uniq.setdefault(key, c)
        chosen = list(uniq.values())
        if len(chosen) != 1:
            res = dict(chosen[0])
            res["ambiguous"] = True
            res["alternatives"] = [c["detail"] for c in chosen]
            res["null_also"] = null_also
            return res
        res = dict(chosen[0])
        res["ambiguous"] = False
        res["null_also"] = null_also
        # a pointer declared with an element type refines the unit for later arithmetic
        if o is not None and o["kind"] == "pointer" and o["elem_size"] is not None \
                and res.get("unit") is None:
            res["unit"] = o["elem_size"]
        return res

    def _declared_type_of(self, name: str) -> Optional[str]:
        """The declared type of a parameter or local, as text, with its pointer
        level; None when this function does not declare it."""
        self._param_types()
        pt = (getattr(self, "_pptypes", None) or {}).get(name)
        if pt:
            return pt + " *"
        vt = self._ptypes.get(name) if getattr(self, "_ptypes", None) else None
        if vt:
            return vt
        o = self.objects.get(name)
        if o and o.get("elem_type"):
            return o["elem_type"] + (" *" if o["kind"] == "pointer" else "")
        return None

    _MEMBER_CHAIN = re.compile(r"^([A-Za-z_]\w*)((?:(?:->|\.)[A-Za-z_]\w*)+)$")

    def _member_chain(self, text: str):
        """`(base, [members])` for `a.b.c` / `p->b->c` text, else None."""
        m = self._MEMBER_CHAIN.match(re.sub(r"\s+", "", text or ""))
        if not m:
            return None
        return m.group(1), re.split(r"->|\.", m.group(2))[1:]

    def _declared_field(self, text: str):
        """The header's record for the field a member chain names, through the
        base's declared type and the repository facts; None without both."""
        if not self.facts:
            return None
        ch = self._member_chain(text)
        if ch is None:
            return None
        bt = self._declared_type_of(ch[0])
        if bt is None:
            return None
        return facts_mod.chain_field(self.facts, bt, ch[1])

    def _resolve_field(self, n, at=None, depth: int = 0) -> Optional[Dict[str, Any]]:
        """`s.member` / `p->member`: the object is the member. Its size lives in
        the struct declaration, which a function body does not contain; with the
        repository facts (`cull.extract.facts`) an array member with constant
        bounds has its declared capacity, and otherwise the capacity is the
        symbolic term sizeof(<the member expression>). A pointer member this
        function assigns (`p->buf = malloc(n)`) resolves through that
        definition, as a local pointer does."""
        text = one_line(self.txt(n))
        chain = re.sub(r"\s+", "", text)
        if at is not None and depth < 6 and chain in self.ptr_defs:
            cands, null_also = [], False
            for dnode, rhs in self.reaching_defs(chain, at):
                rt = one_line(self.txt(rhs))
                if re.fullmatch(r"\(?\s*(\(\s*\w+\s*\*+\s*\)\s*)?(NULL|0)\s*\)?", rt):
                    null_also = True
                    continue
                r = self.resolve_target(rhs, dnode, depth + 1)
                if r is None:
                    cands.append(None)
                    continue
                r = dict(r)
                r["chain"] = ["%s = %s" % (text, rt)] + r["chain"]
                cands.append(r)
            if cands:
                good = [c for c in cands if c is not None]
                if len(good) != len(cands):
                    return None                 # a definition this function cannot follow
                uniq = {}
                for c in good:
                    uniq.setdefault("%s|%s|%s" % ((c["object"] or {}).get("name"),
                                                  c["offset"].render() if c["offset"] is not None else "?",
                                                  c["cap"].render() if c["cap"] is not None else "?"), c)
                chosen = list(uniq.values())
                res = dict(chosen[0])
                res["ambiguous"] = len(chosen) != 1
                if res["ambiguous"]:
                    res["alternatives"] = [c["chain"][0] for c in chosen]
                res["null_also"] = null_also
                if res.get("unit") is None:
                    # the field's declared pointee type is the unit of a store
                    # through it (`char *desktopName`: one byte per element)
                    f = self._declared_field(text)
                    if f is not None and f["ptr"] == 1:
                        res["unit"] = elem_size_of(facts_mod.resolve_type(self.facts, f["type"]))
                return res
        cap = Sym.mono("sizeof(%s)" % text)
        f = self._declared_field(text)
        declared = facts_mod.field_capacity(self.facts, f, SIZEOF) if f else None
        elem_type, elem_size, n_elems, decl = None, None, None, None
        if declared is not None:
            cap = Sym.const(declared)
            elem_type = f["type"]
            elem_size = elem_size_of(facts_mod.resolve_type(self.facts, f["type"]))
            n_elems = elem_size and Sym.const(declared // max(1, int(elem_size.terms.get("", 1))))
            decl = "%s %s%s" % (f["type"], f["name"], "".join("[%s]" % d for d in f["dims"]))
        return {"object": {"name": text, "kind": "member", "elem_type": elem_type,
                           "elem_size": elem_size, "n_elems": n_elems, "cap": cap,
                           "storage": "struct member", "decl": decl,
                           "alloc_expr": None, "ndims": len(f["dims"]) if f else 0,
                           "init": None},
                "offset": Sym.const(0), "unit": elem_size, "cap": cap,
                "elem_type": elem_type, "storage": "struct member",
                "detail": "struct member %s%s" % (text, " (declared %s)" % decl if decl else ""),
                "chain": [text],
                "ambiguous": False, "null_also": False}

    def _resolve_alloc(self, call, cast_type) -> Optional[Dict[str, Any]]:
        f = call.child_by_field_name("function")
        if f is None:
            return None
        fname = one_line(self.txt(f))
        if fname not in self.ALLOCATORS:
            return None
        args = self.call_args(call)
        # The node(s) the allocation SIZE is computed from, kept so that FIX 4 can say
        # in which type that computation happens.  For calloc both factors count.
        size_nodes: List[Any] = []
        if fname == "calloc":
            if len(args) != 2:
                return None
            a = self.eval_expr(args[0])
            b = self.eval_expr(args[1])
            cap = a.mul(b) if (a is not None and b is not None) else None
            size_nodes = [args[0], args[1]]
        elif fname == "realloc":
            cap = self.eval_expr(args[1]) if len(args) == 2 else None
            size_nodes = [args[1]] if len(args) == 2 else []
        else:
            cap = self.eval_expr(args[0]) if args else None
            size_nodes = [args[0]] if args else []
        storage = "heap block" if fname in ("malloc", "calloc", "realloc") \
            else "stack memory (alloca)"
        obj = {"name": one_line(self.txt(call)), "kind": "allocation",
               "elem_type": None, "elem_size": None, "n_elems": None, "cap": cap,
               "storage": storage, "decl": None, "decl_pos": call.start_byte,
               "alloc_expr": one_line(self.txt(call)), "ndims": 0, "init": None,
               "alloc_fn": fname, "alloc_size_nodes": size_nodes}
        return {"object": obj, "offset": Sym.const(0), "unit": None, "cap": cap,
                "elem_type": None, "storage": storage,
                "detail": one_line(self.txt(call)),
                "chain": [one_line(self.txt(call))],
                "ambiguous": False, "null_also": False}

    # ------------------------------------------------------- write discovery

    def candidate_writes(self) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        loop_bodies: List[Any] = []
        for n in walk(self.body):
            if n.type == "call_expression":
                w = self._write_from_call(n)
                if w:
                    out.append(w)
            elif n.type == "assignment_expression":
                lhs = n.child_by_field_name("left")
                if lhs is None:
                    continue
                if lhs.type in ("subscript_expression", "pointer_expression",
                                "field_expression"):
                    w = self._write_from_store(n, lhs)
                    if w:
                        out.append(w)
        # write loops: an indexed store whose index is the counter of an enclosing for
        for w in out:
            if w["kind"] == "store":
                self._annotate_loop(w)
        return out

    def _write_from_call(self, call) -> Optional[Dict[str, Any]]:
        f = call.child_by_field_name("function")
        if f is None:
            return None
        fname = one_line(self.txt(f))
        if fname in self.ALLOCATORS:
            return {"kind": "alloc", "node": call, "fname": fname,
                    "dest_node": None, "stmt": self.line(call) + ";"}
        info = self.COPY_SINKS.get(fname)
        if info is None and fname in self.callee_summaries:
            # A project function whose own analysis said "writes N bytes into
            # parameter i". At this call it is a copy primitive with that shape,
            # and the caller is where its destination has a size.
            args = self.call_args(call)
            for sm in self.callee_summaries[fname]:
                if sm["dest_index"] < len(args):
                    st = stmt_of(call)
                    return {"kind": "call", "node": call, "fname": fname,
                            "flavour": "summary", "dest_node": args[sm["dest_index"]],
                            "args": args, "summary": sm,
                            "stmt": self.line(st) if st is not None
                                    else self.line(call) + ";"}
            return None
        if info is None:
            return None
        di, flavour = info
        args = self.call_args(call)
        if len(args) <= di:
            return None
        st = stmt_of(call)
        return {"kind": "call", "node": call, "fname": fname, "flavour": flavour,
                "dest_node": args[di], "args": args,
                "stmt": self.line(st) if st is not None
                        else self.line(call) + ";"}

    def _write_from_store(self, assign, lhs) -> Optional[Dict[str, Any]]:
        st = stmt_of(assign)
        base = None
        index = None
        if lhs.type == "subscript_expression":
            base = lhs.child_by_field_name("argument")
            index = lhs.child_by_field_name("index")
        elif lhs.type == "pointer_expression":
            base = lhs.child_by_field_name("argument")
        elif lhs.type == "field_expression":
            base = lhs
        if base is None:
            return None
        return {"kind": "store", "node": assign, "fname": None, "flavour": "store",
                "dest_node": base, "index_node": index, "lhs": lhs,
                "loop": None,
                "stmt": self.line(st) if st is not None
                        else self.line(assign) + ";"}

    def _annotate_loop(self, w):
        """If the store's index is a for-loop counter, record the trip count."""
        idx = w.get("index_node")
        if idx is None or idx.type != "identifier":
            return
        var = self.txt(idx)
        for anc in ancestors(w["node"]):
            if anc.type != "for_statement":
                continue
            init = anc.child_by_field_name("initializer")
            cond = anc.child_by_field_name("condition")
            if cond is None:
                continue
            ctext = one_line(self.txt(cond))
            m = re.match(r"^%s\s*(<=|<)\s*(.+)$" % re.escape(var), ctext)
            if not m:
                continue
            lo = Sym.const(0)
            if init is not None:
                mi = re.match(r"^(?:\w[\w \*]*?)?\b%s\s*=\s*(.+?);?$"
                              % re.escape(var), one_line(self.txt(init)))
                if mi:
                    lo_node = None
                    for c in walk(init):
                        if c.type == "assignment_expression":
                            l = c.child_by_field_name("left")
                            if l is not None and self.txt(l) == var:
                                lo_node = c.child_by_field_name("right")
                        elif c.type == "init_declarator":
                            d = c.child_by_field_name("declarator")
                            if d is not None and self.txt(d) == var:
                                lo_node = c.child_by_field_name("value")
                    lo = self.eval_expr(lo_node) if lo_node is not None else None
            bound_node = cond.child_by_field_name("right")
            hi = self.eval_expr(bound_node) if bound_node is not None else None
            if hi is not None and m.group(1) == "<=":
                hi = hi + Sym.const(1)
            w["loop"] = {"var": var, "lo": lo, "hi": hi,
                         "cond": ctext, "node": anc}
            return

    # -------------------------------------------------------- write geometry

    def _supply_capacity(self, dest, w):
        """Fill in a capacity this function cannot see, from one layer 1 supplied.

        This is the point of cross-frame capacity, and it is the one place in the extractor where a
        number arrives from outside the function body, so the conditions are
        strict and each of them is load-bearing.

        * **Only when local resolution failed.** A capacity this function can
          read is better evidence than one another frame reported: it is the
          object as this code sees it, and every threshold was fitted against it.
          The supplied value fills a hole; it never overrides.
        * **Only when it is about THIS destination.** Layer 1 reports the
          destination expression it resolved. If that text does not match the
          destination here, the capacity belongs to a different object and
          applying it would be the guessed field this layer exists to refuse.
        * **Only when it is unambiguous.** Layer 1 hands over a capacity only
          when exactly one allocation reaches the destination; several is a
          question, not an answer, and it passes none.
        * **Never silently.** `dest["cap_origin"]` records that the number came
          from another frame, the state says so in prose, and the provenance on
          the finding says which engine and which query pack said it. A verdict
          composed from a cross-frame capacity is not the same evidence as one
          composed locally, and nothing downstream may be unable to tell.

        The residual unsoundness, stated because it does not go away: a taint
        engine reports the allocations it FOUND reaching this destination. A
        caller it could not see -- through a function pointer, from another
        translation unit it did not extract, or in the 30% of functions a
        no-build database drops -- can pass a
        smaller buffer. The capacity is evidence, not proof, and `capacity_source`
        is how a calibration will eventually be able to price that difference.
        """
        cap_info = (self.supplied or {}).get("capacity") or {}
        if not cap_info:
            return dest
        if dest is not None and dest.get("cap") is not None:
            return dest                     # local evidence wins, always
        if dest is not None and dest.get("ambiguous"):
            return dest                     # this function already knows better

        here = _norm_expr(one_line(self.txt(w["dest_node"]))) if w.get("dest_node") else ""
        there = _norm_expr(cap_info.get("dest"))
        # Exact text first, then the trailing identifier. A taint engine names the
        # OBJECT it resolved -- `lens`, `heap`, `window` -- and this extractor
        # names the expression the write uses, `state->lens`, `s->heap`,
        # `(char *)s->window`. On zlib that difference alone rejected 41 of 153
        # capacities that were about exactly the right buffer.
        #
        # The trailing identifier is safe HERE and would not be safe in general:
        # the caller has already matched this allocation to this write by file and
        # line, so `a->lens` and `b->lens` cannot be confused across two different
        # statements. This check is the second lock, not the first. Which lock
        # closed is recorded, because a calibration may well price them
        # differently.
        match = None
        if there and here:
            if there == here:
                match = "exact"
            elif _tail_identifier(there) and _tail_identifier(there) == _tail_identifier(here):
                match = "identifier"
        if match is None:
            # Recorded PER WRITE, not on the extractor. `geometry()` runs for
            # every candidate write in the function, so a capacity that belongs to
            # the designated sink is inevitably "wrong" for the other four writes
            # around it. A flag on the extractor turns those into a refusal code on
            # a state whose own capacity applied perfectly: on zlib that reported
            # 40 mismatches where there were none.
            self._supply_mismatch[w["node"].id] = (cap_info.get("dest"), here or "?")
            return dest

        size_bytes = cap_info.get("size_bytes")
        size_expr = cap_info.get("size_expr")
        if size_bytes is not None:
            cap = Sym.const(int(size_bytes))
        elif size_expr:
            # A symbolic capacity is still worth having: it turns "nothing can be
            # said" into a comparison layer 3 can be asked about, and it carries
            # the run-time flag that stops `decide()` settling it by arithmetic.
            #
            # QUALIFIED BY THE FRAME IT CAME FROM, and this is not cosmetic. `Sym`
            # keys a monomial by its text, so an unqualified capacity of `n` from
            # `make_buffer` would be the SAME TERM as a local write length of `n`
            # in `copy_into`, and the comparison `n <= n` would come out settled.
            # They are two different variables that happen to share a spelling.
            # Two frames, two namespaces: the qualified term unifies with nothing
            # local, the comparison is correctly undecidable, and the case goes to
            # layer 3 with its real evidence instead of to a wrong verdict.
            where = cap_info.get("alloc_function") or cap_info.get("alloc_uri") or "elsewhere"
            cap = Sym.mono("%s@%s" % (where, size_expr)
                           if cap_info.get("same_function") is not True else str(size_expr))
        else:
            return dest

        origin = cap_info.get("origin") or "flow source"
        where = cap_info.get("kind") or "allocation"
        detail = "%s, reported by %s" % (where, origin)
        if cap_info.get("alloc_uri"):
            detail += " at %s:%s" % (cap_info["alloc_uri"], cap_info.get("alloc_line"))
        self.supplied_used = "capacity"

        if dest is None:
            base = {"object": {"name": cap_info.get("dest"), "kind": "supplied",
                               "elem_type": cap_info.get("element_type"),
                               "elem_size": cap_info.get("element_size"),
                               "n_elems": None, "cap": cap, "storage": where,
                               "decl": None, "alloc_expr": None, "ndims": 0,
                               "init": None},
                    "offset": Sym.const(0), "unit": None,
                    "elem_type": cap_info.get("element_type"), "storage": where,
                    "chain": [detail], "ambiguous": False, "null_also": False}
        else:
            base = dict(dest)
        base["cap"] = cap
        base["detail"] = detail
        base["cap_origin"] = origin
        base["cap_match"] = match
        base["cap_same_function"] = cap_info.get("same_function")
        if base.get("unit") is None and cap_info.get("element_size"):
            base["unit"] = Sym.const(int(cap_info["element_size"]))
        return base

    def _designate(self, writes, notes):
        """Narrow `writes` to the sink layer 1 named, if it named one.

        Matched on LINE first and expression text second. A flow source reports a
        position in the file; the caller has already turned that into a position
        within this function's text. Text is the tie-break and not the primary
        key, because CodeQL renders an expression its own way (`call to memcpy`,
        `... = ...`) and the two spellings agree far less often than the lines do.

        A designation that matches nothing does NOT silently fall back to this
        extractor's own choice, because that would answer a question nobody asked
        and attribute the answer to layer 1. It analyses the extractor's own pick
        and says so, and `refusal_reasons()` records it as a machine-readable
        cause so the breakdown can count how often it happens.

        Returns (writes, how) where `how` is None when nothing was designated.
        """
        if not self.designated:
            return writes, None
        want_line = self.designated.get("line")
        want_expr = _norm_expr(self.designated.get("expr"))

        exact = [s for s in writes
                 if want_line is not None
                 and s[1]["node"].start_point[0] + 1 == want_line]
        if not exact and want_line is not None:
            # A write loop is reported by CodeQL at the store and by this
            # extractor at the `for` header, so allow the designated line to fall
            # anywhere inside the candidate's own extent before giving up.
            exact = [s for s in writes
                     if s[1]["node"].start_point[0] + 1 <= want_line
                     <= s[1]["node"].end_point[0] + 1]
        if len(exact) > 1 and want_expr:
            narrowed = [s for s in exact if want_expr in _norm_expr(s[1].get("stmt"))
                        or _norm_expr(s[1].get("stmt")) in want_expr]
            if narrowed:
                exact = narrowed
        if exact:
            return exact, "line"
        if want_expr:
            by_text = [s for s in writes if _norm_expr(s[1].get("stmt")) == want_expr]
            if by_text:
                notes.append("the sink layer 1 designated was matched by text, not "
                             "by position; the line it reported is not a write this "
                             "extractor recognises")
                return by_text, "expr"
        notes.append("layer 1 designated a sink at line %s that this extractor does "
                     "not recognise as a write; the state below describes this "
                     "extractor's own choice of sink, not the designated one"
                     % want_line)
        self.designation_failed = True
        return writes, "none"

    def geometry(self, w) -> Dict[str, Any]:
        """(destination, byte offset of first byte written, bytes written)."""
        g: Dict[str, Any] = {"dest": None, "start": None, "bytes": None,
                             "bytes_expr": None, "operation": None,
                             "bounded_by": None, "index_expr": None}
        node = w["node"]
        if w["kind"] == "alloc":
            g["operation"] = "allocation"
            return g

        dest = self.resolve_target(w["dest_node"], node)
        if self.supplied:
            dest = self._supply_capacity(dest, w)
        g["dest"] = dest
        base_off = dest["offset"] if dest and dest["offset"] is not None else None

        if w["kind"] == "call":
            self._geom_call(w, g, dest, base_off)
        else:
            self._geom_store(w, g, dest, base_off)
        return g

    def _elem_unit(self, dest, wide_hint: Optional[bool]) -> Optional[Sym]:
        if dest and dest.get("unit") is not None:
            return dest["unit"]
        if dest and dest.get("object") and dest["object"].get("elem_size") is not None:
            return dest["object"]["elem_size"]
        if wide_hint is True:
            return Sym.const(SIZEOF["wchar_t"])
        if wide_hint is False:
            return Sym.const(1)
        return None

    def _geom_call(self, w, g, dest, base_off):
        fl = w["flavour"]
        args = w["args"]
        wide = fl.startswith("w")
        g["start"] = base_off
        if fl == "summary":
            sm = w["summary"]
            g["operation"] = "write inside a summarized callee"
            g["bytes"] = self._instantiate(sm["bytes_terms"], sm["params"], args)
            if sm.get("offset_terms"):
                # the callee writes at `p + k`: here that is the destination's
                # own offset plus this call's `k`
                o = self._instantiate(sm["offset_terms"], sm["params"], args)
                g["start"] = base_off + o if o is not None and base_off is not None else None
            g["bytes_expr"] = self._substitute_text(sm["bytes_text"], sm["params"], args)
            g["callee_guarded"] = bool(sm.get("upper_bound_only"))
            g["callee"] = w["fname"]
            return
        if fl in ("bulk",):
            g["operation"] = "bulk byte copy" if w["fname"] != "memset" else "bulk fill"
            if len(args) >= 3:
                g["bytes"] = self.eval_expr(args[2])
                g["bytes_expr"] = one_line(self.txt(args[2]))
        elif fl == "wbulk":
            g["operation"] = "bulk wide-character copy/fill"
            if len(args) >= 3:
                n = self.eval_expr(args[2])
                g["bytes"] = n.scale(SIZEOF["wchar_t"]) if n is not None else None
                g["bytes_expr"] = "(%s) * sizeof(wchar_t)" % one_line(self.txt(args[2]))
        elif fl in ("cpy", "wcpy"):
            g["operation"] = "NUL-terminated string copy"
            unit = SIZEOF["wchar_t"] if wide else 1
            slen = self.resolve_strlen(args[1], wide) if len(args) >= 2 else None
            if slen is None and len(args) >= 2:
                slen = Sym.mono("%s(%s)" % ("wcslen" if wide else "strlen",
                                            one_line(self.txt(args[1]))))
            if slen is not None:
                g["bytes"] = (slen + Sym.const(1)).scale(unit)
            g["bytes_expr"] = "(%s(%s) + 1) * %d" % (
                "wcslen" if wide else "strlen",
                one_line(self.txt(args[1])) if len(args) >= 2 else "?", unit)
        elif fl in ("ncpy", "wncpy"):
            g["operation"] = "bounded string copy"
            unit = SIZEOF["wchar_t"] if wide else 1
            if len(args) >= 3:
                n = self.eval_expr(args[2])
                g["bytes"] = n.scale(unit) if n is not None else None
                g["bytes_expr"] = "at most (%s) * %d" % (one_line(self.txt(args[2])),
                                                         unit)
                g["bounded_by"] = one_line(self.txt(args[2]))
        elif fl in ("cat", "wcat", "ncat", "wncat"):
            unit = SIZEOF["wchar_t"] if wide else 1
            g["operation"] = "string concatenation (append)"
            dlen = self.resolve_strlen(args[0], wide) if args else None
            if dlen is None and args:
                dlen = Sym.mono("%s(%s)" % ("wcslen" if wide else "strlen",
                                            one_line(self.txt(args[0]))))
            if fl in ("cat", "wcat"):
                slen = self.resolve_strlen(args[1], wide) if len(args) >= 2 else None
                if slen is None and len(args) >= 2:
                    slen = Sym.mono("%s(%s)" % ("wcslen" if wide else "strlen",
                                                one_line(self.txt(args[1]))))
            else:
                # strncat(d, s, n) copies at most min(strlen(s), n) characters and then
                # always appends one terminator.
                nmax = self.eval_expr(args[2]) if len(args) >= 3 else None
                real = self.resolve_strlen(args[1], wide) if len(args) >= 2 else None
                if nmax is not None and real is not None:
                    c = real.cmp(nmax)
                    slen = real if (c is not None and c <= 0) else nmax
                else:
                    slen = nmax
                if nmax is not None:
                    g["bounded_by"] = one_line(self.txt(args[2]))
            if slen is not None:
                g["bytes"] = (slen + Sym.const(1)).scale(unit)
            if dlen is not None and base_off is not None:
                g["start"] = base_off + dlen.scale(unit)
            else:
                g["start"] = None
            g["bytes_expr"] = "(%s + 1) * %d appended at offset %s" % (
                "n" if fl in ("ncat", "wncat") else "strlen(src)", unit,
                dlen.render() if dlen is not None else "strlen(dest)")
        elif fl in ("snprintf", "wsnprintf", "checked", "wchecked"):
            g["operation"] = ("bounded formatted write" if fl in ("snprintf", "wsnprintf")
                              else "size-checked write")
            unit = SIZEOF["wchar_t"] if fl in ("wsnprintf", "wchecked") else None
            if unit is None:
                u = self._elem_unit(dest, None)
                unit_s = u if u is not None else Sym.const(1)
            else:
                unit_s = Sym.const(unit)
            if len(args) >= 2:
                n = self.eval_expr(args[1])
                g["bytes"] = n.mul(unit_s) if n is not None else None
                g["bytes_expr"] = "at most (%s) elements of %s" % (
                    one_line(self.txt(args[1])), unit_s.render())
                g["bounded_by"] = one_line(self.txt(args[1]))
        elif fl in ("sprintf", "wsprintf"):
            g["operation"] = "unbounded formatted write"
            g["bytes_expr"] = "unbounded: depends on the formatted arguments"
        elif fl == "gets":
            g["operation"] = "unbounded line read"
            g["bytes_expr"] = "unbounded: gets() has no length argument"
        elif fl in ("read", "fgets"):
            g["operation"] = "read into buffer"
            i = 2 if fl == "read" else 1
            if len(args) > i:
                g["bytes"] = self.eval_expr(args[i])
                g["bytes_expr"] = one_line(self.txt(args[i]))
                g["bounded_by"] = one_line(self.txt(args[i]))

    def _geom_store(self, w, g, dest, base_off):
        lhs = w["lhs"]
        unit = self._elem_unit(dest, None)
        if unit is None and dest and dest.get("object"):
            unit = dest["object"].get("elem_size")
        if lhs.type == "pointer_expression":
            g["operation"] = "store through a dereferenced pointer"
            g["bytes"] = unit
            g["start"] = base_off
            g["bytes_expr"] = "one %s element" % (
                (dest or {}).get("elem_type") or "destination")
            return
        if lhs.type == "field_expression":
            g["operation"] = "store to a struct member"
            g["bytes"] = None
            g["start"] = base_off
            return
        g["operation"] = "indexed store"
        idx = w.get("index_node")
        g["index_expr"] = one_line(self.txt(idx)) if idx is not None else None
        loop = w.get("loop")
        if loop and loop["hi"] is not None and loop["lo"] is not None \
                and unit is not None and base_off is not None:
            trips = loop["hi"] - loop["lo"]
            g["operation"] = "element-by-element store through a loop"
            w["stmt"] = self.loop_stmt_text(loop["node"], w)
            g["bytes"] = trips.mul(unit)
            g["start"] = base_off + loop["lo"].mul(unit)
            g["bytes_expr"] = "%s iterations x %s" % (trips.render(), unit.render())
            g["bounded_by"] = loop["cond"]
            return
        iv = self.eval_expr(idx) if idx is not None else None
        g["bytes"] = unit
        g["bytes_expr"] = ("one element of %s bytes written at index `%s`"
                           % (unit.render() if unit is not None else "unknown",
                              g["index_expr"]))
        if iv is not None and unit is not None and base_off is not None:
            step = iv.mul(unit)
            g["start"] = base_off + step if step is not None else None
        else:
            g["start"] = None

    def loop_stmt_text(self, loop_node, w) -> str:
        """`for (i = 0; i < n; i++) { dest[i] = src[i]; }` on one line."""
        body = loop_node.child_by_field_name("body")
        end = body.start_byte if body is not None else loop_node.end_byte
        header = one_line(self.src[loop_node.start_byte:end].decode("utf-8", "replace"))
        inner = one_line(self.txt(w["node"])) + ";"
        return "%s { %s }" % (header, inner)

    # ------------------------------------------------------------- scoring

    def cap_is_computed(self, dest) -> bool:
        """True when the destination's size depends on a value computed at runtime.

        A capacity of `CHAR_ARRAY_SIZE` or `sizeof(twoIntsStruct)` is an unknown but
        compile-time-constant size: it cannot wrap, and an equal-sized write into it
        fits.  A capacity of `data * sizeof(int)` or `dataLen + 1` names a LOCAL
        variable, so the size is computed at runtime and an equal-sized write is not
        automatically safe (the product may have wrapped).  The two must not be
        conflated -- that distinction is the whole of CWE-131/CWE-680.
        """
        cap = dest["cap"] if dest else None
        if cap is None:
            return False
        for k in cap.terms:
            if not k:
                continue
            if re.fullmatch(r"sizeof\(.*\)", k):
                # `sizeof(service)` names a local and is still a compile-time
                # constant: the size of an object, not a value computed from one
                continue
            for nm in re.findall(r"[A-Za-z_]\w*", k):
                if nm in ("sizeof", "strlen", "wcslen"):
                    continue
                o = self.objects.get(nm)
                if o is not None and o["kind"] in ("scalar", "pointer", "array"):
                    return True
        return False

    # How a candidate write relates to its destination.  The ORDER is deliberate and is
    # the core of sink selection:
    #
    #   escapes    a byte provably lands outside the object          -- the finding
    #   unprovable capacity and extent are both expressed but cannot be compared
    #   fits       provably in bounds, with everything resolved      -- usable evidence
    #   unknown    the capacity or the extent is not expressed at all -- no evidence
    #
    # `unknown` ranks LOWEST, below `fits`.  A write nothing can be said about produces
    # no usable state, so preferring it over a fully resolved one would only replace
    # good evidence with none.  Every write that scores `unknown` and is not selected
    # is still reported in extraction.notes, so the escalation tier knows it exists.
    RISK_RANK = {"unknown": 0, "fits": 1, "unprovable": 2, "escapes": 3}

    def risk_label(self, w, g) -> str:
        dest = g["dest"]
        cap = dest["cap"] if dest else None
        start = g["start"]
        nbytes = g["bytes"]
        if dest is None or cap is None or dest.get("ambiguous"):
            return "unknown"
        if start is not None and start.sign() == -1:
            return "escapes"                          # writes before the object
        if nbytes is None or start is None:
            return "unknown"                          # extent not determined here
        c = (start + nbytes).cmp(cap)
        if c is None:
            return "unprovable"
        if c > 0:
            return "escapes"
        return "unprovable" if self.cap_is_computed(dest) else "fits"

    def risk(self, w, g) -> int:
        return self.RISK_RANK[self.risk_label(w, g)]

    # Copy/append/format primitives and hand-rolled copy loops move data from one
    # object into another and are the writes a taint-style analysis cares about.
    # memset/wmemset are fill primitives: they are real writes and are analysed, but
    # they lose to a copy when both are present, because in a copy pipeline the fill
    # is the preparation and the copy is the consumer.
    FILL_FLAVOURS = {"bulk_fill", "wbulk_fill"}

    def score(self, w, g) -> Tuple[int, ...]:
        if w["kind"] == "alloc":
            kind_rank = 0
        elif w["kind"] == "call":
            kind_rank = 3 if w["fname"] in ("memset", "wmemset") else 4
        elif w.get("loop"):
            kind_rank = 4
        elif w["lhs"].type == "field_expression":
            kind_rank = 1          # a struct-member store whose size lives in a header
        else:
            kind_rank = 2
        dest = g["dest"]
        indirect = 1 if (dest and dest["chain"] and "=" in dest["chain"][0]) else 0
        offset = 0
        if dest and dest["offset"] is not None and dest["offset"].as_int() not in (0,):
            offset = 1
        nbytes = 0
        if g["bytes"] is not None:
            v = g["bytes"].as_int()
            nbytes = v if v is not None else 0
        return (self.risk(w, g), kind_rank, indirect, offset, nbytes,
                -w["node"].start_byte)

    # -------------------------------------------------------------- guards

    ALWAYS_EXITS = ("exit", "abort", "_exit", "return", "longjmp")

    def dominating_conditions(self, sink_node) -> List[Dict[str, Any]]:
        """Conditions that MUST hold for sink_node to execute.

        Two sources, both structural:
          (1) an enclosing if/for/while/switch: the sink sits in one arm, so that arm's
              condition (negated for the else arm) dominates it;
          (2) a preceding sibling `if (c) { <always transfers control away> }`: if the
              body unconditionally exits or returns, then !c dominates everything after.
        `break` and `continue` are deliberately NOT treated as dominating exits -- they
        resume after the loop, which is usually where the sink is, and treating them as
        guards is exactly the false-guard failure this rewrite exists to avoid.
        """
        out: List[Dict[str, Any]] = []
        seen = set()

        def add(stmt, cond_text, sense, origin, node):
            key = (cond_text, sense)
            if key in seen:
                return
            seen.add(key)
            out.append({"stmt": stmt, "cond": cond_text, "sense": sense,
                        "origin": origin, "node": node})

        # (1) enclosing constructs
        child = sink_node
        for anc in ancestors(sink_node):
            if anc.type == "if_statement":
                cond = anc.child_by_field_name("condition")
                cons = anc.child_by_field_name("consequence")
                alt = anc.child_by_field_name("alternative")
                if cond is not None:
                    ct = unparen(one_line(self.txt(cond)))
                    if self._inside(sink_node, cons):
                        add("if (%s)" % ct, ct, True, "enclosing if", cond)
                    elif alt is not None and self._inside(sink_node, alt):
                        add("else of if (%s)" % ct, ct, False, "enclosing else", cond)
            elif anc.type in ("while_statement", "for_statement"):
                cond = anc.child_by_field_name("condition")
                bodyn = anc.child_by_field_name("body")
                if cond is not None and self._inside(sink_node, bodyn):
                    ct = unparen(one_line(self.txt(cond)).rstrip(";"))
                    add("%s (%s)" % (anc.type.split("_")[0], ct), ct, True,
                        "enclosing loop", cond)
            elif anc.type == "do_statement":
                pass
            elif anc.type == "switch_statement":
                val = anc.child_by_field_name("condition")
                lab = self._case_label_for(anc, sink_node)
                if val is not None and lab is not None:
                    ct = "%s == %s" % (unparen(one_line(self.txt(val))), lab)
                    add("case %s of switch (%s)" % (
                        lab, unparen(one_line(self.txt(val)))), ct, True,
                        "enclosing switch case", val)
            child = anc

        # (2) preceding-sibling early exits
        for anc in list(ancestors(sink_node)) + [sink_node]:
            parent = anc.parent
            if parent is None or parent.type != "compound_statement":
                continue
            for sib in parent.children:
                if sib.start_byte >= anc.start_byte:
                    break
                if sib.type != "if_statement":
                    continue
                if sib.child_by_field_name("alternative") is not None:
                    continue
                cons = sib.child_by_field_name("consequence")
                if cons is None or not self._always_exits(cons):
                    continue
                cond = sib.child_by_field_name("condition")
                if cond is None:
                    continue
                ct = unparen(one_line(self.txt(cond)))
                add("if (%s) { ... }  /* the body never falls through */" % ct,
                    ct, False, "early exit before the sink", cond)
        return out

    def _case_label_for(self, switch_node, sink_node) -> Optional[str]:
        body = switch_node.child_by_field_name("body")
        if body is None:
            return None
        label = None
        for c in body.children:
            if c.type == "case_statement":
                if self._inside(sink_node, c):
                    v = c.child_by_field_name("value")
                    return one_line(self.txt(v)) if v is not None else "default"
        return label

    def _always_exits(self, block) -> bool:
        for n in walk(block):
            if n.type == "return_statement":
                return True
            if n.type == "call_expression":
                f = n.child_by_field_name("function")
                if f is not None and one_line(self.txt(f)) in self.ALWAYS_EXITS:
                    return True
        return False

    # --------------------------------------------------------- dependencies

    def dependency_names(self, w, g, dest) -> set:
        """Identifiers the write's size/position/destination depends on."""
        names = set()

        def collect(node, depth=0):
            if node is None or depth > 3:
                return
            for n in walk(node):
                if n.type == "identifier":
                    names.add(self.txt(n))

        if w["kind"] == "call":
            for a in w.get("args", [])[:1]:
                collect(a)
            for a in w.get("args", [])[1:]:
                collect(a)
        if w.get("index_node") is not None:
            collect(w["index_node"])
        if w.get("loop"):
            collect(w["loop"]["node"].child_by_field_name("condition"))
        if dest:
            for c in dest.get("chain", []):
                names.update(re.findall(r"[A-Za-z_]\w*", c))
        # one round of transitive closure through local definitions
        extra = set()
        for nm in list(names):
            for rhs in self.scalars.get(nm, []):
                collect(rhs, 1)
                extra.update(re.findall(r"[A-Za-z_]\w*", one_line(self.txt(rhs))))
        names |= extra
        return names

    # --------------------------------------------------------------- source

    def find_source(self, w, g, dest, deps) -> Dict[str, Optional[str]]:
        best = None
        for n in walk(self.body):
            if n.type != "call_expression":
                continue
            f = n.child_by_field_name("function")
            if f is None:
                continue
            fn = one_line(self.txt(f))
            if fn not in self.INPUT_CALLS:
                continue
            args_txt = " ".join(one_line(self.txt(a)) for a in self.call_args(n))
            touched = set(re.findall(r"[A-Za-z_]\w*", args_txt))
            st = stmt_of(n)
            assigned = set()
            if st is not None:
                for a in walk(st):
                    if a.type == "assignment_expression":
                        l = a.child_by_field_name("left")
                        if l is not None:
                            assigned.update(re.findall(r"[A-Za-z_]\w*", self.txt(l)))
                    if a.type == "init_declarator":
                        d = a.child_by_field_name("declarator")
                        if d is not None:
                            assigned.update(re.findall(r"[A-Za-z_]\w*", self.txt(d)))
            if (touched | assigned) & deps or fn in ("recv", "fgets", "fscanf",
                                                     "scanf", "read", "gets"):
                cand = {"expr": self.line(st) if st is not None
                                else self.line(n),
                        "origin": self.INPUT_CALLS[fn],
                        "rank": 2 if (touched | assigned) & deps else 1}
                if best is None or cand["rank"] > best["rank"]:
                    best = cand
        if best is not None:
            return {"expr": best["expr"], "origin": best["origin"]}
        # no external input: describe the local provenance of the copied data
        if w["kind"] == "call" and len(w.get("args", [])) >= 2:
            sarg = one_line(self.txt(w["args"][1]))
            o = self.objects.get(sarg)
            if o is not None:
                return {"expr": o["decl"] or sarg,
                        "origin": "a local object prepared inside this function; no "
                                  "value from outside the function reaches it"}
            return {"expr": sarg,
                    "origin": "an expression local to this function or a compile-time "
                              "constant; no external input was found"}
        if dest is not None:
            return {"expr": dest["chain"][0] if dest["chain"] else None,
                    "origin": "no call that reads external input was found in this "
                              "function; every operand of the write is local"}
        return {"expr": None,
                "origin": "no call that reads external input was found in this function"}

    # ----------------------------------------------------------------- prose

    def capacity_prose(self, dest, g, wrap=None) -> Optional[str]:
        if dest is None:
            return None
        cap = dest["cap"]
        if cap is None:
            return None
        obj = dest["object"] or {}
        off = dest["offset"]
        start = g["start"]
        bits: List[str] = []
        what = obj.get("decl") or obj.get("alloc_expr") or obj.get("name") or "the object"
        name = obj.get("name") or "the destination object"
        if what == name:
            bits.append("the write targets %s, whose total size is %s"
                        % (name, cap.describe()))
        else:
            bits.append("the write targets %s (%s), whose total size is %s"
                        % (name, what, cap.describe()))
        if obj.get("elem_size") is not None and obj.get("n_elems") is not None:
            bits.append("i.e. %s elements of %s each"
                        % (obj["n_elems"].render(), obj["elem_size"].describe()))
        if off is not None and off.as_int() != 0:
            s = off.sign()
            if s == -1:
                bits.append("the destination pointer is offset %s from the start of "
                            "that object, so the write BEGINS OUTSIDE it and the bytes "
                            "before offset 0 are not part of the allocation"
                            % off.render())
            else:
                bits.append("the destination pointer is offset %s from the start of "
                            "that object" % off.render())
        if start is not None:
            if start.sign() == -1:
                bits.append("the first byte written is at offset %s, i.e. BEFORE the "
                            "object: the in-object byte range is 0 .. %s, so the "
                            "leading %s of the write land outside it"
                            % (start.render(), (cap - Sym.const(1)).render(),
                               (-start).describe()))
            else:
                bits.append("the first byte written is at offset %s from the start of "
                            "the object, leaving %s usable in the write direction"
                            % (start.render(), (cap - start).describe()))
        elif off is not None and off.as_int() == 0:
            bits.append("the write begins at offset 0")
        if any(k.startswith("sizeof(") for k in cap.terms
               if k) and not cap.is_const():
            bits.append("the exact byte count depends on a type that is not declared "
                        "in this function, so it is carried symbolically")
        if self.uses_wide(dest, g):
            bits.append(ABI_NOTE)
        # FIX 4: where the capacity is computed at run time, the capacity sentence also
        # carries the arithmetic that produces it.  Condition only, never a conclusion.
        bits.extend(self.capacity_arithmetic_prose(wrap))
        return "; ".join(bits)

    def uses_wide(self, dest, g) -> bool:
        et = ((dest or {}).get("elem_type") or "") if dest else ""
        obj = (dest or {}).get("object") or {}
        return "wchar" in (et or "") or "wchar" in (obj.get("elem_type") or "") \
            or "wchar" in (g.get("bytes_expr") or "")

    def length_prose(self, w, g) -> Optional[str]:
        if g["bytes"] is None and not g["bytes_expr"]:
            return None
        parts = []
        if g["bytes_expr"]:
            parts.append(g["bytes_expr"])
        if g["bytes"] is not None and g["bytes"].render() != (g["bytes_expr"] or ""):
            parts.append("= %s" % g["bytes"].describe())
        if g["start"] is not None:
            parts.append("written starting at offset %s of the destination object"
                         % g["start"].render())
        else:
            parts.append("the starting offset of the write is not determined by this "
                         "function")
        if g.get("bounded_by"):
            parts.append("bounded at runtime by `%s`" % g["bounded_by"])
        parts.extend(self.length_bounds(g))
        parts.extend(self.symbol_provenance(w, g))
        return " ".join(parts)

    def symbol_provenance(self, w, g) -> List[str]:
        """For each free variable in the write's extent or starting offset, list the
        definitions that reach the sink.

        When every reaching definition is an integer constant the variable's whole value
        set is stated, which is what separates an index the function chose from an index
        an outside party chose.  When one of them is a call or an unresolved expression
        that is said too, rather than silently folding the constants that happen to be
        visible.
        """
        out: List[str] = []
        names: List[str] = []
        for sym in (g.get("bytes"), g.get("start")):
            if sym is None:
                continue
            for k in sym.terms:
                for nm in re.findall(r"[A-Za-z_]\w*", k or ""):
                    if nm in ("sizeof", "strlen", "wcslen") or nm in names:
                        continue
                    if nm in self.objects and self.objects[nm]["kind"] == "scalar":
                        names.append(nm)
        for nm in names[:3]:
            defs = self.reaching_defs(nm, w["node"])
            if not defs:
                if nm in self.opaque_names:
                    out.append("(the value set of `%s` is NOT closed by this function: "
                               "%s, and no assignment to it is visible before this "
                               "write)"
                               % (nm, self.opaque_reason.get(nm, "it is mutated in a "
                                                                 "way this pass cannot "
                                                                 "follow")))
                continue
            texts, consts = [], []
            for _, rhs in defs:
                t = one_line(self.txt(rhs))
                texts.append(t)
                v = self.eval_expr(rhs)
                consts.append(v.as_int() if v is not None else None)
            # The SAME guard the numeric model applies in `eval_expr`.  An assignment
            # list is only the whole value set when nothing outside the assignments can
            # change the variable.  Without this the prose would claim `data` is one of
            # {-1} for `int data = -1; fscanf(stdin, "%d", &data); buf[data] = 1;` while
            # the model -- correctly -- keeps the offset symbolic.  Section 1.9's
            # invariant is that the prose cannot disagree with the numbers; this is
            # what makes that true of this sentence.
            if nm in self.opaque_names:
                known = sorted({c for c in consts if c is not None})
                shown = ("the assignments visible here give {%s}, but that is not the "
                         "whole set" % ", ".join(str(c) for c in known)) if known \
                    else "no constant value can be attributed to it here"
                out.append("(the value set of `%s` is NOT closed by this function: %s; "
                           "%s)"
                           % (nm, self.opaque_reason.get(nm, "it is mutated in a way "
                                                             "this pass cannot follow"),
                              shown))
            elif consts and all(c is not None for c in consts):
                out.append("(`%s` is one of {%s}: those are all the definitions that "
                           "reach this write)"
                           % (nm, ", ".join(str(c) for c in sorted(set(consts)))))
            else:
                unknown = [t for t, c in zip(texts, consts) if c is None]
                out.append("(`%s` is not a constant here: it is defined by %s, and "
                           "nothing between that definition and this write narrows it)"
                           % (nm, "; ".join("`%s`" % u for u in sorted(set(unknown))[:3])))
        return out

    def length_bounds(self, g) -> List[str]:
        """Sound upper bounds on the symbolic terms of the write length.

        `strlen(s)` where `s` is an array of N elements is at most N-1, whatever the
        array holds, because a C string must fit its own terminator.  Stating that lets
        a judge bound a length this function does not compute numerically -- without
        inventing the value of the initialiser, which may be a macro."""
        out: List[str] = []
        if g["bytes"] is None:
            return out
        for key in g["bytes"].terms:
            m = re.fullmatch(r"(strlen|wcslen)\((.+)\)", key or "")
            if not m:
                continue
            nm = re.sub(r"^\(\s*\w+\s*\*\s*\)\s*", "", m.group(2)).strip()
            o = self.objects.get(nm)
            if o is None or o["kind"] != "array" or o["n_elems"] is None:
                continue
            out.append("(%s is declared with %s elements, so %s <= %s)"
                       % (nm, o["n_elems"].render(), key,
                          (o["n_elems"] - Sym.const(1)).render()))
        return out

    # ------------------------------------------------- allocations as findings
    #
    # From reading 63 real CWE-787 fixes in a row:
    # **33 of 63 (52.4%) change an allocation call or a size variable, not a
    # write**, and for 21 of 63 cull identifies no write to attach the fix to.
    # `ImageMagick@30ccf9a0da1f` is the pattern whole:
    #
    #     - extent=4*(samples_per_pixel+1)*TIFFStripSize(tiff);
    #     + extent=4*((image->depth+7)/8)*(samples_per_pixel+1)*TIFFStripSize(tiff);
    #
    # No write is touched and the write was always correct. The buffer was too
    # small, and the overflowing write is frequently in another function or
    # inside a library call such as `TIFFReadRGBAStrip` that cull never sees.
    #
    # Until now an allocation was a LAST RESORT: reported only when a function
    # held no write at all, with no evidence attached. It is the bug half the
    # time, so it gets its own evidence.
    #
    # These are emitted ALONGSIDE write records, never instead of one, so write
    # selection is untouched and no committed figure moves.

    #: Arithmetic in a size expression that can carry a value somewhere it does
    #: not fit. Multiplication is the classic CWE-190 -> CWE-787 route (`n *
    #: sizeof(T)` wrapping to something small); addition is how a length plus a
    #: header wraps; a shift is a multiplication written differently.
    _SIZE_ARITH = ("*", "+", "<<")

    #: A call that is shaped like an allocator, for findings only.
    #:
    #: `ALLOCATORS` is seven libc names and is load-bearing for capacity
    #: resolution, where a wrong entry means a wrong capacity, which is the one
    #: error `decide()` acts on confidently. It is deliberately not widened.
    #:
    #: But real projects almost never call libc directly. Across this corpus:
    #: `AcquireQuantumMemory` 64, `AcquireVirtualMemory` 44,
    #: `opj_image_data_alloc` 24, `gf_malloc`, `mrb_malloc`, `SCCalloc` -- against
    #: 36 direct `malloc`. Modelling only libc found 20 allocations in 124 real
    #: functions, which is why allocation findings bought nothing on the first
    #: measurement.
    #:
    #: A finding is a candidate for judgment, not a number the arithmetic will
    #: act on, so a name-shaped guess is affordable here and nowhere else: the
    #: cost of a false positive is one record a reader dismisses, and the cost of
    #: a false negative is the whole class this exists to cover.
    _ALLOCATOR_SHAPE = re.compile(
        r"(?:^|_)(?:m|c|re|z)?alloc(?:_|$)"          # gf_malloc, opj_..._alloc
        r"|(?:^|_)[Aa]lloc(?:ate)?(?:_|$)"
        r"|Acquire\w*Memory$"                        # ImageMagick
        r"|(?:^|_)[Nn]ew(?:_|$)",
        re.X)

    def _looks_like_allocator(self, fname):
        base = (fname or "").split("(")[0].strip()
        if base in self.ALLOCATORS:
            return True
        return bool(self._ALLOCATOR_SHAPE.search(base))

    def allocation_states(self) -> List[Dict[str, Any]]:
        """One evidence object per allocation in this function."""
        out = []
        seen = set()
        for w in self._allocation_candidates():
            if w["node"].start_byte in seen:
                continue
            seen.add(w["node"].start_byte)
            try:
                out.append(self._allocation_state(w))
            except Exception as exc:                    # never fatal, as elsewhere
                out.append({"__error__": "%s: %s" % (type(exc).__name__, exc)})
        return [o for o in out if "__error__" not in o]

    def _allocation_candidates(self):
        """Every call in this function that is shaped like an allocation."""
        got = []
        for w in self.candidate_writes():
            if w.get("kind") == "alloc":
                got.append(w)
        for n in walk(self.body) if self.body is not None else ():
            if n.type != "call_expression":
                continue
            f = n.child_by_field_name("function")
            if f is None:
                continue
            fname = one_line(self.txt(f))
            if not self._looks_like_allocator(fname):
                continue
            if not self.call_args(n):
                continue          # no size argument: nothing to say about it
            got.append({"kind": "alloc", "node": n, "fname": fname,
                        "dest_node": None, "stmt": self.line(n) + ";"})
        return got

    def _size_argument(self, call):
        """The expression the allocator is being asked for, as source text.

        `malloc(n)` is its only argument; `calloc(n, sz)` and the project
        wrappers shaped like it multiply two. Both are returned joined, because
        what matters downstream is which SYMBOLS the size depends on, not the
        product.
        """
        args = self.call_args(call)
        if not args:
            return None
        return ", ".join(one_line(self.txt(a)) for a in args)

    def _allocation_state(self, w) -> Dict[str, Any]:
        call = w["node"]
        size_expr = self._size_argument(call)
        self._bind_scope(call.start_byte)
        state = {
            "suspected_cwe": self.cwe,
            "language": "c",
            "is_test_file": self.is_test_file,
            "source": {"expr": None, "origin": None},
            "sink": {"expr": w["stmt"], "operation": "allocation",
                     "dest_capacity": None, "write_length_expr": None,
                     "capacity_arithmetic": None},
            "flow_path": [],
            "bounds_checks_on_path": [],
            "extraction": {},
        }
        notes, missing, reasons = [], [], []

        # What the size depends on, and whether anything bounds it. Same
        # machinery as a write's extent (`significant_names`), because it is the
        # same question asked of a different statement: can this number be made
        # large, or negative, by someone who is not the programmer.
        terms = [size_expr] if size_expr and re.search(r"[A-Za-z_]", size_expr) else []
        names = self.significant_names(terms)
        conds = self.dominating_conditions(call)
        checks = []
        for c in conds:
            if not self._COMPARISON.search(c["cond"]):
                continue
            if not self.mentions_extent(c["cond"], names):
                continue
            checks.append({
                "stmt": c["stmt"], "kind": "comparison",
                "constrains": self.constrains_text(
                    c, set(re.findall(r"[A-Za-z_]\w*", " ".join(names)))),
                "holds_as": "true" if c["sense"] else "false (the allocation is on "
                                                      "the path where it does not hold)",
                "dominates_sink": True, "found_by": c["origin"],
                "constrains_extent": True,
            })
        state["bounds_checks_on_path"] = checks

        evaluated = self.eval_expr(self.call_args(call)[0]) if self.call_args(call) else None
        constrained = None if not names else bool(checks)
        # Wrap-proneness from the evaluated form where it is linear; where it is
        # not (`a * b` is not representable and `eval_expr` says so by returning
        # None), from the operators left once every `sizeof(...)` is removed --
        # the `*` inside `sizeof(*p)` is a dereference, and counting it flagged
        # `AcquireQuantumMemory(CHUNK, sizeof(*p))` as overflow-prone in 24 pairs.
        if evaluated is not None:
            arith = ["linear"] if self._wrap_prone(evaluated) else []
        else:
            bare = re.sub(r"sizeof\s*\([^()]*\)", "S", size_expr or "")
            arith = sorted({t for t in self._SIZE_ARITH if t in bare})

        if not names:
            notes.append("the size is a constant this function can evaluate; "
                         "there is nothing about it an attacker can change")
        elif not checks:
            notes.append("no comparison dominating this allocation constrains the "
                         "size it asks for")
            reasons.append(R.reason(R.CAPACITY_RUNTIME, "sink.dest_capacity",
                                    "the allocated size is computed at run time "
                                    "and nothing here bounds it"))
        state["sink"]["dest_capacity"] = (
            "the allocation asks for %s bytes%s" % (
                size_expr,
                "" if not arith else
                ", computed with %s, which can carry a value out of range"
                % " and ".join("`%s`" % a for a in arith)))
        # `find_source` reads the write's shape; an allocation has none, so it is
        # given a geometry stub rather than None. What it is actually being asked
        # is "does anything in this function read outside data that the size
        # depends on", which is the same question for both kinds of statement.
        state["source"] = self.find_source(
            w, {"start": None, "bytes": None, "operation": "allocation",
                "bytes_expr": None, "index_expr": None, "dest": None,
                "bounded_by": None}, None, names)
        state["flow_path"] = [w["stmt"]]

        state["extraction"] = {
            # An allocation is never "sufficient": nothing here proves a later
            # write overflows it, and saying otherwise would be the guess this
            # layer exists to refuse. It is evidence about a statement that is
            # the bug half the time, offered for judgment.
            "sufficient": False,
            "confidence": "medium" if names else "low",
            "missing": missing or ["sink.write_length_expr"],
            "notes": " | ".join(notes),
            "refusal": reasons,
            "model": {
                "cap_bytes": evaluated.to_json() if evaluated is not None else None,
                "start_off": None, "write_bytes": None, "write_bytes_upper": None,
                "dest_object": None, "storage": "allocation",
                "operation": "allocation", "risk": "unknown",
                "capacity_runtime_computed": bool(names),
                "capacity_source": None, "capacity_match": None,
                "capacity_same_function": None,
                "comparison_decidable": False, "relation": None,
                "unbounded_symbols": sorted(names & set(self.opaque_names)),
                "extent_expressions": terms,
                "extent_constrained": constrained,
                "alloc_size_expr": size_expr,
                "alloc_arithmetic": arith,
            },
        }
        return state

    # ------------------------------------------------------------- assemble

    def extract(self) -> Dict[str, Any]:
        state = {
            "suspected_cwe": self.cwe,
            "language": "c",
            "is_test_file": self.is_test_file,
            "source": {"expr": None, "origin": None},
            "sink": {"expr": None, "operation": None, "dest_capacity": None,
                     "write_length_expr": None, "capacity_arithmetic": None},
            "flow_path": [],
            "bounds_checks_on_path": [],
            "extraction": {"sufficient": False, "confidence": "low",
                           "missing": [], "notes": ""},
        }
        notes: List[str] = []
        missing: List[str] = []
        # Machine-readable causes, beside the prose rather than instead of it.
        # A tool counts these; a person reads the notes.
        reasons: List[Dict[str, Any]] = []
        self.reasons = reasons

        if self.fn is None:
            missing += ["sink.expr", "sink.dest_capacity", "sink.write_length_expr"]
            reasons.append(R.reason(R.NO_FUNCTION, "sink.expr"))
            state["extraction"].update(
                {"missing": missing, "notes": "no function definition parsed",
                 "refusal": reasons})
            return state
        if self.root.has_error:
            reasons.append(R.reason(R.PARSE_ERROR, None,
                                    "preprocessor conditionals or macros"))
            notes.append("the parser reported syntax errors (preprocessor "
                         "conditionals or macros it could not resolve); analysis "
                         "continued on the parts that parsed")

        cands = self.candidate_writes()
        scored = []
        for w in cands:
            try:
                # Which declaration of the destination is in scope HERE. Done per
                # candidate rather than once, because two writes in sibling blocks
                # of one function can mean two different objects by the same name.
                self._bind_scope(w["node"].start_byte)
                g = self.geometry(w)
            except Exception as exc:                      # never fatal
                notes.append("a candidate write was skipped: %s" % exc)
                continue
            scored.append((self.score(w, g), w, g))
        writes = [s for s in scored if s[1]["kind"] != "alloc"]
        if not writes:
            allocs = [s for s in scored if s[1]["kind"] == "alloc"]
            if allocs:
                a = max(allocs, key=lambda s: s[0])
                state["sink"]["expr"] = a[1]["stmt"]
                state["sink"]["operation"] = "allocation (no write found in this " \
                                             "function)"
                notes.append("no write statement was found; the only memory-shaping "
                             "operation is an allocation")
            missing += ["sink.dest_capacity", "sink.write_length_expr"]
            if not allocs:
                missing.insert(0, "sink.expr")
                notes.append("no write sink of any recognised form was found")
                reasons.append(R.reason(R.NO_SINK, "sink.expr"))
            else:
                reasons.append(R.reason(R.NO_SINK, "sink.expr",
                                        "only an allocation, no write"))
            state["flow_path"] = self.flow_path(None, None, None)
            state["extraction"].update({"sufficient": False, "confidence": "low",
                                        "missing": missing,
                                        "notes": " | ".join(notes),
                                        "refusal": reasons})
            return state

        writes.sort(key=lambda s: s[0], reverse=True)
        writes, designation = self._designate(writes, notes)
        _, w, g = writes[0]
        dest = g["dest"]
        opaque = [x[1]["stmt"] for x in writes[1:]
                  if self.risk_label(x[1], x[2]) == "unknown"]
        if opaque:
            notes.append("%d other write(s) in this function could not be "
                         "characterised at all and were not selected: %s"
                         % (len(opaque), "; ".join(sorted(set(opaque))[:4])))
        state["sink"]["expr"] = w["stmt"]
        state["sink"]["operation"] = g["operation"]
        if w.get("summary"):
            notes.append("the write is inside `%s`, which writes `%s` into its argument "
                         "%d (from its own analysis); here that is `%s`%s"
                         % (w["fname"], w["summary"]["bytes_text"], w["summary"]["dest_index"],
                            g.get("bytes_expr"),
                            "; the callee may write less than that (a condition precedes "
                            "the write, or it is a loop), so this is an upper bound"
                            if w["summary"].get("upper_bound_only") else ""))

        # ---- capacity
        wrap = self.capacity_arithmetic(w, g, dest)
        state["sink"]["capacity_arithmetic"] = wrap
        cap_prose = self.capacity_prose(dest, g, wrap)
        state["sink"]["dest_capacity"] = cap_prose
        if dest is None:
            missing.append("sink.dest_capacity")
            reasons.append(R.reason(R.DEST_UNRESOLVED, "sink.dest_capacity"))
            notes.append("the destination expression could not be resolved to an "
                         "object declared or allocated in this function")
        elif dest.get("ambiguous"):
            missing.append("sink.dest_capacity")
            reasons.append(R.reason(R.CAPACITY_AMBIGUOUS, "sink.dest_capacity",
                                    "%d reaching definitions"
                                    % len(dest.get("alternatives", []))))
            notes.append("the destination pointer has %d distinct reaching "
                         "definitions with different capacities (%s); no single "
                         "capacity can be attributed to this write"
                         % (len(dest.get("alternatives", [])),
                            "; ".join(dest.get("alternatives", []))))
            state["sink"]["dest_capacity"] = None
        elif dest["cap"] is None:
            missing.append("sink.dest_capacity")
            reasons.append(R.reason(R.CAPACITY_UNRESOLVED, "sink.dest_capacity",
                                    dest.get("detail")))
            notes.append("the destination object %s has no size visible in this "
                         "function" % (dest.get("detail") or "?"))
        if dest is not None and dest.get("null_also"):
            notes.append("a `= NULL` initialisation of the destination pointer also "
                         "reaches this write on at least one path; if the branch that "
                         "assigns a real object is not taken the write is a NULL "
                         "dereference rather than an overflow")

        # ---- write length
        state["sink"]["write_length_expr"] = self.length_prose(w, g)
        if g["bytes"] is None and not g["bytes_expr"]:
            missing.append("sink.write_length_expr")
            reasons.append(R.reason(R.LENGTH_UNRESOLVED, "sink.write_length_expr"))
            notes.append("the number of bytes written is not expressed by this "
                         "statement")

        # ---- guards
        deps = self.dependency_names(w, g, dest)
        # The write's EXTENT, as names: what a bounds check would have to mention to
        # constrain how far this write reaches. `deps` is wider -- it includes the
        # destination and anything the position depends on -- and a guard that
        # mentions only the destination pointer says nothing about the extent.
        extent_terms = self.extent_terms(g)
        extent_names = self.significant_names(extent_terms)
        # The rendered extent has had reaching definitions substituted into it:
        # `b[n]` with `n = read_u32()` renders its start as `read_u32()`, and a
        # guard on `n` can no longer be connected to it. The SOURCE index and
        # length are what the guard was written against, so they are keys too.
        src_extent = g.get("index_expr") or (g.get("bytes_expr") if w["kind"] == "call" else None)
        if src_extent:
            extent_names |= self.significant_names([src_extent])
        conds = self.dominating_conditions(w["node"])
        own_loop_cond = None
        if w.get("loop"):
            own_loop_cond = w["loop"]["node"].child_by_field_name("condition")
        checks = []
        dropped = 0
        for c in conds:
            # The sink's own loop condition is not a runtime bounds check -- it is the
            # write's trip count, and it is already reported in write_length_expr.
            # Reporting it as a guard is the false-guard failure this rewrite avoids.
            if own_loop_cond is not None and c["node"] is not None \
                    and c["node"].start_byte == own_loop_cond.start_byte \
                    and c["node"].end_byte == own_loop_cond.end_byte:
                continue
            ident = set(re.findall(r"[A-Za-z_]\w*", c["cond"]))
            if not (ident & deps):
                dropped += 1
                continue
            if not self._COMPARISON.search(c["cond"]):
                dropped += 1
                continue
            checks.append({
                "stmt": c["stmt"],
                "kind": ("null_check"
                         if re.search(r"(==|!=)\s*NULL|NULL\s*(==|!=)", c["cond"])
                         else "comparison"),
                "constrains": self.constrains_text(c, deps),
                # Whether this check constrains the EXTENT, or merely mentions
                # something the write depends on. Measured on the real corpus:
                # a write can sit under four dominating checks of which one is
                # the bound, and an unmarked list buries it.
                "constrains_extent": self.mentions_extent(c["cond"], extent_names),
                "holds_as": "true" if c["sense"] else "false (the sink is on the "
                                                      "path where it does not hold)",
                "dominates_sink": True,
                "found_by": c["origin"],
            })
        state["bounds_checks_on_path"] = checks
        # Promoted to the model below. The guard list is prose that only layer 3
        # reads; this is the same fact where `decide()`, the bands and
        # consolidation can reach it.
        self._extent_terms = extent_terms
        self._extent_constrained = (
            None if not extent_names
            else any(c["constrains_extent"] for c in checks))
        # The same question of the CAPACITY. `malloc(n + 1)` then `b[n] = 0` fits
        # in unbounded integers and is out of bounds when `n + 1` wraps to 0; a
        # dominating `if (n > LIMIT) return` is what rules the wrap out. The
        # project stopped exactly here before (`cap_is_computed`: "the product
        # may have wrapped") and never used the guard to close the argument.
        cap_sym = dest["cap"] if dest and not dest.get("ambiguous") else None
        cap_keys = self.significant_names([cap_sym.render()]) if cap_sym is not None else set()
        # Same substitution problem on the capacity side: `malloc(n + 1)` renders
        # as `read_u32() + 1` once `n`'s definition is folded in, and the guard on
        # `n` -- the one a real fix adds -- would bound nothing in it. The
        # allocation's own argument text is kept on the destination for this.
        alloc_src = ((dest.get("object") or {}).get("alloc_expr") or "") if dest else ""
        inner = re.match(r"^\s*[A-Za-z_]\w*\s*\((.*)\)\s*$", alloc_src, re.S)
        if alloc_src and cap_sym is not None:
            cap_keys |= self.significant_names([inner.group(1) if inner else alloc_src])
        self._cap_wrap_prone = self._wrap_prone(cap_sym)
        if self._cap_wrap_prone and self._widened(inner.group(1) if inner else alloc_src):
            # `malloc((size_t)length + 1)` with `length` a 32-bit unsigned: on
            # the 64-bit platform this extractor models, a value below 2^32
            # plus a small constant cannot wrap a 64-bit size. LibVNC's
            # rfbProcessFileTransferReadBuffer fixes are exactly this cast
            # (a 32-bit-only CVE), and both members are in bounds here.
            self._cap_wrap_prone = False
        self._extent_wrap_prone = (self._wrap_prone(g.get("start")) or False) \
            or (self._wrap_prone(g.get("bytes")) or False) if (g.get("start") is not None
                                                             or g.get("bytes") is not None) else None
        keys = set(cap_keys)
        if self._extent_wrap_prone:
            keys |= extent_names
        self._cap_constrained = (
            None if not keys
            else all(self._wrap_ruled_out(k, conds, cap_sym if k in cap_keys else None)
                     for k in keys))
        # The wrap argument is CLOSED when nothing in the comparison can wrap, or
        # when every symbol that could is bounded above on this path. Never
        # across frames: a supplied capacity names another function's variables.
        self._wrap_closed = bool(
            dest is not None and not dest.get("cap_origin") and
            ((not self._cap_wrap_prone and not self._extent_wrap_prone)
             or self._cap_constrained))
        rel = None
        if cap_sym is not None and g.get("start") is not None and g.get("bytes") is not None:
            cmpv = (g["start"] + g["bytes"]).cmp(cap_sym)
            rel = None if cmpv is None else ("escapes" if cmpv > 0 else "fits")
        self._symbolic_relation = rel
        if dropped:
            notes.append("%d condition(s) dominate the sink but mention nothing the "
                         "write depends on; they are not reported as bounds checks"
                         % dropped)
        if not checks:
            notes.append("no comparison that constrains this write dominates the "
                         "sink: the bytes written are determined by the expressions "
                         "above alone")

        # ---- source and flow
        state["source"] = self.find_source(w, g, dest, deps)
        state["flow_path"] = self.flow_path(w, g, dest)

        # ---- relations and bounds that hold without the byte counts
        member_rel = self.member_of_relation(dest, g)
        upper = self.terminator_upper(w, g, dest)
        risk = self.risk_label(w, g)
        runtime_cap = self.cap_is_runtime(dest)
        if runtime_cap and getattr(self, "_wrap_closed", False) \
                and getattr(self, "_symbolic_relation", None):
            notes.append("the destination's size is computed at run time, and the "
                         "comparison still closes: %s, and %s"
                         % ("nothing in it can wrap"
                            if not (self._cap_wrap_prone or self._extent_wrap_prone)
                            else "every value that could wrap is bounded above by a "
                                 "check that dominates the write",
                            "the write %s its allocation" % self._symbolic_relation))
        elif runtime_cap:
            notes.append("the size of the destination allocation is computed at run "
                         "time from %s, which this function does not bound; the "
                         "allocation argument is evaluated in its own operand type and "
                         "may wrap, while the write length need not wrap with it, so "
                         "the capacity and the write length are NOT known to be equal "
                         "even where they render as the same expression: the "
                         "comparison is not decidable in this function"
                         % (", ".join("`%s`" % n for n in
                                      sorted(self.runtime_cap_names(dest)))
                            or "a value computed at run time"))
        if upper is not None:
            notes.append("a terminator store to the same object follows this "
                         "statement, so the written region of the destination extends "
                         "to %s bytes; extraction.model.write_bytes is the extent of "
                         "the sink statement alone and "
                         "extraction.model.write_bytes_upper is the "
                         "terminator-inclusive upper bound"
                         % upper.render())

        # ---- QA
        qa = self.qa(w, g, dest, checks, missing, notes,
                     member_rel=member_rel, runtime_cap=runtime_cap)
        state["extraction"] = qa
        state["extraction"]["model"] = {
            # An ambiguous destination (several reaching definitions with
            # different capacities) has NO capacity here: the state refuses it
            # as `capacity_ambiguous`, and the model must not carry the first
            # candidate's number into `decide()` behind that refusal. It did,
            # and `memcpy(p1 + 4, fp1, l)` after `p1 = fp1` in one branch and
            # `p1 = malloc(l + 5)` in another was REPORTed against `malloc(l)`
            # (7 of 40 false REPORTs on real code).
            "cap_bytes": dest["cap"].to_json()
            if dest and dest["cap"] and not dest.get("ambiguous") else None,
            "start_off": g["start"].to_json() if g["start"] is not None else None,
            # Two facts that point one way. A capacity at least K (an aggregate
            # is at least the sum of its declared members) and a start at most S
            # (an index masked, or checked, against a constant) can prove a
            # write FITS; neither can prove it escapes, and `decide()` uses
            # them for nothing else.
            "cap_at_least": self._cap_at_least(dest) if not (dest and dest.get("ambiguous")) else None,
            "start_off_max": self._start_off_max(w, g),
            "write_bytes": g["bytes"].to_json() if g["bytes"] is not None else None,
            "write_bytes_upper": upper.to_json() if upper is not None else None,
            "dest_object": (dest["object"] or {}).get("name") if dest else None,
            "storage": dest.get("storage") if dest else None,
            "operation": g["operation"],
            # The internal sink-selection rank, exported.  `unprovable` means the
            # capacity and the extent are both expressed but cannot be compared here.
            "risk": risk,
            "capacity_runtime_computed": runtime_cap,
            # Where the capacity came from: absent when this function resolved it
            # itself, and the name of the
            # flow source when it arrived from another frame.
            "capacity_source": dest.get("cap_origin") if dest else None,
            "capacity_match": dest.get("cap_match") if dest else None,
            "capacity_same_function": dest.get("cap_same_function") if dest else None,
            # True only when this state alone settles `start + len` against `cap`:
            # either the arithmetic closes, or the member-of relation proves the
            # write strictly larger than its destination without the byte counts.
            "comparison_decidable": bool(
                (not runtime_cap and risk in ("fits", "escapes"))
                or (runtime_cap and getattr(self, "_wrap_closed", False)
                    and getattr(self, "_symbolic_relation", None) in ("fits", "escapes"))
                or (member_rel and member_rel.get("strict"))),
            "relation": member_rel["relation"] if member_rel else None,
            # Every free variable in the three expressions above whose value set this
            # function does NOT close.  Nothing in this state may claim a closed
            # constant set for a name listed here.
            "unbounded_symbols": self.unbounded_symbols(g, dest),
            # How far this write reaches, as expressions, and whether any check
            # dominating the sink constrains them. None means the extent is not
            # symbolic here -- a constant, or a destination this function cannot
            # resolve at all, which on real code is the common case and is the
            # cross-frame problem layer 1 exists to answer.
            "extent_expressions": list(getattr(self, "_extent_terms", ()) or ()),
            "extent_constrained": getattr(self, "_extent_constrained", None),
            # What the symbolic comparison says in unbounded integers, and whether
            # fixed-width arithmetic could make it lie. `decide()` uses all four:
            # the relation is a proof only when nothing in it can wrap, or when a
            # dominating check bounds the symbol so that nothing does.
            "symbolic_relation": getattr(self, "_symbolic_relation", None),
            # The write is inside another function and its extent came from that
            # function's summary. A guard in the callee can only shrink the
            # write, so `decide()` will not turn an "escapes" from a guarded
            # summary into a proof.
            "callee": g.get("callee"),
            "callee_guarded": g.get("callee_guarded"),
            "cap_wrap_prone": getattr(self, "_cap_wrap_prone", None),
            "extent_wrap_prone": getattr(self, "_extent_wrap_prone", None),
            "cap_constrained": getattr(self, "_cap_constrained", None),
            # the start's symbols known not to be negative: declared unsigned,
            # or floored by a dominating check (`decide()` rests every DROP on
            # a symbolic start on this)
            "unsigned_symbols": sorted(
                k for k in (self.significant_names([g["start"].render()])
                            if g.get("start") is not None else set())
                if self._known_unsigned(k) or self._lower_bounded(k, conds)),
        }
        return state

    # `sizeof(T)` and `sizeof(obj.member)` are compile-time constants whatever the
    # header says, so a capacity built only from them is NOT computed at run time: it is
    # a constant this function cannot evaluate.  A capacity is runtime-computed when,
    # after every sizeof operand is removed, an identifier is still there -- that
    # identifier is a value the program computes, and the allocation argument built from
    # it is evaluated in its own operand type and can wrap.
    @staticmethod
    def _strip_sizeof(key: str) -> str:
        prev = None
        cur = key or ""
        while cur != prev:
            prev = cur
            cur = re.sub(r"sizeof\s*\([^()]*\)", " ", cur)
        return cur

    def cap_is_runtime(self, dest) -> bool:
        if dest is None or dest.get("ambiguous"):
            return False
        cap = dest.get("cap")
        if cap is None or cap.is_const():
            return False
        for k in cap.terms:
            if re.search(r"[A-Za-z_]\w*", self._strip_sizeof(k or "")):
                return True
        return False

    def runtime_cap_names(self, dest) -> List[str]:
        out = []
        cap = dest["cap"] if dest else None
        for k in (cap.terms if cap else {}):
            for nm in re.findall(r"[A-Za-z_]\w*", self._strip_sizeof(k or "")):
                if nm in ("strlen", "wcslen") or nm in out:
                    continue
                if nm in self.objects or nm in self.scalars:
                    out.append(nm)
        return out

    # ---------------------------------------------------------------- FIX 4
    # A runtime-computed capacity is not merely "unknown": the ARITHMETIC that produces
    # it is visible, and writing that down is what turns an undecidable case into an
    # informative one.  `malloc(data * sizeof(int))` with a loop writing `data` elements
    # renders cap_bytes and write_bytes as the SAME string, `4*data`, and two identical
    # strings carry no discriminator at all.  What separates them is the domain each is
    # computed in: the allocation argument is one multiplication evaluated in the type
    # the usual arithmetic conversions pick, and reduced modulo the width of that type;
    # the write extent is produced by iteration and is not that product.
    #
    # Only the CONDITION is stated.  No wrap is claimed (`wrap_occurs` is null), no
    # width is assumed, and `comparison_decidable` stays false.  In particular the
    # oracle's ILP32 reading is NOT adopted: `sizeof` has type `size_t`, whose width
    # this translation unit does not settle, so on LP64 the determinate statement is
    # the signed-to-unsigned conversion, and that is what gets written down.

    _UNSIGNED_T = re.compile(r"\b(unsigned|size_t|uintptr_t|uint\d+_t|u_int\d+_t)\b")
    _SIGNED_T = re.compile(r"\b(signed|int|long|short|ssize_t|ptrdiff_t|intptr_t"
                           r"|int\d+_t)\b")

    @classmethod
    def _signedness(cls, decl_type: Optional[str]) -> Optional[str]:
        """"unsigned" / "signed" / None for a declared type.  `char` is deliberately
        absent from both: its signedness is implementation-defined, and guessing it
        would be exactly the kind of unstated assumption this pass exists to avoid."""
        t = (decl_type or "").strip()
        if not t:
            return None
        if cls._UNSIGNED_T.search(t):
            return "unsigned"
        if cls._SIGNED_T.search(t):
            return "signed"
        return None

    def _idents_outside_sizeof(self, node) -> List[str]:
        """Identifiers that are VALUE operands of `node`.  An identifier inside a
        `sizeof` is an operand of a compile-time constant, not a value the program
        computes, so it is not one of these."""
        out: List[str] = []

        def rec(n):
            if n.type == "sizeof_expression":
                return
            if n.type == "identifier":
                nm = self.txt(n)
                if nm not in out:
                    out.append(nm)
                return
            for c in n.children:
                rec(c)

        rec(node)
        return out

    def capacity_arithmetic(self, w, g, dest) -> Optional[Dict[str, Any]]:
        """The arithmetic behind a runtime-computed capacity, as a CONDITION.

        Emitted only where `capacity_runtime_computed` is already true.  Returns None
        everywhere else, and never changes a verdict: `comparison_decidable` is false
        on this path before and after.
        """
        if not self.cap_is_runtime(dest):
            return None
        obj = (dest or {}).get("object") or {}
        nodes = obj.get("alloc_size_nodes") or []
        if not nodes:
            return None
        arg_txt = " , ".join(one_line(self.txt(n)) for n in nodes) \
            if len(nodes) > 1 else one_line(self.txt(nodes[0]))
        has_sizeof = any(x.type == "sizeof_expression"
                         for n in nodes for x in walk(n))
        operands = []
        for n in nodes:
            for nm in self._idents_outside_sizeof(n):
                if any(o["name"] == nm for o in operands):
                    continue
                dt = (self.objects.get(nm) or {}).get("elem_type")
                operands.append({"name": nm, "declared_type": dt,
                                 "signedness": self._signedness(dt)})

        # the type the whole expression is evaluated in, by the usual arithmetic
        # conversions over the operands this function can actually type
        if has_sizeof:
            ev_type, ev_sign = "size_t", "unsigned"
            why = ("`sizeof` yields `size_t` and an operand of that type takes part, "
                   "so the usual arithmetic conversions apply it to the whole "
                   "expression")
        else:
            uns = [o for o in operands if o["signedness"] == "unsigned"]
            sig = [o for o in operands if o["signedness"] == "signed"]
            if uns:
                ev_type, ev_sign = uns[0]["declared_type"], "unsigned"
                why = ("`%s` is declared `%s`, an unsigned type, so the usual "
                       "arithmetic conversions apply it to the whole expression"
                       % (uns[0]["name"], uns[0]["declared_type"]))
            elif operands and len(sig) == len(operands):
                ev_type, ev_sign = "a signed integer type", "signed"
                why = ("every operand this function can type is signed, so the "
                       "expression is evaluated in a signed type")
            else:
                ev_type, ev_sign = None, None
                why = ("the types of the operands are not all declared in this "
                       "function, so the type the expression is evaluated in is not "
                       "determined here")

        converted = [{"name": o["name"], "declared_type": o["declared_type"]}
                     for o in operands if o["signedness"] == "signed"] \
            if ev_sign == "unsigned" else []
        fname = obj.get("alloc_fn")

        # how the write extent is produced, and whether the same reduction applies to it
        loop = (w or {}).get("loop")
        if loop is not None and g.get("operation") == \
                "element-by-element store through a loop":
            extent_src = ("iteration: the loop runs while `%s` and writes one element "
                          "per iteration" % loop["cond"])
            extent_same = False
        elif g.get("bytes_expr") and one_line(g["bytes_expr"]) == arg_txt:
            extent_src = ("the same expression `%s` that produced the allocation "
                          "argument" % arg_txt)
            extent_same = True
        else:
            extent_src = g.get("bytes_expr")
            extent_same = None

        return {
            "allocation": obj.get("alloc_expr"),
            "allocator": fname,
            "size_argument": arg_txt,
            "evaluated_in": ev_type,
            "signedness": ev_sign,
            "why_this_type": why,
            "width_of_that_type_determined_here": False,
            "reduced_modulo_the_width_of_that_type": ev_sign == "unsigned",
            "signed_overflow_not_defined_by_c": ev_sign == "signed",
            "signed_operands_converted_to_that_type": converted,
            "negative_signed_operand_becomes_a_very_large_value": bool(converted),
            "argument_converted_to": ("size_t, the parameter type of `%s`" % fname)
                                     if fname else None,
            "write_extent_produced_by": extent_src,
            "write_extent_reduced_by_the_same_arithmetic": extent_same,
            # Stated as a condition, never as a conclusion.  Null is the claim that
            # this function does not settle it, which is also why
            # extraction.model.comparison_decidable stays false.
            "wrap_occurs": None,
        }

    def capacity_arithmetic_prose(self, info) -> List[str]:
        """The same facts as `capacity_arithmetic`, in words, built from that dict so
        the two cannot disagree."""
        if not info:
            return []
        bits: List[str] = []
        if info["evaluated_in"]:
            bits.append("the allocation argument `%s` is evaluated in %s, %s: %s; "
                        "this function does not determine the width of that type"
                        % (info["size_argument"],
                           "`%s`" % info["evaluated_in"]
                           if info["evaluated_in"] != "a signed integer type"
                           else info["evaluated_in"],
                           "an unsigned type" if info["signedness"] == "unsigned"
                           else "a signed type" if info["signedness"] == "signed"
                           else "a type this function does not determine",
                           info["why_this_type"]))
        else:
            bits.append("the allocation argument is `%s`, and the type it is evaluated "
                        "in is not determined by this function"
                        % info["size_argument"])
        if info["reduced_modulo_the_width_of_that_type"]:
            bits.append("a product in an unsigned type is computed modulo 2 raised to "
                        "the width of that type, so the value passed to the allocator "
                        "can be smaller than the mathematical product rather than "
                        "equal to it")
        if info["signed_overflow_not_defined_by_c"]:
            bits.append("C does not define the result of a signed product that leaves "
                        "the range of its type, so the value passed to the allocator "
                        "is not determined by the operand values alone")
        if info["signed_operands_converted_to_that_type"]:
            conv = info["signed_operands_converted_to_that_type"]
            bits.append("%s, so %s converted to that unsigned type before the "
                        "multiplication, and a negative value converts to a very "
                        "large one rather than to a negative one"
                        % (" and ".join(
                               "`%s` is declared `%s`, a signed type"
                               % (c["name"], c["declared_type"]) for c in conv),
                           "it is" if len(conv) == 1 else "they are"))
        elif info["argument_converted_to"]:
            bits.append("the result is converted to %s, so a negative value becomes a "
                        "very large one" % info["argument_converted_to"])
        if info["write_extent_reduced_by_the_same_arithmetic"] is False:
            bits.append("the write extent is produced by %s, not by that "
                        "multiplication, so it is not reduced by that arithmetic"
                        % info["write_extent_produced_by"])
        elif info["write_extent_reduced_by_the_same_arithmetic"] is True:
            bits.append("the write extent is produced by %s, so the same reduction "
                        "applies to both sides"
                        % info["write_extent_produced_by"])
        bits.append("whether the two coincide is therefore NOT decided by this "
                    "function, and no wrap is claimed here")
        return bits

    def unbounded_symbols(self, g, dest) -> List[str]:
        out = []
        syms = [g.get("bytes"), g.get("start")]
        if dest and not dest.get("ambiguous"):
            syms.append(dest.get("cap"))
        for sym in syms:
            if sym is None:
                continue
            for k in sym.terms:
                for nm in re.findall(r"[A-Za-z_]\w*", k or ""):
                    if nm in self.opaque_names and nm not in out:
                        out.append(nm)
        return sorted(out)

    #: Words that appear in a rendered condition or an extent expression and are
    #: never a program value. Matching on them would make every guard look
    #: relevant, which is the failure mode this whole marking exists to avoid.
    _NOT_A_VALUE = frozenset((
        "sizeof", "if", "else", "while", "for", "return", "switch", "case",
        "int", "char", "unsigned", "signed", "const", "void", "long", "short",
        "size_t", "ssize_t", "NULL", "of", "the", "body", "never", "falls",
        "through", "and", "or", "not",
    ))

    # ------------------------------------------------------ function summaries
    #
    # The direction every earlier cross-frame attempt got backwards. Layer 1
    # pulled a CAPACITY down into the callee, where it names another frame's
    # variables and can never unify with the write's extent -- and the cross-frame capacity had to
    # qualify those symbols precisely so that they would not. The thing that
    # does compose is the other way up: state the callee's write in terms of its
    # own parameters, and substitute the caller's arguments at the call. Now the
    # extent and the allocation are in ONE frame, in ONE frame's symbols, and
    # everything that already works in a frame -- `decide()`, the wrap argument,
    # guard relevance, scope binding -- applies unchanged, in the caller.
    #
    # The raw material was already there: the 447 writes refused as
    # `destination_unresolved` are refused BECAUSE the destination is a
    # parameter, which is exactly what makes their extent a summary.

    def _param_names(self) -> List[str]:
        """Every parameter in order, pointers included (unlike `_param_types`)."""
        if getattr(self, "_pnames", None) is not None:
            return self._pnames
        out: List[str] = []
        fn = self.root
        if fn is not None and fn.type == "translation_unit":
            fn = next((c for c in fn.children if c.type == "function_definition"), None)
        decl = fn.child_by_field_name("declarator") if fn is not None else None
        while decl is not None and decl.type != "function_declarator":
            decl = decl.child_by_field_name("declarator")
        params = decl.child_by_field_name("parameters") if decl is not None else None
        for prm in (params.children if params is not None else ()):
            if prm.type != "parameter_declaration":
                continue
            d = prm.child_by_field_name("declarator")
            while d is not None and d.type != "identifier":
                d = d.child_by_field_name("declarator")
            if d is not None:
                out.append(self.txt(d))
        self._pnames = out
        return out

    def _bare_param_dest(self, node) -> Optional[int]:
        """The parameter index this destination IS, through casts and parens, or
        None. Offsets (`p + 4`, `&p[k]`) are not summarized in this first cut."""
        t = re.sub(r"\s+", "", self.txt(node))
        for _ in range(4):
            t2 = re.sub(r"^\((?:const\s*)?[A-Za-z_]\w*(?:\*)*\)", "", t)
            if t2.startswith("(") and t2.endswith(")") and self._balanced(t2[1:-1]):
                t2 = t2[1:-1]
            if t2 == t:
                break
            t = t2
        names = self._param_names()
        return names.index(t) if t in names else None

    def _advances_of(self, name):
        """Every reassignment of `name`, as the expression it is advanced by when
        it is of the form `name += X` / `name = name + X`, else None."""
        out = []
        seen = set()
        for dnode, rhs in self.ptr_defs.get(name, []) + [(d, None) for d in self._count_defs(name)]:
            if dnode.id in seen:
                continue                       # `p += X` shows up in both collections
            seen.add(dnode.id)
            text = re.sub(r"\s+", "", one_line(self.txt(dnode)))
            m = re.match(r"^%s\+=(.+?);?$" % re.escape(name), text) or \
                re.match(r"^%s=%s\+(.+?);?$" % (re.escape(name), re.escape(name)), text)
            if m:
                out.append(m.group(1))
            elif text in ("%s++" % name, "++%s" % name):
                out.append("1")
            else:
                out.append(None)
        return out

    def _count_defs(self, name):
        """Assignments to a scalar parameter, found in the body directly, since
        `ptr_defs` tracks pointers and `scalars` tracks initialisers."""
        out = []
        for n in walk(self.body):
            if n.type not in ("assignment_expression", "update_expression"):
                continue
            lhs = n.child_by_field_name("left") if n.type == "assignment_expression" else n.child_by_field_name("argument")
            if lhs is not None and lhs.type == "identifier" and self.txt(lhs) == name:
                out.append(n)
        return out

    def _decrements_of(self, name):
        out = []
        for n in self._count_defs(name):
            text = re.sub(r"\s+", "", one_line(self.txt(n)))
            m = re.match(r"^%s-=(.+?);?$" % re.escape(name), text) or \
                re.match(r"^%s=%s-(.+?);?$" % (re.escape(name), re.escape(name)), text)
            if m:
                out.append(m.group(1))
            elif text in ("%s--" % name, "--%s" % name):
                out.append("1")
            else:
                out.append(None)
        return out

    def _bounded_by(self, expr_node_or_text, bound_name, at_node) -> bool:
        """Is `expr <= bound` established on the path to `at_node`? Equality of
        text counts; so does a dominating comparison saying so; so does `expr`
        being the result of a read-family call whose count argument is `bound`,
        which by contract returns at most that many."""
        text = re.sub(r"\s+", "", expr_node_or_text if isinstance(expr_node_or_text, str)
                      else one_line(self.txt(expr_node_or_text)))
        if text == bound_name:
            return True
        lit = int(text) if re.fullmatch(r"\d+", text) else None
        for c in self.dominating_conditions(at_node):
            for lhs, op, rhs in self._atoms(c["cond"], c["sense"]):
                if lit is not None:
                    # `1 <= n` is what `n > 0`, `n >= 1` and `n-- > 0` say
                    l2 = re.sub(r"(\+\+|--)$", "", lhs or "")
                    r2 = re.sub(r"(\+\+|--)$", "", rhs or "")
                    for me, other, o in ((l2, r2, op), (r2, l2, {"<": ">", "<=": ">=", ">": "<", ">=": "<=", "==": "=="}.get(op, op))):
                        if self._same_operand(me, bound_name) and re.fullmatch(r"\d+", other or ""):
                            k = int(other)
                            if (o == ">" and k >= lit - 1) or (o in (">=", "==") and k >= lit):
                                return True
                if self._same_operand(lhs, text) and op in ("<", "<=", "==") and self._same_operand(rhs, bound_name):
                    return True
                if self._same_operand(rhs, text) and op in (">", ">=", "==") and self._same_operand(lhs, bound_name):
                    return True
        # `n = read(fd, p, len)`: read returns at most len
        for defs in (self.scalars.get(text) or []):
            dt = re.sub(r"\s+", "", one_line(self.txt(defs))) if defs is not None and not isinstance(defs, str) else ""
            m = re.match(r"^(?:read|recv|fread|recvfrom)\((.*)\)$", dt)
            if m and re.split(r",(?![^()]*\))", m.group(1))[-1] == bound_name:
                return True
        for n in walk(self.body):
            if n.type == "assignment_expression":
                lhs = n.child_by_field_name("left"); rhs = n.child_by_field_name("right")
                if lhs is not None and re.sub(r"\s+", "", self.txt(lhs)) == text and rhs is not None:
                    dt = re.sub(r"\s+", "", one_line(self.txt(rhs)))
                    m = re.match(r"^(?:read|recv|fread|recvfrom)\((.*)\)$", dt)
                    if m and re.split(r",(?![^()]*\))", m.group(1))[-1] == bound_name:
                        return True
        return False

    def summaries(self) -> List[Dict[str, Any]]:
        """What this function writes into its parameters, in its own terms.

        Shapes summarized, each as an extent in bytes over the parameters:

        * **a direct write** into a parameter `p`, or at an offset into it
          (`p + k`, `&p[k]`, `p[k] = v`), where `p` is never reassigned: the
          extent is `offset + bytes`, a linear form over parameters and
          constants;
        * **an indexed loop store** `for (i = lo; i < hi; i++) p[i] = v` with
          `i` untouched in the body: at most `(hi - lo) * sizeof(elem)`;
        * **the lockstep loop**: `p` is only ever advanced (`p += X`, `p++`), a
          count parameter `c` is only ever drained by the same `X` (`c -= X`,
          `c--`), and every write into `p` has an extent at most the current
          `c`. Then `p + c` is invariant, every write lies in `[p0, p0 + c0)`,
          and the summary is "at most `c` elements into `p`". This is the
          read-exact wrapper every C network program has
          (`rfbReadExactTimeout`, `ReadFromRFBServer`);
        * **pointer-advance stores** `*p++ = v`: straight-line, at most one
          element per store; inside one `for (i = lo; i < hi; i++)`, at most
          `(hi - lo)` times the advances per iteration.

        A summary is an UPPER bound on what the callee writes unless the write
        is unconditional in the callee: an early `return` before it means a call
        may write nothing. So `upper_bound_only` is set whenever any condition
        dominates the write, for every loop and for every bounded primitive, and
        `decide()` will then accept "fits" and refuse "escapes" from it.
        """
        if getattr(self, "body", None) is None:
            self.extract()                     # the body and declarations are set up there
        out = []
        names = self._param_names()
        self._param_types()
        pptypes = getattr(self, "_pptypes", None) or {}

        def esz_of(pname):
            pt = pptypes.get(pname)
            if not pt:
                return None
            if re.sub(r"\b(const|volatile)\b", "", pt).strip() == "void":
                return Sym.const(1)            # `void *buf; buf += n` counts bytes
            return elem_size_of(pt)

        writes = [w for w in self.candidate_writes()
                  if w.get("kind") != "alloc" and w.get("dest_node") is not None]
        by_param: Dict[int, List[Any]] = {}
        for w in writes:
            pd = self._param_dest(w, esz_of)
            if pd is not None:
                by_param.setdefault(pd[0], []).append((w, pd[1]))
        for idx, ws in by_param.items():
            pname = names[idx]
            esz = esz_of(pname)
            advances = self._advances_of(pname)
            if not advances:
                # ---- direct writes, at an offset or not
                for w, off in ws:
                    try:
                        self._bind_scope(w["node"].start_byte)
                        g = self.geometry(w)
                    except Exception:
                        continue
                    if g.get("dest") is not None:
                        continue
                    nbytes = g.get("bytes")
                    btext = g.get("bytes_expr")
                    upper = bool(g.get("bounded_by")) or str(btext or "").startswith("at most")
                    if w["kind"] == "store" and w.get("lhs") is not None:
                        # The pointee type is on the parameter and nowhere else,
                        # which is why 156 of 171 "extent unknown" candidates on
                        # LibVNC were exactly `*p = v`.
                        if esz is None:
                            continue
                        if w["lhs"].type == "pointer_expression":
                            nbytes, btext = esz, "sizeof(%s)" % pptypes[pname]
                        elif w["lhs"].type == "subscript_expression":
                            loop = w.get("loop")
                            if loop and loop["hi"] is not None and loop["lo"] is not None \
                                    and not self._assigned_in(loop["var"], loop["node"].child_by_field_name("body")):
                                trips = loop["hi"] - loop["lo"]
                                nbytes = trips.mul(esz)
                                off = loop["lo"].mul(esz)
                                btext = "at most (%s) elements of %s" % (trips.render(), esz.render())
                                upper = True
                            else:
                                nbytes, btext = esz, "one element of %s" % esz.render()
                        else:
                            continue
                    if nbytes is None or off is None:
                        continue
                    terms = dict(nbytes.terms)
                    offt = {k: v for k, v in off.terms.items() if v}
                    if any(not self._const_like(k) and k not in names for k in list(terms) + list(offt)):
                        continue
                    conds = self.dominating_conditions(w["node"])
                    # The offset is kept apart from the extent: the caller adds
                    # it to the destination's own offset, so `memcpy(p + k, ...)`
                    # with a negative `k` is a write BEFORE the object there,
                    # not a shorter one.
                    if offt:
                        btext = "%s, at offset %s" % (btext or nbytes.render(), off.render())
                    out.append({"dest_index": idx, "params": list(names),
                                "bytes_terms": terms, "offset_terms": offt,
                                "bytes_text": btext or nbytes.render(),
                                "upper_bound_only": bool(conds) or upper,
                                "shape": "direct", "stmt": w["stmt"]})
                continue
            if any(a is None for a in advances):
                continue                       # reseated somewhere: not the caller's object
            if any(off is None or not (set(off.terms) <= {""} and off.terms.get("", 0) == 0)
                   for _, off in ws):
                continue                       # an advanced pointer written at an offset: not modelled
            xs = set(advances)
            # ---- the lockstep loop
            count = None
            for c in names:
                if c == pname:
                    continue
                decs = self._decrements_of(c)
                if decs and all(d is not None for d in decs) and set(decs) == xs \
                        and len(decs) == len(advances):
                    count = c
                    break
            if count is not None and esz is not None and set(esz.terms) <= {""}:
                ok = True
                for w, _ in ws:
                    try:
                        self._bind_scope(w["node"].start_byte)
                        g = self.geometry(w)
                    except Exception:
                        ok = False
                        break
                    if w["kind"] == "call":
                        ext = g.get("bytes_expr")
                    elif w.get("lhs") is not None and w["lhs"].type == "pointer_expression":
                        ext = "1"              # one element, against a count of elements
                    else:
                        ext = None
                    if ext is None or not self._bounded_by(ext, count, w["node"]):
                        ok = False
                        break
                if ok:
                    for x in xs:
                        # each advance is by an amount at most the current count
                        adv_nodes = [d for d, _ in self.ptr_defs.get(pname, [])] + \
                                    [d for d in self._count_defs(pname)]
                        if not all(self._bounded_by(x, count, d) for d in adv_nodes):
                            ok = False
                if ok:
                    unit = esz.terms.get("", 1)
                    out.append({"dest_index": idx, "params": list(names),
                                "bytes_terms": {count: unit},
                                "bytes_text": count if unit == 1 else "%s * %d" % (count, unit),
                                "upper_bound_only": True, "shape": "lockstep",
                                "stmt": ws[0][0]["stmt"]})
                    continue
            # ---- pointer-advance stores: `*p++ = v`
            if xs != {"1"} or esz is None:
                continue
            if not all(w["kind"] == "store" and w.get("lhs") is not None
                       and w["lhs"].type == "pointer_expression" for w, _ in ws):
                continue
            adv_nodes = list({d.id: d for d, _ in self.ptr_defs.get(pname, [])}.values()) + \
                        [d for d in self._count_defs(pname)]
            adv_nodes = list({d.id: d for d in adv_nodes}.values())
            loops = [self._enclosing_loop(n) for n in adv_nodes + [w["node"] for w, _ in ws]]
            if all(l is None for l in loops):
                # straight-line: at most one element per store
                total = Sym.const(len(ws)).mul(esz)
                out.append({"dest_index": idx, "params": list(names),
                            "bytes_terms": dict(total.terms),
                            "bytes_text": "at most %d elements of %s" % (len(ws), esz.render()),
                            "upper_bound_only": True, "shape": "advance",
                            "stmt": ws[0][0]["stmt"]})
                continue
            fors = [self._for_trip(l) for l in loops]
            if any(f is None for f in fors) or len({f["node"].id for f in fors}) != 1:
                continue
            f = fors[0]
            if self._assigned_in(f["var"], f["node"].child_by_field_name("body")):
                continue
            trips = f["hi"] - f["lo"]
            per_iter = Sym.const(len(adv_nodes)).mul(esz)
            total = trips.mul(per_iter) if per_iter is not None else None
            if total is None:
                continue
            terms = dict(total.terms)
            if any(not self._const_like(k) and k not in names for k in terms):
                continue
            out.append({"dest_index": idx, "params": list(names),
                        "bytes_terms": terms,
                        "bytes_text": "at most (%s) x %d elements of %s" % (
                            trips.render(), len(adv_nodes), esz.render()),
                        "upper_bound_only": True, "shape": "advance",
                        "stmt": ws[0][0]["stmt"]})
        return out

    def _param_dest(self, w, esz_of):
        """`(parameter index, byte offset Sym or None)` when this write's
        destination is a parameter, bare or at an offset: `p`, `p + k`,
        `&p[k]`, `p[k] = v`, `*p = v`, `*p++ = v`. None otherwise."""
        names = self._param_names()
        node = w["dest_node"]
        lhs = w.get("lhs")
        if w["kind"] == "store" and lhs is not None and lhs.type == "subscript_expression":
            base = self._strip(lhs.child_by_field_name("argument"))
            if base is None or base.type != "identifier" or self.txt(base) not in names:
                return None
            pname = self.txt(base)
            esz = esz_of(pname)
            iv = self.eval_expr(lhs.child_by_field_name("index"))
            off = iv.mul(esz) if iv is not None and esz is not None else None
            return names.index(pname), off
        if w["kind"] == "store" and lhs is not None and lhs.type == "pointer_expression":
            inner = self._strip(lhs.child_by_field_name("argument"))
            if inner is not None and inner.type == "update_expression":
                inner = self._strip(inner.child_by_field_name("argument"))
            if inner is not None and inner.type == "identifier" and self.txt(inner) in names:
                return names.index(self.txt(inner)), Sym.const(0)
            return None
        n = self._strip(node)
        if n is None:
            return None
        if n.type == "identifier":
            return (names.index(self.txt(n)), Sym.const(0)) if self.txt(n) in names else None
        if n.type == "binary_expression":
            op = next((c.type for c in n.children if not c.is_named), None)
            l, r = self._strip(n.child_by_field_name("left")), self._strip(n.child_by_field_name("right"))
            if op != "+" or l is None or r is None:
                return None
            for a, b in ((l, r), (r, l)):
                if a.type == "identifier" and self.txt(a) in names:
                    pname = self.txt(a)
                    esz = esz_of(pname)
                    kv = self.eval_expr(b)
                    off = kv.mul(esz) if kv is not None and esz is not None else None
                    return names.index(pname), off
            return None
        if n.type == "pointer_expression" and n.child(0) is not None and n.child(0).type == "&":
            sub = self._strip(n.child_by_field_name("argument"))
            if sub is not None and sub.type == "subscript_expression":
                base = self._strip(sub.child_by_field_name("argument"))
                if base is not None and base.type == "identifier" and self.txt(base) in names:
                    pname = self.txt(base)
                    esz = esz_of(pname)
                    iv = self.eval_expr(sub.child_by_field_name("index"))
                    off = iv.mul(esz) if iv is not None and esz is not None else None
                    return names.index(pname), off
        return None

    def _strip(self, n):
        """`n` without its parentheses and casts."""
        while n is not None and n.type in ("parenthesized_expression", "cast_expression"):
            n = n.child_by_field_name("value") if n.type == "cast_expression" \
                else next((c for c in n.children if c.is_named), None)
        return n

    def _assigned_in(self, var, body) -> bool:
        """Is `var` assigned or updated anywhere under `body`?"""
        if body is None:
            return False
        for n in walk(body):
            if n.type == "assignment_expression":
                l = n.child_by_field_name("left")
                if l is not None and l.type == "identifier" and self.txt(l) == var:
                    return True
            elif n.type == "update_expression":
                a = n.child_by_field_name("argument")
                if a is not None and a.type == "identifier" and self.txt(a) == var:
                    return True
        return False

    @staticmethod
    def _enclosing_loop(node):
        for a in ancestors(node):
            if a.type in ("for_statement", "while_statement", "do_statement"):
                return a
        return None

    def _for_trip(self, loop):
        """`{var, lo, hi, node}` for `for (var = lo; var < hi; var++)` (or `<=`,
        `+= 1`), else None."""
        if loop is None or loop.type != "for_statement":
            return None
        cond = loop.child_by_field_name("condition")
        upd = loop.child_by_field_name("update")
        init = loop.child_by_field_name("initializer")
        if cond is None or upd is None:
            return None
        ctext = one_line(self.txt(cond))
        m = re.match(r"^([A-Za-z_]\w*)\s*(<=|<)\s*(.+)$", ctext)
        if not m:
            return None
        var = m.group(1)
        ut = re.sub(r"\s+", "", one_line(self.txt(upd)))
        if ut not in ("%s++" % var, "++%s" % var, "%s+=1" % var, "%s=%s+1" % (var, var)):
            return None
        hi = self.eval_expr(cond.child_by_field_name("right"))
        if hi is None:
            return None
        if m.group(2) == "<=":
            hi = hi + Sym.const(1)
        lo = None
        if init is not None:
            for c in walk(init):
                if c.type == "assignment_expression":
                    l = c.child_by_field_name("left")
                    if l is not None and self.txt(l) == var:
                        lo = self.eval_expr(c.child_by_field_name("right"))
                elif c.type == "init_declarator":
                    d = c.child_by_field_name("declarator")
                    if d is not None and self.txt(d) == var:
                        lo = self.eval_expr(c.child_by_field_name("value"))
        if lo is None:
            return None
        return {"var": var, "lo": lo, "hi": hi, "node": loop}

    def _instantiate(self, terms, params, args) -> Optional[Sym]:
        """A form over the callee's formals, evaluated with this call's actuals."""
        total = Sym.const(terms.get("", 0))
        for k, v in terms.items():
            if k == "":
                continue
            if k in params:
                i = params.index(k)
                a = self.eval_expr(args[i]) if i < len(args) else None
                if a is None:
                    return None
                total = total + a.scale(v)
            else:
                # A compound key (`sizeof(*s)`, `s->len`) names the CALLEE's
                # formals. Left as it is, it would be read in this frame, where
                # `s` may be a different variable: gpac's `dbuf_free(&s->dbuf)`
                # scored `sizeof(*s)` against `sizeof(s->dbuf)` with `s` the
                # caller's state struct, nine false REPORTs per checkout.
                k2 = self._rebase(k, params, args)
                if k2 is None:
                    return None
                total = total + Sym.mono(k2, v)
        return total

    _LVALUE = r"[A-Za-z_]\w*(?:(?:->|\.)[A-Za-z_]\w*|\[[^\[\]]+\])*"

    def _rebase(self, text, params, args) -> Optional[str]:
        """`text`, a form over the callee's formals, rewritten over this call's
        actuals; None when an actual is not a plain lvalue (or its address), since
        splicing arithmetic into a symbol's name would change its meaning."""
        out = re.sub(r"\s+", "", text or "")
        for i, pnm in enumerate(params):
            if i >= len(args):
                continue
            word = r"(?<![\w.>])%s(?![\w(])" % re.escape(pnm)
            if not re.search(word, out):
                continue
            a = re.sub(r"\s+", "", one_line(self.txt(args[i])))
            if re.fullmatch("&" + self._LVALUE, a):
                x = a[1:]
                for m in re.finditer(word, out):
                    if not (out[m.start() - 1:m.start()] == "*" or out.startswith("->", m.end())):
                        return None                                          # &X as a number
                out = re.sub(r"\*%s|%s->" % (word, word),                    # *p -> X
                             lambda m: x if m.group().startswith("*") else x + ".",
                             out)                                            # p->f -> X.f
            elif re.fullmatch(self._LVALUE, a):
                out = re.sub(word, a, out)
            else:
                return None
        return out

    def _substitute_text(self, text, params, args) -> str:
        got = self._rebase(text, params, args)
        if got is not None:
            return got
        out = text or ""
        for i, pnm in enumerate(params):
            if i < len(args):
                out = re.sub(r"(?<![\w.>])%s(?![\w(])" % re.escape(pnm),
                             one_line(self.txt(args[i])), out)
        return out

    @staticmethod
    def _const_like(key: str) -> bool:
        """A monomial that cannot vary at run time: the constant term, a
        `sizeof(...)`, or an ALL_CAPS name, which in C is a macro constant by a
        convention strong enough to rely on for THIS purpose (deciding whether an
        expression can wrap) and no other."""
        k = key or ""
        return k == "" or k.startswith("sizeof(") or bool(re.fullmatch(r"[A-Z][A-Z0-9_]+", k))

    _WIDE = r"(?:size_t|uint64_t|u64|uintptr_t|unsigned\s+long(?:\s+long)?(?:\s+int)?)"
    _NARROW_UNSIGNED = re.compile(r"^(?:const\s+)?(?:uint8_t|uint16_t|uint32_t|u8|u16|u32|BYTE|WORD|DWORD|"
                                  r"UINT(?:8|16|32)?|unsigned(?:\s+(?:char|short|int))?(?:\s+int)?|"
                                  r"unsigned\s+short\s+int)$")

    def _widened(self, alloc_arg) -> bool:
        """Is this allocation size `(WIDE)x + c`, with `x` declared as an
        unsigned type of at most 32 bits and `c` small? Then, on a 64-bit
        target (`set_target`), the sum cannot wrap. On a 32-bit target it
        can: `malloc` takes a 32-bit `size_t` and the 64-bit sum is truncated."""
        if SIZEOF.get("size_t", 8) < 8:
            return False
        t = one_line(alloc_arg or "")
        m = re.fullmatch(r"\(\s*%s\s*\)\s*([A-Za-z_][\w.>\-]*)\s*\+\s*(\d+)" % self._WIDE, t)
        if not m or int(m.group(2)) >= 1 << 31:
            return False
        name = re.sub(r"\s+", "", m.group(1))
        if "." in name or "->" in name:
            f = self._declared_field(name)
            ty = facts_mod.resolve_type(self.facts, f["type"]) if f and not f["ptr"] and not f["dims"] else None
        else:
            ty = self._declared_type_of(name)
            if ty and self.facts:
                ty = facts_mod.resolve_type(self.facts, ty)
        return bool(ty and self._NARROW_UNSIGNED.match(ty.strip()))

    def _wrap_prone(self, sym) -> Optional[bool]:
        """Can evaluating this size in a fixed-width type produce a small number
        from a large one?

        `n` cannot: whatever `n` is, `malloc(n)` reserves `n` bytes and a write of
        `n` bytes fits. `n + 1` can: at `UINT_MAX` it is 0. `2 * n` can. So a form
        is wrap-prone when it has a symbolic term AND either a non-zero constant
        or a coefficient other than 1. None when there is nothing symbolic at all.
        This is the whole of the CWE-190 -> CWE-787 route, stated as arithmetic.
        """
        if sym is None:
            return None
        symbolic = [k for k in sym.terms if not self._const_like(k)]
        if not symbolic:
            return None
        if sym.terms.get("", 0) != 0:
            return True
        return any(sym.terms[k] != 1 for k in symbolic)

    _NEGATE = {">": "<=", ">=": "<", "<": ">=", "<=": ">", "==": "!=", "!=": "=="}

    @staticmethod
    def _split_top(text, seps):
        """Split on top-level `&&` / `||` only, returning (parts, separators)."""
        parts, ops, depth, cur, i = [], [], 0, "", 0
        while i < len(text):
            two = text[i:i + 2]
            if text[i] == "(":
                depth += 1
            elif text[i] == ")":
                depth -= 1
            if depth == 0 and two in seps:
                parts.append(cur)
                ops.append(two)
                cur, i = "", i + 2
                continue
            cur += text[i]
            i += 1
        parts.append(cur)
        return parts, ops

    def _atoms(self, cond, sense):
        """The comparisons that HOLD on the sink's path, as (lhs, op, rhs).

        `A && B` with the sink under it: A and B hold. `A || B` with the sink on
        the path where it is FALSE (an early exit): !A and !B hold. Mixed, or the
        other two combinations, license nothing about any single atom.
        """
        text = (cond or "").strip()
        parts, ops = self._split_top(text, ("&&", "||"))
        if ops and len(set(ops)) > 1:
            return []
        if ops and ((ops[0] == "&&" and not sense) or (ops[0] == "||" and sense)):
            return []
        out = []
        for part in parts:
            atom = part.strip()
            neg = not sense
            while atom.startswith("!") and not atom.startswith("!="):
                atom, neg = atom[1:].strip(), not neg
            while atom.startswith("(") and atom.endswith(")") and \
                    self._split_top(atom[1:-1], ("&&", "||"))[1] == [] and \
                    self._balanced(atom[1:-1]):
                atom = atom[1:-1].strip()
            op_at, op = None, None
            depth = 0
            i = 0
            while i < len(atom):
                ch = atom[i]
                if ch == "(":
                    depth += 1
                elif ch == ")":
                    depth -= 1
                elif depth == 0:
                    two = atom[i:i + 2]
                    if two in ("<=", ">=", "==", "!="):
                        op_at, op = i, two
                        break
                    if ch in "<>" and two not in ("<<", ">>") and atom[i - 1:i] not in ("-", "<", ">"):
                        op_at, op = i, ch
                        break
                i += 1
            if op is None:
                continue
            oplen = len(op)                    # before negation: `<=` -> `>` is shorter
            if neg:
                op = self._NEGATE[op]
            out.append((atom[:op_at].strip(), op, atom[op_at + oplen:].strip()))
        return out

    @staticmethod
    def _balanced(text):
        d = 0
        for ch in text:
            d += (ch == "(") - (ch == ")")
            if d < 0:
                return False
        return d == 0

    def _same_operand(self, side, key):
        """Is this operand the extent key, seen through casts and parentheses
        on either side? `malloc((uint64_t)msg.sct.length + 1)` under
        `if (msg.sct.length > 1<<20)`: the key carries the cast, the guard
        does not, and they are the same value."""
        return self._bare(side) == self._bare(key)

    def _bare(self, text):
        t = re.sub(r"\s+", "", text or "")
        for _ in range(4):
            t2 = re.sub(r"^\((?:const\s*)?[A-Za-z_]\w*(?:\s*\*)*\)", "", t)
            if t2.startswith("(") and t2.endswith(")") and self._balanced(t2[1:-1]):
                t2 = t2[1:-1]
            if t2 == t:
                break
            t = t2
        return t

    def _constant_side(self, side):
        """A bound is a bound only against something that cannot itself be large:
        a literal, `sizeof(...)`, a macro, or an expression of those. `n < m`
        bounds `n` by nothing this function knows."""
        t = re.sub(r"sizeof\s*\([^()]*\)", "", side or "")
        t = re.sub(r"sizeof\s+[A-Za-z_]\w*", "", t)
        return all(self._const_like(n) for n in re.findall(r"[A-Za-z_]\w*", t))

    _UNSIGNED = re.compile(r"\bunsigned\b|\bsize_t\b|\buint\d*_t\b|\bu(?:8|16|32|64)\b"
                           r"|\bUINT\d*\b|\bDWORD\b|\bWORD\b|\bBYTE\b|\buchar\b|\bushort\b"
                           r"|\bulong\b|\bBool\b|\bbool\b")

    def _param_types(self) -> Dict[str, str]:
        """name -> declared type, for this function's parameters.

        Parameters are not in `self.objects` (that map is declared arrays,
        allocations and local scalars), so without this a `size_t n` parameter
        has no type anywhere the extractor can see, and the wrap argument would
        demand a lower bound on a value that cannot go below zero. Pointer
        parameters are left out: `unsigned char *p` is a pointer, not an
        unsigned number, and must not be taken for one in size arithmetic.
        """
        if getattr(self, "_ptypes", None) is not None:
            return self._ptypes
        self._pptypes = {}
        out: Dict[str, str] = {}
        fn = self.root
        while fn is not None and fn.type != "function_definition":
            fn = next((c for c in fn.children if c.type == "function_definition"), None) \
                if fn.type == "translation_unit" else None
        decl = fn.child_by_field_name("declarator") if fn is not None else None
        while decl is not None and decl.type != "function_declarator":
            decl = decl.child_by_field_name("declarator")
        params = decl.child_by_field_name("parameters") if decl is not None else None
        for prm in (params.children if params is not None else ()):
            if prm.type != "parameter_declaration":
                continue
            ty = prm.child_by_field_name("type")
            d = prm.child_by_field_name("declarator")
            if ty is None or d is None:
                continue
            if d.type == "pointer_declarator":
                # `T *p`: the object p points at is a T. `T **p` is left alone.
                inner = d.child_by_field_name("declarator")
                if inner is not None and inner.type == "identifier":
                    if not hasattr(self, "_pptypes") or self._pptypes is None:
                        self._pptypes = {}
                    self._pptypes[self.txt(inner)] = self.txt(ty)
                continue
            while d is not None and d.type not in ("identifier",):
                d = d.child_by_field_name("declarator")
            if d is None:
                continue
            quals = " ".join(self.txt(c) for c in prm.children
                             if c.type in ("type_qualifier", "storage_class_specifier"))
            out[self.txt(d)] = (quals + " " + self.txt(ty)).strip()
        self._ptypes = out
        return out

    def _known_unsigned(self, key) -> bool:
        """Is this symbol declared with an unsigned type IN THIS FUNCTION?

        A struct field's type lives in a header cull never reads, so `msg.sct.length`
        is unknown here even though it is `uint32_t` in rfbproto.h. Unknown is
        treated as signed, because the alternative is a proof that assumes a
        type. This is what makes an upper bound alone insufficient: `int n = -1`
        passes `n > 1024`, `malloc(n + 1)` is `malloc(0)`, and `b[n]` writes at
        offset -1.
        """
        if "." in key or "->" in key:
            f = self._declared_field(key)
            if f is None or f["ptr"] or f["dims"]:
                return False
            t = facts_mod.resolve_type(self.facts, f["type"]) or ""
            return bool(self._UNSIGNED.search(t))
        o = self.objects.get(key)
        t = (o or {}).get("elem_type") or self._param_types().get(key) or ""
        return bool(self._UNSIGNED.search(t))

    def _lower_bounded(self, key, conds) -> bool:
        """`key >= C`, `key > C`, `key == C`, or the negation of `key < C` on an
        early-exit path, against a constant. For a signed or unknown type this
        is the other half of ruling out a wrap."""
        for c in conds:
            for lhs, op, rhs in self._atoms(c["cond"], c["sense"]):
                if self._same_operand(lhs, key) and op in (">", ">=", "==") \
                        and self._constant_side(rhs):
                    return True
                if self._same_operand(rhs, key) and op in ("<", "<=", "==") \
                        and self._constant_side(lhs):
                    return True
        return False

    def _wrap_ruled_out(self, key, conds, sym=None) -> bool:
        """Bounded above, and below unless the type says it cannot go below 0.

        `sym` is the form being protected. The one bound that is only good
        for a specific form, `key != TYPE_MAX` (see `_upper_bounded`), is
        accepted only when `sym` is exactly `key` or `key + 1`: `MAX - 1`
        keeps `key + 1` from wrapping and keeps nothing else from it."""
        plus_one = sym is not None and sym.terms.get(key) == 1 \
            and 0 <= sym.terms.get("", 0) <= 1 \
            and all(k in ("", key) for k in sym.terms)
        return self._upper_bounded(key, conds, plus_one=plus_one) and \
            (self._known_unsigned(key) or self._lower_bounded(key, conds))

    def _upper_bounded(self, key, conds, plus_one=False) -> bool:
        """Does a dominating condition put an UPPER bound on `key` on the sink's
        path, against a constant?

        The difference between this and `mentions_extent` is the difference
        between evidence and proof. `if (length > 0)` mentions `length` and bounds
        it from BELOW; `for (i = 0; i < data; i++)` mentions `data` and bounds
        `i`. Both were being credited as ruling out a wrap, which decided ten
        CWE680 Juliet cases -- the integer-overflow-to-overflow class this rule
        exists for -- as safe. An upper bound is `key < C`, `key <= C`, `key == C`,
        or the negation of `key > C` / `key >= C` on an early-exit path, with `C`
        constant.
        """
        for c in conds:
            for lhs, op, rhs in self._atoms(c["cond"], c["sense"]):
                if self._same_operand(lhs, key) and op in ("<", "<=", "==") \
                        and self._constant_side(rhs):
                    return True
                if self._same_operand(rhs, key) and op in (">", ">=", "==") \
                        and self._constant_side(lhs):
                    return True
                # `length != SIZE_MAX` (the negation of an `== SIZE_MAX` early
                # exit): an unsigned value that is not its type's maximum is at
                # most that maximum less one, which is what `length + 1` needs.
                if plus_one and op == "!=" and self._known_unsigned(key) and (
                        (self._same_operand(lhs, key) and self._type_max(rhs))
                        or (self._same_operand(rhs, key) and self._type_max(lhs))):
                    return True
        return False

    _TYPE_MAX = re.compile(r"^(?:SIZE_MAX|UINT_MAX|UINT32_MAX|UINT64_MAX|ULONG_MAX|ULLONG_MAX|"
                           r"USHRT_MAX|UINT16_MAX|UCHAR_MAX|UINT8_MAX|0x[fF]{8}(?:[uUlL]*)|"
                           r"0x[fF]{16}(?:[uUlL]*)|0x[fF]{4}(?:[uUlL]*)|\(\s*size_t\s*\)\s*-\s*1)$")

    def _type_max(self, side) -> bool:
        return bool(self._TYPE_MAX.match(re.sub(r"\s+", "", side or "")))

    def extent_terms(self, g) -> List[str]:
        """The write's extent as expressions: where it starts and how far it goes.

        Only the SYMBOLIC ones. A write of 4 bytes at offset 0 has an extent no
        check can constrain and no check should be credited with constraining.
        """
        out = []
        for sym in (g.get("start"), g.get("bytes")):
            if sym is None:
                continue
            text = sym.to_json()
            if isinstance(text, str) and re.search(r"[A-Za-z_]", text):
                out.append(text)
        return out

    _CHAIN = re.compile(r"[A-Za-z_]\w*(?:\s*(?:\.|->)\s*[A-Za-z_]\w*)+")
    _COMPARISON = re.compile(r"<=|>=|==|!=|(?<!-)>|<(?!-)")

    _CAST = re.compile(r"\(\s*(?:const\s+)?(?:unsigned\s+|signed\s+)?"
                       r"(?:u?int\d*_t|size_t|ssize_t|off_t|ptrdiff_t|uintptr_t|int|long|short|char|"
                       r"float|double|void|u\d+|s\d+|BYTE|WORD|DWORD|UINT\d*)(?:\s+(?:int|long))?"
                       r"(?:\s*\*+)?\s*\)")

    def significant_names(self, exprs) -> set:
        """What a check must mention to be about this extent.

        Two kinds of key, and the distinction is the whole reason this works:

        * a **member chain** (`msg.sct.length`, `client->si.nameLength`) is kept
          as its full text, whitespace removed. A check that mentions `client->si`
          is about the struct, not about its `nameLength` field, and crediting it
          is how the vulnerable member of `LibVNC@c2c4b81e6cb3` came out
          "constrained" by `if (!ReadFromRFBServer(client, (char *)&client->si, ..))`
          -- the read that FILLS the field, counted as a bound on it. That one
          false credit made the real guard in the fixed member change nothing.
        * a **bare identifier** (`length`, `n`) is kept as itself, and matched as a
          whole token. Callees (`ToNextMultipleOf(`) and type words are dropped.

        Measured before this tightening: the allocation-overflow rule flipped 0 of
        63 pairs because both members read as constrained.
        """
        keys = set()
        for expr in exprs or ():
            # A cast to a fixed-width or standard type is not a symbol:
            # `(uint64_t)len + 1` names `len`, and crediting `uint64_t` as a
            # value nothing bounds kept the guarded LibVNC allocations
            # unconstrained.
            text = self._CAST.sub(" ", expr or "")
            for chain in self._CHAIN.findall(text):
                keys.add(re.sub(r"\s+", "", chain))
            rest = self._CHAIN.sub(" ", text)
            # `\b` before the lookahead, or the regex backtracks `read_u32(` to
            # `read_u3` and invents a symbol nothing can bound.
            for name in re.findall(r"[A-Za-z_]\w*\b(?!\s*\()", rest):
                if name not in self._NOT_A_VALUE and not self._const_like(name):
                    keys.add(name)
        return keys

    def mentions_extent(self, cond, keys) -> bool:
        """Does this condition constrain any key of the extent?"""
        flat = re.sub(r"\s+", "", cond or "")
        for k in keys:
            if "." in k or "->" in k:
                if k in flat:
                    return True
            elif re.search(r"(?<![\w.>])%s(?![\w])" % re.escape(k), cond or ""):
                return True
        return False

    def constrains_text(self, c, deps) -> str:
        ident = sorted(set(re.findall(r"[A-Za-z_]\w*", c["cond"])) & deps)
        base = "constrains %s, evaluated before the write" % (
            ", ".join("`%s`" % i for i in ident) or "a value the write depends on")
        if not c["sense"]:
            base += "; the sink executes only when this condition is FALSE"
        return base

    # ---------------------------------------------------------------- FIX 5
    # `flow_path` used to be the destination's declaration and the sink, and nothing
    # else.  For `buffer[data] = 1;` that is
    #     ["int buffer[10] = { 0 };", "buffer[data] = 1;"]
    # for the vulnerable member and, character for character, the same list for the
    # member whose index is a constant: the assignment that DETERMINES `data` never
    # appears, so the two flows read alike.  The reaching definitions of the symbols
    # the sink actually uses are now included, in source order, beside the entries that
    # were there before.
    #
    # Two limits are deliberate.  Only symbols that occur in the selected sink's index,
    # length or destination expression are followed, so this is not a dump of the
    # function.  And where a symbol's value set is NOT closed by this function
    # (`opaque_names`), the list of visible definitions is followed by a statement
    # saying so, because a bare list of assignments would otherwise read as the whole
    # set -- the same rule section 1.9 imposes on the prose.

    def _stmt_positions(self) -> Dict[str, int]:
        """one-line statement text -> earliest byte offset, over this body.  Used only
        to put flow_path in source order; it decides nothing."""
        if self._stmt_pos is not None:
            return self._stmt_pos
        pos: Dict[str, int] = {}
        for n in walk(self.body):
            if n.type not in ("declaration", "expression_statement",
                              "assignment_expression", "call_expression"):
                continue
            k = one_line(self.txt(n)).rstrip(";").strip()
            if k and (k not in pos or n.start_byte < pos[k]):
                pos[k] = n.start_byte
        self._stmt_pos = pos
        return pos

    def sink_symbols(self, w, g, dest) -> List[str]:
        """The local symbols the selected sink's index, length or destination
        expression uses.  Names that are not objects of this function are dropped, so
        `sizeof`, `strlen` and the words of a rendered sentence never reach here."""
        names: List[str] = []

        def take(text):
            for nm in re.findall(r"[A-Za-z_]\w*", text or ""):
                if nm in names:
                    continue
                o = self.objects.get(nm)
                if o is None or o["kind"] not in ("scalar", "pointer"):
                    continue
                names.append(nm)

        for sym in (g.get("start"), g.get("bytes")):
            if sym is None:
                continue
            for k in sym.terms:
                take(k)
        take(g.get("index_expr"))
        take(g.get("bytes_expr"))
        if w is not None:
            if w.get("index_node") is not None:
                take(one_line(self.txt(w["index_node"])))
            if w.get("dest_node") is not None:
                take(one_line(self.txt(w["dest_node"])))
            if w.get("lhs") is not None:
                take(one_line(self.txt(w["lhs"])))
        for step in (dest or {}).get("chain", []):
            take(step)
        return names

    def reaching_def_steps(self, w, g, dest) -> List[Tuple[int, str]]:
        """(byte offset, statement) for every definition that reaches a symbol the
        sink uses, plus an explicit statement wherever the value set is not closed."""
        if w is None:
            return []
        out: List[Tuple[int, str]] = []
        lo, hi = self.sink_span(w)
        for nm in self.sink_symbols(w, g, dest)[:6]:
            shown = []
            for dnode, _rhs in self.reaching_defs(nm, w["node"])[:4]:
                st = stmt_of(dnode) or dnode
                if lo <= st.start_byte < hi:
                    continue            # already inside the quoted sink statement
                txt = one_line(self.txt(st))
                shown.append((st.start_byte, txt + ("" if txt.endswith(";") else ";")))
            if not shown:
                continue
            out.extend(shown)
            if nm in self.opaque_names:
                # A bare list of assignments reads as the whole value set.  Where this
                # function does not close that set, the list is followed by a statement
                # saying so -- the same rule section 1.9 imposes on the prose.
                out.append((shown[-1][0] + 1,
                            "/* the value set of `%s` is NOT closed by this function: "
                            "%s */"
                            % (nm, self.opaque_reason.get(
                                nm, "it is mutated in a way this pass cannot follow"))))
        return out

    @staticmethod
    def sink_span(w) -> Tuple[int, int]:
        """The byte range the quoted sink statement already covers."""
        n = (w.get("loop") or {}).get("node") or stmt_of(w["node"]) or w["node"]
        return n.start_byte, n.end_byte

    def flow_path(self, w, g, dest) -> List[str]:
        pos = self._stmt_positions()
        entries: List[Tuple[int, int, str]] = []       # (byte offset, tie, text)

        def add(text, at=None):
            t = one_line(text or "")
            if not t:
                return
            key = t.rstrip(";").strip()
            if any(e[2].rstrip(";").strip() == key for e in entries):
                return
            entries.append((pos.get(key, -1) if at is None else at, len(entries), t))

        if dest is not None:
            obj = dest["object"] or {}
            if obj.get("decl"):
                add(obj["decl"], obj.get("decl_pos"))
            for step in dest.get("chain", []):
                if "=" not in step:
                    continue
                add(step + ("" if step.endswith(";") else ";"))
        if w is not None:
            if w["kind"] == "call" and len(w.get("args", [])) >= 2:
                sname = one_line(self.txt(w["args"][1]))
                o = self.objects.get(sname)
                if o is not None and o.get("decl"):
                    add(o["decl"], o.get("decl_pos"))
            for at, txt in self.reaching_def_steps(w, g, dest):
                add(txt, at)
            add(w["stmt"], w["node"].start_byte)
        if not entries:
            return [self.line(self.body)[:200]]
        entries.sort(key=lambda e: (e[0], e[1]))
        return [e[2] for e in entries]

    # ---------------------------------------------------------------- FIX 3
    # A member of an aggregate cannot be larger than the aggregate that contains it.
    # That is true by the C object model alone, with no header and no byte counts: if
    # the write's destination is `A.m` and the write's extent is `sizeof(A)`, then the
    # write is at least as large as the object it targets, and STRICTLY larger as soon
    # as a second, distinct member of `A` is known to exist.  The exact numbers still
    # need the declaration of `A`; the INEQUALITY does not, so it is emitted as a
    # symbolic relation rather than as a byte count.
    def member_of_relation(self, dest, g) -> Optional[Dict[str, Any]]:
        if dest is None or dest.get("ambiguous") or g.get("bytes") is None:
            return None
        cap = dest.get("cap")
        if cap is None:
            return None
        start = g.get("start")
        if start is None or start.sign() == -1:
            return None                      # an underwrite is a different argument
        mc = re.fullmatch(r"sizeof\(([A-Za-z_]\w*)\s*(\.|->)\s*([A-Za-z_]\w*)"
                          r"(?:\s*(?:\.|->)\s*[A-Za-z_]\w*)*\)", cap.render() or "")
        mw = re.fullmatch(r"sizeof\(\s*\*?\s*([A-Za-z_]\w*)\s*\)",
                          g["bytes"].render() or "")
        if not mc or not mw:
            return None
        agg, sep, member = mc.group(1), mc.group(2), mc.group(3)
        path = cap.render()[len("sizeof("):-1]
        whole = mw.group(1)
        # The write's extent names the WHOLE aggregate when it is written as the
        # aggregate itself (`sizeof(s)` for `s.m`) or as the aggregate's type
        # (`sizeof(*p)`, which this extractor folds to the pointee type, for `p->m`).
        o = self.objects.get(agg) or {}
        pointee = (o.get("elem_type") or "").replace("*", "").strip()
        if whole != agg and not (o.get("kind") == "pointer" and pointee
                                 and whole == pointee):
            return None
        others = set(re.findall(r"\b%s\s*(?:\.|->)\s*(\w+)" % re.escape(agg),
                                self.txt(self.body))) - {member}
        strict = bool(others)
        rel = "write_bytes > cap_bytes" if strict else "write_bytes >= cap_bytes"
        whole_txt = "sizeof(%s)" % whole
        if strict:
            why = ("`%s` is a member of the aggregate `%s`, and `%s` also has the "
                   "distinct member(s) %s, so sizeof(%s) is STRICTLY less than %s: "
                   "this write of %s bytes provably exceeds its destination, whatever "
                   "the declaration of the aggregate turns out to be. The overrun is "
                   "proved without either byte count; its SIZE still needs the "
                   "declaration."
                   % (member, agg, agg,
                      ", ".join("`%s`" % x for x in sorted(others)),
                      path, whole_txt, whole_txt))
        else:
            why = ("`%s` is a member of the aggregate `%s`, so sizeof(%s) <= %s and "
                   "this write is at least as large as its destination; no second "
                   "member of `%s` is referenced in this function, so the inequality "
                   "cannot be shown strict here"
                   % (member, agg, path, whole_txt, agg))
        return {"relation": rel, "strict": strict, "aggregate": agg,
                "member": member, "explanation": why}

    # ---------------------------------------------------------------- FIX 4
    # The statement-local convention (section 4) reports the extent of the SINK
    # STATEMENT.  When the function goes on to store a terminator past that extent, the
    # object's written region is larger than the sink statement alone says.  Reporting
    # only the smaller number errs toward missing an overflow, which is the wrong
    # direction for a scanner, so a terminator-inclusive UPPER bound is emitted beside
    # it.  Both are reported; neither replaces the other.
    _NUL_RHS = re.compile(r"^(L?'\\0'|0|0x0+|'\\x0+')$")

    def terminator_upper(self, w, g, dest) -> Optional[Sym]:
        if dest is None or dest.get("ambiguous") or g.get("bytes") is None \
                or g.get("start") is None:
            return None
        obj = (dest.get("object") or {}).get("name")
        if not obj:
            return None
        unit = self._elem_unit(dest, None) or Sym.const(1)
        after = w["node"].end_byte
        best = None
        for n in walk(self.body):
            if n.type != "assignment_expression" or n.start_byte < after:
                continue
            lhs = n.child_by_field_name("left")
            rhs = n.child_by_field_name("right")
            if lhs is None or rhs is None:
                continue
            if not self._NUL_RHS.match(one_line(self.txt(rhs)).strip()):
                continue
            t = self.resolve_target(lhs, n)
            if t is None or t.get("ambiguous"):
                continue
            if ((t.get("object") or {}).get("name")) != obj:
                continue
            off = t.get("offset")
            end = (off + unit) if off is not None else None
            if end is None:
                continue
            if best is None or (end.cmp(best) or 0) > 0:
                best = end
        if best is None:
            return None
        here = g["start"] + g["bytes"]
        c = best.cmp(here)
        if c is None or c <= 0:
            return None                      # the terminator lands inside the extent
        return best - g["start"]

    def _cap_at_least(self, dest) -> Optional[int]:
        """A lower bound on the destination's capacity from the header, for an
        object whose exact size this function cannot state (a local of an
        aggregate type, an aggregate member): `facts.min_size`."""
        if not dest or not self.facts or dest.get("cap") is None:
            return None
        if set(dest["cap"].terms) <= {""}:
            return None                                  # exact already
        o = dest.get("object") or {}
        t = None
        if o.get("kind") == "scalar":
            t = o.get("elem_type")
        elif o.get("kind") == "member":
            f = self._declared_field(o.get("name") or "")
            if f is not None and not f["ptr"] and not f["dims"] and not f.get("bits"):
                t = f["type"]
        if not t:
            return None
        return facts_mod.min_size(self.facts, t, SIZEOF)

    def _start_off_max(self, w, g) -> Optional[int]:
        """An upper bound on the start offset when it is `c + u * v` for one
        local `v` that is (a) defined once as `E & M` with `M` a non-negative
        constant, so `0 <= v <= M` whatever `E` is, or (b) bounded above by a
        dominating comparison against a constant and below by its type or
        another such comparison. Bytes, or None."""
        start = g.get("start")
        if start is None:
            return None
        keys = [k for k in start.terms if k != ""]
        if len(keys) != 1:
            return None
        v, u, c0 = keys[0], start.terms[keys[0]], start.terms.get("", 0)
        if u <= 0 or c0 < 0 or not re.fullmatch(r"[A-Za-z_]\w*", v):
            return None
        hi = None
        defs = self.scalars.get(v) or []
        if len(defs) == 1 and len(self._count_defs(v)) <= 1:
            text = re.sub(r"\s+", "", one_line(self.txt(defs[0])))
            parts = self._split_bitand(text)
            if len(parts) == 2:
                for side in parts:
                    m = re.fullmatch(r"\(*(0[xX][0-9a-fA-F]+|\d+)[uUlL]*\)*", side)
                    if m:
                        hi = int(m.group(1), 0)
        if hi is None:
            conds = self.dominating_conditions(w["node"])
            hi = self._bound_value(v, conds, upper=True)
            if hi is None:
                return None
            lo = 0 if self._known_unsigned(v) else self._bound_value(v, conds, upper=False)
            if lo is None or lo < 0:
                return None
        return c0 + u * hi

    @staticmethod
    def _split_bitand(text: str) -> List[str]:
        """`text` split on a top-level single `&` (not `&&`); parentheses respected."""
        parts, depth, cur, i = [], 0, "", 0
        while i < len(text):
            c = text[i]
            if c in "([":
                depth += 1
            elif c in ")]":
                depth -= 1
            if c == "&" and depth == 0:
                if text.startswith("&&", i):
                    cur += "&&"
                    i += 2
                    continue
                parts.append(cur)
                cur = ""
                i += 1
                continue
            cur += c
            i += 1
        parts.append(cur)
        return [p.strip("()") if p.startswith("(") and p.endswith(")") else p for p in parts]

    def _bound_value(self, key, conds, upper: bool) -> Optional[int]:
        """The tightest constant a dominating comparison puts on `key` from
        above (`key < C` -> C - 1, `key <= C` -> C) or below, or None."""
        best = None
        for c in conds:
            for lhs, op, rhs in self._atoms(c["cond"], c["sense"]):
                if self._same_operand(lhs, key):
                    side, o = rhs, op
                elif self._same_operand(rhs, key):
                    side, o = lhs, {"<": ">", "<=": ">=", ">": "<", ">=": "<=", "==": "=="}.get(op, op)
                else:
                    continue
                val = facts_mod.eval_const(side, (self.facts or {}).get("consts", {}))
                if val is None:
                    continue
                if upper and o in ("<", "<=", "=="):
                    b = val - 1 if o == "<" else val
                    best = b if best is None else min(best, b)
                if not upper and o in (">", ">=", "=="):
                    b = val + 1 if o == ">" else val
                    best = b if best is None else max(best, b)
        return best

    def _final_reasons(self, w, g, dest, runtime_cap, miss):
        """The refusal list as it leaves the extractor.

        The sites that append while building the state cover what is MISSING. The
        causes below are only knowable once everything is in hand: a capacity can
        be present and still not comparable, a budget can be exhausted after the
        capacity resolved, and an offset can be the one thing that did not close.
        Adding them here rather than at each site keeps one ordering and one place
        where a cause can be added.
        """
        out = list(getattr(self, "reasons", []) or [])
        have = {r.get("code") for r in out}

        def add(code, field=None, detail=None):
            if code not in have:
                have.add(code)
                out.append(R.reason(code, field, detail))

        mismatch = self._supply_mismatch.get(w["node"].id) if w is not None else None
        if mismatch:
            add(R.SUPPLIED_MISMATCH, "sink.dest_capacity",
                "layer 1 resolved `%s`; this write targets `%s`" % mismatch)
        if self.budget_exhausted:
            add(R.BUDGET_EXHAUSTED, None,
                "evaluation stopped after %d steps" % self.EVAL_BUDGET)
        if getattr(self, "designation_failed", False):
            add(R.DESIGNATION_UNMATCHED, "sink.expr",
                "line %s" % (self.designated or {}).get("line"))
        if runtime_cap and not (getattr(self, "_wrap_closed", False)
                                and getattr(self, "_symbolic_relation", None)):
            add(R.CAPACITY_RUNTIME, "extraction.model.cap_bytes")
        if g is not None and g.get("start") is None and dest is not None:
            add(R.OFFSET_UNRESOLVED, "extraction.model.start_off")
        if not out and g is not None:
            # Nothing more specific fired. If the comparison still does not close,
            # THAT is the cause and there is no other; if it does, the state
            # settles and carries no refusal at all.
            #
            # Keyed on whether the state SETTLES, not on whether `missing` is
            # empty. `qa()` adds entries of its own -- "a byte count for
            # sink.dest_capacity or sink.write_length_expr" -- for states where
            # every field is present and symbolic, and a `strcpy` into a struct
            # member is the common real-code shape that lands there: capacity
            # `sizeof(p->name)`, extent `strlen(q) + 1`, both expressed, neither
            # comparable. Gating on `missing` left exactly those refusals with no
            # code at all, which is the one outcome the vocabulary exists to
            # prevent.
            if self.risk_label(w, g) in ("unprovable", "unknown"):
                unbounded = self.unbounded_symbols(g, dest)
                add(R.COMPARISON_UNDECIDABLE, None,
                    ", ".join(unbounded) if unbounded else None)
        return out

    def qa(self, w, g, dest, checks, missing, notes,
           member_rel=None, runtime_cap: bool = False) -> Dict[str, Any]:
        """Decide whether this state can be judged, or must be escalated as raw source.

        `sufficient` is true only when all four hold:
          * a write statement was located (never a declaration or a signature);
          * exactly one object reaches the destination expression;
          * a byte capacity is attributable to THAT object;
          * a write extent is expressed;
        and additionally the capacity and the extent are RELATABLE -- at least one is a
        concrete byte count, or they can be compared symbolically, or they are written
        over a shared basis.  `sizeof(structCharVoid.charFirst)` bytes of capacity
        against `sizeof(structCharVoid)` bytes of write is not relatable without the
        struct declaration, which is not in this function; such a case is escalated
        rather than judged on two opaque symbols.
        """
        miss = list(dict.fromkeys(missing))
        cap = dest["cap"] if dest and not dest.get("ambiguous") else None
        have_sink = bool(w)
        have_dest = dest is not None and not dest.get("ambiguous") \
            and dest.get("object") is not None
        have_cap = cap is not None
        # A description of the write ("unbounded: depends on the formatted arguments")
        # is not an extent.  sprintf/gets have no length argument at all, so their
        # states are escalated rather than judged.
        have_len = g["bytes"] is not None

        numeric_cap = bool(have_cap and cap.is_const())
        numeric_len = g["bytes"] is not None and g["bytes"].is_const()
        comparable = bool(have_cap and g["bytes"] is not None and g["start"] is not None
                          and (g["start"] + g["bytes"]).cmp(cap) is not None)
        shared_basis = False
        if have_cap and g["bytes"] is not None:
            ck = {k for k in cap.terms if k}
            wk = {k for k in g["bytes"].terms if k}
            shared_basis = bool(ck & wk)
        # A member-of proof relates the two symbols without either byte count: see
        # `member_of_relation`.  Only the STRICT form decides a verdict, so only the
        # strict form is allowed to make a state sufficient.
        member_proof = bool(member_rel and member_rel.get("strict"))
        relatable = bool(numeric_cap or numeric_len or comparable or shared_basis
                         or member_proof)

        # Evaluation that stopped early may have left a value unresolved that
        # would have changed which write was selected, so a budget-exhausted state
        # is never sufficient. Everything it DID resolve was resolved properly;
        # what is not trustworthy is the claim that nothing was missed.
        sufficient = bool(not self.budget_exhausted
                          and have_sink and have_dest and have_cap and have_len
                          and relatable)
        if member_rel:
            notes.append(member_rel["explanation"])
        if have_sink and have_dest and have_cap and have_len and not relatable:
            miss.append("a byte count for sink.dest_capacity or sink.write_length_expr")
            notes.append("the destination capacity (%s) and the write length (%s) are "
                         "both symbolic and are not expressed over a common basis, so "
                         "they cannot be compared from this function alone"
                         % (cap.render(),
                            g["bytes"].render() if g["bytes"] is not None else "?"))
        if not sufficient:
            conf = "low"
        elif member_proof:
            # The relation decides the verdict outright; the byte counts would only
            # restate it.  It is not `high`, because the SIZE of the overrun is still
            # unknown without the declaration of the aggregate.
            conf = "medium"
        elif numeric_cap and numeric_len and g["start"] is not None:
            conf = "high"
        elif comparable:
            conf = "high" if numeric_cap else "medium"
        elif numeric_cap or numeric_len:
            conf = "medium"
        else:
            conf = "low"
        # FIX 2.  A capacity computed at run time from a value this function does not
        # bound is not comparable against a length computed from the same value: the
        # allocation argument is evaluated in the operand's type and can wrap, while
        # the write is not obliged to wrap with it.  The two renderings being the same
        # string is a syntactic coincidence, not an equality.  No wrap is CLAIMED here,
        # because none is proved; what is stated is that the comparison is not
        # decidable inside this function.
        if runtime_cap and conf == "high":
            conf = "medium"
        if self.root.has_error and conf == "high":
            conf = "medium"
        return {"sufficient": sufficient, "confidence": conf,
                "missing": list(dict.fromkeys(miss)), "notes": " | ".join(notes),
                "refusal": self._final_reasons(w, g, dest, runtime_cap, miss)}


# ------------------------------------------------------------------- public API


def extract(source: str, cwe: str = "CWE-787",
            is_test_file: bool = False,
            designated: Optional[Dict[str, Any]] = None,
            supplied: Optional[Dict[str, Any]] = None,
            strict_blinding: bool = False,
            summaries: Optional[Dict[str, List[Dict[str, Any]]]] = None,
            facts: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Extract one layer-2 state from one C function.  NEVER raises.

    `designated` and `supplied` are layer 1's contribution: which sink it reached,
    and evidence this function cannot derive (see `FuncExtractor.__init__`). With
    neither, this is the function 707 committed states were measured through and
    its behaviour is unchanged.
    """
    try:
        return FuncExtractor(source, cwe, is_test_file, designated, supplied,
                             strict_blinding, summaries, facts).extract()
    except Exception as exc:                                    # pragma: no cover
        return {
            "suspected_cwe": cwe, "language": "c", "is_test_file": is_test_file,
            "source": {"expr": None, "origin": None},
            "sink": {"expr": None, "operation": None, "dest_capacity": None,
                     "write_length_expr": None, "capacity_arithmetic": None},
            "flow_path": [], "bounds_checks_on_path": [],
            "extraction": {"sufficient": False, "confidence": "low",
                           "missing": ["sink.expr", "sink.dest_capacity",
                                       "sink.write_length_expr"],
                           "refusal": [refusal.reason(
                               refusal.INTERNAL_ERROR, None,
                               "%s: %s" % (type(exc).__name__, exc))],
                           "notes": "internal extractor error, contained: %s: %s"
                                    % (type(exc).__name__, exc)},
        }


def extract_allocations(source: str, cwe: str = "CWE-787",
                        is_test_file: bool = False) -> List[Dict[str, Any]]:
    """Every allocation in one C function, as evidence objects. NEVER raises.

    Separate from `extract()` rather than folded into it, because an allocation
    is an ADDITIONAL finding and not a competing choice of sink: folding it in
    would change which statement a function reports and move every committed
    figure. See `FuncExtractor.allocation_states`.
    """
    try:
        return FuncExtractor(source, cwe, is_test_file).allocation_states()
    except Exception:                                           # pragma: no cover
        return []


def main(argv: List[str]) -> int:
    if len(argv) < 2:
        print("usage: extract_c.py <file.c> [...]", file=sys.stderr)
        return 2
    for p in argv[1:]:
        with open(p) as fh:
            print(json.dumps(extract(fh.read()), indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
