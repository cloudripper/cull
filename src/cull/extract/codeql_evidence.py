"""Layer 2 from the CodeQL database: a write-evidence object in, a CWE-787
state and its numeric model out, and `decide()` on the model.

The evidence is what `src/cull/queries/cpp-cwe787/WriteEvidence.ql` emits for
every write it finds: the destination decomposed into an object and a byte
offset, the object's capacity (a declared array, a scalar written through its
address, the allocation that reaches a pointer, or several of those when the
pointer has several origins), the extent of the write for the sink's kind,
the comparisons that dominate the write, the type of every symbol involved
and the range analysis' bounds on the index, the length and the allocation
size.

This module does what `extract_c.FuncExtractor` did from the function's text,
on structured input, and reuses the two things that never depended on the
text: the linear form `Sym` and the decision procedure `decision.decide()`.
Nothing here reads source text and nothing here parses C.

The one grammar it parses is the renderer's own, from the query's header:
integers, names and member chains (`msg.sct.length`, `p->len`), `a[i]`,
`+ - * / % << >> & | ^` with parentheses, unary minus, `__cast<T>(x)`,
`__strlit(N)`, one-argument calls `f(x)`, `f(...)` for other calls, `*x`, `&x`
and `?` for anything the renderer gave up on. A parsed expression is a `Sym`
whose monomial keys are the rendered text of whatever is not linear
(`strlen(s)`, `(a * b)`, `?`), so the arithmetic treats them as opaque
symbols exactly as it treated tree-sitter's.
"""
from __future__ import annotations

import json
import os
import re
from typing import Any, Dict, List, Optional, Tuple

from . import refusal as R
from . import extract_c as _X
from .decision import decide
from .extract_c import Sym

# CWE-787 sink kinds from `CullSinks.qll::cullSinkKind`, and what each one
# writes. `wide` kinds write wchar_t units (4 bytes on Linux).
WCHAR = 4
_KIND_OPERATION = {
    "bulk": "bulk byte copy", "wbulk": "bulk wide copy",
    "cpy": "NUL-terminated string copy", "wcpy": "NUL-terminated wide string copy",
    "ncpy": "bounded string copy", "wncpy": "bounded wide string copy",
    "cat": "string append", "wcat": "wide string append",
    "ncat": "bounded string append", "wncat": "bounded wide string append",
    "sprintf": "formatted write", "wsprintf": "formatted wide write",
    "snprintf": "bounded formatted write", "wsnprintf": "bounded formatted wide write",
    "checked": "size-checked write", "wchecked": "size-checked wide write",
    "gets": "unbounded line read", "read": "bounded read", "fgets": "bounded line read",
    "bufferwrite": "buffer write", "indexed store": "indexed store",
    "pointer store": "pointer store", "field store": "field store",
    "callee": "buffer handed to a callee with its length",
    "scanf": "scanf string conversion",
    "indexed load": "indexed load", "pointer load": "pointer load",
    "bulk read": "bulk byte read",
    "string read": "string copy source read", "wstring read": "wide string copy source read",
    "nstring read": "bounded string copy source read",
    "wnstring read": "bounded wide string copy source read",
    "compare read": "string comparison of a byte buffer",
    "ncompare read": "bounded string comparison of a byte buffer",
}

#: The reads (CWE-125): the same object, offset and extent, read rather
#: than written. `bulk read` is the source of a memcpy, memmove or memcmp;
#: `compare read`, a byte buffer a string comparison reads to its terminator.
READ_KINDS = ("indexed load", "pointer load", "bulk read", "string read", "wstring read",
              "nstring read", "wnstring read", "compare read", "ncompare read")


def _decide_kind(model, kind):
    """`decide()`, and for a strncmp, the fit its count proves: it reads at
    most the count, so a count the object holds is in bounds. Only a fit: it
    may stop earlier, so a count past the end proves nothing."""
    verdict = decide(model)
    if verdict is None and kind == "ncompare read" and decide(model, use_upper=True) == 0:
        verdict = 0
    return verdict


# ------------------------------------------------------------------ parsing

class _Tok:
    __slots__ = ("kind", "text")

    def __init__(self, kind, text):
        self.kind, self.text = kind, text

    def __repr__(self):
        return "%s:%s" % (self.kind, self.text)


_TOKEN = re.compile(r"""
    (?P<num>0[xX][0-9a-fA-F]+|\d+(?:\.\d+)?(?:[uUlL]*)) |
    (?P<cast>__cast<[^>]*>) |
    (?P<name>[A-Za-z_]\w*) |
    (?P<op><<|>>|->|\.\.\.|[-+*/%&|^().,?\[\]]) |
    (?P<ws>\s+)
""", re.X)


def _tokens(text: str) -> List[_Tok]:
    out, i = [], 0
    while i < len(text):
        m = _TOKEN.match(text, i)
        if not m:
            raise ValueError("cannot tokenize %r at %d" % (text, i))
        i = m.end()
        if m.lastgroup == "ws":
            continue
        out.append(_Tok(m.lastgroup, m.group()))
    return out


class Parsed:
    """A parsed rendered expression: its linear form and what it mentions."""
    __slots__ = ("sym", "casts", "opaque", "names")

    def __init__(self, sym: Optional[Sym]):
        self.sym = sym
        self.casts: List[Tuple[str, str]] = []      # (type, inner text)
        self.opaque: List[str] = []                 # monomials that are not names
        self.names: List[str] = []                  # plain symbols mentioned


class _Parser:
    """Recursive descent over the renderer's grammar. Non-linear results become
    opaque monomials named by their text, never guesses."""

    def __init__(self, text: str):
        self.text = text
        self.toks = _tokens(text)
        self.i = 0
        self.out = Parsed(None)
        self._anon = 0

    def peek(self, k=0) -> Optional[_Tok]:
        j = self.i + k
        return self.toks[j] if j < len(self.toks) else None

    def take(self, kind=None, text=None) -> _Tok:
        t = self.peek()
        if t is None or (kind and t.kind != kind) or (text and t.text != text):
            raise ValueError("expected %s %s at %d in %r" % (kind, text, self.i, self.text))
        self.i += 1
        return t

    def opaque(self, text: str) -> Sym:
        # `?` and multi-argument calls are distinct unknowns per occurrence: two
        # `?` in one expression are not the same value and must not cancel.
        if text in ("?", ) or text.endswith("(...)"):
            self._anon += 1
            text = "%s#%d" % (text, self._anon)
        self.out.opaque.append(text)
        return Sym.mono(text)

    # expr := term (('+'|'-') term)*
    def expr(self) -> Sym:
        v = self.term()
        while self.peek() and self.peek().text in ("+", "-"):
            op = self.take().text
            r = self.term()
            v = v + r if op == "+" else v - r
        return v

    # term := factor (('*'|'/'|'%'|'<<'|'>>'|'&'|'|'|'^') factor)*
    def term(self) -> Sym:
        v = self.factor()
        while self.peek() and self.peek().text in ("*", "/", "%", "<<", ">>", "&", "|", "^"):
            op = self.take().text
            r = self.factor()
            if op == "*":
                p = v.mul(r)
                if p is None:
                    p = self.opaque("(%s * %s)" % (v.render(), r.render()))
                v = p
            elif op == "/" and r.is_const() and r.as_int() and v.is_const():
                v = Sym.const(v.as_int() // r.as_int())
            elif op == "<<" and r.is_const() and v.is_const():
                v = Sym.const(v.as_int() << r.as_int())
            elif op == ">>" and r.is_const() and v.is_const():
                v = Sym.const(v.as_int() >> r.as_int())
            elif op in ("&", "|", "^") and r.is_const() and v.is_const():
                a, b = v.as_int(), r.as_int()
                v = Sym.const(a & b if op == "&" else a | b if op == "|" else a ^ b)
            else:
                v = self.opaque("(%s %s %s)" % (v.render(), op, r.render()))
        return v

    # factor := num | cast '(' expr ')' | '(' expr ')' | '-' factor | '*' factor
    #         | '&' factor | '?' | chain
    def factor(self) -> Sym:
        t = self.peek()
        if t is None:
            raise ValueError("unexpected end in %r" % self.text)
        if t.kind == "num":
            self.take()
            return Sym.const(_int_of(t.text))
        if t.kind == "cast":
            self.take()
            ty = t.text[len("__cast<"):-1]
            self.take("op", "(")
            inner = self.expr()
            self.take("op", ")")
            self.out.casts.append((ty.strip(), inner.render()))
            return inner
        if t.text == "(":
            self.take()
            v = self.expr()
            self.take("op", ")")
            return v
        if t.text == "-":
            self.take()
            return -self.factor()
        if t.text in ("*", "&"):
            # `*p` and `&x` inside an arithmetic expression: opaque
            op = self.take().text
            inner = self.factor()
            return self.opaque(op + inner.render())
        if t.text == "?":
            self.take()
            return self.opaque("?")
        if t.kind == "name":
            return self.chain()
        raise ValueError("unexpected %r in %r" % (t.text, self.text))

    # chain := name (('.'|'->') name | '[' expr ']')* ('(' args ')')?
    def chain(self) -> Sym:
        name = self.take("name").text
        if name == "__strlit":
            self.take("op", "(")
            n = self.take("num").text
            self.take("op", ")")
            return Sym.mono("__strlit(%s)" % n)
        text = name
        while self.peek() and self.peek().text in (".", "->", "["):
            sep = self.take().text
            if sep == "[":
                inner = self.expr()
                self.take("op", "]")
                text += "[" + inner.render() + "]"
            else:
                text += sep + self.take("name").text
        if self.peek() and self.peek().text == "(":
            self.take()
            if self.peek() and self.peek().text == "...":
                self.take()
                self.take("op", ")")
                return self.opaque(text + "(...)")
            inner = self.expr()
            self.take("op", ")")
            call = "%s(%s)" % (text, inner.render())
            # `strlen(x)`-like calls are the nonnegative monomials `decision`
            # already knows; other calls are opaque
            self.out.opaque.append(call)
            return Sym.mono(call)
        self.out.names.append(text)
        return Sym.mono(text)


def _int_of(text: str) -> int:
    t = text.rstrip("uUlL")
    if t.lower().startswith("0x"):
        return int(t, 16)
    if "." in t:
        return int(float(t))
    return int(t)


def parse(text: Optional[str]) -> Parsed:
    """Rendered expression -> Parsed; `sym` is None when it does not parse."""
    if text is None:
        return Parsed(None)
    p = _Parser(text)
    try:
        v = p.expr()
        if p.peek() is not None:
            raise ValueError("trailing tokens")
    except (ValueError, IndexError):
        return Parsed(None)
    p.out.sym = v
    return p.out


# ------------------------------------------------------------ wrap argument

def _type_max(size: Optional[int], unsigned: bool) -> Optional[int]:
    if not size:
        return None
    bits = 8 * size
    return (1 << bits) - 1 if unsigned else (1 << (bits - 1)) - 1


def wrap_prone(sym: Optional[Sym]) -> Optional[bool]:
    """Can evaluating this size in a fixed-width type make a large value small?
    `n` cannot; `n + 1`, `2 * n` and `a * b` can. None when nothing is symbolic.
    (The same rule as `extract_c.FuncExtractor._wrap_prone`.)"""
    if sym is None:
        return None
    symbolic = [k for k in sym.terms if k != ""]
    if not symbolic:
        return None
    if sym.terms.get("", 0) != 0:
        return True
    if any(c != 1 for k, c in sym.terms.items() if k != ""):
        return True
    if any("*" in k or "?" in k for k in symbolic):
        return True                                   # a product, or an unknown
    return False


def bounded_below_type_max(bounds: Optional[Dict[str, Any]]) -> bool:
    """CodeQL's range analysis says the expression's value stays below its
    type's maximum: then computing it did not wrap. The analysis widens a bound
    it cannot keep to the type's range, so a strict inequality is the test."""
    if not bounds or bounds.get("upper") is None:
        return False
    tmax = _type_max(bounds.get("type_size"), bool(bounds.get("unsigned")))
    if tmax is None:
        return False
    try:
        return float(bounds["upper"]) < tmax
    except (TypeError, ValueError):
        return False


def _widened(casts: List[Tuple[str, str]], sym: Sym, symbols: Dict[str, Dict[str, Any]]) -> bool:
    """`malloc((size_t)n + 1)` with `n` narrower than the target's size_t:
    below 2^32 plus a small constant cannot wrap 64 bits. LP64 only."""
    if _X.POINTER_SIZE < 8:                 # `cull scan --target 32`, read at call time
        return False
    keys = [k for k in sym.terms if k != ""]
    if len(keys) != 1 or not (0 <= sym.terms.get("", 0) <= 4096) or sym.terms[keys[0]] != 1:
        return False
    k = keys[0]
    info = symbols.get(k) or {}
    if not info.get("unsigned") or (info.get("size") or 8) >= 8:
        return False
    for ty, inner in casts:
        if inner.replace(" ", "") == k.replace(" ", "") and _WIDE.search(ty):
            return True
    return False


_WIDE = re.compile(r"\b(size_t|uint64_t|u_int64_t|unsigned long|unsigned long long|uintptr_t|"
                   r"__uint64_t|uint64|u64)\b")

_TYPE_MAX = re.compile(r"^(SIZE_MAX|UINT_MAX|UINT32_MAX|UINT64_MAX|ULONG_MAX|0x[fF]{8}|0x[fF]{16}|"
                       r"4294967295|18446744073709551615)$")


def guards_bound(key: str, guards: List[Dict[str, Any]], plus_one: bool = False) -> bool:
    """A dominating comparison bounds `key` from above: `key < C`, `key <= C`
    holding, or `key > C`, `key >= C` failing (and the mirrored forms), with C
    a constant or a `sizeof`. `key != TYPE_MAX` bounds only the `key + 1` form."""
    def same(side: str) -> bool:
        return side is not None and side.replace(" ", "") == key.replace(" ", "")

    def const_side(side: Optional[str]) -> bool:
        if side is None:
            return False
        p = parse(side)
        return p.sym is not None and (p.sym.is_const() or all(
            k == "" or k.startswith("sizeof(") for k in p.sym.terms))

    def type_max(side: Optional[str]) -> bool:
        return bool(side) and bool(_TYPE_MAX.match(side.strip()))

    for g in guards:
        op, holds = g.get("op"), g.get("holds")
        lhs, rhs = g.get("lhs"), g.get("rhs")
        if op is None:
            continue
        # `key != TYPE_MAX` holding, or `key == TYPE_MAX` failing: `key + 1`
        # cannot wrap, and nothing else is bounded by it
        if plus_one and ((same(lhs) and type_max(rhs)) or (same(rhs) and type_max(lhs))):
            if (op == "!=" and holds) or (op == "==" and not holds):
                return True
        if same(lhs) and const_side(rhs):
            if (op in ("<", "<=") and holds) or (op in (">", ">=") and not holds):
                return True
        if same(rhs) and const_side(lhs):
            if (op in (">", ">=") and holds) or (op in ("<", "<=") and not holds):
                return True
    return False


# ------------------------------------------------------------ the record

_BYTE_TYPES = ("char", "unsigned char", "signed char", "void", "uint8_t", "u_char", "u8",
               "int8_t", "__int8_t", "__uint8_t", "unsigned int", "int", "")


def _type_mismatch(c: Dict[str, Any]) -> bool:
    """An allocation of aggregate type A reaching a pointer to aggregate type B."""
    at, bt = (c.get("alloc_type") or "").strip(), (c.get("base_type") or "").strip()
    if not at or not bt or at == bt:
        return False
    if at in _BYTE_TYPES or bt in _BYTE_TYPES:
        return False                           # a byte buffer viewed as anything
    return True


def _dedupe(caps: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Distinct capacities. Two callers each passing a `char buf[64]` are ONE
    capacity of 64 bytes; two allocations with different sizes, or symbolic
    sizes in different frames, are an ambiguity."""
    seen, out = set(), []
    for c in caps:
        if isinstance(c.get("cap_bytes"), int) and not c.get("trailing"):
            key = ("const", c["cap_bytes"], c.get("base_offset") or 0, c.get("member_offset") or 0)
        else:
            key = (c.get("kind"), c.get("decl"), c.get("size_expr"), c.get("trailing"),
                   json.dumps(c.get("binding"), sort_keys=True))
        if key in seen:
            continue
        seen.add(key)
        out.append(c)
    return out


def binding_levels(binding) -> List[List[Dict[str, Any]]]:
    """The query's binding as levels, innermost first: a list of lists, or a
    flat list (one level) from an older evidence file."""
    if not binding:
        return []
    if all(isinstance(x, list) for x in binding):
        return [list(x) for x in binding]
    return [list(binding)]


def rebind(cap: Sym, binding, symbols: Dict[str, Dict[str, Any]]):
    """Express a capacity sized in another frame in the writer's frame.

    `binding` is the query's list of levels, innermost first, each a list of
    `{"from": name in the callee, "to": rendered expression in the caller,
    "symbols": [...]}` for one call the allocation came through
    (`AcquireQuantumMemory` over `AcquireMagickMemory` over `malloc` is two
    levels). Every symbol must be bound at every level; a name a level does
    not cover is that frame's, and reading it as the next frame's would
    compare two different variables that happen to share a name. Returns
    (sym, casts, None) or (None, [], the unbound name)."""
    casts: List[Tuple[str, str]] = []
    cur = cap
    levels = binding_levels(binding)
    if not levels:
        # no call bound anything: every symbol is the other frame's
        for k in cur.terms:
            if k != "":
                return None, [], k
    for level in levels:
        table = {}
        for b in level:
            if b.get("from"):
                table[str(b["from"]).replace(" ", "")] = b
        out = Sym.const(cur.terms.get("", 0))
        for k, coef in cur.terms.items():
            if k == "":
                continue
            b = table.get(k.replace(" ", ""))
            if b is None:
                return None, [], k
            p = parse(b.get("to"))
            if p.sym is None:
                return None, [], k
            out = out + p.sym.scale(coef)
            casts.extend(p.casts)
            for sy in b.get("symbols") or []:
                if sy.get("name"):
                    symbols.setdefault(sy["name"].replace(" ", ""), sy)
        cur = out
    return cur, casts, None


def rename_symbols(sym: Sym, names: List[str], suffix: str) -> Sym:
    """`sym` with every whole-word occurrence of `names` in its monomials
    suffixed, so that it no longer matches the same name elsewhere."""
    pat = re.compile(r"(?<![\w@])(%s)(?![\w@])" % "|".join(re.escape(n) for n in names))
    out: Dict[str, int] = {}
    for k, v in sym.terms.items():
        nk = pat.sub(lambda m: m.group(1) + suffix, k) if k else k
        out[nk] = out.get(nk, 0) + v
    return Sym(out)


def parse_relations(ev: Dict[str, Any], binding=None) -> List[Dict[str, Any]]:
    """The guard relations the query matched by value number, as linear forms:
    `{"lhs": Sym json, "op": "<" | ">=" | "==" | "!=", "rhs": Sym json or None, "k": int}`
    meaning `lhs OP rhs + k` (or `lhs OP k` when rhs is None) holds at the write.
    A relation with `"frame": "caller"` was established at the exit call, over
    the caller's names: it is kept only when the binding maps every name in
    it to a plain name in the writer's frame, and then reads in those."""
    table = {}
    levels = binding_levels(binding)
    for b in (levels[0] if len(levels) == 1 else []):
        to = parse(b.get("to"))
        if b.get("from") and to.sym is not None and len(to.sym.terms) == 1 \
                and "" not in to.sym.terms and list(to.sym.terms.values()) == [1]:
            table[str(b["from"]).replace(" ", "")] = list(to.sym.terms)[0]

    def mapped(text):
        p = parse(text)
        if p.sym is None:
            return None
        out = Sym.const(p.sym.terms.get("", 0))
        for k, coef in p.sym.terms.items():
            if k == "":
                continue
            to = table.get(k.replace(" ", ""))
            if to is None:
                return None
            out = out + Sym.mono(to, coef)
        return out.to_json()

    out = []
    for r in ev.get("relations") or []:
        if r.get("frame") == "caller":
            lhs_j = mapped(r.get("lhs"))
            rhs_j = mapped(r.get("rhs")) if r.get("rhs") is not None else None
            if lhs_j is None or (r.get("rhs") is not None and rhs_j is None) \
                    or r.get("op") not in ("<", ">=", "==", "!=") or not isinstance(r.get("k"), int):
                continue
            out.append({"lhs": lhs_j, "op": r["op"], "rhs": rhs_j, "k": r["k"],
                        "line": r.get("line"), "frame": "caller"})
            continue
        lhs = parse(r.get("lhs"))
        if lhs.sym is None or r.get("op") not in ("<", ">=", "==", "!=") \
                or not isinstance(r.get("k"), int):
            continue
        rhs = None
        if r.get("rhs") is not None:
            rp = parse(r.get("rhs"))
            if rp.sym is None:
                continue
            rhs = rp.sym.to_json()
        out.append({"lhs": lhs.sym.to_json(), "op": r["op"], "rhs": rhs, "k": r["k"],
                    "line": r.get("line")})
    return out


def relations_upper(key: str, relations: List[Dict[str, Any]],
                    type_size: Optional[int]) -> Optional[int]:
    """The least upper bound a relation on the very value of `key` gives:
    `key < k` is `key <= k - 1`; `key == k` is `key <= k`; `key != TYPE_MAX`
    is `key <= TYPE_MAX - 1`. None when nothing bounds it."""
    tmax = (1 << (8 * type_size)) - 1 if type_size else None
    best: Optional[int] = None
    for r in relations:
        if r.get("rhs") is not None or r.get("lhs") != key or not isinstance(r.get("k"), int):
            continue
        op, k = r["op"], r["k"]
        u = None
        if op == "<":
            u = k - 1
        elif op == "==":
            u = k
        elif op == "!=" and tmax is not None and k == tmax:
            u = tmax - 1
        if u is not None and (best is None or u < best):
            best = u
    return best


def size_t_max() -> int:
    """The largest allocation size the target can express."""
    return (1 << (8 * _X.POINTER_SIZE)) - 1


def cap_within_size_t(cap: Sym, uppers: Dict[str, int]) -> bool:
    """Evaluated at every symbol's upper bound (and at 0 for a symbol that
    enters negatively), the capacity form stays within `size_t`: then the
    allocation size was computed without wrapping. `4 * data` with `data` at
    most 1073741825 is 4294967300, past a 32-bit `size_t`; `n + 1` with `n`
    below 100 is not."""
    total = cap.terms.get("", 0)
    for k, coef in cap.terms.items():
        if k == "":
            continue
        if coef > 0:
            if k not in uppers:
                return False
            total += coef * uppers[k]
    return total <= size_t_max()


def _symbol_table(ev: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    table: Dict[str, Dict[str, Any]] = {}
    for group in ("offset_symbols", "capacity_symbols", "length_symbols", "index_symbols"):
        for s in ev.get(group) or []:
            if s.get("name"):
                table.setdefault(s["name"].replace(" ", ""), s)
    return table


def _lookup(table, key):
    return table.get(key.replace(" ", "")) or {}


def build_state(ev: Dict[str, Any], is_test_file: bool = False) -> Dict[str, Any]:
    """The CWE-787 evidence state for one write-evidence object."""
    missing: List[str] = []
    reasons: List[Dict[str, Any]] = []
    notes: List[str] = []
    kind = ev.get("kind") or "?"
    operation = _KIND_OPERATION.get(kind, kind)
    symbols = _symbol_table(ev)

    # ---- destination and capacity
    caps = _dedupe(ev.get("capacities") or [])
    cap_sym: Optional[Sym] = None
    cap_bounds = None
    storage = None
    dest_object = ev.get("base_expr")
    same_function: Optional[bool] = None
    runtime_cap = False
    other_frame = False
    rebound = False
    cap_casts: List[Tuple[str, str]] = []
    unknown_callers = [c for c in caps if c.get("kind") == "unknown-caller"]
    if not caps:
        missing.append("sink.dest_capacity")
        reasons.append(R.reason(R.CAPACITY_UNRESOLVED, "sink.dest_capacity"))
        notes.append("no declaration or allocation reaches the destination object `%s` "
                     "in the database" % dest_object)
    elif unknown_callers:
        # a parameter one caller sizes and another does not: the sized one is
        # not this write's capacity, it is one caller's
        missing.append("sink.dest_capacity")
        other_frame = True
        same_function = False
        reasons.append(R.reason(R.CAPACITY_UNRESOLVED, "sink.dest_capacity",
                                "not every caller in view"))
        notes.append("the destination `%s` is a parameter and %s; what one caller passes "
                     "(%s) is not this write's capacity"
                     % (dest_object, unknown_callers[0].get("decl"),
                        "; ".join(str(c.get("decl")) for c in caps
                                  if c.get("kind") != "unknown-caller") or "nothing sized"))
    elif len(caps) > 1:
        missing.append("sink.dest_capacity")
        reasons.append(R.reason(R.CAPACITY_AMBIGUOUS, "sink.dest_capacity",
                                "%d reaching definitions" % len(caps)))
        notes.append("the destination pointer has %d distinct origins with different "
                     "capacities (%s); no single capacity can be attributed to this write"
                     % (len(caps), "; ".join(str(c.get("decl")) for c in caps)))
    else:
        c = caps[0]
        storage = {"stack": "stack array", "global": "global array", "member": "struct member",
                   "heap": "heap block"}.get(c.get("storage"), c.get("storage"))
        same_function = c.get("same_function")
        if c.get("trailing"):
            missing.append("sink.dest_capacity")
            reasons.append(R.reason(R.CAPACITY_UNRESOLVED, "sink.dest_capacity",
                                    "trailing array member"))
            notes.append("`%s` is the trailing array member of its struct; its capacity is "
                         "whatever the enclosing allocation left after the struct, not the "
                         "declared %s" % (c.get("decl"), c.get("cap_bytes")))
        elif c.get("kind") in ("allocation", "scalar", "declared-array") and _type_mismatch(c):
            # An allocation of one aggregate type reaching a pointer to another
            # (`data->req.p.rtsp` fed through a union of protocol structs, a
            # container cast): the size of what was allocated says nothing
            # about the object this pointer's type describes.
            missing.append("sink.dest_capacity")
            reasons.append(R.reason(R.CAPACITY_UNRESOLVED, "sink.dest_capacity",
                                    "allocation type differs from the pointer's"))
            notes.append("the allocation that reaches `%s` is of `%s`, but the pointer is to "
                         "`%s`; the allocation's size is not this object's capacity"
                         % (dest_object, c.get("alloc_type"), c.get("base_type")))
        elif c.get("kind") in ("declared-array", "scalar"):
            if isinstance(c.get("cap_bytes"), int):
                cap_sym = Sym.const(c["cap_bytes"])
            else:
                missing.append("sink.dest_capacity")
                reasons.append(R.reason(R.CAPACITY_UNRESOLVED, "sink.dest_capacity",
                                        "declared without a size"))
        elif c.get("kind") == "allocation" and c.get("alt_source"):
            # the wrapper the block came through returns another block on some
            # path (a call through a pointer, a pool, a parameter): the size
            # this allocation was made with is not proven to be its capacity
            missing.append("sink.dest_capacity")
            reasons.append(R.reason(R.CAPACITY_UNRESOLVED, "sink.dest_capacity",
                                    "the allocator may return a block it did not size"))
            notes.append("`%s` comes through `%s`, which on some path returns a block that is not "
                         "this allocation (%s); its size is not proven to be the capacity"
                         % (dest_object, c.get("alt_source"), c.get("decl")))
        elif c.get("kind") == "allocation":
            if isinstance(c.get("cap_bytes"), int):
                cap_sym = Sym.const(c["cap_bytes"])
            else:
                p = parse(c.get("size_expr"))
                cap_casts = p.casts
                mult = c.get("size_mult")
                if p.sym is None:
                    missing.append("sink.dest_capacity")
                    reasons.append(R.reason(R.CAPACITY_UNRESOLVED, "sink.dest_capacity",
                                            "allocation size not rendered"))
                elif mult is None:
                    # calloc(n, m) with a non-constant m: a product of symbols
                    missing.append("sink.dest_capacity")
                    reasons.append(R.reason(R.CAPACITY_RUNTIME, "sink.dest_capacity",
                                            "allocation size is a product of two run-time values"))
                else:
                    cap_sym = p.sym.scale(int(mult)) if mult != 1 else p.sym
                    if not cap_sym.is_const() and c.get("same_function") is False:
                        # sized in another frame: its names are that frame's
                        bound, more_casts, unbound = rebind(cap_sym, c.get("binding"), symbols)
                        if bound is None:
                            cap_sym = None
                            other_frame = True
                            missing.append("sink.dest_capacity")
                            reasons.append(R.reason(R.CAPACITY_UNRESOLVED, "sink.dest_capacity",
                                                    "sized in another frame"))
                            notes.append("the allocation `%s` that reaches `%s` is sized in "
                                         "another function, and its `%s` is not expressible in "
                                         "this one: no call binds it to a value here"
                                         % (c.get("decl"), dest_object, unbound))
                        else:
                            notes.append("the allocation's size `%s` is another function's; "
                                         "through the call it came by it is `%s` here"
                                         % (c.get("size_expr"), bound))
                            cap_sym = bound
                            rebound = True
                            cap_casts = cap_casts + more_casts
                    if cap_sym is not None:
                        runtime_cap = not cap_sym.is_const()
                        cap_bounds = c.get("size_bounds")
            dest_object = c.get("decl", "").split(" at ")[0] or dest_object

    # ---- a name that holds one value where the capacity was taken and another
    # at the write is two values: the capacity's copy is renamed so that it
    # cannot cancel against the write's
    renamed_names = [n for n in (ev.get("rebound_names") or []) if isinstance(n, str) and n]
    if cap_sym is not None and renamed_names:
        renamed = rename_symbols(cap_sym, renamed_names, "@capacity")
        if renamed.terms != cap_sym.terms:
            cap_sym = renamed
            runtime_cap = not cap_sym.is_const()
            notes.append("`%s` holds another value at the write than where the capacity was "
                         "taken; the two are compared as different values"
                         % "`, `".join(sorted(renamed_names)))

    # ---- offset
    off = parse(ev.get("offset_expr"))
    start_off = off.sym
    # a member reached through a pointer whose object is the provenance: the
    # member's offset inside that object comes with the capacity
    base_offset = 0
    if len(caps) == 1:
        base_offset = (caps[0].get("base_offset") or 0) + (caps[0].get("member_offset") or 0)
    if start_off is not None and base_offset:
        start_off = start_off + Sym.const(base_offset)
    if start_off is None:
        missing.append("sink.start_offset")
        reasons.append(R.reason(R.OFFSET_UNRESOLVED, "sink.write_length_expr"))
        notes.append("the destination's offset `%s` is not a linear form" % ev.get("offset_expr"))

    # ---- extent
    write_bytes: Optional[Sym] = None
    write_upper: Optional[Sym] = None
    length_bounds = ev.get("length_bounds")
    # the program's own `wchar_t` when the query found one (2 bytes on Windows)
    wchar = ev.get("wchar_bytes") if isinstance(ev.get("wchar_bytes"), int) else WCHAR
    unit = wchar if kind.startswith("w") else 1
    len_p = parse(ev.get("length_expr"))
    if kind == "callee":
        # a contract, not a proof: the callee hands the buffer and this length
        # on (to a sink, a table entry, a descriptor); what it writes is not
        # established, so the comparison ranks and never decides
        write_bytes = len_p.sym
        notes.append("the extent is the length the call hands `%s` with the buffer (%s); "
                     "a contract, not a proof of what is written"
                     % (ev.get("callee"), ev.get("contract")))
    elif kind in ("bulk", "wbulk", "ncpy", "wncpy", "read", "fgets", "bufferwrite", "bulk read"):
        write_bytes = len_p.sym.scale(unit) if (len_p.sym is not None and unit != 1) else len_p.sym
    elif kind in ("snprintf", "wsnprintf"):
        write_bytes = len_p.sym.scale(unit) if (len_p.sym is not None and unit != 1) else len_p.sym
        notes.append("a bounded formatted write: the extent is the bound passed, an upper "
                     "bound on what is written")
    elif kind in ("checked", "wchecked"):
        write_bytes = len_p.sym.scale(unit) if (len_p.sym is not None and unit != 1) else len_p.sym
        notes.append("a size-checked write: it writes at most the destination size passed, "
                     "whatever its count says; the extent is that size")
    elif kind in ("cpy", "wcpy", "cat", "wcat", "ncat", "wncat"):
        src = ev.get("source_expr")
        m = re.fullmatch(r"__strlit\((\d+)\)", src or "")
        if m:
            write_bytes = Sym.const((int(m.group(1)) + 1) * unit)
        elif src:
            fn = "wcslen" if unit != 1 else "strlen"
            write_bytes = Sym.mono("%s(%s)" % (fn, src)).scale(unit) + Sym.const(unit)
            if kind in ("ncat", "wncat") and len_p.sym is not None:
                write_upper = len_p.sym.scale(unit) + Sym.const(unit)
        if kind in ("cat", "wcat", "ncat", "wncat") and start_off is not None:
            # the append begins at the current terminator
            start_off = start_off + Sym.mono("%s(%s)" % ("wcslen" if unit != 1 else "strlen",
                                                           ev.get("dest_expr")))
    elif kind in ("string read", "wstring read", "nstring read", "wnstring read",
                  "compare read", "ncompare read"):
        # the source of a string copy is read up to its terminator, or at most
        # the count: the same extent a string copy writes, read from here. A
        # comparison reads its operand the same way (it stops earlier on a
        # mismatch, which the input decides)
        fn = "wcslen" if unit != 1 else "strlen"
        write_bytes = Sym.mono("%s(%s)" % (fn, ev.get("dest_expr"))).scale(unit) + Sym.const(unit)
        if kind in ("nstring read", "wnstring read", "ncompare read") and len_p.sym is not None:
            write_upper = len_p.sym.scale(unit)
    elif kind == "scanf":
        # `%Ns` / `%N[...]` writes at most N characters and a terminator;
        # without a width the input alone decides how many
        width = ev.get("scan_width")
        if isinstance(width, int) and width > 0:
            write_bytes = Sym.const(width + 1)
        else:
            notes.append("a %s or %[ conversion with no width: the input decides how many "
                         "bytes are written")
    elif kind in ("indexed store", "pointer store", "field store", "indexed load", "pointer load"):
        size = ev.get("store_size")
        if isinstance(size, int) and size > 0:
            write_bytes = Sym.const(size)
        idx = parse(ev.get("index_expr")) if ev.get("index_expr") is not None else None
        if kind in ("indexed store", "indexed load"):
            if idx is None or idx.sym is None:
                start_off = None
                missing.append("sink.start_offset")
                reasons.append(R.reason(R.OFFSET_UNRESOLVED, "sink.write_length_expr",
                                        "index not rendered"))
            elif start_off is not None and isinstance(size, int):
                start_off = start_off + idx.sym.scale(size)
    if write_bytes is None and "sink.write_length_expr" not in [r.get("field") for r in reasons]:
        missing.append("sink.write_length_expr")
        reasons.append(R.reason(R.LENGTH_UNRESOLVED, "sink.write_length_expr",
                                "no bounded extent for a %s" % operation))

    # ---- a write past the member it names but inside its aggregate: memory-sound,
    # and still what CWE-121's intra-object shapes are (a pointer member
    # overwritten by a memcpy into the array before it), so the record says so
    member_overrun = False
    if len(caps) == 1 and isinstance(caps[0].get("member_bytes"), int) \
            and start_off is not None and write_bytes is not None \
            and start_off.is_const() and write_bytes.is_const():
        end = start_off.as_int() + write_bytes.as_int()
        if end > caps[0]["member_bytes"] + base_offset:
            member_overrun = True
            notes.append("the write ends at byte %d, past the %d bytes of the member `%s` it names; "
                         "it stays inside the aggregate, whose later members it overwrites"
                         % (end, caps[0]["member_bytes"], caps[0].get("decl")))

    # ---- one-way bounds from the range analysis: where the write can start,
    # at most and at least (a negative start is an escape before the object,
    # and no DROP may rest on a symbolic start it cannot show is nonnegative)
    start_off_max: Optional[int] = None
    start_off_min: Optional[int] = None
    if kind in ("indexed store", "indexed load") and ev.get("index_bounds") and start_off is not None \
            and not start_off.is_const():
        ib = ev["index_bounds"]
        size = ev.get("store_size")
        base_const = parse(ev.get("offset_expr")).sym
        try:
            lo, hi = float(ib.get("lower")), float(ib.get("upper"))
            if base_const is not None and base_const.is_const() and isinstance(size, int):
                if lo > -1e18:
                    start_off_min = int(lo) * size + base_const.as_int() + base_offset
                if bounded_below_type_max(ib) and start_off_min is not None and start_off_min >= 0:
                    start_off_max = int(hi) * size + base_const.as_int() + base_offset
        except (TypeError, ValueError):
            pass

    # ---- the wrap argument, on the capacity and on the extent
    cap_wrap = wrap_prone(cap_sym) if runtime_cap else None
    cap_constrained: Optional[bool] = None
    guards = ev.get("guards") or []
    relations = parse_relations(ev, caps[0].get("binding") if len(caps) == 1 else None)
    if cap_wrap:
        keys = [k for k in cap_sym.terms if k != ""]
        plus_one = (len(keys) == 1 and cap_sym.terms[keys[0]] == 1
                    and 0 <= cap_sym.terms.get("", 0) <= 1)
        mult = caps[0].get("size_mult") if len(caps) == 1 else None
        if bounded_below_type_max(cap_bounds) and isinstance(mult, int) \
                and float(cap_bounds["upper"]) * mult <= size_t_max():
            # the size expression itself did not wrap (its range stays below
            # its type's maximum), and times the element size it fits size_t
            cap_constrained = True
        elif bounded_below_type_max(cap_bounds) and mult is None:
            cap_constrained = True
        elif _widened(cap_casts, cap_sym, symbols):
            cap_wrap = False
        elif "relations" in ev:
            # the query matched these guards to the allocation's values by
            # value number: a guard on a later `n` is not one of them. Every
            # symbol needs an upper bound, and the whole form at those bounds
            # must fit size_t: `n < 100` closes `n + 1`, not `4 * n` with `n`
            # below 2^30 on ILP32
            uppers = {}
            for k in keys:
                u = relations_upper(k, relations, _lookup(symbols, k).get("size"))
                if u is not None and _lookup(symbols, k).get("unsigned"):
                    uppers[k] = u
            cap_constrained = bool(keys) and all(k in uppers for k in keys) \
                and cap_within_size_t(cap_sym, uppers)
        else:
            cap_constrained = bool(keys) and all(
                guards_bound(k, guards, plus_one) and _lookup(symbols, k).get("unsigned")
                for k in keys)
    extent_wrap = wrap_prone(write_bytes) if write_bytes is not None else None
    if extent_wrap and bounded_below_type_max(length_bounds):
        extent_wrap = False

    # ---- the model, exactly what decide() reads
    model = {
        "cap_bytes": cap_sym.to_json() if cap_sym is not None else None,
        "start_off": start_off.to_json() if start_off is not None else None,
        "cap_at_least": None,
        "start_off_max": start_off_max,
        "start_off_min": start_off_min,
        "write_bytes": write_bytes.to_json() if write_bytes is not None else None,
        "write_bytes_upper": write_upper.to_json() if write_upper is not None else None,
        "dest_object": dest_object,
        "storage": storage,
        "operation": operation,
        "risk": None,
        "capacity_runtime_computed": runtime_cap,
        "capacity_source": None if same_function in (None, True) else "codeql",
        "capacity_match": None,
        "capacity_same_function": same_function,
        "capacity_other_frame": other_frame,
        "capacity_rebound": rebound,
        "member_overrun": member_overrun,
        "comparison_decidable": None,
        "relation": None,
        "unbounded_symbols": [],
        "extent_expressions": [ev.get("length_expr")] if ev.get("length_expr") else [],
        "extent_constrained": None,
        "symbolic_relation": None,
        "relations": relations,
        "unsigned_symbols": sorted(k for k, v in symbols.items() if v.get("unsigned")),
        "callee": None,
        "callee_guarded": False,
        "cap_wrap_prone": cap_wrap,
        "extent_wrap_prone": extent_wrap,
        "cap_constrained": cap_constrained,
        "base_kind": ev.get("base_kind"),
        "deciding_operands": deciding_operands(ev),
        "access": "read" if kind in READ_KINDS else "write",
        "layer2": "codeql",
    }
    # a fixed-size member array among the capacities: whatever allocated the
    # object around it, the member itself holds this many bytes, and an index
    # nothing bounds against it is the unbounded-extent question (ranking only)
    member_arrays = [c.get("member_bytes") for c in caps
                     if c.get("kind") == "declared-array" and c.get("storage") == "member"
                     and isinstance(c.get("member_bytes"), int)]
    if member_arrays and kind in ("indexed store", "indexed load", "bulk read", "bulk", "wbulk", "ncpy", "wncpy", "cpy", "wcpy",
                                  "cat", "wcat", "ncat", "wncat", "sprintf", "scanf", "callee"):
        model["member_array_bytes"] = min(member_arrays)
    if kind == "compare read":
        # a ranking fact, not a proof: a byte buffer has a length of its own
        # and nothing in it says a NUL ends it, so the comparison may read on;
        # the value names the buffer. Not `ncompare read`: the count stops it,
        # and the count against the capacity is the arithmetic's question, as
        # for a memcmp
        model["unterminated_bytes"] = ev.get("dest_expr") or "?"
    if kind == "gets" or (kind == "scanf" and write_bytes is None):
        # a ranking fact, not a proof: no bound exists, so the input sizes the write
        model["extent_by_input"] = True
    verdict = _decide_kind(model, kind)
    if verdict == 0 and decide(model) is None:
        notes.append("the comparison reads at most %s bytes, and the object holds them"
                     % model.get("write_bytes_upper"))
    if kind == "callee":
        # the comparison is made and kept as a ranking fact; the verdict is not
        model["extent_by_contract"] = ev.get("contract") or ev.get("callee") or True
        model["contract_exceeds"] = verdict == 1
        model["contract_fits"] = verdict == 0
        if verdict == 1:
            notes.append("the length handed on exceeds the destination's capacity: if the "
                         "callee writes what the contract says, this overruns")
        reasons.append(R.reason(R.EXTENT_BY_CONTRACT, "sink.write_length_expr",
                                str(ev.get("contract") or ev.get("callee"))))
        verdict = None
    model["comparison_decidable"] = verdict is not None
    model["risk"] = "escapes" if verdict == 1 else "fits" if verdict == 0 else \
        ("unprovable" if not missing else "unknown")
    if verdict is None and not missing and not model.get("contract_exceeds") \
            and not model.get("contract_fits"):
        reasons.append(R.reason(R.COMPARISON_UNDECIDABLE, "extraction.model",
                                "capacity and extent are expressed but do not compare"))
    if cap_wrap and not cap_constrained and verdict is None:
        notes.append("the allocation size `%s` can wrap in its type and no dominating "
                     "check or range bound rules that out" % (cap_sym.render() if cap_sym else "?"))

    sufficient = not missing
    state = {
        "suspected_cwe": "CWE-125" if kind in READ_KINDS else "CWE-787",
        "language": "c",
        "is_test_file": bool(is_test_file),
        "function_name": ev.get("function"),
        "source": {"expr": ev.get("source_expr") or ev.get("length_expr") or "",
                   "origin": "unknown"},
        "sink": {
            "expr": ev.get("sink_text") or "",
            "operation": operation,
            "dest_capacity": _cap_prose(cap_sym, storage, dest_object) if cap_sym is not None else None,
            "write_length_expr": _extent_prose(write_bytes, start_off),
            "capacity_arithmetic": None,
        },
        "flow_path": [],
        "bounds_checks_on_path": [
            {"stmt": _guard_text(g), "kind": "comparison" if g.get("op") else "condition",
             "constrains": g.get("lhs") or g.get("expr"), "holds_as": bool(g.get("holds")),
             "dominates_sink": True, "found_by": "codeql"} for g in guards],
        "extraction": {
            "sufficient": sufficient,
            "confidence": 0.9 if sufficient else 0.0,
            "missing": missing,
            "refusal": reasons,
            "notes": notes,
            "model": model,
        },
    }
    return state


# The values that decide whether a write stays in its object, by role: the
# same operands `decidingOperand` in CullWrites.qll asks the reach queries
# about, as far as the evidence object renders them.
_OPERAND_FIELDS = (("index", "index_expr"), ("length", "length_expr"),
                   ("source", "source_expr"), ("offset", "offset_expr"))


def deciding_operands(ev: Dict[str, Any]) -> List[Dict[str, str]]:
    out = []
    for role, key in _OPERAND_FIELDS:
        text = ev.get(key)
        if text is None or text == "":
            continue
        # a constant or a string literal is fixed by the code: no value
        # anyone chooses decides it
        sym = parse(text).sym
        if sym is not None and sym.is_const():
            continue
        if role == "source" and re.fullmatch(r"__strlit\(\d+\)", str(text)):
            continue
        out.append({"role": role, "expr": str(text)})
    return out


def _cap_prose(cap: Sym, storage, obj) -> str:
    return "%s `%s`, %s bytes" % (storage or "object", obj, cap.render())


def _extent_prose(wb: Optional[Sym], off: Optional[Sym]) -> Optional[str]:
    if wb is None:
        return None
    if off is None or (off.is_const() and off.as_int() == 0):
        return "%s bytes from the start of the destination object" % wb.render()
    return "%s bytes starting at offset %s of the destination object" % (wb.render(), off.render())


def _guard_text(g: Dict[str, Any]) -> str:
    if g.get("op"):
        return "%s %s %s" % (g.get("lhs"), g.get("op"), g.get("rhs"))
    return str(g.get("expr"))


# ------------------------------------------------------------ SARIF reading

def evidence_from_sarif(sarif: Dict[str, Any], unescape) -> List[Dict[str, Any]]:
    """Every write-evidence object in a SARIF log produced by cull's pack. A
    result can carry several objects (one per line) when the query emitted more
    than one row for a write; they are all returned and de-duplicated by
    (path, line, col, sink_text)."""
    import json
    objs = []
    for run in sarif.get("runs") or []:
        for res in run.get("results") or []:
            if not str(res.get("ruleId", "")).endswith("/write-evidence"):
                continue
            text = unescape((res.get("message") or {}).get("text") or "")
            for part in text.split("\n"):
                part = part.strip()
                if not part:
                    continue
                try:
                    objs.append(json.loads(part))
                except ValueError:
                    continue
    return canonical(objs, lambda o: (o.get("path"), o.get("line"), o.get("col"),
                                      o.get("sink_text")))


def _int_or_zero(v) -> int:
    return v if isinstance(v, int) and not isinstance(v, bool) else 0


def canonical(objs: List[Dict[str, Any]], key) -> List[Dict[str, Any]]:
    """Evidence objects in one order whatever order CodeQL emitted them in,
    one per `key`. The order of results in a SARIF log depends on the
    evaluator's threads; sorting by the object's own canonical text makes the
    survivor of a duplicate, and every order downstream, a function of the
    database alone."""
    import json
    seen, out = set(), []
    keyed = [((str(o.get("path") or ""), _int_or_zero(o.get("line")), _int_or_zero(o.get("col")),
               json.dumps(o, sort_keys=True)), o) for o in objs if isinstance(o, dict)]
    keyed.sort(key=lambda t: t[0])
    for _order, obj in keyed:
        k = key(obj)
        if k in seen:
            continue
        seen.add(k)
        out.append(obj)
    return out


# ---------------------------------------------------------------- records

_TEST_PARTS = ("test", "tests", "testing", "fuzz", "fuzzing", "testapps", "examples")


def is_test_path(path: str) -> bool:
    parts = (path or "").replace("\\", "/").lower().split("/")
    return any(p in _TEST_PARTS for p in parts[:-1]) or parts[-1].startswith("test")


def function_source(root, path, first, last) -> Optional[str]:
    """The enclosing function's text, by the line range the database gave:
    read, never parsed. None when the file or the range is not there."""
    if not root or not path or not first or not last or last < first:
        return None
    try:
        with open(os.path.join(root, path), "r", encoding="utf-8", errors="replace") as fh:
            lines = fh.readlines()
    except OSError:
        return None
    if last > len(lines):
        return None
    return "".join(lines[first - 1:last])


def record_from_evidence(ev: Dict[str, Any], reachability: Optional[str] = None,
                         cwe: str = "CWE-787", root: Optional[str] = None) -> Dict[str, Any]:
    """One scan record, in the shape `adapter.analyze_unit` produces, from one
    write-evidence object. No function text is parsed: the enclosing function's
    name and lines come from the database, and its source is read by line
    range from the checkout when `root` is given, for the case file."""
    from .adapter import DROP, REPORT, ROUTE_ARITH, ROUTE_JEV, why
    from .schema import schema_for

    test = is_test_path(ev.get("path") or "")
    state = build_state(ev, is_test_file=test)
    schema = schema_for(cwe)
    schema_errors = list(schema.validate(state)) if schema else []
    if schema_errors:
        state["extraction"].setdefault("refusal", []).append(
            R.reason(R.SCHEMA_INVALID, schema_errors[0]))
        state["extraction"]["sufficient"] = False
    model = state["extraction"]["model"]
    verdict = _decide_kind(model, ev.get("kind")) if not schema_errors else None
    rec = {
        "path": ev.get("path"),
        "function": ev.get("function"),
        "function_line": ev.get("function_line"),
        "function_end_line": ev.get("function_end_line"),
        "line": ev.get("line"),
        "col": ev.get("col"),
        "sink_expr": ev.get("sink_text"),
        "operation": model.get("operation"),
        "mechanism": model.get("operation"),
        "position_match": "exact",
        "is_test_file": test,
        "parse_error": False,
        "arith_verdict": verdict,
        "route": ROUTE_ARITH if verdict is not None else ROUTE_JEV,
        "probability": None,
        "verdict": REPORT if verdict == 1 else DROP if verdict == 0 else None,
        "why": None,
        "state": state,
        "function_source": function_source(root, ev.get("path"), ev.get("function_line"),
                                           ev.get("function_end_line")),
        "capacity_source": model.get("capacity_source"),
        "refusal": R.codes_of(state),
        "schema_valid": not schema_errors,
        "schema_errors": schema_errors,
        "other_candidates": [],
        "candidate_ids": [],
        "layer2": "codeql",
        "flow": {"source": "codeql", "provenance": None,
                 "candidates": [{"line": ev.get("line"), "column": ev.get("col"),
                                 "reachability": reachability}] if reachability else []},
    }
    rec["why"] = why(rec)
    return rec


#: Flow paths kept per write: the shortest, input before entry point.
MAX_FLOW_STEPS = 4


def pick_flow_steps(paths: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """At most MAX_FLOW_STEPS paths, in one order whatever order they came in:
    `input` before `entry-point`, shorter first, then by their text."""
    import json
    order = {"input": 0, "entry-point": 1}
    uniq = {json.dumps(p, sort_keys=True): p for p in paths}
    ranked = sorted(uniq.items(), key=lambda kv: (order.get(kv[1].get("reachability"), 9),
                                                  len(kv[1].get("steps") or []), kv[0]))
    return [p for _k, p in ranked[:MAX_FLOW_STEPS]]


def records_from_evidence(objs: List[Dict[str, Any]],
                          reachability: Optional[Dict[Tuple[str, int], str]] = None,
                          cwe: str = "CWE-787", root: Optional[str] = None,
                          flow_steps: Optional[Dict[Tuple[str, int], List[Dict[str, Any]]]] = None
                          ) -> List[Dict[str, Any]]:
    reachability = reachability or {}
    flow_steps = flow_steps or {}
    out = []
    for ev in objs:
        key = (ev.get("path"), ev.get("line"))
        rec = record_from_evidence(ev, reachability.get(key), cwe, root)
        rec["flow_steps"] = pick_flow_steps(flow_steps.get(key) or [])
        out.append(rec)
    return out


# ------------------------------------------------------- harness reachability

#: Edges that are calls. `address` and `table` edges (a function that hands
#: another's address to whoever calls it later) are not: the harness walk
#: keeps to calls, and diff proximity takes them all.
CALL_EDGES = ("direct", "pointer", "virtual")
ALL_EDGES = CALL_EDGES + ("address", "table")


def call_edges_from_sarif(sarif: Dict[str, Any], unescape,
                          kinds=CALL_EDGES) -> List[Tuple[str, str]]:
    """Every (caller, callee) edge of the given kinds cull's CallGraph query
    emitted (an edge with no kind is a direct call)."""
    import json
    out = set()
    for run in sarif.get("runs") or []:
        for res in run.get("results") or []:
            if not str(res.get("ruleId", "")).endswith("/call-edge"):
                continue
            text = unescape((res.get("message") or {}).get("text") or "")
            for part in text.split("\n"):
                part = part.strip()
                if not part:
                    continue
                try:
                    obj = json.loads(part)
                except ValueError:
                    continue
                if obj.get("caller") and obj.get("callee") and \
                        (obj.get("how") or "direct") in kinds:
                    out.add((obj["caller"], obj["callee"]))
    return sorted(out)


def reachable_functions(edges: List[Tuple[str, str]], entries: List[str]) -> set:
    """The functions a walk from `entries` over the static call graph reaches,
    entries included. The walk follows the edges it is given: by default
    CALL_EDGES, so direct, resolved function-pointer and virtual calls, and
    never an address that is only taken. A pointer call CodeQL cannot resolve
    is no edge, so the set can miss what a harness reaches."""
    succ: Dict[str, List[str]] = {}
    for a, b in edges:
        succ.setdefault(a, []).append(b)
    seen, todo = set(), [e for e in entries if e]
    while todo:
        f = todo.pop()
        if f in seen:
            continue
        seen.add(f)
        todo.extend(succ.get(f, ()))
    return seen


def mark_harness_reach(records: List[Dict[str, Any]], reachable: set) -> int:
    """Records whose function a declared entry point reaches, and that no flow
    source already reached better, get reachability "harness"."""
    n = 0
    for rec in records:
        if rec.get("function") not in reachable:
            continue
        flow = rec.setdefault("flow", {"source": "codeql", "provenance": None, "candidates": []})
        cands = flow.setdefault("candidates", [])
        if any(c.get("reachability") in ("input", "entry-point") for c in cands):
            continue
        cands.append({"line": rec.get("line"), "column": rec.get("col"), "reachability": "harness"})
        n += 1
    return n
