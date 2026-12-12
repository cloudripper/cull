"""Declared facts of a repository: struct fields, typedefs, integer constants.

A function body is where cull reasons, and it is not where C declares things.
`client->buffer` is `char buffer[RFB_BUFFER_SIZE]` in rfbclient.h,
`msg.sct.length` is `uint32_t` in rfbproto.h, `sz_rfbProtocolVersionMsg` is 12
in the same header; inside the function that writes them every one of those is
a bare name. Layer 2 refused them as `capacity_unresolved` or treated them as
signed, correctly, because it did not know. This module reads the headers.

Everything here is a DECLARATION, read verbatim: a field's declared type and
array bounds, a typedef's target, a macro whose body is an integer expression
over literals and other such macros, an enumerator's value. Nothing is inferred
and nothing ABI-dependent is computed (no struct sizes: padding is the
compiler's). A name declared two different ways across the tree (an `#ifdef`
variant, two static structs of one name) is dropped, not chosen between, the
policy `summaries.py` applies to arity: an absent fact refuses, a wrong one
decides wrongly.
"""
from __future__ import annotations

import re
from typing import Any, Dict, Iterable, List, Optional

import tree_sitter_c
from tree_sitter import Language, Parser

_PARSER = Parser(Language(tree_sitter_c.language()))

_INT = re.compile(r"^(0[xX][0-9a-fA-F]+|0[0-7]*|[1-9]\d*)([uUlL]{0,3})$")
_TOKEN = re.compile(r"\s*(0[xX][0-9a-fA-F]+[uUlL]*|\d+[uUlL]*|[A-Za-z_]\w*|<<|>>|[-+*/%()~&|^])")


def _mask_comments(src: str) -> str:
    out = []
    i, n = 0, len(src)
    while i < n:
        c = src[i]
        if c == '"' or c == "'":
            j = i + 1
            while j < n and src[j] != c:
                j += 2 if src[j] == "\\" else 1
            out.append(src[i:j + 1])
            i = j + 1
        elif src.startswith("//", i):
            j = src.find("\n", i)
            j = n if j < 0 else j
            out.append(" " * (j - i))
            i = j
        elif src.startswith("/*", i):
            j = src.find("*/", i + 2)
            j = n if j < 0 else j + 2
            out.append("".join("\n" if ch == "\n" else " " for ch in src[i:j]))
            i = j
        else:
            out.append(c)
            i += 1
    return "".join(out)


def _txt(node, src: bytes) -> str:
    return src[node.start_byte:node.end_byte].decode("utf-8", "replace")


def _one(s: str) -> str:
    return re.sub(r"\s+", " ", s).strip()


def _walk(node):
    stack = [node]
    while stack:
        n = stack.pop()
        yield n
        stack.extend(reversed(n.children))


# ------------------------------------------------------------ constants

def eval_const(text: str, consts: Dict[str, int]) -> Optional[int]:
    """An integer expression over literals, `consts` and + - * / % << >> ~ & | ^,
    or None. Division by zero and any other token refuse."""
    pos, toks = 0, []
    text = text.strip()
    while pos < len(text):
        m = _TOKEN.match(text, pos)
        if not m:
            return None
        toks.append(m.group(1))
        pos = m.end()
    py = []
    for t in toks:
        if _INT.match(t):
            lit = re.sub(r"[uUlL]+$", "", t)
            try:
                # C octal is a leading zero (`00400`), which Python's int()
                # rejects; hex and decimal it reads as written.
                py.append(str(int(lit, 8) if re.fullmatch(r"0[0-7]+", lit) else int(lit, 0)))
            except ValueError:
                return None
        elif re.match(r"^[A-Za-z_]\w*$", t):
            if consts.get(t) is None:
                return None                # unknown, or declared two ways (None)
            py.append("(%d)" % consts[t])
        elif t == "/":
            py.append("//")
        else:
            py.append(t)
    try:
        v = eval("".join(py), {"__builtins__": {}}, {})       # tokens are validated above
    except Exception:
        return None
    return v if isinstance(v, int) and not isinstance(v, bool) else None


# ------------------------------------------------------------ the index

def _field_records(body, src: bytes) -> List[Dict[str, Any]]:
    out = []
    for fd in body.children:
        if fd.type.startswith("preproc_"):
            # `#ifdef HAVE_LIBZ ... rfbBool zlibStreamActive[4]; #endif` inside
            # the body: the field is declared, conditionally. A name declared
            # differently on two branches is dropped below.
            out.extend(_field_records(fd, src))
            continue
        if fd.type != "field_declaration":
            continue
        ty = fd.child_by_field_name("type")
        if ty is None:
            continue
        if ty.type in ("struct_specifier", "union_specifier") and ty.child_by_field_name("body") is not None:
            # an anonymous nested aggregate: its fields belong to this struct's
            # namespace when it has no declarator, and are out of scope here
            # otherwise (rare, and a guess is worse than a refusal)
            if not [c for c in fd.children if c.type in ("field_identifier", "array_declarator", "pointer_declarator")]:
                out.extend(_field_records(ty.child_by_field_name("body"), src))
            continue
        tname = _one(_txt(ty, src))
        quals = " ".join(_txt(c, src) for c in fd.children if c.type == "type_qualifier")
        for d in fd.children:
            if d.type not in ("field_identifier", "array_declarator", "pointer_declarator"):
                continue
            dims, stars, cur = [], 0, d
            while cur is not None and cur.type != "field_identifier":
                if cur.type == "array_declarator":
                    sz = cur.child_by_field_name("size")
                    dims.append(_one(_txt(sz, src)) if sz is not None else None)
                    cur = cur.child_by_field_name("declarator")
                elif cur.type == "pointer_declarator":
                    stars += 1
                    cur = cur.child_by_field_name("declarator")
                else:
                    cur = None
            if cur is None:
                continue
            rec = {"name": _txt(cur, src), "type": (quals + " " + tname).strip(),
                   "dims": dims, "ptr": stars}
            if any(c.type == "bitfield_clause" for c in fd.children):
                rec["bits"] = True
            out.append(rec)
    return out


def _dedupe_fields(fields: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Two declarations of one field name (an `#else` variant) are no fact."""
    seen: Dict[str, Any] = {}
    bad = set()
    for f in fields:
        if f["name"] in seen and seen[f["name"]] != f:
            bad.add(f["name"])
        seen.setdefault(f["name"], f)
    return [f for f in fields if f["name"] not in bad and seen[f["name"]] is f]


def _struct_name(spec, src: bytes) -> Optional[str]:
    nm = spec.child_by_field_name("name")
    return _txt(nm, src) if nm is not None else None


def _add(table: Dict[str, Any], conflicts: Dict[str, int], key: str, value: Any) -> None:
    if key in table:
        if table[key] != value and table[key] is not None:
            table[key] = None                                   # two declarations, no fact
            conflicts[key] = conflicts.get(key, 0) + 1
        return
    table[key] = value


def facts_of_source(text: str, facts: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Add one translation unit's declarations to `facts` (a new index if None)."""
    if facts is None:
        facts = {"structs": {}, "typedefs": {}, "consts": {}, "conflicts": {}, "_raw_defines": {}}
    src = _mask_comments(text).encode("utf-8", "replace")
    root = _PARSER.parse(src).root_node
    for n in _walk(root):
        if n.type in ("struct_specifier", "union_specifier"):
            body = n.child_by_field_name("body")
            name = _struct_name(n, src)
            if body is None or name is None:
                continue
            _add(facts["structs"], facts["conflicts"], name, _dedupe_fields(_field_records(body, src)))
            if n.type == "union_specifier":
                facts.setdefault("unions", set()).add(name)
        elif n.type == "type_definition":
            ty = n.child_by_field_name("type")
            if ty is None:
                continue
            for d in n.children_by_field_name("declarator"):
                stars, cur, dims = 0, d, []
                while cur is not None and cur.type in ("pointer_declarator", "array_declarator"):
                    if cur.type == "pointer_declarator":
                        stars += 1
                    else:
                        sz = cur.child_by_field_name("size")
                        dims.append(_one(_txt(sz, src)) if sz is not None else "")
                    cur = cur.child_by_field_name("declarator")
                if cur is None or cur.type not in ("type_identifier", "primitive_type"):
                    continue                  # tree-sitter calls `uint32_t` primitive
                alias = _txt(cur, src)
                if ty.type in ("struct_specifier", "union_specifier"):
                    inner = _struct_name(ty, src)
                    body = ty.child_by_field_name("body")
                    if inner is None and body is not None:
                        # `typedef struct { ... } T;`: the aggregate has only the alias
                        _add(facts["structs"], facts["conflicts"], alias, _dedupe_fields(_field_records(body, src)))
                        if ty.type == "union_specifier":
                            facts.setdefault("unions", set()).add(alias)
                        target = alias
                    else:
                        target = ("struct " if ty.type == "struct_specifier" else "union ") + (inner or "?")
                elif ty.type == "enum_specifier":
                    target = "int"
                else:
                    target = _one(_txt(ty, src))
                if stars:
                    target += " " + "*" * stars
                if dims:
                    target += "".join("[%s]" % d for d in dims)   # `typedef char Msg[13]`
                if target != alias:
                    _add(facts["typedefs"], facts["conflicts"], alias, target)
        elif n.type == "preproc_def":
            nm = n.child_by_field_name("name")
            val = n.child_by_field_name("value")
            if nm is None or val is None:
                continue
            _add(facts["_raw_defines"], facts["conflicts"], _txt(nm, src), _one(_txt(val, src)))
        elif n.type == "enum_specifier":
            body = n.child_by_field_name("body")
            if body is None:
                continue
            nxt = 0
            for e in body.children:
                if e.type != "enumerator":
                    continue
                nm = e.child_by_field_name("name")
                val = e.child_by_field_name("value")
                if nm is None:
                    continue
                if val is not None:
                    v = eval_const(_txt(val, src), facts["consts"])
                    if v is None:
                        nxt = None
                        continue
                    nxt = v
                if nxt is None:
                    continue
                _add(facts["consts"], facts["conflicts"], _txt(nm, src), nxt)
                nxt += 1
    return facts


def finish(facts: Dict[str, Any]) -> Dict[str, Any]:
    """Evaluate the macro constants to a fixpoint and drop the None entries."""
    raw = facts.pop("_raw_defines", {})
    consts = facts["consts"]
    pending = {k: v for k, v in raw.items() if v is not None and k not in consts}
    for _ in range(6):
        progressed = False
        for k, v in list(pending.items()):
            got = eval_const(v, consts)
            if got is not None:
                consts[k] = got
                del pending[k]
                progressed = True
        if not progressed:
            break
    for tbl in ("structs", "typedefs", "consts"):
        facts[tbl] = {k: v for k, v in facts[tbl].items() if v is not None}
    facts["unions"] = set(facts.get("unions", ()))
    return facts


def build_facts(paths: Iterable[str]) -> Dict[str, Any]:
    facts = None
    for p in paths:
        try:
            text = open(p, "r", encoding="utf-8", errors="replace").read()
        except OSError:
            continue
        try:
            facts = facts_of_source(text, facts)
        except Exception:                                        # never fatal
            continue
    return finish(facts or {"structs": {}, "typedefs": {}, "consts": {}, "conflicts": {}, "_raw_defines": {}})


def build_facts_from_sources(texts: Iterable[str]) -> Dict[str, Any]:
    facts = None
    for t in texts:
        facts = facts_of_source(t, facts)
    return finish(facts or {"structs": {}, "typedefs": {}, "consts": {}, "conflicts": {}, "_raw_defines": {}})


# ------------------------------------------------------------ lookups

def resolve_type(facts: Dict[str, Any], type_text: Optional[str]) -> Optional[str]:
    """`type_text` with typedefs followed (at most 8 steps), qualifiers dropped."""
    if not type_text:
        return None
    t = _one(re.sub(r"\b(const|volatile|static|extern|register)\b", " ", type_text))
    for _ in range(8):
        base = t.rstrip("* ").strip()
        stars = t[len(base):].count("*")
        tgt = facts.get("typedefs", {}).get(base)
        if tgt is None:
            return t
        t = _one(tgt + (" " + "*" * stars if stars else ""))
    return t


def struct_fields(facts: Dict[str, Any], type_text: Optional[str]) -> Optional[List[Dict[str, Any]]]:
    """The field list of the aggregate `type_text` names (through typedefs), if
    it is one and is declared once in the tree."""
    t = resolve_type(facts, type_text)
    if t is None:
        return None
    # `p->m` on a `T *` and `s.m` on a `T` both name a field of T; the syntax
    # already fixed the indirection level, so the stars are dropped here.
    t = re.sub(r"^(struct|union)\s+", "", t.rstrip("* ")).strip()
    return facts.get("structs", {}).get(t)


def field_of(facts: Dict[str, Any], type_text: Optional[str], name: str) -> Optional[Dict[str, Any]]:
    fields = struct_fields(facts, type_text)
    if not fields:
        return None
    for f in fields:
        if f["name"] == name:
            return f
    return None


def chain_field(facts: Dict[str, Any], base_type: Optional[str], members: List[str]) -> Optional[Dict[str, Any]]:
    """The field record `members` reach from an object of `base_type`, walking
    `a.b.c` / `p->b->c` one declared type at a time; None at the first unknown."""
    t = base_type
    f = None
    for m in members:
        f = field_of(facts, t, m)
        if f is None:
            return None
        t = f["type"] + (" " + "*" * f["ptr"] if f["ptr"] else "")
        if f["dims"] and m is not members[-1]:
            return None                            # indexing through an array field: not modelled
    return f


def field_capacity(facts: Dict[str, Any], f: Dict[str, Any], sizeof_table: Dict[str, int]) -> Optional[int]:
    """Bytes of an array field with constant bounds and an ABI-fixed element, or None."""
    if not f or not f["dims"] or f["ptr"]:
        return None
    n = 1
    for d in f["dims"]:
        v = eval_const(d, facts.get("consts", {})) if d else None
        if v is None or v < 0:
            return None
        n *= v
    et = resolve_type(facts, f["type"]) or ""
    et = re.sub(r"^(struct|union|enum)\s+", "", et).strip()
    if et.endswith("*"):
        return n * 8
    if et in sizeof_table:
        return n * sizeof_table[et]
    return None


def array_of(facts: Dict[str, Any], type_text: Optional[str]):
    """`(element type, [dims])` when `type_text` resolves to an array typedef
    such as `typedef char rfbProtocolVersionMsg[13]`, else None."""
    t = resolve_type(facts, type_text)
    if not t:
        return None
    m = re.fullmatch(r"(.+?)((?:\[[^\[\]]*\])+)", t)
    if not m:
        return None
    return m.group(1).strip(), re.findall(r"\[([^\[\]]*)\]", m.group(2))


def min_size(facts: Dict[str, Any], type_text: Optional[str], sizeof_table: Dict[str, int],
             depth: int = 0) -> Optional[int]:
    """A LOWER bound on sizeof(`type_text`), from its declaration: a struct is
    at least the sum of the members whose sizes are ABI-fixed (padding only
    adds), a union at least the largest, an array typedef its count times the
    element. A bit-field counts nothing, an unknown member counts nothing. This
    proves a write FITS and can never prove one escapes."""
    if depth > 6 or not type_text:
        return None
    arr = array_of(facts, type_text)
    if arr:
        n = 1
        for d in arr[1]:
            v = eval_const(d, facts.get("consts", {})) if d else None
            if v is None or v < 0:
                return None
            n *= v
        inner = min_size(facts, arr[0], sizeof_table, depth + 1)
        return None if inner is None else n * inner
    t = resolve_type(facts, type_text) or ""
    if t.endswith("*"):
        return 8
    base = re.sub(r"^(struct|union|enum)\s+", "", t).strip()
    if base in sizeof_table:
        return sizeof_table[base]
    fields = facts.get("structs", {}).get(base)
    if fields is None:
        return None
    is_union = t.startswith("union ") or _is_union(facts, base)
    sizes = []
    for f in fields:
        if f.get("bits"):
            continue
        if f["ptr"]:
            sz = 8
        else:
            sz = min_size(facts, f["type"], sizeof_table, depth + 1)
            if sz is None:
                continue
            for d in f["dims"]:
                v = eval_const(d, facts.get("consts", {})) if d else None
                if v is None or v < 0:
                    sz = None
                    break
                sz *= v
            if sz is None:
                continue
        sizes.append(sz)
    if not sizes:
        return None
    return max(sizes) if is_union else sum(sizes)


def _is_union(facts: Dict[str, Any], name: str) -> bool:
    return name in facts.get("unions", set())
