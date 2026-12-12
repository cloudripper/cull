"""Input hints: the constants the code compares input against, per record.

`InputHints.ql` (the `input-hints` stage) emits every constant a function
compares a value against: a literal given to memcmp, strcmp and their kin, a
constant on one side of `==` or `!=`, a switch case, with whether input
reaches the compared value (`tainted`). A record's hints are those of the
functions on its call chain (entry to sink) or, without a chain, of its own
function: the tags and magic numbers a crafted input has to carry to get
there. Best first: input-tainted before untainted, text and multi-byte
constants before single bytes; at most `CAP` per record.

Each hint is `{"value", "encoding", "hex", "kind", "why", "tainted"}`. `hex`
is the exact bytes, always (lowercase hex). `value` is those bytes as text
when every one is printable ASCII (`encoding` "text"), and otherwise escaped
as a libFuzzer dictionary entry is (`\\xNN` outside printable ASCII, `\\\\`
and `\\"` for backslash and quote; `encoding` "escaped"). A consumer that
writes a dictionary should take `bytes.fromhex(hex)` and escape it itself.
`kind` is `text` (a string or byte literal) or `int`. An integer wider than a byte gives two hints, little- and big-endian
over its width, since the file's byte order is not known; 0, 1 and -1 are
left out (every comparison has them).
"""
from __future__ import annotations

import json
from typing import Any, Dict, Iterable, List, Mapping

CAP = 16
_TRIVIAL = {-1, 0, 1}


def escape(data: bytes) -> str:
    out = []
    for b in data:
        if b == 0x5C:
            out.append("\\\\")
        elif b == 0x22:
            out.append('\\"')
        elif 0x20 <= b < 0x7F:
            out.append(chr(b))
        else:
            out.append("\\x%02x" % b)
    return "".join(out)


def objects_from_sarif(doc: Mapping[str, Any], unescape) -> List[Dict[str, Any]]:
    objs = []
    for run in doc.get("runs") or []:
        for res in run.get("results") or []:
            if not str(res.get("ruleId", "")).endswith("/input-hint"):
                continue
            text = unescape((res.get("message") or {}).get("text") or "")
            for part in text.split("\n"):
                part = part.strip()
                if not part.startswith("{"):
                    continue
                try:
                    obj = json.loads(part)
                except ValueError:
                    continue
                if obj.get("role") == "input-hint":
                    objs.append(obj)
    return objs


def _values(obj: Mapping[str, Any]) -> List[bytes]:
    """The byte strings one hint object gives (none, one or two)."""
    if obj.get("kind") == "text":
        v = str(obj.get("value") or "")
        return [v.encode("latin-1", errors="replace")] if v else []
    try:
        n = int(str(obj.get("value")))
    except ValueError:
        return []
    width = obj.get("width") if isinstance(obj.get("width"), int) else 4
    if n in _TRIVIAL or width < 1 or width > 8:
        return []
    raw = n & ((1 << (8 * width)) - 1)
    le = raw.to_bytes(width, "little")
    be = raw.to_bytes(width, "big")
    return [le] if le == be else [le, be]


def _printable(data: bytes) -> bool:
    return all(0x20 <= b < 0x7F for b in data)


def _priority(h):
    # a string, then an integer of 256 or more (a tag, a magic number), then a
    # small one (a count, a byte), whatever its width
    return (0 if h["tainted"] else 1, 0 if h["kind"] == "text" else 2 if h["_small"] else 1,
            h["_path"], h["_line"], h["value"])


def _small(obj) -> bool:
    try:
        return abs(int(str(obj.get("value")))) < 256
    except ValueError:
        return True


def by_function(objs: Iterable[Mapping[str, Any]]) -> Dict[str, List[Dict[str, Any]]]:
    out: Dict[str, List[Dict[str, Any]]] = {}
    for o in objs:
        fn = o.get("function")
        if not fn:
            continue
        where = "%s:%s" % (o.get("path"), o.get("line"))
        for data in _values(o):
            text = _printable(data)
            out.setdefault(fn, []).append({
                "value": data.decode("ascii") if text else escape(data),
                "encoding": "text" if text else "escaped", "hex": data.hex(),
                "kind": "text" if o.get("kind") == "text" else "int",
                "tainted": bool(o.get("tainted")),
                "why": "%s compared at %s in %s()%s" % (
                    "string" if o.get("kind") == "text" else "constant", where, fn,
                    ", input reaches the compared value" if o.get("tainted") else ""),
                "_path": o.get("path") or "", "_line": o.get("line") or 0,
                "_small": o.get("kind") != "text" and _small(o)})
    return out


def annotate(recs, hints: Mapping[str, List[Dict[str, Any]]]) -> int:
    """Set `input_hints` on every record; how many records got at least one."""
    n = 0
    for r in recs:
        fns = list(r.get("call_chain") or []) or [r.get("function")]
        pool, seen = [], set()
        for h in sorted((h for f in fns if f for h in hints.get(f, ())), key=_priority):
            if h["hex"] in seen:
                continue
            seen.add(h["hex"])
            pool.append({k: h[k] for k in ("value", "encoding", "hex", "kind", "why", "tainted")})
            if len(pool) >= CAP:
                break
        r["input_hints"] = pool
        n += bool(pool)
    return n
