#!/usr/bin/env python3
"""The conservative arithmetic decision procedure, in one place.

`linear()` and `decide()` read ONLY `state["extraction"]["model"]` -- the numeric
model the extractor emits -- and answer one question: does this write provably
stay inside its destination?

    decide(model) -> 1   at least one byte provably lands outside the object
                  -> 0   every byte provably lands inside it
                  -> None  the state does not settle the question; escalate

There is no corpus, no label and no ground truth anywhere in this file, and no
constant here is tuned to anything: every branch is an inequality over byte
counts, or a refusal.

This procedure used to exist twice, in two measurement scripts. It now lives
here and everything imports it, together with the production scanner in
`cull.extract`, so the measured path and the shipped path cannot drift apart.
The two FIX comments mark the fixes made after it was first measured.
"""
import re

NONNEG = ("sizeof(", "strlen(", "wcslen(", "strnlen(")


def linear(x):
    """Rendered symbolic form -> {monomial: coefficient}; None if unparseable."""
    if isinstance(x, int) and not isinstance(x, bool):
        return {"": x}
    if not isinstance(x, str):
        return None
    parts, depth, cur, sign, i = [], 0, "", 1, 0
    while i < len(x):
        c = x[i]
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
        # `->` is a member access, not a minus: `client->si.nameLength` is one monomial
        if depth == 0 and c in "+-" and cur.strip() and not (c == "-" and x[i + 1:i + 2] == ">"):
            parts.append((sign, cur))
            cur, sign = "", (1 if c == "+" else -1)
            i += 1
            continue
        cur += c
        i += 1
    if cur.strip():
        parts.append((sign, cur))
    terms = {}
    for sg, raw in parts:
        t = raw.strip()
        mm = re.fullmatch(r"(\d+)\*(.+)", t)
        if mm:
            k = mm.group(2).strip()
            terms[k] = terms.get(k, 0) + sg * int(mm.group(1))
        elif re.fullmatch(r"\d+", t):
            terms[""] = terms.get("", 0) + sg * int(t)
        else:
            terms[t] = terms.get(t, 0) + sg
    return terms


def decide(mdl, use_upper=False):
    # an extent from a callee's contract ranks and never decides: what the
    # callee writes is not established, in either direction
    if mdl and mdl.get("extent_by_contract"):
        return None
    got = _decide(mdl, use_upper)
    # A write inside a summarized callee whose own guard mentions the extent
    # can only be SMALLER than the summary states, so "fits" stands and
    # "escapes" does not.
    if got == 1 and mdl and mdl.get("callee_guarded"):
        return None
    return got


def _decide(mdl, use_upper=False):
    if not mdl:
        return None
    got = _decide_exact(mdl, use_upper)
    if got is not None:
        return got
    return _fits_by_bounds(mdl, use_upper)


def _fits_by_bounds(mdl, use_upper=False):
    """The one-directional facts: `start_off_max` (the start is at most this)
    and `cap_at_least` (the capacity is at least this). Numbers only, and they
    can prove that a write FITS and nothing else: an upper bound on where a
    write begins and a lower bound on the room it has say nothing about an
    escape."""
    wl = mdl.get("write_bytes")
    if use_upper and mdl.get("write_bytes_upper") is not None:
        wl = mdl["write_bytes_upper"]
    if mdl.get("capacity_runtime_computed") or mdl.get("relation"):
        return None
    c = linear(wl)
    a = linear(mdl.get("cap_bytes"))
    if a is None or any(k != "" for k in a):
        a = {"": mdl["cap_at_least"]} if isinstance(mdl.get("cap_at_least"), int) else None
    b = linear(mdl.get("start_off"))
    if b is None or any(k != "" for k in b):
        b = {"": mdl["start_off_max"]} if isinstance(mdl.get("start_off_max"), int) else None
    if a is None or b is None or c is None:
        return None
    if any(k != "" for k in c) or b.get("", 0) < 0:
        return None
    return 0 if b.get("", 0) + c.get("", 0) <= a.get("", 0) else None


def _symbol_floor(mdl, k):
    """A lower bound on the value of symbol `k`, or None: 0 for a nonnegative
    form (`sizeof`, `strlen`), a declared-unsigned symbol, or one the closed
    wrap argument bounded (both sides for a signed one, `extract_c`); `c` from
    a floor relation `k >= c`; and 1 for an unsigned `k != 0`."""
    floor = None
    if k.startswith(NONNEG) or k in set(mdl.get("unsigned_symbols") or []):
        floor = 0
    if mdl.get("cap_constrained"):
        cap = linear(mdl.get("cap_bytes")) or {}
        if k in cap:
            floor = 0 if floor is None else floor
    for rel in mdl.get("relations") or []:
        if rel.get("rhs") is not None or rel.get("lhs") != k or not isinstance(rel.get("k"), int):
            continue
        if rel.get("op") == ">=":
            floor = rel["k"] if floor is None else max(floor, rel["k"])
        elif rel.get("op") == "==":
            floor = rel["k"] if floor is None else max(floor, rel["k"])
        elif rel.get("op") == "!=" and floor is not None and floor == rel["k"]:
            floor = floor + 1
    return floor


def _start_nonneg(mdl, b):
    """The write's start offset `b` is known not to be negative: a constant,
    a range bound from the evidence (`start_off_min`), or a form whose every
    symbol has a floor (`_symbol_floor`) that keeps the sum at or above zero.
    A DROP rests on this as much as on the end fitting: `data = buf - 8;
    for (i...) data[i]` ends inside `buf` and starts before it, and `p[k - 1]`
    with `k` unsigned starts at the end of memory when `k` is 0."""
    if b is None:
        return False
    if all(k == "" for k in b):
        return b.get("", 0) >= 0
    lo = mdl.get("start_off_min")
    if isinstance(lo, int) and not isinstance(lo, bool) and lo >= 0:
        return True
    total = b.get("", 0)
    for k, v in b.items():
        if k == "":
            continue
        if v < 0:
            return False
        floor = _symbol_floor(mdl, k)
        if floor is None:
            return False
        total += v * floor
    return total >= 0


def _by_relations(d, relations):
    """Settle the sign of `d = offset + extent - capacity` from the guard
    relations the evidence matched to the very values in it (by value
    number, `codeql_evidence.parse_relations`). `L < R + k` is the constraint
    `L - R - k <= -1`; `L >= R + k` is `L - R - k >= 0`. If some positive
    multiple of a constraint cancels every symbol of `d`, what remains is a
    constant on the right side of the inequality: `d <= 0` proves the write
    fits, `d >= 1` proves it escapes."""
    for rel in relations or []:
        left, k = linear(rel.get("lhs")), rel.get("k")
        if left is None or not isinstance(k, int) or rel.get("op") not in ("<", ">="):
            continue
        right = linear(rel["rhs"]) if rel.get("rhs") is not None else {}
        if right is None:
            continue
        c = dict(left)
        for s, v in right.items():
            c[s] = c.get(s, 0) - v
        c[""] = c.get("", 0) - k
        c = {s: v for s, v in c.items() if v != 0}
        shared = [s for s in d if s != "" and s in c]
        if not shared:
            continue
        lams = {1}
        for s in shared:
            if d[s] % c[s] == 0 and d[s] // c[s] > 0:
                lams.add(d[s] // c[s])
        for lam in sorted(lams):
            rem = {s: d.get(s, 0) - lam * c.get(s, 0) for s in set(d) | set(c)}
            rem = {s: v for s, v in rem.items() if v != 0}
            if any(s != "" for s in rem):
                continue
            const = rem.get("", 0)
            # d = const + lam * c
            if rel["op"] == "<" and const - lam <= 0:
                return 0
            if rel["op"] == ">=" and const >= 1:
                return 1
    return None


def _decide_exact(mdl, use_upper=False):
    # FIX 2.  A capacity computed at run time from an unbounded value is not
    # comparable against a length computed from the same value, whatever the two
    # render as.  Refuse rather than guess.
    if mdl.get("capacity_runtime_computed"):
        # Cross-frame: a capacity from another frame names variables that only
        # LOOK like this function's; nothing below may compare them. Unchanged.
        if (mdl.get("capacity_source") or mdl.get("capacity_same_function") is False) \
                and not mdl.get("capacity_rebound"):
            return None
        # In-frame, the symbols are the same variables and the comparison is
        # meaningful in unbounded integers. What can still make it lie is
        # fixed-width arithmetic: `malloc(n + 1)` then `b[n]` fits until `n + 1`
        # wraps to 0. So the relation is a proof only when nothing in it can wrap,
        # or when a dominating check bounds the symbol so that nothing does. The
        # project stopped at "the product may have wrapped" before this (FIX 4)
        # and left every in-frame heap write undecided; the guard is the argument
        # that closes it, and it is the very thing a real fix adds.
        if (mdl.get("cap_wrap_prone") or mdl.get("extent_wrap_prone")) \
                and not mdl.get("cap_constrained"):
            return None
    # FIX 3.  A member cannot be larger than the aggregate that contains it.
    if mdl.get("relation") == "write_bytes > cap_bytes":
        return 1
    wl = mdl.get("write_bytes")
    if use_upper and mdl.get("write_bytes_upper") is not None:
        wl = mdl["write_bytes_upper"]
    a, b, c = linear(mdl.get("cap_bytes")), linear(mdl.get("start_off")), \
        linear(wl)
    if a is None or b is None or c is None:
        return None
    if all(k == "" for k in b) and b.get("", 0) < 0:
        return 1
    d = {}
    for src_ in (b, c):
        for k, v in src_.items():
            d[k] = d.get(k, 0) + v
    for k, v in a.items():
        d[k] = d.get(k, 0) - v
    d = {k: v for k, v in d.items() if v != 0}
    fits = 0 if _start_nonneg(mdl, b) else None
    if not d:
        return fits
    if all(k == "" for k in d):
        return 1 if d[""] > 0 else fits
    r = _by_relations(d, mdl.get("relations"))
    if r is not None:
        return r if r == 1 else fits
    if not all(k == "" or k.startswith(NONNEG) for k in d):
        return None
    nz = [v for k, v in d.items() if k != ""]
    if all(v > 0 for v in nz) and d.get("", 0) >= 0:
        return 1
    if all(v < 0 for v in nz) and d.get("", 0) <= 0:
        return fits
    return None
