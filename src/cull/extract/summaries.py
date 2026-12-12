"""Function summaries: what each function writes into its parameters.

`extract_c.FuncExtractor.summaries` derives them; this module collects them
across a scan and hands them back to every unit, so a call to a project function
is analysed as the write it performs, in the frame where its destination has a
size. The module docstring of that method says why the direction matters.

Names collide across translation units (two `static` helpers called `read_chunk`
with different shapes). A name whose summaries disagree on parameter count is
dropped rather than guessed: a wrong summary is a wrong extent, and a wrong
extent is the one error `decide()` acts on.
"""
from typing import Any, Dict, Iterable, List

import tree_sitter_c
from tree_sitter import Language, Parser

from .extract_c import FuncExtractor, _mask_comments, walk

_PARSER = Parser(Language(tree_sitter_c.language()))


def summaries_of_function(source: str, known=None, facts=None) -> List[Dict[str, Any]]:
    try:
        return FuncExtractor(source, "CWE-787", False, summaries=known, facts=facts).summaries()
    except Exception:                                           # never fatal
        return []


def build_summaries(units: Iterable[Dict[str, Any]], rounds: int = 3,
                    facts=None) -> Dict[str, List[Dict[str, Any]]]:
    """name -> [summary] over scan units, to a fixpoint.

    A wrapper of a wrapper (`rfbReadExact` calling `rfbReadExactTimeout`) only
    summarizes once its callee has, so this iterates: each round analyses every
    function with the previous round's map in hand, and stops when nothing new
    appears or after `rounds`.
    """
    units = list(units)
    known: Dict[str, List[Dict[str, Any]]] = {}
    for _ in range(rounds):
        got: Dict[str, List[Dict[str, Any]]] = {}
        arity: Dict[str, set] = {}
        for u in units:
            sms = summaries_of_function(u["source"], known, facts or u.get("facts"))
            if not sms:
                continue
            arity.setdefault(u["function"], set()).add(len(sms[0]["params"]))
            got.setdefault(u["function"], []).extend(sms)
        got = {n: v for n, v in got.items() if len(arity[n]) == 1}
        if set(got) == set(known):
            return got
        known = got
    return known


def functions_in(text: str) -> List[Dict[str, Any]]:
    """Minimal units from a translation unit's text, for callers without a scan."""
    masked_text, _ = _mask_comments(text)
    masked = masked_text.encode()
    original = text.encode()
    out = []
    for n in walk(_PARSER.parse(masked).root_node):
        if n.type != "function_definition" or n.child_by_field_name("body") is None:
            continue
        d = n.child_by_field_name("declarator")
        while d is not None and d.type != "function_declarator":
            d = d.child_by_field_name("declarator")
        ident = d.child_by_field_name("declarator") if d is not None else None
        while ident is not None and ident.type != "identifier":
            ident = ident.child_by_field_name("declarator")
        if ident is None:
            continue
        out.append({"function": masked[ident.start_byte:ident.end_byte].decode(),
                    "source": original[n.start_byte:n.end_byte].decode("utf-8", "replace")})
    return out


def build_summaries_from_sources(texts: Iterable[str]) -> Dict[str, List[Dict[str, Any]]]:
    units = [u for t in texts for u in functions_in(t)]
    return build_summaries(units)
