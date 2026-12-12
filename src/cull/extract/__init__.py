"""Layer 2: turn one function's source into one evidence state, then decide what
the arithmetic alone can decide.

    extract_c.extract(source, cwe)   -> one state per function, AST based
    decision.decide(model)           -> 1 (escapes), 0 (fits) or None (refuse)
    adapter.analyze_unit(unit, cwe)  -> both of the above over a discovered unit

`decide()` is the one copy of the procedure: the measurements and the scanner
import it, so the measured path and the shipped path cannot drift apart.
"""
from .decision import decide
from .extract_c import extract, one_line

__all__ = ["decide", "extract", "one_line"]
