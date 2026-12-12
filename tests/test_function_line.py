"""A function with a definition in each of several programs built from one
path (configure's `conftest.c`): every record names the definition it is in.
CodeQL gives such a function one location per definition, and the queries
emitted a row for each, so a record carried a span by text order, not the one
holding it. The fixture is real CodeQL 2.25.6 output over
`tests/fixtures/twodefs/twice.c`, built twice with different defines."""
import _testpacks  # noqa: F401  (the tests' pack configuration)
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "src"))

from cull.extract import codeql_evidence as W                           # noqa: E402
from cull.extract import null_evidence as N                             # noqa: E402
from cull.flowsources.sarif import unescape_message                     # noqa: E402

SARIF = os.path.join(HERE, "fixtures", "twodefs", "twodefs.sarif")
# the two definitions of `probe` in twice.c: (start, end of body)
FIRST, SECOND = (6, 14), (19, 27)


def _doc():
    with open(SARIF) as fh:
        return json.load(fh)


def _spans(objs):
    return {o["line"]: (o["function_line"], o["function_end_line"]) for o in objs}


def test_each_null_record_names_the_definition_it_is_in():
    assert _spans(N.evidence_from_sarif(_doc(), unescape_message)) == {13: FIRST, 26: SECOND}


def test_each_write_record_names_the_definition_it_is_in():
    spans = _spans(W.evidence_from_sarif(_doc(), unescape_message))
    assert spans[10] == FIRST and spans[23] == SECOND
    for line, span in spans.items():
        assert span == (FIRST if line <= FIRST[1] else SECOND), line


def test_one_row_per_record():
    # a row per definition put both spans in one message
    for res in _doc()["runs"][0]["results"]:
        assert "\n" not in res["message"]["text"].strip(), res["message"]["text"][:120]


def _tests():
    return [(k, v) for k, v in sorted(globals().items())
            if k.startswith("test_") and callable(v)]


if __name__ == "__main__":
    failed = 0
    for name, fn in _tests():
        try:
            fn()
            print("ok   %s" % name)
        except AssertionError as exc:
            failed += 1
            print("FAIL %s\n     %s" % (name, exc))
    print("\n%d test(s), %d failed" % (len(_tests()), failed))
    raise SystemExit(1 if failed else 0)
