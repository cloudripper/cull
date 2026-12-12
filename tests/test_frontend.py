"""The front-end plugin interface (`cull.frontend`): `cull scan --from NAME
PATH` loads a package registered under the `cull.frontends` entry points, and
its data reaches the reports without cull importing it. A fake plugin stands
in for a real one; no CodeQL is needed."""
import _testpacks  # noqa: F401  (the tests' pack configuration)
import json
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "src"))

import pytest                                                         # noqa: E402

from cull import cli, frontend as F                                  # noqa: E402
from cull.extract.codeql_evidence import record_from_evidence        # noqa: E402
from cull.report import RENDERERS                                    # noqa: E402
from cull.triage_evidence import score                               # noqa: E402
from test_codeql_evidence import alloc, arr, bounds, ev             # noqa: E402
from test_report_order import META                                   # noqa: E402


class Fake(F.Frontend):
    plugin_api = 1
    record_keys = ("origin",)
    meta_keys = ("fake",)
    calls = []

    def __init__(self, path):
        self.path = path

    @classmethod
    def open(cls, path):
        if not os.path.isdir(path):
            raise F.FrontendError("%s is not a fake export" % path)
        return cls(path)

    def build_command(self):
        return "make fake"

    def after_evidence(self, objs, recs, rebuild, note):
        Fake.calls.append("after_evidence")

    def finish(self, recs, meta, note):
        Fake.calls.append("finish")
        meta["fake"] = {"records": len(recs)}
        for r in recs:
            r["origin"] = {"offset": 7}
            r["frontend_location"] = "fake.bin+0x7"
            r["frontend_note"] = "In the original: fake.bin+0x7."
            r["frontend_sarif"] = {"address": {"absoluteAddress": 7},
                                   "properties": {"origin": {"offset": 7}}}

    @classmethod
    def refusal_descriptions(cls):
        return {"capacity_fake": "the size is the fake plugin's inference"}

    @classmethod
    def doctor_rows(cls):
        return [("fake", "1", "present", "--from fake")]


class _EP:
    name = "fake"

    def load(self):
        return Fake


@pytest.fixture
def fake(monkeypatch):
    monkeypatch.setattr(F, "available", lambda: {"fake": _EP()})
    Fake.calls = []
    return Fake


def test_from_opens_the_frontend_and_takes_its_build(fake):
    with tempfile.TemporaryDirectory() as tmp:
        seen = {}
        real = cli.scan
        cli.scan = lambda a, cl: seen.update(a=a) or 0
        try:
            assert cli.main(["scan", "--from", "fake", tmp]) == 0
        finally:
            cli.scan = real
    a = seen["a"]
    assert isinstance(a._frontend, Fake) and a._frontend.name == "fake"
    assert a.build == "make fake" and a.build_dir == tmp


def test_an_unknown_or_refused_frontend_is_a_usage_error(fake):
    for argv in (["scan", "--from", "nope", "."], ["scan", "--from", "fake", "/no/such/dir"]):
        with pytest.raises(SystemExit) as e:
            cli.main(argv)
        assert e.value.code == 2


def test_the_frontends_data_reaches_every_report(fake):
    rec = record_from_evidence(ev(capacities=[arr(8)], length_expr="16",
                                  length_bounds=bounds(16, 16, 8)), None, "CWE-787", None)
    meta = dict(META)
    fe = F.open_frontend("fake", HERE)
    meta[F.META_KEY] = fe
    fe.finish([rec], meta, lambda m: None)
    doc = json.loads(RENDERERS["json"]([rec], meta, 0))
    assert doc["fake"] == {"records": 1} and doc["findings"][0]["origin"] == {"offset": 7}
    for fmt in ("sarif", "sarif-bug-candidates"):
        res = json.loads(RENDERERS[fmt]([rec], meta, 0))["runs"][0]["results"][0]
        assert res["locations"][0]["physicalLocation"]["address"] == {"absoluteAddress": 7}
        assert res["properties"]["origin"] == {"offset": 7}
    assert "at  : fake.bin+0x7" in RENDERERS["text"]([rec], meta, 0)
    from cull.casefile import render
    assert "In the original: fake.bin+0x7." in render(rec)
    from cull.extract import refusal as R
    assert R.DESCRIPTIONS["capacity_fake"].startswith("the size is the fake")


def test_without_a_frontend_the_reports_carry_nothing_of_one():
    rec = record_from_evidence(ev(capacities=[arr(8)], length_expr="16",
                                  length_bounds=bounds(16, 16, 8)), None, "CWE-787", None)
    doc = json.loads(RENDERERS["json"]([rec], dict(META), 0))
    assert "origin" not in doc["findings"][0] and "fake" not in doc


def test_a_frontend_tier_ranks_as_the_frontend_says():
    rec = record_from_evidence(ev(capacities=[alloc("8", cap_bytes=8)], length_expr="16",
                                  length_bounds=bounds(16, 16, 8)), None, "CWE-787", None)
    rec["verdict"] = rec["arith_verdict"] = None
    m = rec["state"]["extraction"]["model"]
    m["frontend_extent"] = {"tier": "inferred-extent", "base": 0.9, "reason": "inferred",
                            "scale": 0.5, "scale_reason": "a placeholder"}
    s, tier, reasons = score(rec)
    assert tier == "inferred-extent" and "inferred" in reasons and "a placeholder" in reasons
    assert 0 < s <= 0.45


def test_doctor_lists_the_installed_frontends(fake):
    from cull import doctor
    assert "--from fake" in doctor.report()
