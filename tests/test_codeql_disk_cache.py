"""--disk-cache caps CodeQL's disk cache on every analysis: without a cap a full
scan of wireshark grew it past 33 GB and filled the disk."""
import _testpacks  # noqa: F401  (the tests' pack configuration)
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src"))

from cull.flowsources.codeql import CodeQLFlowSource                    # noqa: E402


def _argv(**kw):
    src = CodeQLFlowSource(db_dir="/nonexistent-db", **kw)
    seen = []
    src._run = lambda argv, *a, **k: seen.append(argv)
    src.analyze_stage("codeql", "/nonexistent-db", "CWE-787", "write-evidence",
                      ["WriteEvidence.ql"], "/tmp/x.sarif", core=True)
    return seen[0]


def test_a_disk_cache_cap_reaches_every_analysis():
    assert "--max-disk-cache=8000" in _argv(disk_cache=8000, ram=16000)


def test_no_cap_leaves_codeql_its_own_sizing():
    assert not any(a.startswith("--max-disk-cache") for a in _argv(ram=16000))
