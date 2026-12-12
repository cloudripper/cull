"""Engine mode: `cull templates` and `cull query` answer one fixed question
with one JSON document, whatever happens: ok, unavailable, timeout, error."""
import _testpacks  # noqa: F401  (the tests' pack configuration)
import json
import os
import stat
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(os.path.dirname(HERE), "src")
sys.path.insert(0, HERE)

from test_budget import FAKE, FREE, WRITE               # noqa: E402
from test_null_integer import EVIDENCE                  # noqa: E402


def _cull(args, home=None, evidence=None, slow=""):
    env = dict(os.environ, PYTHONPATH=SRC, FAKE_SLOW=slow,
               FAKE_EVIDENCE=json.dumps(evidence or EVIDENCE),
               CULL_CODEQL_HOME=home or "/nonexistent", PATH="/usr/bin:/bin")
    p = subprocess.run([sys.executable, "-m", "cull"] + args, env=env, capture_output=True,
                       text=True)
    return p.returncode, json.loads(p.stdout) if p.stdout.strip() else None


def _fake():
    tmp = tempfile.mkdtemp()
    home = os.path.join(tmp, "cq")
    os.makedirs(home)
    exe = os.path.join(home, "codeql")
    open(exe, "w").write(FAKE)
    os.chmod(exe, os.stat(exe).st_mode | stat.S_IEXEC)
    db = os.path.join(tmp, "db")
    os.makedirs(db)
    open(os.path.join(db, "codeql-database.yml"), "w").write("x: 1\n")
    return home, db


def test_templates_list_name_params_question_family():
    rc, doc = _cull(["templates", "--json"])
    assert rc == 0
    names = {t["name"]: t for t in doc}
    assert {"oob-write", "oob-read", "use-after-free", "null-deref", "integer-overflow"} <= set(names)
    assert all(t["params"] == ["function", "sink"] and "{function}" in t["question"] for t in doc)
    assert names["null-deref"]["family"] == "CWE-476"


def test_query_ok_hits_are_flat_and_carry_the_bag():
    home, db = _fake()
    rc, doc = _cull(["query", "--db", db, "--template", "null-deref",
                     "--params", '{"function": "parse"}', "--json"], home)
    assert rc == 0 and doc["schema"] == "cull-query/v1" and doc["status"] == "ok"
    assert doc["total"] == 2 and not doc["capped"]
    hit = doc["hits"][0]
    for k in ("tool", "rule_id", "severity", "cwe", "path", "line", "end_line", "message"):
        assert k in hit, k
    assert hit["rule_id"] == "cull/null-deref" and hit["severity"] == "error"
    bag = hit["properties"]["cull/v1"]
    assert bag["position"] == 1 and bag["reach_tier"] is None and bag["confidence"] == "high"
    assert hit["properties"]["evidence"]["candidate_id"] == bag["candidate_id"]
    rc, doc = _cull(["query", "--db", db, "--template", "null-deref", "--max-hits", "1",
                     "--params", '{"sink": "getenv"}'], home)
    assert doc["total"] == 1 and doc["hits"][0]["line"] == 5
    rc, doc = _cull(["query", "--db", db, "--template", "null-deref", "--max-hits", "1"], home)
    assert doc["capped"] and len(doc["hits"]) == 1


def test_query_unavailable_timeout_and_error_are_json_too():
    rc, doc = _cull(["query", "--db", "/no/such/db", "--template", "oob-write"])
    assert rc == 0 and doc["status"] == "unavailable" and doc["hits"] == []
    home, db = _fake()
    rc, doc = _cull(["query", "--db", db, "--template", "oob-write"])      # no CLI
    assert rc == 0 and doc["status"] == "unavailable"
    rc, doc = _cull(["query", "--db", db, "--template", "oob-write", "--timeout", "2"], home,
                    slow="WriteEvidence.ql")
    assert rc == 0 and doc["status"] == "timeout"
    rc, doc = _cull(["query", "--db", db, "--template", "no-such"], home)
    assert rc == 0 and doc["status"] == "error"
    rc, doc = _cull(["query", "--db", db, "--template", "oob-write", "--params", "[1]"], home)
    assert rc == 0 and doc["status"] == "error"
    rc, doc = _cull(["query", "--db", db, "--template", "oob-write",
                     "--params", '{"file": "a.c"}'], home)
    assert rc == 0 and doc["status"] == "error" and "file" in doc["error"]


def test_query_writes_and_frees_go_through_the_same_decision_as_scan():
    home, db = _fake()
    rc, doc = _cull(["query", "--db", db, "--template", "oob-write"], home)
    assert doc["status"] == "ok" and doc["total"] >= 1
    ev = doc["hits"][0]["properties"]["evidence"]
    assert ev["family"] == "CWE-787" and ev["write"] is not None and ev["access"] == "write"
    rc, doc = _cull(["query", "--db", db, "--template", "use-after-free"], home)
    assert doc["status"] == "ok" and doc["total"] >= 1
    assert doc["hits"][0]["properties"]["evidence"]["family"] in ("CWE-416", "CWE-415")


def test_the_use_after_free_template_runs_the_dangling_query_and_carries_sites():
    """1.9.0: as in `cull scan`, a dangling place comes back from engine mode,
    with the place's other access sites in the evidence."""
    from test_budget import FREE as PAIR
    dangling = dict(PAIR, use_kind="dangling", place="s->key", use_text="s->key",
                    relation="exits", function="reset", line=20, free_line=20,
                    sites={"store": "b.c:4", "read": "b.c:30,c.c:9", "free": "c.c:12"})
    home, db = _fake()
    rc, doc = _cull(["query", "--db", db, "--template", "use-after-free",
                     "--params", '{"function": "reset"}'], home,
                    evidence={"write": [], "free": [PAIR], "dangling": [dangling]})
    assert rc == 0 and doc["status"] == "ok" and doc["total"] == 1, doc
    life = doc["hits"][0]["properties"]["evidence"]["lifetime"]
    assert life["place"] == "s->key" and life["use_kind"] == "dangling"
    assert life["sites"] == {"store": ["b.c:4"], "read": ["b.c:30", "c.c:9"], "free": ["c.c:12"],
                             "totals": {"store": 1, "read": 2, "free": 1}}
