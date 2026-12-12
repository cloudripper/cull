"""The extension contract (`cull.packs`, `cull.sources`, `cull.auth`,
`cull.fetch`, `cull.home`): pinned sources, credentials from the environment
only, `cull fetch` into a relocatable home with `cull.lock`, the leak check,
and offline runs that load only from the home. No network: sources are local
folders, local git repositories, and HTTP served from this machine; a stand-in
`codeql` plays the engine."""
import _testpacks  # noqa: F401  (the tests' pack configuration)
import base64
import hashlib
import http.server
import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tarfile
import threading
import zipfile
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(os.path.dirname(HERE), "src")
sys.path.insert(0, SRC)
sys.path.insert(0, HERE)

import pytest                                                         # noqa: E402

from cull import auth, home as H, packs, sources as S                 # noqa: E402
from test_budget import FAKE, TREE                                   # noqa: E402

TOKEN = "ghp_" + "A1b2C3d4" * 5


# -- helpers --------------------------------------------------------------------

def _write(path, text):
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text)
    return str(p)


def _bare():
    return packs.load(use_env=False, use_entry_points=False)


FAKE_FETCH = r'''#!/usr/bin/env python3
import json, os, sys
args = sys.argv[1:]
log = os.environ.get("FAKE_LOG")
if log:
    with open(log, "a") as fh:
        fh.write(json.dumps({"argv": args, "stdin": sys.stdin.read()}) + "\n")
if args[:1] == ["version"]:
    print("2.27.6"); sys.exit(0)
if args[:2] == ["pack", "download"]:
    spec = args[2]; name, ver = spec.split("@"); ver = ver.lstrip("=")
    d = [a.split("=", 1)[1] for a in args if a.startswith("--dir=")][0]
    out = os.path.join(d, name, ver); os.makedirs(out, exist_ok=True)
    open(os.path.join(out, "qlpack.yml"), "w").write(
        "name: %s\nversion: %s\ncull:\n  kind: candidates\n  default: true\n" % (name, ver))
    open(os.path.join(out, "Q.ql"), "w").write("// q\n")
    sys.exit(0)
if args[:2] == ["pack", "install"]:
    open(os.path.join(args[2], "codeql-pack.lock.yml"), "w").write(
        "---\nlockVersion: 1.0.0\ndependencies:\n  acme/lib:\n    version: 2.0.1\ncompiled: false\n")
    sys.exit(0)
if args[:2] == ["resolve", "queries"]:
    print("[]"); sys.exit(0)
sys.exit(2)
'''


def _fake_codeql(tmp, script=FAKE_FETCH):
    home = Path(tmp) / "cq"
    home.mkdir(parents=True, exist_ok=True)
    exe = home / "codeql"
    exe.write_text(script)
    exe.chmod(exe.stat().st_mode | stat.S_IEXEC)
    for dep in ("codeql/cpp-queries", "codeql/java-queries", "codeql/cpp-all"):
        (home / "qlpacks" / dep / "9.9.9").mkdir(parents=True, exist_ok=True)
    return str(home)


def _cull(args, env=None, cwd=None):
    e = dict(os.environ, PYTHONPATH=SRC, CULL_CONFIG="")
    for k in ("CULL_PACKS", "CULL_FRONTENDS", "CULL_HOME", "GITHUB_TOKEN", "CULL_GITHUB_TOKEN"):
        e.pop(k, None)
    e.update(env or {})
    p = subprocess.run([sys.executable, "-m", "cull"] + list(args), env=e, cwd=cwd,
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    return p.returncode, p.stdout.decode(), p.stderr.decode()


def _plugin_wheel(path, name="acme_plug", version="1.4.0", api=1, entry="myformat"):
    """A pure-Python wheel carrying a front-end plugin."""
    di = "%s-%s.dist-info" % (name, version)
    body = ("from cull.frontend import Frontend\n"
            "class Plugin(Frontend):\n"
            + ("    plugin_api = %d\n" % api if api is not None else "")
            + "    @classmethod\n    def open(cls, path):\n        return cls()\n")
    files = {"%s/__init__.py" % name: body,
             di + "/METADATA": "Metadata-Version: 2.1\nName: %s\nVersion: %s\n" % (name, version),
             di + "/WHEEL": "Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
             di + "/entry_points.txt": "[cull.frontends]\n%s = %s:Plugin\n" % (entry, name)}
    record = "".join("%s,,\n" % n for n in files) + di + "/RECORD,,\n"
    files[di + "/RECORD"] = record
    with zipfile.ZipFile(path, "w") as zf:
        for n, t in files.items():
            zf.writestr(n, t)
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


class _Server:
    """Serve a directory over HTTP on this machine."""

    def __init__(self, root, auth_header=None):
        root = str(root)
        want = auth_header

        class Handler(http.server.SimpleHTTPRequestHandler):
            def __init__(self, *a, **k):
                super().__init__(*a, directory=root, **k)

            def do_GET(self):
                if want and self.headers.get("Authorization") != want:
                    self.send_error(401)
                    return
                return super().do_GET()

            def log_message(self, *a):
                pass

        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = "http://127.0.0.1:%d" % self.httpd.server_address[1]
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def close(self):
        self.httpd.shutdown()


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    for k in ("CULL_PACKS", "CULL_FRONTENDS", "CULL_HOME", "GITHUB_TOKEN", "CULL_GITHUB_TOKEN",
              "CULL_GITHUB_TOKEN_FILE", "CULL_REGISTRIES_AUTH", "CULL_REGISTRIES_AUTH_FILE"):
        monkeypatch.delenv(k, raising=False)
    yield
    packs.reset()


# -- sources ----------------------------------------------------------------------

SHA1 = "0123456789abcdef0123456789abcdef01234567"
SHA256 = "ab" * 32


@pytest.mark.parametrize("raw, kind, pin", [
    ("codeql:acme/cull-cwe787@1.2.3", "codeql", "1.2.3"),
    ("git+https://github.com/acme/packs.git@%s#path=cpp" % SHA1, "git", SHA1),
    ("git+ssh://git@github.com/acme/packs.git@%s" % SHA1, "git", SHA1),
    ("https://example.com/p/pack-1.0.tgz#sha256=%s" % SHA256, "tarball", SHA256),
    ("pypi:acme-cull-plugin==1.4.0", "pypi", "1.4.0"),
    ("https://example.com/w/acme_plug-1.4.0-py3-none-any.whl#sha256=%s" % SHA256, "wheel", SHA256),
    ("file:packs/mine", "file", None),
])
def test_every_source_form_parses_pinned(raw, kind, pin):
    src = S.parse(raw)
    assert src.kind == kind and src.pin == pin and src.pinned


@pytest.mark.parametrize("raw, why", [
    ("codeql:acme/p", "not pinned"),
    ("codeql:acme/p@^1.2", "exact version"),
    ("git+https://github.com/acme/p.git@feature/x", "not pinned"),
    ("git+https://github.com/acme/p.git", "not pinned"),
    ("https://example.com/p.tgz", "not pinned"),
    ("https://example.com/p.tgz#sha256=abc", "64"),
    ("pypi:acme", "not pinned"),
    ("pypi:acme>=1.0", "not pinned"),
    ("http://example.com/p.tgz#sha256=%s" % SHA256, "only https"),
    ("https://user:hunter22@example.com/p.tgz#sha256=%s" % SHA256, "credentials"),
    ("https://%s@example.com/p.tgz#sha256=%s" % (TOKEN, SHA256), "credentials"),
    ("https://example.com/p.tgz?access_token=x#sha256=%s" % SHA256, "credential-like"),
    ("git+https://x-access-token:%s@github.com/a/b.git@%s" % (TOKEN, SHA1), "credentials"),
    ("svn://example.com/x", "not one of"),
])
def test_unpinned_or_credentialled_sources_are_refused(raw, why):
    with pytest.raises(S.SourceError) as e:
        S.parse(raw)
    assert why in str(e.value)
    assert TOKEN not in str(e.value) and "hunter22" not in str(e.value)


def test_names_derive_from_sources():
    assert S.derived_name(S.parse("codeql:acme/x@1.0.0")) == "acme/x"
    assert S.derived_name(S.parse("git+https://h/a/packs.git@%s#path=cpp/writes" % SHA1)) == "writes"
    assert S.derived_name(S.parse("file:/srv/my-pack")) == "my-pack"


# -- configuration -----------------------------------------------------------------

def test_the_defaults_run_the_standard_suites_and_the_example_pack():
    cfg = packs.resolve(_bare(), fetch_missing=False)
    assert [p.name for p in cfg.candidate_packs("cpp")] == ["cpp-security-extended", "example-cpp"]
    assert [p.name for p in cfg.candidate_packs("java")] == ["java-security-extended"]
    # the example pack's kind, language and default come from its qlpack.yml cull: block
    ex = cfg.packs["example-cpp"]
    assert ex.kind == "candidates" and ex.default and ex.version == "1.0.0"
    assert all(cfg.evidence_pack(f) is None for f in ("CWE-787", "CWE-416", "CWE-476", "CWE-190"))


def _evidence_pack(root, name="acme/writes", families="[CWE-787]", api=1):
    _write(root / "qlpack.yml", "name: %s\nversion: 3.1.0\ncull:\n  api: %s\n  kind: evidence\n"
           "  families: %s\n" % (name, api, families))
    _write(root / "WriteEvidence.ql", "// stub\n")
    return root


def test_qlpack_cull_keys_fill_what_the_configuration_leaves_out(tmp_path):
    _evidence_pack(tmp_path / "ev")
    cfg = _write(tmp_path / "c.toml", '[[packs]]\nname = "w"\nsource = "file:ev"\n')
    c = packs.resolve(packs.load([cfg], use_env=False, use_entry_points=False), fetch_missing=False)
    assert c.evidence_dir("CWE-787") == (tmp_path / "ev").resolve()
    assert c.evidence_dir("CWE-125") == (tmp_path / "ev").resolve()
    assert c.packs["w"].version == "3.1.0"


def test_a_pack_for_another_contract_version_is_refused(tmp_path):
    _evidence_pack(tmp_path / "ev", api=2)
    cfg = _write(tmp_path / "c.toml", '[[packs]]\nname = "w"\nsource = "file:ev"\n')
    with pytest.raises(packs.PackError) as e:
        packs.resolve(packs.load([cfg], use_env=False, use_entry_points=False), fetch_missing=False)
    assert "cull api 2" in str(e.value)


@pytest.mark.parametrize("text, why", [
    ('[[packs]]\nname = "x"\n', "no source"),
    ('[[packs]]\nname = "x"\nsource = "codeql:a/b"\n', "not pinned"),
    ('[[packs]]\nname = "x"\nsource = "file:."\nkind = "weird"\n', "kind must be"),
    ('[[packs]]\nname = "x"\nsource = "file:."\nlanguage = "cobol"\n', "language"),
    ('[[packs]]\nname = "x"\nsource = "file:."\nfamilies = ["CWE-79"]\n', "no evidence reader"),
    ('[[packs]]\nname = "x"\nsource = "file:."\npath = "../out"\n', "inside the source"),
    ('[[pack]]\nname = "x"\n', "unknown key"),
    ('[[frontends]]\nentry = "nocolon"\n', "module:Class"),
    ('[[frontends]]\nname = "x"\n', "a source, an entry"),
])
def test_a_bad_configuration_is_an_error_that_says_what(tmp_path, text, why):
    f = _write(tmp_path / "bad.toml", text)
    with pytest.raises(packs.PackError) as e:
        packs.load([f], use_env=False, use_entry_points=False)
    assert why in str(e.value)


def test_env_shorthands_add_packs_and_frontends(tmp_path, monkeypatch):
    _evidence_pack(tmp_path / "ev")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("CULL_PACKS", "file:ev  mine=codeql:acme/q@1.0.0")
    monkeypatch.setenv("CULL_FRONTENDS", "myformat=pypi:acme-plug==1.4.0")
    cfg = packs.load(use_entry_points=False)
    assert "environment" in cfg.sources
    assert cfg.packs["ev"].source.kind == "file" and cfg.packs["ev"].default is True
    assert cfg.packs["mine"].source.pin == "1.0.0"
    assert cfg.frontends["myformat"].source.raw == "pypi:acme-plug==1.4.0"


def test_an_entry_point_contributes_packs(tmp_path, monkeypatch):
    pack = tmp_path / "p"
    _write(pack / "qlpack.yml", "name: acme/p\nversion: 1.0.0\n")

    class EP:
        name = "acme"

        def load(self):
            return lambda: {"packs": [{"name": "acme-ep", "source": "file:" + str(pack),
                                       "default": True}]}

    monkeypatch.setattr(packs, "_entry_points", lambda: [EP()])
    cfg = packs.resolve(packs.load(use_env=False), fetch_missing=False)
    assert "entry point acme" in cfg.sources
    assert "acme-ep" in [p.name for p in cfg.candidate_packs("cpp")]


def test_an_unknown_extra_queries_name_stops_the_scan(tmp_path):
    rc, _out, err = _cull(["scan", "--extra-queries", "redos", "--quiet", str(tmp_path)],
                          env={"CULL_CODEQL_HOME": _fake_codeql(tmp_path, FAKE)})
    assert rc == 2 and "no pack named 'redos'" in err


# -- authentication ------------------------------------------------------------------

def test_the_token_comes_from_env_then_file_then_github_token(tmp_path, monkeypatch):
    monkeypatch.setenv("GITHUB_TOKEN", "fallback-token")
    assert auth.github_token() == "fallback-token"
    f = _write(tmp_path / "tok", TOKEN + "\n")
    monkeypatch.setenv("CULL_GITHUB_TOKEN_FILE", f)
    assert auth.github_token() == TOKEN
    monkeypatch.setenv("CULL_GITHUB_TOKEN", "direct-token")
    assert auth.github_token() == "direct-token"


def test_codeql_gets_credentials_on_stdin_never_argv(monkeypatch):
    monkeypatch.setenv("CULL_GITHUB_TOKEN", TOKEN)
    flags, stdin = auth.codeql_auth()
    assert flags == ["--github-auth-stdin"] and stdin == TOKEN.encode()
    monkeypatch.setenv("CULL_REGISTRIES_AUTH", "https://containers.ghe.example/v2/=ghe-secret-1")
    flags, stdin = auth.codeql_auth()
    assert flags == ["--registries-auth-stdin"]
    assert stdin.decode() == ("https://containers.ghe.example/v2/=ghe-secret-1,"
                              "https://ghcr.io/v2/=" + TOKEN)
    from cull import engine
    argv, _ = engine.argv(["codeql", "pack", "download", "a/b@1.0.0"])
    assert not any(TOKEN in a or "ghe-secret-1" in a for a in argv)


def test_git_gets_an_extraheader_for_github_only(monkeypatch):
    monkeypatch.setenv("CULL_GITHUB_TOKEN", TOKEN)
    env = auth.git_env("https://github.com/acme/p.git", base={})
    assert env["GIT_CONFIG_KEY_0"] == "http.https://github.com/.extraheader"
    assert base64.b64decode(env["GIT_CONFIG_VALUE_0"].split()[-1]).decode() == \
        "x-access-token:" + TOKEN
    assert "GIT_CONFIG_COUNT" not in auth.git_env("https://gitlab.example/a/p.git", base={})
    assert "GIT_CONFIG_COUNT" not in auth.git_env("ssh://git@github.com/a/p.git", base={})


def test_git_gets_the_netrc_entry_for_other_https_hosts(tmp_path, monkeypatch):
    n = _write(tmp_path / "netrc", "machine git.internal login ci password git-pw-42\n")
    os.chmod(n, 0o600)
    monkeypatch.setenv("NETRC", n)
    env = auth.git_env("https://git.internal/sec/packs.git", base={})
    assert env["GIT_CONFIG_KEY_0"] == "http.https://git.internal/.extraheader"
    assert base64.b64decode(env["GIT_CONFIG_VALUE_0"].split()[-1]).decode() == "ci:git-pw-42"
    assert auth.mask(env["GIT_CONFIG_VALUE_0"]).endswith("***")


def test_output_masks_every_known_credential(monkeypatch):
    monkeypatch.setenv("CULL_GITHUB_TOKEN", TOKEN)
    auth.github_token()
    buf = io.StringIO()
    auth.MaskingStream(buf).write("token %s in a message\n" % TOKEN)
    assert TOKEN not in buf.getvalue() and "***" in buf.getvalue()


def test_netrc_authenticates_cull_downloads(tmp_path, monkeypatch):
    n = _write(tmp_path / "netrc", "machine files.example login bot password s3cr3t-pw\n")
    os.chmod(n, 0o600)
    monkeypatch.setenv("NETRC", n)
    hdr = auth.http_headers("https://files.example/p.tgz")["Authorization"]
    assert base64.b64decode(hdr.split()[1]).decode() == "bot:s3cr3t-pw"
    assert auth.mask("pw s3cr3t-pw") == "pw ***"


# -- fetch, the lock, offline ----------------------------------------------------------

def _config(tmp_path, body):
    return _write(tmp_path / "cull.toml", body)


def test_fetch_writes_a_relocatable_home_and_offline_runs_from_it(tmp_path):
    _evidence_pack(tmp_path / "ev")
    cfg = _config(tmp_path, '[[packs]]\nname = "writes"\nsource = "file:ev"\n')
    cq = _fake_codeql(tmp_path)
    home = tmp_path / "home"
    rc, _o, err = _cull(["fetch", "--home", str(home), "--config", cfg, "--strict"],
                        env={"CULL_CODEQL_HOME": cq})
    assert rc == 0, err
    lock = json.loads((home / "cull.lock").read_text())
    w = [p for p in lock["packs"] if p["name"] == "writes"][0]
    assert w["kind"] == "evidence" and w["families"] == ["CWE-787"]
    assert not os.path.isabs(w["root"]) and w["root"].startswith("packs/")
    assert w["dependencies"] == {".": {}} or isinstance(w["dependencies"], dict)
    assert lock["codeql"] == "2.27.6"
    assert str(home) not in (home / "cull.lock").read_text()
    # relocate it, then run offline from the copy
    moved = tmp_path / "elsewhere" / "h"
    shutil.copytree(home, moved)
    shutil.rmtree(home)
    rc, out, err = _cull(["check", "--offline", "--strict", "--home", str(moved)],
                         env={"CULL_CODEQL_HOME": cq})
    assert rc == 0, err
    rc, out, err = _cull(["version", "--json", "--offline", "--home", str(moved)],
                         env={"CULL_CODEQL_HOME": cq})
    doc = json.loads(out)
    assert doc["offline"] and doc["cull-core"]["version"] == "1.0.0"
    assert {p["name"] for p in doc["packs"]} >= {"writes", "example-cpp"}
    assert [p for p in doc["packs"] if p["name"] == "writes"][0]["version"] == "3.1.0"


def test_offline_fails_loudly_when_the_home_is_missing_something(tmp_path):
    rc, _o, err = _cull(["scan", "--offline", "--home", str(tmp_path / "none"), str(tmp_path)])
    assert rc == 2 and "no cull home" in err
    home = tmp_path / "home"
    rc, _o, err = _cull(["fetch", "--home", str(home)], env={"CULL_CODEQL_HOME": _fake_codeql(tmp_path)})
    assert rc == 0, err
    victim = next((home / "packs").iterdir())
    (victim / "qlpack.yml").write_text("name: tampered\n")
    rc, _o, err = _cull(["check", "--offline", "--home", str(home)])
    assert rc == 1 and "changed since `cull fetch`" in err
    rc, _o, err = _cull(["scan", "--offline", "--home", str(home), "--quiet", str(tmp_path)])
    assert rc == 2 and "changed since `cull fetch`" in err
    shutil.rmtree(victim)
    rc, _o, err = _cull(["check", "--offline", "--home", str(home)])
    assert rc == 1 and "is missing" in err


def test_locked_needs_a_lock_and_a_matching_configuration(tmp_path):
    cq = _fake_codeql(tmp_path)
    home = tmp_path / "home"
    rc, _o, err = _cull(["fetch", "--home", str(home), "--locked"], env={"CULL_CODEQL_HOME": cq})
    assert rc == 3 and "no lock" in err
    lock = tmp_path / "repo" / "cull.lock"
    rc, _o, err = _cull(["fetch", "--home", str(home), "--lock", str(lock)], env={"CULL_CODEQL_HOME": cq})
    assert rc == 0 and lock.is_file()
    before = lock.read_text()
    rc, _o, err = _cull(["fetch", "--home", str(home), "--lock", str(lock), "--locked", "--strict"],
                        env={"CULL_CODEQL_HOME": cq})
    assert rc == 0, err
    assert lock.read_text() == before and (home / "cull.lock").read_text() == before
    _write(tmp_path / "x" / "qlpack.yml", "name: acme/x\nversion: 1.0.0\n")
    cfg = _config(tmp_path, '[[packs]]\nname = "x"\nsource = "file:x"\n')
    rc, _o, err = _cull(["fetch", "--home", str(home), "--lock", str(lock), "--locked",
                         "--config", cfg], env={"CULL_CODEQL_HOME": cq})
    assert rc == 3 and "not in the lock" in err


def test_an_unpinned_source_stops_fetch_before_anything_is_fetched(tmp_path):
    cfg = _config(tmp_path, '[[packs]]\nname = "x"\nsource = "codeql:acme/x"\n')
    rc, _o, err = _cull(["fetch", "--home", str(tmp_path / "h"), "--config", cfg])
    assert rc == 2 and "not pinned" in err and not (tmp_path / "h").exists()


def test_a_codeql_pack_downloads_with_the_token_on_stdin(tmp_path):
    cq = _fake_codeql(tmp_path)
    log = tmp_path / "log.jsonl"
    cfg = _config(tmp_path, '[[packs]]\nname = "q"\nsource = "codeql:acme/cpp-queries@1.2.3"\n')
    home = tmp_path / "home"
    rc, out, err = _cull(["fetch", "--home", str(home), "--config", cfg],
                         env={"CULL_CODEQL_HOME": cq, "FAKE_LOG": str(log), "CULL_GITHUB_TOKEN": TOKEN})
    assert rc == 0, err
    calls = [json.loads(x) for x in log.read_text().splitlines()]
    dl = [c for c in calls if c["argv"][:2] == ["pack", "download"]][0]
    assert "--github-auth-stdin" in dl["argv"] and dl["stdin"] == TOKEN
    assert any(a.startswith("--common-caches=%s" % home) for a in dl["argv"])
    assert not any(TOKEN in a for c in calls for a in c["argv"])
    lock = json.loads((home / "cull.lock").read_text())
    q = [p for p in lock["packs"] if p["name"] == "q"][0]
    assert q["resolved"] == "1.2.3" and q["version"] == "1.2.3" and q["default"] is True
    assert TOKEN not in (home / "cull.lock").read_text() + out + err


def test_a_git_source_is_checked_out_at_its_commit(tmp_path):
    repo = tmp_path / "repo"
    _evidence_pack(repo / "cpp" / "writes")
    run = lambda *a: subprocess.run(["git"] + list(a), cwd=str(repo), check=True,  # noqa: E731
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    run("init", "-q")
    run("-c", "user.name=t", "-c", "user.email=t@example.invalid", "add", ".")
    run("-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "-m", "x")
    sha = run("rev-parse", "HEAD").stdout.decode().strip()
    (repo / "cpp" / "writes" / "WriteEvidence.ql").write_text("// moved on\n")
    run("-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-qam", "y")
    cfg = _config(tmp_path, '[[packs]]\nname = "w"\nsource = "git+file://%s@%s#path=cpp/writes"\n'
                  % (repo, sha))
    home = tmp_path / "home"
    rc, _o, err = _cull(["fetch", "--home", str(home), "--config", cfg],
                        env={"CULL_CODEQL_HOME": _fake_codeql(tmp_path)})
    assert rc == 0, err
    lock = json.loads((home / "cull.lock").read_text())
    w = [p for p in lock["packs"] if p["name"] == "w"][0]
    assert w["resolved"] == sha and w["kind"] == "evidence"
    assert (home / w["root"] / "WriteEvidence.ql").read_text() == "// stub\n"


def _tarball(path, members):
    with tarfile.open(path, "w:gz") as tf:
        for name, text in members.items():
            data = text.encode()
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def test_a_tarball_is_verified_against_its_pin_and_extracted_safely(tmp_path):
    srv_dir = tmp_path / "srv"
    srv_dir.mkdir()
    good = _tarball(srv_dir / "p.tgz", {"p/qlpack.yml": "name: acme/p\nversion: 0.3.0\n",
                                        "p/Q.ql": "// q\n"})
    _tarball(srv_dir / "evil.tgz", {"../../escape.txt": "x"})
    srv = _Server(srv_dir)
    cq = _fake_codeql(tmp_path)
    try:
        for name, sha, want_rc, want in [("p.tgz", good, 0, ""), ("p.tgz", "0" * 64, 3, "does not match"),
                                         ("evil.tgz", None, 3, "refusing")]:
            if sha is None:
                sha = hashlib.sha256((srv_dir / name).read_bytes()).hexdigest()
            cfg = _config(tmp_path, '[[packs]]\nname = "p"\nsource = "%s/%s#sha256=%s"\n'
                          % (srv.url, name, sha))
            rc, _o, err = _cull(["fetch", "--home", str(tmp_path / ("h-" + name + sha[:4])),
                                 "--config", cfg], env={"CULL_CODEQL_HOME": cq})
            assert rc == want_rc and want in err, (name, err)
        assert not (tmp_path / "escape.txt").exists()
    finally:
        srv.close()


def test_a_front_end_plugin_wheel_from_a_private_index_runs_offline(tmp_path):
    idx = tmp_path / "index" / "acme-plug"
    idx.mkdir(parents=True)
    whl = "acme_plug-1.4.0-py3-none-any.whl"
    sha = _plugin_wheel(idx / whl)
    (idx / "index.html").write_text('<a href="%s#sha256=%s">%s</a>' % (whl, sha, whl))
    want = "Basic " + base64.b64encode(b"bot:idx-pass-77").decode()
    srv = _Server(tmp_path / "index", auth_header=want)
    netrc = _write(tmp_path / "netrc", "machine 127.0.0.1 login bot password idx-pass-77\n")
    os.chmod(netrc, 0o600)
    cfg = _config(tmp_path, '[[frontends]]\nname = "myformat"\nsource = "pypi:acme-plug==1.4.0"\n')
    home = tmp_path / "home"
    env = {"CULL_CODEQL_HOME": _fake_codeql(tmp_path), "NETRC": netrc,
           "CULL_PYPI_INDEX_URL": srv.url + "/"}
    try:
        rc, out, err = _cull(["fetch", "--home", str(home), "--config", cfg, "--strict"], env=env)
    finally:
        srv.close()
    assert rc == 0, err
    lock = json.loads((home / "cull.lock").read_text())
    fe = lock["frontends"][0]
    assert fe["name"] == "myformat" and fe["entry"] == "acme_plug:Plugin"
    assert fe["plugin_api"] == 1 and fe["version"] == "1.4.0" and fe["sha256"] == sha
    assert "idx-pass-77" not in (home / "cull.lock").read_text() + out + err
    # offline: only the home's site/, nothing installed in this environment
    rc, out, err = _cull(["version", "--json", "--offline", "--home", str(home)])
    doc = json.loads(out)
    plug = [f for f in doc["frontends"] if f["name"] == "myformat"][0]
    assert plug["version"] == "1.4.0" and plug["plugin_api"] == 1
    assert plug["source"] == "pypi:acme-plug==1.4.0" and not plug.get("error")


def test_a_wheel_url_plugin_without_a_plugin_api_is_refused(tmp_path):
    srv_dir = tmp_path / "w"
    srv_dir.mkdir()
    sha = _plugin_wheel(srv_dir / "acme_plug-2.0.0-py3-none-any.whl", version="2.0.0", api=None)
    srv = _Server(srv_dir)
    cfg = _config(tmp_path, '[[frontends]]\nsource = "%s/acme_plug-2.0.0-py3-none-any.whl#sha256=%s"\n'
                  % (srv.url, sha))
    try:
        rc, _o, err = _cull(["fetch", "--home", str(tmp_path / "h"), "--config", cfg],
                            env={"CULL_CODEQL_HOME": _fake_codeql(tmp_path)})
    finally:
        srv.close()
    assert rc == 3 and "declares no plugin_api" in err


def test_the_leak_check_fails_a_home_that_holds_a_credential(tmp_path):
    pack = tmp_path / "p"
    _write(pack / "qlpack.yml", "name: acme/p\nversion: 1.0.0\n")
    _write(pack / "notes.txt", "debug: token=%s\n" % TOKEN)
    cfg = _config(tmp_path, '[[packs]]\nname = "p"\nsource = "file:p"\n')
    rc, out, err = _cull(["fetch", "--home", str(tmp_path / "h"), "--config", cfg],
                         env={"CULL_CODEQL_HOME": _fake_codeql(tmp_path), "CULL_GITHUB_TOKEN": TOKEN})
    assert rc == 4 and "holds a credential" in err
    assert TOKEN not in out + err
    # without the token in the environment, a token-shaped string is a warning,
    # and an error under --strict
    rc, _o, err = _cull(["fetch", "--home", str(tmp_path / "h2"), "--config", cfg],
                        env={"CULL_CODEQL_HOME": _fake_codeql(tmp_path)})
    assert rc == 0 and "token-shaped" in err
    rc, _o, err = _cull(["fetch", "--home", str(tmp_path / "h3"), "--config", cfg, "--strict"],
                        env={"CULL_CODEQL_HOME": _fake_codeql(tmp_path)})
    assert rc == 4


def test_strict_needs_codeql_to_pin_dependencies(tmp_path):
    rc, _o, err = _cull(["fetch", "--home", str(tmp_path / "h"), "--strict"],
                        env={"CULL_CODEQL_HOME": str(tmp_path / "nothing"), "PATH": "/usr/bin:/bin"})
    assert rc == 3 and "--strict" in err


def test_an_offline_scan_uses_the_homes_caches_and_packs(tmp_path):
    """The scan's codeql calls carry --common-caches and --additional-packs
    pointing into the home, and the scan reads nothing outside it."""
    cq = _fake_codeql(tmp_path)
    home = tmp_path / "home"
    rc, _o, err = _cull(["fetch", "--home", str(home)], env={"CULL_CODEQL_HOME": cq})
    assert rc == 0, err
    scan_cq = _fake_codeql(tmp_path / "scan", FAKE.replace(
        "args = sys.argv[1:]\n",
        "args = sys.argv[1:]\nopen(os.environ['FAKE_LOG'], 'a').write(json.dumps(args) + '\\n')\n", 1))
    tree = tmp_path / "src"
    for n, t in TREE.items():
        _write(tree / n, t)
    log = tmp_path / "scan.log"
    rc, _o, err = _cull(["scan", "--offline", "--home", str(home), "--build", "true", "--quiet",
                         "--codeql-db", str(tmp_path / "db"), "--format", "json",
                         "--out", str(tmp_path / "o.json"), str(tree)],
                        env={"CULL_CODEQL_HOME": scan_cq, "FAKE_LOG": str(log),
                             "FAKE_EVIDENCE": json.dumps({"write": [], "free": []})})
    assert rc in (0, 1), err
    calls = [json.loads(x) for x in log.read_text().splitlines()]
    analyses = [c for c in calls if c[:2] == ["database", "analyze"]]
    assert analyses
    for c in analyses:
        assert "--common-caches=%s" % (home / "codeql") in c
        assert "--additional-packs=%s" % (home / "packs") in c
        targets = [a for a in c[3:] if not a.startswith("-")]
        assert all(t.startswith(str(home)) for t in targets), targets


def test_the_plugin_api_is_checked():
    from cull import frontend as F

    class Old(F.Frontend):
        plugin_api = 99

    class Good(F.Frontend):
        plugin_api = F.PLUGIN_API

    with pytest.raises(F.FrontendError):
        F.check_class("old", Old)
    with pytest.raises(F.FrontendError):
        F.check_class("bare", type("Bare", (F.Frontend,), {}))
    assert F.check_class("good", Good) is Good


def test_cull_version_json_lists_core_packs_and_plugins(tmp_path):
    rc, out, _e = _cull(["version", "--json"])
    doc = json.loads(out)
    assert doc["schema"] == "cull-version/v1"
    assert doc["cull-core"] == {"version": "1.0.0", "plugin_api": 1, "lock_version": 1}
    ex = [p for p in doc["packs"] if p["name"] == "example-cpp"][0]
    assert ex["version"] == "1.0.0" and ex["source"] == "file:../qlpacks/example-cpp"


def test_cull_packs_lists_what_is_configured():
    rc, out, _e = _cull(["packs"])
    assert rc == 0 and "cpp-security-extended" in out and "example-cpp" in out
    assert "front-end plugins: none" in out


# -- unchanged behaviour on the default configuration -----------------------------------

def _scan_without_evidence(extra=(), config=""):
    import tempfile
    tmp = tempfile.mkdtemp()
    home = _fake_codeql(tmp, FAKE)
    tree = os.path.join(tmp, "src")
    for name, text in TREE.items():
        _write(os.path.join(tree, name), text)
    out = os.path.join(tmp, "out")
    rc, _o, _e = _cull(["scan", "--codeql-db", os.path.join(tmp, "db"), "--build", "true",
                        "--format", "json", "--min-confidence", "0", "--quiet", "--out", out]
                       + list(extra) + [tree],
                       env={"CULL_CODEQL_HOME": home, "CULL_CONFIG": config,
                            "FAKE_EVIDENCE": json.dumps({"write": [], "free": []})})
    return rc, (json.load(open(out)) if os.path.exists(out) else None), tmp


def test_with_no_evidence_pack_the_defaults_run_on_the_database():
    rc, doc, tmp = _scan_without_evidence()
    assert doc is not None, rc
    stages = {s["stage"]: s["fate"] for s in doc["analysis"]["stages"]}
    assert stages == {"cpp-security-extended": "landed", "example-cpp": "landed"}
    inside = [f for f in doc["findings"] if f["operation"].startswith("alert (") and f["line"] == 4]
    assert inside and inside[0]["function"] == "parse"
    assert any(f["verdict"] == "REPORT" and f["function"] == "parse" for f in doc["findings"])
    assert rc == 1


def test_no_default_packs_runs_only_what_is_named():
    rc, doc, _ = _scan_without_evidence(["--no-default-packs", "--extra-queries",
                                         "cpp-code-scanning"])
    assert [s["stage"] for s in doc["analysis"]["stages"]] == ["cpp-code-scanning"]


def test_java_runs_the_java_candidate_packs_only():
    rc, doc, _ = _scan_without_evidence(["--language", "java"])
    assert doc is not None, rc
    assert [s["stage"] for s in doc["analysis"]["stages"]] == ["java-security-extended"]
    assert all(f["operation"].startswith("alert (") for f in doc["findings"])


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q"]))


# -- several front-end plugins, several packs: the deliberate rules -------------------

def _plugin_tree(root, dist, module, entries, version="1.0.0"):
    """A front-end plugin source tree: pyproject.toml with cull.frontends entry
    points, and a module whose plugins write a marker when a scan opens them."""
    eps = "".join('%s = "%s:%s"\n' % (n, module, cls) for n, cls in entries.items())
    _write(root / "pyproject.toml", '[project]\nname = "%s"\nversion = "%s"\n\n'
           '[project.entry-points."cull.frontends"]\n%s' % (dist, version, eps))
    body = "import os\nfrom cull.frontend import Frontend\n"
    for n, cls in entries.items():
        body += ("class %s(Frontend):\n    plugin_api = 1\n    @classmethod\n"
                 "    def open(cls, path):\n"
                 "        open(os.environ['PLUGIN_MARK'], 'a').write('%s\\n')\n"
                 "        return cls()\n" % (cls, n))
    _write(root / ("%s.py" % module), body)
    return root


def _scan_with(tmp_path, args, env):
    tree = tmp_path / "src"
    for n, t in TREE.items():
        _write(tree / n, t)
    mark = tmp_path / "opened.txt"
    e = {"CULL_CODEQL_HOME": _fake_codeql(tmp_path, FAKE), "PLUGIN_MARK": str(mark),
         "FAKE_EVIDENCE": json.dumps({"write": [], "free": []})}
    e.update(env)
    rc, out, err = _cull(["scan", "--codeql-db", str(tmp_path / "db"), "--build", "true",
                          "--quiet", "--format", "json", "--out", str(tmp_path / "o.json")]
                         + list(args) + [str(tree)], env=e)
    opened = mark.read_text().split() if mark.exists() else []
    return rc, err, opened


def test_one_plugin_then_two_and_from_selects_exactly_one(tmp_path):
    a = _plugin_tree(tmp_path / "a", "acme-a", "plug_a", {"aformat": "A"})
    b = _plugin_tree(tmp_path / "b", "acme-b", "plug_b", {"bformat": "B"})
    one = _config(tmp_path, '[[frontends]]\nsource = "file:a"\n')
    rc, out, _e = _cull(["version", "--json", "--config", one])
    assert [f["name"] for f in json.loads(out)["frontends"]] == ["aformat"]
    # two: one from the configuration, one from CULL_FRONTENDS
    env = {"CULL_FRONTENDS": "file:%s" % b}
    rc, out, _e = _cull(["version", "--json", "--config", one], env=env)
    assert [f["name"] for f in json.loads(out)["frontends"]] == ["aformat", "bformat"]
    # the scan uses exactly the plugin --from names, and only it is opened
    rc, err, opened = _scan_with(tmp_path, ["--config", one, "--from", "bformat"], env)
    assert rc in (0, 1), err
    assert opened == ["bformat"]
    # no --from: no plugin is used, whatever is configured
    (tmp_path / "opened.txt").unlink()
    rc, err, opened = _scan_with(tmp_path, ["--config", one], env)
    assert rc in (0, 1) and opened == []
    del a


def test_from_given_twice_is_an_error(tmp_path):
    rc, _o, err = _cull(["scan", "--from", "a", "--from", "b", str(tmp_path)])
    assert rc == 2 and "--from is given twice" in err


def test_two_plugins_with_one_name_from_different_sources_are_refused(tmp_path):
    _plugin_tree(tmp_path / "a", "acme-a", "plug_a", {"myformat": "A"})
    _plugin_tree(tmp_path / "b", "acme-b", "plug_b", {"myformat": "B"})
    cfg = _config(tmp_path, '[[frontends]]\nsource = "file:a"\n\n[[frontends]]\nsource = "file:b"\n')
    rc, _o, err = _cull(["fetch", "--home", str(tmp_path / "h"), "--config", cfg],
                        env={"CULL_CODEQL_HOME": _fake_codeql(tmp_path)})
    assert rc == 2 and "two front-end plugins are named myformat" in err
    rc, err, _opened = _scan_with(tmp_path, ["--config", cfg, "--from", "myformat"], {})
    assert rc == 2 and "two front-end plugins are named myformat" in err


def test_a_later_layer_replaces_a_plugin_by_name(tmp_path):
    _plugin_tree(tmp_path / "a", "acme-a", "plug_a", {"myformat": "A"})
    _plugin_tree(tmp_path / "b", "acme-b", "plug_b", {"myformat": "B"})
    env_layer = {"CULL_FRONTENDS": "myformat=file:%s" % (tmp_path / "a")}
    cfg = _config(tmp_path, '[[frontends]]\nname = "myformat"\nsource = "file:b"\n')
    rc, err, opened = _scan_with(tmp_path, ["--config", cfg, "--from", "myformat"], env_layer)
    assert rc in (0, 1), err
    assert opened == ["myformat"]
    rc, out, _e = _cull(["version", "--json", "--config", cfg], env=env_layer)
    (only,) = [f for f in json.loads(out)["frontends"] if f["name"] == "myformat"]
    assert only["source"] == "file:b"


def test_one_name_twice_in_one_configuration_is_an_error(tmp_path):
    cfg = _config(tmp_path, '[[frontends]]\nname = "x"\nentry = "m:A"\n\n'
                            '[[frontends]]\nname = "x"\nentry = "m:B"\n')
    rc, _o, err = _cull(["packs", "--config", cfg])
    assert rc == 2 and "declared twice in one configuration" in err
    cfg = _config(tmp_path, '[[packs]]\nname = "p"\nsource = "file:."\n\n'
                            '[[packs]]\nname = "p"\nsource = "file:.."\n')
    rc, _o, err = _cull(["packs", "--config", cfg])
    assert rc == 2 and "declared twice in one configuration" in err


def test_two_installed_distributions_with_one_plugin_name_are_ambiguous(monkeypatch):
    from cull import frontend as F

    class EP:
        def __init__(self, value):
            self.name, self.value, self.dist = "myformat", value, None

        def load(self):
            raise AssertionError("an ambiguous name must not be loaded")

    monkeypatch.setattr(F, "_entry_points", lambda: [EP("a_mod:P"), EP("b_mod:P")])
    packs.reset()
    with pytest.raises(F.FrontendError) as e:
        F.load_class("myformat")
    assert "more than one installed package" in str(e.value)
    assert "a_mod:P" in str(e.value) and "b_mod:P" in str(e.value)


def test_several_packs_run_together_in_declaration_order(tmp_path):
    for n in ("one", "two", "three"):
        _write(tmp_path / n / "qlpack.yml", "name: acme/%s\nversion: 1.0.0\n" % n)
        _write(tmp_path / n / ("%s.qls" % n), "- queries: .\n")
    cfg = _config(tmp_path, "".join(
        '[[packs]]\nname = "%s"\nsource = "file:%s"\npath = "%s.qls"\ndefault = true\n\n'
        % (n, n, n) for n in ("three", "one", "two")))
    tree = tmp_path / "src"
    for n, t in TREE.items():
        _write(tree / n, t)
    rc, _o, err = _cull(["scan", "--codeql-db", str(tmp_path / "db"), "--build", "true", "--quiet",
                         "--format", "json", "--out", str(tmp_path / "o.json"), "--config", cfg,
                         "--min-confidence", "0", str(tree)],
                        env={"CULL_CODEQL_HOME": _fake_codeql(tmp_path, FAKE),
                             "FAKE_EVIDENCE": json.dumps({"write": [], "free": []})})
    doc = json.loads((tmp_path / "o.json").read_text())
    stages = [s["stage"] for s in doc["analysis"]["stages"]]
    assert stages == ["cpp-security-extended", "example-cpp", "three", "one", "two"]
    # the fake reports one rule per suite at the same two lines: every pack's
    # rule is kept (different rules), and the same rule at the same place once
    rules = [f["mechanism"] for f in doc["findings"] if f["operation"].startswith("alert")]
    assert sorted(set(rules)) == ["fake/cpp-security-extended", "fake/example-cpp", "fake/one",
                                  "fake/three", "fake/two"]
    assert len(rules) == len({(f["mechanism"], f["line"]) for f in doc["findings"]
                              if f["operation"].startswith("alert")})


def test_the_same_rule_at_the_same_place_from_two_packs_is_kept_once():
    from cull import external as X
    rule = {"id": "acme/overflow", "properties": {"security-severity": "8.0", "precision": "high",
                                                  "tags": ["external/cwe/cwe-190"]}}
    res = {"ruleId": "acme/overflow", "message": {"text": "m"},
           "locations": [{"physicalLocation": {"artifactLocation": {"uri": "a.c"},
                                               "region": {"startLine": 4}}}]}
    doc = {"runs": [{"tool": {"driver": {"rules": [rule]}}, "results": [res]}]}
    seen = set()
    first = X.records_from_sarif(doc, "pack-one", {}, seen=seen)
    second = X.records_from_sarif(doc, "pack-two", {}, seen=seen)
    assert len(first) == 1 and second == []
    assert first[0]["external"]["stage"] == "pack-one"


def test_two_sources_of_one_codeql_pack_are_refused_one_source_twice_is_fine(tmp_path):
    for d in ("a", "b"):
        _write(tmp_path / d / "qlpack.yml", "name: acme/same\nversion: 1.0.0\n")
        _write(tmp_path / d / "s1.qls", "- queries: .\n")
        _write(tmp_path / d / "s2.qls", "- queries: .\n")
    ok = _config(tmp_path, '[[packs]]\nname = "s1"\nsource = "file:a"\npath = "s1.qls"\n\n'
                           '[[packs]]\nname = "s2"\nsource = "file:a"\npath = "s2.qls"\n')
    cq = _fake_codeql(tmp_path)
    rc, _o, err = _cull(["fetch", "--home", str(tmp_path / "h1"), "--config", ok], env={"CULL_CODEQL_HOME": cq})
    assert rc == 0, err
    lock = json.loads((tmp_path / "h1" / "cull.lock").read_text())
    roots = {p["root"] for p in lock["packs"] if p["name"] in ("s1", "s2")}
    assert len(roots) == 1                              # fetched once, shared
    bad = _config(tmp_path, '[[packs]]\nname = "s1"\nsource = "file:a"\npath = "s1.qls"\n\n'
                            '[[packs]]\nname = "s2"\nsource = "file:b"\npath = "s2.qls"\n')
    rc, _o, err = _cull(["fetch", "--home", str(tmp_path / "h2"), "--config", bad], env={"CULL_CODEQL_HOME": cq})
    assert rc == 2 and "CodeQL pack acme/same comes from more than one source" in err
    rc, _o, err = _cull(["scan", "--quiet", "--config", bad, str(tmp_path)], env={"CULL_CODEQL_HOME": cq})
    assert rc == 2 and "acme/same" in err


def test_two_evidence_packs_for_one_family_are_refused(tmp_path):
    _evidence_pack(tmp_path / "e1", name="acme/e1")
    _evidence_pack(tmp_path / "e2", name="acme/e2")
    cfg = _config(tmp_path, '[[packs]]\nname = "w1"\nsource = "file:e1"\n\n'
                            '[[packs]]\nname = "w2"\nsource = "file:e2"\n')
    with pytest.raises(packs.PackError) as e:
        packs.resolve(packs.load([cfg], use_env=False, use_entry_points=False), fetch_missing=False)
    assert "w1 and w2 all claim CWE-787" in str(e.value)
    # a later layer that reuses the name replaces the pack instead
    later = _write(tmp_path / "later.toml", '[[packs]]\nname = "w1"\nsource = "file:e2"\n')
    first = _write(tmp_path / "first.toml", '[[packs]]\nname = "w1"\nsource = "file:e1"\n')
    c = packs.resolve(packs.load([first, later], use_env=False, use_entry_points=False),
                      fetch_missing=False)
    assert c.evidence_dir("CWE-787") == (tmp_path / "e2").resolve()


def test_netrc_must_be_a_path(tmp_path):
    secret = "Sup3rSecretNetrcPw"
    rc, out, err = _cull(["fetch", "--home", str(tmp_path / "h")],
                         env={"NETRC": "machine example.com login bot password %s" % secret})
    assert rc == 2 and "NETRC holds the secret itself, not a path" in err
    assert secret not in out + err
    rc, _o, err = _cull(["fetch", "--home", str(tmp_path / "h")], env={"NETRC": str(tmp_path / "none")})
    assert rc == 2 and "is not a readable file" in err
    rc, _o, err = _cull(["fetch", "--home", str(tmp_path / "h")],
                        env={"CULL_GITHUB_TOKEN_FILE": TOKEN})
    assert rc == 2 and TOKEN not in err and "holds the secret itself" in err


def test_a_refused_source_never_echoes_its_credential():
    with pytest.raises(S.SourceError) as e:
        S.parse("https://example.com/p.tgz?token=%s#sha256=%s" % (TOKEN, SHA256))
    assert TOKEN not in str(e.value) and "token=***" in str(e.value)


# -- regressions -----------------------------------------------------------------

def _git_repo(root, files):
    for rel, text in files.items():
        _write(root / rel, text)
    run = lambda *a: subprocess.run(["git"] + list(a), cwd=str(root), check=True,  # noqa: E731
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    run("init", "-q")
    run("-c", "user.name=t", "-c", "user.email=t@example.invalid", "add", ".")
    run("-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "-m", "x")
    return run("rev-parse", "HEAD").stdout.decode().strip()


def test_two_paths_of_one_repository_at_one_commit_are_two_packs(tmp_path):
    """`#path=` selects what is fetched, so two packs at one commit are two
    fetches: each gets its own files (not the first one's), and neither
    collides with the other."""
    repo = tmp_path / "repo"
    files = {}
    for fam, q in (("cwe787", "WriteEvidence"), ("cwe416", "LifetimeEvidence")):
        files["packs/%s/qlpack.yml" % fam] = (
            "name: acme/%s\nversion: 1.0.0\ncull:\n  api: 1\n  kind: evidence\n"
            "  families: [CWE-%s]\n" % (fam, fam[3:]))
        files["packs/%s/%s.ql" % (fam, q)] = "// %s\n" % fam
    sha = _git_repo(repo, files)
    src = "git+file://%s@%s#path=packs/" % (repo, sha)
    env = {"CULL_CODEQL_HOME": _fake_codeql(tmp_path),
           "CULL_PACKS": "w=%scwe787 l=%scwe416" % (src, src)}
    home = tmp_path / "home"
    rc, _o, err = _cull(["fetch", "--home", str(home), "--strict"], env=env)
    assert rc == 0, err
    lock = {p["name"]: p for p in json.loads((home / "cull.lock").read_text())["packs"]}
    assert lock["w"]["root"] != lock["l"]["root"]
    assert (home / lock["w"]["root"] / "WriteEvidence.ql").is_file()
    assert (home / lock["l"]["root"] / "LifetimeEvidence.ql").is_file()
    assert lock["w"]["families"] == ["CWE-787"] and lock["l"]["families"] == ["CWE-416"]
    rc, _o, err = _cull(["check", "--offline", "--strict", "--home", str(home)],
                        env={"CULL_CODEQL_HOME": env["CULL_CODEQL_HOME"]})
    assert rc == 0, err


def test_a_codeql_source_path_selects_inside_the_pack(tmp_path):
    cq = _fake_codeql(tmp_path)
    cfg = _config(tmp_path, '[[packs]]\nname = "q"\nsource = "codeql:acme/cpp-queries@1.2.3:Q.ql"\n')
    home = tmp_path / "home"
    rc, _o, err = _cull(["fetch", "--home", str(home), "--config", cfg], env={"CULL_CODEQL_HOME": cq})
    assert rc == 0, err
    q = [p for p in json.loads((home / "cull.lock").read_text())["packs"] if p["name"] == "q"][0]
    assert q["path"].endswith("/Q.ql") and (home / q["path"]).is_file()
    cfg = _config(tmp_path, '[[packs]]\nname = "q"\nsource = "codeql:acme/cpp-queries@1.2.3:Nope.ql"\n')
    rc, _o, err = _cull(["fetch", "--home", str(tmp_path / "h2"), "--config", cfg],
                        env={"CULL_CODEQL_HOME": cq})
    assert rc == 3 and "Nope.ql is not in" in err


# -- git sources pinned by tag ---------------------------------------------------

def _tagged_repo(tmp_path):
    repo = tmp_path / "packs-repo"
    _evidence_pack(repo / "packs" / "w", name="acme/w")
    first = _git_repo(repo, {})
    run = lambda *a: subprocess.run(["git"] + list(a), cwd=str(repo), check=True,  # noqa: E731
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    ident = ["-c", "user.name=t", "-c", "user.email=t@example.invalid"]
    run(*ident, "tag", "v1.0.0")                                   # lightweight
    run(*ident, "tag", "-a", "v1.1.0", "-m", "annotated")           # annotated
    run(*ident, "tag", "release/2.0")
    run("branch", "devel")
    return repo, first, run, ident


@pytest.mark.parametrize("ref", ["v1.0.0", "v1.1.0", "refs/tags/release/2.0"])
def test_a_git_source_pinned_by_tag_resolves_to_its_commit(tmp_path, ref):
    repo, first, _run, _ident = _tagged_repo(tmp_path)
    src = "git+file://%s@%s#path=packs/w" % (repo, ref)
    home = tmp_path / "home"
    rc, _o, err = _cull(["fetch", "--home", str(home), "--strict"],
                        env={"CULL_CODEQL_HOME": _fake_codeql(tmp_path), "CULL_PACKS": "w=" + src})
    assert rc == 0, err
    w = [p for p in json.loads((home / "cull.lock").read_text())["packs"] if p["name"] == "w"][0]
    assert w["source"] == src and w["resolved"] == first          # the commit, peeled
    assert (home / w["root"] / "WriteEvidence.ql").is_file()


@pytest.mark.parametrize("ref, why", [("devel", "is a branch, not a tag"),
                                      ("v9.9.9", "has no tag v9.9.9")])
def test_a_branch_or_a_missing_tag_is_refused(tmp_path, ref, why):
    repo, _first, _run, _ident = _tagged_repo(tmp_path)
    rc, _o, err = _cull(["fetch", "--home", str(tmp_path / "h")],
                        env={"CULL_CODEQL_HOME": _fake_codeql(tmp_path),
                             "CULL_PACKS": "w=git+file://%s@%s#path=packs/w" % (repo, ref)})
    assert rc == 3 and why in err


def test_a_moved_tag_fails_locked(tmp_path):
    repo, first, run, ident = _tagged_repo(tmp_path)
    env = {"CULL_CODEQL_HOME": _fake_codeql(tmp_path),
           "CULL_PACKS": "w=git+file://%s@v1.0.0#path=packs/w" % repo}
    home, lock = tmp_path / "home", tmp_path / "cull.lock"
    rc, _o, err = _cull(["fetch", "--home", str(home), "--lock", str(lock)], env=env)
    assert rc == 0, err
    rc, _o, err = _cull(["fetch", "--home", str(home), "--lock", str(lock), "--locked"], env=env)
    assert rc == 0, err
    (repo / "packs" / "w" / "WriteEvidence.ql").write_text("// moved on\n")
    run(*ident, "commit", "-qam", "y")
    run(*ident, "tag", "-f", "v1.0.0")
    rc, _o, err = _cull(["fetch", "--home", str(home), "--lock", str(lock), "--locked"], env=env)
    assert rc == 3 and "tag v1.0.0 now points to" in err and first[:12] in err
    # without --locked the new commit is taken and recorded
    rc, _o, err = _cull(["fetch", "--home", str(home), "--lock", str(lock)], env=env)
    assert rc == 0, err
    w = [p for p in json.loads(lock.read_text())["packs"] if p["name"] == "w"][0]
    assert w["resolved"] != first


def test_tag_pins_parse_and_bad_ones_are_refused():
    assert S.parse("git+https://github.com/a/b.git@v1.2.0").git_tag == "v1.2.0"
    assert S.parse("git+https://github.com/a/b.git@refs/tags/release/1.0").git_tag == "release/1.0"
    assert S.parse("git+https://github.com/a/b.git@%s" % SHA1).git_tag is None
    for bad in ("git+https://github.com/a/b.git@feature/x", "git+https://github.com/a/b.git@v1..2",
                "git+https://github.com/a/b.git@refs/tags/a..b"):
        with pytest.raises(S.SourceError):
            S.parse(bad)
