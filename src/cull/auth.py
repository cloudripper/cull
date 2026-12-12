"""Credentials for private sources: from the environment or from files only.

Nothing here writes a credential to disk, puts one in a command line (where
`ps` shows it), or lets one reach a log: every value read here is registered
for masking, and `MaskingStream` replaces it in everything cull prints.

    CULL_GITHUB_TOKEN, CULL_GITHUB_TOKEN_FILE   a GitHub token (else GITHUB_TOKEN)
    CULL_GITHUB_HOSTS                           extra hosts the GitHub token is sent
                                                to (space-separated; github.com
                                                and its download hosts always)
    CULL_REGISTRIES_AUTH, _FILE                 CodeQL's `<registry_url>=<token>,...`
    NETRC                                       a netrc file (default ~/.netrc)

How each reaches its tool:

* CodeQL: `--github-auth-stdin`, or `--registries-auth-stdin` when registries
  are configured (the GitHub token then joins them as ghcr.io's entry); the
  value goes on standard input.
* git over HTTPS: an `http.<url>.extraheader` set through `GIT_CONFIG_COUNT`
  / `GIT_CONFIG_KEY_n` / `GIT_CONFIG_VALUE_n` in the child's environment, for
  GitHub hosts only. git over SSH: the user's SSH agent and SSH config, as
  they are. Any other HTTPS host: git's own netrc support.
* cull's own downloads (tarballs, wheels, a Python index): the GitHub token as
  a bearer header for GitHub hosts, otherwise the netrc entry for the host;
  the header is dropped when a redirect leaves the host.
"""
from __future__ import annotations

import base64
import io
import netrc as _netrc
import os
import re
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple
from urllib.parse import urlsplit, urlunsplit

GITHUB_HOSTS = ("github.com", "api.github.com", "codeload.github.com",
                "raw.githubusercontent.com", "objects.githubusercontent.com",
                "ghcr.io", "pkg-containers.githubusercontent.com")

_SECRETS: Set[str] = set()
MASK = "***"


def register(value: Optional[str]) -> Optional[str]:
    """Remember a secret so that it is masked wherever cull prints."""
    if value and len(value) >= 4:
        _SECRETS.add(value)
        b64 = base64.b64encode(("x-access-token:%s" % value).encode()).decode()
        _SECRETS.add(b64)
    return value


def secrets() -> Set[str]:
    _load_all()
    return set(_SECRETS)


def mask(text: str) -> str:
    if not text:
        return text
    for s in sorted(_SECRETS, key=len, reverse=True):
        if s in text:
            text = text.replace(s, MASK)
    return text


class MaskingStream(io.TextIOBase):
    """A text stream that masks every registered secret before writing."""

    def __init__(self, inner):
        self._inner = inner

    def write(self, s):
        return self._inner.write(mask(s))

    def flush(self):
        return self._inner.flush()

    def isatty(self):
        return self._inner.isatty()

    @property
    def encoding(self):
        return getattr(self._inner, "encoding", "utf-8")

    def fileno(self):
        return self._inner.fileno()


def _read_file(var: str) -> Optional[str]:
    """The secret in the file `var` names. A value that is not a readable file
    is an error that never repeats the value (it may be the secret itself)."""
    path = os.environ.get(var)
    if not path:
        return None
    try:
        return Path(path).expanduser().read_text(encoding="utf-8").strip() or None
    except (OSError, ValueError):
        register(path)
        raise ValueError("%s must name a readable file holding the secret (`cull fetch` "
                         "says more)" % var)


def github_token() -> Optional[str]:
    tok = (os.environ.get("CULL_GITHUB_TOKEN") or "").strip() or _read_file("CULL_GITHUB_TOKEN_FILE") \
        or (os.environ.get("GITHUB_TOKEN") or "").strip() or None
    return register(tok)


def registries_auth() -> Optional[str]:
    val = (os.environ.get("CULL_REGISTRIES_AUTH") or "").strip() or \
        _read_file("CULL_REGISTRIES_AUTH_FILE")
    if val:
        for pair in val.split(","):
            _url, _, tok = pair.partition("=")
            register(tok.strip())
    return val or None


def github_hosts() -> Tuple[str, ...]:
    extra = tuple(h for h in (os.environ.get("CULL_GITHUB_HOSTS") or "").split() if h)
    return GITHUB_HOSTS + extra


def _netrc_path() -> Optional[Path]:
    """`NETRC` is the PATH of a netrc file (as for curl and git), else ~/.netrc."""
    p = os.environ.get("NETRC")
    if p:
        if "\n" in p or not Path(p).expanduser().is_file():
            return None                     # check_env() reports it
        return Path(p).expanduser()
    home = Path.home() / ".netrc"
    return home if home.is_file() else None


def netrc_login(host: str) -> Optional[Tuple[str, str]]:
    path = _netrc_path()
    if not path or not path.is_file():
        return None
    try:
        got = _netrc.netrc(str(path)).authenticators(host)
    except (OSError, _netrc.NetrcParseError):
        return None
    if not got:
        return None
    login, _acct, password = got
    register(password)
    return login or "", password or ""


#: variables that hold a PATH to a file with a secret in it, never the secret
PATH_VARS = ("CULL_GITHUB_TOKEN_FILE", "CULL_REGISTRIES_AUTH_FILE", "NETRC")


def check_env() -> List[str]:
    """Problems with the credential variables, worded without their values.

    `NETRC`, `CULL_GITHUB_TOKEN_FILE` and `CULL_REGISTRIES_AUTH_FILE` name a
    file. A value that is not a file is an error; one that looks like the
    secret itself (netrc text, a token, `url=token` pairs) says so, and is
    registered for masking so that nothing prints it."""
    problems = []
    for var in PATH_VARS:
        val = os.environ.get(var)
        if not val:
            continue
        try:
            is_file = Path(val).expanduser().is_file()
        except (OSError, ValueError):
            is_file = False
        if is_file:
            continue
        words = val.split()
        looks_secret = ("\n" in val or any(w in ("machine", "default", "login", "password")
                                            for w in words)
                        or bool(token_shaped(val.encode())) or ("=" in val and "://" in val)
                        or (len(words) == 1 and len(val) >= 20 and "/" not in val))
        if looks_secret:
            register(val)
            for i, w in enumerate(words):
                if i and words[i - 1] in ("password", "login", "account"):
                    register(w)
            for w in words:
                register(w) if len(w) >= 12 else None
            problems.append("%s holds the secret itself, not a path: write the %s to a file "
                            "(for example a BuildKit secret file) and set %s to that file's "
                            "path" % (var, "netrc contents" if var == "NETRC" else "value", var))
        else:
            problems.append("%s names %s, which is not a readable file" % (var, val))
    return problems


def _load_all() -> None:
    try:
        github_token()
        registries_auth()
    except ValueError:
        pass


# -- CodeQL ------------------------------------------------------------------

def codeql_auth() -> Tuple[List[str], Optional[bytes]]:
    """(flags, standard input) that authenticate a CodeQL command, or ([], None)."""
    tok = github_token()
    regs = registries_auth()
    if regs:
        if tok and "ghcr.io" not in regs:
            regs = regs + ",https://ghcr.io/v2/=" + tok
        return ["--registries-auth-stdin"], regs.encode()
    if tok:
        return ["--github-auth-stdin"], tok.encode()
    return [], None


# -- git ---------------------------------------------------------------------

def git_env(url: str, base: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    """The environment for a git child process fetching `url`."""
    env = dict(os.environ if base is None else base)
    env["GIT_TERMINAL_PROMPT"] = "0"
    u = urlsplit(url)
    tok = github_token()
    header = None
    if u.scheme == "https" and tok and (u.hostname or "") in github_hosts():
        header = "AUTHORIZATION: basic " + base64.b64encode(
            ("x-access-token:%s" % tok).encode()).decode()
    elif u.scheme == "https":
        login = netrc_login(u.hostname or "")
        if login:
            raw = base64.b64encode(("%s:%s" % login).encode()).decode()
            register(raw)
            header = "AUTHORIZATION: basic " + raw
    if header:
        n = int(env.get("GIT_CONFIG_COUNT") or 0)
        env["GIT_CONFIG_KEY_%d" % n] = "http.%s://%s/.extraheader" % (u.scheme, u.netloc)
        env["GIT_CONFIG_VALUE_%d" % n] = header
        env["GIT_CONFIG_COUNT"] = str(n + 1)
    return env


# -- HTTP --------------------------------------------------------------------

def http_headers(url: str) -> Dict[str, str]:
    """Authorization for one of cull's own downloads, or {}."""
    u = urlsplit(url)
    host = u.hostname or ""
    tok = github_token()
    if tok and u.scheme == "https" and host in github_hosts():
        return {"Authorization": "Bearer " + tok}
    login = netrc_login(host)
    if login:
        raw = ("%s:%s" % login).encode()
        register(base64.b64encode(raw).decode())
        return {"Authorization": "Basic " + base64.b64encode(raw).decode()}
    return {}


def split_userinfo(url: str) -> Tuple[str, Dict[str, str]]:
    """An index URL from the environment may carry `user:password@`, as pip
    allows: strip it from the URL and return it as a header instead."""
    u = urlsplit(url)
    if not (u.username or u.password):
        return url, {}
    register(u.password)
    raw = ("%s:%s" % (u.username or "", u.password or "")).encode()
    register(base64.b64encode(raw).decode())
    netloc = u.hostname + (":%d" % u.port if u.port else "")
    return urlunsplit((u.scheme, netloc, u.path, u.query, u.fragment)), \
        {"Authorization": "Basic " + base64.b64encode(raw).decode()}


_TOKEN_SHAPES = re.compile(rb"(gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,}"
                           rb"|x-access-token:[^\s\"'@]{8,})")


def token_shaped(data: bytes) -> List[str]:
    """Token-shaped strings in `data` (for the leak check), masked."""
    return sorted({m.group(0)[:8].decode("ascii", "replace") + "..."
                   for m in _TOKEN_SHAPES.finditer(data)})
