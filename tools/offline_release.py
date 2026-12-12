#!/usr/bin/env python3
"""Build cull-core's offline release: everything `pip install` needs, with no network.

    python3 tools/offline_release.py --out dist/offline \
        [--python-version 3.11] [--platform manylinux2014_x86_64] \
        [--codeql /opt/codeql/codeql]

For a machine with no network at install time. This writes, under `--out`:

    wheels/            cull-core's wheel (its packs and configuration are
                       package data inside it) and a binary wheel of every
                       dependency for the target interpreter and platform
    install.sh         `pip install --no-index --find-links wheels cull-core`
    SHA256SUMS         one line per wheel
    cull-core-offline-<version>.tar.gz beside the directory: the same, packed

The shipped packs depend on packs the CodeQL bundle carries
(`codeql/cpp-all`, `codeql/cpp-queries`, `codeql/java-queries`), so nothing
is resolved from the network at analysis time either. With `--codeql`, the
packs are compiled against that engine first and the build fails if they do
not compile: the release is only as good as the pin.

Run it on a machine with network; install the result on one without.
"""
import argparse
import hashlib
import os
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
# the packs cull-core ships: the example pack, and the suite pack that
# declares GitHub's standard suites as dependencies
PACKS = ["src/cull/qlpacks/example-cpp"]
SUITES = ["src/cull/qlpacks/standard/cpp-security-extended.qls",
          "src/cull/qlpacks/standard/java-security-extended.qls"]

INSTALL = """#!/bin/sh
# Offline install of cull-core %(version)s: no index, no network.
set -e
HERE="$(cd "$(dirname "$0")" && pwd)"
PY="${PYTHON:-python3}"
"$PY" -m pip install --no-index --find-links "$HERE/wheels" "cull-core==%(version)s"
"$PY" -m cull --version
"""


def version():
    for line in (ROOT / "pyproject.toml").read_text().splitlines():
        if line.startswith("version"):
            return line.split("=", 1)[1].strip().strip('"')
    raise SystemExit("no version in pyproject.toml")


def run(argv):
    print("+ " + " ".join(argv), flush=True)
    subprocess.run(argv, check=True)


def check_packs(codeql):
    """Compile the shipped packs, and resolve the standard suites, against the
    engine the consumer pins."""
    run([codeql, "version", "--format=terse"])
    run([codeql, "query", "compile", "--check-only", "--threads=0"]
        + [str(ROOT / p) for p in PACKS])
    for suite in SUITES:
        run([codeql, "resolve", "queries", str(ROOT / suite)])


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--out", default=str(ROOT / "dist" / "offline"))
    ap.add_argument("--python-version", default=None,
                    help="target interpreter, e.g. 3.11 (default: this one)")
    ap.add_argument("--platform", default=None,
                    help="target platform tag, e.g. manylinux2014_x86_64 (default: this one)")
    ap.add_argument("--codeql", default=None,
                    help="compile the packs with this CodeQL executable first")
    a = ap.parse_args(argv)

    ver = version()
    if a.codeql:
        check_packs(a.codeql)
    out = Path(a.out).resolve()
    if out.exists():
        shutil.rmtree(out)
    wheels = out / "wheels"
    wheels.mkdir(parents=True)

    # cull-core itself: pure Python, the packs inside
    run([sys.executable, "-m", "pip", "wheel", "--no-deps", "-w", str(wheels), str(ROOT)])
    shutil.rmtree(ROOT / "build", ignore_errors=True)
    # its dependencies, as binary wheels for the target
    deps = [sys.executable, "-m", "pip", "download", "--only-binary=:all:", "-d", str(wheels)]
    if a.python_version:
        deps += ["--python-version", a.python_version]
    if a.platform:
        deps += ["--platform", a.platform]
    whl = next(wheels.glob("cull_core-%s-*.whl" % ver))
    run(deps + [str(whl)])

    (out / "install.sh").write_text(INSTALL % {"version": ver})
    os.chmod(out / "install.sh", 0o755)
    lines = []
    for w in sorted(wheels.glob("*.whl")):
        lines.append("%s  wheels/%s" % (hashlib.sha256(w.read_bytes()).hexdigest(), w.name))
    (out / "SHA256SUMS").write_text("\n".join(lines) + "\n")

    tgz = out.parent / ("cull-core-offline-%s.tar.gz" % ver)
    with tarfile.open(tgz, "w:gz") as tf:
        tf.add(str(out), arcname="cull-core-offline-%s" % ver)
    print("wrote %s (%d wheels) and %s" % (out, len(lines), tgz))
    return 0


if __name__ == "__main__":
    sys.exit(main())
