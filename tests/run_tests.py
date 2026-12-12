#!/usr/bin/env python3
"""Run every test in this directory, without needing pytest installed.

    python3 tests/run_tests.py

Each test file is also a pytest module and also runs on its own, so
`python3 -m pytest tests/` and `python3 tests/test_constructs.py` both work.
"""
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))


def main():
    files = sorted(f for f in os.listdir(HERE)
                   if f.startswith("test_") and f.endswith(".py"))
    bad = []
    for f in files:
        print("=== %s" % f)
        rc = subprocess.call([sys.executable, os.path.join(HERE, f)])
        if rc != 0:
            bad.append(f)
    print("\n%d test file(s), %d failed" % (len(files), len(bad)))
    for f in bad:
        print("  FAILED %s" % f)
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
