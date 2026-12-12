"""Every file the built-in configuration runs ships in the wheel: the
configuration itself, and every query, library, suite and manifest of the
packs under `src/cull/qlpacks`."""
import _testpacks  # noqa: F401  (the tests' pack configuration)
import fnmatch
import os
import re

ROOT = os.path.join(os.path.dirname(__file__), "..")


def _globs():
    text = open(os.path.join(ROOT, "pyproject.toml")).read()
    block = text.split("[tool.setuptools.package-data]", 1)[1].split("\n[", 1)[0]
    return re.findall(r'"([^"]+)"', block)


def test_every_pack_file_matches_a_package_data_glob():
    base = os.path.join(ROOT, "src", "cull")
    globs = _globs()
    missing, seen = [], 0
    for sub in ("qlpacks", "config"):
        for dirpath, _, files in os.walk(os.path.join(base, sub)):
            for f in files:
                if not f.endswith((".ql", ".qll", ".yml", ".qls", ".toml")):
                    continue
                seen += 1
                rel = os.path.relpath(os.path.join(dirpath, f), base).replace(os.sep, "/")
                if not any(fnmatch.fnmatch(rel, g) and rel.count("/") == g.count("/")
                           for g in globs):
                    missing.append(rel)
    assert seen and not missing, missing


def test_the_built_in_configuration_names_only_files_that_exist():
    from cull import packs
    cfg = packs.load(use_env=False, use_entry_points=False)
    for p in cfg.packs.values():
        if p.path is not None:
            assert p.path.exists(), (p.name, p.path)
