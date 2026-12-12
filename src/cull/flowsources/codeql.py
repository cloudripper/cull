"""Drive the CodeQL CLI: detect it, build a database, run the configured
packs in stages, read the SARIF back.

Cull detects and invokes. It does not ship CodeQL and it must not: the CLI is not
open source, its terms forbid CI use against non-open-source code without GitHub
Advanced Security and forbid redistribution. So this module is allowed to look
for an engine the user installed and accepted the terms of, and is not allowed
to fetch one.

Without `--build` the database is built with `--build-mode=none`, which is what
makes `cull scan` work on a repository nobody can build. That path is LOSSY: on
one measured project it dropped 42% of write sinks and 26% of guards.
`extraction_report()` returns what the engine said it managed to extract, and
the driver surfaces it as a diagnostic rather than letting a half-extracted
database look like a clean one.
"""
from __future__ import annotations

import json
import os
import shutil
import signal
import subprocess
import tempfile
import time
from pathlib import Path
from typing import List, Optional

from .sarif import SarifFlowSource

# CodeQL's database language for each language cull accepts. Cull's
# `Candidate.language` is finer than this and comes from the file extension.
from ..packs import LANGUAGES as CODEQL_LANGUAGE


def pack_dir(cwe_class="CWE-787"):
    """The directory of the evidence pack configured for this class, or None.

    Evidence packs come from configuration (`cull.packs`): cull-core ships
    none, so a scan with no evidence pack for a family runs without that
    family's stages and says so.
    """
    from .. import packs
    return packs.current().evidence_dir(cwe_class)


def has_query(cwe_class, query):
    """Whether the evidence pack for `cwe_class` carries `query`."""
    d = pack_dir(cwe_class)
    return d is not None and (Path(d) / query).is_file()


def find_codeql():
    """The CodeQL executable, or None.

    `CULL_CODEQL_HOME` first, because an unpacked bundle is the usual way to have
    CodeQL without putting it on PATH, and it is what `cull doctor` tells a user
    to set.
    """
    home = os.environ.get("CULL_CODEQL_HOME")
    if home:
        for candidate in (Path(home) / "codeql", Path(home) / "codeql" / "codeql",
                          Path(home) / "codeql.exe"):
            if candidate.is_file() and os.access(str(candidate), os.X_OK):
                return str(candidate)
    found = shutil.which("codeql")
    return found


class CodeQLFlowSource:
    """A `FlowSource` that runs CodeQL and reads what it produced.

    `candidates()` never raises. A missing engine, a database that would not
    build, an analysis that failed: each yields nothing and reports through
    `diagnostics()`, because a flow source that fails quietly is
    indistinguishable from a clean codebase.
    """

    name = "codeql"
    languages = ("c", "cpp")
    cwe_classes = ("CWE-787", "CWE-416", "CWE-415")

    def __init__(self, db_dir=None, keep_db=False, threads=0, ram=None, build_command=None,
                 build_dir=None, disk_cache=None,
                 timeout=None, note=None, budget=None, stage_timeout=None, skip_stages=()):
        self.db_dir = str(db_dir) if db_dir else None
        self.keep_db = bool(keep_db) or bool(db_dir)
        self.threads = threads
        self.ram = ram
        self.disk_cache = disk_cache
        self.build_command = build_command
        self.build_dir = build_dir
        self.timeout = timeout
        # a `cull.budget.Budget`: the analysis runs in stages and a stage the
        # clock cannot cover is killed and dropped (`cull.budget`)
        self.budget = budget
        # seconds an optional stage may take (the core stage is never capped
        # by it): a stage that outruns it is dropped, the scan goes on
        self.stage_timeout = stage_timeout
        # optional stages left out on request (`--without flow-steps`)
        self.skip_stages = frozenset(skip_stages or ())
        # every stage's fate, with or without a budget: a stage that failed or
        # was stopped is dropped from the result, and the output says so
        self.stage_log: List[dict] = []
        self._diagnostics: List[str] = []
        self._version: Optional[str] = None
        self._note = note or (lambda msg: None)
        # The SARIF the last run produced, kept so a caller can commit it as the
        # artifact behind a number.
        self.sarif_path: Optional[str] = None
        self.database_path: Optional[str] = None
        self.reader: Optional[SarifFlowSource] = None

    # -- protocol ----------------------------------------------------------

    def available(self):
        exe = find_codeql()
        if exe is None:
            return ("codeql not found: put it on PATH or set CULL_CODEQL_HOME. "
                    "cull does not ship it")
        return None

    def evidence_missing(self, cwe_class="CWE-787"):
        """Why `cwe_class` has no evidence stages here, or None."""
        pack = pack_dir(cwe_class)
        if pack is None:
            return ("no evidence pack is configured for %s (docs/extending.md says how to "
                    "add one)" % cwe_class)
        if not ((Path(pack) / "qlpack.yml").is_file() or (Path(pack) / "codeql-pack.yml").is_file()):
            return "the evidence pack for %s has no qlpack.yml at %s" % (cwe_class, pack)
        return None

    def version(self):
        if self._version is None:
            exe = find_codeql()
            if exe is None:
                self._version = "unknown"
            else:
                out = self._run([exe, "version", "--format=terse"], "version")
                self._version = (out or "unknown").strip().splitlines()[-1] if out else "unknown"
        return self._version

    def diagnostics(self):
        seen, out = set(), []
        for d in self._diagnostics + list(self.reader.diagnostics() if self.reader else ()):
            if d not in seen:
                seen.add(d)
                out.append(d)
        return tuple(out)

    def candidates(self, root, cwe_class="CWE-787"):
        why = self.available()
        if why:
            self._diagnostics.append(why)
            return iter(())
        missing = self.evidence_missing(cwe_class)
        if cwe_class not in self.cwe_classes or missing:
            self._diagnostics.append(missing or
                                     "codeql flow source has no pack for %s" % cwe_class)
            return iter(())
        sarif = self.run(root, cwe_class)
        if sarif is None:
            return iter(())
        self.reader = SarifFlowSource(sarif, root=root, source_name=self.name)
        return self.reader.candidates(root, cwe_class)

    # -- driving -----------------------------------------------------------

    def create_database(self, root, language="cpp"):
        """The database for `root`: an existing one at `db_dir` as it is, or a
        new one. Returns its path, or None when it could not be built."""
        exe = find_codeql()
        root = str(Path(root).resolve())
        db = self.db_dir or tempfile.mkdtemp(prefix="cull-codeql-db-")
        self.database_path = db
        lang = CODEQL_LANGUAGE.get(language, "c-cpp")

        if self.db_dir and (Path(db) / "codeql-database.yml").is_file():
            # An existing database, usually a TRACED build the user made with
            # `codeql database create --command=...`: analyse it as it is. The
            # no-build extraction below drops 42% of write sinks and 26% of
            # guards on gzip; a traced
            # database is what production soundness needs, and cull must not
            # overwrite one with a worse one.
            self._note("cull: codeql database at %s exists; analysing it as built" % db)
            self.reused_db = True
        elif self.build_command:
            # a traced build: the database records what the compiler compiled,
            # guards and sinks included (the production input)
            self._note("cull: codeql database create, tracing `%s` at %s" % (self.build_command, db))
            create = [exe, "database", "create", db,
                      "--language=%s" % lang,
                      "--command=%s" % self.build_command, "--source-root=%s" % root,
                      "--working-dir=%s" % (self.build_dir or root), "--overwrite"]
            if self.threads:
                create.append("--threads=%d" % self.threads)
            if self.ram:
                create.append("--ram=%d" % self.ram)
            if self._run(create, "database create", core=True) is None:
                return None
        else:
            self._note("cull: codeql database create (--build-mode=none) at %s; pass --build "
                       "to trace the real build, which is what soundness needs" % db)
            create = [exe, "database", "create", db,
                      "--language=%s" % lang,
                      "--build-mode=none", "--source-root=%s" % root, "--overwrite"]
            if self.threads:
                create.append("--threads=%d" % self.threads)
            if self.ram:
                create.append("--ram=%d" % self.ram)
            if self._run(create, "database create", core=True) is None:
                return None
        return db

    def run(self, root, cwe_class="CWE-787", language="cpp"):
        """Build a database and analyse it with the evidence pack for
        `cwe_class`. Returns the SARIF path, or None."""
        exe = find_codeql()
        db = self.create_database(root, language)
        if db is None:
            return None
        out = str(Path(db).parent / (Path(db).name + ".sarif"))
        pack = pack_dir(cwe_class)
        if pack is None:
            self._diagnostics.append(self.evidence_missing(cwe_class))
            return None
        # Always in stages, one `database analyze` each: a query that fails
        # (CodeQL's 2 GiB result-set limit, out of memory) or outruns its time
        # takes only its own stage with it. One analysis of the whole pack
        # used to fail the scan and discard every query that had evaluated.
        if not self._analyze_staged(exe, db, pack, cwe_class, out):
            return None
        self.sarif_path = out
        if not self.keep_db:
            # The SARIF is the artifact; the database is a build product the size
            # of the repository. Keep it only when asked, and say where it is when
            # it is kept, because that is what a measurement needs.
            shutil.rmtree(db, ignore_errors=True)
            self.database_path = None
        return out

    def _record(self, family, stage, fate, seconds=0.0):
        self.stage_log.append({"family": family, "stage": stage, "fate": fate,
                               "seconds": round(seconds, 1)})
        if self.budget is not None:
            self.budget.record(family, stage, fate, seconds)

    def _analyze_staged(self, exe, db, pack, cwe_class, out):
        """The pack's queries in `cull.budget.STAGES` order, one analysis
        each, merged into `out`. False when the core stage did not land."""
        from ..budget import STAGES, merge_sarif
        docs, core_landed = [], False
        family = "CWE-416" if cwe_class in ("CWE-416", "CWE-415") else "CWE-787"
        for stage, queries, core in STAGES[family]:
            if stage in self.skip_stages and not core:
                self._record(family, stage, "left-out")
                self._note("cull: codeql %s %s left out (--without)" % (family, stage))
                continue
            got = self.analyze_stage(exe, db, family, stage,
                                     [str(Path(pack) / q) for q in queries], out, core)
            if got is not None:
                docs.append(got)
                core_landed = core_landed or core
        if not docs:
            return False
        with open(out, "w", encoding="utf-8") as fh:
            json.dump(merge_sarif(docs), fh)
        return core_landed

    def analyze_stage(self, exe, db, family, stage, targets, out, core=False, extra=()):
        """One `database analyze` of `targets` (query files, directories,
        suites or pack references). Returns the SARIF document, or None when
        the stage was skipped, failed or stopped, which is recorded."""
        limit = None
        if self.budget is not None:
            # a stage never takes the share held back for the other family
            limit = self.budget.remaining()
            if limit < 1.0:
                self._record(family, stage, "skipped")
                self._note("cull: budget: no time left for %s %s" % (family, stage))
                return None
        if not core and self.stage_timeout:
            limit = self.stage_timeout if limit is None else min(limit, self.stage_timeout)
        part = "%s.%s.sarif" % (out[:-len(".sarif")], stage)
        argv = [exe, "database", "analyze", db] + list(targets) + list(extra) + \
            ["--format=sarif-latest", "--output=%s" % part, "--rerun"]
        if self.threads:
            argv.append("--threads=%d" % self.threads)
        if self.ram:
            argv.append("--ram=%d" % self.ram)
        if self.disk_cache:
            argv.append("--max-disk-cache=%d" % self.disk_cache)
        self._note("cull: codeql %s %s%s" % (family, stage,
                                             ", within %.0fs" % limit if limit else ""))
        t0 = time.monotonic()
        self._timed_out = False
        got = self._run(argv, "database analyze (%s)" % stage, timeout=limit, staged=True)
        spent = time.monotonic() - t0
        if got is None:
            fate = "timed-out" if self._timed_out else "failed"
            self._record(family, stage, fate, spent)
            if not core:
                self._note("cull: codeql %s %s %s; the scan goes on without it"
                           % (family, stage, fate))
            return None
        try:
            with open(part, "r", encoding="utf-8") as fh:
                doc = json.load(fh)
        except (OSError, ValueError):
            self._record(family, stage, "failed", spent)
            return None
        self._record(family, stage, "landed", spent)
        return doc

    def _run(self, argv, what, timeout=None, core=False, staged=False):
        # a stage's limit is decided by `analyze_stage`: None there means none
        if timeout is None and not staged:
            timeout = self.timeout
            if self.budget is not None:
                timeout = self.budget.remaining(core=core)
                if self.timeout:
                    timeout = min(timeout, self.timeout)
        elif staged and self.timeout:
            timeout = self.timeout if timeout is None else min(timeout, self.timeout)
        self._timed_out = False
        try:
            # its own process group: the CLI is a launcher for a JVM, and
            # killing the launcher alone leaves the evaluator running and the
            # database locked
            from .. import engine
            argv, stdin_bytes = engine.argv(argv)
            proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                    stderr=subprocess.PIPE, start_new_session=True)
        except FileNotFoundError:
            self._diagnostics.append("codeql %s: executable vanished mid-run" % what)
            return None
        try:
            stdout, stderr = proc.communicate(input=stdin_bytes or b"", timeout=timeout)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except OSError:
                proc.kill()
            proc.communicate()
            self._timed_out = True
            self._diagnostics.append("codeql %s: stopped at the time limit (%.0fs)"
                                     % (what, timeout or 0))
            return None
        proc = subprocess.CompletedProcess(argv, proc.returncode, stdout, stderr)
        if proc.returncode != 0:
            from .. import auth
            tail = auth.mask((proc.stderr or b"").decode("utf-8", "replace")).strip().splitlines()
            detail = tail[-1] if tail else "exit %d with no message" % proc.returncode
            self._diagnostics.append("codeql %s failed: %s" % (what, detail))
            return None
        return (proc.stdout or b"").decode("utf-8", "replace")


def extraction_report(database, exe=None):
    """What a `--build-mode=none` database actually extracted.

    Returns the rows of CodeQL's own diagnostic for it: one per source file the
    extractor saw, with whether it was extracted whole, in part, or not at all.
    An extraction over gzip left 70 of 134 files partial, and without this
    nobody can tell what the partials dropped.
    """
    exe = exe or find_codeql()
    if exe is None:
        return None
    argv = [exe, "database", "export-diagnostics", str(database), "--format=raw"]
    from .. import engine
    proc = engine.run(argv)
    if proc.returncode != 0:
        return None
    return proc.stdout
