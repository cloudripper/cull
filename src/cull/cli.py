"""The entry point: point it at a path, get findings.

    cull scan <path> [options]
"""
import argparse
import json
import os
import sys
from pathlib import Path

from . import __version__
from . import discover as D
from . import judge as J
from . import report as R
from .extract import adapter as A
from .flowsources import (CodeQLFlowSource, SarifFlowSource,
                          TreeSitterFlowSource, enrich_with_allocations,
                          enrich_with_reachability, merge_candidates)


def build_parser(prog=None, implicit_scan=False):
    ap = argparse.ArgumentParser(
        prog=prog,
        description="cull: memory-safety findings for C and C++ from CodeQL query packs, "
                    "settled by arithmetic where it can and ranked with reasons where "
                    "it cannot.")
    if implicit_scan:
        # The implicit-scan form takes the path directly; a leading `scan` is
        # stripped in main(), so a command copied from the module form still runs.
        _scan_args(ap)
    else:
        sub = ap.add_subparsers(dest="command")
        _scan_args(sub.add_parser("scan", help="scan a file or directory"))
        dr = sub.add_parser("doctor", help="which backends are present and what each enables")
        _ext_args(dr)
        pk = sub.add_parser("packs", help="the query packs and front-end plugins configured")
        _ext_args(pk)
        vp = sub.add_parser("version", help="cull-core, CodeQL, and every pack and front-end "
                                            "plugin loaded, with version and source")
        _ext_args(vp)
        vp.add_argument("--json", action="store_true", help="one JSON object (cull-version/v1)")
        fp = sub.add_parser("fetch", help="fetch every configured pack and front-end plugin "
                                          "into the cull home and write cull.lock "
                                          "(docs/home.md)")
        _ext_args(fp, offline=False)
        fp.add_argument("--locked", action="store_true",
                        help="the lock must describe exactly this configuration and every "
                             "fetched byte must match it; the lock is not rewritten")
        fp.add_argument("--strict", action="store_true",
                        help="warnings are errors (unpinned dependencies, a front-end plugin "
                             "with no source, token-shaped text or absolute paths in the home)")
        fp.add_argument("--quiet", action="store_true", help="no progress on stderr")
        rr = sub.add_parser("rerank", help="re-rank a bug-candidate SARIF against a diff "
                                           "and/or a consumer's feedback, without CodeQL")
        rr.add_argument("sarif", help="a bug-candidate SARIF cull wrote")
        rr.add_argument("--diff", default=None, metavar="FILE",
                        help="a unified diff: delta mode's bands (in-diff, changed-function, "
                             "near-change, changed-file) from the SARIF's locations, spans and "
                             "call graph; no diff-flow, which needs the database")
        rr.add_argument("--feedback", default=None, metavar="JSONL",
                        help="cull-feedback/v1 lines: confirmed leaves the list, refuted "
                             "(with evidence) moves to the end, inconclusive changes nothing. "
                             "Applied after --diff")
        rr.add_argument("-o", "--out", default=None, help="write here (default stdout)")
        ck = sub.add_parser("check", help="validate a bug-candidate SARIF against cull's "
                                          "contract: exit 0 valid, 1 with the problems, 2 "
                                          "unreadable")
        ck.add_argument("sarif", nargs="?", default=None,
                        help="a bug-candidate SARIF (cull scan or cull rerank). Without one, "
                             "check the configuration, or with --offline the home")
        ck.add_argument("--json", action="store_true",
                        help="one JSON object (cull-check/v1): valid, results, problems")
        _ext_args(ck)
        ck.add_argument("--strict", action="store_true",
                        help="also verify CodeQL's version against the lock, that every pack "
                             "resolves offline, and the leak check")
        tp = sub.add_parser("templates", help="engine mode: the query templates, as JSON")
        tp.add_argument("--json", action="store_true", help="JSON (the only format)")
        qp = sub.add_parser("query", help="engine mode: one template on a database, one JSON "
                                          "answer (cull-query/v1)")
        qp.add_argument("--db", required=True, help="a CodeQL database")
        qp.add_argument("--template", required=True, help="a name from `cull templates`")
        qp.add_argument("--params", default=None, metavar="JSON",
                        help='{"function": NAME, "sink": TEXT}, both optional')
        qp.add_argument("--max-hits", type=int, default=100)
        qp.add_argument("--timeout", type=float, default=300.0, metavar="SECONDS")
        qp.add_argument("--src", default=None, help="the source root, for function source")
        qp.add_argument("--jobs", type=int, default=0)
        qp.add_argument("--ram", type=int, default=None)
        qp.add_argument("--json", action="store_true", help="JSON (the only format)")
    ap.add_argument("--version", action="version", version="cull %s" % __version__)
    return ap


class _Once(argparse.Action):
    """An option that may be given once: a scan has exactly one front-end plugin."""

    def __call__(self, parser, namespace, values, option_string=None):
        if getattr(namespace, self.dest, None) not in (None, values):
            parser.error("%s is given twice (%s, %s): a scan uses one front-end plugin; run "
                         "one scan per plugin" % (option_string, getattr(namespace, self.dest),
                                                  values))
        setattr(namespace, self.dest, values)


def _ext_args(p, offline=True):
    """The flags every command that loads packs or plugins takes."""
    p.add_argument("--config", action="append", default=[], metavar="FILE",
                   help="a pack configuration file (repeatable; CULL_CONFIG works too; "
                        "docs/extending.md)")
    p.add_argument("--home", metavar="DIR", default=None,
                   help="the cull home (default: CULL_HOME, else ~/.cull; docs/home.md)")
    p.add_argument("--lock", metavar="FILE", default=None,
                   help="the lock file (default: <home>/cull.lock)")
    if offline:
        p.add_argument("--offline", action="store_true",
                       help="load packs and front-end plugins only from the home and its "
                            "lock; fail if anything is missing")


def _scan_args(p):
    p.add_argument("path", nargs="?", help="file or directory to scan")
    p.add_argument("--cwe", default="auto",
                   help="what to triage: memory (out-of-bounds writes and reads, use "
                        "after free / double free, null dereference, integer overflow; "
                        "one ranked list), CWE-787, or CWE-416 "
                        "(CWE-415 folded in). Default auto: memory when CodeQL drives "
                        "the run, CWE-787 on the text route")
    p.add_argument("--jev", action="store_true",
                   help="opt in to layer 3: ask Jev about what the arithmetic refused "
                        "(needs the `jev` extra and TYPESAFE_API_KEY; not shipped). "
                        "Off by default: the run is offline, makes no API call, and "
                        "refused candidates are reported UNDETERMINED with their tier.")
    p.add_argument("--format",
                   choices=("text", "json", "sarif", "sarif-bug-candidates", "cases", "digest"),
                   default="text",
                   help="output format (default: text). cases emits layer 4's "
                        "consolidated case files: deduplicated, grouped by root "
                        "cause, ranked worst first, each one carrying the evidence, "
                        "the provenance and the enclosing function's source so it "
                        "is actionable without opening the repository")
    p.add_argument("--sarif-bug-candidates", dest="format", action="store_const",
                   const="sarif-bug-candidates",
                   help="the same as --format sarif-bug-candidates: SARIF 2.1.0 for a "
                        "consumer that takes each result as a bug candidate (a pipeline): the "
                        "CWE as the rule id, the evidence sentence as the message, the "
                        "function as a logical location, the evidence record under "
                        "properties; proven-fits records left out and counted")
    p.add_argument("--out", metavar="FILE", help="write the report here (default: stdout)")
    p.add_argument("--dropped-out", metavar="FILE", default=None,
                   help="write every record this output leaves out here, one JSON line "
                        "each (cull-dropped/v1): candidate_id, location, verdict, why, and "
                        "the reason (proven-fits, below-min-confidence, top-functions). "
                        "For the audit trail of what cull ruled out")
    p.add_argument("--exit-zero", action="store_true",
                   help="exit 0 whenever the output was written, REPORTs or not (2 is "
                        "still an error). Without it a REPORT exits 1, like a linter")
    p.add_argument("--min-confidence", type=float, default=0.2, metavar="P",
                   help="hide findings scoring below P (default: 0.2, the measured "
                        "drop line). 0 shows everything, UNDETERMINED is never hidden.")
    p.add_argument("--top-functions", type=int, default=None, metavar="N",
                   help="write only the records of the N best candidate functions "
                        "(every REPORT is kept): a bounded list for a consumer that "
                        "reads it whole, such as an agent handed the bug-candidate "
                        "SARIF. The summary still counts everything; the output says "
                        "how much was left out")
    p.add_argument("--max-flow-paths", type=int, default=None, metavar="N",
                   help="keep the N shortest source-to-operand paths per record "
                        "(flow_steps, and codeFlows in the SARIF); a record can carry "
                        "several of dozens of steps each. The output says how many "
                        "were left out")
    p.add_argument("--include", action="append", default=[], metavar="GLOB",
                   help="only scan paths matching this glob (repeatable)")
    p.add_argument("--exclude", action="append", default=[], metavar="GLOB",
                   help="skip paths matching this glob (repeatable)")
    p.add_argument("--ext", default=".c,.h", metavar="LIST",
                   help="comma-separated source extensions (default: .c,.h)")
    p.add_argument("--jobs", type=int, default=4, metavar="N",
                   help="worker threads for extraction and for layer 3 (default: 4)")
    floor = p.add_mutually_exclusive_group()
    floor.add_argument("--floor", dest="floor", action="store_true", default=True,
                       help="never drop a candidate the arithmetic refused: floor "
                            "its probability at 0.2 (default, and measured)")
    floor.add_argument("--no-floor", dest="floor", action="store_false",
                       help="let layer 3 drop a refused candidate below 0.2")
    p.add_argument("--quiet", action="store_true", help="no progress on stderr")
    p.add_argument("--target", type=int, choices=(64, 32), default=64,
                   help="the target's pointer and size_t width (default: 64, the LP64 "
                        "platform every committed figure was measured on; 32 models "
                        "ILP32, where a 64-bit sum handed to malloc is truncated)")
    p.add_argument("--escalate", type=int, default=0, metavar="N",
                   help="layer 5: send up to N case files from the escalate band "
                        "(ESCALATE and WITHHELD verdicts, triage tier first) to a "
                        "reasoning backend and report its determination under "
                        "provisional bands (default: 0, off)")
    p.add_argument("--escalate-tokens", type=int, default=None, metavar="T",
                   help="layer 5: stop once T estimated input tokens are spent")
    p.add_argument("--flow-source",
                   choices=("tree-sitter", "codeql", "auto", "all"),
                   default="auto", metavar="NAME",
                   help="layer 1: auto (default), codeql (drives the CLI, needs it "
                        "installed), tree-sitter (one function at a time, no "
                        "inter-procedural path, CWE-787 only) or all. auto drives "
                        "CodeQL when it is installed, falls "
                        "back to the walker when it is not, and says which on "
                        "stderr. all runs every available source and merges them, "
                        "which is the only way to get both the paths CodeQL finds "
                        "and the sinks its no-build database drops. A judged "
                        "verdict on evidence no calibration covers is WITHHELD "
                        "rather than guessed, which is what makes a non-walker "
                        "default honest")
    p.add_argument("--from-sarif", metavar="FILE",
                   help="read candidates from a SARIF file instead of running a "
                        "flow source. The primary CI path: a pipeline that already "
                        "produced SARIF should not build a second database")
    p.add_argument("--layer3-scope", choices=("all", "reachable"), default="reachable",
                   metavar="SCOPE",
                   help="which refused candidates are worth a layer 3 request. "
                        "reachable (default) asks only about candidates a flow "
                        "source showed attacker data can reach, from an untrusted "
                        "read or through a public entry point: measured at 494 "
                        "requests against 6129, 92%% fewer. It falls back to all "
                        "when no source supplied any reachability at all, so a "
                        "run without CodeQL still judges everything rather than "
                        "silently judging nothing. all asks about every refusal, "
                        "and is what every committed measurement used. Nothing is "
                        "dropped either way: an unasked candidate keeps its "
                        "evidence and its refusal codes and reports UNDETERMINED")
    p.add_argument("--entry", action="append", default=None, metavar="FUNCTION",
                   help="a function a harness calls (repeatable). Every function a "
                        "walk over the database's static call graph reaches from these "
                        "is marked reachable for triage. Default: "
                        "LLVMFuzzerTestOneInput when the database has it, else main. "
                        "CodeQL route only")
    p.add_argument("--diff", metavar="FILE",
                   help="a unified diff (delta mode): every record gets diff_proximity "
                        "(in-diff, changed-function, near-change within two calls, "
                        "changed-file, none) and its triage score is weighted by it. "
                        "Ranks, never filters: a crash site can sit outside the diff "
                        "that introduced its cause")
    p.add_argument("--budget", type=float, metavar="SECONDS",
                   help="a hard wall-clock cap on the whole scan. The CodeQL analysis "
                        "runs in stages (the evidence first, then reachability, the "
                        "call graph, allocation provenance, flow steps, input hints, "
                        "lifetime, null, integer) and a stage the clock "
                        "cannot cover is killed and dropped; what landed is triaged. "
                        "With --diff, if the write evidence does not land, the text "
                        "route over the changed files is the result. Every format "
                        "says what ran and whether the result is degraded")
    p.add_argument("--ram", type=int, metavar="MB",
                   help="memory for CodeQL's evaluator, passed as --ram to every "
                        "analysis. Without it CodeQL picks its own default, which on a "
                        "large project can be too small for the reachability queries")
    p.add_argument("--disk-cache", type=int, metavar="MB",
                   help="a cap on CodeQL's disk cache of intermediate results, passed as "
                        "--max-disk-cache to every analysis. Without it CodeQL sizes the "
                        "cache itself: a full scan of wireshark grew it past 33 GB")
    p.add_argument("--stage-timeout", type=float, metavar="SECONDS",
                   help="a cap on each optional analysis stage (reachability, call "
                        "graph, allocation, flow steps, null and integer). A stage "
                        "that outruns it is stopped and dropped, the scan goes on and "
                        "the result says it is degraded; the evidence stage itself is "
                        "never capped by it (--budget bounds everything). Default "
                        "1800; 0 for no cap")
    p.add_argument("--extra-queries", action="append", default=None, metavar="SPEC",
                   help="another candidate pack to run on the same database, beside the "
                        "configured defaults (repeatable): a pack name from `cull packs`, "
                        "a pack reference (scope/name[@range][:path]), or a path to a "
                        "query, a directory or a suite. Each is its own optional stage; "
                        "its alerts are never REPORT or DROP, they are ranked with "
                        "everything else. Memory mode (the default on the CodeQL route)")
    p.add_argument("--without", action="append", default=[],
                   choices=("null", "integer", "flow-steps", "input-hints"), metavar="PART",
                   help="leave a part of memory mode out (repeatable): null (null "
                        "dereference, CWE-476/690) or integer (integer overflow and "
                        "underflow, CWE-190/191), each its own optional stage after "
                        "writes, reads and lifetime; or flow-steps (the "
                        "source-to-operand paths behind the reachability labels, the "
                        "slowest optional stage: records keep their labels and carry "
                        "no flow_steps); or input-hints (the constants compared against "
                        "input, for a fuzzer's dictionary: records carry input_hints null)")
    p.add_argument("--with", dest="with_", action="append", default=[],
                   choices=("integer",), metavar="PART",
                   help="add a class memory mode leaves out by default: integer (every "
                        "integer overflow and underflow site). By default the integer "
                        "family keeps only the sites whose result decides memory in "
                        "its function (an allocation's size, an index or pointer "
                        "offset, a copy's length), the ones that end in a crash "
                        "AddressSanitizer reports; the rest only UBSan traps")
    p.add_argument("--extra-timeout", type=float, metavar="SECONDS", default=None,
                   help="a cap on each candidate-pack stage (default 900). Separate from "
                        "--stage-timeout, which is for the evidence packs' optional stages: "
                        "a larger cap for reachability must not loosen this one")
    p.add_argument("--additional-packs", action="append", default=None, metavar="DIR",
                   help="where CodeQL finds packs referenced by name (repeatable), added "
                        "to the configuration's search_path")
    p.add_argument("--legacy-extractor", action="store_true",
                   help="layer 2 from the function's text (tree-sitter, "
                        "cull.extract.extract_c) on the codeql and sarif routes, "
                        "instead of from the database's write evidence. Retained "
                        "for comparison; not the product path")
    p.add_argument("--build", metavar="CMD",
                   help="the project's build command (`make -j8`): cull traces it into "
                        "the CodeQL database, which is what soundness needs; without it "
                        "the database is built with --build-mode=none, which drops "
                        "sinks and guards")
    p.add_argument("--from", dest="frontend", metavar="NAME", action=_Once,
                   help="scan something that is not C source through the front-end plugin "
                        "NAME (`cull packs` lists them): the path is what the plugin "
                        "wrote, cull builds and scans it as C and the plugin places each "
                        "record in the original and re-decides what rests on a size it "
                        "inferred (docs/extending.md)")
    _ext_args(p)
    p.add_argument("--language", choices=("cpp", "java"), default="cpp",
                   help="the CodeQL language of the database (default cpp). cull's own "
                        "evidence families are C and C++; on java only candidate packs run")
    p.add_argument("--no-default-packs", action="store_true",
                   help="run only the candidate packs named with --extra-queries, not "
                        "the configured defaults")
    p.add_argument("--build-dir", metavar="DIR",
                   help="where to run --build (default: the scanned path), e.g. a "
                        "cmake build directory")
    p.add_argument("--codeql-db", metavar="DIR",
                   help="build the CodeQL database here and keep it (default: a "
                        "temporary directory, removed after the analysis)")


def _pick_flow_source(a, note):
    """Which layer 1 runs: "tree-sitter", "codeql" or "sarif".

    `--from-sarif` wins over everything, because a file that already exists is
    never worth rebuilding. `auto` takes CodeQL when it is usable and says why it
    did not when it is not: a silent downgrade from inter-procedural to
    single-function is the difference between a scan that can find a cross-file
    write and one that cannot, and the user should not have to guess which they
    got.
    """
    if a.flow_source == "all":
        # `all` wins over the shape of the input, not the other way round: with a
        # SARIF file it is that file plus the walker, without one it is the engine
        # plus the walker. Letting `--from-sarif` decide first made `all` silently
        # mean `sarif`, which is the merge not happening.
        return "all"
    if a.from_sarif:
        return "sarif"
    if a.flow_source == "codeql":
        return "codeql"
    if a.flow_source == "auto":
        src = CodeQLFlowSource()
        why = src.available()
        if why is None and a.cwe in ("auto", "memory"):
            return "codeql"
        if why is None:
            why = src.evidence_missing(a.cwe)
        if why is None:
            return "codeql"
        note("cull: falling back to tree-sitter discovery: %s" % why)
    return "tree-sitter"


def _units_from_flow_source(a, root, source, flow_meta, note):
    """Run layer 1, then find the function each candidate sink lives in.

    Returns `(units, errors, candidate count, files touched)`, or `(None, ...)`
    when the source could not run at all, which is an exit-2 condition rather
    than an empty report: "0 findings" from a flow source that never ran is the
    lie a flow source must never tell.

    Each returned unit is one FUNCTION, carrying every candidate that landed in
    it, because that is still what layer 2 analyses. `extract()` picks its own
    sink inside that function and resolves its own capacity; handing it the
    designated sink and the capacity layer 1 just supplied is what lets the
    capacity cross frames.
    """
    exts = tuple(e if e.startswith(".") else "." + e
                 for e in (x.strip() for x in a.ext.split(",")) if e)
    sources = []
    if source in ("sarif", "all") and a.from_sarif:
        src = SarifFlowSource(a.from_sarif, root=str(root))
        why = src.available()
        if why:
            sys.stderr.write("cull: %s\n" % why)
            return None, None, None, None
        note("cull: reading candidates from %s (%s)" % (a.from_sarif, src.version()))
        flow_meta["sarif"] = a.from_sarif
        sources.append(src)
    elif source in ("codeql", "all"):
        src = CodeQLFlowSource(db_dir=a.codeql_db, note=note, threads=a.jobs,
                               build_command=getattr(a, "build", None),
                               build_dir=getattr(a, "build_dir", None),
                               budget=getattr(a, "budget_clock", None),
                               ram=getattr(a, "ram", None),
                               disk_cache=getattr(a, "disk_cache", None),
                               stage_timeout=getattr(a, "stage_timeout", None),
                               skip_stages=_skipped_stages(a))
        why = src.available()
        if why:
            if source == "codeql":
                sys.stderr.write("cull: %s\n" % why)
                return None, None, None, None
            # Under `all` a missing engine is a weaker scan, not a failed one, but
            # it is never silent: a run without CodeQL has no inter-procedural
            # paths at all and the summary has to say so.
            note("cull: %s" % why)
            flow_meta.setdefault("unavailable", []).append(why)
        else:
            note("cull: codeql %s: building a database with --build-mode=none, "
                 "this is the slow part" % src.version())
            sources.append(src)
    if source == "all":
        sources.append(TreeSitterFlowSource(extensions=exts, include=tuple(a.include),
                                            exclude=tuple(a.exclude)))
    if not sources:
        sys.stderr.write("cull: no flow source could run\n")
        return None, None, None, None

    # Preference order, best first: `merge_candidates` lets the richer candidate
    # lead, and a candidate carrying a path and an allocation is richer than a
    # bare sink position.
    streams = [src.candidates(str(root), a.cwe) for src in sources]
    cands = merge_candidates(streams) if len(streams) > 1 else list(streams[0])

    # A capacity is evidence about a WRITE, not about the path that found it. The
    # taint query fires where an untrusted source reaches a write; the allocation
    # query fires wherever a destination can be traced, and on a library it finds
    # twenty times as many. Handing those capacities only to the taint query's own
    # candidates throws away almost all of them: on zlib, 11 of 202.
    index, reach = {}, {}
    for src in sources:
        reader = getattr(src, "reader", None) or src
        index.update(getattr(reader, "allocations", None) or {})
        reach.update(getattr(reader, "reachability", None) or {})
    if index:
        enrich_with_allocations(cands, index)
    if reach:
        # Reachability is a claim about a write, not about the source that found
        # it: the walker finds every sink and proves nothing, and the pack's two
        # reachability queries prove things about a few. Tag across.
        enrich_with_reachability(cands, reach)
    flow_meta["with_allocation"] = sum(
        1 for c in cands if (c["extra"].get("allocations")))
    tiers = {}
    for c in cands:
        t = c["extra"].get("reachability")
        if t:
            tiers[t] = tiers.get(t, 0) + 1
    flow_meta["reachable"] = tiers
    flow_meta["diagnostics"] = [d for src in sources for d in src.diagnostics()]
    flow_meta["flow_candidates"] = len(cands)
    flow_meta["sources"] = [src.name for src in sources]
    flow_meta["merged_from_two_sources"] = sum(
        1 for c in cands if len((c["extra"].get("provenances") or [])) > 1)
    primary = sources[0]
    if getattr(primary, "sarif_path", None):
        flow_meta["sarif"] = primary.sarif_path
        flow_meta["codeql_database"] = primary.database_path
    for d in flow_meta["diagnostics"]:
        note("cull: %s: %s" % (source, d))
    if not cands:
        # An empty candidate set with diagnostics is not a clean repository, and
        # the exit status has to be able to tell them apart.
        note("cull: %s produced no candidates" % source)

    by_file = {}
    for c in cands:
        by_file.setdefault(c["sink"]["uri"], []).append(c)
        if any(a.get("same_function") is False for a in c["extra"].get("allocations") or []):
            flow_meta["cross_frame"] += 1
    if cands:
        flow_meta["provenance"] = dict(cands[0]["provenance"])

    units, errors, n_cand = [], [], 0
    for uri in sorted(by_file):
        rel = uri
        abspath = root / uri if not os.path.isabs(uri) else Path(uri)
        if not abspath.exists():
            # A uri the SARIF resolves against a root cull was not given. Report
            # it: the alternative is a candidate that quietly never gets analysed.
            errors.append({"path": rel, "error": "not found under %s" % root})
            flow_meta["unlocated_candidates"] += len(by_file[uri])
            continue
        lines = [c["sink"]["start_line"] for c in by_file[uri]]
        found, missed, err = D.units_at_lines(abspath, rel, lines)
        if err:
            errors.append({"path": rel, "error": err})
            flow_meta["unlocated_candidates"] += len(by_file[uri])
            continue
        if missed:
            flow_meta["unlocated_candidates"] += len(missed)
            errors.append({"path": rel,
                           "error": "no enclosing function for line(s) %s"
                                    % ", ".join(str(m) for m in missed)})
        for unit in found:
            mine = [c for c in by_file[uri] if c["sink"]["start_line"] in unit["matched_lines"]]
            unit["flow"] = {
                "source": src.name,
                "provenance": mine[0]["provenance"],
                "candidates": [{"candidate_id": c["candidate_id"],
                                "line": c["sink"]["start_line"],
                                "column": c["sink"]["start_column"],
                                "message": c["extra"].get("message"),
                                "rule_id": c["extra"].get("rule_id"),
                                "path": list(c["path"]),
                                "allocation": c["extra"].get("allocation"),
                                "allocations": c["extra"].get("allocations") or [],
                                "reachability": c["extra"].get("reachability")}
                               for c in mine],
            }
            units.append(unit)
            n_cand += len(mine)

    note("cull: %s produced %d candidate(s) in %d function(s) across %d file(s); "
         "%d with a capacity from another frame"
         % (source, len(cands), len(units), len(by_file), flow_meta["cross_frame"]))
    return units, errors, n_cand, sorted(by_file)


def _records_from_evidence(a, root, source, flow_meta, note):
    """Layer 2 from the database. Run (or read) the flow source, take the
    write-evidence objects cull's pack emitted, and build one record per write
    from them. Returns None when no evidence is there, which sends the scan
    down the legacy text route with a note saying so."""
    import json as _json
    from .extract.codeql_evidence import (ALL_EDGES, call_edges_from_sarif, evidence_from_sarif,
                                          mark_harness_reach, reachable_functions,
                                          records_from_evidence)
    from .flowsources.sarif import unescape_message
    if source == "sarif":
        sarif_path = a.from_sarif
        src = SarifFlowSource(sarif_path, root=str(root))
        why = src.available()
        if why:
            sys.stderr.write("cull: %s\n" % why)
            return None, True
        reader = src
    else:
        budget = getattr(a, "budget_clock", None)
        src = CodeQLFlowSource(db_dir=a.codeql_db, note=note, threads=a.jobs,
                               build_command=getattr(a, "build", None),
                               build_dir=getattr(a, "build_dir", None), budget=budget,
                               ram=getattr(a, "ram", None),
                               disk_cache=getattr(a, "disk_cache", None),
                               stage_timeout=getattr(a, "stage_timeout", None),
                               skip_stages=_skipped_stages(a))
        why = src.available()
        if why:
            sys.stderr.write("cull: %s\n" % why)
            return None, True
        sarif_path = src.run(str(root), a.cwe)
        flow_meta["analysis_stages"] = list(src.stage_log)
        if sarif_path is None:
            for d in src.diagnostics():
                sys.stderr.write("cull: codeql: %s\n" % d)
            if budget is None:
                return None, True
            # the clock ran out before this family's evidence landed: the
            # degraded result (`cull.budget`), never a missing one
            flow_meta["diagnostics"] = list(src.diagnostics())
            if a.cwe == "CWE-787" and getattr(a, "diff", None):
                budget.fallback = "tree-sitter over the files the diff changes"
                note("cull: budget: CWE-787 evidence did not land; %s" % budget.fallback)
                return None, "fallback"
            note("cull: budget: %s evidence did not land; no records for it" % a.cwe)
            flow_meta["layer2"] = "codeql"
            return [], False
        reader = SarifFlowSource(sarif_path, root=str(root), source_name=src.name)
        flow_meta["codeql_database"] = src.database_path
    flow_meta["sarif"] = sarif_path
    cands = list(reader.candidates(str(root), a.cwe))      # fills reachability
    with open(sarif_path, "r", encoding="utf-8") as fh:
        doc = _json.load(fh)
    lifetime = a.cwe in ("CWE-416", "CWE-415")
    if lifetime:
        from .extract import lifetime_evidence as _L
        objs = _L.evidence_from_sarif(doc, unescape_message)
        recs = _L.records_from_evidence(objs, getattr(reader, "reachability", None) or {},
                                        a.cwe, root=str(root))
    else:
        objs = evidence_from_sarif(doc, unescape_message)
        if not objs:
            note("cull: %s carries no write evidence (an older query pack?); using the "
                 "legacy text extractor" % sarif_path)
            return None, False
        recs = records_from_evidence(objs, getattr(reader, "reachability", None) or {}, a.cwe,
                                     root=str(root),
                                     flow_steps=getattr(reader, "flow_steps", None) or {})
        fe = getattr(a, "_frontend", None)
        if fe is not None:
            from .extract.codeql_evidence import record_from_evidence
            fe.after_evidence(objs, recs, lambda ev: record_from_evidence(ev, None, a.cwe, None),
                              note)
    edges = call_edges_from_sarif(doc, unescape_message)
    from .reach import resolve_entries
    entries = resolve_entries(a.entry, {x for e in edges for x in e})
    reach_fns = reachable_functions(edges, entries)
    if not lifetime:
        from .external import function_spans
        # every function's extent, for mapping another query set's alerts
        flow_meta["_spans"] = function_spans(doc, unescape_message)
        flow_meta["_reach_fns"] = sorted(reach_fns)
    n_harness = mark_harness_reach(recs, reach_fns)
    # the provenance the case file prints: the engine and the pack that ran
    prov = dict(cands[0]["provenance"]) if cands and cands[0].get("provenance") else \
        {"source": src.name, "engine": getattr(src, "version", lambda: "codeql")()}
    prov["layer2"] = "codeql free evidence" if lifetime else "codeql write evidence"
    for r in recs:
        r.setdefault("flow", {})["provenance"] = prov
        r["flow"]["source"] = "codeql"
    flow_meta["provenance"] = prov
    flow_meta["call_edges"] = len(edges)
    # diff proximity also follows functions handed to others by address
    flow_meta["_edges"] = call_edges_from_sarif(doc, unescape_message, kinds=ALL_EDGES)
    flow_meta["_direct_edges"] = call_edges_from_sarif(doc, unescape_message, kinds=("direct",))
    flow_meta["entry_points"] = entries
    flow_meta["harness_reachable_functions"] = len(reach_fns)
    note("cull: %d call edge(s); %d function(s) reachable from %s; %d write(s) marked"
         % (len(edges), len(reach_fns), ", ".join(entries), n_harness))
    flow_meta["flow_candidates"] = len(cands)
    flow_meta["evidence_writes"] = len(objs)
    flow_meta["layer2"] = "codeql"
    flow_meta["sources"] = [src.name]
    flow_meta["diagnostics"] = list(src.diagnostics())
    tiers = {}
    for c in cands:
        t = c["extra"].get("reachability")
        if t:
            tiers[t] = tiers.get(t, 0) + 1
    flow_meta["reachable"] = tiers
    note("cull: layer 2 from the database: %d write(s) with evidence, %d flow candidate(s)"
         % (len(objs), len(cands)))
    return recs, False


def scan(a, command_line):
    """The product: orchestrate CodeQL, triage both memory-safety families,
    and hand the analyst one list ranked by how likely each finding is."""
    import time as _time
    a._t0 = _time.monotonic()
    a.stage_timeout = _stage_timeout(a)
    if getattr(a, "budget", None):
        from .budget import Budget
        a.budget_clock = Budget(a.budget)
    if getattr(a, "language", "cpp") != "cpp":
        if a.cwe not in ("auto", "memory") or a.from_sarif:
            sys.stderr.write("cull: --language %s runs candidate packs on a CodeQL database "
                             "only (no --cwe, no --from-sarif)\n" % a.language)
            return 2
        if CodeQLFlowSource().available():
            sys.stderr.write("cull: %s\n" % CodeQLFlowSource().available())
            return 2
        return _scan_memory(a, command_line)
    if a.cwe in ("auto", "memory"):
        family = a.cwe
        if family == "auto":
            probe = _pick_flow_source(a, lambda m: None)
            family = "memory" if probe == "codeql" else "CWE-787"
        if family == "memory":
            return _scan_memory(a, command_line)
        a.cwe = family
    if getattr(a, "extra_queries", None) and not a.quiet:
        sys.stderr.write("cull: candidate packs (--extra-queries) run in memory mode only (CodeQL, "
                         "--cwe memory or auto); none ran with --cwe %s\n" % a.cwe)
    got = _scan_one(a, command_line)
    return got


def _scan_memory(a, command_line):
    """Both families on one database, merged into one ranked list."""
    import copy
    import shutil
    import tempfile
    tmp = None
    if not a.codeql_db and not a.from_sarif:
        tmp = tempfile.mkdtemp(prefix="cull-codeql-")
        a.codeql_db = str(Path(tmp) / "db")
    try:
        parts = []
        clock = getattr(a, "budget_clock", None)
        say = (lambda m: None) if a.quiet else (lambda m: sys.stderr.write(m + "\n"))
        want_hints = _wants_hints(a)
        hints = (None, [])
        from .budget import FAMILY_RESERVE, HINTS_RESERVE
        from . import packs as _packs
        cfg = _packs.current()
        c_family = _packs.LANGUAGES.get(getattr(a, "language", "cpp")) == "c-cpp"
        if not a.from_sarif and not _ensure_database(a, say):
            return 2
        for fam in ("CWE-787", "CWE-416"):
            if not c_family:
                break
            has_pack = cfg.evidence_pack(fam) is not None
            if not has_pack and not a.from_sarif:
                if fam != "CWE-787":
                    say("cull: no evidence pack configured for %s; its stages do not run "
                        "(docs/extending.md says how to add one)" % fam)
                    continue
                say("cull: no evidence pack configured for CWE-787; the text route "
                    "(tree-sitter) decides the writes")
            if clock is not None:
                # CWE-787's optional stages leave the CWE-416 evidence its
                # share, and the input hints theirs
                clock.reserve = ((FAMILY_RESERVE + (HINTS_RESERVE if want_hints else 0.0))
                                 * clock.seconds if fam == "CWE-787" else 0.0)
            b = copy.copy(a)
            b.cwe = fam
            b.flow_source = ("codeql" if has_pack else "tree-sitter") \
                if not a.from_sarif else a.flow_source
            got = _scan_one(b, command_line, collect=True)
            if isinstance(got, int):
                return got
            parts.append((fam, got))
            if fam == "CWE-787" and want_hints:
                # straight after the write evidence's family, before lifetime,
                # null and integer: the hints feed a fuzzer's dictionary
                if clock is not None:
                    clock.reserve = FAMILY_RESERVE * clock.seconds
                hints = _input_hints(a, say)
        diff_flow = (frozenset(), [])
        if getattr(a, "diff", None):
            note = (lambda m: None) if a.quiet else (lambda m: sys.stderr.write(m + "\n"))
            diff_flow = _diff_flow(a, note)
        if not parts:
            parts.append(("CWE-787", ([], [], _empty_meta(a, command_line), 0)))
        m787 = parts[0][1][2]
        if not m787.get("_spans") and c_family:
            # no call-graph stage ran: function extents from the parser, so an
            # alert still lands in the function that holds it
            m787["_spans"] = D.function_spans(Path(a.path).resolve(), tuple(a.include),
                                              tuple(a.exclude))
        native = _native_records(a, m787.get("_spans") or {}, set(m787.get("_reach_fns") or ()),
                                 say) if c_family else ([], [])
        external = _external_records(a, m787.get("_spans") or {},
                                     set(m787.get("_reach_fns") or ()), say)
    finally:
        if tmp:
            shutil.rmtree(tmp, ignore_errors=True)
    from .consolidate import consolidate, mark_tier
    import collections as _collections
    kept = [r for _, (k, _r, _m, _s) in parts for r in k]
    recs = [r for _, (_k, rr, _m, _s) in parts for r in rr]
    suppressed = sum(s for _, (_k, _r, _m, s) in parts)
    for r in recs:
        r.pop("triage_rank", None)
        r.pop("triage_tier", None)
    nat_recs, nat_stages = native
    recs.extend(nat_recs)
    nat_kept, nat_supp = R.filter_findings(nat_recs, a.min_confidence)
    kept.extend(nat_kept)
    suppressed += nat_supp
    ext_recs, ext_stages = external
    if ext_recs:
        from .triage_evidence import score_records as _score_evidence
        _score_evidence(ext_recs)
        recs.extend(ext_recs)
        ext_kept, ext_supp = R.filter_findings(ext_recs, a.min_confidence)
        kept.extend(ext_kept)
        suppressed += ext_supp
    meta = dict(parts[0][1][2])
    edges = sorted({e for _, (_k, _r, m, _s) in parts for e in m.pop("_edges", [])})
    direct_edges = sorted({e for _, (_k, _r, m, _s) in parts
                           for e in m.pop("_direct_edges", [])})
    meta.pop("_edges", None)
    meta.pop("_direct_edges", None)
    spans = meta.get("_spans") or {}
    for k in ("_spans", "_reach_fns"):
        meta.pop(k, None)
    meta["_call_graph"] = (edges, spans)
    if getattr(a, "diff", None):
        note = (lambda m: None) if a.quiet else (lambda m: sys.stderr.write(m + "\n"))
        meta["diff_proximity"], meta["diff_changed_functions"] = \
            _apply_diff(a.diff, recs, edges, note, spans, diff_flow[0])
    _frontend_finish(a, meta, recs, (lambda m: None) if a.quiet else (lambda m: sys.stderr.write(m + "\n")))
    mark_tier(recs)                    # one list: the families ranked together
    _reach_tiers(a, meta, recs, direct_edges, edges)
    if hints[0] is not None:
        from .hints import annotate
        meta["input_hints"] = {"records": annotate(recs, hints[0]),
                               "functions": len(hints[0])}
    meta["cwe"] = "memory"
    meta["language"] = getattr(a, "language", "cpp")
    # in the order they ran
    fam_stages = [[st for st in (m.get("analysis_stages") or [])] for _, (_k, _r, m, _s) in parts]
    meta["analysis_stages"] = fam_stages[0] + list(hints[1]) + \
        [st for rest in fam_stages[1:] for st in rest] + \
        list(diff_flow[1]) + list(nat_stages) + list(ext_stages)
    meta["families"] = {fam: m["verdict_counts"] for fam, (_k, _r, m, _s) in parts}
    for fam, layer in (("CWE-476", "codeql-null"), ("CWE-190", "codeql-integer")):
        mine = [r for r in nat_recs if r.get("layer2") == layer]
        if mine or any(s["family"] == fam for s in nat_stages):
            meta["families"][fam] = R.summary(mine)
    if ext_stages:
        meta["families"]["external"] = R.summary(ext_recs)
        meta["external"] = {"queries": sorted({st["stage"] for st in ext_stages}),
                            "alerts": len(ext_recs),
                            "by_stage": dict(_collections.Counter(
                                (r.get("external") or {}).get("stage") for r in ext_recs))}
    for key in ("units", "candidates", "arith", "arith_report", "arith_fits", "refused"):
        meta[key] = sum(m.get(key) or 0 for _, (_k, _r, m, _s) in parts)
    meta["verdict_counts"] = R.summary(recs)
    meta["evidence_tiers"] = dict(_collections.Counter(
        r.get("triage_tier_name") for r in recs if r.get("triage_tier_name")))
    meta["consolidation"] = consolidate(kept)[1]
    if getattr(a, "budget_clock", None) is not None:
        meta["budget"] = a.budget_clock.summary()
    _run_provenance(a, meta, recs)
    return _emit(a, recs, kept, meta, suppressed,
                 (lambda m: None) if a.quiet else (lambda m: sys.stderr.write(m + "\n")))


def _ensure_database(a, note):
    """Memory mode needs a database whatever packs run: the candidate packs
    analyse it even when no evidence pack is configured. Build it now unless
    it is there already. False when it could not be built."""
    if not a.codeql_db or (Path(a.codeql_db) / "codeql-database.yml").is_file():
        return True
    src = CodeQLFlowSource(db_dir=a.codeql_db, note=note, threads=a.jobs,
                           build_command=getattr(a, "build", None),
                           build_dir=getattr(a, "build_dir", None),
                           budget=getattr(a, "budget_clock", None),
                           ram=getattr(a, "ram", None))
    why = src.available()
    if why:
        sys.stderr.write("cull: %s\n" % why)
        return False
    if src.create_database(str(Path(a.path).resolve()), getattr(a, "language", "cpp")) is None:
        for d in src.diagnostics():
            sys.stderr.write("cull: codeql: %s\n" % d)
        return False
    return True


def _empty_meta(a, command_line):
    """The scan metadata when no evidence family ran (a Java database, or no
    pack for any family): the same keys, nothing counted."""
    root = Path(a.path).resolve()
    return {"version": __version__, "cwe": "memory", "root": str(root),
            "evidence_tiers": {}, "root_uri": root.as_uri() + "/", "files": 0,
            "units": 0, "candidates": 0, "arith": 0, "arith_report": 0, "arith_fits": 0,
            "refused": 0, "layer3": "not applicable (no evidence family ran)",
            "floor": bool(a.floor), "errors": [], "command_line": command_line,
            "verdict_counts": R.summary([]), "flow_source": "codeql", "diagnostics": [],
            "provenance": None, "flow_candidates": None, "cross_frame": 0,
            "unlocated_candidates": 0, "sarif": None, "analysis_stages": [],
            "codeql_database": a.codeql_db, "_spans": {}, "_reach_fns": [],
            "_edges": [], "_direct_edges": []}


def _wants_hints(a):
    return not (a.from_sarif or "input-hints" in (getattr(a, "without", None) or []))


def _input_hints(a, note):
    """The `input-hints` stage (`cull.hints`): per function, the constants it
    compares input against. (None, stages) when it did not run."""
    from .flowsources.codeql import find_codeql, has_query, pack_dir
    if not _wants_hints(a) or not a.codeql_db or not has_query("CWE-787", "InputHints.ql"):
        return None, []
    from .flowsources.sarif import unescape_message
    from .hints import by_function, objects_from_sarif
    src = CodeQLFlowSource(db_dir=a.codeql_db, note=note, threads=a.jobs,
                           ram=getattr(a, "ram", None),
                           disk_cache=getattr(a, "disk_cache", None),
                           stage_timeout=getattr(a, "stage_timeout", None),
                           budget=getattr(a, "budget_clock", None))
    out = str(Path(a.codeql_db).parent / (Path(a.codeql_db).name + ".input-hints.sarif"))
    doc = src.analyze_stage(find_codeql(), a.codeql_db, "CWE-787", "input-hints",
                            [str(pack_dir("CWE-787") / "InputHints.ql")], out, core=False)
    if doc is None:
        return None, list(src.stage_log)
    got = by_function(objects_from_sarif(doc, unescape_message))
    note("cull: input-hints: constants compared in %d function(s)" % len(got))
    return got, list(src.stage_log)


def _reach_tiers(a, meta, recs, direct_edges, all_edges):
    """`reach_tier` and `call_chain` on every record (`cull.reach`)."""
    from .reach import annotate, resolve_entries
    nodes = {x for e in all_edges for x in e}
    meta["reach_tiers"] = annotate(recs, direct_edges, all_edges,
                                   resolve_entries(a.entry, nodes))


def _stage_timeout(a):
    """`--stage-timeout`: its value, the default cap when it is not given, none at 0."""
    from .budget import DEFAULT_STAGE_TIMEOUT
    v = getattr(a, "stage_timeout", None)
    if v is None:
        return DEFAULT_STAGE_TIMEOUT
    return float(v) if v > 0 else None


def _run_provenance(a, meta, recs):
    """What the run was made of (`cull.provenance`), for JSON and SARIF."""
    import time as _time
    from .provenance import run_provenance
    t0 = getattr(a, "_t0", None)
    meta["run_provenance"] = run_provenance(
        a, meta, recs, (_time.monotonic() - t0) if t0 is not None else 0.0)


def _emit(a, recs, kept, meta, suppressed, note):
    """Bound, write, and give the exit status: 1 for a REPORT (0 with
    --exit-zero), 0 otherwise. With --dropped-out, every record the output
    leaves out goes to that file first, and the output says so."""
    shown = _cap(a, list(kept), meta)
    if getattr(a, "dropped_out", None):
        meta["dropped_out"] = _write_dropped(a, recs, kept, shown)
        note("cull: %d left-out record(s) written to %s"
             % (meta["dropped_out"]["records"], a.dropped_out))
    text = R.RENDERERS[a.format](shown, meta, suppressed)
    if a.out:
        with open(a.out, "w") as fh:
            fh.write(text)
        note("cull: wrote %s" % a.out)
    else:
        sys.stdout.write(text)
    if getattr(a, "exit_zero", False):
        return 0
    return 1 if any(r["verdict"] == A.REPORT for r in shown) else 0


DROPPED_SCHEMA = "cull-dropped/v1"


def _write_dropped(a, recs, kept, shown):
    """One JSON line per record the output does not carry, with why:
    proven-fits (the arithmetic proved it stays in its object; left out of
    the bug-candidate SARIF), below-min-confidence, or top-functions."""
    import hashlib
    from . import evidence_record as EV
    from .report import _is_bug_candidate
    in_kept = {id(r) for r in kept}
    in_shown = {id(r) for r in shown}
    candidates_only = a.format == "sarif-bug-candidates"
    rows, counts = [], {}
    for r in recs:
        if id(r) in in_shown and (not candidates_only or _is_bug_candidate(r)):
            continue
        if not _is_bug_candidate(r):
            reason = "proven-fits"
        elif id(r) not in in_kept:
            reason = "below-min-confidence"
        else:
            reason = "top-functions"
        ev = EV.build(r)
        loc = ev["location"]
        counts[reason] = counts.get(reason, 0) + 1
        rows.append({"schema": DROPPED_SCHEMA, "candidate_id": ev["candidate_id"],
                     "reason": reason, "verdict": ev["verdict"], "family": ev["family"],
                     "rule": EV.rule_id(r), "path": loc["path"], "line": loc["line"],
                     "column": loc["column"], "function": loc["function"],
                     "tier": ev["tier"], "why": ev["why"],
                     "score": round(float(r["triage"]), 4)
                     if isinstance(r.get("triage"), (int, float)) else None})
    rows.sort(key=lambda o: (o["path"] or "", o["line"] or 0, o["column"] or 0,
                             o["candidate_id"], o["reason"]))
    text = "".join(json.dumps(o, sort_keys=True) + "\n" for o in rows)
    with open(a.dropped_out, "w") as fh:
        fh.write(text)
    return {"schema": DROPPED_SCHEMA, "path": a.dropped_out, "records": len(rows),
            "by_reason": counts, "sha256": hashlib.sha256(text.encode("utf-8")).hexdigest()}


def _cap(a, kept, meta):
    """`--top-functions` and `--max-flow-paths`: bound what is written, and say so."""
    n = getattr(a, "top_functions", None)
    if n:
        kept, omitted, total = R.top_functions(kept, n)
        meta["top_functions"] = {"n": n, "functions": total, "records_omitted": omitted}
    m = getattr(a, "max_flow_paths", None)
    if m is not None:
        dropped = 0
        for r in kept:
            paths = r.get("flow_steps") or []
            if len(paths) > m:
                dropped += len(paths) - m
                r["flow_steps"] = sorted(paths, key=lambda p: len(p.get("steps") or []))[:m]
        meta["flow_paths_omitted"] = dropped
    return kept


#: The families memory mode runs after writes, reads and lifetime:
#: (--without name, family, stage, query, record builder module).
NATIVE = (("null", "CWE-476", "null-evidence", ("NullEvidence.ql", "NullFlowEvidence.ql"),
           "null_evidence"),
          ("integer", "CWE-190", "integer-evidence", ("IntegerEvidence.ql",), "integer_evidence"))


def _skipped_stages(a):
    """Optional analysis stages `--without` leaves out."""
    return frozenset(s for s in (getattr(a, "without", None) or []) if s == "flow-steps")


def _native_records(a, spans, reach_fns, note):
    """Null dereference and integer overflow/underflow: each its own optional
    stage on the scan's database, its records scored by its own module."""
    import importlib
    import json as _json
    from .flowsources.codeql import find_codeql, pack_dir
    from .flowsources.sarif import unescape_message
    if a.from_sarif or not a.codeql_db:
        return [], []
    src = CodeQLFlowSource(db_dir=a.codeql_db, note=note, threads=a.jobs,
                           ram=getattr(a, "ram", None),
                           disk_cache=getattr(a, "disk_cache", None),
                           stage_timeout=getattr(a, "stage_timeout", None),
                           budget=getattr(a, "budget_clock", None))
    exe = find_codeql()
    root = str(Path(a.path).resolve())
    recs = []
    for name, fam, stage, query, module in NATIVE:
        if name in (getattr(a, "without", None) or []):
            continue
        if pack_dir(fam) is None:
            note("cull: no evidence pack configured for %s; %s does not run" % (fam, stage))
            continue
        out = str(Path(a.codeql_db).parent / (Path(a.codeql_db).name + "." + stage + ".sarif"))
        doc = src.analyze_stage(exe, a.codeql_db, fam, stage, [str(pack_dir(fam) / q) for q in query],
                                out, core=False)
        if doc is None:
            continue
        mod = importlib.import_module(".extract." + module, __package__)
        objs = mod.evidence_from_sarif(doc, unescape_message)
        if name == "integer" and "integer" not in (getattr(a, "with_", None) or []):
            # the memory-safety class: an overflow whose result decides memory
            # (evidence from a query older than `feeds` is kept: unknown is not none)
            kept = [o for o in objs if o.get("feeds") or "feeds" not in o]
            note("cull: %s: %d of %d site(s) decide memory; --with integer keeps the rest"
                 % (stage, len(kept), len(objs)))
            objs = kept
        got = mod.records_from_evidence(objs, reach_fns, root=root)
        note("cull: %s: %d record(s), %d REPORT" % (stage, len(got),
                                                     sum(1 for r in got if r["verdict"] == A.REPORT)))
        recs.extend(got)
    return recs, list(src.stage_log)


def _external_records(a, spans, reach_fns, note):
    """Run each candidate pack (the configured defaults for the scan's
    language, and every `--extra-queries` one) as its own optional stage on
    the scan's database, and turn its alerts into candidate records
    (`cull.external`)."""
    from . import external as X
    from . import packs as _packs
    from .flowsources.codeql import find_codeql
    if a.from_sarif or not a.codeql_db:
        if getattr(a, "extra_queries", None):
            note("cull: --extra-queries needs a CodeQL database; none here, so none ran")
        return [], []
    try:
        chosen = X.stages(getattr(a, "extra_queries", None) or [],
                          getattr(a, "language", "cpp"),
                          defaults=not getattr(a, "no_default_packs", False))
    except _packs.PackError as e:
        note("cull: %s" % e)
        return [], []
    if not chosen:
        return [], []
    src = CodeQLFlowSource(db_dir=a.codeql_db, note=note, threads=a.jobs,
                           ram=getattr(a, "ram", None),
                           disk_cache=getattr(a, "disk_cache", None),
                           stage_timeout=getattr(a, "extra_timeout", None) or X.DEFAULT_STAGE_TIMEOUT,
                           budget=getattr(a, "budget_clock", None))
    exe = find_codeql()
    db = a.codeql_db
    out = str(Path(db).parent / (Path(db).name + ".external.sarif"))
    extra = _packs.current().additional_packs_args(getattr(a, "additional_packs", None) or ())
    recs, seen = [], set()
    for name, targets in chosen:
        doc = src.analyze_stage(exe, db, "external", name, targets, out, core=False, extra=extra)
        if doc is not None:
            got = X.records_from_sarif(doc, name, spans, reach_fns, root=str(Path(a.path).resolve()),
                                       seen=seen)
            note("cull: %s: %d alert(s) as candidates" % (name, len(got)))
            recs.extend(got)
    return recs, list(src.stage_log)


def _diff_flow(a, note):
    """Delta mode: run `DiffFlow.ql` with the diff's changed lines on the
    scan's database, as an optional stage. Returns (the (path, line) of every
    access a changed line's value reaches, the stage's log)."""
    import shutil as _shutil
    from . import difflow, scoping
    from .flowsources.codeql import find_codeql
    from .flowsources.sarif import unescape_message
    from .flowsources.codeql import has_query
    if a.from_sarif or not a.codeql_db or not has_query("CWE-787", "DiffFlow.ql"):
        return frozenset(), []
    with open(a.diff, "r", encoding="utf-8", errors="replace") as fh:
        changed = scoping.parse_unified_diff(fh.read())
    if not any(changed.values()):
        return frozenset(), []
    src = CodeQLFlowSource(db_dir=a.codeql_db, note=note, threads=a.jobs,
                           ram=getattr(a, "ram", None),
                           disk_cache=getattr(a, "disk_cache", None),
                           stage_timeout=getattr(a, "stage_timeout", None),
                           budget=getattr(a, "budget_clock", None))
    query, tmp = difflow.prepare(changed)
    try:
        db = a.codeql_db
        out = str(Path(db).parent / (Path(db).name + ".sarif"))
        doc = src.analyze_stage(find_codeql(), db, "CWE-787", "diff-flow", [query], out, core=False)
    finally:
        _shutil.rmtree(tmp, ignore_errors=True)
    got = difflow.sites(doc, unescape_message) if doc is not None else set()
    note("cull: diff-flow: a changed line's value reaches %d access(es)" % len(got))
    return frozenset(got), list(src.stage_log)


def _apply_diff(path, recs, edges, note, spans=None, flow=frozenset()):
    """Delta mode: every record in its band by distance from the diff, the
    evidence ordering it inside the band. Every record stays; `cull.scoping`
    says why a filter here would lose bugs. Returns (counts per label, the
    functions the diff changes)."""
    from . import scoping
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        changed = scoping.parse_unified_diff(fh.read())
    counts = scoping.apply(recs, changed, edges, spans, flow)
    fns = sorted(scoping.changed_functions(recs, changed, spans))
    note("cull: diff proximity over %d changed file(s), %d changed function(s): %s"
         % (len(changed), len(fns), ", ".join("%s %d" % kv for kv in sorted(counts.items()))))
    return counts, fns


def _diff_globs(path):
    """--include globs for the files a diff changes, whatever root the
    diff's paths are relative to."""
    from . import scoping
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        changed = scoping.parse_unified_diff(fh.read())
    return sorted(set(g for p in changed for g in (p, "*/" + p)))


def _scan_one(a, command_line, collect=False):
    root = Path(a.path).resolve()
    if not root.exists():
        sys.stderr.write("cull: no such path: %s\n" % a.path)
        return 2
    if a.cwe in ("CWE-416", "CWE-415") and a.flow_source not in ("codeql", "sarif") \
            and not a.from_sarif:
        sys.stderr.write("cull: %s is answered from a CodeQL database only "
                         "(--flow-source codeql or --from-sarif)\n" % a.cwe)
        return 2
    if a.cwe not in ("CWE-787", "CWE-416", "CWE-415"):
        # cull/judge/schemas.py has a CWE-89 question set, but the layer-2
        # extractor here models out-of-bounds writes in C and nothing else: a
        # CWE-89 state would have no `sanitizers_on_path` for the questions to
        # read.  Refuse rather than ask a question about evidence that is absent.
        sys.stderr.write("cull: %s is not modelled; cull produces CWE-787 and "
                         "CWE-416/415 evidence only\n" % a.cwe)
        return 2
    exts = tuple(e if e.startswith(".") else "." + e
                 for e in (x.strip() for x in a.ext.split(",")) if e)

    def note(msg):
        if not a.quiet:
            sys.stderr.write(msg + "\n")

    from .extract import extract_c as _X
    _X.set_target(a.target)

    # ---------------------------------------------------------- stage 1
    source = _pick_flow_source(a, note)
    flow_meta = {"flow_source": source or "tree-sitter", "diagnostics": [],
                 "provenance": None, "flow_candidates": None, "cross_frame": 0,
                 "unlocated_candidates": 0, "sarif": None}
    recs = None
    units, errors, n_cand, files = [], [], 0, []
    if source in ("codeql", "sarif") and not a.legacy_extractor:
        recs, failed = _records_from_evidence(a, root, source, flow_meta, note)
        if failed == "fallback":
            source = "tree-sitter"
            flow_meta["flow_source"] = "tree-sitter (budget fallback)"
            a.include = _diff_globs(a.diff)
        elif failed:
            return 2
    if recs is not None:
        pass
    elif source in ("codeql", "sarif", "all"):
        units, errors, n_cand, files = _units_from_flow_source(a, root, source, flow_meta, note)
        if units is None:
            return 2
    else:
        files = list(D.iter_files(root, exts, tuple(a.include), tuple(a.exclude)))
        note("cull: %d file(s) under %s" % (len(files), root))
        units, errors = [], []

        def do_file(pair):
            return D.scan_file(pair[0], pair[1])

        if a.jobs > 1 and len(files) > 1:
            from concurrent.futures import ThreadPoolExecutor
            with ThreadPoolExecutor(max_workers=a.jobs) as ex:
                results = list(ex.map(do_file, files))
        else:
            results = [do_file(p) for p in files]
        for (ap_, rel), (us, err) in zip(files, results):
            if err:
                errors.append({"path": rel, "error": err})
            units.extend(us)
        n_cand = sum(len(u["candidates"]) for u in units)
        files = [f for f in files]
        note("cull: %d function(s) with %d candidate write sink(s)" % (len(units), n_cand))

    # ------------------------------------------------- function summaries
    # Pass one over every unit: what each function writes into its parameters.
    # Pass two analyses each unit with the others' summaries in hand, so a call
    # to a project function is the write it performs, in the frame where its
    # destination has a size (`cull.extract.summaries`).
    # The repository's declarations first (`cull.extract.facts`): struct fields
    # with their bounds, typedefs, integer macros. Every header under the root
    # is read, whatever `--ext` selected for scanning, because that is where
    # the facts a function body lacks are declared.
    if recs is None:
        from cull.extract.facts import build_facts
        from cull.extract.summaries import build_summaries
        facts = build_facts(str(ap_) for ap_, _ in
                            D.iter_files(root, (".c", ".h"), tuple(a.include), tuple(a.exclude)))
        for u in units:
            u["facts"] = facts
        note("cull: %d struct(s), %d typedef(s), %d constant(s) declared in the tree"
             % (len(facts["structs"]), len(facts["typedefs"]), len(facts["consts"])))
        smap = build_summaries(units, facts=facts)
        for u in units:
            u["summaries"] = smap
        note("cull: %d function(s) summarized; their calls are analysed as writes"
             % len(smap))

        # ---------------------------------------------------- stages 2 and 3
        def do_unit(u):
            # One record per candidate when layer 1 named any, one per function when
            # it did not. Layer 1's capacity travels with each candidate and is
            # consumed by the arithmetic, not merely printed beside it.
            return A.analyze_unit_candidates(u, a.cwe)

        if a.jobs > 1 and len(units) > 1:
            from concurrent.futures import ThreadPoolExecutor
            with ThreadPoolExecutor(max_workers=a.jobs) as ex:
                grouped = list(ex.map(do_unit, units))
        else:
            grouped = [do_unit(u) for u in units]
        recs = [r for group in grouped for r in group]

    supplied = sum(1 for r in recs if r.get("capacity_source"))
    if supplied:
        note("cull: %d candidate(s) took a capacity from another frame" % supplied)
    flow_meta["capacity_supplied"] = supplied

    # A state the schema rejected never reaches layer 3. It is not evidence with a
    # hole in it, it is not evidence, and the honest output is UNDETERMINED with
    # the reason attached rather than a probability derived from nothing.
    malformed = [r for r in recs if not r.get("schema_valid", True)]
    if malformed:
        J.mark_unavailable(malformed,
                           "layer 2 refused: the state is not well formed against "
                           "the %s evidence schema" % a.cwe)
        note("cull: %d state(s) failed schema validation and were not sent to layer 3"
             % len(malformed))
    flow_meta["schema_invalid"] = len(malformed)

    refused = [r for r in recs
               if r["arith_verdict"] is None and r.get("schema_valid", True)]

    have_reach = any((c.get("reachability") for r in recs
                      for c in ((r.get("flow") or {}).get("candidates") or [])))
    if a.layer3_scope == "reachable" and not have_reach:
        # No source established reachability for anything, so "only the reachable
        # ones" would be none of them. A scan that silently judges nothing is the
        # failure this whole layer exists to avoid, so the scope degrades to `all`
        # and says so rather than returning a quiet clean bill of health.
        note("cull: --layer3-scope reachable, but no flow source supplied any "
             "reachability; falling back to 'all'")
        flow_meta["layer3_scope_fallback"] = True
        a.layer3_scope = "all"

    if a.layer3_scope == "reachable":
        # Gate the SPEND, never the evidence. An unasked candidate keeps its
        # state, its refusal codes and its place in the report; what it does not
        # get is a request. On the measured corpus this is the difference between
        # roughly 20 000 requests and a few hundred.
        def _reach(rec):
            flow = rec.get("flow") or {}
            return any(c.get("reachability") for c in flow.get("candidates") or [])

        asked = [r for r in refused if _reach(r)]
        unasked = [r for r in refused if not _reach(r)]
        if unasked:
            J.mark_unavailable(unasked,
                               "not judged: --layer3-scope reachable, and no flow "
                               "source showed attacker data reaching this write")
        note("cull: layer 3 scope 'reachable': asking about %d of %d refused "
             "candidate(s)" % (len(asked), len(refused)))
        flow_meta["layer3_not_asked"] = len(unasked)
        refused = asked
    flow_meta["layer3_scope"] = a.layer3_scope
    arith = [r for r in recs if r["arith_verdict"] is not None]
    note("cull: arithmetic decided %d, refused %d" % (len(arith), len(refused)))

    # ---------------------------------------------------------- stage 4
    meta_jev = {}
    if a.cwe in ("CWE-416", "CWE-415"):
        # the lifetime family has no layer 3 question set: a refused pair keeps
        # its ESCALATE verdict and its tier, and goes to the case file as it is
        layer3 = "not applicable (lifetime family: the tier is the reading)"
    elif not a.jev:
        J.mark_unavailable(refused, "layer 3 not run (off by default; --jev opts in)")
        layer3 = "off (--jev opts in)"
    elif not refused:
        layer3 = "not needed (nothing refused)"
    else:
        why = J.availability()
        if why:
            J.mark_unavailable(refused, "layer 3 not run: %s" % why)
            layer3 = "unavailable: %s" % why
            note("cull: layer 3 unavailable (%s); %d candidate(s) UNDETERMINED"
                 % (why, len(refused)))
        else:
            note("cull: asking layer 3 about %d refused candidate(s)" % len(refused))
            judge = J.Judge(cwe=a.cwe, floor=a.floor, jobs=a.jobs)
            judge.run(refused)
            layer3 = "jev"
            meta_jev = {"jev_requests": judge.requests,
                        "jev_failures": judge.failures,
                        "jev_input_tokens": judge.input_tokens,
                        "jev_output_tokens": judge.output_tokens,
                        "jev_model": judge.model}
            note("cull: layer 3 done: %d request(s), %d failed, %d in / %d out tokens"
                 % (judge.requests, judge.failures,
                    judge.input_tokens, judge.output_tokens))

    # ---------------------------------------------------------- stage 5
    # Triage from the evidence, for every record the judge did not score: the
    # refusal reasons weighted by reachability (`cull.triage_evidence`). The
    # judged score, where there is one, stays.
    from .triage_evidence import score_records as _score_evidence
    n_ev = _score_evidence(recs)
    if n_ev:
        note("cull: %d record(s) triaged from their evidence" % n_ev)
    edges = flow_meta.pop("_edges", [])
    direct_edges = flow_meta.pop("_direct_edges", [])
    flow_meta["_call_graph"] = (edges, flow_meta.get("_spans") or {})
    if getattr(a, "diff", None) and not collect:
        flow_meta["diff_proximity"], flow_meta["diff_changed_functions"] = \
            _apply_diff(a.diff, recs, edges, note, flow_meta.get("_spans"))
    kept, suppressed = R.filter_findings(recs, a.min_confidence)
    meta_esc = {}
    if a.escalate or a.escalate_tokens:
        from . import escalate as E
        from .consolidate import mark_tier as _mt
        _mt(recs)
        band = [r for r in kept if r.get("verdict") in (J.ESCALATE, J.WITHHELD)]
        backend = E.JevBackend()
        why = backend.availability()
        if why:
            note("cull: layer 5 unavailable (%s); nothing escalated" % why)
            meta_esc = {"escalation": {"backend": backend.name, "unavailable": why,
                                       "sent": 0, "failed": 0, "not_sent_budget": 0,
                                       "refused": 0, "determinations": {}}}
        else:
            note("cull: escalating up to %s case(s) of %d in the band to layer 5 (%s)"
                 % (a.escalate or "any number", len(band), backend.name))
            meta_esc = {"escalation": E.escalate(band, backend, a.escalate or None,
                                                 a.escalate_tokens, cwe=a.cwe)}
            note("cull: layer 5 done: %(sent)d sent, %(failed)d failed, %(not_sent_budget)d "
                 "outside the budget, determinations %(determinations)s" % meta_esc["escalation"])

    # Layer 4's consolidation runs over the kept findings whatever the format, so
    # the counts in a text summary describe the same grouping the case files use.
    from .consolidate import consolidate, mark_tier
    mark_tier(recs)                    # every format reports the same ranks
    _groups, consolidation = consolidate(kept)
    import collections as _collections
    tier_counts = dict(_collections.Counter(r.get("triage_tier_name") for r in recs
                                            if r.get("triage_tier_name")))
    meta = {"version": __version__, "cwe": a.cwe, "root": str(root),
            "evidence_tiers": tier_counts,
            "root_uri": root.as_uri() + "/", "files": len(files),
            "units": len(units), "candidates": n_cand,
            "arith": len(arith),
            "arith_report": sum(1 for r in arith if r["arith_verdict"] == 1),
            "arith_fits": sum(1 for r in arith if r["arith_verdict"] == 0),
            "refused": len(refused), "layer3": layer3, "floor": bool(a.floor),
            "errors": errors, "command_line": command_line,
            "verdict_counts": R.summary(recs)}
    meta.update(meta_jev)
    meta.update(meta_esc)
    meta.update(flow_meta)
    meta["consolidation"] = consolidation
    if getattr(a, "budget_clock", None) is not None:
        meta["budget"] = a.budget_clock.summary()

    if collect:
        meta["_edges"] = edges
        meta["_direct_edges"] = direct_edges
        return kept, recs, meta, suppressed
    _reach_tiers(a, meta, recs, direct_edges, edges)
    _frontend_finish(a, meta, recs, note)
    _run_provenance(a, meta, recs)
    return _emit(a, recs, kept, meta, suppressed, note)


def _frontend_finish(a, meta, recs, note):
    """The scan's frontend (`cull.frontend`) has the last word: what a proof
    against a size it inferred means, and where each record is in the
    original."""
    fe = getattr(a, "_frontend", None)
    if fe is None:
        return
    from .frontend import META_KEY
    meta[META_KEY] = fe
    fe.finish(recs, meta, note)


def _configure_or_fail(a, fetch_missing=False):
    from . import packs as _packs
    cfg = _packs.configure(a.config, home=a.home, offline=getattr(a, "offline", False),
                           lock=a.lock)
    return _packs.resolve(cfg, fetch_missing=fetch_missing, tolerate=True)


def _fetch(a):
    """`cull fetch`: exit 0 done, 2 configuration, 3 fetch or lock mismatch, 4 leak."""
    from . import fetch as F, home as H, packs as _packs
    say = (lambda m: None) if a.quiet else (lambda m: sys.stderr.write(m + "\n"))
    try:
        cfg = _packs.configure(a.config)
    except _packs.PackError as e:
        sys.stderr.write("cull fetch: %s\n" % e)
        return 2
    from . import auth
    bad = auth.check_env()
    if bad:
        sys.stderr.write("".join("cull fetch: %s\n" % x for x in bad))
        return 2
    home = H.resolve_home(a.home)
    try:
        doc = F.fetch(cfg, home, lock_file=Path(a.lock) if a.lock else None,
                      locked=a.locked, strict=a.strict, note=say)
    except F.LeakError as e:
        sys.stderr.write("cull fetch: %s\n" % e)
        return 4
    except (F.FetchError, H.HomeError) as e:
        sys.stderr.write("cull fetch: %s\n" % e)
        return 3
    except _packs.PackError as e:
        sys.stderr.write("cull fetch: %s\n" % e)
        return 2
    say("cull fetch: %d pack(s), %d front-end plugin(s) in %s%s"
        % (len(doc["packs"]), len(doc["frontends"]), home,
           " (matches the lock)" if a.locked else "; wrote %s" % (a.lock or H.lock_path(home))))
    return 0


def _check_extensions(a):
    """`cull check` without a SARIF: the home (--offline) or the configuration.
    Exit 0 fine, 1 problems (each on stderr), 2 no home or lock / bad config."""
    from . import home as H, packs as _packs
    if a.offline:
        h = H.resolve_home(a.home)
        if not h.is_dir():
            sys.stderr.write("cull check: no cull home at %s\n" % h)
            return 2
        lock = Path(a.lock) if a.lock else H.lock_path(h)
        if not lock.is_file():
            sys.stderr.write("cull check: no lock at %s\n" % lock)
            return 2
        problems, _notes = H.check(h, strict=a.strict, lock=lock)
    else:
        try:
            cfg = _packs.configure(a.config, home=a.home, lock=a.lock)
            _packs.resolve(cfg, fetch_missing=False, tolerate=False)
            problems = []
            from . import frontend
            for name, ep in frontend.available().items():
                d = frontend.describe(name, ep)
                if d.get("error"):
                    problems.append("front-end plugin %s: %s" % (name, d["error"]))
        except _packs.PackError as e:
            problems = [str(e)]
    if a.json:
        sys.stdout.write(json.dumps({"schema": "cull-check-extensions/v1",
                                     "valid": not problems, "problems": problems}, indent=1) + "\n")
    for x in problems:
        sys.stderr.write("cull check: %s\n" % x)
    if not problems and not a.json:
        sys.stdout.write("ok: %s\n" % ("the home has everything an offline run needs"
                                        if a.offline else "every configured pack and plugin loads"))
    return 1 if problems else 0


def _version(a):
    """`cull version [--json]`: cull-core, CodeQL, each pack and front-end plugin."""
    from . import engine, frontend, packs as _packs
    from .flowsources.codeql import find_codeql
    try:
        cfg = _configure_or_fail(a)
    except _packs.PackError as e:
        sys.stderr.write("cull: %s\n" % e)
        return 2
    exe = find_codeql()
    doc = {"schema": "cull-version/v1",
           "cull-core": {"version": __version__, "plugin_api": frontend.PLUGIN_API,
                         "lock_version": 1},
           "codeql": {"version": engine.codeql_version(exe), "path": exe} if exe else None,
           "home": str(cfg.home) if cfg.home else None, "offline": cfg.offline,
           "packs": [], "frontends": []}
    for p in cfg.packs.values():
        src = p.source.raw if p.source else getattr(p, "locked_source", None)
        doc["packs"].append({"name": p.name, "kind": p.kind,
                             "version": p.version or (p.source.version() if p.source else None),
                             "source": src, "loaded": p.path is not None})
    for name, ep in sorted(frontend.available().items()):
        doc["frontends"].append(frontend.describe(name, ep))
    if a.json:
        sys.stdout.write(json.dumps(doc, indent=1) + "\n")
        return 0
    out = ["cull-core %s (front-end plugin API %d)" % (__version__, frontend.PLUGIN_API),
           "codeql    %s" % ((doc["codeql"] or {}).get("version") or "absent")]
    for p in doc["packs"]:
        out.append("pack      %-26s %-10s %s" % (p["name"], p["version"] or "-", p["source"]))
    for f in doc["frontends"]:
        out.append("plugin    %-26s %-10s %s%s" % (f["name"], f["version"] or "-", f["source"] or "-",
                                                    "  ERROR: " + f["error"] if f.get("error") else ""))
    sys.stdout.write("\n".join(out) + "\n")
    return 0


def main(argv=None, prog=None, implicit_scan=False):
    """Every command, with every credential cull knows of masked in its output."""
    from . import auth
    out, err = sys.stdout, sys.stderr
    if not isinstance(out, auth.MaskingStream):
        sys.stdout = auth.MaskingStream(out)
    if not isinstance(err, auth.MaskingStream):
        sys.stderr = auth.MaskingStream(err)
    try:
        auth.secrets()                              # register what the environment holds
        return _main(argv, prog, implicit_scan)
    finally:
        try:
            sys.stdout.flush()
            sys.stderr.flush()
        finally:
            sys.stdout, sys.stderr = out, err


def _main(argv=None, prog=None, implicit_scan=False):
    argv = list(sys.argv[1:] if argv is None else argv)
    ap = build_parser(prog, implicit_scan)
    if implicit_scan and argv and argv[0] == "scan":
        argv = argv[1:]
    a = ap.parse_args(argv)
    if not implicit_scan and a.command == "templates":
        from . import query
        return query.main_templates()
    if not implicit_scan and a.command == "query":
        from . import query
        return query.main_query(a)
    if not implicit_scan and a.command == "check":
        from . import check
        if a.sarif:
            return check.main(a.sarif, a.json)
        return _check_extensions(a)
    if not implicit_scan and a.command == "fetch":
        return _fetch(a)
    if not implicit_scan and a.command == "version":
        return _version(a)
    if not implicit_scan and a.command == "rerank":
        from . import rerank
        if not (a.diff or a.feedback):
            ap.error("rerank needs --diff, --feedback or both")
        return rerank.main(a.sarif, a.feedback, a.out, diff_path=a.diff)
    if not implicit_scan and a.command in ("doctor", "packs"):
        from . import packs as _packs
        try:
            _packs.configure(a.config, home=a.home, offline=a.offline, lock=a.lock)
            _packs.resolve(_packs._CURRENT, fetch_missing=False, tolerate=True)
        except _packs.PackError as e:
            sys.stderr.write("cull: %s\n" % e)
            return 2
        from . import doctor
        sys.stdout.write(doctor.report() if a.command == "doctor" else doctor.packs_report())
        return 0
    if not implicit_scan and a.command != "scan":
        ap.print_help()
        return 2
    from . import packs as _packs
    say = (lambda m: None) if a.quiet else (lambda m: sys.stderr.write(m + "\n"))
    try:
        cfg = _packs.configure(a.config, home=a.home, offline=a.offline, lock=a.lock)
        if a.offline:
            from . import home as H
            problems, _notes = H.check(cfg.home, lock=Path(a.lock) if a.lock else None)
            if problems:
                sys.stderr.write("cull: --offline: the home %s is missing what this scan "
                                 "needs:\n" % cfg.home)
                sys.stderr.write("".join("  %s\n" % x for x in problems))
                return 2
        _packs.resolve(cfg, fetch_missing=True, note=say)
        if a.extra_queries:
            cfg.candidate_packs(a.language, a.extra_queries)
    except _packs.PackError as e:
        sys.stderr.write("cull: %s\n" % e)
        return 2
    if getattr(a, "frontend", None):
        from .frontend import FrontendError, open_frontend
        if not a.path:
            ap.error("--from %s needs the path it wrote" % a.frontend)
        try:
            a._frontend = open_frontend(a.frontend, a.path)
        except FrontendError as e:
            ap.error(str(e))
        if not a.build and not a.from_sarif:
            cmd = a._frontend.build_command()
            if cmd:
                a.build = cmd
                a.build_dir = a.path
    if not a.path:
        ap.error("a path to scan is required")
    cl = " ".join([prog or "cull"] + list(argv))
    return scan(a, cl)


if __name__ == "__main__":
    sys.exit(main(prog="python3 -m cull"))
