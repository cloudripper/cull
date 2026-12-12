"""Read SARIF into `Candidate`s, whoever produced it.

This module implements the `FlowSource` protocol in `cull.contracts` over a
SARIF 2.1.0 file. It is the only place in cull that knows what SARIF looks like.

Three things it does that a naive reader does not, each because getting it wrong
corrupts something downstream quietly rather than loudly:

**It collapses duplicate adjacent path locations.** CodeQL reports the argument
at a call site and the parameter it binds to as two steps with the same uri,
line and column. A reader that counts steps, or pairs them into edges, is
counting call nodes twice. `PathStep` says so in the contract; this is where it
is enforced.

**It undoes SARIF's own escaping before parsing a message.** Cull's
allocation-provenance query serialises its evidence as JSON in the alert
message, and two layers of escaping sit between that string and `json.loads`:
SARIF doubles literal braces in a message that may take arguments, and CodeQL
backslash-escapes square brackets so they cannot be read as markdown link
syntax. `char[128]` arrives as `char\\[128\\]` inside `{{...}}`. Skip either
step and every payload containing an array type fails to parse, which looks like
an absent field rather than a broken reader.

**It records provenance from the file rather than assuming it.** The engine
version comes from `tool.driver.semanticVersion` and the query pack and its
version from `tool.extensions`, so a finding says what actually produced it.
Thresholds were fitted to one provenance, and
a provenance nobody has measured means the calibrated verdict is withheld.

Foreign SARIF is first class. A file from stock CodeQL queries, or from another
engine entirely, reads as candidates with an unrecognised query pack and no
allocation provenance. That is a weaker candidate, not an error.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
from typing import Any, Dict, List, Mapping, Tuple

from ..contracts import SCHEMA_VERSIONS

# The roles a cull query pack emits, as the last segment of the rule id. The
# convention is fixed in `cull/queries/README.md`; a third role needs a change
# here, which is the point of keying on it.
ROLE_TAINT_PATH = "taint-path"
ROLE_ALLOC_PROVENANCE = "alloc-provenance"
ROLE_ENTRY_REACH = "entry-reach"
# One JSON object per write with everything layer 2 needs, read by
# `cull.extract.codeql_evidence`. Not a candidate: every write is one.
ROLE_WRITE_EVIDENCE = "write-evidence"
# One (caller, callee) edge per resolvable call, for reachability from the
# entry points a consumer declares (`cull scan --entry`).
ROLE_CALL_EDGE = "call-edge"
#: Lifetime evidence (use after free, double free) from cull's `cpp-cwe416`
#: pack: read by `cull.extract.lifetime_evidence`, never a candidate here.
ROLE_FREE_EVIDENCE = "free-evidence"
#: The data-flow steps behind the `input` and `entry-point` labels, one
#: path-problem result per (write, source) with the operand reached; read into
#: `SarifFlowSource.flow_steps`, never a candidate.
ROLE_TAINT_STEPS = "taint-steps"
ROLE_ENTRY_STEPS = "entry-steps"

# How strongly a candidate is reachable, best first. The two tiers are different
# CLAIMS, not degrees of the same one: "an untrusted read reaches this write" is
# a statement about this code, and "a caller could steer this write" is a
# statement about everyone who links against it. Collapsing them would make a
# library and an application look alike, which is exactly the confusion that made
# the stock taint signal unusable as a filter (libpng: 0 tainted writes).
REACH_INPUT = "input"          # a read/fgets/recv/getenv reaches it
REACH_ENTRY = "entry-point"    # a public API parameter reaches it
REACH_ORDER = (REACH_INPUT, REACH_ENTRY)

# Extension to `Candidate.language`. CodeQL calls both C and C++ `cpp`; cull does
# not, because the extractor that fills the evidence is a C extractor.
_LANG_BY_EXT = {
    ".c": "c", ".h": "c",
    ".cc": "cpp", ".cpp": "cpp", ".cxx": "cpp", ".hpp": "cpp", ".hh": "cpp",
    ".hxx": "cpp", ".c++": "cpp", ".h++": "cpp", ".inl": "cpp",
    ".py": "python", ".rs": "rust", ".go": "go", ".java": "java",
    ".js": "javascript", ".ts": "typescript", ".rb": "ruby", ".cs": "csharp",
}

_CWE_TAG = re.compile(r"^external/cwe/cwe-(\d+)$")

# A library pack is not the pack that asked the question. `codeql/cpp-all` is on
# every C++ analysis; naming it as the query pack would make two different
# question sets look like the same provenance.
_LIBRARY_PACK = re.compile(r"-(all|examples)$")


# ------------------------------------------------------------------ reading

def read_sarif(path):
    """Parse a SARIF file. Raises `ValueError` with a usable message if it is not
    one: the caller turns that into a diagnostic, never a traceback."""
    try:
        with open(path, "r", encoding="utf-8") as fh:
            doc = json.load(fh)
    except OSError as exc:
        raise ValueError("cannot read %s: %s" % (path, exc))
    except json.JSONDecodeError as exc:
        raise ValueError("%s is not JSON: %s" % (path, exc))
    if not isinstance(doc, dict) or "runs" not in doc:
        raise ValueError("%s has no 'runs': not a SARIF file" % path)
    return doc


def unescape_message(text):
    """Undo the escaping SARIF and CodeQL apply to an alert message.

    SARIF 2.1.0 section 3.11.5: in a message string, `{{` and `}}` denote literal
    braces, because `{0}` is an argument placeholder. CodeQL additionally escapes
    `[` and `]` so a message cannot be misread as a markdown link. Both are
    reversed here, left to right in one pass so that an already-literal sequence
    in the payload is not mangled twice.
    """
    out = []
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if c in "{}" and i + 1 < n and text[i + 1] == c:
            out.append(c)
            i += 2
        elif c == "\\" and i + 1 < n and text[i + 1] in "[]":
            out.append(text[i + 1])
            i += 2
        else:
            out.append(c)
            i += 1
    return "".join(out)


def collapse_path(steps):
    """Collapse runs of adjacent path steps that agree on (uri, line, column).

    This is the duplicate-adjacent-location rule from `PathStep`. Only RUNS are
    collapsed: a path that legitimately returns to the same expression later
    keeps both visits, because that is a loop and not a call node. The surviving
    step keeps the first non-empty message in the run, since CodeQL labels the
    argument and leaves the parameter blank as often as the reverse.
    """
    out = []
    for s in steps:
        key = (s["uri"], s["start_line"], s["start_column"])
        if out and (out[-1]["uri"], out[-1]["start_line"], out[-1]["start_column"]) == key:
            if not out[-1]["message"] and s["message"]:
                out[-1]["message"] = s["message"]
            if s["end_column"] > out[-1]["end_column"]:
                out[-1]["end_column"] = s["end_column"]
            continue
        out.append(dict(s))
    return out


# ------------------------------------------------------------- SARIF pieces

def _physical(loc):
    """(uri, start_line, start_column, end_column) from a SARIF location, or None."""
    phys = (loc or {}).get("physicalLocation") or {}
    art = phys.get("artifactLocation") or {}
    uri = art.get("uri")
    if not uri:
        return None
    region = phys.get("region") or {}
    line = int(region.get("startLine") or 0)
    # SARIF defaults startColumn to 1 and endColumn to the end of the line; a
    # missing endColumn must not become 0, or an end-before-start range reaches
    # layer 2 and every length computed from it is negative.
    col = int(region.get("startColumn") or 1)
    end = int(region.get("endColumn") or col)
    return uri, line, col, max(end, col)


def _step(tfl):
    loc = (tfl or {}).get("location") or {}
    p = _physical(loc)
    if p is None:
        return None
    uri, line, col, end = p
    return {"uri": uri, "start_line": line, "start_column": col, "end_column": end,
            "message": ((loc.get("message") or {}).get("text") or "")}


def _rules(run):
    """rule id -> rule object, across the driver and every extension.

    A result names its rule by id; the tags that say which CWE it is about live
    on the rule. An extension's rules are as real as the driver's, and cull's own
    pack IS an extension, so a reader that only looks at `driver.rules` cannot
    classify its own queries.
    """
    out = {}
    tool = run.get("tool") or {}
    for comp in [tool.get("driver") or {}] + list(tool.get("extensions") or []):
        for rule in comp.get("rules") or []:
            if rule.get("id"):
                out[rule["id"]] = rule
    return out


def cwe_of_rule(rule):
    """The CWE class a rule is about, as `CWE-787`, or None.

    Read from the `external/cwe/cwe-NNN` tag, which is the convention both cull's
    pack and the stock packs follow. A rule carrying several CWE tags (the stock
    unbounded-write query carries 120, 787 and 805) yields the LOWEST-numbered
    one only if 787 is absent; cull asks about 787 and should recognise a query
    that answers it however else that query is also filed.
    """
    tags = ((rule or {}).get("properties") or {}).get("tags") or []
    cwes = []
    for t in tags:
        m = _CWE_TAG.match(str(t))
        if m:
            cwes.append("CWE-%s" % m.group(1))
    if not cwes:
        return None
    for want in ("CWE-787", "CWE-89"):
        if want in cwes:
            return want
    return sorted(cwes)[0]


def role_of_rule_id(rule_id):
    """The cull role of a rule id, or None for a rule that is not cull's.

    `cull/cpp/cwe-787/alloc-provenance` -> `alloc-provenance`.
    """
    if not rule_id or not str(rule_id).startswith("cull/"):
        return None
    tail = str(rule_id).rsplit("/", 1)[-1]
    return tail if tail in (ROLE_TAINT_PATH, ROLE_ALLOC_PROVENANCE,
                            ROLE_ENTRY_REACH, ROLE_TAINT_STEPS, ROLE_ENTRY_STEPS) else None


def language_of(uri):
    return _LANG_BY_EXT.get(os.path.splitext(uri)[1].lower(), "unknown")


def _tool_versions(run):
    """(engine name, engine version, query pack, query pack version).

    The query pack is cull's own if one ran, because that is the pack whose
    output the calibration would have to describe. Otherwise it is the first
    non-library extension, and `unknown` when the file names none, which is the
    honest answer for SARIF produced by something that does not record it.
    """
    tool = run.get("tool") or {}
    driver = tool.get("driver") or {}
    engine = driver.get("name") or "unknown"
    version = driver.get("semanticVersion") or driver.get("version") or "unknown"
    pack, pack_version = "unknown", "unknown"
    exts = list(tool.get("extensions") or [])
    cull_packs = [e for e in exts if str(e.get("name", "")).startswith("cull/")]
    others = [e for e in exts if not _LIBRARY_PACK.search(str(e.get("name", "")))]
    chosen = (cull_packs or others or [None])[0]
    if chosen:
        pack = chosen.get("name") or "unknown"
        # A local pack's version carries a build hash after `+`; the pack version
        # is the part before it, so that two runs of the same pack compare equal.
        pack_version = str(chosen.get("semanticVersion")
                           or chosen.get("version") or "unknown").split("+")[0]
    return engine, version, pack, pack_version


def _diagnostics_of(run):
    """Engine complaints worth surfacing, verbatim.

    A backend that fails quietly is
    indistinguishable from a clean codebase, so notifications at error and
    warning level become diagnostics and an unsuccessful invocation becomes one
    whether or not it explained itself.
    """
    out = []
    for inv in run.get("invocations") or []:
        if inv.get("executionSuccessful") is False:
            out.append("the analysis reported itself unsuccessful")
        for note in inv.get("toolExecutionNotifications") or []:
            level = note.get("level") or "none"
            text = ((note.get("message") or {}).get("text") or "").strip()
            if level in ("error", "warning") and text:
                out.append("%s: %s" % (level, text))
    return out


# --------------------------------------------------------------- the source

class SarifFlowSource:
    """A `FlowSource` over a SARIF file.

    `root` is the repository the SARIF describes. SARIF uris are relative to a
    `%SRCROOT%` base that the file does not resolve, so the candidate carries the
    uri as given and `root` is what layer 2 joins it against.
    """

    name = "sarif"
    languages = ("c", "cpp", "python", "rust", "go", "java", "javascript",
                 "typescript", "ruby", "csharp", "unknown")
    cwe_classes = ("CWE-787", "CWE-89", "CWE-416", "CWE-415")

    def __init__(self, path, root=None, source_name=None):
        self.path = str(path)
        self.root = str(root) if root else None
        # Drive and ingest reach the same evidence; what differs is where the
        # SARIF came from, and the provenance says which.
        self._source_name = source_name or "sarif"
        self._doc = None
        self._diagnostics: List[str] = []
        self._engine = self._engine_version = "unknown"
        # Allocation provenance that matched no candidate, keyed by location.
        # Layer 2 reads it: a write with no taint path still has a capacity, and that
        # is the field the C extractor could not resolve on its own.
        self.allocations: Dict[Tuple[str, int, int], Mapping[str, Any]] = {}
        # Reachability by write location, for the same reason allocations are
        # published: the claim is about a WRITE, and the walker may be the source
        # that found it.
        self.reachability: Dict[Tuple[str, int], str] = {}
        # The steps behind those labels, by write location: how the data gets
        # to the value that decides the write.
        self.flow_steps: Dict[Tuple[str, int], List[Dict[str, Any]]] = {}

    # -- protocol ----------------------------------------------------------

    def available(self):
        if not os.path.exists(self.path):
            return "no such SARIF file: %s" % self.path
        try:
            self._load()
        except ValueError as exc:
            return str(exc)
        return None

    def version(self):
        try:
            self._load()
        except ValueError:
            return "unknown"
        return "%s %s" % (self._engine, self._engine_version)

    def diagnostics(self):
        return tuple(self._diagnostics)

    def candidates(self, root=None, cwe_class="CWE-787"):
        """Yield candidates for one CWE class. Never raises: a file that cannot be
        read yields nothing and says why through `diagnostics()`."""
        if root:
            self.root = str(root)
        try:
            self._load()
        except ValueError as exc:
            self._diagnostics.append(str(exc))
            return
        for run in self._doc.get("runs") or []:
            for cand in self._candidates_of_run(run, cwe_class):
                yield cand

    # -- internals ---------------------------------------------------------

    def _load(self):
        if self._doc is None:
            self._doc = read_sarif(self.path)
            runs = self._doc.get("runs") or []
            if runs:
                self._engine, self._engine_version, _, _ = _tool_versions(runs[0])
            for run in runs:
                self._diagnostics.extend(_diagnostics_of(run))
        return self._doc

    def _candidates_of_run(self, run, cwe_class):
        rules = _rules(run)
        engine, engine_version, pack, pack_version = _tool_versions(run)
        provenance = {
            "flow_source": self._source_name,
            "engine_version": "%s %s" % (engine, engine_version),
            "query_pack": pack,
            "query_pack_version": pack_version,
            "enricher": None,
            "enricher_version": None,
            "schema_version": "%s %s" % (cwe_class, SCHEMA_VERSIONS.get(cwe_class, "unknown")),
        }

        # Pass one: the allocation provenance, indexed by the write it describes.
        # It has to come first: a candidate is built with its allocation already
        # attached, so that layer 2 never sees a candidate that will grow a field
        # later.
        alloc: Dict[Tuple[str, int, int], List[Mapping[str, Any]]] = {}
        alloc_by_line: Dict[Tuple[str, int], List[Mapping[str, Any]]] = {}
        for result in run.get("results") or []:
            if role_of_rule_id(result.get("ruleId")) != ROLE_ALLOC_PROVENANCE:
                continue
            payloads = self._payloads_of(result)
            if not payloads:
                continue
            loc = self._primary(result)
            if loc is None:
                continue
            uri, line, col, _end = loc
            alloc.setdefault((uri, line, col), []).extend(payloads)
            alloc_by_line.setdefault((uri, line), []).extend(payloads)
        # Keyed BOTH ways, and published, because most allocation rows never match
        # a taint candidate: the taint query fires where an untrusted source
        # reaches a write and the allocation query fires wherever a destination
        # can be traced, so on a library the second outnumbers the first by twenty
        # to one. `merge.enrich_with_allocations` hands those capacities to
        # whichever source did find the write.
        self.allocations.update(alloc)
        for key, payloads in alloc_by_line.items():
            self.allocations.setdefault(key, payloads)

        # The flow steps, by the write they end at.
        for result in run.get("results") or []:
            role = role_of_rule_id(result.get("ruleId"))
            if role not in (ROLE_TAINT_STEPS, ROLE_ENTRY_STEPS):
                continue
            loc = self._primary(result)
            if loc is None:
                continue
            uri, line, _col, _end = loc
            text = unescape_message((result.get("message") or {}).get("text") or "")
            try:
                payload = json.loads(text)
            except ValueError:
                payload = {}
            reach = REACH_INPUT if role == ROLE_TAINT_STEPS else REACH_ENTRY
            for path in self._flows(result):
                if not path:
                    continue
                self.flow_steps.setdefault((uri, line), []).append({
                    "reachability": reach, "operand": payload.get("operand"),
                    "source": payload.get("source"), "steps": path})

        # Pass two: the candidates themselves.
        for result in run.get("results") or []:
            rule_id = result.get("ruleId")
            role = role_of_rule_id(rule_id)
            if role in (ROLE_ALLOC_PROVENANCE, ROLE_WRITE_EVIDENCE, ROLE_CALL_EDGE,
                        ROLE_FREE_EVIDENCE, ROLE_TAINT_STEPS, ROLE_ENTRY_STEPS):
                continue
            rule = rules.get(rule_id) or result.get("rule") or {}
            # A cull taint-path rule is about the class its own id names; anything
            # else is classified by its CWE tags, and a rule with no CWE tag at
            # all is not a candidate for a class-keyed pipeline.
            found = cwe_of_rule(rule)
            if found is None and role == ROLE_TAINT_PATH and "/cwe-" in str(rule_id):
                found = "CWE-%s" % str(rule_id).split("/cwe-")[1].split("/")[0]
            if found != cwe_class:
                continue
            loc = self._primary(result)
            if loc is None:
                continue
            uri, line, col, end = loc
            message = unescape_message((result.get("message") or {}).get("text") or "")
            flows = self._flows(result)
            reach = REACH_ENTRY if role == ROLE_ENTRY_REACH else (
                REACH_INPUT if role == ROLE_TAINT_PATH else None)
            if reach:
                # Best tier wins when both queries reach one write.
                seen = self.reachability.get((uri, line))
                if seen is None or REACH_ORDER.index(reach) < REACH_ORDER.index(seen):
                    self.reachability[(uri, line)] = reach
            found_allocs = alloc.get((uri, line, col)) or alloc_by_line.get((uri, line)) or []
            # One provenance is a capacity. Several are an ambiguity, and layer 2
            # must not pick one: an enricher that cannot establish a field omits
            # it, because a guessed capacity is a confident wrong verdict. Both
            # are carried; only the unambiguous one is offered as `allocation`.
            extra_alloc = found_allocs[0] if len(found_allocs) == 1 else None
            for index, path in enumerate(flows):
                yield {
                    "candidate_id": self._candidate_id(rule_id, uri, line, col, path, index),
                    "language": language_of(uri),
                    "cwe_class": cwe_class,
                    "sink": {"uri": uri, "start_line": line, "start_column": col,
                             "end_column": end, "expr": ""},
                    "path": path,
                    "provenance": dict(provenance),
                    "extra": {
                        "rule_id": rule_id,
                        "message": message,
                        "allocation": extra_alloc,
                        "allocations": found_allocs,
                        "reachability": reach,
                        "code_flow_index": index,
                        "sarif_path": self.path,
                        "root": self.root,
                    },
                }

    def _primary(self, result):
        for loc in result.get("locations") or []:
            p = _physical(loc)
            if p is not None:
                return p
        return None

    def _flows(self, result):
        """Every collapsed thread flow on a result, or one empty path.

        A result may carry several code flows: CodeQL groups alerts that share a
        sink, and two sources reaching one write is two paths, not one. Each
        becomes its own candidate, and layer 2 merges them if it decides they are
        the same finding. A result with no code flow at all still yields a
        candidate with an empty path, which is what a non-path query produces and
        what the contract allows.
        """
        paths = []
        for flow in result.get("codeFlows") or []:
            for thread in flow.get("threadFlows") or []:
                steps = [s for s in (_step(t) for t in thread.get("locations") or [])
                         if s is not None]
                if steps:
                    paths.append(collapse_path(steps))
        return paths or [[]]

    def _payloads_of(self, result):
        """Every JSON evidence object cull's alloc-provenance query put in the message.

        Plural, and it has to be. CodeQL MERGES results that share a location
        into one alert whose message is the several messages joined by newlines,
        so a write whose destination has two possible allocations -- two branches
        of a conditional, two callers passing different buffers -- arrives as two
        JSON objects in one string. Parsing the whole thing as one object fails
        with "Extra data" and the evidence is dropped, which on gzip silently
        lost every provenance for the most interesting writes in the file.
        """
        text = unescape_message((result.get("message") or {}).get("text") or "")
        out = []
        for line in text.splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            payload = self._payload(line)
            if payload is not None:
                out.append(payload)
        return out

    def _payload(self, text):
        try:
            payload = json.loads(text)
        except json.JSONDecodeError as exc:
            self._diagnostics.append(
                "allocation provenance payload did not parse (%s): %s" % (exc, text[:120]))
            return None
        if not isinstance(payload, dict):
            return None
        # The query cannot emit a missing row, so absence is encoded: "" for a
        # string it could not determine, -1 for a byte count. Turn both back into
        # None here, at the boundary, so nothing downstream has to know the
        # sentinel. An enricher that cannot establish a field omits it; a -1 that
        # leaked into a capacity would be a guessed field, which is worse than an
        # absent one.
        for key in ("size_expr", "element_type", "alloc_uri", "alloc_function",
                    "sink_function", "dest", "kind", "mechanism"):
            if payload.get(key) == "":
                payload[key] = None
        for key in ("size_bytes", "element_size", "alloc_line"):
            if payload.get(key) in (-1, None):
                payload[key] = None
        return payload

    def _candidate_id(self, rule_id, uri, line, col, path, index):
        """A stable id: the same SARIF read twice gives the same ids.

        It hashes the sink position, the rule and the collapsed path, so two
        results that differ only in a duplicate location collapse to one id, and
        two paths to the same sink keep different ones.
        """
        digest = hashlib.sha1()
        digest.update(("%s|%s|%d|%d|%d" % (rule_id, uri, line, col, index)).encode("utf-8"))
        for step in path:
            digest.update(("|%s:%d:%d" % (step["uri"], step["start_line"],
                                          step["start_column"])).encode("utf-8"))
        return digest.hexdigest()[:16]
