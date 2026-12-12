"""Layer 3 questions, keyed by CWE class (NOT by language). One narrow
judgment per question. Verify exact field names against https://docs.typesafe.ai/api
before production; Score level key is the least-certain detail.

v2 (2026-09-17): the CWE-787 set was rebuilt around a construction-versus-guard
decomposition. `length_attacker_controlled` was removed from the verdict because it
encodes ONE threat model: in 55 of 111 oracle cases the vulnerability varies the
destination capacity or the write's starting offset, not the length, so the honest
answer is identical for the vulnerable and the safe member of the pair and multiplying
by it zeroed out correct judgments (33 of 45 true vulns dropped). A write is safe if
EITHER its arithmetic makes it fit by construction OR a runtime check enforces it;
those are two independent defenses. `attacker_influences_write` keeps the
attacker-control signal for severity and prioritization, but it is deliberately NOT a
factor in the verdict. The CWE-89 set is UNCHANGED (composed AUC 1.000 on the oracle
corpus; with only 3 negatives there is no evidence that would justify changing it).

v3 (2026-09-17): `bounded_by_construction` gained one sentence, that arithmetic
which can overflow, wrap or truncate does not bound anything by construction. This
is configuration CA of the v3 experiment, chosen on a 148-case tune set by a rule
frozen before the first model call and then measured on 559 held-out cases from 191
family-disjoint Juliet families: true vulnerabilities dropped at the 0.2 threshold
went from 2/191 to 0/191, and the lowest probability assigned to any true
vulnerability from 0.168 to 0.318. `compose()` is unchanged. The alternative, a
separate `allocation_size_computation_sound` question, was run at the same time and
degraded the result; it is not shipped.

v4 (2026-09-20): `extent_constrained_by_check` added, and it is the first question
in this set added because of a measurement on REAL code rather than on Juliet.
Measured on real code: `bounds_check_adequate` asks whether the checks bound the
write to `sink.dest_capacity` FOR ALL INPUTS, which is unanswerable when 66% of real
writes have no resolved destination -- so it returns a near-constant 0.0666 for the
vulnerable member of a CVE pair and 0.0883 for the fixed one, moving in 4 pairs of
29. `compose()` then collapses to `write_reachable`, which is ~0.78 for everything,
and the whole corpus piles into one 0.1-wide bucket at 0.59. A constant cannot rank.

The new question asks about CONSTRAINT rather than SUFFICIENCY, which is answerable
from evidence that lacks a capacity. `compose()` is deliberately UNCHANGED, so the
verdict path and every figure measured through it are untouched while this is
evaluated; `compose_triage()` is where it is used.

Adding a question changes the payload layer 3 receives. Thresholds are fitted to
one payload, so the honest position is that `juliet-v3` describes
the four-question payload and not this one. It is recorded here rather than silently
absorbed."""
def build_questions(cwe):
    if cwe=="CWE-89":
        return {
          "source_untrusted":{"type":"noul","instructions":
            "Does `source.expr` carry input controlled by an untrusted party?"},
          "sanitizer_adequate":{"type":"noul","instructions":
            "Do `sanitizers_on_path` neutralize SQL injection for this sink? "
            "Parameterized queries count; HTML/generic escaping does NOT."},
          "sink_reachable":{"type":"noul","instructions":
            "Is `sink` reachable at runtime, not dead or test-only code?"},
          "severity_if_exploited":{"type":"score","instructions":
            "Severity if attacker-controlled SQL executes.",
            "criteria":["read non-sensitive","read sensitive",
                        "modify/auth bypass","full DB compromise"]}}
    if cwe=="CWE-787":
        return {
          "bounded_by_construction":{"type":"noul","instructions":
            "Ignore every runtime check. Considering ONLY the constant sizes and the pointer "
            "arithmetic, is every byte written by `sink.expr` guaranteed to land inside the "
            "destination allocation? Compare the byte count in `sink.write_length_expr` with "
            "`sink.dest_capacity`, and account for where the write BEGINS relative to the "
            "start of that allocation (a destination pointer offset before or after the first "
            "byte of the object shifts the whole write)."
            " Arithmetic that can overflow, wrap modulo the width of its type, or "
            "truncate does NOT bound anything by construction: if any value the "
            "operands can take makes the destination smaller than the write, answer no."},
          "bounds_check_adequate":{"type":"noul","instructions":
            "Do `bounds_checks_on_path` bound the write to `sink.dest_capacity` for ALL inputs? "
            "An off-by-one or signed comparison that a negative defeats does NOT count."},
          "extent_constrained_by_check":{"type":"noul","instructions":
            "Does any check in `bounds_checks_on_path` CONSTRAIN the quantity that "
            "decides how far this write reaches -- the expressions in "
            "`extraction.model.extent_expressions`? Answer about constraint, NOT "
            "about sufficiency: a check that bounds the index or the length at all "
            "counts here even if you cannot tell whether the bound is small enough, "
            "because the destination's capacity is often not in this evidence. "
            "`extraction.model.extent_constrained` and the `constrains_extent` flag "
            "on each check are cull's own structural answer; disagree with them if "
            "the statements say otherwise."},
          "write_reachable":{"type":"noul","instructions":
            "Is `sink` reachable at runtime, not dead code?"},
          "attacker_influences_write":{"type":"noul","instructions":
            "Does input from an untrusted party influence the length, the index, or the "
            "destination address of the write at `sink`? Consider `source.expr`, "
            "`source.origin` and `flow_path`."},
          "severity_if_exploited":{"type":"score","instructions":
            "Severity if the write goes out of bounds.",
            "criteria":["1-byte into padding","bounded in struct",
                        "control-flow corruption","reliable RCE primitive"]}}
    raise ValueError(f"no schema for {cwe}")
