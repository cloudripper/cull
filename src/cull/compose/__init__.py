"""Layer 4: compose one probability out of the narrow judgments layer 3 returned.

`compose()` below is the v2 composition. It is the function every measured
number was computed with, and it lives here alone so the shipped path and the
measured path cannot drift apart.
"""


def compose_triage(answers):
    """How much a candidate is WORTH ANALYSING, when nobody can settle it.

    `compose()` answers "is this out of bounds", and on real code that question
    has no answer for most writes: it needs the
    destination's capacity, and 611 of 927 real writes (66%) have none. Both of
    its defenses then read as "absent" for the fixed version of a CVE as readily
    as the vulnerable one, the verdict collapses to reachability, and a constant
    cannot rank a list.

    Triage is a different question and it is answerable from the same evidence:
    of a function's candidates, which is the one worth a human's attention. That
    needs no capacity.

    The measured form, over 576 candidates in the vulnerable members of real
    CVE fix pairs, of which 103 are the write a CVE fix touched:

        ranker                            top 5%   top 10%   mean pct
        aiw x reach x constrained          2.20x     1.86x      37.5
        compose() verdict                  1.60x     1.67x      41.4
        attacker_influences_write alone    1.20x     1.28x      38.5
        aiw x reach x (1 - constrained)    0.60x     0.69x      43.5

    **The last row is what this function shipped first, and it is the worst
    ranker of the set.** The sign is the opposite of the intuition: a write is
    interesting when a check DOES constrain its extent, not when none does. A
    write somebody bothered to put a bounds check around is a write that needed
    one, and a CWE-787 is usually that the check is wrong rather than missing;
    the unconstrained ones are mostly constant-size copies into local scratch.
    That is measured and it is not obvious, so it is written down.

    `attacker_influences_write` is here for the reason it is NOT in the verdict:
    it encodes one threat model, and multiplying a verdict by it zeroed out 33 of
    45 true vulnerabilities on the oracle corpus (`schemas.py` v2). For RANKING it
    is exactly right, and on real code it has the highest variance of any
    question in the set (sd 0.2504) -- one of only two that are discriminating
    rather than returning a constant.

    Not a probability of vulnerability and never to be read as one. No constant
    here is tuned to any corpus and no band is fitted to it; the ordering is the
    output, not the number.
    """
    reach = answers.get("write_reachable", 1.0)
    influence = answers.get("attacker_influences_write", 0.5)
    constrained = answers.get("extent_constrained_by_check")
    if constrained is None:
        # Falling back to `bounds_check_adequate` would rank on a question
        # measured as a constant on real code (sd 0.0615, moving in 3 pairs of 28).
        # A neutral term is more honest than a term that says nothing.
        constrained = 1.0
    return influence * reach * constrained


def compose(answers):
    """Real composition once answers arrive: verdict from narrow judgments.
    answers = {question_id: probability}. Returns P(actionable finding).

    CWE-787 (v2): a write is safe if EITHER its arithmetic makes it fit by
    construction OR a runtime check enforces that it fits. Those are two
    independent defenses, so the verdict is the probability that BOTH defenses
    are absent, times reachability. `attacker_influences_write` is answered but
    is deliberately NOT a factor here: it is severity/prioritization input only.
    CWE-89 is unchanged.
    No constant in this function is tuned to any corpus."""
    if "sanitizer_adequate" in answers:
        return answers["source_untrusted"]*(1-answers["sanitizer_adequate"])*answers["sink_reachable"]
    return ((1-answers["bounded_by_construction"])*(1-answers["bounds_check_adequate"])
            *answers["write_reachable"])
