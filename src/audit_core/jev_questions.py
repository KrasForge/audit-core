"""Typed-decision questions that more than one phase asks. (#3710)

A question asked by two phases about the same kind of state must be the same
question, word for word, or the two answers are not comparable and the cache
in :mod:`audit_core.jev` cannot serve one from the other. So a question whose
answer the integration map (``docs/jev-integration.md`` §3) shares across rows
is defined here once, and each consumer imports it.

Each section is self-contained and names the rows that share it. Keep a
section's definitions together, so two phases adding questions in parallel
touch different blocks of this file.
"""

from __future__ import annotations

from audit_core.jev import Choice, Noul

# ── Rounding beneficiary: 5.12 (reference differential), shared with the p3
# rounding scan's own classifier (rounding_scan.classify_function) and 1.10's
# rounding strategy. ─────────────────────────────────────────────────────────

#: The labels map one-to-one onto ``rounding_scan.Credits``: ``undetermined`` is
#: ``Credits.UNKNOWN``. Kept as the issue spells them so the decision record
#: reads the same as the question.
ROUNDING_FAVOURS_LABELS: dict[str, str] = {
    "caller": "the value this function computes is paid or credited TO the "
              "caller (shares minted, assets paid out, a refund)",
    "protocol": "the value this function computes is owed BY the caller to the "
                "protocol (assets pulled in, shares burned, a fee charged)",
    "undetermined": "the body does not settle who the value is credited to",
}

ROUNDING_FAVOURS = Choice.of(
    "Read the function body. The rounding step it performs computes an amount. "
    "Is that amount credited to the caller, or owed by the caller to the "
    "protocol? Answer from what the body does with the amount, not from the "
    "function's name.",
    ROUNDING_FAVOURS_LABELS,
)

# ── DoS recovery: 5.13 (gas/DoS hotspots), shared with 7.11's "DoS has a
# recovery path?" calibration predicate. ───────────────────────────────────

DOS_RECOVERABLE = Noul(
    "Once this loop or collection has grown too large to process in one "
    "transaction, can a caller still recover: is there a paginated, bounded or "
    "per-item path that removes entries or processes them in parts, so that "
    "the affected funds or functions are not stuck for good?",
    true="a recovery path exists in the code",
    false="once stuck, nothing in the code can unstick it",
)
