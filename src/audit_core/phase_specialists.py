"""Each phase's specialist fan-out, and which of them a run accounted for.

GENERATED FILE — do not edit by hand. Regenerate with:

    PYTHONPATH=src python scripts/gen_phase_specialists.py

``LEADS`` maps a phase to its lead subagent; ``SPECIALISTS`` maps a phase to the
specialists that lead fans out to, parsed from the ``## Specialists`` section of
the lead's brief in ``.claude/agents/``. ``CONDITIONAL`` names the ones whose
brief marks them as applying only to some targets, so they reconcile as N/A
without a recorded decision.

The phase ledger records participation against this roster
(``audit_core.phase_closure.record_specialist``) and ``phase_status`` reports
what is unaccounted. A lead doing a specialist's work itself is a legitimate
call; it is recorded as ``lead`` so it is visible rather than invisible.
"""

from __future__ import annotations

LEADS: dict[str, str] = {
    "p0": "scope-analyst",
    "p1": "fingerprint-analyst",
    "p2": "threat-modeler",
    "p3": "triage-analyst",
    "p4": "manual-reviewer",
    "p5": "dynamic-analyst",
    "p6": "exploit-dev",
    "p7": "severity-analyst",
    "p8": "report-writer",
    "p9": "remediation-verifier",
    "p10": "monitoring-engineer",
}

SPECIALISTS: dict[str, tuple[str, ...]] = {
    "p0": (
        "provenance-analyst",
    ),
    "p1": (
        "value-flow-analyst",
        "access-model-analyst",
        "dependency-analyst",
        "fork-lineage-analyst",
    ),
    "p2": (
        "trust-boundary-mapper",
        "invariant-deriver",
        "attack-tree-builder",
    ),
    "p3": (
        "threat-xref-prioritizer",
    ),
    "p4": (
        "access-control-reviewer",
        "accounting-reviewer",
        "oracle-pricing-reviewer",
        "reentrancy-composition-reviewer",
        "upgradeability-reviewer",
        "cross-chain-reviewer",
        "mev-ordering-reviewer",
        "business-logic-reviewer",
        "spec-conformance-reviewer",
        "account-abstraction-reviewer",
    ),
    "p5": (
        "invariant-harness-engineer",
        "fuzzing-engineer",
        "formal-verifier",
        "mutation-coverage-analyst",
    ),
    "p6": (
        "poc-author",
        "exploit-chain-composer",
        "economic-viability-modeler",
    ),
    "p7": (
        "dedup-dispute-analyst",
    ),
    "p8": (
        "disclosure-redaction-reviewer",
    ),
    "p9": (
        "regression-upgrade-safety-reviewer",
    ),
    "p10": (
        "ir-runbook-engineer",
        "reaudit-trigger-analyst",
    ),
}

#: Specialists their own brief marks as target-conditional.
CONDITIONAL: frozenset[str] = frozenset({
    "account-abstraction-reviewer",
    "cross-chain-reviewer",
})
