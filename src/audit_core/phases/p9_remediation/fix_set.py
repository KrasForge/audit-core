"""The Phase-9 fix set: which findings a remediation run verifies (#2437).

Phase 9 verifies a *set of findings* against a fix branch. That set is the p4
manual-review ``findings.json`` when it holds findings, and the p7
``triaged-findings.json`` otherwise. The discriminator is **content, not
presence**: ``apply_finding_proposals([])`` writes a real ``findings.json`` that
holds no findings, so "the file exists" and "the file is the fix set" are
different questions. A first-existing-path rule answers the wrong one, and the
two entrypoints answered it differently — the MCP tools fell back on emptiness
while the CLI handlers fell back only on absence, so the same ``audit-output/``
produced a different remediation verdict depending on how it was driven.

The rule lives here, once, taking already-loaded artifacts so each entrypoint
keeps its own loading conventions (the CLI's explicit ``--findings`` override,
the MCP server's output-dir walk) without being able to drift on the rule
itself.
"""

from __future__ import annotations


def select_fix_set(primary: dict, fallback: dict) -> dict:
    """The fix set: *primary* when it holds findings, else *fallback*.

    *primary* is the p4 ``findings.json`` payload, *fallback* the p7
    ``triaged-findings.json`` payload; either may be ``{}`` for absent.
    """
    return primary if primary.get("findings") else fallback


def phase9_fix_set(
    p4_findings: dict | None,
    p7_triaged: dict | None,
    report: dict | None,
) -> dict:
    """The fix set EVERY Phase-9 sub-phase resolves. (#3682)

    :func:`select_fix_set` picks between p4 and p7; ``resolve_fix_set`` then
    prefers the delivered report, whose ``findings[]`` carry the display ids
    (``H-01``) that 9A writes into ``remediation.json.fixes[].findingId``.
    Composing the two is the whole rule, and #3459 fixed it in the CLI handler
    only. 9C on the MCP path kept a p4-else-p7 loader, so its key space was
    ``F-*`` against a fix set keyed ``H-*``: zero overlap, every residual risk
    back with ``severity: ""`` and ``description: ""``, and #1229's
    "an open critical/high blocks sign-off" gate reading four Highs as blank.
    Inert, in the silent direction, on the entrypoint an LLM-driven audit uses.

    Takes already-loaded artefacts so each entrypoint keeps its own loading
    conventions and neither can drift on the rule. Any argument may be ``{}``
    or ``None`` for absent.
    """
    from audit_core.phases.p9_remediation.automated_remediation import (
        resolve_fix_set,
    )

    upstream = select_fix_set(p4_findings or {}, p7_triaged or {})
    return resolve_fix_set(report or None, upstream, p7_triaged or {})
