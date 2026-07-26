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
