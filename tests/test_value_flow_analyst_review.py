"""Guards for the Phase-1 `value-flow-analyst` agent brief.

`.claude/agents/value-flow-analyst.md` is loaded verbatim by the specialist the
p1 lead fans out to, so every artifact its `## Method` names is a read the agent
will actually attempt. The brief must therefore agree with the registry about
*which phase produces each file* — an unqualified read of a later phase's
artifact is an instruction the agent cannot carry out at the moment it runs.
"""

from __future__ import annotations

import re
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]
_AGENT = _ROOT / ".claude" / "agents" / "value-flow-analyst.md"


def _section(start: str, end: str) -> str:
    """The slice of the agent brief between the `start` and `end` headings."""
    text = _AGENT.read_text(encoding="utf-8")
    head = text.index(start)
    return text[head: text.index(end, head)]


def _artifact_dir(name: str) -> str:
    """The output subdirectory the live registry says *name* is written to."""
    from audit_core.mcp_server import _ARTIFACT_MAP

    return _ARTIFACT_MAP[name][0]


def test_expected_policies_cross_check_is_marked_as_a_later_phase_artifact() -> None:
    # Method step 3 told the p1 value-flow specialist to "cross-check the intent
    # against `expected-policies.json`" with no qualification, but that file is
    # written by the p2 `expected_policies` tool — during a first-pass p1 (which
    # is when this agent is spawned) it does not exist. The agent either reports
    # a spurious failure or treats every flagged sink-no-drain as unverifiable
    # and drops the negative-space leads it was spawned to confirm. (#3210)
    assert _artifact_dir("expected-policies.json") == "p2_threat_modeling"
    method = _section("## Method", "## Output")

    assert "expected-policies.json" in method
    assert "p2_threat_modeling" in method, (
        "the brief names `expected-policies.json` without saying which phase "
        "produces it"
    )
    assert re.search(r"only if it is already on disk|if it exists|if present", method), (
        "the cross-check against the p2 artifact is still unconditional"
    )


def test_missing_expected_policies_does_not_drop_the_negative_space_leads() -> None:
    # "Empty ≠ clean" for a phase hand-off too: with `expected-policies.json`
    # absent the specialist must still judge intent from the source and pass the
    # gap on as intent-unverified, rather than silently discarding a candidate
    # permanent-freeze / dead-write bug because the p2 artifact was not there
    # yet. (#3210)
    text = _AGENT.read_text(encoding="utf-8")
    assert "intent-unverified" in _section("## Method", "## Output")
    assert "intent-unverified" in text[text.index("## Output"):], (
        "the Output contract does not carry the unsettled gaps forward to p2/p4"
    )


def test_negative_space_map_is_read_from_its_own_phase_directory() -> None:
    # The same step read `value-flow-completeness.json` by bare filename while
    # step 1 gave a full `audit-output/p1_fingerprinting/` path — an agent
    # cannot tell from the brief alone whether that one is a p1 artifact or
    # another cross-phase read. Pin the path to the registry. (#3210)
    method = _section("## Method", "## Output")
    directory = _artifact_dir("value-flow-completeness.json")
    assert f"audit-output/{directory}/value-flow-completeness.json" in method
