"""Tests for the declarative negative-space rules (#1990)."""

from __future__ import annotations

from audit_core.phases.p1_fingerprinting.negative_space_rules import (
    NegativeSpaceFacts,
    derive_negative_space,
)


def _templates(findings) -> dict[str, str]:
    return {f.node: f.template for f in findings}


def test_sink_no_drain_fires_when_credited_but_never_drained() -> None:
    facts = NegativeSpaceFacts(
        inflow=[("protocolReward", "collectFee")],
        outflow=[("userBalance", "withdraw")],  # a different node has a drain
    )
    findings = derive_negative_space(facts)
    sinks = [f for f in findings if f.template == "sink-no-drain"]
    assert [f.node for f in sinks] == ["protocolReward"]
    # Provenance: the finding lists the inflow site that credited the node.
    assert sinks[0].inflows == ["collectFee"]
    assert sinks[0].severity == "high"


def test_sink_with_drain_is_not_flagged() -> None:
    facts = NegativeSpaceFacts(
        inflow=[("reward", "accrue")],
        outflow=[("reward", "sweep")],
    )
    assert derive_negative_space(facts) == []


def test_intentional_sink_is_suppressed_not_flagged() -> None:
    facts = NegativeSpaceFacts(
        inflow=[("burnPool", "burn")],
        intentional_sink=["burnPool"],
    )
    findings = derive_negative_space(facts)
    assert len(findings) == 1
    assert findings[0].template == "sink-no-drain"
    assert findings[0].intentSuppressed is True


def test_lock_never_cleared() -> None:
    facts = NegativeSpaceFacts(
        sets_lock=[("pause", "locked"), ("enter", "reentrancyGuard")],
        clears_lock=[("resume", "locked")],  # only `locked` is cleared
    )
    findings = derive_negative_space(facts)
    locks = [f.node for f in findings if f.template == "lock-never-cleared"]
    assert locks == ["reentrancyGuard"]


def test_write_only_mapping() -> None:
    facts = NegativeSpaceFacts(
        writes=[("credit", "owed"), ("record", "seen")],
        reads=[("payout", "owed")],  # only `owed` is read
    )
    findings = derive_negative_space(facts)
    maps = [f.node for f in findings if f.template == "write-only-mapping"]
    assert maps == ["seen"]


def test_all_three_templates_together() -> None:
    facts = NegativeSpaceFacts(
        inflow=[("fees", "take")],
        sets_lock=[("halt", "frozen")],
        writes=[("note", "ledger")],
    )
    findings = derive_negative_space(facts)
    got = _templates(findings)
    assert got["fees"] == "sink-no-drain"
    assert got["frozen"] == "lock-never-cleared"
    assert got["ledger"] == "write-only-mapping"


def test_node_never_credited_is_not_a_sink() -> None:
    # outflow only (no inflow) → not a value sink, nothing fires.
    facts = NegativeSpaceFacts(outflow=[("x", "drain")])
    assert derive_negative_space(facts) == []
