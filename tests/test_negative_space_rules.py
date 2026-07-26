"""Tests for the declarative negative-space rules (#1990)."""

from __future__ import annotations

import dataclasses
import re

import pytest

from audit_core.logic.negative_space import family_predicates
from audit_core.logic.rules import load as load_ruleset
from audit_core.phases.p1_fingerprinting.negative_space_rules import (
    _PROJECTIONS,
    _SURFACED,
    RULESET,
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


# ── the #2071 family extension is surfaced, not dropped (#3072) ──────────────

def test_read_never_written_is_surfaced() -> None:
    # `read_never_written` fires from facts this module already feeds, but the
    # hard-coded query blocks never asked for it: a mapping read on a key nothing
    # ever writes (an uninitialized / mis-keyed read, always the zero default)
    # was derived into the model and then silently discarded. (#3072)
    facts = NegativeSpaceFacts(reads=[("payout", "owed")])
    findings = derive_negative_space(facts)
    reads = [f for f in findings if f.template == "uninitialized-read"]
    assert [f.node for f in reads] == ["owed"]
    assert reads[0].confidence == "low"


def test_read_that_is_written_somewhere_is_not_flagged() -> None:
    # The mirror of write-only-mapping: a mapping with a writer anywhere in scope
    # is initialized, so surfacing the new rule must not become a false alarm.
    facts = NegativeSpaceFacts(reads=[("payout", "owed")], writes=[("credit", "owed")])
    assert [f for f in derive_negative_space(facts)
            if f.template == "uninitialized-read"] == []


def test_unguarded_sink_is_surfaced() -> None:
    # `unguarded_sink` had no fact field on NegativeSpaceFacts at all, so a
    # sensitive egress with no dominating guard could never fire through this
    # producer however the caller phrased the facts. (#3072)
    facts = NegativeSpaceFacts(sensitive_sink=["withdraw"])
    nodes = [f.node for f in derive_negative_space(facts)
             if f.template == "unguarded-sink"]
    assert nodes == ["withdraw"]


def test_guarded_sink_is_not_flagged() -> None:
    facts = NegativeSpaceFacts(sensitive_sink=["withdraw"], has_guard=["withdraw"])
    assert [f for f in derive_negative_space(facts)
            if f.template == "unguarded-sink"] == []


def test_oracle_without_staleness_check_is_surfaced() -> None:
    # Same missing-field gap for `oracle_no_staleness` — a stale-price exposure
    # the ruleset derives was unreachable from this entry point. (#3072)
    facts = NegativeSpaceFacts(oracle_read=["getPrice"])
    nodes = [f.node for f in derive_negative_space(facts)
             if f.template == "missing-staleness-check"]
    assert nodes == ["getPrice"]


def test_oracle_with_staleness_check_is_not_flagged() -> None:
    facts = NegativeSpaceFacts(oracle_read=["getPrice"], staleness_check=["getPrice"])
    assert [f for f in derive_negative_space(facts)
            if f.template == "missing-staleness-check"] == []


def test_unpausable_mutation_is_surfaced() -> None:
    # And for `unpausable_mutation` — a mutating entry that cannot be halted in
    # an incident. (#3072)
    facts = NegativeSpaceFacts(mutating_entry=["deposit"], has_pause_gate=["sweep"])
    nodes = [f.node for f in derive_negative_space(facts)
             if f.template == "missing-pause-coverage"]
    assert nodes == ["deposit"]


def test_every_family_predicate_is_surfaced() -> None:
    # The p1 driver must not fall behind the family it shares a ruleset with:
    # every defect predicate `logic/negative_space.py` drives generically has to
    # have a row here, or its rule is dead through this producer. (#3072)
    assert set(family_predicates()) <= set(_SURFACED)


def test_every_ruleset_head_is_surfaced_or_an_explicit_projection() -> None:
    # The guard the silent-drop bug asks for: a rule added to negative_space.dl
    # must be either surfaced or explicitly listed as a stratification-only
    # projection, so a new rule cannot go dead unnoticed. (#3072)
    heads = set(re.findall(r"^(\w+)\(", load_ruleset(RULESET), re.M))
    assert heads == set(_SURFACED) | set(_PROJECTIONS)


# ── NegativeSpaceFacts is a value object (#3247) ─────────────────────────────

def test_facts_is_a_frozen_slotted_value_object() -> None:
    # Constructed then only read, so per the #2046 convention it must be
    # frozen+slotted; it was a plain mutable dataclass. (#3247)
    assert NegativeSpaceFacts.__dataclass_params__.frozen
    assert "__slots__" in vars(NegativeSpaceFacts)
    facts = NegativeSpaceFacts(inflow=[("a", "s")])
    with pytest.raises(dataclasses.FrozenInstanceError):
        facts.inflow = ()  # type: ignore[misc]


def test_facts_rows_do_not_alias_the_caller_list() -> None:
    # `f = NegativeSpaceFacts(inflow=[('a','s')]); f.inflow.append(('b','s2'))`
    # silently changed what a caller believed it had already analysed. Rows are
    # copied to tuples, so the fact set is a snapshot. (#3247)
    rows = [("a", "s")]
    facts = NegativeSpaceFacts(inflow=rows)
    rows.append(("b", "s2"))
    assert facts.inflow == (("a", "s"),)
    assert [f.node for f in derive_negative_space(facts)] == ["a"]


def test_facts_is_hashable_for_set_dedup() -> None:
    # Value objects are set-dedupable; mutable list fields made this a TypeError.
    # (#3247)
    a = NegativeSpaceFacts(inflow=[("a", "s")])
    b = NegativeSpaceFacts(inflow=[("a", "s")])
    assert len({a, b}) == 1
