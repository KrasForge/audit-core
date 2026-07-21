"""Tests for state-machine / message-lifecycle reachability as Datalog (#2017).

`statemachine_datalog.analyze_states` computes reachable / unreachable / dead-end
/ unused over a small transition graph, reusing the graph.dl reachability closure
(#2016) plus the statemachine.dl negation rules. These cover the helper directly
and the two consumers (state_machine_analysis, message_lifecycle_analysis).
"""

from __future__ import annotations

from audit_core.models import MessageLifecycleInput
from audit_core.phases.p2_threat_modeling.message_lifecycle_analysis import (
    _DEFAULT_STATES,
    _DEFAULT_TRANSITIONS,
    analyze_message_lifecycle,
)
from audit_core.phases.p2_threat_modeling.statemachine_datalog import analyze_states

# ── helper ───────────────────────────────────────────────────────────────────

def test_reachable_and_unreachable() -> None:
    # A→B→C linear; D is islanded (never entered).
    r = analyze_states(["A", "B", "C", "D"], [("A", "B"), ("B", "C")], "A")
    assert r.reachable == {"A", "B", "C"}
    assert r.unreachable == ["D"]


def test_true_reachability_beats_no_incoming_heuristic() -> None:
    # X has an incoming edge, but only from an unreachable state Y — so X is
    # genuinely unreachable from the entry. The old "never a toState" heuristic
    # would have missed X (it *is* a toState).
    r = analyze_states(["A", "X", "Y"], [("A", "A"), ("Y", "X")], "A")
    assert "X" in r.unreachable
    assert "Y" in r.unreachable


def test_dead_end_and_unused() -> None:
    # A→B→C: C is a dead-end (incoming, no outgoing); D has no edges (unused).
    r = analyze_states(["A", "B", "C", "D"], [("A", "B"), ("B", "C")], "A")
    assert r.deadEnds == {"C"}
    assert r.unused == {"D"}


def test_unguarded_target_counts_as_incoming() -> None:
    # An unguarded transition (source "") still makes its target "have incoming".
    r = analyze_states(["A", "B"], [("", "B")], "A")
    assert "B" not in r.unused  # it has incoming via the unguarded edge
    assert r.deadEnds == {"B"}   # incoming, no outgoing


def test_empty() -> None:
    r = analyze_states([], [], "")
    assert r.reachable == set()
    assert r.unreachable == []


# ── message-lifecycle reuse ──────────────────────────────────────────────────

def test_default_lifecycle_has_no_unreachable_states() -> None:
    # Every default lifecycle state is reachable from "created" — the reachability
    # check must stay quiet on a well-formed lifecycle (output-preserving).
    report = analyze_message_lifecycle(MessageLifecycleInput())
    assert report.unreachableStates == []


def test_lifecycle_reachability_matches_helper() -> None:
    states = [s.name for s in _DEFAULT_STATES]
    edges = [(t.fromState, t.toState) for t in _DEFAULT_TRANSITIONS]
    r = analyze_states(states, edges, "created")
    assert r.reachable == set(states)  # all reachable
    assert r.unreachable == []
