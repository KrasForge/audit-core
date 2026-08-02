"""Attack trees and their ASP cut sets reach p5 as harnesses (#3292).

``attackTrees`` is p2's only artefact that names an end-to-end *attacker
objective* rather than a local smell, and nothing in
``scenario_harness_generator`` read it. Worse, ``attack-scenarios.json``
serialises its cut sets under the shared ``"scenarios"`` key with no shape
marker, so every one of them fell through to the assumption-liveness generator
and became a harness titled "Harness: unknown" with id "H-unknown" — the same
id for all of them, since ``AttackScenario`` has no ``id`` field.
"""

from __future__ import annotations

import json

from audit_core.models import (
    AttackScenario,
    AttackScenarios,
    AttackTree,
    AttackTreeNode,
    ScenarioHarnessInput,
    ThreatModel,
)
from audit_core.phases.p2_threat_modeling.scenario_harness_generator import (
    generate_scenario_harnesses,
)
from audit_core.phases.p2_threat_modeling.threat_tooling import _detect_protocol_types


def _write(path, report) -> str:
    path.write_text(json.dumps(report.to_dict()))
    return str(path)


def _tree() -> AttackTree:
    """A two-branch tree: an AND pair, an OR leaf, and a mitigated leaf."""
    return AttackTree(
        id="lending-exploit",
        protocolType="lending",
        root=AttackTreeNode(
            goal="Drain the lending pool",
            type="OR",
            children=[
                AttackTreeNode(
                    goal="Borrow against inflated collateral",
                    type="AND",
                    children=[
                        AttackTreeNode(goal="Move the spot price",
                                       type="LEAF", feasibility="high"),
                        AttackTreeNode(goal="Borrow at the manipulated price",
                                       type="LEAF", feasibility="high"),
                    ],
                ),
                AttackTreeNode(goal="Seize collateral without repaying",
                               type="LEAF", feasibility="low"),
                AttackTreeNode(goal="Upgrade the comptroller",
                               type="LEAF", feasibility="high",
                               mitigated=True, mitigatedBy="timelock"),
            ],
        ),
    )


# ── Cut sets become goal-directed harnesses ──────────────────────────────


def test_cut_sets_become_attack_path_harnesses(tmp_path):
    """Each minimal cut set is one harness: preconditions, move, root assertion."""
    art = AttackScenarios(
        status="run",
        solver="clingo",
        treesAnalyzed=1,
        scenarios=[
            AttackScenario(
                treeId="lending-exploit",
                rootGoal="Drain the lending pool",
                leaves=["Move the spot price", "Borrow at the manipulated price"],
                plausibility="high",
                size=2,
            ),
            AttackScenario(
                treeId="lending-exploit",
                rootGoal="Drain the lending pool",
                leaves=["Seize collateral without repaying"],
                plausibility="low",
                size=1,
            ),
        ],
    )
    p = _write(tmp_path / "attack-scenarios.json", art)

    out = generate_scenario_harnesses(
        ScenarioHarnessInput(priorArtifacts=[p], protocol="Comp", framework="foundry")
    )

    assert len(out.scenarios) == 2
    # None of them may be the old liveness fallthrough.
    assert all(s.id != "H-unknown" for s in out.scenarios)
    assert len({s.id for s in out.scenarios}) == 2
    assert {s.sourcePhase for s in out.scenarios} == {"attack-tree-asp"}
    assert {s.category for s in out.scenarios} == {"attack-path"}

    two_step = next(s for s in out.scenarios if len(s.preConditions) == 2)
    assert two_step.severity == "high"          # weakest leaf's feasibility
    # Every leaf but the last is setup; the last is the move under test.
    assert "Establish precondition: Move the spot price" in two_step.setupSteps
    assert two_step.actionSteps == ["Execute: Borrow at the manipulated price"]
    assert any("Drain the lending pool" in a for a in two_step.assertionSteps)

    one_step = next(s for s in out.scenarios if len(s.preConditions) == 1)
    assert one_step.severity == "low"
    assert one_step.actionSteps == ["Execute: Seize collateral without repaying"]


# ── Tree fallback when the solver did not cover it ───────────────────────


def test_tree_paths_cover_a_run_without_cut_sets(tmp_path):
    """No clingo → the tree itself still yields one harness per unmitigated leaf."""
    tm = ThreatModel(attackTrees=[_tree()])
    p = _write(tmp_path / "threat-model.json", tm)

    out = generate_scenario_harnesses(
        ScenarioHarnessInput(priorArtifacts=[p], protocol="Comp")
    )

    goals = {s.actionSteps[0] for s in out.scenarios}
    assert goals == {
        "Attempt: Move the spot price",
        "Attempt: Borrow at the manipulated price",
        "Attempt: Seize collateral without repaying",
    }
    # The mitigated leaf is p4's job to check, not a p5 harness.
    assert not any("Upgrade the comptroller" in g for g in goals)
    assert {s.sourcePhase for s in out.scenarios} == {"attack-tree"}
    assert len({s.id for s in out.scenarios}) == 3
    # The AND sub-goal is carried as the path to the leaf.
    two_deep = next(s for s in out.scenarios
                    if s.actionSteps[0].endswith("manipulated price"))
    assert two_deep.preConditions == ["Borrow against inflated collateral"]


def test_cut_sets_suppress_the_tree_fallback_for_the_same_tree(tmp_path):
    """A cut set is strictly better than a path walk — don't emit both."""
    tm = ThreatModel(attackTrees=[_tree()])
    asp = AttackScenarios(
        status="run",
        solver="clingo",
        treesAnalyzed=1,
        scenarios=[AttackScenario(
            treeId="lending-exploit",
            rootGoal="Drain the lending pool",
            leaves=["Seize collateral without repaying"],
            plausibility="low",
            size=1,
        )],
    )
    paths = [_write(tmp_path / "threat-model.json", tm),
             _write(tmp_path / "attack-scenarios.json", asp)]

    out = generate_scenario_harnesses(ScenarioHarnessInput(priorArtifacts=paths))

    assert [s.sourcePhase for s in out.scenarios] == ["attack-tree-asp"]


def test_a_truncated_tree_still_falls_back_to_path_walking(tmp_path):
    """A tree over the solver's leaf cap is named in `truncated` — cover it."""
    tm = ThreatModel(attackTrees=[_tree()])
    asp = AttackScenarios(
        status="run",
        solver="clingo",
        treesAnalyzed=1,
        truncated=["lending-exploit"],
        scenarios=[],
    )
    paths = [_write(tmp_path / "threat-model.json", tm),
             _write(tmp_path / "attack-scenarios.json", asp)]

    out = generate_scenario_harnesses(ScenarioHarnessInput(priorArtifacts=paths))

    assert len(out.scenarios) == 3
    assert {s.sourcePhase for s in out.scenarios} == {"attack-tree"}


# ── audit-core's own label is not evidence of a bridge ───────────────────


def test_pattern_label_is_not_protocol_evidence():
    """"known exploit pattern: bridge-exploit" must not detect a bridge (#3292)."""
    clusters = [{
        "name": "Protocol to EIP-712 / Permit, known exploit pattern: bridge-exploit",
        "description": "matched DeFiHackLabs signature",
    }]
    assert "bridge" not in _detect_protocol_types({}, [], clusters)

    # Real evidence in the boundary half of the name still counts, given two
    # distinct witnesses (#3313).
    real = [
        {"name": "L1 bridge to L2 inbox, known exploit pattern: reentrancy"},
        {"name": "bridge relayer to inbox, known exploit pattern: replay"},
    ]
    assert "bridge" in _detect_protocol_types({}, [], real)
