"""Tests for attack-tree leaf enumeration via clingo ASP (#2013).

The cut-set enumeration is clingo-gated; the graceful-degradation path is tested
unconditionally by forcing the module's HAS_CLINGO flag off.
"""

from __future__ import annotations

import pytest

from audit_core.phases.p2_threat_modeling import attack_tree_asp as ata
from audit_core.phases.p2_threat_modeling.attack_tree_asp import (
    run_attack_tree_enumeration,
)

# Root OR of: AND(seize pauser[med], bypass timelock[low]); a mitigated direct
# path; and a single high-feasibility oracle leaf.
_TM = {"attackTrees": [{"id": "T1", "root": {
    "goal": "steal funds", "type": "OR", "children": [
        {"goal": "path-1", "type": "AND", "children": [
            {"goal": "seize pauser", "type": "LEAF", "feasibility": "medium"},
            {"goal": "bypass timelock", "type": "LEAF", "feasibility": "low"}]},
        {"goal": "path-2 direct", "type": "LEAF", "feasibility": "high",
         "mitigated": True},
        {"goal": "path-3 oracle", "type": "LEAF", "feasibility": "high"},
    ]}}]}


def test_skipped_when_clingo_absent(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ata, "HAS_CLINGO", False)
    d = run_attack_tree_enumeration(_TM).to_dict()
    assert d["status"] == "skipped"
    assert "clingo" in d["skippedReason"]
    assert d["treesAnalyzed"] == 1
    assert d["scenarios"] == []


@pytest.mark.skipif(not ata.HAS_CLINGO, reason="clingo not installed")
def test_enumerates_minimal_cut_sets_and_excludes_mitigated() -> None:
    d = run_attack_tree_enumeration(_TM).to_dict()
    assert d["status"] == "run"
    got = {(s["plausibility"], tuple(s["leaves"])) for s in d["scenarios"]}
    assert got == {
        ("high", ("path-3 oracle",)),
        ("low", ("bypass timelock", "seize pauser")),
    }
    # ranked: high/size-1 scenario before the low/size-2 one
    assert d["scenarios"][0]["leaves"] == ["path-3 oracle"]


@pytest.mark.skipif(not ata.HAS_CLINGO, reason="clingo not installed")
def test_and_requires_all_leaves() -> None:
    tm = {"attackTrees": [{"id": "T", "root": {
        "goal": "g", "type": "AND", "children": [
            {"goal": "a", "type": "LEAF", "feasibility": "high"},
            {"goal": "b", "type": "LEAF", "feasibility": "medium"}]}}]}
    d = run_attack_tree_enumeration(tm).to_dict()
    assert len(d["scenarios"]) == 1
    assert d["scenarios"][0]["leaves"] == ["a", "b"]
    assert d["scenarios"][0]["plausibility"] == "medium"  # weakest leaf


@pytest.mark.skipif(not ata.HAS_CLINGO, reason="clingo not installed")
def test_fully_mitigated_tree_has_no_scenario() -> None:
    tm = {"attackTrees": [{"id": "T", "root": {
        "goal": "g", "type": "OR", "children": [
            {"goal": "only", "type": "LEAF", "feasibility": "high",
             "mitigated": True}]}}]}
    d = run_attack_tree_enumeration(tm).to_dict()
    assert d["status"] == "run"
    assert d["scenarios"] == []


@pytest.mark.skipif(not ata.HAS_CLINGO, reason="clingo not installed")
def test_mcp_wiring(tmp_path) -> None:
    import asyncio
    import json

    from audit_core.mcp_server import mcp

    p2 = tmp_path / "audit-output" / "p2_threat_modeling"
    p2.mkdir(parents=True)
    (p2 / "threat-model.json").write_text(json.dumps(_TM))
    asyncio.run(mcp.call_tool("attack_scenarios", {"repo": str(tmp_path)}))
    out = p2 / "attack-scenarios.json"
    assert out.exists()
    data = json.loads(out.read_text())
    assert data["status"] == "run"
    assert len(data["scenarios"]) == 2
    assert (p2 / "attack-scenarios.md").exists()
