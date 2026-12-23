"""Engagement modes and the deterministic reconciliation. (AUDIT-206)"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from audit_core import cli, run_pipeline
from audit_core import engagement_mode as em
from audit_core import phase_closure as pc


@pytest.fixture(autouse=True)
def _gate_on(monkeypatch):
    monkeypatch.setenv("AUDIT_CORE_PHASE_GATE", "on")


def _write(out: Path, name: str, data: dict) -> None:
    (out / name).parent.mkdir(parents=True, exist_ok=True)
    (out / name).write_text(json.dumps(data))


def _phase(out: Path, phase: str) -> pc.PhaseClosure:
    return next(p for p in pc.closure(out) if p.phase == phase)


def _close(out: Path, *phases: str) -> None:
    for p in phases:
        for t in sorted(_phase(out, p).open_tools):
            pc.record_run(out, t)


def test_every_waived_or_ruled_tool_exists():
    for mode in em.MODES.values():
        assert mode.tools <= set(pc.TOOL_PHASE)
        assert mode.phases <= set(pc.PHASES)
    named = set(em.RULES) | {t for ts in em._LANGUAGE_TOOLS.values() for t in ts}
    assert named <= set(pc.TOOL_PHASE)
    assert tuple(em.MODES) == cli._ENGAGEMENT_MODES


def test_formal_is_the_default_and_waives_nothing(tmp_path):
    assert pc.engagement_mode(tmp_path)["name"] == "formal"
    settled = {t: why for p in pc.closure(tmp_path) for t, why in p.auto_na.items()}
    assert all(why.startswith("demoted") for why in settled.values())


def test_bounty_waives_exactly_the_ceremony(tmp_path):
    waived = pc.set_engagement_mode(tmp_path, "bounty")["waived"]
    p10 = {t for t, p in pc.TOOL_PHASE.items() if p == "p10"}
    assert set(waived) == p10 | {
        "engagement_terms", "intake", "sbom", "effort_estimate", "disclosure"}
    assert _phase(tmp_path, "p10").closed()
    assert not _phase(tmp_path, "p10").started
    assert "scope_recon" in _phase(tmp_path, "p0").open_tools


def test_bounty_opens_the_gate_that_formal_holds(tmp_path):
    ceremony = {"engagement_terms", "intake", "sbom", "effort_estimate"}
    for t in _phase(tmp_path, "p0").open_tools:
        if t not in ceremony:
            pc.record_run(tmp_path, t)
    assert pc.check_phase_order("surface_scan", tmp_path) is not None
    pc.set_engagement_mode(tmp_path, "bounty")
    assert pc.check_phase_order("surface_scan", tmp_path) is None
    pc.set_engagement_mode(tmp_path, "formal")
    assert pc.check_phase_order("surface_scan", tmp_path) is not None


def test_pr_diff_needs_a_base_and_unknown_modes_are_refused(tmp_path):
    with pytest.raises(ValueError, match="base"):
        pc.set_engagement_mode(tmp_path, "pr-diff")
    with pytest.raises(ValueError, match="unknown mode"):
        pc.set_engagement_mode(tmp_path, "contest")
    assert pc.set_engagement_mode(tmp_path, "pr-diff", base="abc")["base"] == "abc"


def test_the_surface_reconciles_into_one_state_per_tool(tmp_path):
    _write(tmp_path, "p1_fingerprinting/fingerprint.json", {"framework": "foundry"})
    pc.record_run(tmp_path, "surface_scan")
    pc.record_run(tmp_path, "graph_analysis", status="skipped")
    pc.record_waiver(tmp_path, "p1", ("fork_delta",), "not a fork")
    row = _phase(tmp_path, "p1").to_dict()
    states = row["states"]
    assert states["RAN"] == ["surface_scan"]
    assert states["SKIPPED_MISSING_BINARY"] == ["graph_analysis"]
    assert states["WAIVED"] == ["fork_delta"]
    assert states["AUTO_NA"] == ["hardhat_coverage"]
    assert "foundry" in row["autoNa"]["hardhat_coverage"]
    assert states["OPEN"] == row["open"]
    assert sum(map(len, states.values())) == row["expected"]


def test_na_follows_the_evidence_and_is_never_stored(tmp_path):
    name = "p1_fingerprinting/skeleton.json"
    _write(tmp_path, name, {"files": [{"path": "src/A.sol"}]})
    assert "vyper_scan" in _phase(tmp_path, "p3").auto_na
    _write(tmp_path, name, {"files": [{"path": "src/A.sol"}, {"path": "src/B.vy"}]})
    assert "vyper_scan" in _phase(tmp_path, "p3").open_tools
    assert not pc.ledger_path(tmp_path).exists()


@pytest.mark.parametrize("data", [
    None, {}, {"files": []},
    {"files": [{"path": "a.sol"}], "degraded": True},
    {"files": [{"path": "a.sol"}], "coverageLimitation": "half the tree was unreadable"},
])
def test_silence_is_not_evidence(tmp_path, data):
    if data is not None:
        _write(tmp_path, "p1_fingerprinting/skeleton.json", data)
    assert em.auto_na(tmp_path) == {}


def test_cross_chain_tools_need_a_scan_that_looked(tmp_path):
    name = "p2_threat_modeling/cross-chain-code-scan.json"
    _write(tmp_path, name, {"totalFilesScanned": 0})
    assert em.auto_na(tmp_path) == {}
    _write(tmp_path, name, {"totalFilesScanned": 9})
    assert "bridge_contracts" in em.auto_na(tmp_path)
    _write(tmp_path, name, {"totalFilesScanned": 9, "oappFeatures": [{}]})
    assert em.auto_na(tmp_path) == {}


def test_a_failed_run_is_not_explained_away(tmp_path):
    pc.record_run(tmp_path, "surface_scan", status=pc.ERRORED)
    assert _phase(tmp_path, "p1").states["surface_scan"] == "OPEN"


def test_the_sweep_leaves_out_what_the_mode_waives(tmp_path, monkeypatch):
    ran = []
    monkeypatch.setattr(run_pipeline, "_run_step",
                        lambda repo, out, cmd, skip: ran.append(cmd) or (True, ""))
    run_pipeline.run_pipeline(tmp_path, tmp_path / "o", only=0,
                              validate_between=False, mode="bounty")
    assert "scope-recon" in ran
    assert not {"sbom", "effort-estimate"} & set(ran)
