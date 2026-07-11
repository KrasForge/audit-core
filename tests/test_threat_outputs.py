"""Tests for Phase 2.4 — Threat Modeling Outputs."""

from __future__ import annotations

import json

import pytest

from audit_core.models import PrivilegeMatrixEntry, ThreatModel
from audit_core.phases.p2_threat_modeling.threat_outputs import (
    _build_privilege_matrix,
    _generate_escalation_paths,
    _generate_hypotheses,
    run_threat_outputs,
)

# ── _build_privilege_matrix ────────────────────────────────────────────────


class TestBuildPrivilegeMatrix:
    def test_empty(self):
        assert _build_privilege_matrix({}) == []

    def test_owner_with_sweep(self):
        actors = {"actors": [
            {"name": "Owner", "instant": True, "timelocked": False,
             "powers": ["sweep"]}
        ]}
        result = _build_privilege_matrix(actors)
        assert len(result) == 1
        assert result[0].actor == "Owner"
        assert result[0].function == "sweep"
        assert result[0].canSteal is True
        assert result[0].instant is True

    def test_admin_with_pause(self):
        actors = {"actors": [
            {"name": "Admin", "instant": False, "timelocked": True,
             "powers": ["pause"]}
        ]}
        result = _build_privilege_matrix(actors)
        assert len(result) == 1
        assert result[0].canFreeze is True
        assert result[0].canSteal is False
        assert result[0].timelocked is True

    def test_unpause_is_not_freeze(self):
        # #967: unpause⊃pause / unfreeze⊃freeze are remediation powers, not
        # dangerous freeze powers.
        actors = {"actors": [
            {"name": "Guardian", "powers": ["unpause", "unfreeze"]}
        ]}
        result = _build_privilege_matrix(actors)
        assert all(e.canFreeze is False for e in result)

    def test_upgrade_power(self):
        actors = {"actors": [
            {"name": "ProxyAdmin", "instant": False, "timelocked": False,
             "powers": ["upgrade"]}
        ]}
        result = _build_privilege_matrix(actors)
        assert result[0].canSteal is True
        assert result[0].canFreeze is True
        assert result[0].canBrick is True

    def test_selfdestruct_power(self):
        actors = {"actors": [
            {"name": "Owner", "powers": ["selfdestruct"]}
        ]}
        result = _build_privilege_matrix(actors)
        assert result[0].canBrick is True
        assert result[0].canSteal is False

    def test_blacklist_power(self):
        actors = {"actors": [
            {"name": "Admin", "powers": ["blacklist"]}
        ]}
        result = _build_privilege_matrix(actors)
        assert result[0].canFreeze is True

    def test_setfee_power(self):
        actors = {"actors": [
            {"name": "Admin", "powers": ["setFee"]}
        ]}
        result = _build_privilege_matrix(actors)
        assert result[0].canSteal is True

    def test_multiple_powers(self):
        actors = {"actors": [
            {"name": "Admin", "powers": ["sweep", "pause", "upgrade"]}
        ]}
        result = _build_privilege_matrix(actors)
        assert len(result) == 3

    def test_multiple_actors(self):
        actors = {"actors": [
            {"name": "Owner", "powers": ["sweep"]},
            {"name": "Pauser", "powers": ["pause"]},
        ]}
        result = _build_privilege_matrix(actors)
        assert len(result) == 2

    def test_no_dangerous_power(self):
        actors = {"actors": [
            {"name": "User", "powers": ["deposit"]}
        ]}
        result = _build_privilege_matrix(actors)
        assert len(result) == 1
        assert result[0].canSteal is False
        assert result[0].canFreeze is False
        assert result[0].canBrick is False

    def test_mint_power(self):
        actors = {"actors": [
            {"name": "Minter", "powers": ["mint"]}
        ]}
        result = _build_privilege_matrix(actors)
        assert result[0].canSteal is True

    def test_setoracle_power(self):
        actors = {"actors": [
            {"name": "Admin", "powers": ["setOracle"]}
        ]}
        result = _build_privilege_matrix(actors)
        assert result[0].canSteal is True

    def test_setprice_power(self):
        actors = {"actors": [
            {"name": "Admin", "powers": ["setPrice"]}
        ]}
        result = _build_privilege_matrix(actors)
        assert result[0].canSteal is True

    def test_rescue_power(self):
        actors = {"actors": [
            {"name": "Admin", "powers": ["rescue"]}
        ]}
        result = _build_privilege_matrix(actors)
        assert result[0].canSteal is True

    def test_drain_power(self):
        actors = {"actors": [
            {"name": "Admin", "powers": ["drain"]}
        ]}
        result = _build_privilege_matrix(actors)
        assert result[0].canSteal is True


# ── _generate_hypotheses ──────────────────────────────────────────────────


class TestGenerateHypotheses:
    def test_empty(self):
        assert _generate_hypotheses([], [], []) == []

    def test_from_risk_clusters(self):
        clusters = [{"name": "Oracle manipulation", "risks": ["price manipulation", "stale data"]}]
        result = _generate_hypotheses(clusters, [], [])
        assert len(result) == 2
        assert "Oracle manipulation" in result[0].riskCluster

    def test_from_bug_classes(self):
        bug_classes = [{"bugClass": "reentrancy"}]
        result = _generate_hypotheses([], bug_classes, [])
        assert len(result) == 1
        assert "reentrancy" in result[0].hypothesis

    def test_from_high_drift(self):
        drift = [{"layer": "actors vs fingerprint", "severity": "high",
                  "expected": "admin", "actual": "missing"}]
        result = _generate_hypotheses([], [], drift)
        assert len(result) == 1
        assert "drift" in result[0].riskCluster.lower()

    def test_from_critical_drift(self):
        drift = [{"layer": "code vs docs", "severity": "critical",
                  "expected": "x", "actual": "y"}]
        result = _generate_hypotheses([], [], drift)
        assert len(result) == 1

    def test_medium_drift_skipped(self):
        drift = [{"layer": "code", "severity": "medium"}]
        result = _generate_hypotheses([], [], drift)
        assert len(result) == 0

    def test_limits_risks_to_two(self):
        clusters = [{"name": "X", "risks": ["a", "b", "c", "d"]}]
        result = _generate_hypotheses(clusters, [], [])
        assert len(result) == 2  # Only first 2 risks per cluster


# ── _generate_escalation_paths ─────────────────────────────────────────────


class TestGenerateEscalationPaths:
    # #1007: the escalation-path generator must cover all 5 doc 2.4 §4.5
    # patterns. Instant-steal / freeze-then-drain / drain-then-brick were
    # present; "multi-actor combo" and "parameter cascading" were missing.

    def test_multi_actor_combo_generated(self):
        # A compromised instant keeper + a distinct timelocked admin combine to
        # effective admin access once the timelock lapses.
        pm = [
            PrivilegeMatrixEntry(actor="Keeper", function="sweep",
                                 instant=True, timelocked=False, canSteal=True),
            PrivilegeMatrixEntry(actor="Admin", function="upgrade",
                                 instant=False, timelocked=True,
                                 canSteal=True, canFreeze=True, canBrick=True),
        ]
        combo = [h for h in _generate_escalation_paths(pm)
                 if "multi-actor combo" in h.hypothesis]
        assert combo
        assert all(h.riskCluster == "privilege-escalation" for h in combo)
        # crosses a trust boundary — names both distinct actors
        assert any("Keeper" in h.hypothesis and "Admin" in h.hypothesis
                   for h in combo)

    def test_multi_actor_combo_requires_distinct_actors(self):
        # A single timelocked actor with no distinct instant actor to pair with
        # must NOT emit a multi-actor combo (that is same-actor territory).
        pm = [
            PrivilegeMatrixEntry(actor="Admin", function="upgrade",
                                 timelocked=True, canSteal=True, canBrick=True),
        ]
        assert not [h for h in _generate_escalation_paths(pm)
                    if "multi-actor combo" in h.hypothesis]

    def test_parameter_cascading_generated(self):
        # setOracle() feeds a downstream liquidation cascade → insolvency.
        pm = [
            PrivilegeMatrixEntry(actor="Admin", function="setOracle",
                                 instant=True, canSteal=True),
        ]
        cascade = [h for h in _generate_escalation_paths(pm)
                   if "parameter cascading" in h.hypothesis]
        assert cascade
        assert all(h.riskCluster == "privilege-escalation" for h in cascade)
        assert any("liquidation cascade" in h.hypothesis for h in cascade)

    def test_parameter_cascading_matches_price_setters(self):
        # Robust to naming variants: setPriceFeed / updateOracle both cascade.
        pm = [
            PrivilegeMatrixEntry(actor="A", function="setPriceFeed"),
            PrivilegeMatrixEntry(actor="B", function="updateOracle"),
            PrivilegeMatrixEntry(actor="C", function="harvest"),
        ]
        cascade = [h for h in _generate_escalation_paths(pm)
                   if "parameter cascading" in h.hypothesis]
        assert len(cascade) == 2  # A and B cascade; harvest (C) does not


# ── orchestrator ────────────────────────────────────────────────────────────


class TestRunThreatOutputs:
    def test_empty_inputs(self, tmp_path):
        result = run_threat_outputs(tmp_path, {}, {}, output_dir=tmp_path)
        assert isinstance(result, ThreatModel)
        assert result.privilegeMatrix == []
        assert result.hypotheses == []

    def test_with_actors(self, tmp_path):
        actors = {"actors": [
            {"name": "Owner", "instant": True, "powers": ["sweep", "pause"]},
        ]}
        result = run_threat_outputs(tmp_path, actors, {}, output_dir=tmp_path)
        assert len(result.privilegeMatrix) == 2

    def test_with_existing_risk_clusters(self, tmp_path):
        existing = {
            "riskClusters": [{"name": "Oracle", "risks": ["stale price"]}],
            "topBugClasses": [{"bugClass": "reentrancy"}],
            "specDriftFindings": [{"layer": "code", "severity": "high", "expected": "x", "actual": "y"}],
        }
        result = run_threat_outputs(tmp_path, {}, existing, output_dir=tmp_path)
        assert len(result.hypotheses) >= 2  # From cluster + bug class + drift

    def test_preserves_existing_fields(self, tmp_path):
        existing = {
            "protocol": "TestVault",
            "trustBoundaries": [{"name": "X"}],
            "notes": "important",
        }
        result = run_threat_outputs(tmp_path, {}, existing, output_dir=tmp_path)
        assert result.protocol == "TestVault"
        assert result.notes == "important"

    def test_saves_raw(self, tmp_path):
        actors = {"actors": [{"name": "Admin", "powers": ["pause"]}]}
        run_threat_outputs(tmp_path, actors, {}, output_dir=tmp_path)
        raw_dir = tmp_path / "raw"
        assert raw_dir.exists()
        files = list(raw_dir.glob("*threat-outputs*"))
        assert len(files) == 1

    def test_to_dict_roundtrip(self, tmp_path):
        actors = {"actors": [{"name": "Owner", "powers": ["sweep"]}]}
        existing = {"riskClusters": [{"name": "X", "risks": ["r1"]}]}
        result = run_threat_outputs(tmp_path, actors, existing, output_dir=tmp_path)
        d = result.to_dict()
        j = json.dumps(d)
        loaded = json.loads(j)
        assert len(loaded["privilegeMatrix"]) == 1
        assert len(loaded["hypotheses"]) >= 1

    def test_full_pipeline_integration(self, tmp_path):
        """Test the full aggregation with realistic data."""
        actors = {"actors": [
            {"name": "Owner", "instant": True, "timelocked": False, "powers": ["sweep", "pause", "upgrade"]},
            {"name": "User", "powers": ["deposit", "withdraw"]},
        ]}
        existing = {
            "protocol": "VaultProtocol",
            "trustBoundaries": [{"name": "Proxy ↔ implementation"}],
            "riskClusters": [
                {"name": "Upgrade safety", "risks": ["storage collision", "re-init"]},
                {"name": "Oracle manipulation", "risks": ["stale price"]},
            ],
            "topBugClasses": [
                {"bugClass": "reentrancy"},
                {"bugClass": "access-control-bypass"},
            ],
            "specDriftFindings": [
                {"layer": "actors", "severity": "high", "expected": "admin", "actual": "missing"},
            ],
        }
        result = run_threat_outputs(tmp_path, actors, existing, output_dir=tmp_path)

        # Privilege matrix
        assert len(result.privilegeMatrix) == 5  # 3 owner powers + 2 user powers
        owner_entries = [p for p in result.privilegeMatrix if p.actor == "Owner"]
        assert len(owner_entries) == 3
        sweep_entry = [p for p in owner_entries if p.function == "sweep"][0]
        assert sweep_entry.canSteal is True
        upgrade_entry = [p for p in owner_entries if p.function == "upgrade"][0]
        assert upgrade_entry.canBrick is True

        # Hypotheses
        assert len(result.hypotheses) >= 5  # 2+1 from clusters, 2 bug classes, 1 drift

        # Preserved fields
        assert result.protocol == "VaultProtocol"

    def test_state_machine_hypotheses_generated(self, tmp_path):
        # #976/#1261: a state_machine dict must contribute state-machine
        # hypotheses to the final threat model.
        sm = {"risks": [
            {"category": "unguarded-transition", "function": "settle",
             "description": "no guard on phase transition"},
        ]}
        result = run_threat_outputs(
            tmp_path, {}, {}, output_dir=tmp_path, state_machine=sm,
        )
        sm_hypos = [h for h in result.hypotheses if h.riskCluster == "state-machine"]
        assert sm_hypos
        assert any("settle" in h.hypothesis for h in sm_hypos)


# ── module docstring / output contract ─────────────────────────────────────


class TestOutputContract:
    def test_docstring_does_not_claim_invariants_json(self):
        # #1008: the module docstring falsely claimed it writes invariants.json
        # (that is Phase 2.3's output); this module emits only threat-model.json.
        from audit_core.phases.p2_threat_modeling import threat_outputs

        doc = threat_outputs.__doc__ or ""
        assert "invariants.json" not in doc
        assert "threat-model.json" in doc

    def test_cli_writes_threat_model_not_invariants(self, tmp_path):
        # #1008: behavioral lock-in — the writer emits threat-model.json and
        # never invariants.json.
        import argparse

        from audit_core.cli import _cmd_threat_outputs

        tm_dir = tmp_path / ".audit" / "p2_threat_modeling"
        tm_dir.mkdir(parents=True)

        args = argparse.Namespace(
            repo=tmp_path,
            output_dir=tmp_path / ".audit",
            actors=None,
            value_flow=None,
            threat_model=None,
            state_machine=None,
            markdown=False,
        )
        _cmd_threat_outputs(args)

        assert (tm_dir / "threat-model.json").exists()
        assert not (tm_dir / "invariants.json").exists()


# ── CLI ────────────────────────────────────────────────────────────────────


class TestCLI:
    def test_to_subcommand_exists(self):
        import sys
        from unittest.mock import patch

        from audit_core.cli import main

        with patch.object(sys, "argv", ["audit-core", "to", "--help"]):
            with pytest.raises(SystemExit) as exc:
                main()
            assert exc.value.code == 0

    def test_threat_outputs_alias(self):
        import sys
        from unittest.mock import patch

        from audit_core.cli import main

        with patch.object(sys, "argv", ["audit-core", "threat-outputs", "--help"]):
            with pytest.raises(SystemExit) as exc:
                main()
            assert exc.value.code == 0

    def test_cli_feeds_state_machine_analysis(self, tmp_path):
        # #976/#1261: the CLI entrypoint must read state-machine-analysis.json
        # and thread it so FSM hypotheses reach threat-model.json.
        import argparse

        from audit_core.cli import _cmd_threat_outputs

        tm_dir = tmp_path / ".audit" / "p2_threat_modeling"
        tm_dir.mkdir(parents=True)
        (tm_dir / "state-machine-analysis.json").write_text(json.dumps({
            "risks": [
                {"category": "backward-transition", "function": "reopen",
                 "description": "state can move backward"},
            ],
        }))

        args = argparse.Namespace(
            repo=tmp_path,
            output_dir=tmp_path / ".audit",
            actors=None,
            value_flow=None,
            threat_model=None,
            state_machine=None,
            markdown=False,
        )
        _cmd_threat_outputs(args)

        out = json.loads((tm_dir / "threat-model.json").read_text())
        sm_hypos = [
            h for h in out.get("hypotheses", [])
            if h.get("riskCluster") == "state-machine"
        ]
        assert sm_hypos
        assert any("reopen" in h.get("hypothesis", "") for h in sm_hypos)
