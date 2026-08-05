"""Tests for Phase 2.4 — Threat Modeling Outputs."""

from __future__ import annotations

import json

import pytest

from audit_core.models import PrivilegeMatrixEntry, ThreatModel
from audit_core.phases.p2_threat_modeling.threat_outputs import (
    _build_privilege_matrix,
    _generate_accumulation_hypotheses,
    _generate_escalation_paths,
    _generate_hypotheses,
    find_violated_environment_assumptions,
    run_threat_outputs,
    score_privilege_matrix_risk,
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

    def test_transfer_ownership_is_not_steal(self):
        # #1837: `transfer`⊃`transferOwnership` — an ownership handover is a
        # governance action, not a value transfer, so it must NOT flag canSteal
        # (which would seed a bogus instant-steal escalation path).
        actors = {"actors": [
            {"name": "Owner", "powers": ["transferOwnership"]}
        ]}
        result = _build_privilege_matrix(actors)
        assert result[0].canSteal is False
        assert result[0].canFreeze is False
        assert result[0].canBrick is False

    def test_plain_transfer_still_steals(self):
        # The suffix-exclusion must not disarm genuine value transfers.
        actors = {"actors": [
            {"name": "Admin", "powers": ["transfer"]},
            {"name": "Admin", "powers": ["transferFrom"]},
            {"name": "Admin", "powers": ["emergencyTransfer"]},
        ]}
        result = _build_privilege_matrix(actors)
        assert all(e.canSteal is True for e in result)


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

    def test_non_list_risks_dict_does_not_crash(self):
        # #1837: a cluster with a dict `risks` must not raise
        # `TypeError: unhashable type: 'slice'` when sliced.
        clusters = [{"name": "X", "risks": {"a": 1, "b": 2}}]
        result = _generate_hypotheses(clusters, [], [])
        assert result == []

    def test_non_list_risks_str_ignored(self):
        # A string `risks` must not be char-sliced into bogus hypotheses.
        clusters = [{"name": "X", "risks": "reentrancy"}]
        result = _generate_hypotheses(clusters, [], [])
        assert result == []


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

    # #2508: the three *original* patterns — instant-steal, freeze-then-drain
    # and drain-then-brick — had no test at all despite the comment above
    # asserting they were "present". Inverting the timelock guard and breaking
    # both actor-pairing conditions left the suite green, so the chains an
    # auditor relies on to spot a two-call admin drain were unverified.

    def test_instant_steal_generated_for_untimelocked_actor(self):
        # An un-timelocked value-extracting power is a single-call drain: there
        # is no delay in which anyone could notice or veto it. (#2508)
        pm = [PrivilegeMatrixEntry(actor="Owner", function="sweep",
                                   instant=True, timelocked=False,
                                   canSteal=True)]
        steal = [h for h in _generate_escalation_paths(pm)
                 if "no timelock delay" in h.hypothesis]
        assert len(steal) == 1
        assert "Owner" in steal[0].hypothesis and "sweep" in steal[0].hypothesis
        assert steal[0].riskCluster == "privilege-escalation"

    def test_instant_steal_not_generated_when_timelocked(self):
        # A timelocked stealer must NOT emit the "no timelock delay"
        # hypothesis — the delay is exactly the guard the claim denies. (#2508)
        pm = [PrivilegeMatrixEntry(actor="Admin", function="sweep",
                                   instant=False, timelocked=True,
                                   canSteal=True)]
        assert not [h for h in _generate_escalation_paths(pm)
                    if "no timelock delay" in h.hypothesis]

    def test_freeze_then_drain_generated_for_same_actor(self):
        # One actor holding both pause and sweep can freeze users out and then
        # extract at leisure — the classic two-call admin drain. (#2508)
        pm = [
            PrivilegeMatrixEntry(actor="Admin", function="pause",
                                 canFreeze=True),
            PrivilegeMatrixEntry(actor="Admin", function="sweep",
                                 canSteal=True),
        ]
        chain = [h for h in _generate_escalation_paths(pm)
                 if "freeze-then-drain" in h.hypothesis]
        assert len(chain) == 1
        assert "pause" in chain[0].hypothesis and "sweep" in chain[0].hypothesis

    def test_freeze_then_drain_requires_one_actor_holding_both(self):
        # Split across two actors the chain needs two compromises, so it is not
        # this pattern; pairing them anyway would be a false alarm. (#2508)
        pm = [
            PrivilegeMatrixEntry(actor="Guardian", function="pause",
                                 canFreeze=True),
            PrivilegeMatrixEntry(actor="Treasury", function="sweep",
                                 canSteal=True),
        ]
        assert not [h for h in _generate_escalation_paths(pm)
                    if "freeze-then-drain" in h.hypothesis]

    def test_drain_then_brick_generated_for_same_actor(self):
        # Extract value, then brick the contract so the evidence and any
        # recovery path go with it. (#2508)
        pm = [
            PrivilegeMatrixEntry(actor="Admin", function="sweep",
                                 canSteal=True),
            PrivilegeMatrixEntry(actor="Admin", function="destroy",
                                 canBrick=True),
        ]
        chain = [h for h in _generate_escalation_paths(pm)
                 if "drain then destroy evidence" in h.hypothesis]
        assert len(chain) == 1
        assert "sweep" in chain[0].hypothesis and "destroy" in chain[0].hypothesis

    def test_drain_then_brick_requires_two_distinct_functions(self):
        # A single function that both steals and bricks is one call, not a
        # chain — the `s.function != b.function` guard must hold. (#2508)
        pm = [PrivilegeMatrixEntry(actor="Admin", function="selfDestruct",
                                   canSteal=True, canBrick=True)]
        assert not [h for h in _generate_escalation_paths(pm)
                    if "drain then destroy evidence" in h.hypothesis]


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

    def test_null_nested_value_flow_does_not_crash(self, tmp_path):
        # #1837: a value-flow artifact serialized with `null` nested objects
        # (roundingStrategy/valueCustody/feeExtractionPoints) must degrade to no
        # accumulation hypotheses rather than crashing the whole aggregation.
        vf = {
            "roundingStrategy": None,
            "valueCustody": None,
            "feeExtractionPoints": None,
        }
        result = run_threat_outputs(
            tmp_path, {}, {}, output_dir=tmp_path, value_flow=vf,
        )
        assert isinstance(result, ThreatModel)
        assert not [h for h in result.hypotheses
                    if h.riskCluster == "accumulation-attack"]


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


# ── _generate_accumulation_hypotheses ──────────────────────────────────────


class TestGenerateAccumulationHypotheses:
    # #1837: `.get(k, {})` returns the stored value when the key is
    # present-but-null, so a JSON `null` nested object must be coerced to `{}`
    # rather than crashing on `None.get(...)`.

    def test_null_rounding_strategy_does_not_crash(self):
        result = _generate_accumulation_hypotheses({"roundingStrategy": None}, {})
        assert result == []

    def test_null_value_custody_does_not_crash(self):
        result = _generate_accumulation_hypotheses({"valueCustody": None}, {})
        assert result == []

    def test_rounding_strategy_positive_path_preserved(self):
        # Well-formed input must still produce the accumulation hypothesis.
        vf = {"roundingStrategy": {"sensitivePaths": ["deposit"]}}
        result = _generate_accumulation_hypotheses(vf, {})
        assert any(h.riskCluster == "accumulation-attack" for h in result)

    def test_value_custody_positive_path_preserved(self):
        vf = {"valueCustody": {"direct": True}}
        result = _generate_accumulation_hypotheses(vf, {})
        assert any(h.riskCluster == "accumulation-attack" for h in result)


# ── find_violated_environment_assumptions ──────────────────────────────────


class TestFindViolatedEnvironmentAssumptions:
    def test_three_char_acronym_matches(self):
        # #1837: 3-char protocol acronyms (DVN, ULN, AMM, NFT) must survive the
        # token filter — the old `len(w) > 3` threshold dropped them so the
        # assumption never matched.
        threat_model = {"environmentAssumptions": [
            {"assumption": "DVN set is honest", "enforcedInCode": False,
             "enforcementLocation": "DVN config",
             "breakageConsequence": "message forgery"},
        ]}
        triage = {"confirmedLeads": [
            {"file": "Endpoint.sol", "reason": "missing DVN verification",
             "detector": "manual", "line": 7},
        ]}
        result = find_violated_environment_assumptions(threat_model, triage)
        assert len(result) == 1
        assert result[0]["assumption"] == "DVN set is honest"

    def test_sol_extension_not_a_false_match(self):
        # Lowering the threshold must not let the `.sol` extension token match
        # essentially every confirmed lead.
        threat_model = {"environmentAssumptions": [
            {"assumption": "checked in Vault", "enforcedInCode": False,
             "enforcementLocation": "Vault.sol",
             "breakageConsequence": "loss"},
        ]}
        triage = {"confirmedLeads": [
            {"file": "Unrelated.sol", "reason": "an unrelated bug",
             "detector": "d", "line": 1},
        ]}
        result = find_violated_environment_assumptions(threat_model, triage)
        assert result == []


# ── score_privilege_matrix_risk ────────────────────────────────────────────


class TestScorePrivilegeMatrixRisk:
    def test_docstring_does_not_claim_file_match(self):
        # #1837: the docstring claimed matching on "same function name or file"
        # but the implementation only matches the function name.
        doc = score_privilege_matrix_risk.__doc__ or ""
        assert "same function name or file" not in doc
        assert "same function name" in doc

    def test_matches_on_function_name(self):
        threat_model = {"privilegeMatrix": [
            {"actor": "Owner", "function": "sweep", "canSteal": True,
             "instant": True, "canBrick": False},
        ]}
        triage = {"confirmedLeads": [
            {"file": "Vault.sol", "reason": "sweep drains funds",
             "detector": "reentrancy", "line": 42},
        ]}
        result = score_privilege_matrix_risk(threat_model, triage)
        assert len(result) == 1
        assert result[0]["function"] == "sweep"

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


def test_run_threat_outputs_null_nested_fields_no_crash(tmp_path):
    """Regression (#1837 re-review): present-but-null threat-model fields
    (environmentAssumptions/riskClusters/topBugClasses/specDriftFindings) must
    degrade to empty, not raise TypeError."""
    from audit_core.phases.p2_threat_modeling.threat_outputs import run_threat_outputs
    tm = {
        "environmentAssumptions": None, "riskClusters": None,
        "topBugClasses": None, "specDriftFindings": None,
    }
    run_threat_outputs(tmp_path, {}, tm, output_dir=tmp_path)  # must not raise


def test_existing_attack_tree_hypotheses_are_merged_not_overwritten(tmp_path) -> None:
    # threat-outputs generates its own (risk-cluster/escalation/...) hypotheses,
    # but must MERGE the attack-tree-derived hypotheses already in the artifact
    # (written by 2.1.4) — Phase 5 seeds harnesses from them. They were being
    # silently overwritten to zero.
    existing = {
        "hypotheses": [
            {"hypothesis": "First depositor inflation attack",
             "riskCluster": "", "testStrategy": ""},
            {"hypothesis": "Donate-to-vault share manipulation",
             "riskCluster": "", "testStrategy": ""},
        ],
        "attackTrees": [{"objective": "steal funds"}],
    }
    result = run_threat_outputs(tmp_path, {}, existing, output_dir=tmp_path)
    texts = {h["hypothesis"] for h in result.to_dict()["hypotheses"]}
    assert "First depositor inflation attack" in texts
    assert "Donate-to-vault share manipulation" in texts


# ── #2500 — power annotations must not drive the danger flags ──────────────


class TestPowerAnnotationNotMatched:
    def test_directory_name_does_not_flag_the_power(self):
        # Phase 1 formats every power as "<fn> (<relative/path.sol>)", so the
        # keyword regexes were reading the *path*: a plain `initialize` under
        # `contracts/upgradeable/` came back STEAL+FREEZE+BRICK purely because
        # "upgrade" is a directory name, and `setConfig` under `src/mint/` came
        # back STEAL. Both seed escalation paths against functions that do
        # nothing of the sort. (#2500)
        actors = {"actors": [
            {"name": "owner", "instant": True, "timelocked": False, "powers": [
                "initialize (contracts/upgradeable/Vault.sol)",
                "setConfig (src/mint/Params.sol)",
            ]},
        ]}
        result = _build_privilege_matrix(actors)
        assert all(
            (e.canSteal, e.canFreeze, e.canBrick) == (False, False, False)
            for e in result
        )

    def test_path_suffix_does_not_defeat_the_ownership_exclusion(self):
        # `(?!ownership)` blocks "transfer" at index 0 of `transferOwnership`,
        # but the regex then re-matched "transfer" inside the annotation
        # `src/TokenTransfer.sol` — resurrecting exactly the bogus instant-steal
        # escalation path the exclusion was added to prevent. (#2500)
        actors = {"actors": [
            {"name": "Owner", "powers": ["transferOwnership (src/TokenTransfer.sol)"]},
        ]}
        result = _build_privilege_matrix(actors)
        assert result[0].canSteal is False

    def test_annotated_power_still_flags_on_its_own_function(self):
        # Stripping the annotation must not disarm genuinely dangerous powers.
        actors = {"actors": [
            {"name": "Admin", "powers": [
                "sweep (src/Vault.sol)",
                "upgrade implementation (src/Proxy.sol)",
                "pause/unpause (pause mechanism present; no guarded pause "
                "function found, so the holder is unattributed)",
                "emergency fund movement: sweepTokens, rescueETH",
            ]},
        ]}
        by_fn = {e.function.split(" (")[0]: e for e in _build_privilege_matrix(actors)}
        assert by_fn["sweep"].canSteal is True
        assert by_fn["upgrade implementation"].canSteal is True
        assert by_fn["upgrade implementation"].canBrick is True
        assert by_fn["pause/unpause"].canFreeze is True
        assert by_fn["emergency fund movement: sweepTokens, rescueETH"].canSteal is True

    def test_cascade_hypothesis_ignores_the_annotation(self):
        # The parameter-cascading check normalised `pm.function` whole, so any
        # power defined under `src/oracle/` claimed a price-manipulation →
        # liquidation-cascade → insolvency chain it has no part in. (#2500)
        noise = _generate_escalation_paths([
            PrivilegeMatrixEntry(actor="Admin", function="setConfig (src/oracle/Feed.sol)"),
        ])
        assert not any("parameter cascading" in h.hypothesis for h in noise)

        real = _generate_escalation_paths([
            PrivilegeMatrixEntry(
                actor="Admin", function="setOracle (src/Vault.sol)", canSteal=True,
            ),
        ])
        assert any("parameter cascading" in h.hypothesis for h in real)


# ── #2501 — unenforced assumptions must be matchable at all ────────────────


class TestUnenforcedAssumptionMatching:
    @staticmethod
    def _real_artifact(tmp_path):
        """A genuine ``run_environment_audit`` artifact — every assumption in it
        is unenforced and therefore carries ``enforcementLocation == ""``."""
        from audit_core.phases.p2_threat_modeling.environment_audit import (
            run_environment_audit,
        )
        src = tmp_path / "src"
        src.mkdir()
        (src / "Vault.sol").write_text(
            "pragma solidity ^0.8.20;\n"
            "interface IOracle { function latestAnswer() external view returns (int256); }\n"
            "contract Vault {\n"
            "    IOracle public oracle;\n"
            "    function price() external view returns (int256) {\n"
            "        return oracle.latestAnswer();\n"
            "    }\n"
            "}\n"
        )
        tm = run_environment_audit(
            tmp_path,
            {"ercsDetected": ["ERC-20"], "upgradeModel": "uups"},
            {"dependencies": [{"name": "oracle"}]},
            {}, {}, {}, {},
            output_dir=tmp_path / ".audit",
            skip_tools=True,
        ).to_dict()
        assert tm["environmentAssumptions"]
        assert all(
            not a["enforcedInCode"] and a["enforcementLocation"] == ""
            for a in tm["environmentAssumptions"]
        )
        return tm

    def test_real_artifact_lead_is_matched(self, tmp_path):
        # `enforcementLocation` is only ever written at the moment
        # `enforcedInCode` flips True, so every assumption surviving the
        # unenforced filter had `loc == ""`, produced no tokens, and the
        # function returned [] unconditionally — a false all-clear on every
        # real artifact, on the very assumption the lead sits on. (#2501)
        tm = self._real_artifact(tmp_path)
        triage = {"confirmedLeads": [
            {"file": "src/Vault.sol", "reason": "oracle spot price used",
             "detector": "oracle_scan", "line": 9},
        ]}
        result = find_violated_environment_assumptions(tm, triage)
        assert [r["assumption"] for r in result] == [
            "External dependency 'oracle' behaves as expected and remains available"
        ]
        assert result[0]["matchingFindings"][0]["detector"] == "oracle_scan"

    def test_unrelated_lead_stays_withheld(self, tmp_path):
        # Matching on the assumption text must not turn into "every assumption
        # matches every lead" — a DoS finding violates none of these. (#2501)
        tm = self._real_artifact(tmp_path)
        triage = {"confirmedLeads": [
            {"file": "src/Router.sol", "reason": "unbounded loop over recipients",
             "detector": "dos_scan", "line": 4},
        ]}
        assert find_violated_environment_assumptions(tm, triage) == []

    def test_erc20_lead_matches_only_transfer_assumptions(self, tmp_path):
        # A single shared prose word is not evidence: an unchecked-transfer lead
        # must not drag in all dozen ERC-20 behaviour assumptions on the shared
        # standard name alone. Two weak tokens, or one code-shaped one. (#2501)
        tm = self._real_artifact(tmp_path)
        triage = {"confirmedLeads": [
            {"file": "src/Vault.sol", "reason": "unchecked transfer return value",
             "detector": "erc20_scan", "line": 30},
        ]}
        result = find_violated_environment_assumptions(tm, triage)
        assert result
        assert len(result) < len(tm["environmentAssumptions"]) / 2
        assert all("transfer" in r["assumption"].lower() for r in result)
        assert all("transfer" in r["matchedOn"] for r in result)

    def test_enforcement_location_match_still_wins_alone(self):
        # The pre-existing strong signal must survive the grading: one token
        # from an explicit enforcementLocation is a direct pointer. (#2501)
        threat_model = {"environmentAssumptions": [
            {"assumption": "DVN set is honest", "enforcedInCode": False,
             "enforcementLocation": "DVN config",
             "breakageConsequence": "message forgery"},
        ]}
        triage = {"confirmedLeads": [
            {"file": "Endpoint.sol", "reason": "missing DVN verification",
             "detector": "manual", "line": 7},
        ]}
        result = find_violated_environment_assumptions(threat_model, triage)
        assert len(result) == 1
        assert result[0]["matchedOn"] == ["dvn"]

    def test_null_fields_degrade_to_empty(self):
        # Present-but-null artifact fields must degrade, not raise. (#2501)
        tm = {"environmentAssumptions": [
            {"assumption": None, "enforcedInCode": False,
             "enforcementLocation": None, "breakageConsequence": None},
        ]}
        triage = {"confirmedLeads": [
            {"file": None, "reason": None, "detector": None, "line": 1},
        ]}
        assert find_violated_environment_assumptions(tm, triage) == []
        assert find_violated_environment_assumptions(
            {"environmentAssumptions": None}, {"confirmedLeads": None}
        ) == []


# ── close on substance, not on output volume (#3313) ───────────────────────

class TestSubstanceTally:
    def test_counts_what_was_decided_not_what_was_emitted(self):
        from audit_core.phases.p2_threat_modeling.threat_outputs import (
            substance_tally,
        )
        tm = {
            "trustBoundaries": [
                {"name": "a", "assumptions": ["quorum is honest"]},
                {"name": "b", "assumptions": [], "validation": ""},
                {"name": "c", "assumptions": [], "validation": "checked at :153"},
            ],
            "attackTrees": [
                {"id": "governance-takeover"},
                {"id": "boundary-derived"},
            ],
            "privilegeMatrix": [],
        }
        inv = {"accounting": [
            {"id": "I1", "expression": "a == b"},
            {"id": "I2", "expression": ""},
        ]}
        s = substance_tally(tm, inv)
        assert s["trustBoundaries"] == 3
        assert s["trustBoundariesWithAssumption"] == 2   # not 3
        assert s["attackTrees"] == 2
        assert s["attackTreesDerivedFromTarget"] == 1    # not 2
        assert s["invariants"] == 2
        assert s["invariantsWithExpression"] == 1        # not 2
        assert s["privilegeMatrixEntries"] == 0

    def test_missing_invariants_do_not_crash_the_tally(self):
        from audit_core.phases.p2_threat_modeling.threat_outputs import (
            substance_tally,
        )
        assert substance_tally({}, None)["invariants"] == 0


class TestPrivilegeMatrixGap:
    def test_an_empty_matrix_with_a_control_plane_is_flagged(self):
        from audit_core.phases.p2_threat_modeling.threat_outputs import (
            privilege_matrix_gap,
        )
        actors = {"actors": [{"name": "relayer"}], "authModel": "signature",
                  "trustBoundaries": [{"name": "x"}], "missingAuthFunctions": []}
        note = privilege_matrix_gap(actors, [])
        assert "EMPTY" in note and "UNKNOWN" in note

    def test_a_populated_matrix_is_silent(self):
        from audit_core.phases.p2_threat_modeling.threat_outputs import (
            privilege_matrix_gap,
        )
        assert privilege_matrix_gap({"actors": [{"name": "a"}]}, [object()]) == ""

    def test_a_genuinely_empty_control_plane_is_silent(self):
        from audit_core.phases.p2_threat_modeling.threat_outputs import (
            privilege_matrix_gap,
        )
        assert privilege_matrix_gap({}, []) == ""
