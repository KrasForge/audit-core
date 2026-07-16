"""Tests for Phase 2.3 — Spec Reconstruction."""

from __future__ import annotations

import json
import subprocess
from unittest.mock import patch as mock_patch

import pytest

from audit_core.models import (
    FlowSpec,
    InvariantEntry,
    Invariants,
    ThreatModel,
)
from audit_core.phases.p2_threat_modeling.spec_reconstruction import (
    _FLOW_SPECS,
    _SOROBAN_FLOW_SPECS,
    _check_bulloak_spec_coverage,
    _check_scribble_spec_coverage,
    _detect_soroban_spec_drift,
    _detect_spec_drift,
    _extract_invariants,
    _extract_soroban_invariants,
    _match_flow_specs,
    _match_soroban_flow_specs,
    _populate_invariant_expressions,
    _run_bulloak_check,
    _run_scribble_docgen,
    run_spec_reconstruction,
)

# ── _match_flow_specs ──────────────────────────────────────────────────────


class TestMatchFlowSpecs:
    def test_empty(self):
        assert _match_flow_specs([], "") == []

    def test_deposit_match(self):
        result = _match_flow_specs(["deposit"], "")
        assert len(result) == 1
        assert result[0].flow == "deposit"

    def test_withdraw_match(self):
        result = _match_flow_specs(["withdraw"], "")
        assert len(result) == 1
        assert result[0].flow == "withdraw"

    def test_redeem_match(self):
        result = _match_flow_specs(["redeem"], "")
        assert len(result) == 1
        assert result[0].flow == "redeem"

    def test_borrow_match(self):
        result = _match_flow_specs(["borrow"], "")
        assert len(result) == 1

    def test_repay_match(self):
        result = _match_flow_specs(["repay"], "")
        assert len(result) == 1

    def test_liquidation_match(self):
        result = _match_flow_specs(["liquidation"], "")
        assert len(result) == 1
        assert result[0].flow == "liquidation"

    def test_upgrade_match(self):
        result = _match_flow_specs(["upgradeTo"], "")
        assert len(result) == 1
        assert result[0].flow == "upgrade"

    def test_bridge_receive_match(self):
        result = _match_flow_specs(["bridge_receive"], "")
        assert len(result) == 1

    def test_emergency_pause_match(self):
        result = _match_flow_specs(["emergencyPause"], "")
        assert len(result) == 1

    def test_multiword_flow_matches_simple_verb(self):
        # #980: multiword flow keys must match simple verb function names, not
        # only functions whose name contains the whole underscore-stripped key.
        assert "reward claim" in [f.flow for f in _match_flow_specs(["claim"], "")]
        assert "governance execute" in [
            f.flow for f in _match_flow_specs(["execute"], "")
        ]
        assert "emergency pause" in [f.flow for f in _match_flow_specs(["pause"], "")]
        # No spurious cross-match for an unrelated verb.
        assert _match_flow_specs(["settle"], "") == []

    def test_no_duplicate_flows(self):
        result = _match_flow_specs(["deposit", "depositETH"], "")
        assert len(result) == 1

    def test_category_vault_adds_defaults(self):
        result = _match_flow_specs([], "ERC-4626 vault")
        flows = [r.flow for r in result]
        assert "deposit" in flows
        assert "withdraw" in flows
        assert "redeem" in flows

    def test_category_lending_adds_defaults(self):
        result = _match_flow_specs([], "lending pool")
        flows = [r.flow for r in result]
        assert "borrow" in flows
        assert "repay" in flows
        assert "liquidation" in flows

    def test_category_bridge_adds_defaults(self):
        result = _match_flow_specs([], "bridge protocol")
        flows = [r.flow for r in result]
        assert "bridge receive" in flows

    def test_multiple_entry_points(self):
        result = _match_flow_specs(["deposit", "withdraw", "borrow", "repay"], "")
        assert len(result) == 4

    def test_reward_claim_match(self):
        result = _match_flow_specs(["reward_claim"], "")
        assert len(result) == 1

    def test_governance_execute_match(self):
        result = _match_flow_specs(["governance_execute"], "")
        assert len(result) == 1


# ── _detect_spec_drift ────────────────────────────────────────────────────


class TestDetectSpecDrift:
    def test_empty(self):
        assert _detect_spec_drift({}, {}, {}, {}) == []

    def test_upgrade_without_admin_actor(self):
        fp = {"upgradeModel": "UUPS"}
        actors = {"actors": [{"name": "user", "powers": []}]}
        result = _detect_spec_drift({}, fp, actors, {})
        assert any("upgrade" in f.expected.lower() or "admin" in f.expected.lower() for f in result)
        assert any(f.severity == "high" for f in result)

    def test_upgrade_with_admin_actor_no_drift(self):
        fp = {"upgradeModel": "UUPS"}
        actors = {"actors": [{"name": "proxy_admin", "powers": ["upgrade"]}]}
        result = _detect_spec_drift({}, fp, actors, {})
        # No upgrade/admin drift finding
        assert not any("upgrade" in f.expected.lower() and f.severity == "high" for f in result)

    def test_upgrade_with_owner_actor_no_drift(self):
        # #996: an Ownable+UUPS protocol whose upgrade actor is "Owner" must
        # not get a false HIGH "no upgrade admin" finding.
        fp = {"upgradeModel": "UUPS"}
        actors = {"actors": [{"name": "Owner", "powers": ["upgradeTo"]}]}
        result = _detect_spec_drift({}, fp, actors, {})
        assert not any(
            "upgrade" in f.expected.lower() and f.severity == "high" for f in result
        )

    def test_fee_without_fee_actor(self):
        vf = {"feeExtractionPoints": ["collectFee()"]}
        actors = {"actors": [{"name": "owner", "powers": ["pause"]}]}
        result = _detect_spec_drift({}, {}, actors, vf)
        assert any("fee" in f.expected.lower() or "fee" in f.actual.lower() for f in result)

    def test_external_only_custody(self):
        vf = {"valueCustody": {"external": ["Aave"], "direct": []}}
        result = _detect_spec_drift({}, {}, {}, vf)
        assert any("custody" in f.expected.lower() or "external" in f.actual.lower() for f in result)

    def test_unenforced_assumptions(self):
        tm = {"environmentAssumptions": [
            {"assumption": "tokens behave normally", "enforcedInCode": False}
        ]}
        result = _detect_spec_drift(tm, {}, {}, {})
        assert any("enforced" in f.actual.lower() for f in result)


# ── _extract_invariants ───────────────────────────────────────────────────


class TestExtractInvariants:
    def test_empty(self):
        result = _extract_invariants({}, {}, {}, {})
        assert isinstance(result, Invariants)
        assert result.accounting == []
        assert result.authorization == []

    def test_vault_accounting(self):
        fp = {"ercsDetected": ["ERC-4626"], "category": "vault"}
        result = _extract_invariants(fp, {}, {}, {})
        assert len(result.accounting) >= 3
        assert any("totalAssets" in i.description for i in result.accounting)

    def test_lending_accounting(self):
        fp = {"category": "lending"}
        result = _extract_invariants(fp, {}, {}, {})
        assert len(result.accounting) >= 2
        assert any("totalBorrow" in i.description or "totalDebt" in i.description for i in result.accounting)

    def test_authorization_from_actors(self):
        actors = {"actors": [
            {"name": "Admin", "powers": ["setFee", "pause"]},
        ]}
        result = _extract_invariants({}, {}, actors, {})
        assert len(result.authorization) >= 2

    def test_upgrade_auth(self):
        fp = {"upgradeModel": "UUPS"}
        result = _extract_invariants(fp, {}, {}, {})
        assert any("upgrade" in i.description.lower() for i in result.authorization)

    def test_custody_invariant(self):
        vf = {"valueCustody": {"direct": ["token"]}}
        result = _extract_invariants({}, vf, {}, {})
        assert any("claim" in i.description.lower() or "balance" in i.description.lower() for i in result.accounting)

    def test_lifecycle_bridge(self):
        fp = {"category": "bridge"}
        result = _extract_invariants(fp, {}, {}, {})
        assert any("bridge" in i.description.lower() or "replay" in i.description.lower() for i in result.lifecycle)

    def test_economic_share_price(self):
        fp = {"ercsDetected": ["ERC-4626"]}
        result = _extract_invariants(fp, {}, {}, {})
        assert any("share price" in i.description.lower() for i in result.economic)

    def test_economic_fee_bound(self):
        vf = {"feeExtractionPoints": ["collectFee"]}
        result = _extract_invariants({}, vf, {}, {})
        assert any("fee" in i.description.lower() for i in result.economic)

    def test_economic_slippage(self):
        vf = {"mevExposure": {"slippageProtection": "deadline"}}
        result = _extract_invariants({}, vf, {}, {})
        assert any("slippage" in i.description.lower() for i in result.economic)

    def test_lifecycle_from_boundaries(self):
        tm = {"trustBoundaries": [{"name": "epoch settlement queue"}]}
        result = _extract_invariants({}, {}, {}, tm)
        assert len(result.lifecycle) >= 1

    def test_state_machine_invariants_from_attack_surface_lifecycle(self):
        # #975: lifecycle states come from the attack_surface param, NOT the
        # threat_model. Passing them ONLY via attack_surface must still emit the
        # lc-sm-* invariants (guards against reading the wrong param again).
        attack_surface = {"lifecycle": [
            {"state": "Active",
             "entryFunctions": ["deposit"],
             "exitFunctions": ["withdraw"]},
        ]}
        result = _extract_invariants(
            {}, {}, {}, {}, attack_surface=attack_surface
        )
        sm_inv = [i for i in result.lifecycle if i.id == "lc-sm-active"]
        assert sm_inv, "state-machine invariant not derived from attack_surface"
        assert "deposit" in sm_inv[0].description
        assert "withdraw" in sm_inv[0].description

    def test_terminal_state_invariant_from_attack_surface(self):
        # #975: a state with no exitFunctions is terminal → lc-terminal-*.
        attack_surface = {"lifecycle": [
            {"state": "Closed", "entryFunctions": ["close"], "exitFunctions": []},
        ]}
        result = _extract_invariants(
            {}, {}, {}, {}, attack_surface=attack_surface
        )
        assert any(i.id == "lc-terminal-closed" for i in result.lifecycle)

    def test_vault_share_solvency_carries_formal_expression(self):
        # #1308: the ERC4626 share-solvency invariant ships a first-class,
        # target-scoped `expression` so p5 asserts it instead of stubbing.
        fp = {"ercsDetected": ["ERC-4626"], "category": "vault"}
        result = _extract_invariants(fp, {}, {}, {})
        acc3 = next(i for i in result.accounting if i.id == "acc-3")
        assert acc3.expression == (
            "target.convertToAssets(target.totalSupply()) "
            "<= target.totalAssets()"
        )
        assert acc3.expressionLang == "solidity"


# ── #1308: p2 populates the formal expression where derivable ───────────────


class TestPopulateInvariantExpressions:
    def test_checkable_description_is_promoted_to_expression(self):
        # A description that is already a Solidity boolean over `target` must be
        # promoted to the first-class `expression` field so p5 machine-checks it.
        invs = Invariants(accounting=[InvariantEntry(
            id="acc-x",
            description="target.totalAssets() >= target.totalDebt()",
            category="accounting",
        )])
        _populate_invariant_expressions(invs)
        assert (invs.accounting[0].expression
                == "target.totalAssets() >= target.totalDebt()")

    def test_prose_description_leaves_expression_empty(self):
        # Free-form prose references no in-scope symbol: expression stays "" so
        # p5 emits a reviewer stub, never a fabricated assertion.
        invs = Invariants(authorization=[InvariantEntry(
            id="auth-x",
            description="Only authorised admin can upgrade implementation",
            category="authorization",
        )])
        _populate_invariant_expressions(invs)
        assert invs.authorization[0].expression == ""

    def test_existing_expression_is_preserved(self):
        invs = Invariants(accounting=[InvariantEntry(
            id="acc-y", description="prose only",
            category="accounting", expression="target.a() > 0",
        )])
        _populate_invariant_expressions(invs)
        assert invs.accounting[0].expression == "target.a() > 0"


# ── orchestrator ────────────────────────────────────────────────────────────


class TestRunSpecReconstruction:
    def test_empty_inputs(self, tmp_path):
        tm_result, inv_result = run_spec_reconstruction(
            tmp_path, {}, {}, {}, {}, {}, output_dir=tmp_path
        )
        assert isinstance(tm_result, ThreatModel)
        assert isinstance(inv_result, Invariants)

    def test_vault_category(self, tmp_path):
        fp = {"category": "vault", "ercsDetected": ["ERC-4626"]}
        surface = {"attackSurface": [{"target": "deposit"}]}
        tm_result, inv_result = run_spec_reconstruction(
            tmp_path, fp, {}, {}, surface, {}, output_dir=tmp_path
        )
        assert len(tm_result.flowSpecs) >= 1
        assert len(inv_result.accounting) >= 3
        assert any("share price" in i.description.lower() for i in inv_result.economic)

    def test_drift_detected(self, tmp_path):
        fp = {"upgradeModel": "UUPS"}
        actors = {"actors": [{"name": "user"}]}
        existing = {"environmentAssumptions": [
            {"assumption": "x", "enforcedInCode": False}
        ]}
        tm_result, _ = run_spec_reconstruction(
            tmp_path, fp, {}, actors, {}, existing, output_dir=tmp_path
        )
        assert len(tm_result.specDriftFindings) >= 1

    def test_preserves_existing(self, tmp_path):
        existing = {"protocol": "TestFoo", "notes": "bar"}
        tm_result, _ = run_spec_reconstruction(tmp_path, {}, {}, {}, {}, existing, output_dir=tmp_path)
        assert tm_result.protocol == "TestFoo"
        assert tm_result.notes == "bar"

    def test_saves_raw(self, tmp_path):
        run_spec_reconstruction(tmp_path, {}, {}, {}, {}, {}, output_dir=tmp_path)
        raw_dir = tmp_path / "raw"
        assert raw_dir.exists()
        files = list(raw_dir.glob("*spec-reconstruction*"))
        assert len(files) == 1

    def test_to_dict_roundtrip(self, tmp_path):
        fp = {"category": "vault", "ercsDetected": ["ERC-4626"]}
        tm_result, inv_result = run_spec_reconstruction(
            tmp_path, fp, {}, {}, {}, {}, output_dir=tmp_path
        )
        tm_dict = tm_result.to_dict()
        inv_dict = inv_result.to_dict()
        j1 = json.dumps(tm_dict)
        j2 = json.dumps(inv_dict)
        loaded_tm = json.loads(j1)
        loaded_inv = json.loads(j2)
        assert "flowSpecs" in loaded_tm
        assert "accounting" in loaded_inv

    def test_invariants_to_dict(self, tmp_path):
        fp = {"ercsDetected": ["ERC-4626"], "category": "vault"}
        _, inv = run_spec_reconstruction(tmp_path, fp, {}, {}, {}, {}, output_dir=tmp_path)
        d = inv.to_dict()
        assert isinstance(d["accounting"], list)
        assert isinstance(d["authorization"], list)
        assert isinstance(d["lifecycle"], list)
        assert isinstance(d["economic"], list)


MOD = "audit_core.phases.p2_threat_modeling.spec_reconstruction"


# ── _run_scribble_docgen ──────────────────────────────────────────────────


class TestRunScribbleDocgen:
    @mock_patch(f"{MOD}.which", return_value=None)
    def test_not_installed(self, mock_which, tmp_path):
        result = _run_scribble_docgen(tmp_path, tmp_path)
        assert result == []

    @mock_patch(f"{MOD}.which", return_value="/usr/bin/scribble")
    def test_no_annotations(self, mock_which, tmp_path):
        src = tmp_path / "src"
        src.mkdir()
        (src / "Vault.sol").write_text("contract Vault {}")
        result = _run_scribble_docgen(tmp_path, tmp_path)
        assert result == []

    @mock_patch(f"{MOD}.run")
    @mock_patch(f"{MOD}.which", return_value="/usr/bin/scribble")
    def test_with_annotations(self, mock_which, mock_run, tmp_path):
        mock_run.return_value = subprocess.CompletedProcess([], 0, stdout="{}", stderr="")
        src = tmp_path / "src"
        src.mkdir()
        (src / "Vault.sol").write_text("/// #invariant totalSupply > 0\ncontract Vault {}")
        result = _run_scribble_docgen(tmp_path, tmp_path)
        assert len(result) >= 1
        assert any("#invariant" in r for r in result)


# ── _check_scribble_spec_coverage ─────────────────────────────────────────


class TestCheckScribbleSpecCoverage:
    def test_empty(self):
        assert _check_scribble_spec_coverage([], []) == []

    def test_no_flow_specs(self):
        assert _check_scribble_spec_coverage(["Vault.sol: #invariant x"], []) == []

    def test_matching_annotations(self):
        annotations = ["Vault.sol: #invariant deposit > 0"]
        specs = [FlowSpec(flow="deposit")]
        result = _check_scribble_spec_coverage(annotations, specs)
        assert len(result) == 0  # deposit is in annotations

    def test_missing_annotations(self):
        annotations = ["Vault.sol: #invariant something"]
        specs = [FlowSpec(flow="deposit"), FlowSpec(flow="withdraw")]
        result = _check_scribble_spec_coverage(annotations, specs)
        # Both deposit and withdraw missing from annotations
        assert len(result) >= 1
        assert all(f.layer == "scribble annotations vs flow specs" for f in result)

    def test_severity_is_low(self):
        specs = [FlowSpec(flow="deposit")]
        result = _check_scribble_spec_coverage([], specs)
        assert all(f.severity == "low" for f in result)

    def test_multiword_flow_no_spurious_drift(self):
        # #983: a multiword flow ("reward claim") matched by a camelCase / spaced
        # annotation must not emit a spurious "missing annotation" drift.
        annotations = ["Vault.sol: #if_succeeds rewardClaim() updates balance"]
        specs = [FlowSpec(flow="reward claim")]
        assert _check_scribble_spec_coverage(annotations, specs) == []


# ── _run_bulloak_check ────────────────────────────────────────────────────


class TestRunBulloakCheck:
    @mock_patch(f"{MOD}.which", return_value=None)
    def test_not_installed(self, mock_which, tmp_path):
        result = _run_bulloak_check(tmp_path, tmp_path)
        assert result == []

    @mock_patch(f"{MOD}.which", return_value="/usr/bin/bulloak")
    def test_no_tree_files(self, mock_which, tmp_path):
        result = _run_bulloak_check(tmp_path, tmp_path)
        assert result == []

    @mock_patch(f"{MOD}.run")
    @mock_patch(f"{MOD}.which", return_value="/usr/bin/bulloak")
    def test_with_tree_files(self, mock_which, mock_run, tmp_path):
        mock_run.return_value = subprocess.CompletedProcess(
            [], 0,
            stdout="missing: test_deposit_reverts_when_paused",
            stderr="",
        )
        test_dir = tmp_path / "test"
        test_dir.mkdir()
        (test_dir / "deposit.tree").write_text("├── when paused\n│   └── it should revert")
        result = _run_bulloak_check(tmp_path, tmp_path)
        assert len(result) >= 1

    @mock_patch(f"{MOD}.run")
    @mock_patch(f"{MOD}.which", return_value="/usr/bin/bulloak")
    def test_no_missing_branches(self, mock_which, mock_run, tmp_path):
        mock_run.return_value = subprocess.CompletedProcess([], 0, stdout="all good", stderr="")
        test_dir = tmp_path / "test"
        test_dir.mkdir()
        (test_dir / "deposit.tree").write_text("├── ok")
        result = _run_bulloak_check(tmp_path, tmp_path)
        assert result == []

    @mock_patch(f"{MOD}.which", return_value="/usr/bin/bulloak")
    def test_node_modules_excluded(self, mock_which, tmp_path):
        nm = tmp_path / "node_modules" / "dep"
        nm.mkdir(parents=True)
        (nm / "test.tree").write_text("├── branch")
        result = _run_bulloak_check(tmp_path, tmp_path)
        assert result == []


# ── _check_bulloak_spec_coverage ──────────────────────────────────────────


class TestCheckBulloakSpecCoverage:
    def test_empty(self):
        assert _check_bulloak_spec_coverage([], []) == []

    def test_with_missing_branches(self):
        missing = ["missing: test_deposit_reverts", "missing: test_withdraw"]
        specs = [FlowSpec(flow="deposit")]
        result = _check_bulloak_spec_coverage(missing, specs)
        assert len(result) == 2
        assert all(f.severity == "medium" for f in result)
        assert all("missing" in f.actual.lower() for f in result)


# ── orchestrator with skip_tools ──────────────────────────────────────────


class TestSpecReconstructionNewFeatures:
    def test_skip_tools(self, tmp_path):
        tm, inv = run_spec_reconstruction(
            tmp_path, {}, {}, {}, {}, {},
            output_dir=tmp_path, skip_tools=True,
        )
        assert isinstance(tm, ThreatModel)
        assert isinstance(inv, Invariants)

    @mock_patch(f"{MOD}._run_bulloak_check", return_value=[])
    @mock_patch(f"{MOD}._run_scribble_docgen", return_value=[])
    def test_tools_called_when_not_skipped(self, mock_scribble, mock_bulloak, tmp_path):
        run_spec_reconstruction(
            tmp_path, {}, {}, {}, {}, {},
            output_dir=tmp_path, skip_tools=False,
        )
        mock_scribble.assert_called_once()
        mock_bulloak.assert_called_once()

    @mock_patch(f"{MOD}._run_bulloak_check", return_value=["missing: test_x"])
    @mock_patch(f"{MOD}._run_scribble_docgen", return_value=[])
    def test_bulloak_findings_added(self, mock_scribble, mock_bulloak, tmp_path):
        tm, _ = run_spec_reconstruction(
            tmp_path, {}, {}, {}, {}, {},
            output_dir=tmp_path, skip_tools=False,
        )
        assert any("bulloak" in f.layer.lower() for f in tm.specDriftFindings)


# ── CLI ────────────────────────────────────────────────────────────────────


class TestCLI:
    def test_sr_subcommand_exists(self):
        import sys
        from unittest.mock import patch

        from audit_core.cli import main

        with patch.object(sys, "argv", ["audit-core", "sr", "--help"]):
            with pytest.raises(SystemExit) as exc:
                main()
            assert exc.value.code == 0

    def test_spec_reconstruction_alias(self):
        import sys
        from unittest.mock import patch

        from audit_core.cli import main

        with patch.object(sys, "argv", ["audit-core", "spec-reconstruction", "--help"]):
            with pytest.raises(SystemExit) as exc:
                main()
            assert exc.value.code == 0










# ── Soroban: _match_soroban_flow_specs ─────────────────────────────────────


class TestMatchSorobanFlowSpecs:
    def test_empty(self):
        assert _match_soroban_flow_specs([], "") == []

    def test_transfer_match(self):
        result = _match_soroban_flow_specs(["transfer"], "")
        assert len(result) == 1
        assert result[0].flow == "transfer"

    def test_mint_match(self):
        result = _match_soroban_flow_specs(["mint"], "")
        assert len(result) == 1
        assert result[0].flow == "mint"

    def test_burn_match(self):
        result = _match_soroban_flow_specs(["burn"], "")
        assert len(result) == 1
        assert result[0].flow == "burn"

    def test_approve_match(self):
        result = _match_soroban_flow_specs(["approve"], "")
        assert len(result) == 1
        assert result[0].flow == "approve"

    def test_cross_contract_invoke_match(self):
        result = _match_soroban_flow_specs(["cross_contract_invoke"], "")
        assert len(result) == 1
        assert "cross-contract" in result[0].flow.lower()

    def test_wasm_upgrade_match(self):
        result = _match_soroban_flow_specs(["wasm_upgrade"], "")
        assert len(result) == 1
        assert "upgrade" in result[0].flow.lower()

    def test_initialize_match(self):
        result = _match_soroban_flow_specs(["initialize"], "")
        assert len(result) == 1
        assert result[0].flow == "initialize"

    def test_set_admin_match(self):
        result = _match_soroban_flow_specs(["set_admin"], "")
        assert len(result) == 1
        assert "admin" in result[0].flow.lower()

    def test_storage_extend_ttl_match(self):
        result = _match_soroban_flow_specs(["storage_extend_ttl"], "")
        assert len(result) == 1
        assert "ttl" in result[0].flow.lower()

    def test_bridge_receive_match(self):
        result = _match_soroban_flow_specs(["bridge_receive"], "")
        assert len(result) == 1

    def test_no_duplicate_flows(self):
        result = _match_soroban_flow_specs(["transfer", "transfer_from"], "")
        assert len(result) == 1

    def test_category_token_adds_defaults(self):
        result = _match_soroban_flow_specs([], "SEP-41 token")
        flows = [r.flow for r in result]
        assert "transfer" in flows
        assert "mint" in flows
        assert "burn" in flows
        assert "approve" in flows

    def test_category_bridge_adds_defaults(self):
        result = _match_soroban_flow_specs([], "bridge protocol")
        flows = [r.flow for r in result]
        assert any("bridge" in f.lower() for f in flows)

    def test_multiple_entry_points(self):
        result = _match_soroban_flow_specs(["transfer", "mint", "initialize"], "")
        assert len(result) == 3


# ── Soroban: _detect_soroban_spec_drift ────────────────────────────────────


class TestDetectSorobanSpecDrift:
    def test_empty(self):
        assert _detect_soroban_spec_drift({}, {}, {}) == []

    def test_upgrade_without_admin_actor(self):
        fp = {"upgradeModel": "WASM"}
        actors = {"actors": [{"name": "user", "powers": []}]}
        result = _detect_soroban_spec_drift({}, fp, actors)
        assert any(f.severity == "high" for f in result)
        assert any("upgrade" in f.expected.lower() or "admin" in f.expected.lower() for f in result)

    def test_upgrade_with_admin_no_drift(self):
        fp = {"upgradeModel": "WASM"}
        actors = {"actors": [{"name": "admin", "powers": ["upgrade"]}]}
        result = _detect_soroban_spec_drift({}, fp, actors)
        assert not any("upgrade" in f.expected.lower() and f.severity == "high" for f in result)

    def test_missing_auth_on_privileged_function(self):
        fp = {"attackSurface": [
            {"target": "set_admin", "authRequired": "none"},
        ]}
        result = _detect_soroban_spec_drift({}, fp, {})
        assert any(f.severity == "high" for f in result)
        assert any("require_auth" in f.expected.lower() for f in result)

    def test_auth_present_no_drift(self):
        fp = {"attackSurface": [
            {"target": "set_admin", "authRequired": "admin"},
        ]}
        result = _detect_soroban_spec_drift({}, fp, {})
        assert not any("set_admin" in f.expected for f in result)

    def test_unenforced_assumptions(self):
        tm = {"environmentAssumptions": [
            {"assumption": "token has 7 decimals", "enforcedInCode": False}
        ]}
        result = _detect_soroban_spec_drift(tm, {}, {})
        assert any("enforced" in f.actual.lower() for f in result)


# ── Soroban: _extract_soroban_invariants ───────────────────────────────────


class TestExtractSorobanInvariants:
    def test_empty(self):
        result = _extract_soroban_invariants({}, {}, {})
        assert isinstance(result, Invariants)
        # Always has require_auth, TTL, init, resource invariants
        assert len(result.authorization) >= 1
        assert len(result.lifecycle) >= 2
        assert len(result.economic) >= 1

    def test_token_accounting(self):
        fp = {"category": "SEP-41 token"}
        result = _extract_soroban_invariants(fp, {}, {})
        assert len(result.accounting) >= 3
        assert any("total_supply" in i.description for i in result.accounting)
        assert any("balance" in i.description.lower() and ">= 0" in i.description for i in result.accounting)

    def test_authorization_from_actors(self):
        actors = {"actors": [
            {"name": "Admin", "powers": ["set_fee", "pause"]},
        ]}
        result = _extract_soroban_invariants({}, actors, {})
        # actors + require_auth base invariant
        assert len(result.authorization) >= 3
        assert any("require_auth" in i.description for i in result.authorization)

    def test_upgrade_auth(self):
        fp = {"upgradeModel": "WASM"}
        result = _extract_soroban_invariants(fp, {}, {})
        assert any("upgrade" in i.description.lower() for i in result.authorization)

    def test_lifecycle_ttl(self):
        result = _extract_soroban_invariants({}, {}, {})
        assert any("ttl" in i.description.lower() or "TTL" in i.description for i in result.lifecycle)

    def test_lifecycle_init_once(self):
        result = _extract_soroban_invariants({}, {}, {})
        assert any("initialize" in i.description.lower() for i in result.lifecycle)

    def test_lifecycle_bridge(self):
        fp = {"category": "bridge"}
        result = _extract_soroban_invariants(fp, {}, {})
        assert any("bridge" in i.description.lower() or "replay" in i.description.lower() for i in result.lifecycle)

    def test_economic_resource_bound(self):
        result = _extract_soroban_invariants({}, {}, {})
        assert any("resource" in i.description.lower() for i in result.economic)

    def test_economic_decimal_consistency(self):
        fp = {"category": "token"}
        result = _extract_soroban_invariants(fp, {}, {})
        assert any("decimal" in i.description.lower() for i in result.economic)

    def test_lifecycle_from_boundaries(self):
        tm = {"trustBoundaries": [{"name": "epoch settlement queue"}]}
        result = _extract_soroban_invariants({}, {}, tm)
        assert any("epoch" in i.description.lower() for i in result.lifecycle)




# ── Soroban: orchestrator ──────────────────────────────────────────────────


class TestRunSpecReconstructionSoroban:
    def test_empty_soroban(self, tmp_path):
        fp = {"framework": "soroban"}
        tm, inv = run_spec_reconstruction(
            tmp_path, fp, {}, {}, {}, {}, output_dir=tmp_path, skip_tools=True,
        )
        assert isinstance(tm, ThreatModel)
        assert isinstance(inv, Invariants)
        # Should have base Soroban invariants
        assert len(inv.authorization) >= 1
        assert len(inv.lifecycle) >= 2

    def test_soroban_token_category(self, tmp_path):
        fp = {"framework": "soroban", "category": "SEP-41 token"}
        surface = {"attackSurface": [{"target": "transfer"}]}
        tm, inv = run_spec_reconstruction(
            tmp_path, fp, {}, {}, surface, {}, output_dir=tmp_path, skip_tools=True,
        )
        assert len(tm.flowSpecs) >= 1
        assert any(fs.flow == "transfer" for fs in tm.flowSpecs)
        assert len(inv.accounting) >= 3

    def test_soroban_drift_detected(self, tmp_path):
        fp = {"framework": "soroban", "upgradeModel": "WASM"}
        actors = {"actors": [{"name": "user"}]}
        tm, _ = run_spec_reconstruction(
            tmp_path, fp, {}, actors, {}, {}, output_dir=tmp_path, skip_tools=True,
        )
        assert len(tm.specDriftFindings) >= 1

    def test_soroban_skips_scribble_bulloak(self, tmp_path):
        fp = {"framework": "soroban"}
        with mock_patch(f"{MOD}._run_scribble_docgen") as mock_s, \
             mock_patch(f"{MOD}._run_bulloak_check") as mock_b:
            run_spec_reconstruction(
                tmp_path, fp, {}, {}, {}, {}, output_dir=tmp_path, skip_tools=False,
            )
            mock_s.assert_not_called()
            mock_b.assert_not_called()

    def test_soroban_skips_abi_fingerprints(self, tmp_path):
        fp = {
            "framework": "soroban",
            "abiFingerprints": [{"recoveredABI": [{"name": "deposit"}]}],
        }
        tm, _ = run_spec_reconstruction(
            tmp_path, fp, {}, {}, {}, {}, output_dir=tmp_path, skip_tools=True,
        )
        # deposit is a Solidity flow, not Soroban — should not match
        assert not any(fs.flow == "deposit" for fs in tm.flowSpecs)

    def test_soroban_preserves_existing(self, tmp_path):
        fp = {"framework": "soroban"}
        existing = {"protocol": "SorobanTest", "notes": "test notes"}
        tm, _ = run_spec_reconstruction(
            tmp_path, fp, {}, {}, {}, existing, output_dir=tmp_path, skip_tools=True,
        )
        assert tm.protocol == "SorobanTest"
        assert tm.notes == "test notes"

    def test_soroban_saves_raw(self, tmp_path):
        fp = {"framework": "soroban"}
        run_spec_reconstruction(
            tmp_path, fp, {}, {}, {}, {}, output_dir=tmp_path, skip_tools=True,
        )
        raw_dir = tmp_path / "raw"
        assert raw_dir.exists()
        files = list(raw_dir.glob("*spec-reconstruction*"))
        assert len(files) == 1


    def test_solidity_still_works(self, tmp_path):
        """Ensure non-Soroban path is untouched."""
        fp = {"category": "vault", "ercsDetected": ["ERC-4626"]}
        surface = {"attackSurface": [{"target": "deposit"}]}
        tm, inv = run_spec_reconstruction(
            tmp_path, fp, {}, {}, surface, {}, output_dir=tmp_path, skip_tools=True,
        )
        assert any(fs.flow == "deposit" for fs in tm.flowSpecs)
        assert len(inv.accounting) >= 3


# ── MED: per-power authorization invariant ids must be unique ───────────────


class TestAuthInvariantIdsUnique:
    def test_solidity_auth_ids_unique_per_power(self):
        # Each power of an actor must yield a distinct, id-keyable invariant.
        # A name-only id (auth-admin) collapses N powers into one and gets
        # deduped by downstream consumers (invariant_harness seen_ids).
        actors = {"actors": [
            {"name": "Admin", "powers": ["setFee", "pause", "upgrade"]},
        ]}
        result = _extract_invariants({}, {}, actors, {})
        admin_auth = [i for i in result.authorization
                      if i.description.startswith("Only Admin can")]
        assert len(admin_auth) == 3
        ids = [i.id for i in admin_auth]
        assert len(set(ids)) == 3, f"duplicate auth ids: {ids}"

    def test_soroban_auth_ids_unique_per_power(self):
        actors = {"actors": [
            {"name": "Admin", "powers": ["set_fee", "pause", "upgrade"]},
        ]}
        result = _extract_soroban_invariants({}, actors, {})
        actor_auth = [i for i in result.authorization
                      if i.id.startswith("auth-soroban-admin-")]
        assert len(actor_auth) == 3
        ids = [i.id for i in actor_auth]
        assert len(set(ids)) == 3, f"duplicate soroban auth ids: {ids}"

    def test_non_string_power_does_not_crash_id(self):
        # A malformed (non-str) power must degrade, not raise on .lower().
        actors = {"actors": [{"name": "Admin", "powers": [123, "pause"]}]}
        result = _extract_invariants({}, {}, actors, {})
        assert len(result.authorization) == 2


# ── MED: category-default specs must not alias the shared module template ───


class TestNoTemplateAliasing:
    def test_solidity_default_path_copies_template(self):
        result = _match_flow_specs([], "vault")
        deposit = next(r for r in result if r.flow == "deposit")
        assert deposit is not _FLOW_SPECS["deposit"]
        # Mutating a returned spec must not corrupt the shared template.
        before = list(_FLOW_SPECS["deposit"].preconditions)
        deposit.preconditions.append("MUTATED")
        assert _FLOW_SPECS["deposit"].preconditions == before

    def test_solidity_bridge_default_copies_template(self):
        result = _match_flow_specs([], "bridge protocol")
        spec = next(r for r in result if r.flow == "bridge receive")
        assert spec is not _FLOW_SPECS["bridge_receive"]

    def test_solidity_entry_point_path_copies_template(self):
        result = _match_flow_specs(["deposit"], "")
        assert result[0] is not _FLOW_SPECS["deposit"]

    def test_soroban_default_path_copies_template(self):
        result = _match_soroban_flow_specs([], "SEP-41 token")
        transfer = next(r for r in result if r.flow == "transfer")
        assert transfer is not _SOROBAN_FLOW_SPECS["transfer"]
        before = list(_SOROBAN_FLOW_SPECS["transfer"].edgeCases)
        transfer.edgeCases.append("MUTATED")
        assert _SOROBAN_FLOW_SPECS["transfer"].edgeCases == before

    def test_soroban_bridge_default_copies_template(self):
        result = _match_soroban_flow_specs([], "bridge protocol")
        spec = next(r for r in result if "bridge" in r.flow.lower())
        assert spec is not _SOROBAN_FLOW_SPECS["bridge_receive"]


# ── MED: category == null must not crash on .lower() ────────────────────────


class TestNullCategory:
    def test_extract_invariants_null_category(self):
        # `.get("category", "")` only defaults on absent keys; explicit null
        # returns None → `.lower()` would raise. Must degrade instead.
        result = _extract_invariants({"category": None}, {}, {}, {})
        assert isinstance(result, Invariants)

    def test_extract_soroban_invariants_null_category(self):
        result = _extract_soroban_invariants({"category": None}, {}, {})
        assert isinstance(result, Invariants)

    def test_match_flow_specs_null_category(self):
        assert _match_flow_specs([], None) == []

    def test_match_soroban_flow_specs_null_category(self):
        assert _match_soroban_flow_specs([], None) == []

    def test_orchestrator_null_category(self, tmp_path):
        fp = {"category": None, "ercsDetected": ["ERC-4626"]}
        tm, inv = run_spec_reconstruction(
            tmp_path, fp, {}, {}, {}, {}, output_dir=tmp_path, skip_tools=True,
        )
        assert isinstance(tm, ThreatModel)
        assert isinstance(inv, Invariants)

    def test_orchestrator_soroban_null_category(self, tmp_path):
        fp = {"framework": "soroban", "category": None}
        tm, inv = run_spec_reconstruction(
            tmp_path, fp, {}, {}, {}, {}, output_dir=tmp_path, skip_tools=True,
        )
        assert isinstance(tm, ThreatModel)
        assert isinstance(inv, Invariants)


# ── LOW: orchestrator must tolerate non-dict attack-surface / ABI items ─────


class TestOrchestratorMalformedInputs:
    def test_list_of_strings_attack_surface_does_not_crash(self, tmp_path):
        # A list-of-strings attack-surface.json must be skipped, not crash the
        # phase (the Soroban drift-detector already guards this shape).
        surface = {"attackSurface": ["deposit", "withdraw"]}
        fp = {"category": "vault", "ercsDetected": ["ERC-4626"]}
        tm, inv = run_spec_reconstruction(
            tmp_path, fp, {}, {}, surface, {}, output_dir=tmp_path, skip_tools=True,
        )
        assert isinstance(tm, ThreatModel)

    def test_malformed_abi_fingerprints_do_not_crash(self, tmp_path):
        fp = {
            "category": "vault",
            "abiFingerprints": [
                "not-a-dict",
                {"recoveredABI": ["also-not-a-dict", {"name": "deposit"}]},
            ],
        }
        surface = {"attackSurface": [{"target": "withdraw"}]}
        tm, inv = run_spec_reconstruction(
            tmp_path, fp, {}, {}, surface, {}, output_dir=tmp_path, skip_tools=True,
        )
        # The one valid ABI entry still contributes its flow.
        assert any(fs.flow == "deposit" for fs in tm.flowSpecs)


# ── LOW: Soroban matcher needs the #980 verb-fragment fallback ──────────────


class TestSorobanVerbFragmentFallback:
    def test_wasm_upgrade_key_matches_plain_upgrade(self):
        # Descriptive key `wasm_upgrade` must match a real fn named `upgrade`.
        result = _match_soroban_flow_specs(["upgrade"], "")
        assert any("upgrade" in f.flow.lower() for f in result)

    def test_storage_extend_ttl_key_matches_extend_ttl(self):
        # Descriptive key `storage_extend_ttl` must match a real fn `extend_ttl`.
        result = _match_soroban_flow_specs(["extend_ttl"], "")
        assert any("ttl" in f.flow.lower() for f in result)

    def test_no_spurious_match_for_unrelated_verb(self):
        assert _match_soroban_flow_specs(["frobnicate"], "") == []






def test_extract_invariants_null_actor_name_no_crash():
    """Regression (#1821 re-review): an actor with a null name must degrade, not
    crash on name.lower() in the auth-invariant loop."""
    from audit_core.phases.p2_threat_modeling.spec_reconstruction import (
        _extract_invariants,
    )
    actors = {"actors": [{"name": None, "powers": ["pause"]}]}
    _extract_invariants({}, {}, actors, {})  # must not raise


def test_acc_round_withdraw_states_shares_up() -> None:
    # ERC-4626 withdraw rounds SHARES UP (favor vault); the old invariant said
    # "assets rounded DOWN", asserting a rounding that doesn't exist and dropping
    # the real one. (#915-p2)
    inv = _extract_invariants({"ercsDetected": ["ERC-4626"]}, {}, {}, {})
    entries = {e.id: e for e in inv.accounting}
    w = entries["acc-round-withdraw"]
    assert "shares" in w.description.lower() and "up" in w.description.lower()
    assert "previewWithdraw" in w.related
    # sibling invariants remain correct
    assert "down" in entries["acc-round-deposit"].description.lower()
