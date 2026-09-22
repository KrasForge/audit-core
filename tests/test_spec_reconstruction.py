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
    MAX_POWERS_PER_ACTOR,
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
        # Rewritten for #2519: the old assertion (`result == []`) encoded the bug
        # — the annotation extraction is a pure text scan that never needed the
        # binary, so a missing scribble must still report the annotations it can
        # see, flagged with a skipped reason.
        src = tmp_path / "src"
        src.mkdir()
        (src / "Vault.sol").write_text(
            "/// #invariant totalSupply > 0\ncontract Vault {}"
        )
        flows, skipped = _run_scribble_docgen(tmp_path, tmp_path)
        assert any("#invariant" in f for f in flows)
        assert skipped == "scribble not installed"

    @mock_patch(f"{MOD}.which", return_value="/usr/bin/scribble")
    def test_no_annotations(self, mock_which, tmp_path):
        src = tmp_path / "src"
        src.mkdir()
        (src / "Vault.sol").write_text("contract Vault {}")
        assert _run_scribble_docgen(tmp_path, tmp_path) == ([], None)

    @mock_patch(f"{MOD}.run")
    @mock_patch(f"{MOD}.which", return_value="/usr/bin/scribble")
    def test_with_annotations(self, mock_which, mock_run, tmp_path):
        mock_run.return_value = subprocess.CompletedProcess([], 0, stdout="{}", stderr="")
        src = tmp_path / "src"
        src.mkdir()
        (src / "Vault.sol").write_text("/// #invariant totalSupply > 0\ncontract Vault {}")
        flows, skipped = _run_scribble_docgen(tmp_path, tmp_path)
        assert len(flows) >= 1
        assert any("#invariant" in r for r in flows)
        assert skipped is None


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
    @mock_patch(f"{MOD}._run_scribble_docgen", return_value=([], None))
    def test_tools_called_when_not_skipped(self, mock_scribble, mock_bulloak, tmp_path):
        run_spec_reconstruction(
            tmp_path, {}, {}, {}, {}, {},
            output_dir=tmp_path, skip_tools=False,
        )
        mock_scribble.assert_called_once()
        mock_bulloak.assert_called_once()

    @mock_patch(f"{MOD}._run_bulloak_check", return_value=["missing: test_x"])
    @mock_patch(f"{MOD}._run_scribble_docgen", return_value=([], None))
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


# ── #2492: the 2.3 merge must not clobber 2.1.3's external state deps ───────


def test_preserves_external_state_dependencies(tmp_path) -> None:
    # 2.1.3 (environment-audit) is the only producer of externalStateDependencies
    # and runs before 2.3; omitting the key from 2.3's preserve tuple made the
    # fresh ThreatModel re-emit the default [], which the call sites'
    # `existing.copy(); update(to_dict())` wrote over 2.1.3's output. The shipped
    # threat model then claimed zero external state dependencies, so the renderer
    # dropped the section and boundary-analysis never flagged the oracle /
    # sandwich surfaces. (#2492)
    ext_deps = [
        {"contract": "PriceOracle", "dependency": "Chainlink ETH/USD",
         "risk": "manipulation"},
    ]
    existing = {"protocol": "Acme", "externalStateDependencies": ext_deps}
    tm_result, _ = run_spec_reconstruction(
        tmp_path, {}, {}, {}, {}, existing, output_dir=tmp_path, skip_tools=True,
    )
    assert tm_result.externalStateDependencies == ext_deps
    # And it must survive the to_dict() merge the CLI/MCP call sites perform.
    merged = existing.copy()
    merged.update(tm_result.to_dict())
    assert merged["externalStateDependencies"] == ext_deps


# ── #2517 / #2547: scalar and structured artefact fields must degrade ───────


def test_scalar_entry_functions_do_not_abort_the_phase(tmp_path) -> None:
    # attack-surface.json carrying `entryFunctions: "open"` (a scalar rather than
    # a list) raised `TypeError: can only concatenate list (not "str") to list`,
    # aborting 2.3 before threat-model.json or invariants.json was written — and
    # short of the crash the name was char-iterated into "[o, p, e]". (#2517)
    surface = {"lifecycle": [
        {"state": "Open", "entryFunctions": "open", "exitFunctions": ["close"]},
    ]}
    inv = _extract_invariants({}, {}, {}, {}, attack_surface=surface)
    sm = next(i for i in inv.lifecycle if i.id == "lc-sm-open")
    assert "[open]" in sm.description
    assert "open" in sm.related and "o" not in sm.related


def test_null_lifecycle_functions_degrade_to_defaults() -> None:
    # An explicit `null` (not an absent key) is what a hand-written or
    # LLM-produced attack-surface.json emits for "none"; `.get(k, [])` does not
    # cover it, so the phase must coerce rather than raise. (#2517)
    #
    # Since #3470 the coerced result is also *skipped*: a state with neither an
    # entry nor an exit is one for which no transition was recovered at all, so
    # there is no invariant to state about it. The coercion still has to happen
    # -- without it this raises rather than skipping.
    surface = {"lifecycle": [
        {"state": "Closed", "entryFunctions": None, "exitFunctions": None},
    ]}
    inv = _extract_invariants({}, {}, {}, {}, attack_surface=surface)
    assert not [i for i in inv.lifecycle if i.id == "lc-sm-closed"]


def test_a_state_with_one_edge_is_still_an_invariant() -> None:
    # The #3470 skip is for states with NO transition at all; one recovered
    # edge is a real (if partial) machine and still states a property.
    surface = {"lifecycle": [
        {"state": "Closed", "entryFunctions": ["close"], "exitFunctions": None},
    ]}
    inv = _extract_invariants({}, {}, {}, {}, attack_surface=surface)
    sm = next(i for i in inv.lifecycle if i.id == "lc-sm-closed")
    assert "close" in sm.description and "none" in sm.description
    # No exits → still recognised as a terminal state.
    assert any(i.id == "lc-terminal-closed" for i in inv.lifecycle)


def test_structured_actor_power_does_not_crash_fee_drift(tmp_path) -> None:
    # `_detect_spec_drift` called `p.lower()` on each actor power while the
    # invariant-extraction path over the same list used `str(power)`, so a
    # structured power ({"action": "setFee"}) plus a non-empty
    # feeExtractionPoints raised AttributeError and no artefact was written.
    # (#2547, #2517)
    actors = {"actors": [{"name": "Owner", "powers": [{"action": "setFee"}]}]}
    value_flow = {"feeExtractionPoints": ["Vault.harvest"]}
    findings = _detect_spec_drift({}, {}, actors, value_flow)
    # The power *is* a fee power once coerced, so no fee-governance drift.
    assert not any("fee" in f.layer for f in findings)
    tm_result, _ = run_spec_reconstruction(
        tmp_path, {}, value_flow, actors, {}, {},
        output_dir=tmp_path, skip_tools=True,
    )
    assert isinstance(tm_result, ThreatModel)


def test_non_dict_actor_and_null_powers_degrade() -> None:
    # A list-of-strings actors.json (or `powers: null`) must be skipped, not
    # crash the fee-drift check — graceful degradation, same as the sibling
    # isinstance guards elsewhere in this file. (#2547)
    actors = {"actors": ["Owner", {"name": "Keeper", "powers": None}]}
    findings = _detect_spec_drift({}, {}, actors, {"feeExtractionPoints": ["x"]})
    assert any("value-flow vs actors" == f.layer for f in findings)


# ── #2518: p2's promotion gate must be p5's, not a looser copy ──────────────


def test_promotion_gate_is_the_p5_gate() -> None:
    # p2 promotes a description into the first-class `expression`, and p5 asserts
    # that string verbatim. p2's local copy only required the bare word `target`
    # where p5 (#1801) requires a real `target.` member access, so prose reached
    # `assertTrue(...)` and the generated Invariants.t.sol did not compile.
    # The two must be the same function, not two that agree today. (#2518)
    from audit_core.phases.p2_threat_modeling import spec_reconstruction as p2
    from audit_core.phases.p5_dynamic_analysis import invariant_harness as p5

    assert p2._looks_checkable is p5._looks_checkable


def test_arrow_boundary_name_is_not_promoted_to_expression() -> None:
    # A trust boundary named "Vault -> target settlement queue" hits the
    # queue/settlement lifecycle filter; the derived prose contains ">" (from the
    # arrow) and the word "target", which the old gate accepted — p5 then emitted
    # `assertTrue(State transitions in 'Vault -> target settlement queue' only
    # move forward, "...")`, a ParserError that takes the whole suite out of the
    # run while coverage still reports it machine-checked. (#2518)
    from audit_core.phases.p5_dynamic_analysis.invariant_harness import (
        invariants_from_artefacts,
    )

    tm = {"trustBoundaries": [{"name": "Vault -> target settlement queue"}]}
    inv = _populate_invariant_expressions(_extract_invariants({}, {}, {}, tm))
    entry = next(i for i in inv.lifecycle if i.id.startswith("lc-vault"))
    assert "target settlement queue" in entry.description
    assert entry.expression == ""
    # And p5 leaves it a reviewer stub rather than an assertion.
    assert all(not i.expression for i in invariants_from_artefacts(inv.to_dict()))


# ── #2519: a missing scribble binary must not fabricate spec drift ──────────


@mock_patch(f"{MOD}.which", return_value=None)
def test_missing_scribble_does_not_fabricate_drift_for_annotated_flows(
    mock_which, tmp_path,
) -> None:
    # `_run_scribble_docgen` returned [] whenever the binary was absent — the
    # normal case — which is indistinguishable from "the repo has no
    # annotations", so an annotated ERC-4626 vault was reported to the client as
    # spec drift on deposit/withdraw/redeem. The extraction is a pure text scan
    # that never needed the binary. (#2519)
    src = tmp_path / "src"
    src.mkdir()
    (src / "Vault.sol").write_text(
        "/// #invariant totalSupply > 0\n"
        "/// #if_succeeds deposit(uint256) old(totalAssets) < totalAssets;\n"
        "/// #if_succeeds withdraw(uint256) true;\n"
        "/// #if_succeeds redeem(uint256) true;\n"
        "contract Vault {}\n"
    )
    surface = {"attackSurface": [
        {"target": "deposit"}, {"target": "withdraw"}, {"target": "redeem"},
    ]}
    tm_result, _ = run_spec_reconstruction(
        tmp_path, {}, {}, {}, surface, {}, output_dir=tmp_path,
    )
    assert not [f for f in tm_result.specDriftFindings if "scribble" in f.layer]


@mock_patch(f"{MOD}.which", return_value=None)
def test_missing_scribble_with_no_annotations_withholds_rather_than_guesses(
    mock_which, tmp_path,
) -> None:
    # With the binary absent *and* the text scan finding nothing, "this repo uses
    # no Scribble" cannot be told apart from "the annotations sit outside the one
    # source root the scan picked", and the docgen that would settle it never
    # ran. Withhold instead of emitting one low-severity finding per flow — a
    # wall of false alarms costs the auditor as much as a missed bug. (#2519)
    src = tmp_path / "src"
    src.mkdir()
    (src / "Vault.sol").write_text("contract Vault {}\n")
    surface = {"attackSurface": [{"target": "deposit"}, {"target": "withdraw"}]}
    tm_result, _ = run_spec_reconstruction(
        tmp_path, {}, {}, {}, surface, {}, output_dir=tmp_path,
    )
    assert not [f for f in tm_result.specDriftFindings if "scribble" in f.layer]


def test_scribble_drift_still_reported_when_the_tool_ran() -> None:
    # The withhold above is keyed on the skipped reason only: annotations that
    # were found are a sound signal, and a real scribble run that found none is
    # real evidence — neither may be suppressed. (#2519)
    specs = [FlowSpec(flow="deposit"), FlowSpec(flow="withdraw")]
    ran = _check_scribble_spec_coverage(["V.sol: /// #if_succeeds deposit"], specs)
    assert [f.expected for f in ran] == ["Scribble annotation for flow 'withdraw'"]
    # Same annotations, binary missing: the found annotation still gates drift.
    skipped = _check_scribble_spec_coverage(
        ["V.sol: /// #if_succeeds deposit"], specs, "scribble not installed",
    )
    assert [f.expected for f in skipped] == ["Scribble annotation for flow 'withdraw'"]


class TestAuthorizationDerivationIsCompleteAndCheckable:
    """`powers[:3]` dropped 41 of 68 powers on the reference target -- the
    `owner` actor has 23 and contributed 3 -- with nothing recorded, so
    invariants.json read as the complete set. (#3313)"""

    def _actors(self, n_powers, enforced=None):
        return {"actors": [{
            "name": "owner",
            "powers": [f"setThing{i} (contracts/X.sol)" for i in range(n_powers)],
            "enforcedBy": enforced or {},
        }]}

    def _inv(self, actors):
        return _extract_invariants({}, {}, actors, {}, {})

    def test_every_power_under_the_cap_becomes_an_invariant(self):
        inv = self._inv(self._actors(10))
        assert len(inv.authorization) == 10
        assert inv.coverageLimitation == ""

    def test_more_powers_than_the_old_cap_are_no_longer_dropped(self):
        # The exact reference-target shape: 23 powers on one actor.
        assert len(self._inv(self._actors(23)).authorization) == 23

    def test_truncation_is_recorded_not_silent(self):
        inv = self._inv(self._actors(MAX_POWERS_PER_ACTOR + 5))
        assert len(inv.authorization) == MAX_POWERS_PER_ACTOR
        assert "NO invariant" in inv.coverageLimitation
        assert "owner" in inv.coverageLimitation

    def test_the_enforcing_modifier_rides_along(self):
        power = "setThing0 (contracts/X.sol)"
        inv = self._inv(self._actors(1, {power: "onlyRole(ADMIN_ROLE)"}))
        entry = inv.authorization[0]
        assert "enforced by onlyRole(ADMIN_ROLE)" in entry.description
        assert "onlyRole(ADMIN_ROLE)" in entry.related

    def test_a_power_with_no_known_enforcer_stays_prose(self):
        entry = self._inv(self._actors(1)).authorization[0]
        assert "enforced by" not in entry.description
        assert len(entry.related) == 2

    def test_a_structured_power_does_not_crash_the_lookup(self):
        actors = {"actors": [{"name": "owner", "powers": [{"fn": "x"}],
                              "enforcedBy": {}}]}
        assert len(self._inv(actors).authorization) == 1


class TestCustodyInvariantNamesTheTarget:
    """The accounting entry was a fixed string over `user_claims` and `token`,
    neither of which is a symbol in any target. (#3313)"""

    def test_it_names_the_real_custodian(self):
        vf = {"valueCustody": {"direct": [
            "contracts/RCOrderbook.sol (bridge custody: nonce++)",
            "contracts/RCTreasury.sol"]}}
        inv = _extract_invariants({}, vf, {"actors": []}, {}, {})
        entry = next(i for i in inv.accounting if i.id == "acc-custody")
        assert "RCOrderbook" in entry.description
        assert "RCTreasury" in entry.description
        assert "user_claims" not in entry.description
        assert "RCTreasury" in entry.related

    def test_no_custody_means_no_entry(self):
        inv = _extract_invariants({}, {"valueCustody": {}}, {"actors": []}, {}, {})
        assert not [i for i in inv.accounting if i.id == "acc-custody"]


# ── #3410: 4626 semantics are gated on the ERC, never on a substring ────────


class TestFourSixTwoSixContamination:
    """The Kuiper chain: one mislabelled category contaminated spec and model."""

    KUIPER = {
        "category": "vault",          # the lossy proxy an index protocol got
        "ercsDetected": ["ERC-20"],   # no 4626 anywhere
        "abiFingerprints": [{"recoveredABI": [
            {"name": "mintTo"}, {"name": "burn"}, {"name": "publishNewIndex"},
            {"name": "totalSupply"}, {"name": "ibRatio"},
        ]}],
    }

    def _ids(self, result):
        return {i.id for bucket in (result.accounting, result.authorization,
                                    result.lifecycle, result.economic)
                for i in bucket}

    def test_a_non_4626_target_gets_no_4626_invariants(self):
        result = _extract_invariants(self.KUIPER, {}, {}, {})
        ids = self._ids(result)
        assert "acc-3" not in ids
        assert not {"acc-round-deposit", "acc-round-withdraw",
                    "acc-round-mint", "acc-round-redeem"} & ids
        text = " ".join(i.description for i in result.accounting)
        assert "convertToAssets" not in text
        assert "totalAssets" not in text

    def test_a_vault_category_still_contributes_share_accounting(self):
        # Gating harder must not mean contributing nothing: there are shares and
        # there is backing, so say that without naming a 4626 API.
        result = _extract_invariants(self.KUIPER, {}, {}, {})
        ids = self._ids(result)
        assert {"acc-shares-backed", "acc-shares-supply",
                "acc-shares-rounding"} <= ids

    def test_a_real_4626_vault_is_unchanged(self):
        fp = {"ercsDetected": ["ERC-4626"], "category": "vault"}
        result = _extract_invariants(fp, {}, {}, {})
        ids = self._ids(result)
        assert "acc-3" in ids
        assert "acc-shares-backed" not in ids

    def test_a_hard_coded_expression_is_verified_against_real_members(self):
        # acc-3's expression named three members, two of which the target does
        # not have — and it was self-sealing, because apply_invariant_expressions
        # never overwrites a non-empty expression.
        from audit_core.phases.p2_threat_modeling.spec_reconstruction import (
            _finalise_invariants,
        )

        fp = {**self.KUIPER, "ercsDetected": ["ERC-4626"]}
        result = _finalise_invariants(_extract_invariants(fp, {}, {}, {}), fp, {})
        acc3 = next(i for i in result.accounting if i.id == "acc-3")
        assert acc3.expression == ""
        # …and the drop is recorded, not silent.
        assert "convertToAssets" in result.coverageLimitation
        assert "acc-3" in result.coverageLimitation

    def test_an_expression_whose_members_all_exist_survives(self):
        from audit_core.phases.p2_threat_modeling.spec_reconstruction import (
            _finalise_invariants,
        )

        fp = {"ercsDetected": ["ERC-4626"], "category": "vault",
              "abiFingerprints": [{"recoveredABI": [
                  {"name": "convertToAssets"}, {"name": "totalSupply"},
                  {"name": "totalAssets"}]}]}
        result = _finalise_invariants(_extract_invariants(fp, {}, {}, {}), fp, {})
        acc3 = next(i for i in result.accounting if i.id == "acc-3")
        assert acc3.expression.startswith("target.convertToAssets(")
        assert result.coverageLimitation == ""

    def test_an_unknown_member_set_does_not_drop_anything(self):
        # No ABI and no attack surface means "we do not know", not "the target
        # has no members" — verification must withhold, not delete.
        from audit_core.phases.p2_threat_modeling.spec_reconstruction import (
            _finalise_invariants,
        )

        fp = {"ercsDetected": ["ERC-4626"], "category": "vault"}
        result = _finalise_invariants(_extract_invariants(fp, {}, {}, {}), fp, {})
        acc3 = next(i for i in result.accounting if i.id == "acc-3")
        assert acc3.expression != ""

    def test_template_and_derived_invariants_are_distinguishable(self):
        from audit_core.phases.p2_threat_modeling.spec_reconstruction import (
            ORIGIN_DERIVED,
            ORIGIN_TEMPLATE,
            _finalise_invariants,
        )

        fp = {"ercsDetected": ["ERC-4626"], "category": "vault"}
        vf = {"valueCustody": {"direct": ["contracts/Vault.sol"]}}
        result = _finalise_invariants(_extract_invariants(fp, vf, {}, {}), fp, {})
        by_id = {i.id: i for i in result.accounting}
        assert by_id["acc-3"].origin == ORIGIN_TEMPLATE
        assert by_id["acc-custody"].origin == ORIGIN_DERIVED
        # Every invariant carries one, so "unlabelled" is never a third state.
        for bucket in (result.accounting, result.authorization,
                       result.lifecycle, result.economic):
            for entry in bucket:
                assert entry.origin in (ORIGIN_TEMPLATE, ORIGIN_DERIVED)


# ── an empty spec says what it read (#3507) ────────────────────────────────

class TestAnEmptyExtractionExplainsItself:
    """An extractor that finds nothing is acceptable. One that finds nothing and
    says nothing about why is not: the two are indistinguishable downstream, and
    `prepare_invariant_expressions` then advises "run spec_reconstruction (p2)
    first" about a step that had already run, successfully. (#3507)"""

    def _extract(self, **kw):
        from audit_core.phases.p2_threat_modeling.spec_reconstruction import (
            _extract_invariants,
        )
        args = {"fingerprint": {}, "value_flow": {}, "actors": {},
                "threat_model": {}}
        args.update(kw)
        return _extract_invariants(**args)

    def test_empty_upstreams_produce_a_limitation(self):
        inv = self._extract()
        assert inv.accounting == [] and inv.authorization == []
        assert inv.coverageLimitation
        assert "UNKNOWN about the target's properties" in inv.coverageLimitation

    def test_it_names_the_upstream_producers_to_re_run(self):
        note = self._extract().coverageLimitation
        for producer in ("surface_scan", "value_flow_scan",
                         "control_plane_scan", "trust_boundaries"):
            assert producer in note, producer

    def test_it_names_which_inputs_were_empty(self):
        note = self._extract().coverageLimitation
        assert "fingerprint.json:ercsDetected" in note
        assert "actors.json:actors" in note

    def test_it_points_at_the_scope_misclassification(self):
        # Every rule derives from a p1 artefact, so an empty result usually
        # means an empty INPUT. On the reported target #3499 had zeroed p1.
        assert "#3499" in self._extract().coverageLimitation

    def test_non_empty_inputs_that_match_no_rule_say_so(self):
        # Reached through the explainer directly: with all five reads non-empty
        # the extractor always fires at least one rule, so this branch is the
        # one that must not tell the auditor to go re-run a producer that has
        # nothing left to give.
        from audit_core.models import Invariants
        from audit_core.phases.p2_threat_modeling.spec_reconstruction import (
            _explain_an_empty_spec,
        )
        inv = Invariants()
        _explain_an_empty_spec(
            inv,
            {"category": "custom-protocol", "ercsDetected": ["ERC-20"]},
            {"feeExtractionPoints": ["Vault.take"]},
            {"actors": [{"name": "owner"}]},
            {"trustBoundaries": [{"name": "b"}]},
        )
        assert "genuinely matched no extraction rule" in inv.coverageLimitation
        assert "re-run their producers" not in inv.coverageLimitation

    def test_a_populated_extraction_carries_no_such_note(self):
        inv = self._extract(fingerprint={"ercsDetected": ["ERC-4626"]})
        assert any((inv.accounting, inv.authorization, inv.lifecycle,
                    inv.economic))
        assert "UNKNOWN about the target's properties" not in inv.coverageLimitation

    def test_it_appends_rather_than_replacing_an_existing_limitation(self):
        from audit_core.models import Invariants
        from audit_core.phases.p2_threat_modeling.spec_reconstruction import (
            _explain_an_empty_spec,
        )
        inv = Invariants(coverageLimitation="prior note")
        _explain_an_empty_spec(inv, {}, {}, {}, {})
        assert inv.coverageLimitation.startswith("prior note")
        assert "UNKNOWN about the target's properties" in inv.coverageLimitation


# ── #3642: actors.json is templated into invariants without validation ────


class TestAuthorizationInvariantsValidateTheirActor:
    """#3631 fixed the MINT (`control_plane_scan` inventing an `_rescuer` from
    a function name). This is the second consumer: `spec_reconstruction` reads
    the raw actor artifact, so whatever lands there becomes an authorization
    invariant regardless — on the reported run the lead HAD excluded
    `_rescuer` from the threat model and `invariants.json` carried it anyway.
    """

    ACTORS = {"actors": [
        {"name": "owner",
         "powers": ["pause", "pause (contracts/A.sol)"],
         "enforcedBy": {"pause": "onlyOwner"}},
        {"name": "_rescuer",
         "powers": ["emergency fund movement: recoverUnstaking"]},
        {"name": "operator",
         "powers": ["none enforced in code - never read by any "
                    "authorization check"]},
    ]}

    #: A threat model that HAS an actor set and excludes `_rescuer` — the
    #: reported scenario. An empty one means p2 has not spoken, which is not
    #: the same as p2 rejecting the actor.
    TM = {"actors": [{"name": "owner"}, {"name": "operator"}]}

    def _auth(self, threat_model=None):
        from audit_core.phases.p2_threat_modeling.spec_reconstruction import (
            _extract_invariants,
        )
        return _extract_invariants(
            {}, {}, self.ACTORS,
            self.TM if threat_model is None else threat_model, {})

    def test_a_provenance_suffixed_duplicate_collapses(self):
        """`f` and `f (contracts/X.sol)` are the same property written twice;
        each became its own id and inflated the tier by ~24%."""
        ids = [e.id for e in self._auth().authorization if "owner" in e.id]
        assert ids == ["auth-owner-pause"]

    def test_a_phantom_role_is_marked_not_asserted(self):
        [e] = [x for x in self._auth().authorization if "_rescuer" in x.id]
        assert e.confidence == "low"
        assert "UNVERIFIED ROLE" in e.description

    def test_a_role_the_threat_model_kept_is_not_marked(self):
        """The threat model is how a lead's correction reaches this producer."""
        tm = {"actors": [{"name": "_rescuer"}]}
        [e] = [x for x in self._auth(tm).authorization if "_rescuer" in x.id]
        assert e.confidence == ""
        assert "UNVERIFIED" not in e.description

    def test_an_empty_threat_model_is_silence_not_exclusion(self):
        """p2 not having run yet must not mark every real actor low."""
        assert all(e.confidence == "" for e in self._auth({}).authorization)

    def test_prose_about_an_actor_is_not_templated_as_a_power(self):
        """"none enforced in code …" is correct and useful upstream, and in an
        `Only X can Y` template it asserts the opposite of what it says."""
        import re

        auth = self._auth().authorization
        assert not [e for e in auth
                    if re.match(r"^Only \w+ can none\b", e.description)]
        assert not [e for e in auth if e.id.startswith("auth-operator-")]

    def test_no_invariant_id_is_a_sentence(self):
        assert all(len(e.id) <= 80 for e in self._auth().authorization)

    def test_the_dilution_is_declared(self):
        """`coverageLimitation` shipped empty, so nothing warned that the
        authorization tier had been diluted."""
        limitation = self._auth().coverageLimitation
        assert "resolves to nothing" in limitation
        assert "prose about the actor" in limitation

    def test_an_enforced_power_still_produces_its_invariant(self):
        [e] = [x for x in self._auth().authorization if x.id == "auth-owner-pause"]
        assert "enforced by onlyOwner" in e.description
        assert e.confidence == ""


class TestLifecycleInvariantIdsAreUnique3702:
    """A truncated id is not an id if two states share its prefix. (#3702)

    `lc-terminal-{st[:20]...}` produced `lc-terminal-accountaccesskind.ca` for
    BOTH `AccountAccessKind.Call` and `AccountAccessKind.CallCode`, and
    `lc-terminal-accountaccesskind.ex` for all three `Extcode*` members. One
    Citrea `invariants.json` carried the first twice and the second three
    times. p5 keys the set it must DECIDE by id, so four records vanished.
    """

    def test_slug_separates_names_sharing_a_prefix(self):
        from audit_core.phases.p2_threat_modeling.spec_reconstruction import (
            _inv_slug,
        )
        names = [
            "AccountAccessKind.Call", "AccountAccessKind.CallCode",
            "AccountAccessKind.Extcodesize", "AccountAccessKind.Extcodehash",
            "AccountAccessKind.Extcodecopy",
            "BroadcastTxType.Create", "BroadcastTxType.Create2",
            # Two REAL states of a target collide by the same mechanism.
            "settlementQueueFinalized", "settlementQueueFinalizing",
        ]
        slugs = [_inv_slug(n) for n in names]
        assert len(set(slugs)) == len(names), slugs

    def test_short_names_keep_their_plain_readable_slug(self):
        from audit_core.phases.p2_threat_modeling.spec_reconstruction import (
            _inv_slug,
        )
        assert _inv_slug("Closed") == "closed"
        assert _inv_slug("Active") == "active"
        assert _inv_slug("Order Queue") == "order-queue"

    def test_equal_names_still_produce_equal_ids(self):
        from audit_core.phases.p2_threat_modeling.spec_reconstruction import (
            _inv_slug,
        )
        long = "AccountAccessKind.SelfDestruct"
        assert _inv_slug(long) == _inv_slug(long)

    def test_no_duplicate_ids_in_a_built_lifecycle_set(self):
        from audit_core.phases.p2_threat_modeling.spec_reconstruction import (
            _extract_invariants,
        )
        attack_surface = {"lifecycle": [
            {"state": n, "entryFunctions": ["enter()"], "exitFunctions": []}
            for n in ("AccountAccessKind.Call", "AccountAccessKind.CallCode",
                      "AccountAccessKind.Extcodesize",
                      "AccountAccessKind.Extcodehash",
                      "AccountAccessKind.Extcodecopy")
        ]}
        inv = _extract_invariants({}, {}, {}, {}, attack_surface)
        ids = [i.id for i in inv.lifecycle if i.id.startswith("lc-terminal-")]
        assert len(ids) == 5
        assert len(set(ids)) == 5, ids
