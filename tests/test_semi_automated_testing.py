"""Tests for Phase 5B — Semi-Automated Testing."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from unittest.mock import patch

import audit_core.phases.p5_dynamic_analysis.semi_automated_testing as sat
from audit_core.models import HandlerScaffold
from audit_core.phases.p5_dynamic_analysis.semi_automated_testing import (
    _DEFAULT_MEDUSA_CONFIG,
    _assign_testing_lane,
    _baseline_coverage_pct,
    _build_rs_handler_scaffold,
    _collect_invariants_for_contract,
    _compute_coverage_delta,
    _detect_relevant_mocks,
    _detect_soroban_relevant_mocks,
    _extract_functions_from_abi,
    _infer_campaign_config,
    _invariant_match_key,
    _one_line,
    _rs_source_files,
    _safe_ident,
    aggregate_results,
    configure_fuzz_campaigns,
    generate_adversarial_mocks,
    generate_handler_scaffold,
    generate_invariant_harness,
    run_handler_scaffolding,
    run_semi_automated_testing,
    triage_invariants,
)


def _completed(stdout="", stderr="", rc=0):
    return subprocess.CompletedProcess([], rc, stdout=stdout, stderr=stderr)


# ── ABI helpers ──────────────────────────────────────────────────────────

SAMPLE_ABI = [
    {"type": "function", "name": "deposit", "stateMutability": "nonpayable",
     "inputs": [{"type": "uint256", "name": "amount"}], "outputs": []},
    {"type": "function", "name": "withdraw", "stateMutability": "nonpayable",
     "inputs": [{"type": "uint256", "name": "shares"}], "outputs": []},
    {"type": "function", "name": "balanceOf", "stateMutability": "view",
     "inputs": [{"type": "address", "name": "account"}], "outputs": [{"type": "uint256"}]},
    {"type": "event", "name": "Transfer"},
]


class TestExtractFunctions:
    def test_filters_view(self):
        result = _extract_functions_from_abi(SAMPLE_ABI)
        names = [fn["name"] for fn in result]
        assert "deposit" in names
        assert "withdraw" in names
        assert "balanceOf" not in names

    def test_filters_events(self):
        result = _extract_functions_from_abi(SAMPLE_ABI)
        assert all(fn.get("type", "function") == "function" for fn in result)

    def test_empty(self):
        assert _extract_functions_from_abi([]) == []


class TestSafeIdent:
    def test_basic(self):
        assert _safe_ident("deposit") == "deposit"

    def test_special_chars(self):
        assert _safe_ident("my-func.v2") == "my_func_v2"


# ── Handler scaffold generation ─────────────────────────────────────────

class TestGenerateHandlerScaffold:
    def test_contains_handler_functions(self):
        code = generate_handler_scaffold("Vault", SAMPLE_ABI, [])
        assert "handler_deposit" in code
        assert "handler_withdraw" in code

    def test_contains_invariant_checks(self):
        invs = [{"id": "INV-01", "description": "totalSupply >= 0"}]
        code = generate_handler_scaffold("Vault", SAMPLE_ABI, invs)
        assert "invariant_INV_01" in code

    def test_contract_name_in_output(self):
        code = generate_handler_scaffold("MyVault", SAMPLE_ABI, [])
        assert "Handler_MyVault" in code

    def test_ghost_variables(self):
        code = generate_handler_scaffold("Vault", SAMPLE_ABI, [])
        assert "ghost_sumDeposits" in code

    def test_reference_type_params_get_data_location(self):
        # bytes/string/array params need memory/calldata or the .t.sol won't
        # compile ("data location must be memory or calldata"). (#1120)
        abi = [{
            "type": "function", "name": "multicall", "stateMutability": "nonpayable",
            "inputs": [
                {"type": "bytes", "name": "data"},
                {"type": "uint256[]", "name": "amounts"},
                {"type": "string", "name": "note"},
            ],
            "outputs": [],
        }]
        code = generate_handler_scaffold("Router", abi, [])
        assert "bytes calldata data" in code
        assert "uint256[] calldata amounts" in code
        assert "string calldata note" in code

    def test_value_type_params_have_no_data_location(self):
        # Value types (uint256, address, bytes32) must NOT get a data location.
        abi = [{
            "type": "function", "name": "poke", "stateMutability": "nonpayable",
            "inputs": [
                {"type": "uint256", "name": "x"},
                {"type": "address", "name": "who"},
                {"type": "bytes32", "name": "h"},
            ],
            "outputs": [],
        }]
        code = generate_handler_scaffold("V", abi, [])
        assert "uint256 x" in code and "calldata" not in code.split("poke")[1].split(")")[0]
        assert "address who" in code
        assert "bytes32 h" in code  # fixed bytesN is a value type, no location

    def test_tuple_param_resolves_struct_name(self):
        # tuple params render the struct name from internalType with a location,
        # not the un-compilable bare ``tuple``. (#1120)
        abi = [{
            "type": "function", "name": "fill", "stateMutability": "nonpayable",
            "inputs": [
                {"type": "tuple", "name": "order",
                 "internalType": "struct Exchange.Order",
                 "components": [{"type": "address", "name": "maker"}]},
            ],
            "outputs": [],
        }]
        code = generate_handler_scaffold("Exchange", abi, [])
        assert "Order calldata order" in code


class TestGenerateInvariantHarness:
    def test_target_selector_uses_bare_function_name(self):
        # EVM handler scaffolds carry full signatures; the selector line needs
        # the bare member name (handler.approve.selector), not the whole
        # sanitised signature (a nonexistent member). (#1125)
        code = generate_invariant_harness(
            "Vault",
            [{"id": "INV-1", "description": "solvency"}],
            handler_selectors=["approve(address spender, uint256 amount)"],
        )
        assert "handler.approve.selector" in code
        assert "spender" not in code
        assert "approve_address_spender" not in code

    def test_bare_names_pass_through_unchanged(self):
        code = generate_invariant_harness(
            "Vault", [], handler_selectors=["deposit"],
        )
        assert "handler.deposit.selector" in code


class TestCollectInvariants:
    def test_collects_from_all_categories(self):
        inv_json = {
            "accounting": [{"id": "A1", "description": "x"}],
            "authorization": [{"id": "B1", "description": "y"}],
            "lifecycle": [],
            "economic": [{"id": "C1", "description": "z"}],
        }
        result = _collect_invariants_for_contract("Vault", inv_json)
        assert len(result) == 3

    def test_empty(self):
        assert _collect_invariants_for_contract("Vault", {}) == []

    def test_filters_by_contract_name(self):
        inv_json = {
            "accounting": [
                {"id": "A1", "description": "Vault balance tracks deposits", "contract": "Vault"},
                {"id": "A2", "description": "Pool liquidity invariant", "contract": "Pool"},
            ],
            "authorization": [],
            "lifecycle": [],
            "economic": [],
        }
        result = _collect_invariants_for_contract("Vault", inv_json)
        assert len(result) == 1
        assert result[0]["id"] == "A1"

    def test_matches_in_description(self):
        inv_json = {
            "accounting": [
                {"id": "A1", "description": "Treasury balance must not decrease"},
            ],
            "authorization": [],
            "lifecycle": [],
            "economic": [],
        }
        result = _collect_invariants_for_contract("Treasury", inv_json)
        assert len(result) == 1

    def test_falls_back_to_all_when_no_match(self):
        inv_json = {
            "accounting": [{"id": "A1", "description": "generic invariant"}],
            "authorization": [{"id": "B1", "description": "admin only"}],
            "lifecycle": [],
            "economic": [],
        }
        result = _collect_invariants_for_contract("Vault", inv_json)
        assert len(result) == 2

    def test_case_insensitive(self):
        inv_json = {
            "accounting": [
                {"id": "A1", "description": "vault balance", "contract": "vault"},
            ],
            "authorization": [],
            "lifecycle": [],
            "economic": [],
        }
        result = _collect_invariants_for_contract("Vault", inv_json)
        assert len(result) == 1


class TestRunHandlerScaffolding:
    def test_with_top_risk(self, tmp_path):
        # topRiskContracts lives on attack-surface.json, not the fingerprint (#1119)
        atk = {
            "topRiskContracts": [
                {"name": "Vault", "abi": SAMPLE_ABI},
            ],
        }
        result = run_handler_scaffolding(
            tmp_path, {}, {}, output_dir=tmp_path, skip_tools=True,
            attack_surface=atk,
        )
        assert len(result) == 1
        assert result[0].contract == "Vault"
        assert (tmp_path / "handlers").is_dir()

    def test_attack_surface_entries_enriched_with_abi(self, tmp_path):
        # Real attack-surface.json exposes contracts under ``attackSurface`` as
        # {target, priority, rationale} (no ABI); the function set is recovered
        # from the fingerprint's abiFingerprints, matched by name. (#1119)
        atk = {"attackSurface": [{"target": "Vault", "priority": "high"}]}
        fp = {"abiFingerprints": [{"name": "Vault", "recoveredABI": SAMPLE_ABI}]}
        result = run_handler_scaffolding(
            tmp_path, fp, {}, output_dir=tmp_path, skip_tools=True,
            attack_surface=atk,
        )
        assert len(result) == 1
        assert result[0].contract == "Vault"
        # ABI-derived function signatures made it into the scaffold
        assert any("deposit" in f for f in result[0].functions)

    def test_source_only_audit_gets_scaffolds_without_abi(self, tmp_path):
        # Offline/source-only audits have no recovered ABI; they must still get
        # a (function-less) scaffold per top-risk contract rather than nothing. (#1119)
        atk = {"attackSurface": [{"target": "Vault"}, {"target": "Pool"}]}
        result = run_handler_scaffolding(
            tmp_path, {}, {}, output_dir=tmp_path, skip_tools=True,
            attack_surface=atk,
        )
        assert {s.contract for s in result} == {"Vault", "Pool"}

    def test_top_risk_not_read_from_fingerprint(self, tmp_path):
        # Guard against regressing to the buggy fingerprint read.
        fp = {"topRiskContracts": [{"name": "Vault", "abi": SAMPLE_ABI}]}
        result = run_handler_scaffolding(
            tmp_path, fp, {}, output_dir=tmp_path, skip_tools=True,
        )
        assert result == []

    def test_with_abi_fingerprints(self, tmp_path):
        fp = {
            "abiFingerprints": [
                {"address": "0x123", "recoveredABI": SAMPLE_ABI},
            ],
        }
        result = run_handler_scaffolding(
            tmp_path, fp, {}, output_dir=tmp_path, skip_tools=True,
        )
        assert len(result) == 1

    def test_empty_fingerprint(self, tmp_path):
        result = run_handler_scaffolding(
            tmp_path, {}, {}, output_dir=tmp_path, skip_tools=True,
        )
        assert result == []


# ── Fuzzing campaign configuration ──────────────────────────────────────

class TestInferCampaignConfig:
    def test_multi_contract(self):
        fp = {"compositionModel": "multi-contract"}
        cfg = _infer_campaign_config(fp)
        assert cfg["allContracts"] is True

    def test_async_boundaries(self):
        # asyncBoundaries lives on attack-surface.json, not the fingerprint (#1127)
        atk = {"asyncBoundaries": [{"pattern": "queue"}]}
        cfg = _infer_campaign_config({}, atk)
        assert cfg["seqLen"] == 200
        assert cfg["testLimit"] == 100000

    def test_async_boundaries_not_read_from_fingerprint(self):
        # Guard: async boundaries on the fingerprint must NOT trigger the deep
        # campaign — the field is only honoured off the attack surface. (#1127)
        cfg = _infer_campaign_config({"asyncBoundaries": [{"pattern": "queue"}]})
        assert cfg["seqLen"] == 100
        assert cfg["testLimit"] == 50000

    def test_simple(self):
        cfg = _infer_campaign_config({})
        assert cfg["seqLen"] == 100
        assert cfg["testLimit"] == 50000


class TestConfigureFuzzCampaigns:
    def test_no_tools_creates_placeholder(self, tmp_path):
        scaffolds = [HandlerScaffold(contract="Vault")]
        result = configure_fuzz_campaigns(
            tmp_path, {}, scaffolds, output_dir=tmp_path, skip_tools=True,
        )
        # skip_tools=True means no which() calls, falls through to placeholder.
        # The placeholder used to claim `configured` with no reason, so
        # `--skip-tools` on a machine with every fuzzer installed wrote a
        # "configured" Foundry campaign and logged the untrue "no fuzz tools on
        # PATH". (#2284)
        assert len(result) == 1
        assert result[0].tool == "foundry"
        assert result[0].status == "not-configured"
        assert "skip-tools" in result[0].skippedReason

    @patch("audit_core.phases.p5_dynamic_analysis.semi_automated_testing.which")
    def test_echidna_available(self, mock_which, tmp_path):
        mock_which.side_effect = lambda n: n == "echidna"
        scaffolds = [HandlerScaffold(contract="Vault")]
        result = configure_fuzz_campaigns(
            tmp_path, {}, scaffolds, output_dir=tmp_path,
        )
        tools = [c.tool for c in result]
        assert "echidna" in tools

    @patch("audit_core.phases.p5_dynamic_analysis.semi_automated_testing.which")
    def test_medusa_available(self, mock_which, tmp_path):
        mock_which.side_effect = lambda n: n == "medusa"
        scaffolds = [HandlerScaffold(contract="Vault")]
        result = configure_fuzz_campaigns(
            tmp_path, {}, scaffolds, output_dir=tmp_path,
        )
        tools = [c.tool for c in result]
        assert "medusa" in tools
        assert (tmp_path / "medusa.json").exists()

    @patch("audit_core.phases.p5_dynamic_analysis.semi_automated_testing.which")
    def test_forge_available(self, mock_which, tmp_path):
        mock_which.side_effect = lambda n: n == "forge"
        scaffolds = [HandlerScaffold(contract="Vault")]
        result = configure_fuzz_campaigns(
            tmp_path, {}, scaffolds, output_dir=tmp_path,
        )
        tools = [c.tool for c in result]
        assert "foundry" in tools

    @patch("audit_core.phases.p5_dynamic_analysis.semi_automated_testing.which")
    def test_echidna_config_emits_3_to_5_senders(self, mock_which, tmp_path):
        # multi-user accounting bugs need several actors; docs want 3-5. (#1129)
        mock_which.side_effect = lambda n: n == "echidna"
        result = configure_fuzz_campaigns(
            tmp_path, {}, [HandlerScaffold(contract="Vault")], output_dir=tmp_path,
        )
        ech = next(c for c in result if c.tool == "echidna")
        assert 3 <= len(ech.config["sender"]) <= 5

    @patch("audit_core.phases.p5_dynamic_analysis.semi_automated_testing.which")
    def test_foundry_config_disables_fail_on_revert(self, mock_which, tmp_path):
        # precondition reverts must not read as invariant breaks. (#1129)
        mock_which.side_effect = lambda n: n == "forge"
        result = configure_fuzz_campaigns(
            tmp_path, {}, [HandlerScaffold(contract="Vault")], output_dir=tmp_path,
        )
        foundry = next(c for c in result if c.tool == "foundry")
        assert foundry.config["fail_on_revert"] is False


class TestCryticEnginesAreActuallyRunnable:
    """#3433 — both engines shell out to crytic-compile and neither ships it,
    and its foundry backend skips the test dir the harness lives in while
    `forge clean`ing the sibling Foundry campaign's cache."""

    def _campaigns(self, tmp_path, tools, *, foundry=True):
        if foundry:
            (tmp_path / "foundry.toml").write_text('[profile.default]\nsolc = "0.8.7"\n')
        with patch.object(sat, "which", lambda n: n in tools):
            return {c.tool: c for c in configure_fuzz_campaigns(
                tmp_path, {}, [HandlerScaffold(contract="Vault")],
                output_dir=tmp_path)}

    def test_a_missing_crytic_compile_is_named_not_silent(self, tmp_path):
        # `which("echidna")` said the lane was ready and the campaign then died
        # at compile time with nothing recorded.
        got = self._campaigns(tmp_path, {"echidna", "medusa"})
        for tool in ("echidna", "medusa"):
            assert "crytic-compile is not on PATH" in got[tool].missingDependency

    def test_nothing_is_flagged_when_the_dependency_is_present(self, tmp_path):
        got = self._campaigns(tmp_path, {"echidna", "crytic-compile"})
        assert got["echidna"].missingDependency == ""

    def test_echidna_gets_the_framework_bypass_on_its_cli(self, tmp_path):
        got = self._campaigns(tmp_path, {"echidna", "crytic-compile"})
        cmd = got["echidna"].command
        assert cmd[0] == "echidna"
        # echidna owns --solc-args and forwards the rest through --crytic-args.
        i = cmd.index("--crytic-args")
        assert "--compile-force-framework solc" in cmd[i + 1]
        assert "--optimize-runs 1" in cmd[cmd.index("--solc-args") + 1]

    def test_medusa_gets_it_through_its_compilation_config(self, tmp_path):
        # medusa takes no crytic flags on the CLI; it hands
        # compilation.platformConfig.args to crytic-compile verbatim.
        got = self._campaigns(tmp_path, {"medusa", "crytic-compile"})
        args = got["medusa"].config["compilation"]["platformConfig"]["args"]
        assert args[:2] == ["--compile-force-framework", "solc"]
        assert "--solc-args" in args
        assert got["medusa"].command[:2] == ["medusa", "fuzz"]
        written = json.loads((tmp_path / "medusa.json").read_text())
        assert written["compilation"]["platformConfig"]["args"] == args

    def test_a_non_foundry_target_keeps_the_framework_backend(self, tmp_path):
        # Overriding it on a Hardhat target would lose the remappings, and
        # neither failure mode this fixes exists there.
        got = self._campaigns(tmp_path, {"echidna", "medusa", "crytic-compile"},
                              foundry=False)
        assert "--crytic-args" not in got["echidna"].command
        assert got["medusa"].config["compilation"]["platformConfig"]["args"] == []

    def test_the_module_default_config_is_not_mutated(self, tmp_path):
        # The nested `compilation` dict is as shareable as `fuzzing` was (#1810).
        self._campaigns(tmp_path, {"medusa", "crytic-compile"})
        assert _DEFAULT_MEDUSA_CONFIG["compilation"]["platformConfig"]["args"] == []


# ── Adversarial mock generation ─────────────────────────────────────────

class TestDetectRelevantMocks:
    def test_erc20_deps(self):
        fp = {"dependencies": [{"type": "ERC-20", "name": "USDC"}]}
        mocks = _detect_relevant_mocks(fp)
        assert "fee-on-transfer" in mocks
        assert "rebasing" in mocks
        assert "callback" in mocks
        assert "weird-decimals" in mocks

    def test_oracle_deps(self):
        fp = {"dependencies": [{"type": "oracle", "name": "chainlink"}]}
        mocks = _detect_relevant_mocks(fp)
        assert "stale-oracle" in mocks

    def test_no_deps(self):
        assert _detect_relevant_mocks({}) == []

    def test_ercs_detected(self):
        fp = {"ercsDetected": ["ERC-20"]}
        mocks = _detect_relevant_mocks(fp)
        assert "fee-on-transfer" in mocks


class TestGenerateAdversarialMocks:
    def test_erc20_generates_mocks(self, tmp_path):
        fp = {"dependencies": [{"type": "ERC-20", "name": "token"}]}
        result = generate_adversarial_mocks(tmp_path, fp, output_dir=tmp_path)
        assert len(result) >= 3  # fee-on-transfer, rebasing, callback, weird-decimals
        assert (tmp_path / "mocks").is_dir()

    def test_empty_fingerprint(self, tmp_path):
        result = generate_adversarial_mocks(tmp_path, {}, output_dir=tmp_path)
        assert result == []

    def test_mock_files_written(self, tmp_path):
        fp = {"dependencies": [{"type": "oracle", "name": "feed"}]}
        generate_adversarial_mocks(tmp_path, fp, output_dir=tmp_path)
        mock_files = list((tmp_path / "mocks").glob("*.sol"))
        assert len(mock_files) >= 1

    def test_mocks_have_no_unrendered_braces(self, tmp_path):
        # Templates use .format-style {{ }} but were emitted verbatim, so mocks
        # shipped with literal double braces and never compiled. (#1115)
        fp = {"dependencies": [{"type": "ERC-20", "name": "token"}]}
        generate_adversarial_mocks(tmp_path, fp, output_dir=tmp_path)
        sols = list((tmp_path / "mocks").glob("*.sol"))
        assert sols
        for f in sols:
            text = f.read_text()
            assert "{{" not in text and "}}" not in text
            assert text.count("{") == text.count("}")  # balanced → compilable


# ── Invariant triage ────────────────────────────────────────────────────

class TestAssignTestingLane:
    def test_accounting(self):
        assert _assign_testing_lane({"category": "accounting"}) == "5C.3"

    def test_lifecycle(self):
        assert _assign_testing_lane({"category": "lifecycle"}) == "5C.5"

    def test_high_confidence_math(self):
        assert _assign_testing_lane(
            {"category": "bound", "confidence": "high"}
        ) == "5C.7"

    def test_default(self):
        assert _assign_testing_lane({}) == "5C.3"

    def test_authorization(self):
        assert _assign_testing_lane({"category": "authorization"}) == "5C.8"

    def test_access_control(self):
        assert _assign_testing_lane({"category": "access-control"}) == "5C.8"

    def test_economic(self):
        assert _assign_testing_lane({"category": "economic"}) == "5C.5"

    def test_mev(self):
        assert _assign_testing_lane({"category": "mev"}) == "5C.5"

    def test_incentive(self):
        assert _assign_testing_lane({"category": "incentive"}) == "5C.5"


class TestTriageInvariants:
    def test_discovered_invariants(self):
        test_prep = {
            "discoveredInvariants": [
                {"property": "balance >= 0", "confidence": "high", "category": "safety"},
            ]
        }
        result = triage_invariants(test_prep, {}, {})
        assert len(result) == 1
        assert result[0].source == "5A-discovered"
        assert result[0].verdict == "test-worthy"

    def test_manual_invariants(self):
        invs = {"accounting": [{"id": "A1", "description": "sum == total"}]}
        result = triage_invariants({}, invs, {})
        assert len(result) == 1
        assert result[0].source == "manual"

    def test_authorization_routed_to_adversarial(self):
        invs = {"authorization": [{"id": "Z1", "description": "only owner can pause"}]}
        result = triage_invariants({}, invs, {})
        assert len(result) == 1
        assert result[0].assignedTo == "5C.8"

    def test_economic_routed_to_deep_fuzz(self):
        invs = {"economic": [{"id": "E1", "description": "no sandwich profit"}]}
        result = triage_invariants({}, invs, {})
        assert len(result) == 1
        assert result[0].assignedTo == "5C.5"

    def test_hypotheses(self):
        tm = {"hypotheses": [{"hypothesis": "oracle can be manipulated"}]}
        result = triage_invariants({}, {}, tm)
        assert len(result) == 1
        assert result[0].source == "phase4"
        assert result[0].assignedTo == "5C.5"

    def test_deduplication(self):
        test_prep = {
            "discoveredInvariants": [
                {"property": "x > 0", "category": ""},
                {"property": "x > 0", "category": ""},
            ]
        }
        result = triage_invariants(test_prep, {}, {})
        verdicts = [r.verdict for r in result]
        assert verdicts.count("test-worthy") == 1
        assert verdicts.count("duplicate") == 1

    def test_cross_source_dedup(self):
        test_prep = {"discoveredInvariants": [{"property": "sum == total"}]}
        invs = {"accounting": [{"description": "sum == total"}]}
        result = triage_invariants(test_prep, invs, {})
        assert sum(1 for r in result if r.verdict == "duplicate") == 1

    def test_empty(self):
        assert triage_invariants({}, {}, {}) == []


# ── Result aggregation ──────────────────────────────────────────────────

class TestInvariantMatchKey:
    def test_harness_name_and_prose_share_key(self):
        # The core of #1128: a harness function name and the invariant prose
        # it verifies must normalize to the same key.
        assert (
            _invariant_match_key("invariant_TotalSupplyEqualsSumOfBalances")
            == _invariant_match_key("Total supply equals sum of balances")
        )

    def test_strips_common_prefixes(self):
        assert _invariant_match_key("echidna_no_underflow") == "nounderflow"
        assert _invariant_match_key("prop_a") == "a"

    def test_distinct_invariants_stay_distinct(self):
        assert _invariant_match_key("sum == total") != _invariant_match_key(
            "fees <= principal"
        )

    def test_blank_is_empty(self):
        assert _invariant_match_key("") == ""
        assert _invariant_match_key("   ") == ""


class TestAggregateResults:
    def test_no_results(self, tmp_path):
        agg = aggregate_results(tmp_path, {})
        assert agg["totalCampaigns"] == 0
        assert agg["totalViolations"] == 0

    def test_with_result_files(self, tmp_path):
        # Generic schema file (detected by "testRuns" key)
        results = {
            "testRuns": [
                {"method": "unit", "tool": "forge", "property": "prop_x", "result": "fail"},
            ],
            "violations": [{"property": "prop_x", "method": "unit", "tool": "forge"}],
            "provenProperties": [],
        }
        rf = tmp_path / "campaign-results.json"
        rf.write_text(json.dumps(results))
        agg = aggregate_results(tmp_path, {})
        assert agg["totalCampaigns"] == 1
        assert agg["totalRuns"] == 1
        assert agg["totalViolations"] == 1

    def test_existing_suite_stats(self, tmp_path):
        prep = {"existingSuiteResults": {"passed": 42, "failed": 3}}
        agg = aggregate_results(tmp_path, prep)
        assert agg["existingSuitePassed"] == 42
        assert agg["existingSuiteFailed"] == 3

    def test_none_output_dir(self):
        agg = aggregate_results(None, {})
        assert agg["totalCampaigns"] == 0

    def test_counts_tested_invariants(self, tmp_path):
        results = {
            "testRuns": [
                {"method": "invariant-fuzz", "property": "prop_a", "result": "pass"},
                {"method": "invariant-fuzz", "property": "prop_b", "result": "fail"},
            ],
            "violations": [{"property": "prop_b"}],
            "provenProperties": [],
        }
        (tmp_path / "results.json").write_text(json.dumps(results))
        prep = {
            "discoveredInvariants": [
                {"property": "prop_a"},
                {"property": "prop_b"},
                {"property": "prop_c"},
            ]
        }
        agg = aggregate_results(tmp_path, prep)
        assert agg["testedInvariants"] == 2
        assert agg["untestedInvariants"] == 1

    def test_untested_matched_by_normalized_key_not_prose(self, tmp_path):
        # #1128: a fuzz run names its property by the harness function name,
        # while the discovered invariant records the same property as prose.
        # Exact-prose equality never linked them, so a tested invariant was
        # miscounted as untested. Matching by normalized key fixes this: the
        # verified invariant is not counted, the genuinely untested one is.
        results = {
            "testRuns": [
                {"method": "invariant-fuzz",
                 "property": "invariant_TotalSupplyEqualsSumOfBalances",
                 "result": "pass"},
            ],
            "violations": [],
            "provenProperties": [],
        }
        (tmp_path / "results.json").write_text(json.dumps(results))
        prep = {
            "discoveredInvariants": [
                {"property": "Total supply equals sum of balances"},  # tested
                {"property": "Fees never exceed principal"},          # untested
            ]
        }
        agg = aggregate_results(tmp_path, prep)
        assert agg["testedInvariants"] == 1
        # Only the genuinely-untested invariant counts; the prose-vs-harness
        # mismatch no longer inflates the untested set.
        assert agg["untestedInvariants"] == 1

    def test_inconclusive_run_not_counted_as_tested(self, tmp_path):
        # #1805: a property whose ONLY run is "inconclusive" (the in-progress
        # status) must NOT count toward testedInvariants nor decrement
        # untestedInvariants — an unresolved property is not a verified one.
        # A genuinely passed property alongside it still counts as tested.
        results = {
            "testRuns": [
                {"method": "invariant-fuzz", "property": "prop_verified",
                 "result": "pass"},
                {"method": "invariant-fuzz", "property": "prop_pending",
                 "result": "inconclusive"},
            ],
            "violations": [],
            "provenProperties": [],
        }
        (tmp_path / "results.json").write_text(json.dumps(results))
        prep = {
            "discoveredInvariants": [
                {"property": "prop_verified"},   # passed → tested
                {"property": "prop_pending"},    # inconclusive → still untested
            ]
        }
        agg = aggregate_results(tmp_path, prep)
        assert agg["testedInvariants"] == 1
        assert agg["untestedInvariants"] == 1

    def test_counts_proven(self, tmp_path):
        results = {
            "testRuns": [{"method": "formal", "property": "p", "result": "pass"}],
            "violations": [],
            "provenProperties": [{"property": "p", "tool": "certora", "scope": "global"}],
        }
        (tmp_path / "formal.json").write_text(json.dumps(results))
        agg = aggregate_results(tmp_path, {})
        assert agg["totalProven"] == 1

    def test_coverage_delta_populated(self, tmp_path):
        # 5C campaign run reports higher coverage than the 5A baseline (#1126).
        results = {
            "testRuns": [
                {"method": "invariant-fuzz", "property": "p", "result": "pass",
                 "coverage": "90%"},
            ],
            "violations": [],
            "provenProperties": [],
        }
        (tmp_path / "campaign.json").write_text(json.dumps(results))
        prep = {"existingSuiteResults": {"coverage": {"lines": 70.0}}}
        agg = aggregate_results(tmp_path, prep)
        assert agg["coverageDelta"] == {
            "before": 70.0, "after": 90.0, "delta": 20.0,
        }

    def test_coverage_delta_zero_when_identical(self, tmp_path):
        # Identical before/after coverage → explicit zero delta, not empty (#1126).
        results = {
            "testRuns": [
                {"method": "unit", "property": "p", "result": "pass",
                 "coverage": "80%"},
            ],
            "violations": [],
            "provenProperties": [],
        }
        (tmp_path / "campaign.json").write_text(json.dumps(results))
        prep = {"existingSuiteResults": {"coverage": {"overall": 80}}}
        agg = aggregate_results(tmp_path, prep)
        assert agg["coverageDelta"]["delta"] == 0.0
        assert agg["coverageDelta"]  # populated, not the old always-empty bug

    def test_coverage_delta_empty_when_no_data(self, tmp_path):
        # No coverage on either side → genuinely empty, not fabricated.
        results = {
            "testRuns": [{"method": "unit", "property": "p", "result": "pass"}],
            "violations": [],
            "provenProperties": [],
        }
        (tmp_path / "campaign.json").write_text(json.dumps(results))
        agg = aggregate_results(tmp_path, {})
        assert agg["coverageDelta"] == {}


# ── Orchestrator ─────────────────────────────────────────────────────────

class TestRunSemiAutomatedTesting:
    def test_skip_tools(self, tmp_path):
        result = run_semi_automated_testing(
            tmp_path, {}, {}, {}, {},
            output_dir=tmp_path, skip_tools=True,
        )
        assert isinstance(result.handlerScaffolds, list)
        assert isinstance(result.fuzzCampaigns, list)
        assert isinstance(result.adversarialMocks, list)
        assert isinstance(result.triagedInvariants, list)
        assert isinstance(result.aggregatedResults, dict)

    def test_to_dict(self, tmp_path):
        result = run_semi_automated_testing(
            tmp_path, {}, {}, {}, {},
            output_dir=tmp_path, skip_tools=True,
        )
        d = result.to_dict()
        assert "handlerScaffolds" in d
        assert "fuzzCampaigns" in d
        assert "adversarialMocks" in d
        assert "triagedInvariants" in d
        assert "aggregatedResults" in d

    def test_with_erc20_deps(self, tmp_path):
        fp = {"dependencies": [{"type": "ERC-20", "name": "USDC"}]}
        # topRiskContracts is sourced from attack-surface.json (#1119)
        atk = {"topRiskContracts": [{"name": "Pool", "abi": SAMPLE_ABI}]}
        invs = {"accounting": [{"id": "A1", "description": "solvency check"}]}
        result = run_semi_automated_testing(
            tmp_path, fp, {}, invs, {},
            output_dir=tmp_path, skip_tools=True,
            attack_surface=atk,
        )
        assert len(result.handlerScaffolds) == 1
        assert len(result.adversarialMocks) >= 3
        assert any(t.verdict == "test-worthy" for t in result.triagedInvariants)

    def test_full_pipeline(self, tmp_path):
        fp = {
            "compositionModel": "multi-contract",
            "dependencies": [{"type": "oracle", "name": "chainlink"}],
        }
        # topRiskContracts is sourced from attack-surface.json (#1119)
        atk = {"topRiskContracts": [{"name": "Vault", "abi": SAMPLE_ABI}]}
        test_prep = {
            "discoveredInvariants": [
                {"property": "bal >= 0", "confidence": "high", "category": "safety"},
            ],
            "existingSuiteResults": {"passed": 50, "failed": 2},
        }
        invs = {"accounting": [{"id": "A1", "description": "solvency"}]}
        tm = {"hypotheses": [{"hypothesis": "oracle manipulation"}]}

        result = run_semi_automated_testing(
            tmp_path, fp, test_prep, invs, tm,
            output_dir=tmp_path, skip_tools=True,
            attack_surface=atk,
        )

        # Handlers generated
        assert len(result.handlerScaffolds) == 1
        assert result.handlerScaffolds[0].contract == "Vault"

        # Mocks for oracle
        mock_types = [m.type for m in result.adversarialMocks]
        assert "stale-oracle" in mock_types

        # Invariants triaged from all sources
        sources = {t.source for t in result.triagedInvariants}
        assert "5A-discovered" in sources
        assert "manual" in sources
        assert "phase4" in sources

        # Aggregated results present
        assert result.aggregatedResults["existingSuitePassed"] == 50


# ── Findings wiring into fuzz campaigns ─────────────────────────────────


class TestFindingsWiring:
    def test_needsFuzz_adds_targets(self, tmp_path):
        scaffolds = [HandlerScaffold(contract="Vault")]
        findings = {
            "items": [
                {"needsFuzz": True, "location": "Router"},
                {"needsFuzz": False, "location": "Helper"},
            ]
        }
        result = configure_fuzz_campaigns(
            tmp_path, {}, scaffolds, findings=findings,
            output_dir=tmp_path, skip_tools=True,
        )
        assert len(result) == 1
        assert "Router" in result[0].targets
        assert "Helper" not in result[0].targets

    def test_no_duplicates(self, tmp_path):
        scaffolds = [HandlerScaffold(contract="Vault")]
        findings = {
            "items": [
                {"needsFuzz": True, "location": "Vault"},
            ]
        }
        result = configure_fuzz_campaigns(
            tmp_path, {}, scaffolds, findings=findings,
            output_dir=tmp_path, skip_tools=True,
        )
        assert result[0].targets.count("Vault") == 1

    def test_no_findings(self, tmp_path):
        scaffolds = [HandlerScaffold(contract="Vault")]
        result = configure_fuzz_campaigns(
            tmp_path, {}, scaffolds, findings=None,
            output_dir=tmp_path, skip_tools=True,
        )
        assert result[0].targets == ["Vault"]

    def test_orchestrator_passes_findings(self, tmp_path):
        fp = {
            "topRiskContracts": [{"name": "Vault", "abi": SAMPLE_ABI}],
        }
        findings = {
            "items": [{"needsFuzz": True, "location": "Pool"}],
        }
        result = run_semi_automated_testing(
            tmp_path, fp, {}, {}, {},
            findings=findings,
            output_dir=tmp_path, skip_tools=True,
        )
        all_targets = []
        for c in result.fuzzCampaigns:
            all_targets.extend(c.targets)
        assert "Pool" in all_targets


# ── Suspicious-sites wiring into fuzz campaigns (S4_2 → S5, #1257) ───────


class TestSuspiciousSitesWiring:
    def test_suspicious_sites_added_as_fuzz_targets(self, tmp_path):
        scaffolds = [HandlerScaffold(contract="Vault")]
        suspicious = {"sites": [
            {"file": "Router.sol", "function": "swap", "reason": "unchecked call"},
            {"function": "sweep", "reason": "no file, use function"},
            {"file": "Vault", "reason": "already a handler target"},  # dedup
        ]}
        result = configure_fuzz_campaigns(
            tmp_path, {}, scaffolds, findings=None,
            suspicious_sites=suspicious,
            output_dir=tmp_path, skip_tools=True,
        )
        assert "Router.sol" in result[0].targets       # file wins
        assert "sweep" in result[0].targets            # falls back to function
        assert result[0].targets.count("Vault") == 1   # not double-added

    def test_absent_suspicious_sites_is_noop(self, tmp_path):
        scaffolds = [HandlerScaffold(contract="Vault")]
        result = configure_fuzz_campaigns(
            tmp_path, {}, scaffolds, suspicious_sites=None,
            output_dir=tmp_path, skip_tools=True,
        )
        assert result[0].targets == ["Vault"]

    def test_orchestrator_passes_suspicious_sites(self, tmp_path):
        fp = {"topRiskContracts": [{"name": "Vault", "abi": SAMPLE_ABI}]}
        suspicious = {"sites": [{"file": "Pool.sol", "reason": "reentrancy?"}]}
        result = run_semi_automated_testing(
            tmp_path, fp, {}, {}, {},
            suspicious_sites=suspicious,
            output_dir=tmp_path, skip_tools=True,
        )
        all_targets = []
        for c in result.fuzzCampaigns:
            all_targets.extend(c.targets)
        assert "Pool.sol" in all_targets


# ── DynamicAnalysisResults model ─────────────────────────────────────────


class TestDynamicAnalysisResults:
    def test_defaults(self):
        from audit_core.models import DynamicAnalysisResults
        r = DynamicAnalysisResults()
        assert r.testRuns == []
        assert r.violations == []
        assert r.provenProperties == []
        assert r.notes == ""

    def test_to_dict(self):
        from audit_core.models import (
            DynamicAnalysisResults,
            ProvenProperty,
            SuiteRun,
            Violation,
        )
        r = DynamicAnalysisResults(
            testRuns=[SuiteRun(method="unit", tool="forge", result="pass")],
            violations=[Violation(property="x > 0", method="invariant-fuzz", severity="High")],
            provenProperties=[ProvenProperty(property="solvency", tool="halmos", scope="Vault")],
            notes="all clear",
        )
        d = r.to_dict()
        assert len(d["testRuns"]) == 1
        assert d["testRuns"][0]["method"] == "unit"
        assert len(d["violations"]) == 1
        assert d["violations"][0]["severity"] == "High"
        assert len(d["provenProperties"]) == 1
        assert d["provenProperties"][0]["tool"] == "halmos"
        assert d["notes"] == "all clear"

    def test_test_run_fields(self):
        from audit_core.models import SuiteRun
        tr = SuiteRun(
            method="formal", tool="certora", target="Vault",
            property="solvency", result="pass",
            counterexample="", duration="120s", coverage="100%",
            notes="proven",
        )
        assert tr.method == "formal"
        assert tr.tool == "certora"
        assert tr.result == "pass"

    def test_violation_fields(self):
        from audit_core.models import Violation
        v = Violation(
            property="totalSupply >= 0", method="stateful-fuzz",
            tool="echidna", counterexample="deposit(0);withdraw(1)",
            severity="Critical", findingId="F-001",
        )
        assert v.findingId == "F-001"
        assert v.severity == "Critical"

    def test_proven_property_fields(self):
        from audit_core.models import ProvenProperty
        p = ProvenProperty(property="no overflow", tool="halmos", scope="MathLib")
        assert p.scope == "MathLib"


# ── Soroban: _rs_source_files helper ─────────────────────────────────────

class TestRsSourceFiles:
    def test_empty_repo(self, tmp_path):
        assert _rs_source_files(tmp_path) == []

    def test_finds_rs_files(self, tmp_path):
        src = tmp_path / "src"
        src.mkdir()
        (src / "lib.rs").write_text("// lib")
        (src / "token.rs").write_text("// token")
        files = _rs_source_files(tmp_path)
        assert len(files) == 2

    def test_skips_target_dir(self, tmp_path):
        target = tmp_path / "target" / "debug"
        target.mkdir(parents=True)
        (target / "artifact.rs").write_text("// generated")
        (tmp_path / "lib.rs").write_text("// real")
        files = _rs_source_files(tmp_path)
        assert len(files) == 1
        assert files[0].name == "lib.rs"

    def test_skips_tests_dir(self, tmp_path):
        tests = tmp_path / "tests"
        tests.mkdir()
        (tests / "integration.rs").write_text("// test")
        (tmp_path / "src").mkdir()
        (tmp_path / "src" / "lib.rs").write_text("// src")
        files = _rs_source_files(tmp_path)
        names = [f.name for f in files]
        assert "lib.rs" in names
        assert "integration.rs" not in names


# ── Soroban: _build_rs_handler_scaffold ──────────────────────────────────

class TestBuildRsHandlerScaffold:
    def test_basic_output(self):
        src = _build_rs_handler_scaffold("my_crate", ["transfer", "approve"], [])
        assert "proptest" in src
        assert "prop_transfer" in src
        assert "prop_approve" in src

    def test_with_invariants(self):
        invs = [{"id": "supply_bounded", "description": "supply bounded"}]
        src = _build_rs_handler_scaffold("token", ["mint"], invs)
        assert "invariant_supply_bounded" in src

    def test_empty_fns(self):
        src = _build_rs_handler_scaffold("crate", [], [])
        assert "proptest" in src

    def test_crate_name_in_output(self):
        src = _build_rs_handler_scaffold("stellar_vault", ["deposit"], [])
        assert "stellar_vault" in src


# ── Soroban: run_handler_scaffolding ─────────────────────────────────────

class TestRunHandlerScaffoldingSoroban:
    def test_soroban_dispatch_generates_rs(self, tmp_path):
        src = tmp_path / "src"
        src.mkdir()
        (src / "lib.rs").write_text("pub fn transfer(amount: i64) {}\n")
        fp = {"framework": "soroban"}
        invs = {"items": []}
        scaffolds = run_handler_scaffolding(tmp_path, fp, invs, output_dir=tmp_path)
        assert len(scaffolds) >= 1
        for s in scaffolds:
            assert s.scaffoldPath.endswith(".rs")

    def test_soroban_resolved_from_environment(self, tmp_path):
        # framework lives on environment.json, not the fingerprint (#1112)
        src = tmp_path / "src"
        src.mkdir()
        (src / "lib.rs").write_text("pub fn transfer(amount: i64) {}\n")
        scaffolds = run_handler_scaffolding(
            tmp_path, {}, {"items": []}, output_dir=tmp_path,
            environment={"framework": "soroban"},
        )
        assert len(scaffolds) >= 1
        for s in scaffolds:
            assert s.scaffoldPath.endswith(".rs")

    def test_soroban_no_rs_files_empty_result(self, tmp_path):
        fp = {"framework": "soroban"}
        invs = {"items": []}
        scaffolds = run_handler_scaffolding(tmp_path, fp, invs, output_dir=tmp_path)
        assert scaffolds == []

    def test_soroban_file_content_has_proptest(self, tmp_path):
        src = tmp_path / "src"
        src.mkdir()
        (src / "token.rs").write_text("pub fn mint(to: i64) {}\n")
        fp = {"framework": "soroban"}
        invs = {"items": []}
        run_handler_scaffolding(tmp_path, fp, invs, output_dir=tmp_path)
        rs_files = list(tmp_path.rglob("*.rs"))
        assert len(rs_files) >= 1
        assert any("proptest" in f.read_text() for f in rs_files)


# ── Soroban: configure_fuzz_campaigns ────────────────────────────────────

class TestConfigureFuzzCampaignsSoroban:
    def test_proptest_campaign_always_present(self, tmp_path):
        fp = {"framework": "soroban"}
        with patch(
            "audit_core.phases.p5_dynamic_analysis.semi_automated_testing.which",
            return_value=None,
        ):
            campaigns = configure_fuzz_campaigns(tmp_path, fp, [], output_dir=tmp_path)
        names = [c.tool for c in campaigns]
        assert "proptest" in names

    def test_cargo_fuzz_added_when_available(self, tmp_path):
        fp = {"framework": "soroban"}
        with patch(
            "audit_core.phases.p5_dynamic_analysis.semi_automated_testing.which",
            side_effect=lambda x: "/usr/bin/cargo-fuzz" if x == "cargo-fuzz" else None,
        ):
            campaigns = configure_fuzz_campaigns(tmp_path, fp, [], output_dir=tmp_path)
        names = [c.tool for c in campaigns]
        assert "cargo-fuzz" in names
        assert "proptest" in names

    def test_no_echidna_for_soroban(self, tmp_path):
        fp = {"framework": "soroban"}
        with patch(
            "audit_core.phases.p5_dynamic_analysis.semi_automated_testing.which",
            return_value="/usr/bin/echidna",
        ):
            campaigns = configure_fuzz_campaigns(tmp_path, fp, [], output_dir=tmp_path)
        names = [c.tool for c in campaigns]
        assert "echidna" not in names


# ── Soroban: _detect_soroban_relevant_mocks ───────────────────────────────

class TestDetectSorobanRelevantMocks:
    def test_always_includes_sep41_token(self):
        mocks = _detect_soroban_relevant_mocks({})
        assert "mock-sep41-token" in mocks

    def test_oracle_added_for_price_signals(self):
        fp = {"category": "oracle"}
        mocks = _detect_soroban_relevant_mocks(fp)
        assert "mock-soroban-oracle" in mocks

    def test_oracle_added_for_oracle_keyword(self):
        fp = {"ercsDetected": ["oracle"]}
        mocks = _detect_soroban_relevant_mocks(fp)
        assert "mock-soroban-oracle" in mocks

    def test_no_oracle_without_signals(self):
        fp = {"category": "token"}
        mocks = _detect_soroban_relevant_mocks(fp)
        assert "mock-soroban-oracle" not in mocks

    def test_returns_list(self):
        assert isinstance(_detect_soroban_relevant_mocks({}), list)


# ── Soroban: generate_adversarial_mocks ───────────────────────────────────

class TestGenerateAdversarialMocksSoroban:
    def test_generates_rs_mock_file(self, tmp_path):
        fp = {"framework": "soroban"}
        mocks = generate_adversarial_mocks(tmp_path, fp, output_dir=tmp_path)
        assert len(mocks) >= 1
        for m in mocks:
            assert m.mockPath.endswith(".rs")

    def test_sep41_token_mock_content(self, tmp_path):
        fp = {"framework": "soroban"}
        generate_adversarial_mocks(tmp_path, fp, output_dir=tmp_path)
        rs_files = list((tmp_path / "mocks").rglob("*.rs"))
        assert len(rs_files) >= 1
        content = rs_files[0].read_text()
        assert "transfer" in content or "balance" in content

    def test_soroban_mocks_have_no_unrendered_braces(self, tmp_path):
        # .format-escaped braces must be collapsed; the single-brace Rust import
        # (use soroban_sdk::{...}) must survive — which is why replace() is used
        # rather than .format(). (#1115)
        fp = {"framework": "soroban"}
        generate_adversarial_mocks(tmp_path, fp, output_dir=tmp_path)
        rs_files = list((tmp_path / "mocks").rglob("*.rs"))
        assert rs_files
        for f in rs_files:
            text = f.read_text()
            assert "{{" not in text and "}}" not in text
            assert "use soroban_sdk::{" in text  # single-brace import preserved

    def test_soroban_resolved_from_environment(self, tmp_path):
        # framework lives on environment.json, not the fingerprint — resolving
        # it there (no fingerprint) must still pick the Soroban .rs path. (#1112)
        mocks = generate_adversarial_mocks(
            tmp_path, {}, output_dir=tmp_path,
            environment={"framework": "soroban"},
        )
        assert len(mocks) >= 1
        for m in mocks:
            assert m.mockPath.endswith(".rs")

    def test_oracle_mock_generated_with_signals(self, tmp_path):
        fp = {"framework": "soroban", "category": "oracle"}
        mocks = generate_adversarial_mocks(tmp_path, fp, output_dir=tmp_path)
        types = [m.type for m in mocks]
        assert "mock-soroban-oracle" in types

    def test_evm_path_still_works(self, tmp_path):
        fp = {"ercsDetected": ["ERC-20"]}
        mocks = generate_adversarial_mocks(tmp_path, fp, output_dir=tmp_path)
        for m in mocks:
            assert m.mockPath.endswith(".sol")

    def test_no_output_dir_returns_filename_only(self):
        fp = {"framework": "soroban"}
        mocks = generate_adversarial_mocks(Path("/nonexistent"), fp)
        assert len(mocks) >= 1
        for m in mocks:
            assert ".rs" in m.mockPath or "/" not in m.mockPath

    def test_status_generated(self, tmp_path):
        fp = {"framework": "soroban"}
        mocks = generate_adversarial_mocks(tmp_path, fp, output_dir=tmp_path)
        for m in mocks:
            assert m.status == "generated"


# ── Soroban: run_semi_automated_testing orchestrator ─────────────────────

class TestRunSemiAutomatedTestingSoroban:
    def test_soroban_fingerprint_flows_through(self, tmp_path):
        src = tmp_path / "src"
        src.mkdir()
        (src / "lib.rs").write_text("pub fn transfer(n: i64) {}\n")
        fp = {"framework": "soroban"}
        with patch(
            "audit_core.phases.p5_dynamic_analysis.semi_automated_testing.which",
            return_value=None,
        ):
            ws = run_semi_automated_testing(
                tmp_path, fp, {}, {}, {}, output_dir=tmp_path
            )
        # Handler scaffolds generated for .rs sources
        assert len(ws.handlerScaffolds) >= 1
        # Proptest fuzz campaign always present for Soroban
        tools = [c.tool for c in ws.fuzzCampaigns]
        assert "proptest" in tools
        # Adversarial mocks are .rs
        for m in ws.adversarialMocks:
            assert m.mockPath.endswith(".rs")

    def test_soroban_workspace_serializable(self, tmp_path):
        fp = {"framework": "soroban"}
        with patch(
            "audit_core.phases.p5_dynamic_analysis.semi_automated_testing.which",
            return_value=None,
        ):
            ws = run_semi_automated_testing(
                tmp_path, fp, {}, {}, {}, output_dir=tmp_path
            )
        d = ws.to_dict()
        assert "handlerScaffolds" in d
        assert "fuzzCampaigns" in d
        assert "adversarialMocks" in d


# ── Issue #1810 regression tests (3 Medium, 8 Low) ───────────────────────


class TestIssue1810Regressions:
    # -- Medium 1: medusa config must not mutate the module global ----------
    @patch("audit_core.phases.p5_dynamic_analysis.semi_automated_testing.which")
    def test_medusa_config_does_not_mutate_module_default(self, mock_which, tmp_path):
        # A shallow {**_DEFAULT_MEDUSA_CONFIG} shares the nested "fuzzing" dict,
        # so writing seqLen/testLimit would pollute the module default across
        # audits in the long-running MCP server. (#1810)
        mock_which.side_effect = lambda n: n == "medusa"
        atk = {"asyncBoundaries": [{"pattern": "queue"}]}  # → seqLen 200 / 100k
        result = configure_fuzz_campaigns(
            tmp_path, {}, [HandlerScaffold(contract="V")],
            output_dir=tmp_path, attack_surface=atk,
        )
        medusa = next(c for c in result if c.tool == "medusa")
        assert medusa.config["fuzzing"]["callSequenceLength"] == 200  # this run
        # the shared module default must be untouched (deepcopy, not shallow)
        assert _DEFAULT_MEDUSA_CONFIG["fuzzing"]["callSequenceLength"] == 100
        assert _DEFAULT_MEDUSA_CONFIG["fuzzing"]["testLimit"] == 50000

    # -- Medium 2: _rs_source_files filters on the repo-relative path -------
    def test_rs_source_files_filter_is_repo_relative(self, tmp_path):
        # The repo itself lives under a "tests" ancestor; a real source .rs
        # inside it must still be found. Filtering the absolute path would skip
        # every .rs file. (#1810)
        repo = tmp_path / "tests" / "myproject"
        (repo / "src").mkdir(parents=True)
        (repo / "src" / "lib.rs").write_text("pub fn f() {}")
        (repo / "tests").mkdir()
        (repo / "tests" / "it.rs").write_text("pub fn t() {}")  # still skipped
        files = _rs_source_files(repo)
        assert [f.name for f in files] == ["lib.rs"]

    # -- Medium 3: a null description must not crash the phase (None[:30]) --
    def test_null_description_does_not_crash(self):
        invs = [{"id": None, "description": None}]
        # All three invariant-seed sites must degrade gracefully, not raise.
        assert isinstance(generate_handler_scaffold("V", [], invs), str)
        assert isinstance(generate_invariant_harness("V", invs), str)
        assert isinstance(_build_rs_handler_scaffold("c", ["f"], invs), str)

    # -- Low 4: newlines collapsed so // comments stay single-line ----------
    def test_one_line_collapses_newlines(self):
        assert _one_line("a\nb\r\nc") == "a b c"
        assert _one_line(None) == "None"

    def test_multiline_description_stays_on_one_comment_line(self):
        invs = [{"id": "X", "description": "ok\nmalicious();"}]
        code = generate_invariant_harness("V", invs)
        assert "ok malicious();" in code  # collapsed onto one comment line
        for line in code.splitlines():
            if "malicious();" in line:
                assert line.lstrip().startswith("//")  # never bare code

    # -- Low 5: duplicate invariant ids uniquified per contract ------------
    def test_duplicate_invariant_ids_uniquified_in_harness(self):
        invs = [{"id": "DUP", "description": "a"}, {"id": "DUP", "description": "b"}]
        code = generate_invariant_harness("V", invs)
        assert "invariant_DUP(" in code
        assert "invariant_DUP_2(" in code

    def test_duplicate_invariant_ids_uniquified_in_handler(self):
        invs = [{"id": "DUP"}, {"id": "DUP"}]
        code = generate_handler_scaffold("V", [], invs)
        assert "invariant_DUP(" in code
        assert "invariant_DUP_2(" in code

    # -- Low 6: generated invariant must not pass vacuously ----------------
    def test_harness_invariant_has_failing_placeholder(self):
        code = generate_invariant_harness("V", [{"id": "X", "description": "d"}])
        body = code.split("invariant_X()")[1]
        assert "revert(" in body  # fails until implemented, not a silent pass

    # -- Low 7: raw line counts are not read as percentages ----------------
    def test_baseline_coverage_rejects_raw_line_count(self):
        assert _baseline_coverage_pct({"lines": 1523}) is None
        assert _baseline_coverage_pct({"lines": 80.0}) == 80.0
        assert _baseline_coverage_pct({"coveragePercent": 95}) == 95

    # -- Low 8: a narrow harness must not imply a coverage regression ------
    def test_coverage_delta_no_spurious_regression(self):
        existing = {"coverage": {"lines": 70.0}}
        delta = _compute_coverage_delta(existing, [30.0])
        assert delta["before"] == 70.0
        assert delta["after"] >= 70.0
        assert delta["delta"] >= 0.0

    # -- Low 9: own config files are not re-counted as results -------------
    def test_own_config_files_not_counted_as_results(self, tmp_path):
        from audit_core.models import SuiteRun
        cfg = tmp_path / "medusa.json"
        cfg.write_text("{}")
        with patch(
            "audit_core.phases.p5_dynamic_analysis.manual_dynamic_analysis"
            ".scan_result_files",
            return_value=[(cfg, "medusa")],
        ), patch(
            "audit_core.phases.p5_dynamic_analysis.manual_dynamic_analysis"
            ".collect_results_from_file",
            return_value=([SuiteRun(method="m", property="x")], [], []),
        ):
            agg = aggregate_results(tmp_path, {})
        assert agg["totalCampaigns"] == 0  # medusa.json config skipped

    # -- Low 10: dead fn_names removed (functional guard) ------------------
    def test_handler_scaffold_still_lists_functions(self):
        code = generate_handler_scaffold("Vault", SAMPLE_ABI, [])
        assert "handler_deposit" in code and "handler_withdraw" in code

    # -- Low 11: same-named contracts get distinct scaffold files ---------
    def test_same_named_contracts_get_distinct_files(self, tmp_path):
        # Two contracts sharing a name must not collide on Handler_Vault.t.sol
        # (which would overwrite the first on disk). (#1810)
        #
        # Driven off two ABI-carrying entries: a name that resolves to no source
        # and no ABI has no drivable surface at all, and since #3717 that is
        # recorded as a skipped scaffold with a reason rather than written out
        # as a handler file with an empty action space.
        atk = {"attackSurface": [
            {"target": "Vault", "abi": SAMPLE_ABI},
            {"target": "Vault", "abi": SAMPLE_ABI},
        ]}
        result = run_handler_scaffolding(
            tmp_path, {}, {}, output_dir=tmp_path, skip_tools=True,
            attack_surface=atk,
        )
        names = [Path(s.scaffoldPath).name for s in result]
        assert len(names) == 2
        assert len(set(names)) == 2  # distinct filenames, no collision
        assert len(list((tmp_path / "handlers").glob("*.t.sol"))) == 2  # no overwrite


# ── Phase 5 review: 5B workspace regressions ─────────────────────────────


class TestPlaceholderCampaignIsHonest2284:
    def test_no_tool_on_path_says_so(self, tmp_path, monkeypatch):
        monkeypatch.setattr(sat, "which", lambda _n: False)
        result = sat.configure_fuzz_campaigns(
            tmp_path, {}, [HandlerScaffold(contract="Vault")], output_dir=tmp_path)
        assert result[0].status == "not-configured"
        assert "PATH" in result[0].skippedReason


class TestTupleParamsAreDeclared2286:
    def test_struct_is_declared_from_abi_components(self):
        # `_sol_param` rewrote a tuple to the bare struct name and dropped the
        # contract qualifier, but the handler imports only forge-std, so the name
        # was undeclared: `DeclarationError: Identifier not found or not unique`.
        # (#2286)
        abi = [{
            "type": "function", "name": "submit", "stateMutability": "nonpayable",
            "inputs": [{
                "name": "order", "type": "tuple",
                "internalType": "struct Book.Order",
                "components": [
                    {"name": "maker", "type": "address"},
                    {"name": "price", "type": "uint256"},
                ],
            }],
        }]
        code = sat.generate_handler_scaffold("Vault", abi, [])
        assert "struct Order {" in code
        assert "address maker;" in code
        assert "uint256 price;" in code
        # The declared struct is what the handler's parameter is typed as. The
        # signature also carries the actor seed the driving action needs, so
        # this pins the type rather than the whole parameter list. (#3717)
        assert "function handler_submit(uint256 actorSeed, Order calldata order)" in code

    def test_nested_tuple_declares_both_structs(self):
        abi = [{
            "type": "function", "name": "go", "stateMutability": "nonpayable",
            "inputs": [{
                "name": "req", "type": "tuple",
                "internalType": "struct A.Outer",
                "components": [{
                    "name": "inner", "type": "tuple",
                    "internalType": "struct A.Inner",
                    "components": [{"name": "x", "type": "uint256"}],
                }],
            }],
        }]
        code = sat.generate_handler_scaffold("V", abi, [])
        assert "struct Outer {" in code and "struct Inner {" in code
        assert "Inner inner;" in code

    def test_no_tuples_emits_no_struct_block(self):
        abi = [{"type": "function", "name": "f", "stateMutability": "nonpayable",
                "inputs": [{"name": "x", "type": "uint256"}]}]
        assert "struct " not in sat.generate_handler_scaffold("V", abi, [])


class TestMockSelectionReadsValueFlow2287:
    def test_native_eth_triggers_the_reverting_recipient_mock(self):
        # `tokenSurface` is a field of ValueFlow, not Fingerprint, and value-flow
        # was never passed in — so the erc20s/feeOnTransfer/nativeEth branch was
        # dead and the push-payment DoS mock was never generated for any target.
        # (#2287)
        assert "reverting-recipient" not in sat._detect_relevant_mocks({})
        relevant = sat._detect_relevant_mocks(
            {}, {"tokenSurface": {"nativeEth": True}})
        assert "reverting-recipient" in relevant

    def test_fee_on_transfer_surface_triggers_token_mocks(self):
        relevant = sat._detect_relevant_mocks(
            {}, {"tokenSurface": {"feeOnTransfer": True}})
        assert "fee-on-transfer" in relevant and "rebasing" in relevant

    def test_legacy_embedded_surface_still_works(self):
        relevant = sat._detect_relevant_mocks({"tokenSurface": {"nativeEth": True}})
        assert "reverting-recipient" in relevant


class TestCoverageGuardOnRunSide2288:
    def test_a_line_count_does_not_become_a_percentage(self):
        # The #1810 percentage guard was applied only to the baseline side, so a
        # run's `"coverage": "1523 lines"` became `after: 1523.0` and the report
        # claimed the campaign added 1438 percentage points. (#2288)
        assert sat._is_percentage("1523 lines", 1523.0) is False
        assert sat._is_percentage("85%", 85.0) is True

    def test_a_count_coverage_run_never_reaches_the_delta(self, tmp_path):
        import json as _json

        out = tmp_path / "out"
        out.mkdir()
        # A generic pre-formatted result file whose run carries a raw line count.
        (out / "campaign-results.json").write_text(_json.dumps({"testRuns": [
            {"property": "inv_x", "result": "pass", "coverage": "1523 lines"},
        ]}))
        agg = sat.aggregate_results(
            out, {"existingSuiteResults": {"coverage": {"line": 85.0}}})
        delta = agg["coverageDelta"]
        assert delta["before"] == 85.0
        # 1523 must not become the `after` percentage.
        assert delta.get("after") in (None, 85.0)
        assert delta.get("delta") in (None, 0.0)


class TestMocksAreUsable:
    def _mock(self, kind):
        return sat._render_mock(sat._MOCK_TEMPLATES[kind])

    def test_rebasing_token_can_be_funded(self):
        # No constructor, no mint: totalShares/totalPooledEther stayed 0 forever,
        # so `transfer` divided by zero (Panic 0x12) on first use and after a
        # `rebase()` moved 0 shares while returning true. (#2285)
        code = self._mock("rebasing")
        assert "constructor(uint256 _supply)" in code
        assert "function mint(address to, uint256 amount) public" in code
        assert 'require(totalPooledEther > 0, "RebasingToken: not funded' in code
        assert "pool cannot rebase to zero" in code

    def test_stale_oracle_does_not_underflow(self):
        # `block.timestamp - _staleness` reverts with Panic(0x11) whenever the
        # staleness exceeds the current timestamp — and Foundry's default
        # block_timestamp is 1, so `stalePrice(2000e8, 2 hours)` reverted at the
        # mock instead of exercising the protocol's staleness check. (#2289)
        code = self._mock("stale-oracle")
        assert "_staleness >= block.timestamp" in code
        assert "block.timestamp - _staleness" in code  # still used when safe

    def test_sep41_mock_credits_a_balance(self):
        # `initialize` only wrote TotalSupply, so `balance()` was 0 for every
        # address and `transfer`'s assert panicked for any non-zero amount —
        # the fee-on-transfer path the mock exists to exercise was unreachable.
        # (#2328)
        code = sat._render_mock(sat._SOROBAN_MOCK_TEMPLATES["mock-sep41-token"])
        assert "pub fn initialize(env: Env, admin: Address, initial_supply: i128)" in code
        assert "DataKey::Balance(admin)" in code
        assert "pub fn mint(env: Env, to: Address, amount: i128)" in code


class TestUnintegratedToolsAreNotFaked2329:
    def test_fuzz_utils_help_is_not_run_as_generation(self, tmp_path, monkeypatch):
        # The block logged "running fuzz-utils for additional harness
        # generation" but executed `fuzz-utils --help` and saved the help screen
        # to raw/; slither-prop only logged. No additional harness was ever
        # produced while both appeared wired. (#2329)
        monkeypatch.setattr(sat, "which", lambda n: n in ("fuzz-utils", "slither-prop"))
        sat.run_handler_scaffolding(
            tmp_path, {}, {}, output_dir=tmp_path, skip_tools=False)
        assert not (tmp_path / "raw" / "fuzz-utils-check.txt").exists()
        # the module no longer shells out at all in this path
        assert not hasattr(sat, "run")


# ── 5B.1: the generated handlers must actually DRIVE the target (#3717) ──


_VAULT_SRC = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IERC20 {
    function balanceOf(address a) external view returns (uint256);
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address f, address t, uint256 a) external returns (bool);
}

contract StakingVault {
    IERC20 public immutable tcgv;
    uint256 public totalShares;
    mapping(address => uint256) public shares;
    address public owner;

    struct Position { uint256 amount; uint64 since; }

    constructor(IERC20 _tcgv) { tcgv = _tcgv; owner = msg.sender; }

    function totalAssets() public view returns (uint256) {
        return tcgv.balanceOf(address(this));
    }
    function deposit(uint256 assets, address receiver) external returns (uint256) {
        tcgv.transferFrom(msg.sender, address(this), assets);
        shares[receiver] += assets;
        totalShares += assets;
        return assets;
    }
    function withdraw(uint256 assets) external { tcgv.transfer(msg.sender, assets); }
    function setOwner(address o) external { require(msg.sender == owner); owner = o; }
    function openPosition(Position calldata p) external { }
    function previewDeposit(uint256 a) external view returns (uint256) { return a; }
}
"""


def _vault_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "contracts").mkdir(parents=True)
    (repo / "contracts" / "StakingVault.sol").write_text(_VAULT_SRC)
    return repo


class TestHandlersDriveTheTarget3717:
    """5B.1 emitted 10 scaffolds with 0 wired actions between them.

    The action space was empty on every source-only audit: the producer built it
    from ``abiFingerprints`` (recovered *on-chain* ABIs) and an attack-surface
    entry carries none, so ``handlerScaffolds[].functions`` was ``[]`` — and even
    with an ABI the handler body was a ``// TODO`` comment, so it called nothing.
    A campaign over an empty action space reports 0 violations, which reads as
    evidence of correctness.
    """

    def test_source_only_target_gets_a_wired_action_space(self, tmp_path):
        repo = _vault_repo(tmp_path)
        atk = {"attackSurface": [{"target": "contracts/StakingVault.sol"}]}
        result = sat.run_handler_scaffolding(
            repo, {}, {}, output_dir=tmp_path, skip_tools=True, attack_surface=atk)
        assert len(result) == 1
        scaffold = result[0]
        # The contract, not the path it was found at.
        assert scaffold.contract == "StakingVault"
        assert scaffold.actions, "the handler wired no action at all"
        assert "handler_deposit" in scaffold.actions
        assert "handler_previewDeposit" not in scaffold.actions  # view: cannot break one

    def test_each_action_actually_calls_the_target(self, tmp_path):
        repo = _vault_repo(tmp_path)
        atk = {"attackSurface": [{"target": "contracts/StakingVault.sol"}]}
        sat.run_handler_scaffolding(
            repo, {}, {}, output_dir=tmp_path, skip_tools=True, attack_surface=atk)
        code = (tmp_path / "handlers" / "Handler_StakingVault.t.sol").read_text()
        assert "try target.deposit(" in code
        assert "vm.prank(actor)" in code
        # …and it is a real call, not a commented-out one.
        for line in code.splitlines():
            if "try target.deposit(" in line:
                assert not line.lstrip().startswith("//")

    def test_erc20_donation_is_wired_by_construction(self, tmp_path):
        # Two of the three real findings on the reported run needed an
        # unsolicited transfer into the vault, and no action in the hand-built
        # handler was "donate": 12,288 calls found nothing. A target that holds
        # an ERC-20 gets the move whether or not its ABI has one.
        repo = _vault_repo(tmp_path)
        atk = {"attackSurface": [{"target": "contracts/StakingVault.sol"}]}
        result = sat.run_handler_scaffolding(
            repo, {}, {}, output_dir=tmp_path, skip_tools=True, attack_surface=atk)
        assert "donateAsset" in result[0].adversarialMoves
        code = (tmp_path / "handlers" / "Handler_StakingVault.t.sol").read_text()
        assert "asset.transfer(address(target), amount)" in code

    def test_an_absent_move_is_named_with_its_reason(self, tmp_path):
        repo = _vault_repo(tmp_path)
        atk = {"attackSurface": [{"target": "contracts/StakingVault.sol"}]}
        result = sat.run_handler_scaffolding(
            repo, {}, {}, output_dir=tmp_path, skip_tools=True, attack_surface=atk)
        absent = {a["move"]: a["reason"] for a in result[0].absentAdversarialMoves}
        # No receive()/payable fallback on this target, so the ETH send is not a
        # reachable move — and that is stated, not left blank.
        assert "native-eth-donation" in absent
        assert "receive()" in absent["native-eth-donation"]

    def test_untypeable_entrypoint_is_reported_not_emitted(self, tmp_path):
        # A struct parameter cannot be declared in a standalone handler. Ship a
        # named absence, never code that does not compile.
        repo = _vault_repo(tmp_path)
        atk = {"attackSurface": [{"target": "contracts/StakingVault.sol"}]}
        result = sat.run_handler_scaffolding(
            repo, {}, {}, output_dir=tmp_path, skip_tools=True, attack_surface=atk)
        blocked = {u["signature"] for u in result[0].unreachableEntrypoints}
        assert any(s.startswith("openPosition(") for s in blocked)
        assert "handler_openPosition" not in result[0].actions
        code = (tmp_path / "handlers" / "Handler_StakingVault.t.sol").read_text()
        assert "openPosition" not in code

    def test_amount_parameters_are_capped_to_what_the_actor_holds(self, tmp_path):
        # An unbounded amount reverts on the first transferFrom; one run logged a
        # 92% revert rate, which is a campaign that explored almost nothing.
        repo = _vault_repo(tmp_path)
        atk = {"attackSurface": [{"target": "contracts/StakingVault.sol"}]}
        sat.run_handler_scaffolding(
            repo, {}, {}, output_dir=tmp_path, skip_tools=True, attack_surface=atk)
        code = (tmp_path / "handlers" / "Handler_StakingVault.t.sol").read_text()
        assert "assets = _capAmount(actor, assets);" in code
        assert "function revertRateBps()" in code


class TestNonContractTargetsAreRejected3717:
    """Three of the ten scaffolds pointed at things that are not contracts."""

    def test_build_output_path_is_not_a_contract(self, tmp_path):
        repo = _vault_repo(tmp_path)
        (repo / "artifacts" / "contracts" / "StakingVault.sol").mkdir(parents=True)
        atk = {"attackSurface": [
            {"target": "artifacts/contracts/StakingVault.sol"}]}
        result = sat.run_handler_scaffolding(
            repo, {}, {}, output_dir=tmp_path, skip_tools=True, attack_surface=atk)
        assert result[0].status == "skipped"
        assert "artifacts/" in result[0].skippedReason
        assert not list((tmp_path / "handlers").glob("*.t.sol")) \
            if (tmp_path / "handlers").is_dir() else True

    def test_a_label_that_is_not_a_contract_is_rejected(self, tmp_path):
        repo = _vault_repo(tmp_path)
        atk = {"attackSurface": [{"target": "trust-boundaries"}]}
        result = sat.run_handler_scaffolding(
            repo, {}, {}, output_dir=tmp_path, skip_tools=True, attack_surface=atk)
        assert result[0].status == "skipped"
        assert "trust-boundaries" in result[0].skippedReason

    def test_no_drivable_surface_is_an_honest_empty_not_a_fabrication(self, tmp_path):
        # Must-not-regress: a target with nothing to drive still produces a
        # result, and it carries the reason instead of an invented action list.
        repo = _vault_repo(tmp_path)
        atk = {"attackSurface": [{"target": "Nowhere"}]}
        result = sat.run_handler_scaffolding(
            repo, {}, {}, output_dir=tmp_path, skip_tools=True, attack_surface=atk)
        assert len(result) == 1
        assert result[0].actions == []
        assert result[0].functions == []
        assert result[0].scaffoldPath == ""
        assert result[0].skippedReason


class TestActionCoverageIsReported3717:
    def test_an_empty_action_space_marks_the_artefact_undecided(self):
        from audit_core.models import SuiteWorkspace

        ws = SuiteWorkspace(handlerScaffolds=[
            HandlerScaffold(contract="A", status="skipped", skippedReason="no source"),
        ])
        ws.actionCoverage = sat._action_coverage(ws.handlerScaffolds)
        assert ws.actionCoverage["actionsWired"] == 0
        assert ws.actionCoverage["actionSpaceEmpty"] is True
        sat.mark_action_space_undecided(ws)
        assert ws.decided is False
        assert "drives nothing" in ws.undecidedReason

    def test_a_wired_action_space_is_counted_and_still_decided(self):
        from audit_core.models import SuiteWorkspace

        ws = SuiteWorkspace(handlerScaffolds=[
            HandlerScaffold(contract="A", functions=["f(uint256)"],
                            actions=["handler_f", "donateAsset"],
                            adversarialMoves=["donateAsset"]),
        ])
        ws.actionCoverage = sat._action_coverage(ws.handlerScaffolds)
        assert ws.actionCoverage["actionsWired"] == 2
        assert "actionSpaceEmpty" not in ws.actionCoverage
        sat.mark_action_space_undecided(ws)
        assert ws.decided is True

    def test_both_undecided_reasons_are_kept(self):
        from audit_core.models import SuiteWorkspace

        ws = SuiteWorkspace(decided=False, undecidedReason="the harnesses assert nothing")
        ws.actionCoverage = sat._action_coverage(
            [HandlerScaffold(contract="A", status="skipped")])
        sat.mark_action_space_undecided(ws)
        assert "assert nothing" in ws.undecidedReason
        assert "drives nothing" in ws.undecidedReason


class TestReservedParameterNamesDoNotCollide3717:
    def test_a_parameter_named_target_is_renamed_consistently(self):
        # The handler declares `target`/`actors`/`asset` itself; an ABI
        # parameter of that name shadowed them. The guard has to rename the
        # DECLARATION and the use together or the file does not compile.
        abi = [{"type": "function", "name": "poke", "stateMutability": "nonpayable",
                "inputs": [{"name": "target", "type": "uint256"},
                           {"name": "actors", "type": "address"}]}]
        code = sat.generate_handler_scaffold("V", abi, [])
        assert "uint256 target_p0" in code
        assert "target_p0 = target_p0 % 1e24;" in code
        assert "_actor(uint256(uint160(actors_p1)))" in code
        assert " uint256 target," not in code

    def test_overloads_get_distinct_action_names(self):
        abi = [
            {"type": "function", "name": "deposit", "stateMutability": "nonpayable",
             "inputs": [{"name": "a", "type": "uint256"}]},
            {"type": "function", "name": "deposit", "stateMutability": "nonpayable",
             "inputs": [{"name": "a", "type": "uint256"}, {"name": "b", "type": "address"}]},
        ]
        build = sat.build_handler_scaffold("V", abi, [])
        assert build.actions == ["handler_deposit", "handler_deposit_2"]
        # Both still call the real overloaded name; Solidity resolves by type.
        assert build.code.count("try target.deposit(") == 2


class TestNoHarnessForANonContract3717:
    def test_a_skipped_scaffold_gets_no_invariant_harness(self, tmp_path):
        # 5B.1b counted files, so a scaffold for `trust-boundaries` produced an
        # InvariantTest_trust_boundaries.t.sol that can never instantiate
        # anything and inflated `invariantHarnesses`.
        invs = {"accounting": [{"id": "INV-1", "description": "supply is conserved"}]}
        scaffolds = [
            HandlerScaffold(contract="Vault", functions=["deposit(uint256)"],
                            actions=["handler_deposit"]),
            HandlerScaffold(contract="trust-boundaries", status="skipped",
                            skippedReason="not a contract"),
        ]
        paths = sat.run_invariant_harness_generation(
            tmp_path, {}, invs, scaffolds, output_dir=tmp_path)
        assert len(paths) == 1
        assert "Vault" in paths[0]
        assert not list((tmp_path / "invariant-harnesses").glob("*trust*"))


class TestAdversarialMoveDetection3717:
    """Which non-ABI move applies is decided on evidence, not on a name."""

    def test_a_native_send_is_not_an_erc20_holding(self):
        # `payable(to).transfer(amount)` / `msg.sender.transfer(amount)` are the
        # NATIVE send. Matching a bare `.transfer(` wired a donation move onto
        # every contract that pays out ETH.
        src = ("contract A { function f(address payable to) external {"
               " payable(to).transfer(1 ether); msg.sender.transfer(2); } }")
        assert sat._target_shape(src)["holds_erc20"] is False

    def test_a_token_the_contract_holds_is_an_erc20_holding(self):
        for body in (
            "token.transferFrom(msg.sender, address(this), 1);",
            "IERC20(t).safeTransfer(to, 1);",
            "tok.transfer(to, amt);",
        ):
            src = f"contract A {{ function f() external {{ {body} }} }}"
            assert sat._target_shape(src)["holds_erc20"] is True, body

    def test_declaring_transfer_does_not_make_a_token_a_token_holder(self):
        src = ("contract A { mapping(address=>uint) public balanceOf;"
               " function transfer(address to, uint a) external returns (bool)"
               " { balanceOf[to] += a; return true; } }")
        assert sat._target_shape(src)["holds_erc20"] is False

    def test_eth_is_accepted_only_with_a_receive_or_payable_fallback(self):
        assert sat._target_shape(
            "contract A { receive() external payable {} }")["accepts_eth"] is True
        assert sat._target_shape(
            "contract A { fallback() external payable {} }")["accepts_eth"] is True
        assert sat._target_shape(
            "contract A { function f() external {} }")["accepts_eth"] is False

    def test_a_payable_entrypoint_is_driven_with_value(self):
        # Called with no `{value: …}` no ETH ever enters the target and every
        # native-balance property holds trivially. (#2302, #3717)
        abi = [{"type": "function", "name": "contribute", "stateMutability": "payable",
                "inputs": [{"name": "amount", "type": "uint256"}]}]
        code = sat.generate_handler_scaffold("Sale", abi, [])
        assert "function contribute(uint256) external payable;" in code
        assert "msgValue = msgValue % (actor.balance + 1);" in code
        assert "try target.contribute{value: msgValue}(amount)" in code

    def test_eth_donation_is_wired_when_the_target_accepts_eth(self):
        build = sat.build_handler_scaffold("Treasury", [], [], accepts_eth=True)
        assert "donateEth" in build.actions
        assert 'address(target).call{value: amount}("")' in build.code
        assert "native-eth-donation" not in {
            a["move"] for a in build.absentMoves}
