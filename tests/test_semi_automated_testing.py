"""Tests for Phase 5B — Semi-Automated Testing."""

from __future__ import annotations

import json
import subprocess
from unittest.mock import patch

from audit_core.models import HandlerScaffold
from audit_core.phases.p5_dynamic_analysis.semi_automated_testing import (
    _assign_testing_lane,
    _collect_invariants_for_contract,
    _detect_relevant_mocks,
    _extract_functions_from_abi,
    _infer_campaign_config,
    _safe_ident,
    aggregate_results,
    configure_fuzz_campaigns,
    generate_adversarial_mocks,
    generate_handler_scaffold,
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
        fp = {
            "topRiskContracts": [
                {"name": "Vault", "abi": SAMPLE_ABI},
            ],
        }
        result = run_handler_scaffolding(
            tmp_path, fp, {}, output_dir=tmp_path, skip_tools=True,
        )
        assert len(result) == 1
        assert result[0].contract == "Vault"
        assert (tmp_path / "handlers").is_dir()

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
        fp = {"asyncBoundaries": [{"pattern": "queue"}]}
        cfg = _infer_campaign_config(fp)
        assert cfg["seqLen"] == 200
        assert cfg["testLimit"] == 100000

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
        # skip_tools=True means no which() calls, falls through to placeholder
        assert len(result) == 1
        assert result[0].tool == "foundry"
        assert result[0].status == "configured"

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

    def test_proven_without_runs_counted(self, tmp_path):
        # Formal-verification style result: proven properties, no test runs.
        # Regression: gating on `runs` alone dropped these from totalProven.
        results = {
            "testRuns": [],
            "violations": [],
            "provenProperties": [
                {"property": "prop_solvency"},
                {"property": "prop_no_underflow"},
            ],
        }
        (tmp_path / "formal-results.json").write_text(json.dumps(results))
        agg = aggregate_results(tmp_path, {})
        assert agg["totalProven"] == 2
        assert agg["totalCampaigns"] == 1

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

    def test_counts_proven(self, tmp_path):
        results = {
            "testRuns": [{"method": "formal", "property": "p", "result": "pass"}],
            "violations": [],
            "provenProperties": [{"property": "p", "tool": "certora", "scope": "global"}],
        }
        (tmp_path / "formal.json").write_text(json.dumps(results))
        agg = aggregate_results(tmp_path, {})
        assert agg["totalProven"] == 1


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
        fp = {
            "dependencies": [{"type": "ERC-20", "name": "USDC"}],
            "topRiskContracts": [{"name": "Pool", "abi": SAMPLE_ABI}],
        }
        invs = {"accounting": [{"id": "A1", "description": "solvency check"}]}
        result = run_semi_automated_testing(
            tmp_path, fp, {}, invs, {},
            output_dir=tmp_path, skip_tools=True,
        )
        assert len(result.handlerScaffolds) == 1
        assert len(result.adversarialMocks) >= 3
        assert any(t.verdict == "test-worthy" for t in result.triagedInvariants)

    def test_full_pipeline(self, tmp_path):
        fp = {
            "topRiskContracts": [{"name": "Vault", "abi": SAMPLE_ABI}],
            "compositionModel": "multi-contract",
            "dependencies": [{"type": "oracle", "name": "chainlink"}],
        }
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
            TestRun,
            Violation,
        )
        r = DynamicAnalysisResults(
            testRuns=[TestRun(method="unit", tool="forge", result="pass")],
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
        from audit_core.models import TestRun
        tr = TestRun(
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
