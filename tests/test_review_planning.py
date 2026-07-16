"""Tests for Phase 2.2 — Review Planning and Prioritization."""

from __future__ import annotations

import json
import subprocess
from unittest.mock import patch

import pytest

from audit_core.models import ReviewQueueEntry, ThreatModel
from audit_core.phases.p2_threat_modeling.review_planning import (
    _boost_by_complexity,
    _build_review_queue,
    _classify_entry_point,
    _extract_entry_points,
    _extract_untested_paths,
    _generate_trace_specs,
    _run_solidity_metrics,
    run_review_planning,
)

# ── _classify_entry_point ──────────────────────────────────────────────────


class TestClassifyEntryPoint:
    def test_deposit_is_critical(self):
        p, tier = _classify_entry_point("deposit")
        assert p == 1
        assert "deposit" in tier.lower()

    def test_withdraw_is_critical(self):
        p, _ = _classify_entry_point("withdraw")
        assert p == 1

    def test_borrow_is_critical(self):
        p, _ = _classify_entry_point("borrow")
        assert p == 1

    def test_liquidate_is_critical(self):
        p, tier = _classify_entry_point("liquidate")
        assert p == 1
        assert "liquidat" in tier.lower()

    def test_upgrade_is_critical(self):
        p, _ = _classify_entry_point("upgradeTo")
        assert p == 1

    def test_pause_is_high_not_critical(self):
        # #997: bare pause/unpause is HIGH per doc 2.2, not CRITICAL.
        assert _classify_entry_point("pause")[0] == 2
        assert _classify_entry_point("unpause")[0] == 2
        # An emergency-pause is still critical (matches "emergency").
        assert _classify_entry_point("emergencyPause")[0] == 1

    def test_getprice_is_high_not_critical(self):
        # #997: getPrice valuation is HIGH; only price mutations are critical.
        assert _classify_entry_point("getPrice")[0] == 2
        assert _classify_entry_point("updatePrice")[0] == 1

    def test_sweep_is_critical(self):
        p, _ = _classify_entry_point("sweep")
        assert p == 1

    def test_preview_is_high(self):
        p, _ = _classify_entry_point("previewDeposit")
        # previewDeposit contains "deposit" → critical, not high
        assert p in (1, 2)

    def test_totalassets_is_high(self):
        p, _ = _classify_entry_point("totalAssets")
        assert p == 2

    def test_earned_is_high(self):
        p, _ = _classify_entry_point("earned")
        assert p == 2

    def test_random_function_is_medium(self):
        p, tier = _classify_entry_point("getBalance")
        assert p == 3
        assert tier == "medium"

    def test_case_insensitive(self):
        p, _ = _classify_entry_point("DEPOSIT")
        assert p == 1

    def test_underscore_stripped(self):
        p, _ = _classify_entry_point("delegate_call")
        assert p == 1

    def test_bridge_is_critical(self):
        p, _ = _classify_entry_point("bridgeReceive")
        assert p == 1

    def test_oracle_is_critical(self):
        p, _ = _classify_entry_point("updateOracle")
        assert p == 1

    def test_harvest_is_critical(self):
        p, _ = _classify_entry_point("harvest")
        assert p == 1


# ── _extract_entry_points ──────────────────────────────────────────────────


class TestExtractEntryPoints:
    def test_empty(self):
        assert _extract_entry_points({}, {}) == []

    def test_from_attack_surface(self):
        surface = {"attackSurface": [
            {"target": "deposit(uint256)", "rationale": "public", "priority": "high"},
        ]}
        result = _extract_entry_points(surface, {})
        assert len(result) == 1
        assert result[0]["entryPoint"] == "deposit(uint256)"

    def test_from_structural_fingerprint(self):
        fp = {"structuralFingerprints": [
            {"functionBoundaries": [{"name": "withdraw"}]}
        ]}
        result = _extract_entry_points({}, fp)
        assert len(result) == 1

    def test_from_abi_fingerprint(self):
        fp = {"abiFingerprints": [
            {"recoveredABI": [{"name": "deposit", "mutability": "nonpayable"}]}
        ]}
        result = _extract_entry_points({}, fp)
        assert len(result) == 1

    def test_view_function_skipped(self):
        fp = {"abiFingerprints": [
            {"recoveredABI": [{"name": "totalSupply", "mutability": "view"}]}
        ]}
        result = _extract_entry_points({}, fp)
        assert len(result) == 0


# ── _extract_untested_paths ────────────────────────────────────────────────


class TestExtractUntestedPaths:
    def test_empty(self):
        assert _extract_untested_paths({}) == []

    def test_from_coverage(self):
        surface = {"testCoverage": {
            "untestedCriticalPaths": ["path1"],
            "untestedPrivilegedFunctions": ["adminFn"],
            "zeroCoverage": ["unused"],
        }}
        result = _extract_untested_paths(surface)
        assert len(result) == 3


# ── _build_review_queue ────────────────────────────────────────────────────


class TestBuildReviewQueue:
    def test_empty(self):
        assert _build_review_queue([], [], []) == []

    def test_sorts_by_priority(self):
        eps = [
            {"entryPoint": "totalAssets", "accessControl": ""},  # high
            {"entryPoint": "deposit", "accessControl": "public"},  # critical
            {"entryPoint": "getBalance", "accessControl": ""},  # medium
        ]
        result = _build_review_queue(eps, [], [])
        assert result[0].priority <= result[-1].priority
        assert result[0].entryPoint == "deposit"

    def test_deduplicates(self):
        eps = [
            {"entryPoint": "deposit", "accessControl": ""},
            {"entryPoint": "deposit", "accessControl": "public"},
        ]
        result = _build_review_queue(eps, [], [])
        assert len(result) == 1

    def test_untested_paths_boosted(self):
        result = _build_review_queue([], [], ["getBalance"])
        assert len(result) == 1
        # getBalance normally is p3, boosted by -1 → p2
        assert result[0].priority == 2
        assert result[0].accessControl == "untested"

    def test_untested_path_elevates_existing_entry(self):
        # #998: an untested path that is also an entry point must elevate and
        # relabel the existing entry rather than being skipped.
        eps = [{"entryPoint": "deposit", "accessControl": "public"}]
        result = _build_review_queue(eps, [], ["deposit"])
        deposit = [e for e in result if e.entryPoint == "deposit"]
        assert len(deposit) == 1  # not duplicated
        assert deposit[0].accessControl == "untested"  # relabeled
        assert deposit[0].priority == 1  # critical, stays at top

    def test_risk_cluster_entries(self):
        clusters = [{"relatedBoundaries": ["Protocol ↔ oracle"]}]
        result = _build_review_queue([], clusters, [])
        assert len(result) == 1
        assert result[0].priority == 2


# ── _generate_trace_specs ──────────────────────────────────────────────────


class TestGenerateTraceSpecs:
    def test_empty(self):
        assert _generate_trace_specs([], {}) == []

    def test_deposit_match(self):
        eps = [{"entryPoint": "deposit"}]
        result = _generate_trace_specs(eps, {})
        assert len(result) == 1
        assert result[0].flow == "deposit"

    def test_withdraw_match(self):
        eps = [{"entryPoint": "withdraw"}]
        result = _generate_trace_specs(eps, {})
        assert len(result) == 1
        assert result[0].flow == "withdraw"

    def test_multiple_flows(self):
        eps = [
            {"entryPoint": "deposit"},
            {"entryPoint": "withdraw"},
            {"entryPoint": "borrow"},
        ]
        result = _generate_trace_specs(eps, {})
        assert len(result) == 3

    def test_no_duplicate_flows(self):
        eps = [
            {"entryPoint": "deposit"},
            {"entryPoint": "deposit2"},
        ]
        result = _generate_trace_specs(eps, {})
        # Only one deposit trace
        assert len(result) == 1

    def test_sweep_match(self):
        eps = [{"entryPoint": "emergencySweep"}]
        result = _generate_trace_specs(eps, {})
        assert len(result) == 1
        assert result[0].flow == "emergency sweep"

    def test_upgrade_match(self):
        eps = [{"entryPoint": "upgradeTo"}]
        result = _generate_trace_specs(eps, {})
        assert len(result) == 1
        assert result[0].flow == "upgrade"


# ── orchestrator ────────────────────────────────────────────────────────────


class TestRunReviewPlanning:
    def test_empty_inputs(self, tmp_path):
        result = run_review_planning(tmp_path, {}, {}, {}, {}, output_dir=tmp_path)
        assert isinstance(result, ThreatModel)
        assert result.reviewQueue == []
        assert result.traceSpecs == []

    def test_with_attack_surface(self, tmp_path):
        surface = {"attackSurface": [
            {"target": "deposit", "rationale": "public", "priority": "high"},
            {"target": "withdraw", "rationale": "public", "priority": "high"},
        ]}
        result = run_review_planning(tmp_path, {}, {}, surface, {}, output_dir=tmp_path)
        assert len(result.reviewQueue) >= 2
        assert len(result.traceSpecs) >= 2

    def test_preserves_existing(self, tmp_path):
        existing = {"protocol": "MyProto", "riskClusters": [{"name": "x", "relatedBoundaries": []}]}
        result = run_review_planning(tmp_path, {}, {}, {}, existing, output_dir=tmp_path)
        assert result.protocol == "MyProto"

    def test_preserves_external_state_dependencies(self, tmp_path):
        # phase 2.1.3 (environment_audit) writes externalStateDependencies before
        # 2.2 runs; the merge must NOT drop it. Without this field in the preserve
        # tuple the fresh ThreatModel re-emits the default [] and to_dict() clobbers
        # 2.1.3's output at the call sites (out = tm.copy(); out.update(to_dict())).
        ext_deps = [
            {"contract": "PriceOracle", "dependency": "Chainlink feed", "risk": "manipulation"},
        ]
        existing = {"protocol": "MyProto", "externalStateDependencies": ext_deps}
        result = run_review_planning(tmp_path, {}, {}, {}, existing, output_dir=tmp_path)
        assert result.externalStateDependencies == ext_deps
        # And it must survive the to_dict() serialization the call sites merge with.
        assert result.to_dict()["externalStateDependencies"] == ext_deps

    def test_saves_raw(self, tmp_path):
        run_review_planning(tmp_path, {}, {}, {}, {}, output_dir=tmp_path)
        raw_dir = tmp_path / "raw"
        assert raw_dir.exists()
        files = list(raw_dir.glob("*review-planning*"))
        assert len(files) == 1

    def test_to_dict_roundtrip(self, tmp_path):
        surface = {"attackSurface": [{"target": "deposit", "rationale": "x", "priority": "high"}]}
        result = run_review_planning(tmp_path, {}, {}, surface, {}, output_dir=tmp_path)
        d = result.to_dict()
        j = json.dumps(d)
        loaded = json.loads(j)
        assert len(loaded["reviewQueue"]) >= 1

    def test_untested_paths_elevated(self, tmp_path):
        surface = {
            "attackSurface": [],
            "testCoverage": {"untestedCriticalPaths": ["withdraw"]},
        }
        result = run_review_planning(tmp_path, {}, {}, surface, {}, output_dir=tmp_path)
        # withdraw is in untested → should be in queue
        entry_names = [e.entryPoint for e in result.reviewQueue]
        assert "withdraw" in entry_names


# ── _run_solidity_metrics ──────────────────────────────────────────────────

MOD = "audit_core.phases.p2_threat_modeling.review_planning"


class TestRunSolidityMetrics:
    @patch(f"{MOD}.which", return_value=None)
    def test_not_installed(self, mock_which, tmp_path):
        result = _run_solidity_metrics(tmp_path, tmp_path)
        assert result == {}

    @patch(f"{MOD}.which", return_value="/usr/bin/solidity-code-metrics")
    def test_no_sol_files(self, mock_which, tmp_path):
        result = _run_solidity_metrics(tmp_path, tmp_path)
        assert result == {}

    @patch(f"{MOD}.run")
    @patch(f"{MOD}.which", return_value="/usr/bin/solidity-code-metrics")
    def test_with_dict_output(self, mock_which, mock_run, tmp_path):
        src = tmp_path / "src"
        src.mkdir()
        (src / "Vault.sol").write_text("contract Vault {}")
        mock_run.return_value = subprocess.CompletedProcess(
            [], 0,
            stdout=json.dumps({"Vault": {"complexity": 15}}),
            stderr="",
        )
        result = _run_solidity_metrics(tmp_path, tmp_path)
        assert result == {"Vault": 15}

    @patch(f"{MOD}.run")
    @patch(f"{MOD}.which", return_value="/usr/bin/solidity-code-metrics")
    def test_with_list_output(self, mock_which, mock_run, tmp_path):
        src = tmp_path / "src"
        src.mkdir()
        (src / "Token.sol").write_text("contract Token {}")
        mock_run.return_value = subprocess.CompletedProcess(
            [], 0,
            stdout=json.dumps([{"name": "Token", "complexity": 8}]),
            stderr="",
        )
        result = _run_solidity_metrics(tmp_path, tmp_path)
        assert result == {"Token": 8}

    @patch(f"{MOD}.run")
    @patch(f"{MOD}.which", return_value="/usr/bin/solidity-code-metrics")
    def test_invalid_json(self, mock_which, mock_run, tmp_path):
        src = tmp_path / "src"
        src.mkdir()
        (src / "X.sol").write_text("contract X {}")
        mock_run.return_value = subprocess.CompletedProcess([], 0, stdout="not json", stderr="")
        result = _run_solidity_metrics(tmp_path, tmp_path)
        assert result == {}

    @patch(f"{MOD}.run")
    @patch(f"{MOD}.which", return_value="/usr/bin/solidity-code-metrics")
    def test_list_of_scalars_no_crash(self, mock_which, mock_run, tmp_path):
        # A top-level JSON array of scalars (e.g. a bare file list) must not raise
        # AttributeError (item.get on a str) and abort run_review_planning — the
        # list branch skips non-dict elements and degrades to {}.
        src = tmp_path / "src"
        src.mkdir()
        (src / "Vault.sol").write_text("contract Vault {}")
        mock_run.return_value = subprocess.CompletedProcess(
            [], 0,
            stdout=json.dumps(["Vault.sol", "Token.sol"]),
            stderr="",
        )
        result = _run_solidity_metrics(tmp_path, tmp_path)
        assert result == {}

    @patch(f"{MOD}.run")
    @patch(f"{MOD}.which", return_value="/usr/bin/solidity-code-metrics")
    def test_mixed_list_scalars_and_dicts(self, mock_which, mock_run, tmp_path):
        # Non-dict entries are skipped; valid dict entries are still extracted.
        src = tmp_path / "src"
        src.mkdir()
        (src / "Vault.sol").write_text("contract Vault {}")
        mock_run.return_value = subprocess.CompletedProcess(
            [], 0,
            stdout=json.dumps(["noise", {"name": "Vault", "complexity": 12}, 42]),
            stderr="",
        )
        result = _run_solidity_metrics(tmp_path, tmp_path)
        assert result == {"Vault": 12}


# ── _boost_by_complexity ──────────────────────────────────────────────────


class TestBoostByComplexity:
    def test_empty_complexity(self):
        queue = [ReviewQueueEntry(priority=3, entryPoint="deposit")]
        result = _boost_by_complexity(queue, {})
        assert result[0].priority == 3

    def test_high_complexity_boosts(self):
        queue = [
            ReviewQueueEntry(priority=3, entryPoint="Vault.deposit"),
            ReviewQueueEntry(priority=3, entryPoint="Token.transfer"),
        ]
        complexity = {"Vault": 20, "Token": 2}
        result = _boost_by_complexity(queue, complexity)
        vault_entry = [e for e in result if "Vault" in e.entryPoint][0]
        assert vault_entry.priority < 3

    def test_already_priority_1_not_boosted(self):
        queue = [ReviewQueueEntry(priority=1, entryPoint="Vault")]
        complexity = {"Vault": 50}
        result = _boost_by_complexity(queue, complexity)
        assert result[0].priority == 1

    def test_sorted_after_boost(self):
        queue = [
            ReviewQueueEntry(priority=3, entryPoint="LowComplex"),
            ReviewQueueEntry(priority=3, entryPoint="HighComplex"),
        ]
        complexity = {"HighComplex": 30, "LowComplex": 1}
        result = _boost_by_complexity(queue, complexity)
        assert result[0].priority <= result[-1].priority


# ── orchestrator with skip_tools ──────────────────────────────────────────


class TestRunReviewPlanningNewFeatures:
    def test_skip_tools(self, tmp_path):
        result = run_review_planning(
            tmp_path, {}, {}, {}, {},
            output_dir=tmp_path, skip_tools=True,
        )
        assert isinstance(result, ThreatModel)

    @patch(f"{MOD}._run_solidity_metrics", return_value={"Vault": 20})
    def test_complexity_integration(self, mock_metrics, tmp_path):
        surface = {
            "attackSurface": [{"target": "Vault.deposit"}],
            "testCoverage": {},
        }
        result = run_review_planning(
            tmp_path, {}, {}, surface, {},
            output_dir=tmp_path, skip_tools=False,
        )
        assert isinstance(result, ThreatModel)


# ── CLI ────────────────────────────────────────────────────────────────────


class TestCLI:
    def test_rp_subcommand_exists(self):
        import sys
        from unittest.mock import patch

        from audit_core.cli import main

        with patch.object(sys, "argv", ["audit-core", "rp", "--help"]):
            with pytest.raises(SystemExit) as exc:
                main()
            assert exc.value.code == 0

    def test_review_planning_alias(self):
        import sys
        from unittest.mock import patch

        from audit_core.cli import main

        with patch.object(sys, "argv", ["audit-core", "review-planning", "--help"]):
            with pytest.raises(SystemExit) as exc:
                main()
            assert exc.value.code == 0


def test_core_value_entrypoints_are_critical() -> None:
    # swap/stake and price-write verbs previously defaulted to MEDIUM (P3);
    # they are core value/oracle mutations and must rank P1.
    for fn in ("swap", "swapExactTokensForTokens", "stake", "unstake",
               "setPrice", "pushPrice", "transmit"):
        assert _classify_entry_point(fn)[0] == 1, fn
    # a plain getter stays low priority
    assert _classify_entry_point("getBalance")[0] == 3
