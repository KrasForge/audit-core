"""Tests for Phase 3.3 — Coverage Analysis."""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest

from audit_core.phases.p3_automated_triage.coverage_analysis import (
    _build_notes,
    _matches_sensitive_pattern,
    classify_low_branch,
    classify_zero_coverage,
    identify_happy_path_only,
    parse_forge_coverage,
    parse_hardhat_coverage,
    prioritise_review_targets,
    run_coverage_analysis,
)


def _completed(stdout="", stderr="", rc=0):
    return subprocess.CompletedProcess([], rc, stdout=stdout, stderr=stderr)


# ── forge coverage parser ─────────────────────────────────────────────────

FORGE_SAMPLE = """\
| File             | % Lines       | % Statements  | % Branches    | % Funcs       |
|------------------|---------------|---------------|---------------|---------------|
| src/Vault.sol    | 85.71% (6/7)  | 66.67% (4/6)  | 50.00% (3/6)  | 100.00% (2/2) |
| src/Oracle.sol   | 0.00% (0/10)  | 0.00% (0/8)   | 0.00% (0/4)   | 0.00% (0/3)   |
| src/Pool.sol     | 90.00% (9/10) | 95.00% (19/20)| 20.00% (1/5)  | 80.00% (4/5)  |
| src/Utils.sol    | 100.00% (5/5) | 100.00% (5/5) | 100.00% (2/2) | 100.00% (1/1) |
"""


class TestParseForge:
    def test_parse_sample(self):
        records = parse_forge_coverage(FORGE_SAMPLE)
        assert len(records) == 4

    def test_file_names(self):
        records = parse_forge_coverage(FORGE_SAMPLE)
        files = [r["file"] for r in records]
        assert "src/Vault.sol" in files
        assert "src/Oracle.sol" in files

    def test_values_correct(self):
        records = parse_forge_coverage(FORGE_SAMPLE)
        vault = [r for r in records if r["file"] == "src/Vault.sol"][0]
        assert vault["line"] == 85.71
        assert vault["statement"] == 66.67
        assert vault["branch"] == 50.0
        assert vault["function"] == 100.0

    def test_zero_coverage(self):
        records = parse_forge_coverage(FORGE_SAMPLE)
        oracle = [r for r in records if r["file"] == "src/Oracle.sol"][0]
        assert oracle["line"] == 0.0
        assert oracle["function"] == 0.0

    def test_empty_input(self):
        assert parse_forge_coverage("") == []

    def test_no_matching_lines(self):
        assert parse_forge_coverage("random text\nno tables here") == []

    def test_single_record(self):
        line = "| src/A.sol | 50.00% (1/2) | 50.00% (1/2) | 0.00% (0/1) | 100.00% (1/1) |"
        records = parse_forge_coverage(line)
        assert len(records) == 1
        assert records[0]["file"] == "src/A.sol"


# ── hardhat coverage parser ───────────────────────────────────────────────

HH_SAMPLE = """\
-------------|----------|----------|----------|----------|
File         | % Stmts  | % Branch | % Funcs  | % Lines  |
-------------|----------|----------|----------|----------|
Vault.sol    |    85.71 |    50.00 |   100.00 |    66.67 |
Oracle.sol   |     0.00 |     0.00 |     0.00 |     0.00 |
Pool.sol     |    95.00 |    20.00 |    80.00 |    90.00 |
-------------|----------|----------|----------|----------|
"""


class TestParseHardhat:
    def test_parse_sample(self):
        records = parse_hardhat_coverage(HH_SAMPLE)
        assert len(records) == 3

    def test_file_names(self):
        records = parse_hardhat_coverage(HH_SAMPLE)
        files = [r["file"] for r in records]
        assert "Vault.sol" in files
        assert "Oracle.sol" in files

    def test_values_correct(self):
        records = parse_hardhat_coverage(HH_SAMPLE)
        vault = [r for r in records if r["file"] == "Vault.sol"][0]
        assert vault["statement"] == 85.71
        assert vault["branch"] == 50.0
        assert vault["function"] == 100.0
        assert vault["line"] == 66.67

    def test_empty_input(self):
        assert parse_hardhat_coverage("") == []

    def test_no_matching_lines(self):
        assert parse_hardhat_coverage("some text") == []


# ── classification ─────────────────────────────────────────────────────────

class TestClassifyZeroCoverage:
    def test_finds_zero(self):
        records = parse_forge_coverage(FORGE_SAMPLE)
        zero = classify_zero_coverage(records)
        assert "src/Oracle.sol" in zero

    def test_excludes_non_zero(self):
        records = parse_forge_coverage(FORGE_SAMPLE)
        zero = classify_zero_coverage(records)
        assert "src/Vault.sol" not in zero
        assert "src/Utils.sol" not in zero

    def test_empty_records(self):
        assert classify_zero_coverage([]) == []

    def test_low_but_not_zero(self):
        records = [{"file": "a.sol", "line": 1.0, "function": 0.0, "branch": 0.0, "statement": 0.0}]
        assert classify_zero_coverage(records) == []


class TestClassifyLowBranch:
    def test_finds_low_branch(self):
        records = parse_forge_coverage(FORGE_SAMPLE)
        low = classify_low_branch(records)
        files = [e["contract"] for e in low]
        assert "src/Pool.sol" in files  # 20% branch

    def test_excludes_zero_coverage(self):
        records = parse_forge_coverage(FORGE_SAMPLE)
        low = classify_low_branch(records)
        files = [e["contract"] for e in low]
        assert "src/Oracle.sol" not in files

    def test_excludes_above_threshold(self):
        records = parse_forge_coverage(FORGE_SAMPLE)
        low = classify_low_branch(records)
        files = [e["contract"] for e in low]
        assert "src/Utils.sol" not in files  # 100%

    def test_custom_threshold(self):
        records = [{"file": "a.sol", "line": 50.0, "function": 50.0, "branch": 30.0, "statement": 50.0}]
        assert len(classify_low_branch(records, threshold=25.0)) == 0
        assert len(classify_low_branch(records, threshold=50.0)) == 1

    def test_sorted_by_branch(self):
        records = [
            {"file": "a.sol", "line": 50.0, "function": 50.0, "branch": 30.0, "statement": 50.0},
            {"file": "b.sol", "line": 50.0, "function": 50.0, "branch": 10.0, "statement": 50.0},
        ]
        low = classify_low_branch(records)
        assert low[0]["contract"] == "b.sol"
        assert low[1]["contract"] == "a.sol"

    def test_empty_records(self):
        assert classify_low_branch([]) == []

    def test_no_branch_data_not_flagged(self):
        # #1057: a branchless / no-branch-data file (branch 0.0, hasBranch False)
        # must not be flagged low-branch.
        records = [{"file": "Lib.sol", "line": 100.0, "function": 100.0,
                    "branch": 0.0, "statement": 100.0, "hasBranch": False}]
        assert classify_low_branch(records) == []

    def test_brf_zero_not_flagged(self):
        # An LCOV brf=0 (no branches found) is also treated as no branch data.
        records = [{"file": "Lib.sol", "line": 100.0, "function": 100.0,
                    "branch": 0.0, "statement": 100.0, "brf": 0}]
        assert classify_low_branch(records) == []

    def test_real_low_branch_still_flagged(self):
        # #1057: a file that genuinely HAS branches at low coverage still fires.
        records = [{"file": "Pool.sol", "line": 90.0, "function": 90.0,
                    "branch": 20.0, "statement": 90.0, "hasBranch": True}]
        assert len(classify_low_branch(records)) == 1


# ── happy-path-only ───────────────────────────────────────────────────────

class TestHappyPathOnly:
    def test_detects_happy_path(self):
        records = [
            {"file": "a.sol", "line": 90.0, "statement": 90.0, "branch": 20.0, "function": 90.0},
        ]
        result = identify_happy_path_only(records)
        assert len(result) == 1
        assert result[0]["file"] == "a.sol"

    def test_ignores_balanced(self):
        records = [
            {"file": "a.sol", "line": 90.0, "statement": 90.0, "branch": 80.0, "function": 90.0},
        ]
        assert identify_happy_path_only(records) == []

    def test_ignores_low_statement(self):
        records = [
            {"file": "a.sol", "line": 30.0, "statement": 30.0, "branch": 10.0, "function": 30.0},
        ]
        assert identify_happy_path_only(records) == []

    def test_edge_case_boundary(self):
        records = [
            {"file": "a.sol", "line": 80.0, "statement": 80.0, "branch": 40.0, "function": 80.0},
        ]
        # statement == 80 is not > 80, so not detected
        assert identify_happy_path_only(records) == []

    def test_branchless_fully_tested_not_happy_path(self):
        # #1057: a fully-tested branchless file (branch 0.0, hasBranch False) is
        # not "happy-path-only" — it has no branches to miss.
        records = [
            {"file": "Lib.sol", "line": 100.0, "statement": 100.0,
             "branch": 0.0, "function": 100.0, "hasBranch": False},
        ]
        assert identify_happy_path_only(records) == []

    def test_empty(self):
        assert identify_happy_path_only([]) == []


# ── sensitive pattern matching ─────────────────────────────────────────────

class TestSensitivePatterns:
    def test_vault_matches(self):
        assert _matches_sensitive_pattern("src/Vault.sol")

    def test_pool_matches(self):
        assert _matches_sensitive_pattern("contracts/Pool.sol")

    def test_oracle_matches(self):
        assert _matches_sensitive_pattern("src/Oracle.sol")

    def test_bridge_matches(self):
        assert _matches_sensitive_pattern("src/BridgeRouter.sol")

    def test_utils_no_match(self):
        assert not _matches_sensitive_pattern("src/Utils.sol")

    def test_helpers_no_match(self):
        assert not _matches_sensitive_pattern("lib/Helpers.sol")

    def test_case_insensitive(self):
        assert _matches_sensitive_pattern("src/VAULT.sol")

    def test_deposit_matches(self):
        assert _matches_sensitive_pattern("src/DepositHandler.sol")

    def test_withdraw_matches(self):
        assert _matches_sensitive_pattern("src/WithdrawModule.sol")


# ── prioritisation ─────────────────────────────────────────────────────────

class TestPrioritiseReviewTargets:
    def test_zero_coverage_is_high(self):
        targets = prioritise_review_targets(["src/Utils.sol"], [], {})
        assert len(targets) == 1
        assert targets[0]["priority"] == "high"

    def test_zero_coverage_sensitive_is_critical(self):
        targets = prioritise_review_targets(["src/Vault.sol"], [], {})
        assert targets[0]["priority"] == "critical"
        assert "sensitive pattern" in targets[0]["reason"]

    def test_zero_coverage_high_target_is_critical(self):
        as_ = {"attackSurface": [{"target": "src/A.sol", "priority": "high"}]}
        targets = prioritise_review_targets(["src/A.sol"], [], as_)
        assert targets[0]["priority"] == "critical"
        assert "high-priority" in targets[0]["reason"]

    def test_low_branch_high_target(self):
        as_ = {"attackSurface": [{"target": "src/A.sol", "priority": "high"}]}
        low = [{"contract": "src/A.sol", "statement": 80.0, "branch": 30.0}]
        targets = prioritise_review_targets([], low, as_)
        assert targets[0]["priority"] == "critical"

    def test_low_branch_sensitive(self):
        low = [{"contract": "src/Pool.sol", "statement": 80.0, "branch": 30.0}]
        targets = prioritise_review_targets([], low, {})
        assert targets[0]["priority"] == "high"
        assert "sensitive pattern" in targets[0]["reason"]

    def test_low_branch_plain(self):
        low = [{"contract": "src/Lib.sol", "statement": 80.0, "branch": 30.0}]
        targets = prioritise_review_targets([], low, {})
        assert targets[0]["priority"] == "high"
        assert "30.0%" in targets[0]["reason"]

    def test_dedup_zero_and_low_branch(self):
        low = [{"contract": "src/Vault.sol", "statement": 80.0, "branch": 30.0}]
        targets = prioritise_review_targets(["src/Vault.sol"], low, {})
        files = [t["file"] for t in targets]
        assert files.count("src/Vault.sol") == 1

    def test_empty_inputs(self):
        assert prioritise_review_targets([], [], {}) == []


# ── notes builder ──────────────────────────────────────────────────────────

class TestBuildNotes:
    def test_no_records(self):
        assert _build_notes([], [], [], []) == "No coverage data available"

    def test_all_adequate(self):
        """The note names its own denominator: the MEASURED contracts. (#3861)"""
        records = [{"file": "a.sol"}]
        assert (
            _build_notes(records, [], [], [])
            == "The single measured contract has adequate coverage"
        )
        two = [{"file": "a.sol"}, {"file": "b.sol"}]
        assert (
            _build_notes(two, [], [], [])
            == "All 2 measured contracts have adequate coverage"
        )

    def test_partial_scope_never_claims_blanket_adequacy(self):
        """29 of 155 contracts measured, none of the 29 with a problem, and the
        note read "All contracts have adequate coverage". (#3861)"""
        records = [{"file": "a.sol"}]
        note = _build_notes(records, [], [], [], {
            "inScopeContracts": 155, "measuredContracts": 29,
            "unmeasuredContracts": 126, "partial": True,
        })
        assert "29 of 155 in-scope contracts" in note
        assert "126 not measured" in note

    def test_zero_coverage(self):
        records = [{"file": "a.sol"}]
        note = _build_notes(records, ["a.sol"], [], [])
        assert "zero coverage" in note

    def test_low_branch(self):
        records = [{"file": "a.sol"}]
        note = _build_notes(records, [], [{"contract": "a.sol"}], [])
        assert "low branch" in note

    def test_happy_path(self):
        records = [{"file": "a.sol"}]
        note = _build_notes(records, [], [], [{"file": "a.sol"}])
        assert "happy-path" in note

    def test_combined(self):
        records = [{"file": "a.sol"}]
        note = _build_notes(records, ["x"], [{"contract": "y"}], [{"file": "z"}])
        assert "zero coverage" in note
        assert "low branch" in note
        assert "happy-path" in note


# ── orchestrator ───────────────────────────────────────────────────────────

class TestRunCoverageAnalysis:
    def test_skip_tools(self, tmp_path):
        result = run_coverage_analysis(tmp_path, {}, {}, skip_tools=True)
        assert result["contractsScanned"] == 0
        assert result["zeroCoverage"] == []
        assert result["tool"] == ""

    def test_valid_json_output(self, tmp_path):
        result = run_coverage_analysis(tmp_path, {}, {}, skip_tools=True)
        assert json.loads(json.dumps(result)) == result

    @patch("audit_core.phases.p3_automated_triage.coverage_analysis.which")
    def test_no_tools_available(self, mock_which, tmp_path):
        mock_which.return_value = False
        result = run_coverage_analysis(tmp_path, {}, {})
        assert result["contractsScanned"] == 0
        assert result["tool"] == ""

    @patch("audit_core.phases.p3_automated_triage.coverage_analysis.run")
    @patch("audit_core.phases.p3_automated_triage.coverage_analysis.which")
    def test_forge_success(self, mock_which, mock_run, tmp_path):
        # `forge coverage` only applies to a Foundry project: running it on a
        # Hardhat repo finds 0 tests and its 0% table used to be written down
        # as a measurement. (#3417)
        (tmp_path / "foundry.toml").write_text("[profile.default]\n")
        mock_which.return_value = True
        mock_run.return_value = _completed(stdout=FORGE_SAMPLE)

        result = run_coverage_analysis(tmp_path, {}, {})
        assert result["tool"] == "forge"
        assert result["contractsScanned"] == 4
        assert "src/Oracle.sol" in result["zeroCoverage"]

    @patch("audit_core.phases.p3_automated_triage.coverage_analysis.run")
    @patch("audit_core.phases.p3_automated_triage.coverage_analysis.which")
    def test_forge_failure_falls_to_hardhat(self, mock_which, mock_run, tmp_path):
        mock_which.return_value = True

        def side_effect(cmd, cwd, timeout=600):
            if cmd[0] == "forge":
                return _completed(rc=1)
            if cmd[0] == "npx":
                return _completed(stdout=HH_SAMPLE)
            return _completed()

        mock_run.side_effect = side_effect
        result = run_coverage_analysis(tmp_path, {}, {})
        assert result["tool"] == "hardhat"
        assert result["contractsScanned"] == 3

    @patch("audit_core.phases.p3_automated_triage.coverage_analysis.run")
    @patch("audit_core.phases.p3_automated_triage.coverage_analysis.which")
    def test_review_targets_in_output(self, mock_which, mock_run, tmp_path):
        # `forge coverage` only applies to a Foundry project: running it on a
        # Hardhat repo finds 0 tests and its 0% table used to be written down
        # as a measurement. (#3417)
        (tmp_path / "foundry.toml").write_text("[profile.default]\n")
        mock_which.return_value = True
        mock_run.return_value = _completed(stdout=FORGE_SAMPLE)

        as_ = {"attackSurface": [{"target": "src/Oracle.sol", "priority": "high"}]}
        result = run_coverage_analysis(tmp_path, {}, as_)
        targets = result["reviewTargets"]
        oracle_targets = [t for t in targets if t["file"] == "src/Oracle.sol"]
        assert len(oracle_targets) == 1
        assert oracle_targets[0]["priority"] == "critical"

    @patch("audit_core.phases.p3_automated_triage.coverage_analysis.run")
    @patch("audit_core.phases.p3_automated_triage.coverage_analysis.which")
    def test_summary_in_output(self, mock_which, mock_run, tmp_path):
        # `forge coverage` only applies to a Foundry project: running it on a
        # Hardhat repo finds 0 tests and its 0% table used to be written down
        # as a measurement. (#3417)
        (tmp_path / "foundry.toml").write_text("[profile.default]\n")
        mock_which.return_value = True
        mock_run.return_value = _completed(stdout=FORGE_SAMPLE)

        result = run_coverage_analysis(tmp_path, {}, {})
        assert "summary" in result
        assert result["summary"]["zeroCoverageCount"] == 1

    @patch("audit_core.phases.p3_automated_triage.coverage_analysis.run")
    @patch("audit_core.phases.p3_automated_triage.coverage_analysis.which")
    def test_happy_path_detection(self, mock_which, mock_run, tmp_path):
        # `forge coverage` only applies to a Foundry project: running it on a
        # Hardhat repo finds 0 tests and its 0% table used to be written down
        # as a measurement. (#3417)
        (tmp_path / "foundry.toml").write_text("[profile.default]\n")
        mock_which.return_value = True
        sample = "| src/A.sol | 90.00% (9/10) | 90.00% (9/10) | 20.00% (1/5) | 90.00% (9/10) |"
        mock_run.return_value = _completed(stdout=sample)

        result = run_coverage_analysis(tmp_path, {}, {})
        assert len(result["happyPathOnly"]) == 1
        assert result["happyPathOnly"][0]["file"] == "src/A.sol"

    @patch("audit_core.phases.p3_automated_triage.coverage_analysis.run")
    @patch("audit_core.phases.p3_automated_triage.coverage_analysis.which")
    def test_saves_summary_raw(self, mock_which, mock_run, tmp_path):
        mock_which.return_value = True
        mock_run.return_value = _completed(stdout=FORGE_SAMPLE)

        out = tmp_path / "out"
        run_coverage_analysis(tmp_path, {}, {}, output_dir=out)
        summary = out / "raw" / "phase-3.3-summary.txt"
        assert summary.exists()
        assert "Coverage Analysis" in summary.read_text()

    @patch("audit_core.phases.p3_automated_triage.coverage_analysis.run")
    @patch("audit_core.phases.p3_automated_triage.coverage_analysis.which")
    def test_notes_populated(self, mock_which, mock_run, tmp_path):
        mock_which.return_value = True
        mock_run.return_value = _completed(stdout=FORGE_SAMPLE)

        result = run_coverage_analysis(tmp_path, {}, {})
        assert result["notes"] != ""

    def test_skip_tools_saves_summary(self, tmp_path):
        out = tmp_path / "out"
        run_coverage_analysis(tmp_path, {}, {}, output_dir=out, skip_tools=True)
        summary = out / "raw" / "phase-3.3-summary.txt"
        assert summary.exists()


# ── happy-path-only → review targets ──────────────────────────────────────


class TestHappyPathReviewTargets:
    def test_happy_path_added_to_targets(self):
        happy = [{"file": "src/Pool.sol", "statement": 95.0, "branch": 20.0}]
        targets = prioritise_review_targets([], [], {}, happy)
        assert len(targets) == 1
        assert targets[0]["file"] == "src/Pool.sol"
        assert "happy-path-only" in targets[0]["reason"]
        assert targets[0]["priority"] == "high"

    def test_happy_path_critical_with_attack_surface(self):
        happy = [{"file": "src/Vault.sol", "statement": 90.0, "branch": 30.0}]
        attack_surface = {
            "attackSurface": [{"target": "src/Vault.sol", "priority": "high"}],
        }
        targets = prioritise_review_targets([], [], attack_surface, happy)
        assert len(targets) == 1
        assert targets[0]["priority"] == "critical"
        assert "high-priority target" in targets[0]["reason"]

    def test_happy_path_sensitive_pattern(self):
        happy = [{"file": "src/TokenVault.sol", "statement": 85.0, "branch": 25.0}]
        targets = prioritise_review_targets([], [], {}, happy)
        assert len(targets) == 1
        assert targets[0]["priority"] == "high"
        assert "sensitive pattern" in targets[0]["reason"]

    def test_happy_path_deduped_with_zero_coverage(self):
        zero = ["src/A.sol"]
        happy = [{"file": "src/A.sol", "statement": 90.0, "branch": 10.0}]
        targets = prioritise_review_targets(zero, [], {}, happy)
        # A.sol should only appear once (from zero coverage)
        files = [t["file"] for t in targets]
        assert files.count("src/A.sol") == 1

    def test_happy_path_none_backward_compat(self):
        targets = prioritise_review_targets([], [], {})
        assert targets == []

    @patch("audit_core.phases.p3_automated_triage.coverage_analysis.run")
    @patch("audit_core.phases.p3_automated_triage.coverage_analysis.which")
    def test_happy_path_in_orchestrator_review_targets(self, mock_which, mock_run, tmp_path):
        mock_which.return_value = True
        (tmp_path / "foundry.toml").write_text("[profile.default]\n")
        # Pool.sol: stmt=90% branch=20% → happy-path-only candidate
        sample = "| src/Pool.sol | 90.00% (9/10) | 90.00% (9/10) | 20.00% (1/5) | 90.00% (9/10) |"
        mock_run.return_value = _completed(stdout=sample)

        result = run_coverage_analysis(tmp_path, {}, {})
        assert len(result["happyPathOnly"]) == 1
        # The happy-path file should now appear in review targets
        target_files = [t["file"] for t in result["reviewTargets"]]
        assert "src/Pool.sol" in target_files


# ── identify_happy_path_only thresholds ──────────────────────────────────


class TestHappyPathThresholds:
    def _records(self, stmt: float, branch: float) -> list[dict]:
        return [{"file": "A.sol", "line": stmt, "statement": stmt, "branch": branch, "function": 100.0}]

    def test_defaults_match_original_behavior(self):
        # stmt=90 branch=20 → match with defaults (>80, <40)
        assert len(identify_happy_path_only(self._records(90.0, 20.0))) == 1
        # stmt=70 branch=20 → no match (stmt ≤ 80)
        assert len(identify_happy_path_only(self._records(70.0, 20.0))) == 0
        # stmt=90 branch=50 → no match (branch ≥ 40)
        assert len(identify_happy_path_only(self._records(90.0, 50.0))) == 0

    def test_custom_statement_threshold(self):
        # stmt=65 would fail default (80) but pass custom (60)
        result = identify_happy_path_only(self._records(65.0, 20.0), statement_threshold=60.0)
        assert len(result) == 1

    def test_custom_branch_threshold(self):
        # branch=45 would fail default (<40) but pass custom (<50)
        result = identify_happy_path_only(self._records(90.0, 45.0), branch_threshold=50.0)
        assert len(result) == 1

    def test_both_custom_thresholds(self):
        result = identify_happy_path_only(
            self._records(55.0, 25.0),
            statement_threshold=50.0,
            branch_threshold=30.0,
        )
        assert len(result) == 1

    def test_boundary_not_included(self):
        # Exactly at thresholds — should NOT match (> and < are strict)
        assert len(identify_happy_path_only(self._records(80.0, 40.0))) == 0


# ═══════════════════════════════════════════════════════════════════════════
# Soroban / Rust coverage support
# ═══════════════════════════════════════════════════════════════════════════

from audit_core.phases.p3_automated_triage.coverage_analysis import (
    _matches_soroban_sensitive_pattern,
    _parse_cargo_mutants_json,
    _parse_gambit_json,
    compute_mutation_score,
    find_uncovered_custody_contracts,
    parse_tarpaulin_json,
    run_cargo_mutants,
    run_cargo_tarpaulin,
    run_forge_snapshot,
    run_gambit,
)

MOD = "audit_core.phases.p3_automated_triage.coverage_analysis"


class TestRunForgeSnapshot:
    @patch(f"{MOD}.run")
    def test_passes_json_flag(self, mock_run, tmp_path: Path):
        # #1059: forge snapshot must run with --json — the text table folds the
        # `[PASS]` prefix into the test name.
        mock_run.return_value = _completed(
            stdout=json.dumps({"testFoo()": 12345}), rc=0)
        result = run_forge_snapshot(tmp_path, output_dir=tmp_path)
        cmd = mock_run.call_args[0][0]
        assert "--json" in cmd
        assert result["totalTests"] == 1


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content)


# ── Soroban sensitive patterns ─────────────────────────────────────────────


class TestSorobanSensitivePatterns:
    def test_token_matches(self):
        assert _matches_soroban_sensitive_pattern("src/token.rs")

    def test_vault_matches(self):
        assert _matches_soroban_sensitive_pattern("contracts/vault_contract.rs")

    def test_admin_matches(self):
        assert _matches_soroban_sensitive_pattern("src/admin.rs")

    def test_auth_matches(self):
        assert _matches_soroban_sensitive_pattern("src/auth_module.rs")

    def test_upgrade_matches(self):
        assert _matches_soroban_sensitive_pattern("src/upgrade.rs")

    def test_storage_matches(self):
        assert _matches_soroban_sensitive_pattern("src/storage_manager.rs")

    def test_ttl_matches(self):
        assert _matches_soroban_sensitive_pattern("src/ttl_extension.rs")

    def test_utils_no_match(self):
        assert not _matches_soroban_sensitive_pattern("src/utils.rs")

    def test_helpers_no_match(self):
        assert not _matches_soroban_sensitive_pattern("src/helpers.rs")

    def test_case_insensitive(self):
        assert _matches_soroban_sensitive_pattern("src/TOKEN_CONTRACT.rs")


# ── parse_tarpaulin_json ──────────────────────────────────────────────────


TARPAULIN_SAMPLE = json.dumps([{
    "files": [
        {"path": "src/lib.rs", "covered": 8, "coverable": 10},
        {"path": "src/admin.rs", "covered": 0, "coverable": 5},
        {"path": "src/token.rs", "covered": 15, "coverable": 20},
    ],
}])


class TestParseTarpaulinJson:
    def test_basic(self):
        records = parse_tarpaulin_json(TARPAULIN_SAMPLE)
        assert len(records) == 3

    def test_file_names(self):
        records = parse_tarpaulin_json(TARPAULIN_SAMPLE)
        files = [r["file"] for r in records]
        assert "src/lib.rs" in files
        assert "src/admin.rs" in files

    def test_coverage_values(self):
        records = parse_tarpaulin_json(TARPAULIN_SAMPLE)
        lib = [r for r in records if r["file"] == "src/lib.rs"][0]
        assert lib["line"] == 80.0
        assert lib["statement"] == 80.0
        assert lib["function"] == 80.0

    def test_zero_coverage(self):
        records = parse_tarpaulin_json(TARPAULIN_SAMPLE)
        admin = [r for r in records if r["file"] == "src/admin.rs"][0]
        assert admin["line"] == 0.0

    def test_branch_always_zero(self):
        records = parse_tarpaulin_json(TARPAULIN_SAMPLE)
        for r in records:
            assert r["branch"] == 0.0

    def test_empty_input(self):
        assert parse_tarpaulin_json("") == []

    def test_invalid_json(self):
        assert parse_tarpaulin_json("not json") == []

    def test_flat_dict_format(self):
        raw = json.dumps({"files": [
            {"path": "src/lib.rs", "covered": 5, "coverable": 10},
        ]})
        records = parse_tarpaulin_json(raw)
        assert len(records) == 1
        assert records[0]["line"] == 50.0

    def test_flat_list_of_entries(self):
        raw = json.dumps([
            {"path": "src/lib.rs", "covered": 3, "coverable": 10},
        ])
        records = parse_tarpaulin_json(raw)
        assert len(records) == 1

    def test_zero_coverable(self):
        raw = json.dumps([{"files": [
            {"path": "src/empty.rs", "covered": 0, "coverable": 0},
        ]}])
        records = parse_tarpaulin_json(raw)
        assert len(records) == 1
        assert records[0]["line"] == 0.0

    def test_classify_zero_on_tarpaulin(self):
        records = parse_tarpaulin_json(TARPAULIN_SAMPLE)
        zero = classify_zero_coverage(records)
        assert "src/admin.rs" in zero
        assert "src/lib.rs" not in zero


# ── _parse_cargo_mutants_json ─────────────────────────────────────────────


class TestParseCargoMutantsJson:
    def test_empty(self):
        assert _parse_cargo_mutants_json("") == []

    def test_outcomes_format(self):
        raw = json.dumps({"outcomes": [
            {
                "scenario": {"mutant": {
                    "source_file": "src/lib.rs",
                    "line": 42,
                    "genre": "BinaryOperator",
                }},
                "summary": "CaughtMutant",
            },
            {
                "scenario": {"mutant": {
                    "source_file": "src/lib.rs",
                    "line": 50,
                    "genre": "UnaryOperator",
                }},
                "summary": "Missed",
            },
        ]})
        result = _parse_cargo_mutants_json(raw)
        assert len(result) == 2
        assert result[0]["killed"] is True
        assert result[1]["killed"] is False

    def test_timeout_counts_as_killed(self):
        raw = json.dumps({"outcomes": [{
            "scenario": {"mutant": {"source_file": "src/lib.rs", "line": 1, "genre": "X"}},
            "summary": "Timeout",
        }]})
        result = _parse_cargo_mutants_json(raw)
        assert result[0]["killed"] is True

    def test_flat_list(self):
        raw = json.dumps([{
            "function": "transfer",
            "source_file": "src/token.rs",
            "line": 10,
            "genre": "Replace",
            "status": "CaughtMutant",
        }])
        result = _parse_cargo_mutants_json(raw)
        assert len(result) == 1
        assert result[0]["file"] == "src/token.rs"

    def test_mutation_score_integration(self):
        raw = json.dumps({"outcomes": [
            {"scenario": {"mutant": {"source_file": "src/lib.rs", "line": 1, "genre": "A"}}, "summary": "CaughtMutant"},
            {"scenario": {"mutant": {"source_file": "src/lib.rs", "line": 2, "genre": "B"}}, "summary": "CaughtMutant"},
            {"scenario": {"mutant": {"source_file": "src/lib.rs", "line": 3, "genre": "C"}}, "summary": "Missed"},
        ]})
        mutants = _parse_cargo_mutants_json(raw)
        score = compute_mutation_score(mutants)
        assert score["overallScore"] == pytest.approx(66.67, abs=0.01)
        assert len(score["files"]) == 1

    def test_string_scenario_does_not_crash(self):
        # #1058: a bare-string scenario (the baseline) must not raise.
        raw = json.dumps({"outcomes": [
            {"scenario": "Baseline", "summary": "Success"},
        ]})
        assert _parse_cargo_mutants_json(raw) == []

    def test_baseline_and_unviable_excluded_from_denominator(self):
        # #1058: baseline + Unviable mutants are not testable — they must not sit
        # in the denominator and deflate the score.
        raw = json.dumps({"outcomes": [
            {"scenario": "Baseline", "summary": "Success"},
            {"scenario": {"mutant": {"source_file": "src/lib.rs", "line": 5, "genre": "X"}}, "summary": "Unviable"},
            {"scenario": {"mutant": {"source_file": "src/lib.rs", "line": 1, "genre": "A"}}, "summary": "CaughtMutant"},
            {"scenario": {"mutant": {"source_file": "src/lib.rs", "line": 2, "genre": "B"}}, "summary": "Missed"},
        ]})
        result = _parse_cargo_mutants_json(raw)
        assert len(result) == 2  # only the caught + missed mutants
        score = compute_mutation_score(result)
        assert score["overallScore"] == pytest.approx(50.0, abs=0.01)


# ── _parse_gambit_json + unmeasured mutation score (#1019) ─────────────────


class TestGambitMutationScore:
    def test_gambit_mutants_have_no_verdict(self):
        # gambit mutate only generates mutants; its JSON has no "killed" key.
        raw = json.dumps([
            {"file": "C.sol", "line": 10, "name": "AOR"},
            {"file": "C.sol", "line": 20, "name": "ROR"},
        ])
        mutants = _parse_gambit_json(raw)
        assert len(mutants) == 2
        assert all(m["killed"] is None for m in mutants)

    def test_no_verdicts_reports_unmeasured_not_zero(self):
        # #1019: mutants generated but never executed must not fabricate a 0%
        # kill-rate — the score is reported as unmeasured instead.
        mutants = _parse_gambit_json(json.dumps([
            {"file": "C.sol", "line": 10, "name": "AOR"},
            {"file": "C.sol", "line": 20, "name": "ROR"},
        ]))
        score = compute_mutation_score(mutants)
        assert score["overallScore"] is None
        assert score["measured"] is False
        assert score["mutantsGenerated"] == 2

    def test_mixed_verdicts_score_only_over_executed(self):
        # A verdict-less mutant is excluded from the denominator; only executed
        # mutants count toward the kill-rate.
        mutants = [
            {"file": "C.sol", "line": 1, "type": "A", "killed": True},
            {"file": "C.sol", "line": 2, "type": "B", "killed": False},
            {"file": "C.sol", "line": 3, "type": "C", "killed": None},
        ]
        score = compute_mutation_score(mutants)
        assert score["measured"] is True
        assert score["overallScore"] == pytest.approx(50.0, abs=0.01)  # 1 of 2
        assert score["mutantsGenerated"] == 3


# ── run_cargo_tarpaulin (mocked) ──────────────────────────────────────────


class TestRunCargoTarpaulin:
    @patch(f"{MOD}.run")
    def test_json_output(self, mock_run, tmp_path: Path):
        mock_run.return_value = _completed(stdout="", rc=0)
        # Create tarpaulin JSON output file
        report = tmp_path / "tarpaulin-report.json"
        report.write_text(TARPAULIN_SAMPLE)
        records, lcov = run_cargo_tarpaulin(tmp_path, output_dir=tmp_path)
        assert len(records) == 3
        mock_run.assert_called_once()

    @patch(f"{MOD}.run")
    def test_lcov_fallback(self, mock_run, tmp_path: Path):
        mock_run.return_value = _completed(stdout="", rc=0)
        # No JSON, create LCOV file
        lcov_content = (
            "SF:src/lib.rs\n"
            "FN:1,transfer\n"
            "FNDA:5,transfer\n"
            "LF:10\nLH:8\n"
            "end_of_record\n"
        )
        lcov_path = tmp_path / "lcov.info"
        lcov_path.write_text(lcov_content)
        records, lcov_raw = run_cargo_tarpaulin(tmp_path, output_dir=tmp_path)
        assert lcov_raw == lcov_content

    @patch(f"{MOD}.run")
    def test_no_output(self, mock_run, tmp_path: Path):
        mock_run.return_value = _completed(stdout="", rc=1)
        records, lcov_raw = run_cargo_tarpaulin(tmp_path, output_dir=tmp_path)
        assert records == []
        assert lcov_raw == ""


# ── run_cargo_mutants (mocked) ────────────────────────────────────────────


class TestRunCargoMutants:
    @patch(f"{MOD}.run")
    def test_reads_outcomes_json(self, mock_run, tmp_path: Path):
        mock_run.return_value = _completed(stdout="", rc=0)
        mutants_dir = tmp_path / "mutants.out"
        mutants_dir.mkdir()
        outcomes = [
            {"scenario": {"mutant": {"source_file": "src/lib.rs", "line": 1, "genre": "A"}}, "summary": "CaughtMutant"},
            {"scenario": {"mutant": {"source_file": "src/lib.rs", "line": 2, "genre": "B"}}, "summary": "Missed"},
        ]
        (mutants_dir / "outcomes.json").write_text(json.dumps({"outcomes": outcomes}))
        result = run_cargo_mutants(tmp_path, output_dir=tmp_path)
        assert result["overallScore"] == 50.0

    @patch(f"{MOD}.run")
    def test_falls_back_to_stdout(self, mock_run, tmp_path: Path):
        stdout_data = json.dumps({"outcomes": [
            {"scenario": {"mutant": {"source_file": "src/lib.rs", "line": 1, "genre": "A"}}, "summary": "CaughtMutant"},
        ]})
        mock_run.return_value = _completed(stdout=stdout_data, rc=0)
        result = run_cargo_mutants(tmp_path, output_dir=tmp_path)
        assert result["overallScore"] == 100.0


# ── orchestrator Soroban dispatch ─────────────────────────────────────────


class TestRunCoverageAnalysisSoroban:
    def test_skip_tools_soroban(self, tmp_path: Path):
        fp = {"framework": "soroban"}
        result = run_coverage_analysis(tmp_path, fp, {}, skip_tools=True)
        assert result["tool"] == ""
        assert result["contractsScanned"] == 0

    @patch(f"{MOD}.which", return_value=None)
    def test_no_cargo_skip(self, mock_which, tmp_path: Path):
        fp = {"framework": "soroban"}
        result = run_coverage_analysis(tmp_path, fp, {})
        assert result["tool"] == ""

    @patch(f"{MOD}.run")
    @patch(f"{MOD}.which", return_value="/usr/bin/cargo")
    def test_runs_tarpaulin(self, mock_which, mock_run, tmp_path: Path):
        mock_run.return_value = _completed(stdout="", rc=0)
        report = tmp_path / "tarpaulin-report.json"
        report.write_text(TARPAULIN_SAMPLE)
        fp = {"framework": "soroban"}
        result = run_coverage_analysis(tmp_path, fp, {}, output_dir=tmp_path)
        assert result["tool"] == "cargo-tarpaulin"
        assert result["contractsScanned"] == 3

    @patch(f"{MOD}.run")
    @patch(f"{MOD}.which", return_value="/usr/bin/cargo")
    def test_zero_coverage_detected(self, mock_which, mock_run, tmp_path: Path):
        mock_run.return_value = _completed(stdout="", rc=0)
        report = tmp_path / "tarpaulin-report.json"
        report.write_text(TARPAULIN_SAMPLE)
        fp = {"framework": "soroban"}
        result = run_coverage_analysis(tmp_path, fp, {}, output_dir=tmp_path)
        assert "src/admin.rs" in result["zeroCoverage"]

    @patch(f"{MOD}.run")
    @patch(f"{MOD}.which", return_value="/usr/bin/cargo")
    def test_review_targets_populated(self, mock_which, mock_run, tmp_path: Path):
        mock_run.return_value = _completed(stdout="", rc=0)
        report = tmp_path / "tarpaulin-report.json"
        report.write_text(TARPAULIN_SAMPLE)
        fp = {"framework": "soroban"}
        result = run_coverage_analysis(tmp_path, fp, {}, output_dir=tmp_path)
        assert len(result["reviewTargets"]) >= 1

    @patch(f"{MOD}.run")
    @patch(f"{MOD}.which", return_value="/usr/bin/cargo")
    def test_soroban_skips_forge_and_hardhat(self, mock_which, mock_run, tmp_path: Path):
        mock_run.return_value = _completed(stdout="", rc=0)
        fp = {"framework": "soroban"}
        run_coverage_analysis(tmp_path, fp, {}, output_dir=tmp_path)
        # Verify forge/hardhat commands were NOT called
        for call in mock_run.call_args_list:
            cmd = call[0][0]
            assert cmd[0] != "forge"
            assert cmd[0] != "npx"

    @patch(f"{MOD}.run")
    @patch(f"{MOD}.which", return_value="/usr/bin/cargo")
    def test_soroban_mutation_testing(self, mock_which, mock_run, tmp_path: Path):
        """Verify cargo-mutants runs for Soroban repos."""
        mock_run.return_value = _completed(stdout="", rc=0)
        # tarpaulin output
        report = tmp_path / "tarpaulin-report.json"
        report.write_text(TARPAULIN_SAMPLE)
        # mutants output
        mutants_dir = tmp_path / "mutants.out"
        mutants_dir.mkdir()
        (mutants_dir / "outcomes.json").write_text(json.dumps({"outcomes": [
            {"scenario": {"mutant": {"source_file": "src/lib.rs", "line": 1, "genre": "A"}}, "summary": "CaughtMutant"},
        ]}))
        fp = {"framework": "soroban"}
        result = run_coverage_analysis(tmp_path, fp, {}, output_dir=tmp_path)
        assert result["mutationScore"]["overallScore"] == 100.0

    @patch(f"{MOD}.run")
    @patch(f"{MOD}.which", return_value="/usr/bin/cargo")
    def test_soroban_no_gas_snapshot(self, mock_which, mock_run, tmp_path: Path):
        """Gas snapshot should be skipped for Soroban."""
        mock_run.return_value = _completed(stdout="", rc=0)
        fp = {"framework": "soroban"}
        result = run_coverage_analysis(tmp_path, fp, {}, output_dir=tmp_path)
        assert result["gasSnapshot"] == {}

    @patch(f"{MOD}.run")
    @patch(f"{MOD}.which", return_value="/usr/bin/cargo")
    def test_soroban_lcov_function_level(self, mock_which, mock_run, tmp_path: Path):
        """Verify tarpaulin LCOV is used for function-level analysis."""
        mock_run.return_value = _completed(stdout="", rc=0)
        # tarpaulin JSON
        report = tmp_path / "tarpaulin-report.json"
        report.write_text(TARPAULIN_SAMPLE)
        # tarpaulin LCOV
        lcov_content = (
            "SF:src/lib.rs\n"
            "FN:1,transfer\n"
            "FNDA:0,transfer\n"
            "LF:10\nLH:0\n"
            "end_of_record\n"
        )
        (tmp_path / "lcov.info").write_text(lcov_content)
        fp = {"framework": "soroban"}
        result = run_coverage_analysis(tmp_path, fp, {}, output_dir=tmp_path)
        assert len(result["zeroCoverageFunctions"]) == 1
        assert result["zeroCoverageFunctions"][0]["function"] == "transfer"

    def test_soroban_notes(self, tmp_path: Path):
        fp = {"framework": "soroban"}
        result = run_coverage_analysis(tmp_path, fp, {}, skip_tools=True)
        assert result["notes"] == "No coverage data available"

    def test_solidity_unchanged(self, tmp_path: Path):
        """Ensure Solidity path still works when no tools available."""
        result = run_coverage_analysis(tmp_path, {}, {}, skip_tools=True)
        assert result["tool"] == ""
        assert result["notes"] == "No coverage data available"

    @patch(f"{MOD}.run")
    @patch(f"{MOD}.which", return_value="/usr/bin/cargo")
    def test_soroban_serializable(self, mock_which, mock_run, tmp_path: Path):
        mock_run.return_value = _completed(stdout="", rc=0)
        report = tmp_path / "tarpaulin-report.json"
        report.write_text(TARPAULIN_SAMPLE)
        fp = {"framework": "soroban"}
        result = run_coverage_analysis(tmp_path, fp, {}, output_dir=tmp_path)
        j = json.dumps(result)
        loaded = json.loads(j)
        assert loaded["tool"] == "cargo-tarpaulin"


# ═══════════════════════════════════════════════════════════════════════════
# #1852 regression tests
# ═══════════════════════════════════════════════════════════════════════════


class TestParseTarpaulinArrayPath:
    """#1852: `cargo tarpaulin --out Json` emits `path` as an array of segments.

    A list is unhashable, so the old ``path not in per_file`` raised
    ``TypeError: unhashable type: 'list'`` and aborted the Rust coverage phase.
    """

    def test_array_path_does_not_crash(self):
        raw = json.dumps([{"files": [
            {"path": ["src", "lib.rs"], "covered": 8, "coverable": 10},
        ]}])
        records = parse_tarpaulin_json(raw)
        assert len(records) == 1
        assert records[0]["file"] == os.path.join("src", "lib.rs")
        assert records[0]["line"] == 80.0

    def test_absolute_array_path(self):
        raw = json.dumps([{"files": [
            {"path": ["/", "home", "user", "src", "admin.rs"],
             "covered": 0, "coverable": 5},
        ]}])
        records = parse_tarpaulin_json(raw)
        assert len(records) == 1
        assert records[0]["file"] == os.path.join(
            "/", "home", "user", "src", "admin.rs")
        assert records[0]["line"] == 0.0

    def test_empty_array_path_skipped(self):
        raw = json.dumps([{"files": [
            {"path": [], "covered": 1, "coverable": 2},
        ]}])
        assert parse_tarpaulin_json(raw) == []

    def test_string_path_still_works(self):
        # String paths (older tarpaulin / the bundled fixture) still parse.
        records = parse_tarpaulin_json(TARPAULIN_SAMPLE)
        assert len(records) == 3


class TestSorobanSensitiveWiring:
    """#1852: Soroban-sensitive `.rs` files must be routed through the Soroban
    pattern set so admin/auth/ttl/upgrade rank critical, not plain high."""

    def test_admin_rs_zero_coverage_is_critical(self):
        targets = prioritise_review_targets(["src/admin.rs"], [], {})
        assert targets[0]["priority"] == "critical"
        assert "sensitive pattern" in targets[0]["reason"]

    @pytest.mark.parametrize("fname", [
        "src/auth.rs", "src/ttl.rs", "src/upgrade.rs", "src/storage.rs",
    ])
    def test_soroban_sensitive_files_critical(self, fname):
        targets = prioritise_review_targets([fname], [], {})
        assert targets[0]["priority"] == "critical"

    def test_non_sensitive_rs_stays_high(self):
        targets = prioritise_review_targets(["src/utils.rs"], [], {})
        assert targets[0]["priority"] == "high"

    def test_solidity_uses_solidity_patterns(self):
        # `admin` is NOT a Solidity sensitive pattern → a .sol admin file stays
        # high, proving the routing is by extension, not a merged set.
        targets = prioritise_review_targets(["src/Admin.sol"], [], {})
        assert targets[0]["priority"] == "high"

    @patch(f"{MOD}.run")
    @patch(f"{MOD}.which", return_value="/usr/bin/cargo")
    def test_admin_rs_critical_in_orchestrator(self, mock_which, mock_run, tmp_path):
        mock_run.return_value = _completed(stdout="", rc=0)
        (tmp_path / "tarpaulin-report.json").write_text(TARPAULIN_SAMPLE)
        result = run_coverage_analysis(
            tmp_path, {"framework": "soroban"}, {}, output_dir=tmp_path)
        admin = [t for t in result["reviewTargets"] if t["file"] == "src/admin.rs"]
        assert admin and admin[0]["priority"] == "critical"


class TestExcludeTestMockPaths:
    """#1852: test/mock/script files are not production blind spots and must not
    inflate the zero-coverage / low-branch / happy-path counts or targets."""

    def test_classify_zero_excludes_test_and_mock(self):
        records = [
            {"file": "src/Vault.sol", "line": 0.0, "statement": 0.0,
             "branch": 0.0, "function": 0.0},
            {"file": "test/VaultTest.sol", "line": 0.0, "statement": 0.0,
             "branch": 0.0, "function": 0.0},
            {"file": "src/mocks/MockToken.sol", "line": 0.0, "statement": 0.0,
             "branch": 0.0, "function": 0.0},
        ]
        assert classify_zero_coverage(records) == ["src/Vault.sol"]

    def test_classify_low_branch_excludes_test(self):
        records = [
            {"file": "src/Pool.sol", "line": 90.0, "function": 90.0,
             "branch": 20.0, "statement": 90.0, "hasBranch": True},
            {"file": "test/PoolTest.sol", "line": 90.0, "function": 90.0,
             "branch": 20.0, "statement": 90.0, "hasBranch": True},
        ]
        assert [e["contract"] for e in classify_low_branch(records)] == ["src/Pool.sol"]

    def test_happy_path_excludes_mock(self):
        records = [
            {"file": "src/Pool.sol", "line": 90.0, "statement": 90.0,
             "branch": 20.0, "function": 90.0},
            {"file": "src/mocks/MockPool.sol", "line": 90.0, "statement": 90.0,
             "branch": 20.0, "function": 90.0},
        ]
        assert [e["file"] for e in identify_happy_path_only(records)] == ["src/Pool.sol"]

    def test_prioritise_skips_test_paths(self):
        targets = prioritise_review_targets(
            ["test/Foo.sol", "script/Deploy.sol", "src/Vault.sol"], [], {})
        files = [t["file"] for t in targets]
        assert files == ["src/Vault.sol"]

    @patch(f"{MOD}.run")
    @patch(f"{MOD}.which", return_value=True)
    def test_orchestrator_counts_not_inflated(self, mock_which, mock_run, tmp_path):
        (tmp_path / "foundry.toml").write_text("[profile.default]\n")
        # src/Token.sol is covered, so this is a real measurement: an all-zero
        # table is the signature of a runner that executed no tests, and is now
        # reported as unmeasured rather than as zero coverage. (#3417)
        sample = (
            "| src/Vault.sol   | 0.00% (0/5) | 0.00% (0/5) | 0.00% (0/2) | 0.00% (0/2) |\n"
            "| src/Token.sol   | 80.00% (4/5) | 80.00% (4/5) | 50.00% (1/2) | 50.00% (1/2) |\n"
            "| test/VaultT.sol | 0.00% (0/5) | 0.00% (0/5) | 0.00% (0/2) | 0.00% (0/2) |\n"
        )
        mock_run.return_value = _completed(stdout=sample)
        result = run_coverage_analysis(tmp_path, {}, {}, output_dir=tmp_path)
        assert result["zeroCoverage"] == ["src/Vault.sol"]
        assert result["summary"]["zeroCoverageCount"] == 1


class TestLowBranchHappyPathDisjoint:
    """#1852: happy-path-only is a subset of low-branch; the two output lists and
    their summary counts must not double-count the same file."""

    @patch(f"{MOD}.run")
    @patch(f"{MOD}.which", return_value=True)
    def test_no_double_count(self, mock_which, mock_run, tmp_path):
        # src/Pool.sol: stmt 95%, branch 20% → both low-branch (<50) and
        # happy-path-only (stmt>80, branch<40).
        (tmp_path / "foundry.toml").write_text("[profile.default]\n")
        sample = ("| src/Pool.sol | 95.00% (19/20) | 95.00% (19/20) "
                  "| 20.00% (1/5) | 100.00% (2/2) |")
        mock_run.return_value = _completed(stdout=sample)
        result = run_coverage_analysis(tmp_path, {}, {}, output_dir=tmp_path)

        low_files = {e["contract"] for e in result["lowBranchCoverage"]}
        happy_files = {e["file"] for e in result["happyPathOnly"]}
        assert low_files.isdisjoint(happy_files)
        assert "src/Pool.sol" in happy_files
        assert "src/Pool.sol" not in low_files
        assert result["summary"]["lowBranchCount"] == 0
        assert result["summary"]["happyPathOnlyCount"] == 1


class TestGambitStaleResults:
    """#1852: gambit writes to a fixed gambit_out/gambit_results.json; a later
    target that fails without regenerating it must not re-count the previous
    target's mutants."""

    def test_failed_second_run_does_not_recount(self, tmp_path):
        gambit_dir = tmp_path / "gambit_out"
        results = gambit_dir / "gambit_results.json"
        first = json.dumps([{"file": "A.sol", "line": 1, "name": "AOR"}])

        calls = {"n": 0}

        def side_effect(cmd, cwd, timeout=300):
            calls["n"] += 1
            if calls["n"] == 1:
                gambit_dir.mkdir(parents=True, exist_ok=True)
                results.write_text(first)
            # second call simulates a failed run: results.json is NOT rewritten
            return _completed(stdout="", rc=0)

        with patch(f"{MOD}.run", side_effect=side_effect):
            result = run_gambit(tmp_path, ["A.sol", "B.sol"], output_dir=tmp_path)
        assert result["mutantsGenerated"] == 1


class TestFindUncoveredCustody:
    """#1852: custody intersection must anchor on `/` boundaries — a bare
    string-suffix match reports unrelated files (MyToken.sol vs Token.sol)."""

    def test_no_false_positive_on_suffix(self):
        coverage = {"zeroCoverage": ["src/MyToken.sol"]}
        value_flow = {"valueCustody": {"direct": ["Token.sol"], "accountingOnly": []}}
        assert find_uncovered_custody_contracts(coverage, value_flow) == []

    def test_matches_real_subpath(self):
        coverage = {"zeroCoverage": ["src/vault/Token.sol"]}
        value_flow = {"valueCustody": {"direct": ["Token.sol"], "accountingOnly": []}}
        assert find_uncovered_custody_contracts(coverage, value_flow) == [
            {"file": "src/vault/Token.sol", "custodyType": "direct"}]

    def test_exact_match(self):
        coverage = {"zeroCoverage": ["src/Vault.sol"]}
        value_flow = {"valueCustody": {"direct": ["src/Vault.sol"], "accountingOnly": []}}
        assert find_uncovered_custody_contracts(coverage, value_flow) == [
            {"file": "src/Vault.sol", "custodyType": "direct"}]

    def test_reverse_subpath(self):
        coverage = {"zeroCoverage": ["Token.sol"]}
        value_flow = {"valueCustody": {"direct": ["src/Token.sol"], "accountingOnly": []}}
        assert find_uncovered_custody_contracts(coverage, value_flow) == [
            {"file": "Token.sol", "custodyType": "direct"}]

    def test_accounting_custody(self):
        coverage = {"zeroCoverage": ["src/Ledger.sol"]}
        value_flow = {"valueCustody": {"direct": [], "accountingOnly": ["Ledger.sol"]}}
        assert find_uncovered_custody_contracts(coverage, value_flow) == [
            {"file": "src/Ledger.sol", "custodyType": "accounting"}]

    def test_excludes_test_paths(self):
        coverage = {"zeroCoverage": ["test/MockVault.sol"]}
        value_flow = {"valueCustody": {"direct": ["test/MockVault.sol"], "accountingOnly": []}}
        assert find_uncovered_custody_contracts(coverage, value_flow) == []


# ═══════════════════════════════════════════════════════════════════════════
# #1852 follow-up: `_is_production_path` must anchor test/tests/script on `/`
# boundaries — the bare substring test wrongly classified `latest/` /
# `greatest/` / `attest/` / `contest/` as `test/` dirs and silently dropped the
# production files under them.
# ═══════════════════════════════════════════════════════════════════════════

from audit_core.phases.p3_automated_triage.coverage_analysis import (
    _is_production_path,
)


class TestIsProductionPathSegmentAnchored:
    @pytest.mark.parametrize("path", [
        "src/latest/Vault.sol",
        "src/greatest/Pool.sol",
        "contracts/attest/Attestor.sol",
        "src/contest/Contest.sol",
    ])
    def test_latest_style_dirs_are_production(self, path):
        # A directory that merely *contains* the letters "test" is not a test
        # dir; the file under it is production and must be kept.
        assert _is_production_path(path) is True

    @pytest.mark.parametrize("path", [
        "test/VaultTest.sol",
        "tests/PoolTest.sol",
        "script/Deploy.sol",
        "src/mocks/MockToken.sol",
        "src/MockToken.sol",
    ])
    def test_real_non_production_still_excluded(self, path):
        # Guard the ORIGINAL #1852 fix: genuine test/mock/script paths stay
        # excluded after the segment-anchoring change.
        assert _is_production_path(path) is False

    def test_classify_zero_keeps_latest_dir_file(self):
        # Exact reproduction: a zero-coverage production file under a `latest/`
        # directory must not be dropped from the zero-coverage list.
        records = [{"file": "src/latest/Vault.sol", "line": 0.0,
                    "statement": 0.0, "branch": 0.0, "function": 0.0}]
        assert classify_zero_coverage(records) == ["src/latest/Vault.sol"]

    def test_prioritise_keeps_latest_dir_file(self):
        # And it must still surface as a review target rather than being
        # silently filtered as non-production.
        targets = prioritise_review_targets(["src/latest/Vault.sol"], [], {})
        assert [t["file"] for t in targets] == ["src/latest/Vault.sol"]


# ═══════════════════════════════════════════════════════════════════════════
# #2618 / #2773 / #2774 / #2783 regression tests
# ═══════════════════════════════════════════════════════════════════════════

from audit_core.phases.p3_automated_triage.coverage_analysis import (
    _gambit_target_files,
    _resolve_framework,
    classify_zero_coverage_functions,
)


class TestFrameworkRouting:
    """#2618: the framework was read off fingerprint.json with an `environment`
    fallback neither caller supplies, so the Soroban / hardhat-first branches of
    the orchestrator were unreachable."""

    @patch(f"{MOD}.run")
    @patch(f"{MOD}.which", return_value="/usr/bin/cargo")
    def test_environment_json_routes_to_soroban(self, mock_which, mock_run, tmp_path):
        # A Soroban target whose framework is recorded only in p1's
        # environment.json took the Solidity path (forge/hardhat, no tarpaulin,
        # no cargo-mutants) and reported no coverage at all. (#2618)
        out = tmp_path / "audit-output"
        _write(out / "p1_fingerprinting" / "environment.json",
               json.dumps({"framework": "soroban"}))
        p3 = out / "p3_automated_triage"
        _write(p3 / "tarpaulin-report.json", TARPAULIN_SAMPLE)
        mock_run.return_value = _completed(stdout="", rc=0)

        result = run_coverage_analysis(tmp_path, {}, {}, output_dir=p3)
        assert result["tool"] == "cargo-tarpaulin"
        for call in mock_run.call_args_list:
            assert call[0][0][0] not in ("forge", "npx")

    def test_scope_json_target_framework_is_honoured(self, tmp_path):
        # scope.json's target.framework is the third fallback the sibling
        # analyzers already honour (#1010); this module had no fallback. (#2618)
        out = tmp_path / "audit-output"
        _write(out / "p0_scoping" / "scope.json",
               json.dumps({"target": {"framework": "Soroban"}}))
        assert _resolve_framework(
            tmp_path, {}, None, out / "p3_automated_triage") == "soroban"

    def test_repo_config_detected_without_artefacts(self, tmp_path):
        # With no upstream artefacts at all the repo's own config files must
        # still route the phase. (#2618)
        (tmp_path / "hardhat.config.js").write_text("module.exports = {};")
        assert _resolve_framework(tmp_path, {}, None, None) == "hardhat"

    def test_malformed_upstream_degrades(self, tmp_path):
        # An explicit `"target": null` and an unparseable environment.json must
        # degrade to repo detection, never raise. (#2618)
        out = tmp_path / "audit-output"
        _write(out / "p0_scoping" / "scope.json", json.dumps({"target": None}))
        _write(out / "p1_fingerprinting" / "environment.json", "{not json")
        assert _resolve_framework(
            tmp_path, {}, None, out / "p3_automated_triage") == "unknown"

    @patch(f"{MOD}.run")
    @patch(f"{MOD}.which", return_value=True)
    def test_hardhat_repo_tries_hardhat_first(self, mock_which, mock_run, tmp_path):
        # A hardhat repo ran `forge coverage` first and only reached hardhat as
        # a failure fallback, wasting a 10-minute build. (#2618)
        (tmp_path / "hardhat.config.js").write_text("module.exports = {};")
        mock_run.return_value = _completed(stdout=HH_SAMPLE, rc=0)
        result = run_coverage_analysis(tmp_path, {}, {}, output_dir=tmp_path)
        assert result["tool"] == "hardhat"
        assert mock_run.call_args_list[0][0][0][0] == "npx"


class TestGambitTargetFilter:
    """#2773: the gambit target filter used a bare substring test, so production
    directories whose name merely contains "test" were never mutation-tested."""

    def test_attest_style_dirs_are_targets(self, tmp_path):
        # `src/attest/` and `src/latest/` are production code; the old
        # `"test/" in rel` check silently dropped them from mutation
        # testing, while genuine test/mock/vendored trees stay out. (#2773)
        for rel in ("src/attest/Attestor.sol", "src/latest/Vault.sol",
                    "test/VaultTest.t.sol", "script/Deploy.s.sol",
                    "lib/forge-std/src/Test.sol",
                    "node_modules/@oz/Ownable.sol",
                    "src/mocks/MockToken.sol"):
            _write(tmp_path / rel, "// x")
        assert _gambit_target_files(tmp_path) == [
            "src/attest/Attestor.sol",
            "src/latest/Vault.sol",
        ]

    @patch(f"{MOD}.run_gambit", return_value={})
    @patch(f"{MOD}.run")
    @patch(f"{MOD}.which")
    def test_orchestrator_mutates_attest_dir(
        self, mock_which, mock_run, mock_gambit, tmp_path,
    ):
        # End to end: the orchestrator must hand `src/attest/` to gambit and
        # keep the vendored `lib/` tree out. (#2773)
        mock_which.side_effect = (
            lambda b: "/usr/bin/gambit" if b == "gambit" else None
        )
        _write(tmp_path / "src/attest/Attestor.sol", "// x")
        _write(tmp_path / "lib/forge-std/src/Test.sol", "// x")
        run_coverage_analysis(tmp_path, {}, {}, output_dir=tmp_path)
        assert mock_gambit.call_args[0][1] == ["src/attest/Attestor.sol"]


class TestZeroCoverageFunctionsProductionOnly:
    """#2774: `classify_zero_coverage_functions` was the only blind-spot
    classifier without the `_is_production_path` filter."""

    def test_excludes_test_mock_and_script_functions(self):
        # An unexercised `setUp()` in test/ or a mock's `mint()` is not a
        # production review blind spot; counting them buried the one real
        # uncovered function in noise. (#2774)
        records = [
            {"file": "src/Vault.sol", "function": "withdraw", "line": 20,
             "hits": 0},
            {"file": "test/VaultTest.sol", "function": "setUp", "line": 5,
             "hits": 0},
            {"file": "src/mocks/MockToken.sol", "function": "mint", "line": 8,
             "hits": 0},
            {"file": "script/Deploy.s.sol", "function": "run", "line": 3,
             "hits": 0},
        ]
        assert [r["function"] for r in classify_zero_coverage_functions(records)] \
            == ["withdraw"]

    @patch(f"{MOD}.run")
    @patch(f"{MOD}.which", return_value=True)
    def test_orchestrator_count_not_inflated(self, mock_which, mock_run, tmp_path):
        # summary.zeroCoverageFunctionCount must count production functions
        # only, like every other blind-spot count. (#2774)
        (tmp_path / "foundry.toml").write_text("[profile.default]\n")
        (tmp_path / "lcov.info").write_text(
            "SF:src/Vault.sol\nFN:20,withdraw\nFNDA:0,withdraw\nLF:12\nLH:0\n"
            "end_of_record\n"
            "SF:test/Covered.sol\nFN:9,t\nFNDA:3,t\nLF:4\nLH:4\n"
            "end_of_record\n"
            "SF:test/VaultTest.sol\nFN:5,setUp\nFNDA:0,setUp\nLF:4\nLH:0\n"
            "end_of_record\n"
        )
        # A real measurement, so the function-level classification is reported:
        # an unmeasured run contributes no zero-coverage functions. (#3417)
        mock_run.return_value = _completed(
            stdout="| src/Vault.sol | 40.00% (2/5) | 40.00% (2/5) "
                   "| 25.00% (1/4) | 50.00% (1/2) |",
            rc=0)
        result = run_coverage_analysis(tmp_path, {}, {}, output_dir=tmp_path)
        assert result["summary"]["zeroCoverageFunctionCount"] == 1
        assert result["zeroCoverageFunctions"][0]["file"] == "src/Vault.sol"


class TestTarpaulinZeroCoverableSentinel:
    """#2783: a file with 0 coverable lines was reported at 0.0% and flagged as a
    zero-coverage blind spot — the 0/0 sentinel `hasBranch` already solved."""

    def test_zero_coverable_marked_has_lines_false(self):
        # tarpaulin reports covered=0/coverable=0 for a file with nothing to
        # cover; the record must carry the sentinel, not a bare 0.0%. (#2783)
        raw = json.dumps({"files": [
            {"path": ["src", "lib.rs"], "covered": 0, "coverable": 0},
            {"path": ["src", "vault.rs"], "covered": 8, "coverable": 10},
        ]})
        by_file = {r["file"]: r for r in parse_tarpaulin_json(raw)}
        assert by_file[os.path.join("src", "lib.rs")]["hasLines"] is False
        assert by_file[os.path.join("src", "vault.rs")]["hasLines"] is True

    def test_nothing_to_cover_is_not_a_blind_spot(self):
        # Exact reproduction: `src/lib.rs` (0/0) was classified as a
        # zero-coverage review target alongside the genuinely untested
        # `src/vault.rs`. (#2783)
        raw = json.dumps({"files": [
            {"path": ["src", "lib.rs"], "covered": 0, "coverable": 0},
            {"path": ["src", "vault.rs"], "covered": 0, "coverable": 5},
        ]})
        zero = classify_zero_coverage(parse_tarpaulin_json(raw))
        assert zero == [os.path.join("src", "vault.rs")]

    def test_lcov_lines_found_zero_not_flagged(self):
        # Same sentinel via LCOV's `LF:0` — an interface with no coverable
        # lines is not an untested contract. (#2783)
        records = [
            {"file": "src/IVault.sol", "line": 0.0, "statement": 0.0,
             "branch": -1.0, "function": 0.0, "lf": 0, "brf": 0},
            {"file": "src/Vault.sol", "line": 0.0, "statement": 0.0,
             "branch": -1.0, "function": 0.0, "lf": 12, "brf": 0},
        ]
        assert classify_zero_coverage(records) == ["src/Vault.sol"]



# ── #3417: unmeasured is not zero ───────────────────────────────────────────


class TestUnmeasuredCoverageIsNotZeroCoverage:
    """`forge coverage` on a Hardhat project with no Foundry setup.

    The reported artifact recorded `tool: "forge"`, 3 contracts flagged
    zeroCoverage, 38 functions listed individually by name and line, and 2 loci
    promoted to `priority: "critical"` *because of* the zero — for a target whose
    16 passing Hardhat tests exercise all three contracts. It did not merely fail
    to inform, it actively misinformed, and then acted on the misinformation.
    """

    ALL_ZERO = (
        "| contracts/Auction.sol | 0.00% (0/5) | 0.00% (0/5) | 0.00% (0/2) | 0.00% (0/2) |\n"
        "| contracts/Basket.sol  | 0.00% (0/9) | 0.00% (0/9) | 0.00% (0/4) | 0.00% (0/4) |\n"
    )

    @patch(f"{MOD}.run")
    @patch(f"{MOD}.which", return_value=True)
    def test_forge_does_not_run_without_a_foundry_project(
        self, mock_which, mock_run, tmp_path,
    ):
        (tmp_path / "hardhat.config.ts").write_text("export default {}")
        mock_run.return_value = _completed(stdout=self.ALL_ZERO)
        run_coverage_analysis(tmp_path, {}, {}, output_dir=tmp_path)
        assert not any(
            call.args and call.args[0] and call.args[0][0] == "forge"
            and "coverage" in call.args[0]
            for call in mock_run.call_args_list
        ), "forge coverage ran on a project with no foundry.toml"

    @patch(f"{MOD}.run")
    @patch(f"{MOD}.which", return_value=True)
    def test_an_all_zero_table_is_unmeasured(self, mock_which, mock_run, tmp_path):
        # A test suite that runs covers something. All-zero across every
        # contract is a runner that found no tests, i.e. 0 of 0, not 0 of N.
        (tmp_path / "foundry.toml").write_text("[profile.default]\n")
        mock_run.return_value = _completed(stdout=self.ALL_ZERO)
        result = run_coverage_analysis(tmp_path, {}, {}, output_dir=tmp_path)

        assert result["measured"] is False
        assert result["zeroCoverage"] == []
        assert result["summary"]["zeroCoverageCount"] == 0
        assert "UNKNOWN, not zero" in result["coverageLimitation"]

    @patch(f"{MOD}.run")
    @patch(f"{MOD}.which", return_value=True)
    def test_no_critical_review_target_is_manufactured(
        self, mock_which, mock_run, tmp_path,
    ):
        # A critical-priority review target invented from a measurement that
        # never happened competes for p4 hours against loci ranked on real
        # evidence.
        (tmp_path / "foundry.toml").write_text("[profile.default]\n")
        mock_run.return_value = _completed(stdout=self.ALL_ZERO)
        attack_surface = {"attackSurface": [
            {"target": "contracts/Auction.sol", "entryFunctions": ["settleAuction"]}]}
        result = run_coverage_analysis(
            tmp_path, {}, attack_surface, output_dir=tmp_path)

        assert result["reviewTargets"] == []
        assert result["summary"]["criticalTargets"] == 0

    @patch(f"{MOD}.run")
    @patch(f"{MOD}.which", return_value=True)
    def test_the_zero_coverage_functions_are_withheld_too(
        self, mock_which, mock_run, tmp_path,
    ):
        # The 38 individually-named functions were the most convincing part of
        # a measurement that never happened.
        (tmp_path / "foundry.toml").write_text("[profile.default]\n")
        (tmp_path / "lcov.info").write_text(
            "SF:contracts/Auction.sol\nFN:20,settleAuction\n"
            "FNDA:0,settleAuction\nLF:12\nLH:0\nend_of_record\n")
        mock_run.return_value = _completed(stdout=self.ALL_ZERO)
        result = run_coverage_analysis(tmp_path, {}, {}, output_dir=tmp_path)

        assert result["zeroCoverageFunctions"] == []
        assert result["summary"]["zeroCoverageFunctionCount"] == 0

    @patch(f"{MOD}.run")
    @patch(f"{MOD}.which", return_value=True)
    def test_a_real_measurement_still_reports_its_zeroes(
        self, mock_which, mock_run, tmp_path,
    ):
        # The distinction must not swallow a genuine zero-coverage finding.
        (tmp_path / "foundry.toml").write_text("[profile.default]\n")
        mixed = (
            "| src/Vault.sol  | 0.00% (0/5) | 0.00% (0/5) | 0.00% (0/2) | 0.00% (0/2) |\n"
            "| src/Token.sol  | 90.00% (9/10) | 90.00% (9/10) | 80.00% (4/5) | 90.00% (9/10) |\n"
        )
        mock_run.return_value = _completed(stdout=mixed)
        result = run_coverage_analysis(tmp_path, {}, {}, output_dir=tmp_path)

        assert result["measured"] is True
        assert result["coverageLimitation"] == ""
        assert result["zeroCoverage"] == ["src/Vault.sol"]

    def test_skip_tools_is_unmeasured_not_zero(self, tmp_path):
        result = run_coverage_analysis(tmp_path, {}, {}, skip_tools=True)
        assert result["measured"] is False
        assert "--skip-tools" in result["coverageLimitation"]

    @patch(f"{MOD}.which", return_value=False)
    def test_no_runner_at_all_says_unknown(self, mock_which, tmp_path):
        result = run_coverage_analysis(tmp_path, {}, {})
        assert result["measured"] is False
        assert "UNKNOWN" in result["coverageLimitation"]


# ── #3705: the build project is not always at the repo root ────────────────

def _nested_hardhat_repo(tmp_path: Path) -> Path:
    """A repo whose Hardhat project is `ether/`, with nothing at the root."""
    repo = tmp_path / "target"
    (repo / "ether" / "contracts").mkdir(parents=True)
    (repo / "ether" / "hardhat.config.ts").write_text("export default {};\n")
    (repo / "ether" / "contracts" / "Bridge.sol").write_text("contract Bridge {}\n")
    (repo / "tron").mkdir()
    return repo


# One covered contract and one interface with nothing to cover (`LF:0`), the
# two shapes the reused records have to keep apart.
P1_LCOV = """\
TN:
SF:{repo}/ether/contracts/Bridge.sol
FN:10,deposit
FNF:1
FNH:1
LF:20
LH:20
BRF:4
BRH:4
end_of_record
TN:
SF:{repo}/ether/contracts/IBridge.sol
FNF:0
FNH:0
LF:0
LH:0
BRF:0
BRH:0
end_of_record
"""


class TestNestedProjectRoot:
    @patch("audit_core.phases.p3_automated_triage.coverage_analysis.run")
    @patch("audit_core.phases.p3_automated_triage.coverage_analysis.which")
    def test_the_runner_runs_where_the_config_is(self, mock_which, mock_run, tmp_path):
        """The runners spawned with ``cwd=repo`` unconditionally, so a repo whose
        Hardhat project sits in `ether/` answered ``HHE3: No Hardhat config file
        found`` and the phase wrote ``measured: false`` over a project at 100%.
        (#3705)"""
        repo = _nested_hardhat_repo(tmp_path)
        cov = repo / "ether" / "coverage"
        cov.mkdir()
        (cov / "coverage-final.json").write_text(json.dumps({
            "contracts/Bridge.sol": {
                "s": {"1": 3}, "b": {"1": [2, 1]}, "f": {"1": 4},
            },
        }))
        mock_which.return_value = True
        mock_run.return_value = _completed(stdout="")

        result = run_coverage_analysis(repo, {"framework": "hardhat"}, {})
        cwds = [str(call.kwargs.get("cwd")) for call in mock_run.call_args_list]
        assert str(repo / "ether") in cwds
        assert result["measured"] is True
        # Repo-relative, whichever root produced it: every consumer holds those.
        assert result["contractsScanned"] == 1
        assert result["zeroCoverage"] == []

    @patch("audit_core.phases.p3_automated_triage.coverage_analysis.run")
    @patch("audit_core.phases.p3_automated_triage.coverage_analysis.which")
    def test_reuses_the_coverage_phase_1_already_measured(
        self, mock_which, mock_run, tmp_path,
    ):
        """p1 measures the same repo with the same tools and leaves the raw LCOV
        in the artefact tree. Re-deriving it costs a second instrumented compile,
        and when the re-derivation misses, this phase reported UNKNOWN over a
        measurement on disk in the same output directory. (#3705)"""
        repo = _nested_hardhat_repo(tmp_path)
        out = tmp_path / "audit-output"
        raw = out / "p1_fingerprinting" / "raw"
        raw.mkdir(parents=True)
        (raw / "hardhat-coverage-lcov-ether.txt").write_text(
            P1_LCOV.format(repo=repo))
        mock_which.return_value = True
        mock_run.return_value = _completed(stdout="")

        result = run_coverage_analysis(
            repo, {"framework": "hardhat"}, {},
            output_dir=out / "p3_automated_triage",
        )
        assert result["measured"] is True
        assert "phase 1 lcov" in result["tool"]
        assert result["coverageLimitation"] == ""
        assert result["contractsScanned"] == 2
        # No coverage runner was spawned: the measurement already existed.
        # (The gas snapshot and the mutation pass are separate steps and still run.)
        spawned = [c.args[0] for c in mock_run.call_args_list if c.args]
        assert not [cmd for cmd in spawned if "coverage" in cmd]
        # `ether/contracts/IBridge.sol` has LF:0 -- nothing to cover, which is
        # not the same claim as 0% covered. (#2783/#3156)
        assert result["zeroCoverage"] == []
        assert result["reviewTargets"] == []


# ── partial scope: measured, but measured of WHAT (#3861) ──────────────────

from audit_core.phases.p3_automated_triage.coverage_analysis import (  # noqa: E402
    _repo_relative,
    _scope_coverage,
)


def _three_root_workspace(tmp_path: Path) -> Path:
    """Three sibling Foundry roots, each with its own ``src/``.

    The shape of the reported target: `accounts-v2` (2 contracts here),
    `asset-managers` (2) and `lending-v2` (2), of which only the last has any
    coverage output.
    """
    repo = tmp_path / "workspace"
    for root, names in (
        ("accounts-v2", ("Factory.sol", "Registry.sol")),
        ("asset-managers", ("Rebalancer.sol", "Compounder.sol")),
        ("lending-v2", ("LendingPool.sol", "Tranche.sol")),
    ):
        src = repo / root / "src"
        src.mkdir(parents=True)
        (repo / root / "foundry.toml").write_text('[profile.default]\nsrc = "src"\n')
        for name in names:
            (src / name).write_text(f"contract {name[:-4]} {{}}\n")
    return repo


#: lcov for `lending-v2` ONLY, written the way forge writes it: relative to the
#: root it ran in, so nothing in the file says which of the three roots it is.
_ONE_ROOT_LCOV = """\
TN:
SF:src/LendingPool.sol
FN:10,deposit
FNF:1
FNH:1
LF:20
LH:20
BRF:4
BRH:4
end_of_record
TN:
SF:src/Tranche.sol
FN:5,mint
FNF:1
FNH:1
LF:10
LH:10
BRF:2
BRH:2
end_of_record
"""


class TestMultiRootAnchoring:
    def test_the_root_that_holds_the_file_wins(self, tmp_path):
        """`anchor_source_path` cannot break a tie between three roots that each
        have a `src/`: asked about a root that does NOT hold the file, its
        "exists nowhere" fallback still returns that root's prefix. Taking the
        first root whose answer merely changed the path filed lending-v2's
        records under `accounts-v2/src/*`, paths that do not exist. (#3861)"""
        repo = _three_root_workspace(tmp_path)
        roots = [
            repo / "accounts-v2", repo / "asset-managers", repo / "lending-v2",
        ]
        assert _repo_relative("src/LendingPool.sol", repo, roots) == (
            "lending-v2/src/LendingPool.sol"
        )
        assert _repo_relative("src/Factory.sol", repo, roots) == (
            "accounts-v2/src/Factory.sol"
        )

    def test_a_file_no_root_holds_still_anchors(self, tmp_path):
        """Unchanged behaviour for a path nothing on disk backs."""
        repo = _three_root_workspace(tmp_path)
        roots = [repo / "accounts-v2", repo / "lending-v2"]
        assert _repo_relative("src/Ghost.sol", repo, roots) == (
            "accounts-v2/src/Ghost.sol"
        )


class TestScopeCoverage:
    def test_unmeasured_roots_are_named(self, tmp_path):
        repo = _three_root_workspace(tmp_path)
        roots = [
            repo / "accounts-v2", repo / "asset-managers", repo / "lending-v2",
        ]
        records = [
            {"file": "lending-v2/src/LendingPool.sol", "lh": 20},
            {"file": "lending-v2/src/Tranche.sol", "lh": 10},
        ]
        scope = _scope_coverage(repo, None, roots, records)
        assert scope["inScopeContracts"] == 6
        assert scope["measuredContracts"] == 2
        assert scope["unmeasuredContracts"] == 4
        assert scope["partial"] is True
        assert {d["root"] for d in scope["unmeasuredRoots"]} == {
            "accounts-v2", "asset-managers",
        }
        assert "accounts-v2/src/Factory.sol" in scope["unmeasuredContractFiles"]

    def test_records_outside_scope_are_counted_not_credited(self, tmp_path):
        """forge's lcov reports the project's own tests alongside `src/`, so
        `contractsScanned` counts records this scope check does not credit.
        Counting them is what stops 29 scanned against 8 measured reading as a
        contradiction. (#3861)"""
        repo = _three_root_workspace(tmp_path)
        roots = [repo / "lending-v2"]
        records = [
            {"file": "lending-v2/src/LendingPool.sol"},
            {"file": "lending-v2/test/LendingPool.t.sol"},
            {"file": "lending-v2/test/utils/mocks/Asset.sol"},
        ]
        scope = _scope_coverage(repo, None, roots, records)
        assert scope["measuredContracts"] == 1
        assert scope["recordsOutsideScope"] == 2

    def test_full_scope_is_not_partial(self, tmp_path):
        """A run that measured everything must stay quiet: `partial` is a claim
        about the measurement, not an alarm about coverage. (#3861)"""
        repo = _three_root_workspace(tmp_path)
        roots = [
            repo / "accounts-v2", repo / "asset-managers", repo / "lending-v2",
        ]
        records = [
            {"file": f"{root}/src/{name}"}
            for root, names in (
                ("accounts-v2", ("Factory.sol", "Registry.sol")),
                ("asset-managers", ("Rebalancer.sol", "Compounder.sol")),
                ("lending-v2", ("LendingPool.sol", "Tranche.sol")),
            )
            for name in names
        ]
        scope = _scope_coverage(repo, None, roots, records)
        assert scope["measuredContracts"] == 6
        assert scope["unmeasuredContracts"] == 0
        assert scope["partial"] is False
        assert scope["unmeasuredRoots"] == []

    def test_scope_json_is_the_authority(self, tmp_path):
        """p0's `inScope` is the engagement's own answer and can be narrower
        than the tree. (#3861)"""
        repo = _three_root_workspace(tmp_path)
        out = tmp_path / "audit-output"
        (out / "p0_scoping").mkdir(parents=True)
        (out / "p0_scoping" / "scope.json").write_text(json.dumps({
            "inScope": [
                "lending-v2/src/LendingPool.sol", "lending-v2/src/Tranche.sol",
            ],
        }))
        records = [
            {"file": "lending-v2/src/LendingPool.sol"},
            {"file": "lending-v2/src/Tranche.sol"},
        ]
        scope = _scope_coverage(
            repo, out / "p3_automated_triage", [repo / "lending-v2"], records)
        assert scope["inScopeContracts"] == 2
        assert scope["partial"] is False


class TestPartialScopeIsReported:
    @patch("audit_core.phases.p3_automated_triage.coverage_analysis.run")
    @patch("audit_core.phases.p3_automated_triage.coverage_analysis.which")
    def test_one_root_measured_of_three(self, mock_which, mock_run, tmp_path):
        """The reported defect: a three-root workspace whose only lcov covers
        one root was written down as ``measured: true``, ``coverageLimitation:
        ""``, "All contracts have adequate coverage" -- 29 of 155 contracts, and
        nothing in the artefact said which 29. Records for the other roots are
        not zero, they are ABSENT, so they leave every denominator. (#3861)"""
        repo = _three_root_workspace(tmp_path)
        out = tmp_path / "audit-output"
        raw = out / "p1_fingerprinting" / "raw"
        raw.mkdir(parents=True)
        (raw / "forge-coverage-lcov.txt").write_text(_ONE_ROOT_LCOV)
        mock_which.return_value = True
        mock_run.return_value = _completed(stdout="")

        result = run_coverage_analysis(
            repo, {"framework": "foundry"}, {},
            output_dir=out / "p3_automated_triage",
        )

        # The two contracts that WERE measured stay measured.
        assert result["measured"] is True
        assert result["contractsScanned"] == 2
        # ...and the artefact now says so out loud.
        assert result["scopeCoverage"]["inScopeContracts"] == 6
        assert result["scopeCoverage"]["measuredContracts"] == 2
        assert result["scopeCoverage"]["partial"] is True
        limitation = result["coverageLimitation"]
        assert "2 of 6 in-scope contracts" in limitation
        assert "accounts-v2" in limitation and "asset-managers" in limitation
        assert "All contracts have adequate coverage" not in result["notes"]
        assert "not measured" in result["notes"]
