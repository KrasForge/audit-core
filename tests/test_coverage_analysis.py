"""Tests for Phase 3.3 — Coverage Analysis."""

from __future__ import annotations

import json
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
        records = [{"file": "a.sol"}]
        assert _build_notes(records, [], [], []) == "All contracts have adequate coverage"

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
        mock_which.return_value = True
        mock_run.return_value = _completed(stdout=FORGE_SAMPLE)

        result = run_coverage_analysis(tmp_path, {}, {})
        assert "summary" in result
        assert result["summary"]["zeroCoverageCount"] == 1

    @patch("audit_core.phases.p3_automated_triage.coverage_analysis.run")
    @patch("audit_core.phases.p3_automated_triage.coverage_analysis.which")
    def test_happy_path_detection(self, mock_which, mock_run, tmp_path):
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
    _find_rs_source_root,
    _in_scope_rs_files,
    _matches_soroban_sensitive_pattern,
    _parse_cargo_mutants_json,
    _parse_gambit_json,
    compute_mutation_score,
    parse_tarpaulin_json,
    run_cargo_mutants,
    run_cargo_tarpaulin,
    run_forge_snapshot,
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


# ── Rust path helpers ──────────────────────────────────────────────────────


class TestFindRsSourceRoot:
    def test_contracts_dir(self, tmp_path: Path):
        d = tmp_path / "contracts"
        d.mkdir()
        (d / "lib.rs").write_text("fn main() {}")
        assert _find_rs_source_root(tmp_path) == d

    def test_src_dir(self, tmp_path: Path):
        d = tmp_path / "src"
        d.mkdir()
        (d / "lib.rs").write_text("fn main() {}")
        assert _find_rs_source_root(tmp_path) == d

    def test_fallback(self, tmp_path: Path):
        assert _find_rs_source_root(tmp_path) == tmp_path


class TestInScopeRsFiles:
    def test_basic(self, tmp_path: Path):
        _write(tmp_path / "src" / "lib.rs", "pub fn transfer() {}")
        result = _in_scope_rs_files(tmp_path, {})
        assert len(result) == 1
        assert "src/lib.rs" in result[0]

    def test_excludes_target(self, tmp_path: Path):
        _write(tmp_path / "src" / "lib.rs", "")
        _write(tmp_path / "target" / "debug" / "build.rs", "")
        result = _in_scope_rs_files(tmp_path, {})
        assert len(result) == 1

    def test_excludes_tests(self, tmp_path: Path):
        _write(tmp_path / "src" / "lib.rs", "")
        _write(tmp_path / "tests" / "test_lib.rs", "")
        result = _in_scope_rs_files(tmp_path, {})
        assert all("tests/" not in f for f in result)

    def test_out_of_scope(self, tmp_path: Path):
        _write(tmp_path / "src" / "lib.rs", "")
        _write(tmp_path / "src" / "vendor.rs", "")
        result = _in_scope_rs_files(tmp_path, {"outOfScope": ["vendor"]})
        assert len(result) == 1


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
