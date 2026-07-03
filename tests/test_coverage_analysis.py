"""Tests for Phase 3.3 — Coverage Analysis."""

from __future__ import annotations

import json
import subprocess
from unittest.mock import patch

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
    def test_hardhat_project_tries_hardhat_first(self, mock_which, mock_run, tmp_path):
        # A detected hardhat project should run hardhat coverage first instead
        # of wasting a failing forge run before falling back.
        (tmp_path / "hardhat.config.js").write_text("module.exports = {};")
        mock_which.return_value = True
        cmds: list[list] = []

        def side_effect(cmd, cwd, timeout=600):
            cmds.append(cmd)
            if cmd[0] == "npx":
                return _completed(stdout=HH_SAMPLE)
            return _completed(stdout=FORGE_SAMPLE)

        mock_run.side_effect = side_effect
        result = run_coverage_analysis(tmp_path, {}, {})
        assert result["tool"] == "hardhat"
        # hardhat coverage ran; forge *coverage* was never attempted (a later
        # forge gas-snapshot call is unrelated and allowed).
        assert ["npx", "hardhat", "coverage"] in cmds
        assert not any(c[:2] == ["forge", "coverage"] for c in cmds)

    @patch("audit_core.phases.p3_automated_triage.coverage_analysis.run")
    @patch("audit_core.phases.p3_automated_triage.coverage_analysis.which")
    def test_foundry_project_tries_forge_first(self, mock_which, mock_run, tmp_path):
        (tmp_path / "foundry.toml").write_text("[profile.default]")
        mock_which.return_value = True
        calls: list[str] = []

        def side_effect(cmd, cwd, timeout=600):
            calls.append(cmd[0])
            return _completed(stdout=FORGE_SAMPLE)

        mock_run.side_effect = side_effect
        result = run_coverage_analysis(tmp_path, {}, {})
        assert result["tool"] == "forge"
        assert calls[0] == "forge"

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
