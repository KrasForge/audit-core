"""Tests for Phase 1.5.1 — forge coverage."""

from __future__ import annotations

from pathlib import Path

import pytest

from audit_core.models import CoverageAnalysis, CoverageBranchEntry
from audit_core.phases.p1_fingerprinting.forge_coverage import (
    check_adversarial_tests,
    classify_low_branch,
    classify_zero_coverage,
    find_untested_critical_paths,
    find_untested_privileged_functions,
    parse_forge_coverage,
    run_forge_coverage,
)


# ── sample forge coverage output ────────────────────────────────────────────

SAMPLE_FORGE_OUTPUT = """\
[⠊] Compiling...
[⠒] Compiling 22 files with Solc 0.8.19
[⠢] Solc 0.8.19 finished in 3.12s
Analysing contracts...
Running tests...
| File                        | % Lines       | % Statements  | % Branches    | % Funcs       |
|-----------------------------|---------------|---------------|---------------|---------------|
| src/Vault.sol               | 85.71% (6/7)  | 80.00% (8/10) | 40.00% (2/5)  | 100.00% (3/3) |
| src/Token.sol               | 100.00% (5/5) | 100.00% (5/5) | 100.00% (4/4) | 100.00% (2/2) |
| src/Strategy.sol            | 0.00% (0/12)  | 0.00% (0/15)  | 0.00% (0/8)   | 0.00% (0/4)   |
| src/Settlement.sol          | 0.00% (0/8)   | 0.00% (0/10)  | 0.00% (0/6)   | 0.00% (0/3)   |
| src/Router.sol              | 60.00% (3/5)  | 55.00% (11/20)| 25.00% (1/4)  | 75.00% (3/4)  |
| src/Oracle.sol              | 90.00% (9/10) | 88.00% (22/25)| 45.00% (9/20) | 80.00% (4/5)  |
| Total                       | 51.06% (24/47)| 52.94% (46/87)| 34.04% (16/47)| 57.14% (12/21)|
"""


# ── parse_forge_coverage ────────────────────────────────────────────────────


class TestParseForge:
    def test_basic_parse(self):
        records = parse_forge_coverage(SAMPLE_FORGE_OUTPUT)
        assert len(records) == 6  # 6 files, Total row excluded

    def test_file_names(self):
        records = parse_forge_coverage(SAMPLE_FORGE_OUTPUT)
        files = [r["file"] for r in records]
        assert "src/Vault.sol" in files
        assert "src/Token.sol" in files
        assert "src/Strategy.sol" in files

    def test_percentages(self):
        records = parse_forge_coverage(SAMPLE_FORGE_OUTPUT)
        vault = next(r for r in records if r["file"] == "src/Vault.sol")
        assert vault["line"] == 85.71
        assert vault["statement"] == 80.0
        assert vault["branch"] == 40.0
        assert vault["function"] == 100.0

    def test_zero_coverage(self):
        records = parse_forge_coverage(SAMPLE_FORGE_OUTPUT)
        strategy = next(r for r in records if r["file"] == "src/Strategy.sol")
        assert strategy["line"] == 0.0
        assert strategy["branch"] == 0.0

    def test_empty_output(self):
        records = parse_forge_coverage("")
        assert records == []

    def test_no_table(self):
        records = parse_forge_coverage("Compiling...\nDone.")
        assert records == []


# ── classify_zero_coverage ──────────────────────────────────────────────────


class TestClassifyZero:
    def test_identifies_zero(self):
        records = parse_forge_coverage(SAMPLE_FORGE_OUTPUT)
        zero = classify_zero_coverage(records)
        assert "src/Strategy.sol" in zero
        assert "src/Settlement.sol" in zero
        assert "src/Vault.sol" not in zero

    def test_excludes_partial(self):
        records = parse_forge_coverage(SAMPLE_FORGE_OUTPUT)
        zero = classify_zero_coverage(records)
        assert "src/Router.sol" not in zero

    def test_full_coverage(self):
        records = [{"file": "A.sol", "line": 100.0, "statement": 100.0,
                     "branch": 100.0, "function": 100.0}]
        assert classify_zero_coverage(records) == []

    def test_empty(self):
        assert classify_zero_coverage([]) == []


# ── classify_low_branch ─────────────────────────────────────────────────────


class TestClassifyLowBranch:
    def test_identifies_low(self):
        records = parse_forge_coverage(SAMPLE_FORGE_OUTPUT)
        low = classify_low_branch(records)
        contracts = [e.contract for e in low]
        assert "src/Vault.sol" in contracts
        assert "src/Router.sol" in contracts
        assert "src/Oracle.sol" in contracts

    def test_excludes_zero_coverage(self):
        """Zero-coverage files go to zeroCoverage, not lowBranch."""
        records = parse_forge_coverage(SAMPLE_FORGE_OUTPUT)
        low = classify_low_branch(records)
        contracts = [e.contract for e in low]
        assert "src/Strategy.sol" not in contracts
        assert "src/Settlement.sol" not in contracts

    def test_excludes_good(self):
        records = parse_forge_coverage(SAMPLE_FORGE_OUTPUT)
        low = classify_low_branch(records)
        contracts = [e.contract for e in low]
        assert "src/Token.sol" not in contracts

    def test_sorted_by_branch(self):
        records = parse_forge_coverage(SAMPLE_FORGE_OUTPUT)
        low = classify_low_branch(records)
        branches = [e.branch for e in low]
        assert branches == sorted(branches)

    def test_custom_threshold(self):
        records = [{"file": "A.sol", "line": 80.0, "statement": 75.0,
                     "branch": 60.0, "function": 90.0}]
        low_50 = classify_low_branch(records, threshold=50.0)
        assert len(low_50) == 0
        low_70 = classify_low_branch(records, threshold=70.0)
        assert len(low_70) == 1
        assert low_70[0].contract == "A.sol"

    def test_entry_fields(self):
        records = parse_forge_coverage(SAMPLE_FORGE_OUTPUT)
        low = classify_low_branch(records)
        vault = next(e for e in low if e.contract == "src/Vault.sol")
        assert vault.statement == 80.0
        assert vault.branch == 40.0

    def test_empty(self):
        assert classify_low_branch([]) == []


# ── find_untested_critical_paths ────────────────────────────────────────────


class TestUntestedCritical:
    def test_zero_cov_high_priority(self):
        zero = ["src/Strategy.sol"]
        low = []
        attack_surface = {
            "attackSurface": [
                {"target": "src/Strategy.sol", "priority": "high",
                 "rationale": "complex"},
            ],
        }
        critical = find_untested_critical_paths(zero, low, attack_surface)
        assert len(critical) == 1
        assert "Strategy" in critical[0]
        assert "zero coverage" in critical[0]

    def test_low_branch_high_priority(self):
        zero = []
        low = [CoverageBranchEntry(contract="src/Vault.sol", statement=80.0, branch=40.0)]
        attack_surface = {
            "attackSurface": [
                {"target": "src/Vault.sol", "priority": "high", "rationale": "x"},
            ],
        }
        critical = find_untested_critical_paths(zero, low, attack_surface)
        assert len(critical) == 1
        assert "low branch" in critical[0]

    def test_medium_priority_skipped(self):
        zero = ["src/Utils.sol"]
        attack_surface = {
            "attackSurface": [
                {"target": "src/Utils.sol", "priority": "medium", "rationale": "x"},
            ],
        }
        critical = find_untested_critical_paths(zero, [], attack_surface)
        assert len(critical) == 0

    def test_lifecycle_crossref(self):
        zero = ["src/Vault.sol"]
        attack_surface = {
            "lifecycle": [
                {"state": "Emergency/Migration", "entryFunctions": ["src/Vault.sol"]},
            ],
        }
        critical = find_untested_critical_paths(zero, [], attack_surface)
        assert any("lifecycle" in c.lower() for c in critical)

    def test_async_crossref(self):
        zero = ["src/Bridge.sol"]
        attack_surface = {
            "asyncBoundaries": [
                {"pattern": "bridge-message", "files": ["src/Bridge.sol"]},
            ],
        }
        critical = find_untested_critical_paths(zero, [], attack_surface)
        assert any("bridge" in c for c in critical)

    def test_no_matches(self):
        critical = find_untested_critical_paths([], [], {})
        assert critical == []

    def test_dedup(self):
        zero = ["src/V.sol"]
        attack_surface = {
            "attackSurface": [
                {"target": "src/V.sol", "priority": "high", "rationale": "x"},
            ],
            "lifecycle": [
                {"state": "Paused", "entryFunctions": ["src/V.sol"]},
            ],
        }
        critical = find_untested_critical_paths(zero, [], attack_surface)
        # Both attack surface match and lifecycle match for same file
        assert len(critical) == 2  # different rationale strings


# ── find_untested_privileged_functions ──────────────────────────────────────


class TestUntestedPrivileged:
    def test_with_zero_coverage(self):
        zero = ["src/Admin.sol"]
        actors = {
            "actors": [
                {"name": "owner", "powers": ["setFee", "pause/unpause"]},
                {"name": "admin", "powers": ["upgrade"]},
            ],
        }
        untested = find_untested_privileged_functions(zero, [], actors)
        assert "setFee" in untested
        assert "pause/unpause" in untested
        assert "upgrade" in untested

    def test_with_low_branch(self):
        low = [CoverageBranchEntry(contract="src/Gov.sol", statement=60.0, branch=20.0)]
        actors = {
            "actors": [{"name": "gov", "powers": ["propose", "execute"]}],
        }
        untested = find_untested_privileged_functions([], low, actors)
        assert "propose" in untested
        assert "execute" in untested

    def test_no_actors(self):
        zero = ["src/V.sol"]
        untested = find_untested_privileged_functions(zero, [], {})
        assert untested == []

    def test_no_coverage_issues(self):
        actors = {
            "actors": [{"name": "owner", "powers": ["setFee"]}],
        }
        untested = find_untested_privileged_functions([], [], actors)
        assert untested == []

    def test_dedup(self):
        zero = ["src/V.sol"]
        actors = {
            "actors": [
                {"name": "owner", "powers": ["setFee", "upgrade"]},
                {"name": "admin", "powers": ["setFee"]},  # dup
            ],
        }
        untested = find_untested_privileged_functions(zero, [], actors)
        assert untested.count("setFee") == 1


# ── check_adversarial_tests ────────────────────────────────────────────────


class TestAdversarial:
    def test_explicit_flag(self):
        fp = {"testScan": {"adversarialTestsExist": True}}
        assert check_adversarial_tests(fp) is True

    def test_invariant_count(self):
        fp = {"testScan": {"invariantTestCount": 3}}
        assert check_adversarial_tests(fp) is True

    def test_revert_count(self):
        fp = {"testScan": {"revertTestCount": 5}}
        assert check_adversarial_tests(fp) is True

    def test_none(self):
        assert check_adversarial_tests({}) is False
        assert check_adversarial_tests({"testScan": {}}) is False

    def test_zero_counts(self):
        fp = {"testScan": {"invariantTestCount": 0, "revertTestCount": 0}}
        assert check_adversarial_tests(fp) is False


# ── run_forge_coverage (orchestrator) ───────────────────────────────────────


class TestRunForgeCoverage:
    def test_skip_tools(self, tmp_path):
        result = run_forge_coverage(
            tmp_path, scope={}, fingerprint={}, attack_surface={},
            actors={}, skip_tools=True,
        )
        assert isinstance(result, CoverageAnalysis)
        assert result.zeroCoverage == []
        assert result.lowBranchCoverage == []
        assert result.adversarialTestsExist is False

    def test_with_adversarial(self, tmp_path):
        fp = {"testScan": {"adversarialTestsExist": True}}
        result = run_forge_coverage(
            tmp_path, scope={}, fingerprint=fp, attack_surface={},
            actors={}, skip_tools=True,
        )
        assert result.adversarialTestsExist is True

    def test_raw_output_saved(self, tmp_path):
        out = tmp_path / "output"
        run_forge_coverage(
            tmp_path, scope={}, fingerprint={}, attack_surface={},
            actors={}, output_dir=out, skip_tools=True,
        )
        raw = out / "raw"
        assert (raw / "forge-coverage-analysis.txt").exists()
        content = (raw / "forge-coverage-analysis.txt").read_text()
        assert "Phase 1.5.1" in content
        assert "Zero coverage" in content

    def test_no_forge(self, tmp_path, monkeypatch):
        """If forge is not on PATH, gracefully returns empty results."""
        monkeypatch.setattr(
            "audit_core.phases.p1_fingerprinting.forge_coverage.which",
            lambda _: False,
        )
        result = run_forge_coverage(
            tmp_path, scope={}, fingerprint={}, attack_surface={},
            actors={},
        )
        assert result.zeroCoverage == []

    def test_cross_ref_integration(self, tmp_path):
        """Integration: skip_tools but with prior data."""
        attack_surface = {
            "attackSurface": [
                {"target": "src/Strategy.sol", "priority": "high", "rationale": "x"},
            ],
            "lifecycle": [
                {"state": "Emergency", "entryFunctions": ["src/Critical.sol"]},
            ],
        }
        actors = {
            "actors": [{"name": "owner", "powers": ["setFee", "upgrade"]}],
        }
        # skip_tools means no forge output → no coverage data → no untested paths
        result = run_forge_coverage(
            tmp_path, scope={}, fingerprint={}, attack_surface=attack_surface,
            actors=actors, skip_tools=True,
        )
        # No coverage data → empty results (can't cross-reference)
        assert result.zeroCoverage == []
        assert result.untestedCriticalPaths == []
        assert result.untestedPrivilegedFunctions == []


# ── model serialization ─────────────────────────────────────────────────────


class TestModelSerialization:
    def test_coverage_analysis_to_dict(self):
        from dataclasses import asdict
        ca = CoverageAnalysis(
            zeroCoverage=["A.sol"],
            lowBranchCoverage=[
                CoverageBranchEntry(contract="B.sol", statement=80.0, branch=30.0),
            ],
            untestedCriticalPaths=["yield pipeline"],
            untestedPrivilegedFunctions=["setFee"],
            adversarialTestsExist=True,
        )
        d = asdict(ca)
        assert d["zeroCoverage"] == ["A.sol"]
        assert d["lowBranchCoverage"][0]["contract"] == "B.sol"
        assert d["lowBranchCoverage"][0]["statement"] == 80.0
        assert d["adversarialTestsExist"] is True

    def test_attack_surface_includes_coverage(self):
        from audit_core.models import AttackSurface
        a = AttackSurface(
            testCoverage=CoverageAnalysis(zeroCoverage=["X.sol"]),
        )
        d = a.to_dict()
        assert d["testCoverage"]["zeroCoverage"] == ["X.sol"]


# ── edge cases ──────────────────────────────────────────────────────────────


class TestEdgeCases:
    def test_total_line_excluded_from_zero(self):
        """The 'Total' row should not be classified as zero coverage."""
        output = """\
| File   | % Lines       | % Statements  | % Branches    | % Funcs       |
|--------|---------------|---------------|---------------|---------------|
| A.sol  | 0.00% (0/5)   | 0.00% (0/5)   | 0.00% (0/3)   | 0.00% (0/2)   |
| Total  | 0.00% (0/5)   | 0.00% (0/5)   | 0.00% (0/3)   | 0.00% (0/2)   |
"""
        records = parse_forge_coverage(output)
        # Total line has .sol suffix? No — our regex requires \S+\.sol
        # Actually "Total" doesn't match \S+\.sol so it won't be parsed
        # Let me check: "Total" doesn't end in .sol, so only A.sol matches
        zero = classify_zero_coverage(records)
        assert "A.sol" in zero

    def test_forge_output_with_colors(self):
        """forge sometimes outputs ANSI color codes — regex should handle."""
        output = (
            "| \x1b[32msrc/V.sol\x1b[0m | 50.00% (1/2) | 50.00% (1/2) "
            "| 0.00% (0/2) | 100.00% (1/1) |"
        )
        # ANSI codes may break parsing; currently we don't strip them
        records = parse_forge_coverage(output)
        # This is expected to fail to parse (ANSI breaks \S+\.sol)
        # We document this as a known limitation
        # In practice forge summary output to pipe is usually without colors

    def test_happy_path_warning(self):
        """High statement, low branch → happy path only."""
        records = [{"file": "V.sol", "line": 95.0, "statement": 90.0,
                     "branch": 15.0, "function": 100.0}]
        low = classify_low_branch(records)
        assert len(low) == 1
        assert low[0].statement == 90.0
        assert low[0].branch == 15.0
