"""Tests for Phase 1.5.1 — forge coverage."""

from __future__ import annotations

import os
from dataclasses import asdict
from types import SimpleNamespace

import pytest

from audit_core.models import CoverageAnalysis, CoverageBranchEntry
from audit_core.phases.p1_fingerprinting.forge_coverage import (
    check_adversarial_tests,
    classify_low_branch,
    classify_zero_coverage,
    find_untested_critical_paths,
    find_untested_privileged_functions,
    merge_test_coverage,
    parse_forge_coverage,
    parse_lcov_to_records,
    records_to_test_coverage,
    run_forge_coverage,
)


@pytest.fixture(autouse=True)
def _sandbox_present(monkeypatch):
    """Pin a sandbox backend so the untrusted-build gate is host-independent.

    ``forge coverage`` runs the target's own tests, gated by
    ``untrusted_build_gate()`` — which refuses when the host has no sandbox
    backend and ``AUDIT_CORE_ALLOW_UNTRUSTED_BUILD`` is unset (a CI runner).
    Pinning a backend makes the gate resolve to allowed+isolated regardless of
    host, so these mocked-``run`` tests behave the same in CI as on a dev box
    that has bwrap.
    """
    monkeypatch.setattr("audit_core.untrusted.sandbox_backend", lambda: "bwrap")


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
        # #926: a power is flagged only when ITS defining file is at risk, not
        # every power whenever any file is at risk.
        zero = ["src/Admin.sol"]
        actors = {
            "actors": [
                {"name": "owner", "powers": ["setFee (src/Admin.sol)",
                                             "pause/unpause (src/Safe.sol)"]},
                {"name": "admin", "powers": ["upgrade (src/Admin.sol)"]},
            ],
        }
        untested = find_untested_privileged_functions(zero, [], actors)
        assert "setFee (src/Admin.sol)" in untested
        assert "upgrade (src/Admin.sol)" in untested
        # pause/unpause lives in a fully-covered file → not flagged
        assert not any("pause" in u for u in untested)

    def test_with_low_branch(self):
        low = [CoverageBranchEntry(contract="src/Gov.sol", statement=60.0, branch=20.0)]
        actors = {
            "actors": [{"name": "gov", "powers": ["propose (src/Gov.sol)",
                                                  "execute (src/Other.sol)"]}],
        }
        untested = find_untested_privileged_functions([], low, actors)
        assert any("propose" in u for u in untested)      # Gov.sol is low-branch
        assert not any("execute" in u for u in untested)  # Other.sol not at risk

    def test_unannotated_powers_not_flagged(self):
        # #926: powers without a file annotation cannot be mapped → not flagged
        # (rather than flagging every one).
        zero = ["src/Admin.sol"]
        actors = {"actors": [{"name": "owner", "powers": ["setFee", "upgrade"]}]}
        assert find_untested_privileged_functions(zero, [], actors) == []

    def test_no_actors(self):
        zero = ["src/V.sol"]
        untested = find_untested_privileged_functions(zero, [], {})
        assert untested == []

    def test_no_coverage_issues(self):
        actors = {
            "actors": [{"name": "owner", "powers": ["setFee (src/V.sol)"]}],
        }
        untested = find_untested_privileged_functions([], [], actors)
        assert untested == []

    def test_dedup(self):
        zero = ["src/V.sol"]
        actors = {
            "actors": [
                {"name": "owner", "powers": ["setFee (src/V.sol)",
                                             "upgrade (src/V.sol)"]},
                {"name": "admin", "powers": ["setFee (src/V.sol)"]},  # dup
            ],
        }
        untested = find_untested_privileged_functions(zero, [], actors)
        assert untested.count("setFee (src/V.sol)") == 1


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


# ── LCOV parser tests ───────────────────────────────────────────────────────


SAMPLE_LCOV = """\
TN:
SF:src/Vault.sol
FN:10,deposit
FN:20,withdraw
FNDA:5,deposit
FNDA:0,withdraw
FNF:2
FNH:1
DA:10,5
DA:11,5
DA:12,5
DA:13,5
DA:14,5
DA:15,5
DA:20,0
LF:7
LH:6
BRF:4
BRH:2
end_of_record
TN:
SF:src/Token.sol
FN:5,transfer
FN:15,approve
FNDA:10,transfer
FNDA:8,approve
FNF:2
FNH:2
DA:5,10
DA:6,10
DA:15,8
DA:16,8
LF:4
LH:4
BRF:2
BRH:2
end_of_record
TN:
SF:src/Strategy.sol
FN:10,execute
FNDA:0,execute
FNF:1
FNH:0
DA:10,0
DA:11,0
DA:12,0
LF:3
LH:0
BRF:2
BRH:0
end_of_record
"""


class TestParseLcovToRecords:
    def test_basic_parse(self):
        records = parse_lcov_to_records(SAMPLE_LCOV)
        assert len(records) == 3

    def test_file_names(self):
        records = parse_lcov_to_records(SAMPLE_LCOV)
        files = [r["file"] for r in records]
        assert "src/Vault.sol" in files
        assert "src/Token.sol" in files
        assert "src/Strategy.sol" in files

    def test_vault_percentages(self):
        records = parse_lcov_to_records(SAMPLE_LCOV)
        vault = next(r for r in records if r["file"] == "src/Vault.sol")
        # LH=6, LF=7 → 85.71%
        assert vault["line"] == 85.71
        assert vault["statement"] == 85.71  # same as line for LCOV
        # BRH=2, BRF=4 → 50.0%
        assert vault["branch"] == 50.0
        # FNH=1, FNF=2 → 50.0%
        assert vault["function"] == 50.0

    def test_full_coverage(self):
        records = parse_lcov_to_records(SAMPLE_LCOV)
        token = next(r for r in records if r["file"] == "src/Token.sol")
        assert token["line"] == 100.0
        assert token["branch"] == 100.0
        assert token["function"] == 100.0

    def test_zero_coverage(self):
        records = parse_lcov_to_records(SAMPLE_LCOV)
        strategy = next(r for r in records if r["file"] == "src/Strategy.sol")
        assert strategy["line"] == 0.0
        assert strategy["branch"] == 0.0
        assert strategy["function"] == 0.0

    def test_empty_input(self):
        assert parse_lcov_to_records("") == []

    def test_no_end_of_record(self):
        assert parse_lcov_to_records("some random text") == []

    def test_single_file(self):
        lcov = "TN:\nSF:src/A.sol\nLF:10\nLH:8\nFNF:2\nFNH:2\nBRF:4\nBRH:3\nend_of_record\n"
        records = parse_lcov_to_records(lcov)
        assert len(records) == 1
        assert records[0]["file"] == "src/A.sol"
        assert records[0]["line"] == 80.0
        assert records[0]["function"] == 100.0
        assert records[0]["branch"] == 75.0

    def test_missing_branch_records(self):
        lcov = "TN:\nSF:src/A.sol\nLF:10\nLH:10\nFNF:1\nFNH:1\nend_of_record\n"
        records = parse_lcov_to_records(lcov)
        assert len(records) == 1
        assert records[0]["branch"] == -1.0  # no BRF/BRH → branchless / N/A (#925)
        assert records[0]["line"] == 100.0

    def test_zero_lf(self):
        """File with no instrumentable lines is N/A, not 0%.

        Rewritten for #3156: this used to assert line/function == 0.0, i.e. it
        locked in the very behaviour that made an interface look untested.
        """
        lcov = "TN:\nSF:src/Empty.sol\nLF:0\nLH:0\nFNF:0\nFNH:0\nBRF:0\nBRH:0\nend_of_record\n"
        records = parse_lcov_to_records(lcov)
        assert len(records) == 1
        assert records[0]["line"] == -1.0
        assert records[0]["function"] == -1.0

    def test_branchless_file_excluded_and_weighted(self):
        # #925: a branchless file (BRF:0) is N/A — excluded from branchPercent
        # (which is weighted by counts, matching forge's Total), and not flagged
        # low-branch.
        lcov = (
            "TN:\nSF:src/Big.sol\nLF:100\nLH:100\nFNF:10\nFNH:10\nBRF:10\nBRH:8\nend_of_record\n"
            "TN:\nSF:src/Iface.sol\nLF:2\nLH:2\nFNF:1\nFNH:1\nend_of_record\n"
        )
        records = parse_lcov_to_records(lcov)
        cov, _zero, low_branch = records_to_test_coverage(records)
        assert cov.branchPercent == 80.0  # 8/10 weighted; Iface (branchless) N/A
        assert "src/Iface.sol" not in low_branch

    def test_classifiers_work_on_lcov_records(self):
        """LCOV records work with existing classify_* functions."""
        records = parse_lcov_to_records(SAMPLE_LCOV)
        zero = classify_zero_coverage(records)
        assert "src/Strategy.sol" in zero
        assert "src/Vault.sol" not in zero

        low = classify_low_branch(records)
        contracts = [e.contract for e in low]
        # Strategy has 0% (goes to zero, not low_branch)
        assert "src/Strategy.sol" not in contracts
        # Vault has exactly 50% (threshold is <50, so not included)
        assert "src/Vault.sol" not in contracts


# ── records_to_test_coverage tests ──────────────────────────────────────────


class TestRecordsToTestCoverage:
    def test_basic_conversion(self):
        records = parse_lcov_to_records(SAMPLE_LCOV)
        cov, zero_cov, low_branch = records_to_test_coverage(records)
        assert cov.linePercent > 0
        assert "src/Strategy.sol" in zero_cov
        assert "src/Strategy.sol" in low_branch

    def test_empty_records(self):
        cov, zero_cov, low_branch = records_to_test_coverage([])
        assert cov.linePercent == 0.0
        assert zero_cov == []
        assert low_branch == []

    def test_single_full_coverage(self):
        records = [{"file": "A.sol", "line": 100.0, "statement": 100.0,
                     "branch": 100.0, "function": 100.0}]
        cov, zero_cov, low_branch = records_to_test_coverage(records)
        assert cov.linePercent == 100.0
        assert zero_cov == []
        assert low_branch == []

    def test_averages_across_files(self):
        records = [
            {"file": "A.sol", "line": 80.0, "statement": 80.0,
             "branch": 60.0, "function": 100.0},
            {"file": "B.sol", "line": 40.0, "statement": 40.0,
             "branch": 20.0, "function": 50.0},
        ]
        cov, _, _ = records_to_test_coverage(records)
        assert cov.linePercent == 60.0
        assert cov.branchPercent == 40.0
        assert cov.functionPercent == 75.0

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
        # ANSI codes break the \S+\.sol regex, so nothing parses. Lock in
        # this known limitation as a characterisation test (forge output to
        # a pipe is usually uncolored, so it rarely bites in practice).
        assert records == []

    def test_happy_path_warning(self):
        """High statement, low branch → happy path only."""
        records = [{"file": "V.sol", "line": 95.0, "statement": 90.0,
                     "branch": 15.0, "function": 100.0}]
        low = classify_low_branch(records)
        assert len(low) == 1
        assert low[0].statement == 90.0
        assert low[0].branch == 15.0


# ── summary-fallback robustness (#1827) ─────────────────────────────────────


class TestSummaryBranchless:
    """LOW #1827: the summary fallback must emit the -1 sentinel for a
    branchless `0.00% (0/0)` cell, matching the LCOV path — not a literal 0%."""

    def test_branchless_summary_gets_sentinel(self):
        output = (
            "| File          | % Lines       | % Statements  | % Branches   | % Funcs      |\n"
            "|---------------|---------------|---------------|--------------|--------------|\n"
            "| src/Iface.sol | 100.00% (2/2) | 100.00% (2/2) | 0.00% (0/0)  | 100.00% (1/1)|\n"
        )
        records = parse_forge_coverage(output)
        assert len(records) == 1
        assert records[0]["branch"] == -1.0  # (0/0) → N/A sentinel, not 0.0

    def test_branchless_summary_not_low_branch(self):
        output = (
            "| src/Iface.sol | 100.00% (2/2) | 100.00% (2/2) "
            "| 0.00% (0/0) | 100.00% (1/1) |"
        )
        records = parse_forge_coverage(output)
        low = classify_low_branch(records)
        assert low == []  # branchless file is N/A, not low-branch

    def test_real_branch_zero_still_literal_and_flagged(self):
        # A file that HAS branches but exercises none — (0/8) — must keep a
        # literal 0.0 branch % and still be flagged as low-branch.
        output = (
            "| src/V.sol | 90.00% (9/10) | 88.00% (8/9) "
            "| 0.00% (0/8) | 80.00% (4/5) |"
        )
        records = parse_forge_coverage(output)
        assert records[0]["branch"] == 0.0
        low = classify_low_branch(records)
        assert [e.contract for e in low] == ["src/V.sol"]


class TestSummaryGarbledRow:
    """LOW #1827: an unguarded float() on a `[\\d.]+` cell that isn't a valid
    float (a lone '.' or '1.2.3') must skip the row, not abort the phase."""

    def test_lone_dot_row_skipped_not_crash(self):
        output = (
            "| src/Bad.sol  | .% (0/0)      | 50.00% (1/2)  | 25.00% (1/4) | 100.00% (1/1)|\n"
            "| src/Good.sol | 80.00% (4/5)  | 75.00% (3/4)  | 60.00% (3/5) | 100.00% (2/2)|\n"
        )
        records = parse_forge_coverage(output)  # must not raise ValueError
        files = [r["file"] for r in records]
        assert "src/Bad.sol" not in files   # garbled row skipped
        assert "src/Good.sol" in files       # valid row still parsed

    def test_multidot_row_skipped_not_crash(self):
        output = "| src/X.sol | 1.2.3% (1/2) | 50.00% (1/2) | 25.00% (1/4) | 100.00% (1/1) |"
        records = parse_forge_coverage(output)  # must not raise ValueError
        assert records == []


# ── scrubbed subprocess environment (#1827, MEDIUM) ─────────────────────────


class TestScrubbedEnv:
    """MEDIUM #1827: forge coverage compiles/runs the untrusted repo suite
    (vm.ffi), so it must NOT inherit the parent env's secrets."""

    def test_forge_runs_with_scrubbed_env(self, tmp_path, monkeypatch):
        import subprocess

        import audit_core.phases.p1_fingerprinting.forge_coverage as fc

        # Seed the parent env with secrets a hostile repo must never see.
        monkeypatch.setenv("SECRET_RPC_URL", "https://mainnet.example/APIKEY")
        monkeypatch.setenv("ETHERSCAN_API_KEY", "supersecret")
        monkeypatch.setenv("MNEMONIC", "test test test junk")
        monkeypatch.setattr(fc, "which", lambda _: True)

        seen_envs: list[dict] = []

        def fake_run(cmd, cwd, timeout=600, env=None):
            # runner.run reads os.environ at call time; capture what forge
            # would inherit.
            seen_envs.append(dict(os.environ))
            return subprocess.CompletedProcess(cmd, returncode=0, stdout="", stderr="")

        monkeypatch.setattr(fc, "run", fake_run)

        result = run_forge_coverage(
            tmp_path, scope={}, fingerprint={}, attack_surface={}, actors={},
        )
        assert isinstance(result, CoverageAnalysis)
        assert seen_envs, "forge should have been invoked"
        for env in seen_envs:
            assert "SECRET_RPC_URL" not in env
            assert "ETHERSCAN_API_KEY" not in env
            assert "MNEMONIC" not in env
            assert "PATH" in env  # toolchain discovery still works

    def test_environ_restored_after_run(self, tmp_path, monkeypatch):
        import subprocess

        import audit_core.phases.p1_fingerprinting.forge_coverage as fc

        monkeypatch.setenv("SECRET_RPC_URL", "https://secret")
        monkeypatch.setattr(fc, "which", lambda _: True)
        monkeypatch.setattr(
            fc, "run",
            lambda *a, **k: subprocess.CompletedProcess(
                a[0] if a else [], returncode=1, stdout="", stderr="",
            ),
        )
        run_forge_coverage(
            tmp_path, scope={}, fingerprint={}, attack_surface={}, actors={},
        )
        # Full environment restored afterwards, secret included.
        assert os.environ.get("SECRET_RPC_URL") == "https://secret"

    def test_scrubbed_environ_context_restores_on_exception(self, monkeypatch):
        from audit_core.phases.p1_fingerprinting.forge_coverage import (
            _scrubbed_environ,
        )

        monkeypatch.setenv("SECRET_RPC_URL", "x")
        try:
            with _scrubbed_environ():
                assert "SECRET_RPC_URL" not in os.environ
                assert "PATH" in os.environ
                raise ValueError("boom")
        except ValueError:
            pass
        # restored even though the body raised
        assert os.environ.get("SECRET_RPC_URL") == "x"


def test_find_untested_critical_paths_reads_lifecycle_files_field():
    """Regression (#1766 re-review): lifecycle source paths moved from
    entryFunctions into the new `files` field; the untested-paths cross-reference
    must read `files` so a zero-coverage lifecycle file is still flagged."""
    from audit_core.phases.p1_fingerprinting.forge_coverage import (
        find_untested_critical_paths,
    )
    attack_surface = {"lifecycle": [
        {"state": "Emergency/Migration", "entryFunctions": ["migrate()"],
         "files": ["src/Vault.sol"]},
    ]}
    out = find_untested_critical_paths(["src/Vault.sol"], [], attack_surface)
    assert any("Emergency/Migration lifecycle" in c and "src/Vault.sol" in c
               for c in out)


# ── production-path filtering (#2845) ───────────────────────────────────────


class TestProductionPathFilter:
    """#2845: forge reports `test/`/`script/` files (and solidity-coverage
    reports mocks); emitting them as zero-coverage put a deploy script and a
    mock token on the manual-review queue as audit blind spots. The identical
    p3 classifier already filtered them (#1852); the p1 copy did not."""

    RECORDS = [
        {"file": "src/Strategy.sol", "line": 0.0, "statement": 0.0,
         "branch": 0.0, "function": 0.0},
        {"file": "script/Deploy.s.sol", "line": 0.0, "statement": 0.0,
         "branch": 0.0, "function": 0.0},
        {"file": "test/mocks/MockERC20.sol", "line": 0.0, "statement": 0.0,
         "branch": 0.0, "function": 0.0},
    ]

    def test_zero_coverage_excludes_scripts_and_mocks(self):
        # A deploy script / mock token at 0% is not a production blind spot; only
        # the real source file may reach zeroCoverage. (#2845)
        zero = classify_zero_coverage(self.RECORDS)
        assert zero == ["src/Strategy.sol"]

    def test_low_branch_excludes_scripts_and_mocks(self):
        # Same filter on the low-branch list — a half-tested test helper is not
        # an auditor's blind spot. (#2845)
        records = [
            {"file": "src/Vault.sol", "line": 80.0, "statement": 80.0,
             "branch": 20.0, "function": 90.0},
            {"file": "test/Vault.t.sol", "line": 80.0, "statement": 80.0,
             "branch": 20.0, "function": 90.0},
            {"file": "script/Deploy.s.sol", "line": 80.0, "statement": 80.0,
             "branch": 20.0, "function": 90.0},
            {"file": "src/mocks/MockOracle.sol", "line": 80.0, "statement": 80.0,
             "branch": 20.0, "function": 90.0},
        ]
        assert [e.contract for e in classify_low_branch(records)] == ["src/Vault.sol"]

    def test_lcov_records_are_filtered_too(self):
        lcov = (
            "TN:\nSF:src/Strategy.sol\nLF:12\nLH:0\nFNF:4\nFNH:0\nBRF:2\nBRH:0\n"
            "end_of_record\n"
            "TN:\nSF:script/Deploy.s.sol\nLF:20\nLH:0\nFNF:3\nFNH:0\nBRF:0\nBRH:0\n"
            "end_of_record\n"
            "TN:\nSF:test/mocks/MockERC20.sol\nLF:15\nLH:0\nFNF:5\nFNH:0\nBRF:0\n"
            "BRH:0\nend_of_record\n"
        )
        assert classify_zero_coverage(parse_lcov_to_records(lcov)) == [
            "src/Strategy.sol",
        ]

    def test_production_dirs_that_merely_contain_test_are_kept(self):
        # Segment-anchored like the p3 filter: `latest/`, `contest/`, `attest/`
        # are production directories and must not be dropped. (#2845)
        records = [
            {"file": "src/latest/Vault.sol", "line": 0.0, "statement": 0.0,
             "branch": 0.0, "function": 0.0},
            {"file": "contracts/contest/Auction.sol", "line": 0.0, "statement": 0.0,
             "branch": 0.0, "function": 0.0},
        ]
        assert classify_zero_coverage(records) == [r["file"] for r in records]

    def test_untested_critical_paths_no_longer_flag_a_deploy_script(self):
        # End-to-end shape of the report defect: a high-priority attack-surface
        # entry pointing at a script must not become an "untested critical
        # path". (#2845)
        zero = classify_zero_coverage(self.RECORDS)
        attack_surface = {"attackSurface": [
            {"target": "script/Deploy.s.sol", "priority": "high", "rationale": "x"},
        ]}
        assert find_untested_critical_paths(zero, [], attack_surface) == []


# ── non-zero forge exit must not discard a valid lcov.info (#2847) ──────────


LCOV_ONE_UNTESTED = (
    "TN:\nSF:src/Strategy.sol\nFN:10,execute\nFNDA:0,execute\nFNF:4\nFNH:0\n"
    "DA:10,0\nLF:12\nLH:0\nBRF:2\nBRH:0\nend_of_record\n"
)


class TestNonZeroExitLcov:
    """#2847: `forge coverage` exits non-zero whenever any test in the target
    suite fails while still writing a complete lcov.info. Gating the read on
    `returncode == 0` threw that tracefile away, so a wholly untested contract
    was reported as having no coverage gaps at all."""

    def test_lcov_written_by_failing_run_is_used(self, tmp_path, monkeypatch):
        # One failing test in the audited suite → exit 1 with a full lcov.info;
        # the untested contract must still show up in zeroCoverage. (#2847)
        import subprocess

        import audit_core.phases.p1_fingerprinting.forge_coverage as fc

        monkeypatch.setattr(fc, "which", lambda _: True)
        calls: list[list[str]] = []

        def fake_run(cmd, cwd, timeout=600, env=None):
            calls.append(list(cmd))
            (tmp_path / "lcov.info").write_text(LCOV_ONE_UNTESTED)
            return subprocess.CompletedProcess(cmd, returncode=1, stdout="", stderr="")

        monkeypatch.setattr(fc, "run", fake_run)

        result = run_forge_coverage(
            tmp_path, scope={}, fingerprint={}, attack_surface={}, actors={},
        )
        assert result.zeroCoverage == ["src/Strategy.sol"]
        # and the 10-minute summary re-run is not needed any more
        assert calls == [["forge", "coverage", "--report", "lcov"]]

    def test_failing_run_cross_references_critical_paths(self, tmp_path, monkeypatch):
        # The downstream consequence: p2 review planning gets the untested
        # high-priority target instead of an empty list. (#2847)
        import subprocess

        import audit_core.phases.p1_fingerprinting.forge_coverage as fc

        monkeypatch.setattr(fc, "which", lambda _: True)

        def fake_run(cmd, cwd, timeout=600, env=None):
            (tmp_path / "lcov.info").write_text(LCOV_ONE_UNTESTED)
            return subprocess.CompletedProcess(cmd, returncode=1, stdout="", stderr="")

        monkeypatch.setattr(fc, "run", fake_run)

        attack_surface = {"attackSurface": [
            {"target": "src/Strategy.sol", "priority": "high", "rationale": "x"},
        ]}
        result = run_forge_coverage(
            tmp_path, scope={}, fingerprint={}, attack_surface=attack_surface,
            actors={},
        )
        assert any("src/Strategy.sol" in c and "zero coverage" in c
                   for c in result.untestedCriticalPaths)

    def test_stale_lcov_from_an_earlier_run_is_not_read(self, tmp_path, monkeypatch):
        # The other half of the contract: a tracefile this run did not write is
        # not coverage evidence — it degrades to "unknown", not to stale
        # numbers. (#2847)
        import subprocess

        import audit_core.phases.p1_fingerprinting.forge_coverage as fc

        (tmp_path / "lcov.info").write_text(LCOV_ONE_UNTESTED)
        monkeypatch.setattr(fc, "which", lambda _: True)
        monkeypatch.setattr(
            fc, "run",
            lambda *a, **k: subprocess.CompletedProcess(
                a[0] if a else [], returncode=1, stdout="", stderr="",
            ),
        )
        out = tmp_path / "output"
        result = run_forge_coverage(
            tmp_path, scope={}, fingerprint={}, attack_surface={}, actors={},
            output_dir=out,
        )
        assert result.zeroCoverage == []
        text = (out / "raw" / "forge-coverage-analysis.txt").read_text()
        assert "UNKNOWN" in text  # empty ≠ clean

    def test_summary_fallback_parses_on_non_zero_exit(self, tmp_path, monkeypatch):
        # Same defect on the fallback path: the summary table is printed even
        # when a test fails, so it must be parsed rather than discarded. (#2847)
        import subprocess

        import audit_core.phases.p1_fingerprinting.forge_coverage as fc

        monkeypatch.setattr(fc, "which", lambda _: True)
        monkeypatch.setattr(
            fc, "run",
            lambda *a, **k: subprocess.CompletedProcess(
                a[0] if a else [], returncode=1,
                stdout=SAMPLE_FORGE_OUTPUT, stderr="",
            ),
        )
        result = run_forge_coverage(
            tmp_path, scope={}, fingerprint={}, attack_surface={}, actors={},
        )
        assert "src/Strategy.sol" in result.zeroCoverage
        assert "src/Settlement.sol" in result.zeroCoverage


# ── explicit JSON nulls must degrade, not crash (#3051) ────────────────────


class TestNullArtefactValues:
    """#3051: `d.get(k, default)` hands back `None` for a key that is present
    but null, so a hand-edited / partially-populated upstream artifact aborted
    Phase 1.5.1 with AttributeError/TypeError instead of degrading."""

    def test_null_test_scan(self):
        assert check_adversarial_tests({"testScan": None}) is False

    def test_null_test_counts(self):
        fp = {"testScan": {"invariantTestCount": None, "revertTestCount": None}}
        assert check_adversarial_tests(fp) is False

    def test_null_attack_surface_sections(self):
        for key in ("attackSurface", "lifecycle", "asyncBoundaries"):
            assert find_untested_critical_paths(["src/V.sol"], [], {key: None}) == []

    def test_null_lifecycle_entry_functions(self):
        attack_surface = {"lifecycle": [{"state": "Paused", "entryFunctions": None}]}
        assert find_untested_critical_paths(["src/V.sol"], [], attack_surface) == []

    def test_null_async_files(self):
        attack_surface = {"asyncBoundaries": [{"pattern": "bridge", "files": None}]}
        assert find_untested_critical_paths(["src/V.sol"], [], attack_surface) == []

    def test_null_actors(self):
        assert find_untested_privileged_functions(["src/V.sol"], [], {"actors": None}) == []

    def test_null_powers(self):
        actors = {"actors": [{"name": "owner", "powers": None}]}
        assert find_untested_privileged_functions(["src/V.sol"], [], actors) == []


# ── proxy / CA env passthrough and LCOV diagnostics (#3152) ────────────────


class TestProxyEnvPassthrough:
    """#3152: the #1827 secret scrub also removed the variables forge needs to
    reach binaries.soliditylang.org, so in a proxied container every compile —
    and therefore every coverage run — failed, silently."""

    def test_proxy_and_ca_vars_survive_the_scrub(self, monkeypatch):
        # forge's svm downloads the pragma-matching solc over HTTPS on first
        # compile; scrubbing HTTPS_PROXY / SSL_CERT_FILE made that impossible in
        # a proxy-only container and coverage came back empty with no reason
        # given. (#3152)
        from audit_core.phases.p1_fingerprinting.forge_coverage import (
            _scrubbed_environ,
        )

        monkeypatch.setenv("HTTPS_PROXY", "http://proxy:8080")
        monkeypatch.setenv("http_proxy", "http://proxy:8080")
        monkeypatch.setenv("NO_PROXY", "localhost")
        monkeypatch.setenv("SSL_CERT_FILE", "/root/.ccr/ca-bundle.crt")
        monkeypatch.setenv("NODE_EXTRA_CA_CERTS", "/root/.ccr/ca-bundle.crt")
        monkeypatch.setenv("XDG_CACHE_HOME", "/cache")
        monkeypatch.setenv("ETHERSCAN_API_KEY", "supersecret")

        with _scrubbed_environ():
            assert os.environ.get("HTTPS_PROXY") == "http://proxy:8080"
            assert os.environ.get("http_proxy") == "http://proxy:8080"
            assert os.environ.get("NO_PROXY") == "localhost"
            assert os.environ.get("SSL_CERT_FILE") == "/root/.ccr/ca-bundle.crt"
            assert os.environ.get("NODE_EXTRA_CA_CERTS") == "/root/.ccr/ca-bundle.crt"
            assert os.environ.get("XDG_CACHE_HOME") == "/cache"
            # the #1827 boundary still holds — secrets stay scrubbed
            assert "ETHERSCAN_API_KEY" not in os.environ

    def test_lcov_run_output_is_saved(self, tmp_path, monkeypatch):
        # The LCOV invocation's stdout/stderr were discarded entirely, so an
        # environmental failure (no egress for solc) left an empty coverage
        # section and nothing on disk explaining why. (#3152)
        import subprocess

        import audit_core.phases.p1_fingerprinting.forge_coverage as fc

        monkeypatch.setattr(fc, "which", lambda _: True)
        monkeypatch.setattr(
            fc, "run",
            lambda *a, **k: subprocess.CompletedProcess(
                a[0] if a else [], returncode=1, stdout="Compiling...",
                stderr="Error: could not download solc 0.8.19",
            ),
        )
        out = tmp_path / "out"
        run_forge_coverage(
            tmp_path, scope={}, fingerprint={}, attack_surface={}, actors={},
            output_dir=out,
        )
        stderr_txt = (out / "raw" / "forge-coverage-lcov-stderr.txt").read_text()
        assert "could not download solc" in stderr_txt
        assert (out / "raw" / "forge-coverage-lcov-stdout.txt").exists()


# ── CRLF tracefiles (#3154) ────────────────────────────────────────────────


class TestLcovCrlf:
    """#3154: the LF/LH/FNF/FNH/BRF/BRH patterns anchor with `$` under
    re.MULTILINE, so a `\\r` before the newline defeated every one of them."""

    def test_crlf_tracefile_parses_identically_to_lf(self):
        # An lcov.info with CRLF endings (Windows, core.autocrlf=true, or a CI
        # artifact) parsed its SF: lines fine but returned 0% for every counter,
        # so classify_zero_coverage flagged 100% of the codebase as untested and
        # every high-priority target became an "untested critical path". (#3154)
        lf_text = (
            "TN:\nSF:src/Vault.sol\nLF:10\nLH:10\nFNF:2\nFNH:2\n"
            "BRF:4\nBRH:3\nend_of_record\n"
        )
        crlf_text = lf_text.replace("\n", "\r\n")
        assert parse_lcov_to_records(crlf_text) == parse_lcov_to_records(lf_text)

    def test_crlf_covered_file_is_not_zero_coverage(self):
        # The concrete auditor-facing consequence: a fully covered contract read
        # from a CRLF tracefile was reported as zero coverage. (#3154)
        crlf = (
            "TN:\r\nSF:src/Vault.sol\r\nLF:10\r\nLH:10\r\nFNF:2\r\nFNH:2\r\n"
            "BRF:4\r\nBRH:4\r\nend_of_record\r\n"
        )
        records = parse_lcov_to_records(crlf)
        assert records[0]["line"] == 100.0
        assert records[0]["lf"] == 10
        assert classify_zero_coverage(records) == []


# ── nothing-instrumentable records are N/A, not 0% (#3156, #3158) ──────────


class TestNothingToCoverIsNotZeroCoverage:
    """#3156/#3158: `LF:0`/`FNF:0` (interface, constants library, a block
    truncated by the 600 s timeout) is "nothing to cover", which must not be
    reported as "none of it covered"."""

    def test_interface_record_is_not_flagged_zero_coverage(self):
        # forge emits LF:0/FNF:0 for an interface; that became line=0.0,
        # function=0.0 and the file was listed as completely untested. (#3156)
        lcov = (
            "TN:\nSF:src/interfaces/IVault.sol\nFNF:0\nFNH:0\nLF:0\nLH:0\n"
            "BRF:0\nBRH:0\nend_of_record\n"
            "TN:\nSF:src/Vault.sol\nLF:10\nLH:0\nFNF:2\nFNH:0\n"
            "BRF:4\nBRH:0\nend_of_record\n"
        )
        records = parse_lcov_to_records(lcov)
        zero = classify_zero_coverage(records)
        assert zero == ["src/Vault.sol"]  # the real gap, not the interface

    def test_interface_not_reported_as_untested_critical_path(self):
        # End-to-end: with the interface in zeroCoverage and listed high-priority
        # in the attack surface, the audit reported
        # "src/interfaces/IVault.sol (zero coverage, high-priority target)". (#3156)
        lcov = (
            "TN:\nSF:src/interfaces/IVault.sol\nFNF:0\nFNH:0\nLF:0\nLH:0\n"
            "BRF:0\nBRH:0\nend_of_record\n"
        )
        records = parse_lcov_to_records(lcov)
        attack_surface = {"attackSurface": [
            {"target": "src/interfaces/IVault.sol", "priority": "high"},
        ]}
        zero = classify_zero_coverage(records)
        assert find_untested_critical_paths(zero, [], attack_surface) == []

    def test_truncated_final_block_is_na_not_zero(self):
        # A run killed by the 600 s timeout leaves a final block with SF: and no
        # counters at all; it used to come back 0% across the board. (#3156)
        lcov = (
            "TN:\nSF:src/Vault.sol\nLF:10\nLH:10\nFNF:2\nFNH:2\n"
            "BRF:4\nBRH:4\nend_of_record\nTN:\nSF:src/Truncated.sol\n"
        )
        records = parse_lcov_to_records(lcov)
        truncated = next(r for r in records if r["file"] == "src/Truncated.sol")
        assert truncated["line"] == -1.0
        assert truncated["function"] == -1.0
        assert classify_zero_coverage(records) == []

    def test_lineless_but_functionless_only_partly_na_still_flagged(self):
        # A file whose functions exist and are all unhit is a genuine gap even
        # when LF is absent — the N/A sentinel must not swallow it. (#3156)
        lcov = "TN:\nSF:src/Only.sol\nFNF:3\nFNH:0\nend_of_record\n"
        records = parse_lcov_to_records(lcov)
        assert records[0]["line"] == -1.0
        assert classify_zero_coverage(records) == ["src/Only.sol"]

    def test_records_to_test_coverage_skips_na_files(self):
        # The aggregate path had the same check; an interface landed in
        # SuiteCoverage.zeroCoverage. (#3156)
        lcov = (
            "TN:\nSF:src/IFace.sol\nLF:0\nLH:0\nFNF:0\nFNH:0\nend_of_record\n"
            "TN:\nSF:src/Vault.sol\nLF:10\nLH:8\nFNF:2\nFNH:2\n"
            "BRF:4\nBRH:2\nend_of_record\n"
        )
        cov, zero_cov, _low = records_to_test_coverage(parse_lcov_to_records(lcov))
        assert zero_cov == []
        assert cov.linePercent == 80.0  # weighted over the file that has lines


class TestBranchlessAggregate:
    """#3158: with no branches anywhere, branchPercent was written as the
    literal 0.0 while every per-file record carried the -1 N/A sentinel."""

    def test_fully_branchless_repo_reports_na_not_zero(self):
        # A repo of pure getters/constants has no branches to cover; reporting
        # "0% branch coverage" to the p5 consumer and the dashboards told the
        # auditor the branches were all untested. (#3158)
        lcov = (
            "TN:\nSF:src/A.sol\nLF:10\nLH:10\nFNF:2\nFNH:2\nBRF:0\nBRH:0\nend_of_record\n"
            "TN:\nSF:src/B.sol\nLF:5\nLH:5\nFNF:1\nFNH:1\nBRF:0\nBRH:0\nend_of_record\n"
        )
        records = parse_lcov_to_records(lcov)
        assert all(r["branch"] == -1.0 for r in records)
        cov, _zero, low_branch = records_to_test_coverage(records)
        assert cov.branchPercent == -1.0  # N/A, matching the per-file sentinel
        assert low_branch == []
        assert cov.linePercent == 100.0  # lines are still genuinely measured

    def test_unweighted_avg_of_all_na_branches_is_na(self):
        # Same hole on the no-raw-counts path (summary-table records): filtering
        # every value out returned 0.0 rather than N/A. (#3158)
        records = [
            {"file": "A.sol", "line": 100.0, "statement": 100.0,
             "branch": -1.0, "function": 100.0},
            {"file": "B.sol", "line": 80.0, "statement": 80.0,
             "branch": -1.0, "function": 100.0},
        ]
        cov, _zero, _low = records_to_test_coverage(records)
        assert cov.branchPercent == -1.0
        assert cov.linePercent == 90.0


# ── #3468 — a run that collected no test measured nothing ─────────────────


class TestZeroTestsIsUnknownNotZero:
    """`forge coverage` on a project with no `.sol` tests exits 0 and writes a
    complete LCOV listing every contract at 0%. Nothing in the result marked it
    unmeasured, so 17 zero-coverage contracts and 13 untested critical paths
    were reported for a target whose real (TypeScript) suite references the core
    contract from 21 files."""

    LCOV = (
        "SF:contracts/Vault.sol\nLF:40\nLH:0\nBRF:8\nBRH:0\nFNF:6\nFNH:0\nend_of_record\n"
        "SF:contracts/Controller.sol\nLF:20\nLH:0\nBRF:4\nBRH:0\nFNF:3\nFNH:0\nend_of_record\n"
    )
    COVERED = (
        "SF:contracts/Vault.sol\nLF:40\nLH:38\nBRF:8\nBRH:7\nFNF:6\nFNH:6\nend_of_record\n"
        "SF:contracts/Controller.sol\nLF:20\nLH:0\nBRF:4\nBRH:0\nFNF:3\nFNH:0\nend_of_record\n"
    )

    def _run(self, tmp_path, monkeypatch, lcov, tests=()):
        import audit_core.phases.p1_fingerprinting.forge_coverage as fc

        repo = tmp_path / "proto"
        (repo / "contracts").mkdir(parents=True)
        for rel in tests:
            path = repo / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("contract T {}\n")
        (repo / "lcov.info").write_text(lcov)

        monkeypatch.setattr(fc, "which", lambda _: "/usr/bin/forge")
        monkeypatch.setattr(fc, "run", lambda *a, **kw: SimpleNamespace(
            returncode=0, stdout="", stderr=""))
        monkeypatch.setattr(fc, "untrusted_build_gate", lambda: SimpleNamespace(
            allowed=True, isolated=False, reason=""))
        attack_surface = {"attackSurface": [
            {"target": "contracts/Vault.sol", "priority": "high"},
            {"target": "contracts/Controller.sol", "priority": "high"},
        ]}
        return fc.run_forge_coverage(
            repo, scope={}, fingerprint={}, attack_surface=attack_surface,
            actors={})

    def test_all_zero_with_no_tests_is_degraded(self, tmp_path, monkeypatch):
        r = self._run(tmp_path, monkeypatch, self.LCOV)
        assert "UNMEASURED" in r.degraded
        assert "no Solidity test file" in r.degraded

    def test_the_fabricated_zeros_do_not_reach_the_consumer(
            self, tmp_path, monkeypatch):
        # p2 review_planning reads untestedCriticalPaths; a populated list here
        # is what ranked every core contract untested.
        r = self._run(tmp_path, monkeypatch, self.LCOV)
        assert r.zeroCoverage == []
        assert r.untestedCriticalPaths == []
        assert r.untestedPrivilegedFunctions == []

    def test_a_real_suite_still_measures(self, tmp_path, monkeypatch):
        r = self._run(tmp_path, monkeypatch, self.LCOV,
                      tests=("test/Vault.t.sol",))
        assert r.degraded == ""
        assert "contracts/Vault.sol" in r.zeroCoverage

    def test_tests_elsewhere_are_proven_by_a_non_zero_record(
            self, tmp_path, monkeypatch):
        # No test file where we look, but something covered Vault -- so a suite
        # ran, and the measurement is real. "Nothing found where I looked" is
        # not on its own evidence that nothing ran.
        r = self._run(tmp_path, monkeypatch, self.COVERED)
        assert r.degraded == ""
        assert r.zeroCoverage == ["contracts/Controller.sol"]

    def test_audit_cores_own_harness_is_not_the_projects_test(
            self, tmp_path, monkeypatch):
        r = self._run(tmp_path, monkeypatch, self.LCOV,
                      tests=("test/audit-core/Invariants.t.sol",))
        assert "UNMEASURED" in r.degraded


# ── #3835 — "forge ran, parsed nothing" is UNKNOWN, not clean ─────────────


class TestNothingParsedIsDegraded:
    """A container repo holding several Foundry sub-projects has no root
    `foundry.toml`, so `forge coverage` at the top exits 0 with "Nothing to
    compile". The raw analysis text said "coverage is UNKNOWN here, not clean"
    and the artifact said `degraded: ""` beside four empty lists, which reads as
    a real measurement finding nothing untested."""

    def _run(self, tmp_path, monkeypatch, *, returncode=0, stdout=""):
        import audit_core.phases.p1_fingerprinting.forge_coverage as fc

        repo = tmp_path / "container"
        (repo / "sub" / "src").mkdir(parents=True)
        monkeypatch.setattr(fc, "which", lambda _: "/usr/bin/forge")
        monkeypatch.setattr(fc, "run", lambda *a, **kw: SimpleNamespace(
            returncode=returncode, stdout=stdout, stderr=""))
        monkeypatch.setattr(fc, "untrusted_build_gate", lambda: SimpleNamespace(
            allowed=True, isolated=False, reason=""))
        return fc.run_forge_coverage(
            repo, scope={}, fingerprint={}, attack_surface={}, actors={})

    def test_no_parseable_record_is_marked_degraded(self, tmp_path, monkeypatch):
        r = self._run(tmp_path, monkeypatch, stdout="Nothing to compile")
        assert "UNKNOWN" in r.degraded
        assert r.zeroCoverage == []

    def test_the_empty_block_cannot_outrank_a_real_measurement(
            self, tmp_path, monkeypatch):
        # merge_coverage_blocks refuses a degraded result but INTERSECTS two
        # real ones, so while this block claimed to be a measurement it emptied
        # hardhat's zeroCoverage list.
        r = self._run(tmp_path, monkeypatch, stdout="Nothing to compile")
        prior = {"source": "hardhat", "degraded": "",
                 "zeroCoverage": ["contracts/Vault.sol"],
                 "lowBranchCoverage": [], "untestedCriticalPaths": [],
                 "untestedPrivilegedFunctions": [],
                 "adversarialTestsExist": False}
        out = merge_test_coverage(prior, r, "forge")
        assert out["zeroCoverage"] == ["contracts/Vault.sol"]

    def test_a_real_measurement_is_still_not_degraded(self, tmp_path, monkeypatch):
        table = (
            "| File            | % Lines | % Statements | % Branches | % Funcs |\n"
            "| src/A.sol       | 90.00% (9/10) | 90.00% (9/10) | 50.00% (1/2) | 100.00% (2/2) |\n"
        )
        r = self._run(tmp_path, monkeypatch, stdout=table)
        assert r.degraded == ""


# ── #3469 — two producers, one artifact block ─────────────────────────────


class TestCoverageProducersDoNotClobber:
    """forge_coverage and hardhat_coverage both own `testCoverage`. Last writer
    won, so forge's no-tests reading (17 zero-coverage) replaced hardhat's
    correct one (13), and re-running hardhat flipped it back."""

    def _analysis(self, zero, *, degraded="", source=""):
        return CoverageAnalysis(
            zeroCoverage=list(zero),
            untestedCriticalPaths=[f"{f}: high-priority target" for f in zero],
            degraded=degraded, source=source)

    def test_a_first_write_is_taken_whole(self):
        out = merge_test_coverage(None, self._analysis(["a.sol"]), "forge")
        assert out["zeroCoverage"] == ["a.sol"]
        assert out["source"] == "forge"

    def test_a_degraded_result_never_erases_a_measurement(self):
        prior = asdict(self._analysis(["a.sol"], source="hardhat"))
        out = merge_test_coverage(
            prior, self._analysis(["a.sol", "b.sol", "c.sol"],
                                  degraded="ran no test"), "forge")
        assert out["zeroCoverage"] == ["a.sol"]
        assert out["source"] == "hardhat"
        assert "forge ran but measured nothing" in out["reconciliation"]

    def test_a_measurement_replaces_a_degraded_result(self):
        prior = asdict(self._analysis(
            ["a.sol", "b.sol"], source="forge", degraded="ran no test"))
        out = merge_test_coverage(prior, self._analysis(["a.sol"]), "hardhat")
        assert out["zeroCoverage"] == ["a.sol"]
        assert out["source"] == "hardhat"
        assert "replaced a degraded forge result" in out["reconciliation"]

    def test_two_measurements_are_intersected_not_replaced(self):
        # A file is untested only where both agree. Union would let a producer
        # that cannot see a file assert it is untested -- the same bug again.
        prior = asdict(self._analysis(["a.sol", "b.sol"], source="hardhat"))
        out = merge_test_coverage(
            prior, self._analysis(["b.sol", "c.sol"]), "forge")
        assert out["zeroCoverage"] == ["b.sol"]
        assert out["untestedCriticalPaths"] == ["b.sol: high-priority target"]
        assert out["source"] == "forge+hardhat"
        assert "only where both agree" in out["reconciliation"]

    def test_a_re_run_of_the_same_producer_replaces_itself(self):
        prior = asdict(self._analysis(["a.sol", "b.sol"], source="forge"))
        out = merge_test_coverage(prior, self._analysis(["a.sol"]), "forge")
        assert out["zeroCoverage"] == ["a.sol"]

    def test_adversarial_tests_survive_from_either_producer(self):
        prior = asdict(CoverageAnalysis(
            adversarialTestsExist=True, source="hardhat"))
        out = merge_test_coverage(prior, CoverageAnalysis(), "forge")
        assert out["adversarialTestsExist"] is True

    def test_a_malformed_prior_block_does_not_crash(self):
        for bad in (None, {}, [], "nope", {"source": None}):
            assert merge_test_coverage(
                bad, self._analysis(["a.sol"]), "forge")["source"] == "forge"
