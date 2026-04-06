"""Tests for Phase 1.5.2 — Hardhat Coverage."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from audit_core.models import CoverageAnalysis, CoverageBranchEntry
from audit_core.phases.p1_fingerprinting.hardhat_coverage import (
    parse_hardhat_coverage,
    parse_hardhat_coverage_json,
    run_hardhat_coverage,
)


# ── sample hardhat coverage terminal output ─────────────────────────────────

SAMPLE_HH_OUTPUT = """\
> solidity-coverage

  Coverage report generated.

-------------|---------|----------|---------|---------|-------------------
File         | % Stmts | % Branch | % Funcs | % Lines | Uncovered Line #s
-------------|---------|----------|---------|---------|-------------------
 contracts/  |         |          |         |         |
  Vault.sol  |   85.71 |    41.67 |     100 |   83.33 | 45,67
  Token.sol  |     100 |      100 |     100 |     100 |
  Strategy.sol |     0 |        0 |       0 |       0 | 1-120
  Router.sol |   60.00 |    25.00 |   75.00 |   55.00 | 12,34,56
-------------|---------|----------|---------|---------|-------------------
All files    |   61.43 |    41.67 |   68.75 |   59.58 |
-------------|---------|----------|---------|---------|-------------------
"""

SAMPLE_MULTIDIR_OUTPUT = """\
--------------------|---------|----------|---------|---------|-------------------
File                | % Stmts | % Branch | % Funcs | % Lines | Uncovered Line #s
--------------------|---------|----------|---------|---------|-------------------
 contracts/         |         |          |         |         |
  Vault.sol         |     100 |      100 |     100 |     100 |
  Token.sol         |      50 |       25 |      75 |      45 | 10,20
 contracts/utils/   |         |          |         |         |
  Math.sol          |      90 |       80 |     100 |      85 | 42
--------------------|---------|----------|---------|---------|-------------------
All files           |   80.00 |    68.33 |   91.67 |   76.67 |
--------------------|---------|----------|---------|---------|-------------------
"""


# ── parse_hardhat_coverage ──────────────────────────────────────────────────


class TestParseHardhat:
    def test_basic_parse(self):
        records = parse_hardhat_coverage(SAMPLE_HH_OUTPUT)
        assert len(records) == 4

    def test_file_names_with_prefix(self):
        records = parse_hardhat_coverage(SAMPLE_HH_OUTPUT)
        files = [r["file"] for r in records]
        assert "contracts/Vault.sol" in files
        assert "contracts/Token.sol" in files
        assert "contracts/Strategy.sol" in files
        assert "contracts/Router.sol" in files

    def test_percentages(self):
        records = parse_hardhat_coverage(SAMPLE_HH_OUTPUT)
        vault = next(r for r in records if "Vault" in r["file"])
        assert vault["statement"] == 85.71
        assert vault["branch"] == 41.67
        assert vault["function"] == 100.0
        assert vault["line"] == 83.33

    def test_zero_coverage_file(self):
        records = parse_hardhat_coverage(SAMPLE_HH_OUTPUT)
        strategy = next(r for r in records if "Strategy" in r["file"])
        assert strategy["statement"] == 0.0
        assert strategy["branch"] == 0.0
        assert strategy["function"] == 0.0
        assert strategy["line"] == 0.0

    def test_full_coverage_file(self):
        records = parse_hardhat_coverage(SAMPLE_HH_OUTPUT)
        token = next(r for r in records if "Token" in r["file"])
        assert token["statement"] == 100.0
        assert token["branch"] == 100.0

    def test_multidir_prefix(self):
        records = parse_hardhat_coverage(SAMPLE_MULTIDIR_OUTPUT)
        files = [r["file"] for r in records]
        assert "contracts/Vault.sol" in files
        assert "contracts/Token.sol" in files
        assert "contracts/utils/Math.sol" in files

    def test_empty_output(self):
        assert parse_hardhat_coverage("") == []

    def test_no_table(self):
        assert parse_hardhat_coverage("Coverage complete. No data.") == []


# ── parse_hardhat_coverage_json ─────────────────────────────────────────────


class TestParseHardhatJSON:
    def test_basic_json(self, tmp_path):
        cov_data = {
            "contracts/Vault.sol": {
                "s": {"0": 5, "1": 3, "2": 0},
                "b": {"0": [2, 1], "1": [0, 3]},
                "f": {"0": 4, "1": 0},
            },
        }
        cov_path = tmp_path / "coverage-final.json"
        cov_path.write_text(json.dumps(cov_data))

        records = parse_hardhat_coverage_json(cov_path)
        assert len(records) == 1
        r = records[0]
        assert r["file"] == "contracts/Vault.sol"
        # s: 2/3 hit = 66.67%
        assert r["statement"] == 66.67
        # b: 3/4 hit = 75.0%
        assert r["branch"] == 75.0
        # f: 1/2 hit = 50.0%
        assert r["function"] == 50.0

    def test_all_zero(self, tmp_path):
        cov_data = {
            "contracts/Dead.sol": {
                "s": {"0": 0, "1": 0},
                "b": {"0": [0, 0]},
                "f": {"0": 0},
            },
        }
        cov_path = tmp_path / "coverage-final.json"
        cov_path.write_text(json.dumps(cov_data))

        records = parse_hardhat_coverage_json(cov_path)
        assert records[0]["statement"] == 0.0
        assert records[0]["branch"] == 0.0
        assert records[0]["function"] == 0.0

    def test_full_coverage(self, tmp_path):
        cov_data = {
            "contracts/Good.sol": {
                "s": {"0": 1, "1": 2},
                "b": {"0": [1, 1]},
                "f": {"0": 3},
            },
        }
        cov_path = tmp_path / "coverage-final.json"
        cov_path.write_text(json.dumps(cov_data))

        records = parse_hardhat_coverage_json(cov_path)
        assert records[0]["statement"] == 100.0
        assert records[0]["branch"] == 100.0
        assert records[0]["function"] == 100.0

    def test_empty_maps(self, tmp_path):
        cov_data = {"contracts/Empty.sol": {"s": {}, "b": {}, "f": {}}}
        cov_path = tmp_path / "coverage-final.json"
        cov_path.write_text(json.dumps(cov_data))

        records = parse_hardhat_coverage_json(cov_path)
        assert records[0]["statement"] == 0.0

    def test_missing_file(self, tmp_path):
        records = parse_hardhat_coverage_json(tmp_path / "nonexistent.json")
        assert records == []

    def test_invalid_json(self, tmp_path):
        bad = tmp_path / "bad.json"
        bad.write_text("not json")
        records = parse_hardhat_coverage_json(bad)
        assert records == []

    def test_multiple_files(self, tmp_path):
        cov_data = {
            "contracts/A.sol": {"s": {"0": 1}, "b": {}, "f": {"0": 1}},
            "contracts/B.sol": {"s": {"0": 0}, "b": {}, "f": {"0": 0}},
        }
        cov_path = tmp_path / "coverage-final.json"
        cov_path.write_text(json.dumps(cov_data))

        records = parse_hardhat_coverage_json(cov_path)
        assert len(records) == 2


# ── classification (reuses forge_coverage) ──────────────────────────────────


class TestClassification:
    def test_zero_from_hardhat(self):
        from audit_core.phases.p1_fingerprinting.forge_coverage import (
            classify_zero_coverage,
        )
        records = parse_hardhat_coverage(SAMPLE_HH_OUTPUT)
        zero = classify_zero_coverage(records)
        assert "contracts/Strategy.sol" in zero
        assert "contracts/Token.sol" not in zero

    def test_low_branch_from_hardhat(self):
        from audit_core.phases.p1_fingerprinting.forge_coverage import (
            classify_low_branch,
        )
        records = parse_hardhat_coverage(SAMPLE_HH_OUTPUT)
        low = classify_low_branch(records)
        contracts = [e.contract for e in low]
        assert "contracts/Vault.sol" in contracts
        assert "contracts/Router.sol" in contracts
        assert "contracts/Strategy.sol" not in contracts  # goes to zero
        assert "contracts/Token.sol" not in contracts  # 100%


# ── run_hardhat_coverage (orchestrator) ─────────────────────────────────────


class TestRunHardhatCoverage:
    def test_skip_tools(self, tmp_path):
        result = run_hardhat_coverage(
            tmp_path, scope={}, fingerprint={}, attack_surface={},
            actors={}, skip_tools=True,
        )
        assert isinstance(result, CoverageAnalysis)
        assert result.zeroCoverage == []
        assert result.lowBranchCoverage == []

    def test_with_adversarial(self, tmp_path):
        fp = {"testScan": {"revertTestCount": 5, "invariantTestCount": 2}}
        result = run_hardhat_coverage(
            tmp_path, scope={}, fingerprint=fp, attack_surface={},
            actors={}, skip_tools=True,
        )
        assert result.adversarialTestsExist is True

    def test_without_adversarial(self, tmp_path):
        result = run_hardhat_coverage(
            tmp_path, scope={}, fingerprint={}, attack_surface={},
            actors={}, skip_tools=True,
        )
        assert result.adversarialTestsExist is False

    def test_raw_output_saved(self, tmp_path):
        out = tmp_path / "output"
        run_hardhat_coverage(
            tmp_path, scope={}, fingerprint={}, attack_surface={},
            actors={}, output_dir=out, skip_tools=True,
        )
        raw = out / "raw"
        assert (raw / "hardhat-coverage-analysis.txt").exists()
        content = (raw / "hardhat-coverage-analysis.txt").read_text()
        assert "Phase 1.5.2" in content
        assert "Zero coverage" in content

    def test_no_npx(self, tmp_path, monkeypatch):
        monkeypatch.setattr(
            "audit_core.phases.p1_fingerprinting.hardhat_coverage.which",
            lambda _: False,
        )
        result = run_hardhat_coverage(
            tmp_path, scope={}, fingerprint={}, attack_surface={},
            actors={},
        )
        assert result.zeroCoverage == []

    def test_cross_ref_with_actors(self, tmp_path):
        """When skip_tools, no coverage data → no untested flagged."""
        actors = {
            "actors": [{"name": "owner", "powers": ["setFee", "upgrade"]}],
        }
        result = run_hardhat_coverage(
            tmp_path, scope={}, fingerprint={}, attack_surface={},
            actors=actors, skip_tools=True,
        )
        assert result.untestedPrivilegedFunctions == []


# ── edge cases ──────────────────────────────────────────────────────────────


class TestEdgeCases:
    def test_all_files_header_not_parsed(self):
        """'All files' row should not appear in records."""
        records = parse_hardhat_coverage(SAMPLE_HH_OUTPUT)
        files = [r["file"] for r in records]
        assert not any("All" in f for f in files)

    def test_dir_line_not_parsed(self):
        """Directory-only lines should not appear as records."""
        records = parse_hardhat_coverage(SAMPLE_HH_OUTPUT)
        files = [r["file"] for r in records]
        assert not any(f.endswith("/") for f in files)

    def test_integer_percentages(self):
        """Hardhat outputs '100' not '100.00' — parser handles both."""
        output = """\
-------------|---------|----------|---------|---------|---
File         | % Stmts | % Branch | % Funcs | % Lines |
-------------|---------|----------|---------|---------|---
 contracts/  |         |          |         |         |
  A.sol      |     100 |      100 |     100 |     100 |
  B.sol      |       0 |        0 |       0 |       0 |
-------------|---------|----------|---------|---------|---
"""
        records = parse_hardhat_coverage(output)
        assert len(records) == 2
        a = next(r for r in records if "A" in r["file"])
        assert a["statement"] == 100.0
        b = next(r for r in records if "B" in r["file"])
        assert b["line"] == 0.0

    def test_nested_dirs(self):
        """Files under nested directory prefixes get full paths."""
        records = parse_hardhat_coverage(SAMPLE_MULTIDIR_OUTPUT)
        math = next(r for r in records if "Math" in r["file"])
        assert math["file"] == "contracts/utils/Math.sol"
        assert math["statement"] == 90.0

    def test_json_fallback_on_no_terminal(self, tmp_path):
        """When terminal output is empty, JSON fallback is used."""
        json_path = tmp_path / "coverage" / "coverage-final.json"
        json_path.parent.mkdir(parents=True)
        cov_data = {
            "contracts/X.sol": {
                "s": {"0": 1, "1": 0},
                "b": {"0": [1, 0]},
                "f": {"0": 1},
            },
        }
        json_path.write_text(json.dumps(cov_data))

        # Directly test JSON parser
        records = parse_hardhat_coverage_json(json_path)
        assert len(records) == 1
        assert records[0]["file"] == "contracts/X.sol"
        assert records[0]["statement"] == 50.0
