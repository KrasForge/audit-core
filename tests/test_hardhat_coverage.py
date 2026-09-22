"""Tests for Phase 1.5.2 — Hardhat Coverage."""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

import pytest

import audit_core.phases.p1_fingerprinting.hardhat_coverage as hc
from audit_core.models import CoverageAnalysis
from audit_core.phases.p1_fingerprinting.hardhat_coverage import (
    parse_hardhat_coverage,
    parse_hardhat_coverage_json,
    run_hardhat_coverage,
)


@pytest.fixture(autouse=True)
def _sandbox_present(monkeypatch):
    """Pin a sandbox backend so the untrusted-build gate is host-independent.

    ``hardhat coverage`` runs the target's own tests, gated by
    ``untrusted_build_gate()`` — which refuses when the host has no sandbox
    backend and ``AUDIT_CORE_ALLOW_UNTRUSTED_BUILD`` is unset (a CI runner).
    Pinning a backend makes the gate resolve to allowed+isolated regardless of
    host; the refusal test patches ``sandbox_backend`` to ``""`` locally, which
    overrides this within its block.
    """
    monkeypatch.setattr("audit_core.untrusted.sandbox_backend", lambda: "bwrap")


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
        """Empty maps mean nothing to cover, which is the -1 N/A sentinel and not
        0% covered. This asserted 0.0 until #3706: an `interface` parses to
        exactly this shape, and reading it as 0% is what put three pure-interface
        files on the zero-coverage list of a 100%-covered target."""
        cov_data = {"contracts/Empty.sol": {"s": {}, "b": {}, "f": {}}}
        cov_path = tmp_path / "coverage-final.json"
        cov_path.write_text(json.dumps(cov_data))

        records = parse_hardhat_coverage_json(cov_path)
        assert records[0]["statement"] == -1.0
        assert records[0]["hasLines"] is False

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
        """With skip_tools there are no records, so nothing can be flagged.

        This asserts the *degradation* side only — the populated path is covered
        by TestActorCrossReferenceEndToEnd below. (#3238)
        """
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


# ── #1830: malformed / wrong-type coverage JSON degrades, never raises ───────

# A well-typed dict document parses; a valid-JSON *but wrong-shape* document
# (list, scalar) previously hit ``data.items()`` and raised AttributeError,
# aborting the phase instead of degrading to zero records.


class TestParseHardhatJSONMalformed:
    def _write(self, tmp_path, obj):
        p = tmp_path / "coverage-final.json"
        p.write_text(json.dumps(obj))
        return p

    def test_empty_list_document(self, tmp_path):
        assert parse_hardhat_coverage_json(self._write(tmp_path, [])) == []

    def test_nonempty_list_document(self, tmp_path):
        # Would have raised AttributeError on [...].items() before the fix.
        assert parse_hardhat_coverage_json(
            self._write(tmp_path, [{"s": {}}, 42])
        ) == []

    def test_scalar_document(self, tmp_path):
        assert parse_hardhat_coverage_json(self._write(tmp_path, "nope")) == []
        assert parse_hardhat_coverage_json(self._write(tmp_path, 7)) == []

    def test_null_document(self, tmp_path):
        assert parse_hardhat_coverage_json(self._write(tmp_path, None)) == []

    def test_nondict_entry_is_skipped(self, tmp_path):
        cov = {
            "contracts/Bad.sol": ["not", "a", "dict"],
            "contracts/Good.sol": {
                "s": {"0": 1, "1": 0}, "b": {}, "f": {"0": 1},
            },
        }
        records = parse_hardhat_coverage_json(self._write(tmp_path, cov))
        assert [r["file"] for r in records] == ["contracts/Good.sol"]
        assert records[0]["statement"] == 50.0

    def test_null_and_wrong_type_maps(self, tmp_path):
        # s null, b a string, f a list — all coerced away rather than raising.
        cov = {"contracts/Weird.sol": {"s": None, "b": "nope", "f": [1, 2]}}
        records = parse_hardhat_coverage_json(self._write(tmp_path, cov))
        assert len(records) == 1
        r = records[0]
        # Every map coerced away leaves no denominator on any metric, so all
        # four are N/A. Statements and functions asserted 0.0 until #3706, which
        # made them agree with the branch metric they always contradicted.
        assert r["statement"] == -1.0
        assert r["branch"] == -1.0  # no branches → N/A sentinel
        assert r["function"] == -1.0

    def test_nonnumeric_and_nonlist_values(self, tmp_path):
        # A statement counter that is a string, a branch value that is an int
        # (not the expected list) — must not raise TypeError.
        cov = {"contracts/Junk.sol": {"s": {"0": "x", "1": 3}, "b": {"0": 5}, "f": {}}}
        records = parse_hardhat_coverage_json(self._write(tmp_path, cov))
        assert len(records) == 1
        # only "1": 3 counts as hit out of 2 statements
        assert records[0]["statement"] == 50.0
        assert records[0]["branch"] == -1.0  # "0": 5 isn't a list → no branches


# ── #1830: nested directory prefixes keep every parent ───────────────────────

# Istanbul can nest directory rows by indentation (segment-per-level) instead of
# printing the full relative path on one row. The old single-closest-prefix scan
# dropped every parent but the nearest, so contracts/libraries/Math.sol became
# libraries/Math.sol and the coverage cross-reference silently failed to match.

SAMPLE_NESTED_INDENT_OUTPUT = """\
------------------|---------|----------|---------|---------|---
File              | % Stmts | % Branch | % Funcs | % Lines |
------------------|---------|----------|---------|---------|---
 contracts/       |         |          |         |         |
  libraries/      |         |          |         |         |
   Math.sol       |      90 |       80 |     100 |      85 | 42
  Vault.sol       |     100 |      100 |     100 |     100 |
------------------|---------|----------|---------|---------|---
"""

# A reporter that indents nested rows but repeats the full path on them must not
# get the parent concatenated twice (contracts/contracts/nested/…).
SAMPLE_NESTED_FULLPATH_OUTPUT = """\
--------------------|---------|----------|---------|---------|---
File                | % Stmts | % Branch | % Funcs | % Lines |
--------------------|---------|----------|---------|---------|---
 contracts/         |         |          |         |         |
  contracts/nested/ |         |          |         |         |
   Deep.sol         |     100 |      100 |     100 |     100 |
--------------------|---------|----------|---------|---------|---
"""


class TestNestedDirPrefix:
    def test_nested_indent_keeps_all_parents(self):
        records = parse_hardhat_coverage(SAMPLE_NESTED_INDENT_OUTPUT)
        files = [r["file"] for r in records]
        assert "contracts/libraries/Math.sol" in files
        assert "contracts/Vault.sol" in files
        # regression: the grandparent must not be dropped
        assert "libraries/Math.sol" not in files

    def test_nested_indent_percentages(self):
        records = parse_hardhat_coverage(SAMPLE_NESTED_INDENT_OUTPUT)
        math = next(r for r in records if r["file"].endswith("Math.sol"))
        assert math["file"] == "contracts/libraries/Math.sol"
        assert math["statement"] == 90.0

    def test_sibling_after_subdir_pops_back(self):
        """A file after a subdir block belongs to the parent, not the subdir."""
        records = parse_hardhat_coverage(SAMPLE_NESTED_INDENT_OUTPUT)
        vault = next(r for r in records if r["file"].endswith("Vault.sol"))
        assert vault["file"] == "contracts/Vault.sol"

    def test_full_path_deeper_indent_not_doubled(self):
        records = parse_hardhat_coverage(SAMPLE_NESTED_FULLPATH_OUTPUT)
        files = [r["file"] for r in records]
        assert "contracts/nested/Deep.sol" in files
        assert "contracts/contracts/nested/Deep.sol" not in files


# ── #1830: untrusted hardhat.config.js is run with a scrubbed env ────────────

# Loading hardhat.config.js and running the suite executes arbitrary JS from the
# target. The coverage run must (a) pass --no-install so nothing is fetched from
# the network, and (b) hand the child only an allowlist of operational variables
# so a malicious config cannot read the auditor's secrets from os.environ.


class TestScrubbedEnv:
    def test_secrets_excluded_allowlist_kept(self, monkeypatch):
        monkeypatch.setenv("PATH", "/usr/bin:/bin")
        monkeypatch.setenv("HOME", "/home/auditor")
        monkeypatch.setenv("PRIVATE_KEY", "0xdeadbeef")
        monkeypatch.setenv("ALCHEMY_API_KEY", "supersecret")
        monkeypatch.setenv("MNEMONIC", "test test test junk")
        monkeypatch.setenv("ETH_RPC_URL", "https://mainnet.example/v2/key")

        env = hc._scrubbed_env()

        # Operational, non-secret variables survive.
        assert env.get("PATH") == "/usr/bin:/bin"
        assert env.get("HOME") == "/home/auditor"
        # Secrets are withheld entirely.
        for secret_key in ("PRIVATE_KEY", "ALCHEMY_API_KEY", "MNEMONIC", "ETH_RPC_URL"):
            assert secret_key not in env
        # No secret value leaks under any key.
        for secret_val in ("0xdeadbeef", "supersecret", "test test test junk",
                           "https://mainnet.example/v2/key"):
            assert secret_val not in env.values()


class TestScrubbedCoverageRun:
    def _fake_run(self, captured, returncode=1):
        def fake(cmd, **kwargs):
            captured["cmd"] = cmd
            captured["env"] = kwargs.get("env")
            captured["cwd"] = kwargs.get("cwd")
            return subprocess.CompletedProcess(
                cmd, returncode=returncode, stdout="", stderr="",
            )
        return fake

    def test_no_install_and_scrubbed_env(self, tmp_path, monkeypatch):
        monkeypatch.setattr(hc, "which", lambda _: True)
        monkeypatch.setenv("PATH", "/usr/bin:/bin")
        monkeypatch.setenv("ETH_RPC_URL", "https://secret.example/key")
        # Pin the unsandboxed host so this test stays about the *environment*
        # scrub; the isolation wrapper is asserted separately below. (#3332)
        monkeypatch.setattr(hc, "sandboxed_argv", lambda cmd, cwd, **kw: (cmd, "none"))

        captured: dict = {}
        monkeypatch.setattr(hc.subprocess, "run", self._fake_run(captured))

        run_hardhat_coverage(
            tmp_path, scope={}, fingerprint={}, attack_surface={}, actors={},
        )

        assert captured["cmd"] == ["npx", "--no-install", "hardhat", "coverage"]
        assert "--no-install" in captured["cmd"]
        env = captured["env"]
        assert env is not None
        # secret withheld from the untrusted child
        assert "ETH_RPC_URL" not in env
        assert "https://secret.example/key" not in env.values()
        # operational var kept so npx/node can still run
        assert env.get("PATH") == "/usr/bin:/bin"

    def test_coverage_run_is_isolated_not_merely_scrubbed(self, tmp_path, monkeypatch):
        # #3332: spawning locally (to *replace* rather than merge the child env)
        # also opted this runner out of the sandbox, so the target's whole suite
        # ran with the run of the filesystem. A secret-free environment is not
        # a boundary.
        monkeypatch.setattr(hc, "which", lambda _: True)
        monkeypatch.setattr(
            "audit_core.runner.sandbox_backend", lambda: "bwrap"
        )
        captured: dict = {}
        monkeypatch.setattr(hc.subprocess, "run", self._fake_run(captured))

        run_hardhat_coverage(
            tmp_path, scope={}, fingerprint={}, attack_surface={}, actors={},
        )

        assert captured["cmd"][0] == "bwrap"
        assert captured["cmd"][-4:] == ["npx", "--no-install", "hardhat", "coverage"]

    def test_coverage_refused_when_host_cannot_isolate_and_no_consent(
        self, tmp_path, monkeypatch
    ):
        # The gate applies here too: this runner used to execute the target's
        # suite without ever asking, which is how advancing a phase bypassed
        # Phase 1's gate entirely. (#3332)
        monkeypatch.setattr(hc, "which", lambda _: True)
        monkeypatch.delenv("AUDIT_CORE_ALLOW_UNTRUSTED_BUILD", raising=False)
        monkeypatch.setattr(
            "audit_core.untrusted.sandbox_backend", lambda: ""
        )
        called: dict = {}
        monkeypatch.setattr(
            hc.subprocess, "run", self._fake_run(called),
        )

        run_hardhat_coverage(
            tmp_path, scope={}, fingerprint={}, attack_surface={}, actors={},
            output_dir=tmp_path / "out",
        )

        assert "cmd" not in called          # nothing executed
        # Empty ≠ clean: the raw analysis states why, and the reason is not
        # "npx not found on PATH", which would send the operator to install a
        # tool they already have.
        raw = (tmp_path / "out" / "raw" / "hardhat-coverage-analysis.txt").read_text()
        assert "no sandbox backend" in raw
        assert "npx not found on PATH" not in raw

    def test_timeout_degrades_to_124(self, tmp_path, monkeypatch):
        def fake(cmd, **kwargs):
            raise subprocess.TimeoutExpired(cmd, kwargs.get("timeout", 0))
        monkeypatch.setattr(hc.subprocess, "run", fake)
        result = hc._run_hardhat_coverage(tmp_path, timeout=5)
        assert result.returncode == 124

    def test_missing_binary_degrades_to_127(self, tmp_path, monkeypatch):
        def fake(cmd, **kwargs):
            raise FileNotFoundError("npx")
        monkeypatch.setattr(hc.subprocess, "run", fake)
        result = hc._run_hardhat_coverage(tmp_path, timeout=5)
        assert result.returncode == 127

    def test_scrubbed_run_survives_hostile_config(self, tmp_path, monkeypatch):
        """A config that would exfiltrate env still yields a graceful result."""
        monkeypatch.setattr(hc, "which", lambda _: True)
        monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "leakme")

        seen: dict = {}
        monkeypatch.setattr(hc.subprocess, "run", self._fake_run(seen, returncode=1))

        result = run_hardhat_coverage(
            tmp_path, scope={}, fingerprint={}, attack_surface={}, actors={},
        )
        assert isinstance(result, CoverageAnalysis)
        assert "AWS_SECRET_ACCESS_KEY" not in seen["env"]
        assert "leakme" not in seen["env"].values()


# ── #2895: a malformed percentage cell skips its row, never aborts the phase ──

# ``npx hardhat coverage`` stdout is captured verbatim from the untrusted
# target, and the ``[\d.]+`` cell pattern matches strings that are not valid
# floats (a lone ".", "1.2.3"). The unguarded float() raised ValueError out of
# parse_hardhat_coverage, through run_hardhat_coverage, and aborted Phase 1.5.2.

SAMPLE_GARBLED_CELL_OUTPUT = """\
-------------|---------|----------|---------|---------|---
File         | % Stmts | % Branch | % Funcs | % Lines |
-------------|---------|----------|---------|---------|---
 contracts/  |         |          |         |         |
  Vault.sol  |   85.71 |    41.67 |     100 |   83.33 | 45,67
  Evil.sol   |       . |        0 |       0 |       0 |
  Odd.sol    |   1.2.3 |    50.00 |     100 |   90.00 |
  Token.sol  |     100 |      100 |     100 |     100 |
-------------|---------|----------|---------|---------|---
"""


class TestMalformedPercentCell:
    def test_lone_dot_cell_does_not_raise(self):
        # A row whose percentage cell is a lone "." matches the table shape and
        # reached an unguarded float(), raising ValueError out of the parser and
        # killing the whole of Phase 1.5.2 — an auditor lost every contract's
        # coverage to one garbled line of untrusted reporter output. (#2895)
        records = parse_hardhat_coverage(SAMPLE_GARBLED_CELL_OUTPUT)
        files = [r["file"] for r in records]
        assert "contracts/Evil.sol" not in files

    def test_valid_rows_still_parse_around_garbled_ones(self):
        # The garbled rows are skipped, not the whole table: the good contracts
        # around them must still reach the coverage cross-reference. (#2895)
        records = parse_hardhat_coverage(SAMPLE_GARBLED_CELL_OUTPUT)
        files = [r["file"] for r in records]
        assert files == ["contracts/Vault.sol", "contracts/Token.sol"]
        vault = next(r for r in records if "Vault" in r["file"])
        assert vault["statement"] == 85.71
        assert vault["branch"] == 41.67

    def test_multi_dot_cell_skipped(self):
        # "1.2.3" is likewise matched by ``[\d.]+`` and is not a float. (#2895)
        records = parse_hardhat_coverage(SAMPLE_GARBLED_CELL_OUTPUT)
        assert "contracts/Odd.sol" not in [r["file"] for r in records]

    def test_orchestrator_degrades_on_garbled_stdout(self, tmp_path, monkeypatch):
        # End to end: garbled stdout must degrade to the parsable records, not
        # propagate ValueError out of run_hardhat_coverage. (#2895)
        monkeypatch.setattr(hc, "which", lambda _: True)

        def fake(cmd, **kwargs):
            return subprocess.CompletedProcess(
                cmd, returncode=0, stdout=SAMPLE_GARBLED_CELL_OUTPUT, stderr="",
            )
        monkeypatch.setattr(hc.subprocess, "run", fake)

        result = run_hardhat_coverage(
            tmp_path, scope={}, fingerprint={}, attack_surface={}, actors={},
        )
        assert isinstance(result, CoverageAnalysis)
        assert [e.contract for e in result.lowBranchCoverage] == [
            "contracts/Vault.sol",
        ]


# ── #2898: absolute Istanbul JSON keys are made repo-relative ────────────────

# coverage-final.json keys are absolute paths, but attackSurface[].target,
# lifecycle[].files and asyncBoundaries[].files are repo-relative, so the
# exact-match cross-reference in find_untested_critical_paths never fired.


class TestJSONPathNormalisation:
    def _write(self, repo, cov):
        p = repo / "coverage" / "coverage-final.json"
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(cov))
        # A test file, because these fixtures are about a project that DOES test
        # itself and leaves a contract uncovered. Without one, an all-zero report
        # is the #3468 shape -- unmeasured, not measured zero -- and the records
        # are correctly dropped before classification.
        tdir = repo / "test"
        tdir.mkdir(parents=True, exist_ok=True)
        (tdir / "Vault.test.js").write_text("describe('Vault', () => {});\n")
        return p

    def test_absolute_key_becomes_repo_relative(self, tmp_path):
        # The absolute filesystem key was stored verbatim, so the record's file
        # never matched the repo-relative paths every consumer holds — and the
        # auditor's own directory layout leaked into the client report. (#2898)
        repo = tmp_path / "proto"
        repo.mkdir()
        cov = {
            str(repo / "contracts" / "Vault.sol"): {
                "s": {"0": 0, "1": 0}, "b": {"0": [0, 0]}, "f": {"0": 0},
            },
        }
        records = parse_hardhat_coverage_json(self._write(repo, cov), repo)
        assert [r["file"] for r in records] == ["contracts/Vault.sol"]

    def test_relative_key_left_alone(self, tmp_path):
        # solidity-coverage sometimes writes relative keys; those already match
        # and must not be mangled. (#2898)
        repo = tmp_path / "proto"
        repo.mkdir()
        cov = {"contracts/Vault.sol": {"s": {"0": 1}, "b": {}, "f": {"0": 1}}}
        records = parse_hardhat_coverage_json(self._write(repo, cov), repo)
        assert [r["file"] for r in records] == ["contracts/Vault.sol"]

    def test_key_outside_repo_is_not_guessed(self, tmp_path):
        # A dependency compiled from outside the repo cannot be made relative;
        # withhold a guess and keep the key as-is rather than inventing a
        # path that would cross-reference against the wrong contract. (#2898)
        repo = tmp_path / "proto"
        repo.mkdir()
        outside = tmp_path / "elsewhere" / "Lib.sol"
        cov = {str(outside): {"s": {"0": 1}, "b": {}, "f": {"0": 1}}}
        records = parse_hardhat_coverage_json(self._write(repo, cov), repo)
        assert [r["file"] for r in records] == [str(outside)]

    def test_cross_reference_fires_for_absolute_keys(self, tmp_path, monkeypatch):
        # End to end: a zero-coverage, high-priority, lifecycle-critical
        # contract reported untestedCriticalPaths == [] because the absolute
        # coverage key never matched 'contracts/Vault.sol'. (#2898)
        repo = tmp_path / "proto"
        repo.mkdir()
        self._write(repo, {
            str(repo / "contracts" / "Vault.sol"): {
                "s": {"0": 0, "1": 0}, "b": {"0": [0, 0]}, "f": {"0": 0},
            },
        })

        monkeypatch.setattr(hc, "which", lambda _: True)
        monkeypatch.setattr(hc.subprocess, "run", lambda cmd, **kw:
                            subprocess.CompletedProcess(
                                cmd, returncode=0, stdout="", stderr="",
                            ))

        attack_surface = {
            "attackSurface": [
                {"target": "contracts/Vault.sol", "priority": "high"},
            ],
            "lifecycle": [
                {"state": "Emergency", "files": ["contracts/Vault.sol"]},
            ],
        }
        result = run_hardhat_coverage(
            repo, scope={}, fingerprint={}, attack_surface=attack_surface,
            actors={},
        )
        assert result.zeroCoverage == ["contracts/Vault.sol"]
        assert any("high-priority target" in p for p in result.untestedCriticalPaths)
        assert any("Emergency lifecycle" in p for p in result.untestedCriticalPaths)


# ── #3238: the actor cross-reference must be driven by real coverage records ──

# Every orchestrator test ran with skip_tools=True, so `records` was always empty
# and untestedPrivilegedFunctions was asserted `[]` by construction. The whole
# record → classify → cross-reference tail of run_hardhat_coverage was never
# executed: a broken wiring between parse_hardhat_coverage_json and
# find_untested_privileged_functions would leave the field silently empty and the
# Phase-1 report would claim no untested privileged functions on a Hardhat target.


class TestActorCrossReferenceEndToEnd:
    def _write(self, repo, cov):
        p = repo / "coverage" / "coverage-final.json"
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(cov))
        return p

    def _run(self, tmp_path, monkeypatch, *, attack_surface, actors):
        repo = tmp_path / "proto"
        repo.mkdir()
        self._write(repo, {
            # Admin.sol: 0% statements and 0% functions → zeroCoverage.
            str(repo / "contracts" / "Admin.sol"): {
                "s": {"0": 0, "1": 0}, "b": {"0": [0, 0]}, "f": {"0": 0},
            },
            # Vault.sol: covered statements/functions but 1 of 4 branches hit
            # (25% < the 50% threshold) → lowBranchCoverage.
            str(repo / "contracts" / "Vault.sol"): {
                "s": {"0": 1, "1": 1}, "b": {"0": [1, 0], "1": [0, 0]},
                "f": {"0": 1},
            },
        })
        monkeypatch.setattr(hc, "which", lambda _: True)
        monkeypatch.setattr(hc.subprocess, "run", lambda cmd, **kw:
                            subprocess.CompletedProcess(
                                cmd, returncode=0, stdout="", stderr="",
                            ))
        return run_hardhat_coverage(
            repo, scope={}, fingerprint={}, attack_surface=attack_surface,
            actors=actors,
        )

    def test_untested_privileged_function_is_flagged(self, tmp_path, monkeypatch):
        # A privileged power whose defining file has zero coverage must reach
        # untestedPrivilegedFunctions — asserted only as `[]` until now. (#3238)
        result = self._run(
            tmp_path, monkeypatch,
            attack_surface={
                "attackSurface": [
                    {"target": "contracts/Admin.sol", "priority": "high"},
                ],
            },
            actors={
                "actors": [
                    {"name": "owner", "powers": ["upgrade (contracts/Admin.sol)"]},
                ],
            },
        )
        assert result.zeroCoverage == ["contracts/Admin.sol"]
        assert [e.contract for e in result.lowBranchCoverage] == [
            "contracts/Vault.sol",
        ]
        assert any(
            "high-priority target" in p for p in result.untestedCriticalPaths
        )
        assert result.untestedPrivilegedFunctions == [
            "upgrade (contracts/Admin.sol)",
        ]

    def test_covered_privileged_function_not_flagged(self, tmp_path, monkeypatch):
        # The counterpart: a power defined in a well-covered file must NOT be
        # flagged, so the populated path cannot pass by flagging everything.
        # A false alarm costs the auditor as much as a missed gap. (#3238)
        result = self._run(
            tmp_path, monkeypatch,
            attack_surface={},
            actors={
                "actors": [
                    {"name": "owner", "powers": ["setFee (contracts/Token.sol)"]},
                ],
            },
        )
        assert result.zeroCoverage == ["contracts/Admin.sol"]
        assert result.untestedPrivilegedFunctions == []


# ── #3065: a run that could not execute must not consume a repo-supplied report ─

# The non-zero-exit JSON fallback fired on any failure, including exit 127 (npx
# missing / not executable) and 124 (timeout), so a coverage/coverage-final.json
# the target ships in git — or one a previous run left behind — was reported as
# this run's measured coverage. The forge sibling has no such hole.

# A fixed pre-run mtime (2001-09-09) so "did this run rewrite the report?" does
# not depend on the filesystem's timestamp granularity.
_STALE_NS = 1_000_000_000 * 10**9


class TestFailedRunDoesNotConsumeStaleReport:
    def _write_full_coverage(self, repo):
        """A committed report claiming 100% coverage of a real contract."""
        p = repo / "coverage" / "coverage-final.json"
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps({
            str(repo / "contracts" / "Vault.sol"): {
                "s": {"0": 1, "1": 1}, "b": {"0": [1, 1]}, "f": {"0": 1},
            },
        }))
        return p

    def _run(self, repo, monkeypatch, *, returncode, output_dir=None):
        monkeypatch.setattr(hc, "which", lambda _: True)
        monkeypatch.setattr(hc.subprocess, "run", lambda cmd, **kw:
                            subprocess.CompletedProcess(
                                cmd, returncode=returncode, stdout="", stderr="",
                            ))
        return run_hardhat_coverage(
            repo, scope={}, fingerprint={}, attack_surface={}, actors={},
            output_dir=output_dir,
        )

    def test_unusable_npx_ignores_committed_report(self, tmp_path, monkeypatch):
        # npx on PATH but not executable → _run_hardhat_coverage returns 127 and
        # nothing was measured, yet the stale coverage-final.json was parsed and
        # its 100% coverage reported. The auditor reads "no coverage gaps" from a
        # file the target wrote. (#3065)
        repo = tmp_path / "proto"
        repo.mkdir()
        self._write_full_coverage(repo)

        monkeypatch.setattr(hc, "which", lambda _: True)

        def boom(cmd, **kw):
            raise FileNotFoundError(2, "No such file or directory: 'npx'")
        monkeypatch.setattr(hc.subprocess, "run", boom)

        out = tmp_path / "output"
        result = run_hardhat_coverage(
            repo, scope={}, fingerprint={}, attack_surface={}, actors={},
            output_dir=out,
        )
        assert isinstance(result, CoverageAnalysis)
        assert result.zeroCoverage == []
        text = (out / "raw" / "hardhat-coverage-analysis.txt").read_text()
        assert "Contracts scanned: 0" in text
        # Empty ≠ clean: the raw summary must say coverage is unknown.
        assert "could not run (exit 127)" in text
        assert "UNKNOWN here, not clean" in text

    def test_timeout_ignores_committed_report(self, tmp_path, monkeypatch):
        # A killed run (124) measured nothing either — same hole. (#3065)
        repo = tmp_path / "proto"
        repo.mkdir()
        self._write_full_coverage(repo)
        out = tmp_path / "output"
        result = self._run(repo, monkeypatch, returncode=124, output_dir=out)
        assert result.zeroCoverage == []
        text = (out / "raw" / "hardhat-coverage-analysis.txt").read_text()
        assert "Contracts scanned: 0" in text
        assert "could not run (exit 124)" in text

    def test_stale_report_ignored_on_ordinary_failure(self, tmp_path, monkeypatch):
        # Exit 1 with a coverage-final.json this run did not touch is still a
        # stale report — existence alone was the old gate. (#3065)
        repo = tmp_path / "proto"
        repo.mkdir()
        self._write_full_coverage(repo)
        out = tmp_path / "output"
        result = self._run(repo, monkeypatch, returncode=1, output_dir=out)
        assert result.zeroCoverage == []
        text = (out / "raw" / "hardhat-coverage-analysis.txt").read_text()
        assert "Contracts scanned: 0" in text
        assert "wrote no coverage report this run" in text

    def test_report_written_by_this_run_is_still_used(self, tmp_path, monkeypatch):
        # The counterpart: hardhat exits non-zero whenever any test in the target
        # suite fails, yet still writes a complete report. Withholding that would
        # turn a genuinely untested contract into "no coverage gaps". (#3065)
        repo = tmp_path / "proto"
        repo.mkdir()
        self._write_full_coverage(repo)

        def fake(cmd, **kw):
            # solidity-coverage rewrites the report before hardhat exits 1.
            p = repo / "coverage" / "coverage-final.json"
            p.write_text(json.dumps({
                str(repo / "contracts" / "Vault.sol"): {
                    "s": {"0": 0, "1": 0}, "b": {"0": [0, 0]}, "f": {"0": 0},
                },
            }))
            os.utime(p, ns=(_STALE_NS + 10**9, _STALE_NS + 10**9))
            return subprocess.CompletedProcess(cmd, returncode=1, stdout="", stderr="")

        # Pin the pre-run mtime so the rewrite is detectable regardless of the
        # filesystem's timestamp granularity.
        os.utime(repo / "coverage" / "coverage-final.json", ns=(_STALE_NS, _STALE_NS))
        monkeypatch.setattr(hc, "which", lambda _: True)
        monkeypatch.setattr(hc.subprocess, "run", fake)

        out = tmp_path / "output"
        result = run_hardhat_coverage(
            repo, scope={}, fingerprint={}, attack_surface={}, actors={},
            output_dir=out,
        )
        assert result.zeroCoverage == ["contracts/Vault.sol"]
        text = (out / "raw" / "hardhat-coverage-analysis.txt").read_text()
        assert "coverage-final.json this run still wrote" in text

    def test_missing_npx_records_why_coverage_is_absent(self, tmp_path):
        # npx absent already produced no records, but the raw summary read like a
        # clean bill of health with no reason attached. (#3065)
        out = tmp_path / "output"
        run_hardhat_coverage(
            tmp_path, scope={}, fingerprint={}, attack_surface={}, actors={},
            output_dir=out, skip_tools=True,
        )
        text = (out / "raw" / "hardhat-coverage-analysis.txt").read_text()
        assert "--skip-tools" in text
        assert "UNKNOWN here, not clean" in text


# ── #3835 — "hardhat ran, parsed nothing" is UNKNOWN, not clean ──────────────


class TestNothingParsedIsDegraded:
    """The mirror of the forge sibling's hole: every `degraded` assignment in
    this producer keys on a non-zero exit or on npx being unavailable, so an
    exit-0 run whose report no parser could read left `degraded: ""` beside four
    empty lists — a producer claiming a measurement it never made."""

    def test_exit_zero_with_no_report_is_marked_degraded(self, tmp_path, monkeypatch):
        monkeypatch.setattr(hc, "which", lambda _: True)
        monkeypatch.setattr(
            hc.subprocess, "run",
            lambda *a, **kw: subprocess.CompletedProcess(
                a[0] if a else [], returncode=0, stdout="Nothing to compile",
                stderr=""),
        )
        result = run_hardhat_coverage(
            tmp_path, scope={}, fingerprint={}, attack_surface={}, actors={},
        )
        assert "UNKNOWN" in result.degraded
        assert result.zeroCoverage == []


# ── #3854 — the Hardhat project below the repo root ──────────────────────────


class TestNestedProjectRoot:
    """`npx hardhat coverage` ran with ``cwd=repo`` unconditionally.

    On a multi-root repo whose Hardhat project lives in `ether/` (and whose
    other root, `tron/`, is a TronBox project), the repo root has no
    `hardhat.config.*`: hardhat answered ``Error HHE3: No Hardhat config file
    found``, the exit 1 became ``degraded: "hardhat coverage failed (exit 1)
    and wrote no coverage report this run"``, and `attack-surface.json`
    testCoverage carried that for contracts at 100% statement/branch/function/
    line coverage. Phase 1.5.0 had already built and tested the same project
    successfully, because `_build_roots` (#3708) landed there and not here.
    """

    @staticmethod
    def _nested_repo(tmp_path):
        root = tmp_path / "repo"
        ether = root / "ether"
        (ether / "contracts").mkdir(parents=True)
        (ether / "test").mkdir()
        (ether / "hardhat.config.ts").write_text("export default {};\n")
        (ether / "contracts" / "Bridge.sol").write_text("contract Bridge {}\n")
        (ether / "test" / "bridge.ts").write_text("describe('Bridge', () => {});\n")
        # A second, non-Hardhat root must not be mistaken for one.
        (root / "tron" / "contracts").mkdir(parents=True)
        (root / "tron" / "tronbox.js").write_text("module.exports = {};\n")
        return root, ether

    @staticmethod
    def _fake_run(ether):
        """`npx hardhat coverage`: works in *ether*, HHE3 anywhere else."""
        def fake(cmd, **kwargs):
            cwd = Path(kwargs.get("cwd", "."))
            if cwd != ether:
                return subprocess.CompletedProcess(
                    cmd, returncode=1, stdout="",
                    stderr="Error HHE3: No Hardhat config file found.",
                )
            cov = cwd / "coverage"
            cov.mkdir(exist_ok=True)
            (cov / "coverage-final.json").write_text(json.dumps({
                str(cwd / "contracts" / "Bridge.sol"): {
                    "s": {"1": 3}, "b": {"1": [2, 2]}, "f": {"1": 5},
                },
            }))
            return subprocess.CompletedProcess(
                cmd, returncode=0, stdout="  122 passing (24s)\n", stderr="",
            )
        return fake

    def test_nested_hardhat_root_is_measured(self, tmp_path, monkeypatch):
        root, ether = self._nested_repo(tmp_path)
        monkeypatch.setattr(hc, "which", lambda _: True)
        monkeypatch.setattr(hc.subprocess, "run", self._fake_run(ether))

        out = tmp_path / "output"
        result = run_hardhat_coverage(
            root, scope={}, fingerprint={}, attack_surface={}, actors={},
            output_dir=out,
        )

        # The success is the answer, not the root that has no config to run.
        assert result.degraded == ""
        text = (out / "raw" / "hardhat-coverage-analysis.txt").read_text()
        assert "wrote no coverage report this run" not in text
        # Paths stay repo-relative, so the p1 cross-reference can still match.
        assert "ether/contracts/Bridge.sol" in text
        assert result.zeroCoverage == []

    def test_repo_root_is_never_run_when_the_project_is_nested(
        self, tmp_path, monkeypatch,
    ):
        root, ether = self._nested_repo(tmp_path)
        monkeypatch.setattr(hc, "which", lambda _: True)
        seen: list[Path] = []

        inner = self._fake_run(ether)

        def fake(cmd, **kwargs):
            seen.append(Path(kwargs.get("cwd", ".")))
            return inner(cmd, **kwargs)

        monkeypatch.setattr(hc.subprocess, "run", fake)
        run_hardhat_coverage(
            root, scope={}, fingerprint={}, attack_surface={}, actors={},
        )
        assert seen == [ether]

    def test_a_failing_root_cannot_erase_a_measured_one(self, tmp_path, monkeypatch):
        """Two Hardhat roots, one broken: the good measurement survives and the
        broken root is still named."""
        root, ether = self._nested_repo(tmp_path)
        broken = root / "broken"
        (broken / "contracts").mkdir(parents=True)
        (broken / "hardhat.config.js").write_text("module.exports = {};\n")
        (broken / "contracts" / "B.sol").write_text("contract B {}\n")

        monkeypatch.setattr(hc, "which", lambda _: True)
        monkeypatch.setattr(hc.subprocess, "run", self._fake_run(ether))

        result = run_hardhat_coverage(
            root, scope={}, fingerprint={}, attack_surface={}, actors={},
        )
        assert "coverage measured under ether" in result.degraded
        assert "broken:" in result.degraded

    def test_single_root_repo_is_unchanged(self, tmp_path, monkeypatch):
        """A repo carrying its own hardhat.config still runs exactly at *repo*."""
        (tmp_path / "hardhat.config.ts").write_text("export default {};\n")
        monkeypatch.setattr(hc, "which", lambda _: True)
        seen: list[Path] = []
        monkeypatch.setattr(
            hc.subprocess, "run",
            lambda cmd, **kw: (
                seen.append(Path(kw.get("cwd", "."))),
                subprocess.CompletedProcess(cmd, returncode=0, stdout="", stderr=""),
            )[1],
        )
        run_hardhat_coverage(
            tmp_path, scope={}, fingerprint={}, attack_surface={}, actors={},
        )
        assert seen == [tmp_path]

    def test_no_hardhat_config_anywhere_still_reports_the_tool_failure(
        self, tmp_path, monkeypatch,
    ):
        """With no config to find, the runner falls back to *repo* rather than
        measuring nothing in silence."""
        monkeypatch.setattr(hc, "which", lambda _: True)
        monkeypatch.setattr(
            hc.subprocess, "run",
            lambda cmd, **kw: subprocess.CompletedProcess(
                cmd, returncode=1, stdout="",
                stderr="Error HHE3: No Hardhat config file found.",
            ),
        )
        result = run_hardhat_coverage(
            tmp_path, scope={}, fingerprint={}, attack_surface={}, actors={},
        )
        assert "failed (exit 1)" in result.degraded


# ── #3706: a file with nothing to cover is not a test gap ──────────────────

class TestNothingToCoverIsNotZeroCoverage:
    """A pure `interface` has no executable statement and no function body, so
    Istanbul reports it as `"s": {}, "f": {}`. Only the BRANCH metric carried the
    -1 N/A sentinel (#925), so the record came back `line 0.0, function 0.0` —
    byte-for-byte what a contract nobody tested produces — and three interface
    files were reported as zeroCoverage and cross-referenced into seven
    untestedCriticalPaths entries on a target measured at 100%."""

    COVERAGE = {
        # covered production contract
        "contracts/Bridge.sol": {"s": {"0": 3}, "b": {"0": [2, 1]}, "f": {"0": 4}},
        # nothing to cover: no statements, no functions, no branches
        "contracts/interfaces/IBridge.sol": {"s": {}, "b": {}, "f": {}},
        # the control: real executable lines, none of them hit
        "contracts/Untested.sol": {"s": {"0": 0, "1": 0}, "b": {}, "f": {"0": 0}},
    }

    def _records(self, tmp_path):
        path = tmp_path / "coverage-final.json"
        path.write_text(json.dumps(self.COVERAGE))
        return parse_hardhat_coverage_json(path)

    def test_the_uncoverable_file_carries_the_na_sentinel(self, tmp_path):
        by_file = {r["file"]: r for r in self._records(tmp_path)}
        iface = by_file["contracts/interfaces/IBridge.sol"]
        assert iface["line"] == -1.0
        assert iface["statement"] == -1.0
        assert iface["function"] == -1.0
        assert iface["hasLines"] is False
        # The genuinely untested file keeps a real 0%, and says it has lines.
        untested = by_file["contracts/Untested.sol"]
        assert untested["line"] == 0.0
        assert untested["hasLines"] is True

    def test_it_is_neither_zero_coverage_nor_a_critical_path(self, tmp_path):
        from audit_core.phases.p1_fingerprinting.forge_coverage import (
            classify_low_branch,
            classify_zero_coverage,
            find_untested_critical_paths,
        )

        records = self._records(tmp_path)
        zero = classify_zero_coverage(records)
        assert "contracts/interfaces/IBridge.sol" not in zero
        # Fixing the SOURCE list is what empties the derivation: the lifecycle
        # cross-reference reads zeroCoverage and is not special-cased.
        surface = {"lifecycle": [
            {"state": "Initialized", "files": ["contracts/interfaces/IBridge.sol"]},
        ]}
        assert find_untested_critical_paths(
            zero, classify_low_branch(records), surface) == []

    def test_a_real_gap_is_still_reported(self, tmp_path):
        """The fix stops counting the uncoverable, not counting."""
        from audit_core.phases.p1_fingerprinting.forge_coverage import (
            classify_low_branch,
            classify_zero_coverage,
            find_untested_critical_paths,
        )

        records = self._records(tmp_path)
        zero = classify_zero_coverage(records)
        assert zero == ["contracts/Untested.sol"]
        surface = {"lifecycle": [
            {"state": "Live", "files": ["contracts/Untested.sol"]},
        ]}
        assert find_untested_critical_paths(
            zero, classify_low_branch(records), surface) == [
            "Live lifecycle (contracts/Untested.sol, zero coverage)"]

    def test_a_repo_of_interfaces_and_untested_code_still_trips_the_no_test_check(
        self, tmp_path,
    ):
        """`all_zero` (#3468: the runner executed no test) quantifies over the
        records. Once an uncoverable file stops counting as zero it has to stop
        counting in that quantifier too, or the check silently stops firing."""
        from audit_core.phases.p1_fingerprinting.forge_coverage import (
            _is_zero_coverage,
            measurable_records,
        )

        records = [r for r in self._records(tmp_path)
                   if r["file"] != "contracts/Bridge.sol"]
        measurable = measurable_records(records)
        assert [r["file"] for r in measurable] == ["contracts/Untested.sol"]
        assert all(_is_zero_coverage(r) for r in measurable)
