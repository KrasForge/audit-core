"""Tests for Phase 1.1 — Environment Setup."""

from __future__ import annotations

from pathlib import Path

from audit_core.models import Environment
from audit_core.phases.p1_fingerprinting.environment_setup import (
    detect_framework,
    run_environment_setup,
)


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content)


def test_detect_foundry(tmp_path: Path) -> None:
    (tmp_path / "foundry.toml").write_text("")
    assert detect_framework(tmp_path, "") == "foundry"


def test_detect_hardhat(tmp_path: Path) -> None:
    (tmp_path / "hardhat.config.ts").write_text("")
    assert detect_framework(tmp_path, "") == "hardhat"


def test_detect_mixed(tmp_path: Path) -> None:
    (tmp_path / "foundry.toml").write_text("")
    (tmp_path / "hardhat.config.js").write_text("")
    assert detect_framework(tmp_path, "") == "mixed"


def test_detect_unknown_falls_back_to_scope(tmp_path: Path) -> None:
    assert detect_framework(tmp_path, "foundry") == "foundry"


def test_detect_unknown(tmp_path: Path) -> None:
    assert detect_framework(tmp_path, "") == "unknown"


def test_environment_to_dict() -> None:
    env = Environment(framework="foundry", buildSuccess=True)
    d = env.to_dict()
    assert d["framework"] == "foundry"
    assert d["buildSuccess"] is True
    assert isinstance(d["optimizer"], dict)


def test_unknown_framework_returns_early(tmp_path: Path) -> None:
    env = run_environment_setup(tmp_path, {}, {})
    assert env.framework == "unknown"
    assert "Could not detect" in env.notes


# ── Soroban / Stellar ──────────────────────────────────────────────────────


def test_detect_soroban(tmp_path: Path) -> None:
    _write(tmp_path / "contracts" / "Cargo.toml", """\
[dependencies]
soroban-sdk = "21.0.0"
""")
    assert detect_framework(tmp_path, "") == "soroban"


def test_detect_soroban_ignores_target(tmp_path: Path) -> None:
    _write(tmp_path / "target" / "release" / "Cargo.toml", """\
[dependencies]
soroban-sdk = "21.0.0"
""")
    assert detect_framework(tmp_path, "") == "unknown"


def test_detect_soroban_not_plain_rust(tmp_path: Path) -> None:
    _write(tmp_path / "Cargo.toml", """\
[dependencies]
serde = "1.0"
""")
    assert detect_framework(tmp_path, "") == "unknown"


def test_foundry_takes_priority(tmp_path: Path) -> None:
    (tmp_path / "foundry.toml").write_text("")
    _write(tmp_path / "contracts" / "Cargo.toml", """\
[dependencies]
soroban-sdk = "21.0.0"
""")
    assert detect_framework(tmp_path, "") == "foundry"


def test_foundry_coverage_parses_percent_cell(tmp_path: Path) -> None:
    # #920: forge coverage cells shaped `85.71% (6/7)` must parse, not crash the
    # float() and continue every row (leaving coverage empty).
    import subprocess
    from unittest.mock import patch

    from audit_core.phases.p1_fingerprinting.environment_setup import (
        _foundry_coverage,
    )

    out = (
        "| File          | % Lines      | % Statements | % Branches   | % Funcs |\n"
        "|---------------|--------------|--------------|--------------|---------|\n"
        "| src/Vault.sol | 0.00% (0/10) | 0.00% (0/12) | 0.00% (0/4)  | 0.00% (0/3) |\n"
        "| src/Fee.sol   | 85.71% (6/7) | 80.00% (8/10)| 10.00% (1/10)| 100.00% (2/2) |\n"
    )
    env = Environment(framework="foundry")
    with patch(
        "audit_core.phases.p1_fingerprinting.environment_setup.run",
        return_value=subprocess.CompletedProcess([], 0, stdout=out, stderr=""),
    ):
        _foundry_coverage(env, tmp_path)
    assert "src/Vault.sol" in env.coverage.zeroCoverage
    assert "src/Fee.sol" in env.coverage.lowBranchCoverage


def test_foundry_test_suite_totals_and_env_var(tmp_path: Path) -> None:
    # #923: only per-suite "Suite result:" lines are summed — the grand-total
    # line must not double-count failed/skipped. #922: env-var message matched.
    import subprocess
    from unittest.mock import patch

    from audit_core.phases.p1_fingerprinting.environment_setup import _foundry_test

    out = (
        "Suite result: FAILED. 3 passed; 1 failed; 0 skipped; finished in 1s\n"
        "Suite result: ok. 5 passed; 0 failed; 2 skipped; finished in 1s\n"
        'Error: environment variable "PRIVATE_KEY" not found\n'
        "Ran 2 test suites: 8 tests passed, 1 failed, 2 skipped (11 total tests)\n"
    )
    env = Environment(framework="foundry")
    with patch(
        "audit_core.phases.p1_fingerprinting.environment_setup.run",
        return_value=subprocess.CompletedProcess([], 0, stdout=out, stderr=""),
    ):
        _foundry_test(env, tmp_path)
    assert env.testResults.passed == 8
    assert env.testResults.failed == 1   # not 2 (grand total not double-counted)
    assert env.testResults.skipped == 2  # not 4
    assert "PRIVATE_KEY" in env.testResults.missingEnvVars


def test_soroban_test_accumulates_multiple_binaries(tmp_path: Path) -> None:
    # #924: a cargo workspace reports one "test result:" per binary — accumulate
    # across all of them, not just the first.
    import subprocess
    from unittest.mock import patch

    from audit_core.phases.p1_fingerprinting.environment_setup import _soroban_test

    out = (
        "test result: ok. 10 passed; 0 failed; 0 ignored\n"
        "test result: FAILED. 5 passed; 1 failed; 2 ignored\n"
    )
    env = Environment(framework="soroban")
    with patch(
        "audit_core.phases.p1_fingerprinting.environment_setup.run",
        return_value=subprocess.CompletedProcess([], 0, stdout=out, stderr=""),
    ), patch(
        "audit_core.phases.p1_fingerprinting.environment_setup._find_soroban_workspace",
        return_value=tmp_path,
    ):
        _soroban_test(env, tmp_path)
    assert env.testResults.passed == 15
    assert env.testResults.failed == 1
    assert env.testResults.skipped == 2


def test_chain_checks_populates_l2_signals(tmp_path: Path) -> None:
    # #913: the 1.1.3 chain-checks pass populates env.chainChecks (previously
    # never assigned → Phase 2 L2/PUSH0/sequencer analysis always empty).
    from audit_core.phases.p1_fingerprinting.environment_setup import _chain_checks

    _write(tmp_path / "foundry.toml",
           '[profile.default]\nevm_version = "shanghai"\n')
    _write(tmp_path / "src" / "Vault.sol", """
pragma solidity 0.8.24;
contract Vault {
    address weth = 0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2;
    function f() external view returns (uint256) {
        return block.timestamp + block.number + gasleft();
    }
    function seq() external { sequencerUptimeFeed.latestRoundData(); }
}
""")
    scope = {
        "chains": [{"name": "ethereum"}, {"name": "zkSync Era"}],
        "inScope": ["src/Vault.sol"],
    }
    env = Environment(framework="foundry", compilerVersions=["0.8.24"])
    _chain_checks(env, tmp_path, scope)
    cc = env.chainChecks
    assert cc.targetChains == ["ethereum", "zkSync Era"]
    assert cc.evmVersion == "shanghai"
    assert cc.push0Risk is True  # shanghai target + zkSync (no PUSH0)
    assert any("block.timestamp" in b for b in cc.blockPropertyUsage)
    assert any("block.number" in b for b in cc.blockPropertyUsage)
    assert cc.sequencerAware is True
    assert any("C02aaA39" in a for a in cc.hardcodedAddresses)
    assert cc.gasModelRisks  # gasleft()


def test_chain_checks_no_push0_risk_when_paris(tmp_path: Path) -> None:
    # #913: pinning evm_version to paris (no PUSH0 emitted) clears push0Risk.
    from audit_core.phases.p1_fingerprinting.environment_setup import _chain_checks

    _write(tmp_path / "foundry.toml",
           '[profile.default]\nevm_version = "paris"\n')
    _write(tmp_path / "src" / "A.sol", "pragma solidity 0.8.24; contract A {}")
    scope = {"chains": [{"name": "zkSync Era"}], "inScope": ["src/A.sol"]}
    env = Environment(framework="foundry", compilerVersions=["0.8.24"])
    _chain_checks(env, tmp_path, scope)
    assert env.chainChecks.push0Risk is False


def test_soroban_env_setup_no_cargo(tmp_path: Path) -> None:
    """When cargo is missing, notes should indicate it."""
    _write(tmp_path / "contracts" / "Cargo.toml", """\
[dependencies]
soroban-sdk = "21.0.0"
""")
    from unittest.mock import patch
    with patch("audit_core.phases.p1_fingerprinting.environment_setup.which", return_value=False):
        env = run_environment_setup(tmp_path, {}, {})
    assert env.framework == "soroban"
    assert "cargo not found" in env.notes
