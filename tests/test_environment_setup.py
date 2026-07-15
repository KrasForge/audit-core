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


# ── #1800: untrusted-build safety ───────────────────────────────────────────

import subprocess  # noqa: E402
from unittest.mock import MagicMock, patch  # noqa: E402

_ES = "audit_core.phases.p1_fingerprinting.environment_setup"


def _fake_run(responses: dict):
    """Build a stand-in for ``run`` that dispatches on the joined command."""

    calls: list[list[str]] = []

    def fake_run(cmd, cwd, timeout=600, env=None):
        calls.append(list(cmd))
        key = " ".join(cmd)
        for prefix, (rc, out, err) in responses.items():
            if key.startswith(prefix):
                return subprocess.CompletedProcess(cmd, rc, stdout=out, stderr=err)
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    fake_run.calls = calls  # type: ignore[attr-defined]
    return fake_run


def test_untrusted_build_disabled_by_default(tmp_path: Path) -> None:
    # #1800 HIGH: with no explicit opt-in, no build/test tool is executed and a
    # warning note is recorded — the target's code never runs on the host.
    (tmp_path / "foundry.toml").write_text("[profile.default]")
    mock_run = MagicMock()
    with patch.dict(
        "os.environ", {"AUDIT_CORE_ALLOW_UNTRUSTED_BUILD": ""}
    ), patch(f"{_ES}.which", return_value=True), patch(f"{_ES}.run", mock_run):
        env = run_environment_setup(tmp_path, {}, {})
    assert mock_run.call_count == 0
    assert "DISABLED" in env.notes
    assert env.buildSuccess is False


def test_untrusted_build_scrubs_env_and_disables_ffi(tmp_path: Path) -> None:
    # #1800 HIGH: when the operator opts in, the build subprocess sees a
    # minimized environment (auditor secrets withheld) with forge FFI forced off,
    # and the full environment is restored afterwards.
    (tmp_path / "foundry.toml").write_text("[profile.default]\nffi = true")
    seen: dict[str, object] = {}

    def spy_run(cmd, cwd, timeout=600, env=None):
        import os as _os
        seen["secret"] = _os.environ.get("MY_SECRET_TOKEN")
        seen["ffi"] = _os.environ.get("FOUNDRY_FFI")
        seen["path_present"] = "PATH" in _os.environ
        return subprocess.CompletedProcess(cmd, 0, stdout="{}", stderr="")

    with patch.dict(
        "os.environ",
        {"AUDIT_CORE_ALLOW_UNTRUSTED_BUILD": "1", "MY_SECRET_TOKEN": "shh-secret"},
    ), patch(f"{_ES}.which", return_value=True), patch(f"{_ES}.run", spy_run):
        run_environment_setup(
            tmp_path, {}, {}, skip_tests=True, skip_coverage=True
        )
        import os as _os
        assert _os.environ["MY_SECRET_TOKEN"] == "shh-secret"  # restored

    assert seen["secret"] is None            # secret withheld from the build
    assert seen["ffi"] == "false"            # forge FFI forced off
    assert seen["path_present"] is True      # PATH kept so tools resolve


def test_hardhat_install_uses_ignore_scripts(tmp_path: Path) -> None:
    # #1800 HIGH: hardhat installs must pass --ignore-scripts so a malicious
    # package's postinstall lifecycle script does not execute.
    (tmp_path / "hardhat.config.js").write_text("module.exports = {}")
    (tmp_path / "package.json").write_text('{"devDependencies": {"hardhat": "^2"}}')
    fake = _fake_run({})
    with patch.dict(
        "os.environ", {"AUDIT_CORE_ALLOW_UNTRUSTED_BUILD": "1"}
    ), patch(f"{_ES}.which", return_value=True), patch(f"{_ES}.run", fake):
        run_environment_setup(
            tmp_path, {}, {}, skip_tests=True, skip_coverage=True
        )
    assert ["npm", "install", "--ignore-scripts"] in fake.calls


def test_raw_output_redacted_before_save(tmp_path: Path) -> None:
    # #1800 INFO: a secret echoed by the build must be redacted before the raw
    # capture is persisted to disk.
    (tmp_path / "foundry.toml").write_text("[profile.default]")
    out_dir = tmp_path / "out"
    secret = "0x" + "deadbeef" * 8  # 64-hex → private-key shape
    fake = _fake_run({"forge build": (0, f"leaking key {secret}", "")})
    with patch.dict(
        "os.environ", {"AUDIT_CORE_ALLOW_UNTRUSTED_BUILD": "1"}
    ), patch(f"{_ES}.which", return_value=True), patch(f"{_ES}.run", fake):
        run_environment_setup(
            tmp_path, {}, {}, output_dir=out_dir,
            skip_tests=True, skip_coverage=True,
        )
    raw = (out_dir / "raw" / "forge-build.txt").read_text()
    assert "[REDACTED]" in raw
    assert "deadbeef" * 8 not in raw


def test_mixed_build_success_requires_both(tmp_path: Path) -> None:
    # #1800 MEDIUM: for a mixed repo, a Foundry build failure must NOT be masked
    # by a successful Hardhat compile (previously Hardhat overwrote the flag).
    (tmp_path / "foundry.toml").write_text("[profile.default]")
    (tmp_path / "hardhat.config.js").write_text("module.exports = {}")
    fake = _fake_run({
        "forge build": (1, "", "compilation error"),
        "npx hardhat compile": (0, "Compiled 3 files", ""),
    })
    with patch.dict(
        "os.environ", {"AUDIT_CORE_ALLOW_UNTRUSTED_BUILD": "1"}
    ), patch(f"{_ES}.which", return_value=True), patch(f"{_ES}.run", fake):
        env = run_environment_setup(
            tmp_path, {}, {}, skip_tests=True, skip_coverage=True
        )
    assert env.framework == "mixed"
    assert env.buildSuccess is False


def test_mixed_test_counts_accumulate(tmp_path: Path) -> None:
    # #1800 MEDIUM: a mixed repo sums Foundry + Hardhat test tallies rather than
    # letting the second run overwrite the first.
    (tmp_path / "foundry.toml").write_text("[profile.default]")
    (tmp_path / "hardhat.config.js").write_text("module.exports = {}")
    fake = _fake_run({
        "forge test": (0, "Suite result: ok. 3 passed; 0 failed; 0 skipped; in 1s", ""),
        "npx hardhat test": (0, "5 passing\n1 failing\n", ""),
    })
    with patch.dict(
        "os.environ", {"AUDIT_CORE_ALLOW_UNTRUSTED_BUILD": "1"}
    ), patch(f"{_ES}.which", return_value=True), patch(f"{_ES}.run", fake):
        env = run_environment_setup(
            tmp_path, {}, {}, skip_coverage=True
        )
    assert env.testResults.passed == 8   # 3 (foundry) + 5 (hardhat)
    assert env.testResults.failed == 1   # 0 + 1


# ── #1800: detect_framework robustness ──────────────────────────────────────


def test_detect_framework_null_dependencies(tmp_path: Path) -> None:
    # #1800 MEDIUM: `"dependencies": null` must not crash (TypeError on {**None}).
    (tmp_path / "package.json").write_text(
        '{"dependencies": null, "devDependencies": {"hardhat": "^2.0.0"}}'
    )
    assert detect_framework(tmp_path, "") == "hardhat"


def test_detect_framework_non_utf8_package_json(tmp_path: Path) -> None:
    # #1800 MEDIUM: a non-UTF8 byte must degrade to "unknown", not raise
    # UnicodeDecodeError (not caught by the old (JSONDecodeError, OSError) except).
    (tmp_path / "package.json").write_bytes(b'\xff\xfe{"dependencies": {}}')
    assert detect_framework(tmp_path, "") == "unknown"


def test_detect_framework_non_object_package_json(tmp_path: Path) -> None:
    # #1800 MEDIUM: a valid-but-non-object top level must not raise AttributeError.
    (tmp_path / "package.json").write_text('"just a string"')
    assert detect_framework(tmp_path, "") == "unknown"


def test_extract_hardhat_settings_survives_bad_build_info(tmp_path: Path) -> None:
    # #1800 LOW: a null `input` and a non-UTF8 build-info file must be skipped
    # gracefully (previously AttributeError / UnicodeDecodeError escaped).
    from audit_core.phases.p1_fingerprinting.environment_setup import (
        _extract_hardhat_compiler_settings,
    )

    bi = tmp_path / "artifacts" / "build-info"
    bi.mkdir(parents=True)
    (bi / "a-null-input.json").write_text(
        '{"input": null, "solcVersion": "0.8.20+commit.abc"}'
    )
    (bi / "b-bad-utf8.json").write_bytes(b'\xff\xfe not json')

    env = Environment(framework="hardhat")
    _extract_hardhat_compiler_settings(env, tmp_path)  # must not raise
    assert "0.8.20" in env.compilerVersions


def test_evm_source_files_rejects_out_of_repo(tmp_path: Path) -> None:
    # #1800 LOW: an inScope entry that escapes the repo (../secret.sol) must be
    # dropped, not read into the chain checks.
    from audit_core.phases.p1_fingerprinting.environment_setup import (
        _evm_source_files,
    )

    repo = tmp_path / "repo"
    _write(repo / "src" / "A.sol", "contract A {}")
    (tmp_path / "secret.sol").write_text("contract Secret {}")  # outside repo

    scope = {"inScope": ["../secret.sol", "src/A.sol"]}
    files = _evm_source_files(repo, scope)
    assert files == [repo / "src" / "A.sol"]
    assert not any("secret.sol" in str(p) for p in files)


def test_node_version_fallback_numeric_sort() -> None:
    # #1800 LOW: node versions must sort numerically (v20 > v8), not lexically.
    from audit_core.phases.p1_fingerprinting.environment_setup import (
        _node_version_key,
    )

    dirs = [Path("v8.17.0"), Path("v20.5.0"), Path("v10.0.0"), Path("nonversion")]
    ordered = sorted(dirs, key=_node_version_key, reverse=True)
    assert [d.name for d in ordered[:3]] == ["v20.5.0", "v10.0.0", "v8.17.0"]
    assert ordered[-1].name == "nonversion"


def test_env_scrub_keeps_proxy_and_ssh_agent():
    """Regression (#1800 re-review): the untrusted-build env scrub must retain
    proxy / ssh-agent connectivity vars, while a real secret stays scrubbed."""
    from audit_core.phases.p1_fingerprinting.environment_setup import _env_is_safe
    for keep in ("HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY", "https_proxy",
                 "SSH_AUTH_SOCK"):
        assert _env_is_safe(keep)
    assert not _env_is_safe("ETHERSCAN_API_KEY")
    assert not _env_is_safe("PRIVATE_KEY")
