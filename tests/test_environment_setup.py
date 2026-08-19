"""Tests for Phase 1.1 — Environment Setup."""

from __future__ import annotations

import subprocess
from pathlib import Path
from unittest.mock import MagicMock, patch

from audit_core.models import Environment
from audit_core.phases.p1_fingerprinting.environment_setup import (
    detect_framework,
    run_environment_setup,
)


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content)


# The untrusted-build gate now resolves off whether this host can isolate the
# target's code (#3332), so a test that wants either branch has to say which
# host it is testing on instead of inheriting the CI machine's. Patched at
# `untrusted`, where the gate reads it.
def _no_sandbox():
    """A host with no bwrap/sandbox-exec — the gate's refuse-without-consent path."""
    return patch("audit_core.untrusted.sandbox_backend", return_value="")


def _with_sandbox(backend: str = "bwrap"):
    """A host that can confine the target's code — the gate's run-isolated path."""
    return patch("audit_core.untrusted.sandbox_backend", return_value=backend)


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
    # An Environment nobody has measured serialises the optimizer as `null`, not
    # as `{"enabled": false, "runs": 0}`. This assertion used to require the
    # opposite, which is how the unset default read as a measurement all the way
    # into fingerprint.json. (#3699)
    assert d["optimizer"] is None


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

import os  # noqa: E402

_ES = "audit_core.phases.p1_fingerprinting.environment_setup"


def _fake_run(responses: dict):
    """Build a stand-in for ``run`` that dispatches on the joined command."""

    calls: list[list[str]] = []

    def fake_run(cmd, cwd, timeout=600, env=None, **_kw):
        calls.append(list(cmd))
        key = " ".join(cmd)
        for prefix, (rc, out, err) in responses.items():
            if key.startswith(prefix):
                return subprocess.CompletedProcess(cmd, rc, stdout=out, stderr=err)
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    fake_run.calls = calls  # type: ignore[attr-defined]
    return fake_run


def test_untrusted_build_refused_when_the_host_cannot_isolate(tmp_path: Path) -> None:
    # #1800/#3332 HIGH: with no sandbox backend and no explicit opt-in, no
    # build/test tool is executed — the target's code never runs on the host —
    # and the note says so rather than leaving buildSuccess=False to read as
    # "this target does not compile".
    (tmp_path / "foundry.toml").write_text("[profile.default]")
    mock_run = MagicMock()
    with patch.dict(
        "os.environ", {"AUDIT_CORE_ALLOW_UNTRUSTED_BUILD": ""}
    ), _no_sandbox(), patch(f"{_ES}.which", return_value=True), \
            patch(f"{_ES}.run", mock_run):
        env = run_environment_setup(tmp_path, {}, {})
    assert mock_run.call_count == 0
    assert "NOT ATTEMPTED" in env.notes
    assert "no sandbox backend" in env.notes
    assert env.buildSuccess is False


def test_untrusted_build_runs_isolated_without_a_prompt(tmp_path: Path) -> None:
    # #3332 HIGH: the gate is about isolation, not permission. On a host that
    # CAN confine the target's code, the build runs with no opt-in — because
    # refusing here is what pushed operators to run the same build by hand
    # outside the framework, with no sandbox, no env allowlist and no caps.
    (tmp_path / "foundry.toml").write_text("[profile.default]")
    mock_run = MagicMock(
        return_value=subprocess.CompletedProcess([], 0, stdout="", stderr="")
    )
    with patch.dict(
        "os.environ", {"AUDIT_CORE_ALLOW_UNTRUSTED_BUILD": ""}
    ), _with_sandbox("bwrap"), patch(f"{_ES}.which", return_value=True), \
            patch(f"{_ES}.run", mock_run):
        env = run_environment_setup(
            tmp_path, {}, {}, skip_tests=True, skip_coverage=True
        )
    assert mock_run.call_count > 0
    assert "ISOLATED under bwrap" in env.notes


def test_isolated_build_actually_requests_the_sandbox(tmp_path: Path) -> None:
    # #3332 HIGH: the pre-fix gate asked for consent and then ran the build with
    # the auditor's full ambient authority anyway, because AUDIT_CORE_SANDBOX
    # defaults to `off` and no build call site requested isolation. Consent
    # without isolation is a prompt, not a boundary — so assert the policy the
    # build steps actually run under, not merely that a note was written.
    (tmp_path / "foundry.toml").write_text("[profile.default]")
    seen: dict[str, object] = {}

    def spy_run(cmd, cwd, timeout=600, env=None, **_kw):
        import os as _os
        seen["policy"] = _os.environ.get("AUDIT_CORE_SANDBOX")
        return subprocess.CompletedProcess(cmd, 0, stdout="{}", stderr="")

    with patch.dict("os.environ", {"AUDIT_CORE_ALLOW_UNTRUSTED_BUILD": ""}), \
            _no_sandbox(), \
            _with_sandbox("bwrap"), patch(f"{_ES}.which", return_value=True), \
            patch(f"{_ES}.run", spy_run):
        run_environment_setup(
            tmp_path, {}, {}, skip_tests=True, skip_coverage=True
        )

    # `require`, not `auto`: the gate already established a backend exists, so a
    # backend that disappears mid-run must refuse rather than silently run bare.
    assert seen["policy"] == "require"


def test_explicit_opt_out_refuses_even_with_a_sandbox(tmp_path: Path) -> None:
    # #3332: an operator who wants the pre-fix default back sets the var to a
    # false-y value, and then the target's code never runs, backend or not.
    (tmp_path / "foundry.toml").write_text("[profile.default]")
    mock_run = MagicMock()
    with patch.dict(
        "os.environ", {"AUDIT_CORE_ALLOW_UNTRUSTED_BUILD": "never"}
    ), _with_sandbox("bwrap"), patch(f"{_ES}.which", return_value=True), \
            patch(f"{_ES}.run", mock_run):
        env = run_environment_setup(tmp_path, {}, {})
    assert mock_run.call_count == 0
    assert "DISABLED" in env.notes


def test_untrusted_build_scrubs_env_and_disables_ffi(tmp_path: Path) -> None:
    # #1800 HIGH: when the operator opts in, the build subprocess sees a
    # minimized environment (auditor secrets withheld) with forge FFI forced off,
    # and the full environment is restored afterwards.
    (tmp_path / "foundry.toml").write_text("[profile.default]\nffi = true")
    seen: dict[str, object] = {}

    def spy_run(cmd, cwd, timeout=600, env=None, **_kw):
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


def _hardhat3_build_info(repo: Path) -> None:
    """A Hardhat 3 `artifacts/build-info` for a four-compiler project.

    Each compilation job writes two siblings: `<id>.json` (standard-json input
    + `solcVersion`) and `<id>.output.json` (compiler output, neither key).
    """
    bi = repo / "artifacts" / "build-info"
    bi.mkdir(parents=True)
    for slug, ver in (
        ("0_4_18", "0.4.18"), ("0_5_16", "0.5.16"),
        ("0_6_6", "0.6.6"), ("0_8_27", "0.8.27"),
    ):
        evm = '"evmVersion": "cancun", ' if ver == "0.8.27" else ""
        (bi / f"solc-{slug}-abc{slug}.json").write_text(
            f'{{"solcVersion": "{ver}", "input": {{"settings": {{{evm}'
            f'"optimizer": {{"enabled": true}}}}}}}}'
        )
        (bi / f"solc-{slug}-abc{slug}.output.json").write_text(
            '{"output": {"contracts": {"contracts/A.sol": {"A": {"abi": []}}}}}'
        )


def test_hardhat3_split_build_info_reports_every_compiler(tmp_path: Path) -> None:
    """The `.output.json` sidecars must not consume the read cap.

    The glob matched both halves and the cap was 3, so a project building
    0.4.18/0.5.16/0.6.6/0.8.27 reported exactly `["0.4.18", "0.5.16"]`: the two
    lexically-oldest jobs. Every consumer then read a 0.8.27 codebase as pre-0.8,
    i.e. as having no built-in overflow checks. A partial answer also suppressed
    the `if not env.compilerVersions` pragma/config fallbacks that would have
    been right.
    """
    from audit_core.phases.p1_fingerprinting.environment_setup import (
        _extract_hardhat_compiler_settings,
    )

    _hardhat3_build_info(tmp_path)
    env = Environment(framework="hardhat")
    _extract_hardhat_compiler_settings(env, tmp_path)
    assert sorted(env.compilerVersions) == ["0.4.18", "0.5.16", "0.6.6", "0.8.27"]


def test_chain_checks_reads_hardhat_evm_version(tmp_path: Path) -> None:
    """`chainChecks.evmVersion` came only from foundry.toml, so it was the empty
    string on every Hardhat target no matter what the project pinned. A target
    compiling for cancun has EIP-1153 transient storage available; an unset
    field routes transient-storage review to N/A."""
    from audit_core.phases.p1_fingerprinting.environment_setup import _chain_checks

    _hardhat3_build_info(tmp_path)
    env = Environment(framework="hardhat")
    _chain_checks(env, tmp_path, {})
    assert env.chainChecks.evmVersion == "cancun"


def test_hardhat_evm_version_falls_back_to_config_ternary(tmp_path: Path) -> None:
    """With no build-info, read hardhat.config.* — including both arms of the
    `process.env.COVERAGE ? [...] : [...]` compilers ternary, since both are
    builds the project can produce."""
    from audit_core.phases.p1_fingerprinting.environment_setup import (
        _hardhat_evm_version,
    )

    (tmp_path / "hardhat.config.ts").write_text(
        "export default { solidity: { compilers: process.env.COVERAGE\n"
        '  ? [{ version: "0.8.27", settings: { evmVersion: "paris" } }]\n'
        '  : [{ version: "0.8.27", settings: { evmVersion: "cancun" as const } },\n'
        '     { version: "0.4.18", settings: {} }] } };\n'
    )
    # Newest wins: if any unit builds for cancun, cancun-era opcodes are in play.
    assert _hardhat_evm_version(tmp_path) == "cancun"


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


# ── Phase 1 review: environment-setup regressions ──────────────────────────

def test_scope_framework_hint_outranks_the_soroban_probe(tmp_path: Path) -> None:
    # A monorepo whose Solidity lives in `evm/` (no root foundry.toml) but which
    # also ships a soroban-sdk crate was forced to "soroban" despite the
    # operator explicitly scoping it as foundry — so the phase built, tested and
    # extracted compiler settings for the wrong subtree, and `_chain_checks`
    # never ran at all. (#3041)
    _write(tmp_path / "crates" / "token" / "Cargo.toml",
           '[dependencies]\nsoroban-sdk = "21"\n')
    assert detect_framework(tmp_path, "foundry") == "foundry"
    # …with no hint the probe still wins.
    assert detect_framework(tmp_path, "") == "soroban"


def test_evm_version_comes_from_the_active_profile(tmp_path: Path) -> None:
    # The regex took the first `evm_version` anywhere in foundry.toml, so a
    # non-default profile listed first decided the PUSH0 verdict. (#2760)
    from audit_core.phases.p1_fingerprinting.environment_setup import (
        _foundry_evm_version,
    )

    (tmp_path / "foundry.toml").write_text(
        '[profile.zksync]\nevm_version = "paris"\n\n'
        '[profile.default]\nevm_version = "cancun"\n'
    )
    assert _foundry_evm_version(tmp_path) == "cancun"
    with patch.dict("os.environ", {"FOUNDRY_PROFILE": "zksync"}):
        assert _foundry_evm_version(tmp_path) == "paris"


def test_evm_version_falls_back_to_the_regex_on_broken_toml(tmp_path: Path) -> None:
    # tomllib is the primary parser, but a foundry.toml it rejects must still
    # yield the old regex answer rather than nothing. (#2760)
    from audit_core.phases.p1_fingerprinting.environment_setup import (
        _foundry_evm_version,
    )

    (tmp_path / "foundry.toml").write_text(
        '[profile.default\nevm_version = "shanghai"\n')
    assert _foundry_evm_version(tmp_path) == "shanghai"


def test_push0_risk_fires_without_the_untrusted_build(tmp_path: Path) -> None:
    # compilerVersions was only ever populated inside the default-disabled
    # untrusted-build block, so on a default run `_chain_checks` had no compiler
    # version and the high-risk "compiler ↔ chain EVM version" boundary Phase 2
    # keys off could essentially never fire. (#2764)
    (tmp_path / "hardhat.config.js").write_text(
        'module.exports = { solidity: { version: "0.8.24" } }')
    _write(tmp_path / "contracts" / "V.sol",
           "pragma solidity ^0.8.24;\ncontract V {}\n")
    with patch.dict("os.environ", {"AUDIT_CORE_ALLOW_UNTRUSTED_BUILD": ""}), \
            _no_sandbox(), \
            patch(f"{_ES}.which", return_value=True), patch(f"{_ES}.run", MagicMock()):
        env = run_environment_setup(
            tmp_path, {"chains": [{"name": "zkSync Era"}]}, {})
    assert env.compilerVersions == ["0.8.24"]
    assert env.chainChecks.push0Risk is True


def test_push0_risk_from_pragmas_alone(tmp_path: Path) -> None:
    # The common case: no pinned solc_version / evm_version, just the sources'
    # own pragmas. (#2764)
    (tmp_path / "foundry.toml").write_text("[profile.default]\n")
    _write(tmp_path / "src" / "V.sol",
           "pragma solidity 0.8.26;\ncontract V {}\n")
    with patch.dict("os.environ", {"AUDIT_CORE_ALLOW_UNTRUSTED_BUILD": ""}), \
            _no_sandbox(), \
            patch(f"{_ES}.which", return_value=True), patch(f"{_ES}.run", MagicMock()):
        env = run_environment_setup(tmp_path, {"chains": ["polygon-zkevm"]}, {})
    assert "0.8.26" in env.compilerVersions
    assert env.chainChecks.push0Risk is True


def test_explicit_nulls_in_scope_do_not_crash(tmp_path: Path) -> None:
    # `dict.get`'s default only applies to an ABSENT key: `{"target": null}`
    # aborted the phase with AttributeError, `{"chains": null}` with TypeError,
    # before any output was produced. (#2768)
    (tmp_path / "foundry.toml").write_text("[profile.default]\n")
    for scope in ({"target": None},
                  {"target": {}, "chains": None, "inScope": None},
                  {"target": None, "chains": None, "inScope": None}):
        with patch.dict("os.environ", {"AUDIT_CORE_ALLOW_UNTRUSTED_BUILD": ""}), \
            _no_sandbox(), \
                patch(f"{_ES}.which", return_value=True), \
                patch(f"{_ES}.run", MagicMock()):
            env = run_environment_setup(tmp_path, scope, {"submodules": None})
        assert env.framework == "foundry"


def test_build_warnings_are_redacted_in_the_artifact(tmp_path: Path) -> None:
    # raw/forge-build.txt was redacted but environment.json was not — and
    # `_emit` prints that JSON to the terminal. (#2834)
    from audit_core.phases.p1_fingerprinting.environment_setup import _foundry_build

    secret = "0x" + "deadbeef" * 8
    env = Environment(framework="foundry")
    with patch(f"{_ES}.run", return_value=subprocess.CompletedProcess(
            [], 1, stdout="", stderr=f"Warning (2072): unused; key {secret}\n")):
        _foundry_build(env, tmp_path)
    assert env.buildWarnings
    assert secret not in env.buildWarnings[0]
    assert "[REDACTED]" in env.buildWarnings[0]


def test_failed_test_run_is_not_reported_as_zero(tmp_path: Path) -> None:
    # "the run crashed" used to be emitted as "zero tests, zero failures" —
    # exactly the "empty ≠ clean" hazard. (#2837)
    from audit_core.phases.p1_fingerprinting.environment_setup import (
        _foundry_coverage,
        _foundry_test,
    )

    env = Environment(framework="foundry")
    with patch(f"{_ES}.run", return_value=subprocess.CompletedProcess(
            [], 1, stdout="", stderr="Error: Compiler run failed: ParserError")):
        _foundry_test(env, tmp_path)
        _foundry_coverage(env, tmp_path)
    assert "forge test exited 1" in env.notes
    assert "forge coverage exited 1" in env.notes
    assert "UNKNOWN, not zero" in env.notes


def test_branchless_file_is_not_low_branch_coverage(tmp_path: Path) -> None:
    # forge renders a branchless file's branch cell as `0.00% (0/0)`;
    # `parse_forge_coverage` already maps that to the -1 N/A sentinel, but this
    # module re-implemented the row loop without it, so every fully-covered
    # interface/library was reported as under-tested. (#2840)
    from audit_core.phases.p1_fingerprinting.environment_setup import (
        _foundry_coverage,
    )

    out = (
        "| File        | % Lines       | % Statements  | % Branches  | % Funcs |\n"
        "| src/Lib.sol | 100.00% (7/7) | 100.00% (9/9) | 0.00% (0/0) | 100.00% (2/2) |\n"
    )
    env = Environment(framework="foundry")
    with patch(f"{_ES}.run",
               return_value=subprocess.CompletedProcess([], 0, stdout=out, stderr="")):
        _foundry_coverage(env, tmp_path)
    assert env.coverage.lowBranchCoverage == []
    assert env.coverage.zeroCoverage == []


def test_istanbul_aggregates_skipped_and_paths_rebuilt(tmp_path: Path) -> None:
    # `All files` and the per-directory rows landed in zeroCoverage as if they
    # were contracts, and real file rows lost their directory prefix. (#2842)
    from audit_core.phases.p1_fingerprinting.environment_setup import (
        _hardhat_coverage,
    )

    out = (
        "--------------|---------|----------|---------|---------|-------\n"
        "File          | % Stmts | % Branch | % Funcs | % Lines | Uncovered\n"
        "--------------|---------|----------|---------|---------|-------\n"
        "All files     |       0 |        0 |       0 |       0 |\n"
        " contracts/   |       0 |        0 |       0 |       0 |\n"
        "  Vault.sol   |       0 |        0 |       0 |       0 | 1-100\n"
        "  Fee.sol     |     100 |       10 |     100 |     100 | 4\n"
        "--------------|---------|----------|---------|---------|-------\n"
    )
    env = Environment(framework="hardhat")
    with patch(f"{_ES}.run",
               return_value=subprocess.CompletedProcess([], 0, stdout=out, stderr="")):
        _hardhat_coverage(env, tmp_path)
    assert env.coverage.zeroCoverage == ["contracts/Vault.sol"]
    assert env.coverage.lowBranchCoverage == ["contracts/Fee.sol"]


def test_install_failure_is_recorded(tmp_path: Path) -> None:
    # Yarn 2+ rejects `--ignore-scripts`, so nothing gets installed; the
    # discarded CompletedProcess made that invisible and the subsequent "Cannot
    # find module hardhat" was blamed on the target. (#3044)
    (tmp_path / "hardhat.config.js").write_text("module.exports = {}")
    (tmp_path / "yarn.lock").write_text("")
    out_dir = tmp_path / "out"
    fake = _fake_run({"yarn install": (1, "", "Unsupported option name")})
    with patch.dict("os.environ", {"AUDIT_CORE_ALLOW_UNTRUSTED_BUILD": "1"}), \
            patch(f"{_ES}.which", return_value=True), patch(f"{_ES}.run", fake):
        env = run_environment_setup(tmp_path, {}, {}, output_dir=out_dir,
                                    skip_tests=True, skip_coverage=True)
    assert "yarn install exited 1" in env.notes
    assert (out_dir / "raw" / "yarn-install.txt").is_file()


def test_non_utf8_tool_output_does_not_abort_the_phase(tmp_path: Path) -> None:
    # UnicodeDecodeError is neither an OSError nor a TimeoutExpired, so strict
    # decoding let one stray byte in a tool's output propagate out of the whole
    # phase. (#3046)
    import sys

    from audit_core.runner import run

    r = run([sys.executable, "-c",
             "import sys; sys.stdout.buffer.write(b'ok\\xff\\xfe')"],
            cwd=tmp_path, timeout=30)
    assert r.returncode == 0
    assert r.stdout.startswith("ok")


def test_mocks_flag_ignores_vendored_dependencies(tmp_path: Path) -> None:
    # The five "signals" all contain "mock", so the check was exactly
    # `"mock" in combined.lower()` — a repo with no mocks of its own but with
    # OpenZeppelin under lib/ set the flag from a `Compiling
    # lib/…/mocks/ERC20Mock.sol` line. (#3048)
    from audit_core.phases.p1_fingerprinting.environment_setup import _foundry_test

    vendored = "Compiling lib/openzeppelin-contracts/contracts/mocks/ERC20Mock.sol\n"
    env = Environment(framework="foundry")
    with patch(f"{_ES}.run", return_value=subprocess.CompletedProcess(
            [], 0, stdout=vendored + "Suite result: ok. 1 passed; 0 failed; 0 skipped",
            stderr="")):
        _foundry_test(env, tmp_path)
    assert env.testResults.mocksCriticalDeps is False

    # …but the target's own mock declaration still sets it.
    _write(tmp_path / "test" / "Mocks.sol", "contract MockOracle is IOracle {}\n")
    env2 = Environment(framework="foundry")
    with patch(f"{_ES}.run", return_value=subprocess.CompletedProcess(
            [], 0, stdout="Suite result: ok. 1 passed; 0 failed; 0 skipped", stderr="")):
        _foundry_test(env2, tmp_path)
    assert env2.testResults.mocksCriticalDeps is True


def test_compiler_versions_deduplicated(tmp_path: Path) -> None:
    # The membership test used the unsplit `0.8.20+commit.abc` while the
    # appended value was `0.8.20`, so the de-duplication never matched. (#3050)
    from audit_core.phases.p1_fingerprinting.environment_setup import (
        _extract_hardhat_compiler_settings,
    )

    bi = tmp_path / "artifacts" / "build-info"
    bi.mkdir(parents=True)
    for n in ("a", "b"):
        (bi / f"{n}.json").write_text('{"solcLongVersion": "0.8.20+commit.abc"}')
    env = Environment(framework="hardhat")
    _extract_hardhat_compiler_settings(env, tmp_path)
    assert env.compilerVersions == ["0.8.20"]


def test_mocha_broken_tests_are_test_names(tmp_path: Path) -> None:
    # The numbered summary line holds the SUITE title and the test name is on
    # the following indented line, so one failure yielded
    # ['should revert on zero', 'Vault'] — a duplicate plus a non-test. (#3053)
    from audit_core.phases.p1_fingerprinting.environment_setup import _hardhat_test

    out = (
        "  Vault\n"
        "    ✓ deposits\n"
        "    1) should revert on zero\n"
        "\n"
        "  5 passing (12ms)\n"
        "  1 failing\n"
        "\n"
        "  1) Vault\n"
        "       should revert on zero:\n"
        "     AssertionError: expected 0 to equal 1\n"
    )
    env = Environment(framework="hardhat")
    with patch(f"{_ES}.run",
               return_value=subprocess.CompletedProcess([], 1, stdout=out, stderr="")):
        _hardhat_test(env, tmp_path)
    assert env.testResults.brokenTests == ["Vault should revert on zero"]


def test_missing_env_vars_need_a_failure_context(tmp_path: Path) -> None:
    # A Node stack frame quoting `url: process.env.ALCHEMY_MAINNET_URL` made the
    # artifact report a configured variable as missing. (#3055)
    from audit_core.phases.p1_fingerprinting.environment_setup import _hardhat_test

    quoted = (
        "/repo/hardhat.config.ts:12\n"
        "      url: process.env.ALCHEMY_MAINNET_URL,\n"
        "           ^\n"
        "TypeError: something else entirely\n"
    )
    env = Environment(framework="hardhat")
    with patch(f"{_ES}.run", return_value=subprocess.CompletedProcess(
            [], 1, stdout=quoted, stderr="")):
        _hardhat_test(env, tmp_path)
    assert env.testResults.missingEnvVars == []

    env2 = Environment(framework="hardhat")
    with patch(f"{_ES}.run", return_value=subprocess.CompletedProcess(
            [], 1, stdout="Error: process.env.RPC_URL is not defined\n", stderr="")):
        _hardhat_test(env2, tmp_path)
    assert env2.testResults.missingEnvVars == ["RPC_URL"]


def test_capture_is_bounded(tmp_path: Path) -> None:
    # `forge test -vvv` on a large protocol emits 100+ MB; the phase held the
    # capture, the concatenation, up to five lowercased copies and the redacted
    # copy at once, and redact() runs at ~1.4 MB/s. (#3058)
    from audit_core.phases.p1_fingerprinting.environment_setup import (
        _MAX_CAPTURE_BYTES,
        _bound,
        _foundry_test,
    )

    assert len(_bound("x" * (10 * _MAX_CAPTURE_BYTES))) < _MAX_CAPTURE_BYTES + 200
    assert _bound("short") == "short"

    huge = "Suite result: ok. 1 passed; 0 failed; 0 skipped\n" + "y" * (
        3 * _MAX_CAPTURE_BYTES)
    env = Environment(framework="foundry")
    with patch(f"{_ES}.run",
               return_value=subprocess.CompletedProcess([], 0, stdout=huge, stderr="")):
        combined = _foundry_test(env, tmp_path)
    assert len(combined) < _MAX_CAPTURE_BYTES + 200
    # the head is kept, so the summary line at the top still parses
    assert env.testResults.passed == 1


def test_soroban_workspace_choice_is_deterministic(tmp_path: Path) -> None:
    # With no root Cargo.toml, `_find_soroban_workspace` returned the first
    # `rglob` hit — i.e. os.scandir order, which is filesystem/inode dependent.
    # Two soroban crates (`contracts/token`, `contracts/pool`) meant one machine
    # built and tested the token crate and another the pool crate, with the
    # other crate never built at all. (#3103)
    from audit_core.phases.p1_fingerprinting.environment_setup import (
        _find_soroban_workspace,
    )

    # Created token-first, so on a typical filesystem scandir — and therefore
    # the old loop — yields token before the lexicographically first crate.
    for name in ("token", "pool"):
        _write(tmp_path / "contracts" / name / "Cargo.toml",
               '[dependencies]\nsoroban-sdk = "21"\n')
    assert _find_soroban_workspace(tmp_path) == tmp_path / "contracts" / "pool"


def test_soroban_workspace_root_outranks_a_leaf_crate(tmp_path: Path) -> None:
    # `soroban-sdk in text or "[workspace]" in text` treated the two as
    # interchangeable and took whichever came first, so a leaf crate could win
    # over the workspace that owns it — building only that member. (#3103)
    from audit_core.phases.p1_fingerprinting.environment_setup import (
        _find_soroban_workspace,
    )

    # `bindings/` is a standalone soroban crate scanned before the `contracts/`
    # workspace that actually owns the audited members, so the old loop built
    # and tested the bindings crate alone.
    _write(tmp_path / "bindings" / "Cargo.toml",
           '[dependencies]\nsoroban-sdk = "21"\n')
    _write(tmp_path / "contracts" / "Cargo.toml",
           '[workspace]\nmembers = ["token", "pool"]\n')
    _write(tmp_path / "contracts" / "token" / "Cargo.toml",
           '[dependencies]\nsoroban-sdk = "21"\n')
    assert _find_soroban_workspace(tmp_path) == tmp_path / "contracts"


def test_soroban_scan_excludes_by_path_component_not_substring(
    tmp_path: Path,
) -> None:
    # The exclusion was the substring test `"target/" in rel`, so a crate whose
    # directory merely ends in `target` (`build-target/`) was dropped and the
    # repo was not recognised as soroban at all — while a genuine
    # `target/…/Cargo.toml` build artifact must still be ignored. (#3103)
    from audit_core.phases.p1_fingerprinting.environment_setup import (
        _find_soroban_workspace,
        _is_soroban_project,
    )

    _write(tmp_path / "build-target" / "Cargo.toml",
           '[dependencies]\nsoroban-sdk = "21"\n')
    assert _is_soroban_project(tmp_path) is True
    assert _find_soroban_workspace(tmp_path) == tmp_path / "build-target"

    vendored = tmp_path / "other"
    _write(vendored / "target" / "debug" / "Cargo.toml",
           '[dependencies]\nsoroban-sdk = "21"\n')
    assert _is_soroban_project(vendored) is False


def test_npx_lookup_does_not_key_off_the_path_substring(tmp_path: Path) -> None:
    # `if "volta" in str(node_mgr_dir)` tested the whole absolute path, so an
    # auditor whose home is `/home/volta` sent the *nvm* candidate down volta's
    # flat layout, looked for `~/.nvm/versions/node/npx` (never exists), skipped
    # the per-version scan and disabled hardhat with "npx not found on PATH" on
    # a machine with a working nvm install. (#3108)
    from audit_core.phases.p1_fingerprinting.environment_setup import _find_npx_bin

    home = tmp_path / "home" / "volta"          # the poisoned substring
    nvm_bin = home / ".nvm" / "versions" / "node" / "v20.5.0" / "bin"
    nvm_bin.mkdir(parents=True)
    (nvm_bin / "npx").write_text("#!/bin/sh\n")

    with patch.dict("os.environ", {"NVM_DIR": ""}), \
            patch("pathlib.Path.home", return_value=home):
        assert _find_npx_bin() == nvm_bin

    # …and volta's own flat layout is still found, via its declared layout.
    volta_bin = (tmp_path / "home" / "alice" / ".volta" / "bin")
    volta_bin.mkdir(parents=True)
    (volta_bin / "npx").write_text("#!/bin/sh\n")
    with patch.dict("os.environ", {"NVM_DIR": ""}), \
            patch("pathlib.Path.home", return_value=tmp_path / "home" / "alice"):
        assert _find_npx_bin() == volta_bin


def test_npx_discovery_does_not_mutate_the_process_path(tmp_path: Path) -> None:
    # The successful branch did `os.environ["PATH"] = f"{bin_dir}:…"`, mutating
    # the audit process's PATH for every later phase in the same process with
    # no restoration (`_scrubbed_environ` snapshots the already-mutated value,
    # so its finally block restores the mutation too). The discovered bin dir
    # must reach the hardhat subprocesses as a per-call env override. (#3108)
    home = tmp_path / "home" / "alice"
    nvm_bin = home / ".nvm" / "versions" / "node" / "v20.5.0" / "bin"
    nvm_bin.mkdir(parents=True)
    (nvm_bin / "npx").write_text("#!/bin/sh\n")

    (tmp_path / "hardhat.config.js").write_text("module.exports = {}")
    seen: list[dict | None] = []

    def spy_run(cmd, cwd, timeout=600, env=None, **_kw):
        seen.append(env)
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    path_before = os.environ.get("PATH", "")
    with patch.dict("os.environ", {"AUDIT_CORE_ALLOW_UNTRUSTED_BUILD": "1",
                                   "NVM_DIR": ""}), \
            patch("pathlib.Path.home", return_value=home), \
            patch(f"{_ES}.which", return_value=False), \
            patch(f"{_ES}.run", spy_run):
        env = run_environment_setup(tmp_path, {}, {}, skip_coverage=True)
        assert os.environ["PATH"] == path_before      # not mutated in-process

    assert os.environ.get("PATH", "") == path_before  # …nor left mutated after
    assert f"npx found via node manager: {nvm_bin}" in env.notes
    # every hardhat subprocess got the override, and it leads the PATH
    assert seen and all(e and e["PATH"].startswith(f"{nvm_bin}{os.pathsep}")
                        for e in seen)


def test_not_attempted_build_does_not_read_as_a_failed_build(
    tmp_path: Path,
) -> None:
    # The untrusted-build gate is off by default, so a healthy repo's
    # environment.json carries `buildSuccess: false` with no compiler ever
    # invoked, and render.py prints "**Build Success:** No" — indistinguishable
    # from a genuine compilation failure. Until the artifact carries a tri-state
    # buildStatus, the notes must say so in the "empty ≠ clean" vocabulary. Note
    # the *build*: a real failure would have run something. (#3111)
    (tmp_path / "foundry.toml").write_text("[profile.default]")
    mock_run = MagicMock()
    with patch.dict("os.environ", {"AUDIT_CORE_ALLOW_UNTRUSTED_BUILD": ""}), \
            _no_sandbox(), \
            patch(f"{_ES}.which", return_value=True), patch(f"{_ES}.run", mock_run):
        env = run_environment_setup(tmp_path, {}, {})
    assert mock_run.call_count == 0
    assert env.buildSuccess is False
    assert "BUILD NOT ATTEMPTED" in env.notes
    assert "NOT that the target failed to compile" in env.notes
    assert "UNKNOWN, not zero" in env.notes


class TestBuildStatusTriState:
    """`buildSuccess` alone cannot distinguish "the target does not compile"
    from "no compiler was ever invoked" — untrusted-build execution is off by
    default, so a normal run leaves the bool at False having never built. Both
    the artifact and render's "**Build Success:** No" then read as a compile
    failure, which is a fabricated finding: empty ≠ clean. The prose note added
    in-module does not reach a consumer that reads the field, so the artifact
    carries the tri-state itself. (#3111, #3127)"""

    def test_default_is_not_attempted(self):
        from audit_core.models import Environment
        assert Environment().buildStatus == "not-attempted"

    def test_tri_state_reaches_the_artifact(self):
        from audit_core.models import Environment
        assert Environment().to_dict()["buildStatus"] == "not-attempted"

    def test_no_compiler_run_leaves_not_attempted(self, tmp_path, monkeypatch):
        """Whether the build is skipped because untrusted-build execution is
        disabled or because the toolchain is absent, nothing compiled — so the
        status must stay `not-attempted`, never `failed`."""
        monkeypatch.delenv("AUDIT_CORE_ALLOW_UNTRUSTED_BUILD", raising=False)
        (tmp_path / "foundry.toml").write_text("[profile.default]\n")
        (tmp_path / "src").mkdir()
        with _no_sandbox():
            env = run_environment_setup(
                tmp_path, {}, {}, output_dir=tmp_path / "out"
            )
        assert env.buildStatus == "not-attempted"
        assert env.buildSuccess is False

    def test_renderer_distinguishes_not_attempted_from_failed(self):
        from audit_core.models import Environment
        from audit_core.render import render
        e = Environment()
        md = render("environment.json", e.to_dict())
        assert "not attempted" in md
        assert "UNKNOWN, not a failure" in md
        e.buildStatus, e.buildSuccess = "failed", False
        assert "not attempted" not in render("environment.json", e.to_dict())
        e.buildStatus, e.buildSuccess = "ok", True
        assert "succeeded" in render("environment.json", e.to_dict())


# ── the optimizer is measured or it is not; it is never a default (#3699) ───


class TestOptimizerIsNeverADefault:
    """`Environment.optimizer` defaulted to `Optimizer(enabled=False, runs=0)`.

    Nothing on the no-build-system path ever assigned it, so environment.json
    stated "the optimizer is off, 0 runs" about every target that has no
    foundry.toml and no hardhat.config — and `surface_scan` copied that into
    `fingerprint.compiler`. On the Cronos target every one of the 31 contracts
    was compiled WITH the optimizer (runs=200, and runs=1 for the Fulcrom set),
    so the artefact was not merely unmeasured, it was inverted. (#3699)
    """

    def test_no_build_system_leaves_the_optimizer_unmeasured(
            self, tmp_path: Path) -> None:
        _write(tmp_path / "contracts" / "A.sol",
               "pragma solidity 0.8.15;\ncontract A {}\n")

        env = run_environment_setup(tmp_path, {}, {})

        assert env.framework == "unknown"
        assert env.optimizer is None
        assert env.optimizerSource == "not-measured-no-build-config"

    def test_refused_build_is_a_different_unmeasured(self, tmp_path: Path) -> None:
        # A foundry.toml IS present; the untrusted-build gate refused to run it,
        # so no `forge config` was read. The operator can turn this one into a
        # reading, which is why it does not share the no-build-config label.
        (tmp_path / "foundry.toml").write_text("")
        with _no_sandbox(), patch(
            "audit_core.phases.p1_fingerprinting.environment_setup.which",
            return_value="/usr/bin/forge",
        ):
            env = run_environment_setup(tmp_path, {}, {})

        assert env.optimizer is None
        assert env.optimizerSource == "not-measured-build-not-attempted"

    def test_failed_forge_config_is_not_a_disabled_optimizer(
            self, tmp_path: Path) -> None:
        # `forge config --json` exiting non-zero handed back `{}`, and the
        # settings extractor still wrote enabled=False/runs=200 out of it.
        from audit_core.phases.p1_fingerprinting.environment_setup import (
            _extract_foundry_compiler_settings,
        )

        env = Environment(framework="foundry")
        with patch(
            "audit_core.phases.p1_fingerprinting.environment_setup.run",
            return_value=subprocess.CompletedProcess([], 1, "", "boom"),
        ):
            _extract_foundry_compiler_settings(env, tmp_path)

        assert env.optimizer is None
        assert env.optimizerSource == "not-measured-forge-config-failed"

    def test_foundry_config_is_a_reading(self, tmp_path: Path) -> None:
        from audit_core.phases.p1_fingerprinting.environment_setup import (
            _extract_foundry_compiler_settings,
        )

        env = Environment(framework="foundry")
        with patch(
            "audit_core.phases.p1_fingerprinting.environment_setup.run",
            return_value=subprocess.CompletedProcess(
                [], 0,
                '{"solc_version": "0.8.15", "optimizer": true, '
                '"optimizer_runs": 200, "via_ir": false}', "",
            ),
        ):
            _extract_foundry_compiler_settings(env, tmp_path)

        assert env.optimizer is not None
        assert env.optimizer.enabled is True
        assert env.optimizer.runs == 200
        assert env.optimizerSource == "foundry-config"

    def test_hardhat_build_info_is_a_reading(self, tmp_path: Path) -> None:
        from audit_core.phases.p1_fingerprinting.environment_setup import (
            _extract_hardhat_compiler_settings,
        )

        bi = tmp_path / "artifacts" / "build-info"
        bi.mkdir(parents=True)
        (bi / "solc-0_8_20-abc.json").write_text(
            '{"solcVersion": "0.8.20", "input": {"settings": '
            '{"optimizer": {"enabled": true, "runs": 999}}}}'
        )

        env = Environment(framework="hardhat")
        _extract_hardhat_compiler_settings(env, tmp_path)

        assert env.optimizer is not None
        assert env.optimizer.runs == 999
        assert env.optimizerSource == "hardhat-build-info"


# ── #3708 — the toolchain must run where its config is, on a monorepo too ────


def _monorepo(tmp_path: Path, *, via_ir: dict[str, bool] | None = None) -> Path:
    """An Nx/pnpm monorepo: no config at the root, one Hardhat project per package.

    The shape of the Europeum/EBSI core-services target: a root `package.json`
    naming hardhat as a devDependency, `nx.json` + `pnpm-workspace.yaml`, and
    every `hardhat.config.ts` one level down under `contracts/`.
    """
    import json as _json

    via_ir = via_ir or {}
    (tmp_path / "package.json").write_text(
        _json.dumps({"name": "monorepo", "devDependencies": {"hardhat": "3.11.1"}})
    )
    (tmp_path / "nx.json").write_text("{}")
    (tmp_path / "pnpm-workspace.yaml").write_text("packages:\n  - contracts/*\n")
    (tmp_path / "pnpm-lock.yaml").write_text("lockfileVersion: '9.0'\n")
    for pkg in ("alpha", "beta"):
        d = tmp_path / "contracts" / pkg
        _write(d / "hardhat.config.ts", "export default {};\n")
        _write(d / "contracts" / "A.sol", "pragma solidity 0.8.26;\ncontract A {}\n")
        settings: dict = {"optimizer": {"enabled": True, "runs": 200}}
        if pkg in via_ir:
            settings["viaIR"] = via_ir[pkg]
        _write(
            d / "artifacts" / "build-info" / "solc-0_8_26-abc.json",
            _json.dumps({"solcVersion": "0.8.26", "input": {"settings": settings}}),
        )
    return tmp_path


def _hardhat_aware_run(calls: list[tuple[list[str], str]]):
    """A `run` double that answers HHE3 wherever no hardhat config exists."""

    def _run(cmd, cwd=None, **kwargs):
        calls.append((list(cmd), str(cwd)))
        has_config = any(
            (Path(cwd) / f"hardhat.config.{ext}").exists()
            for ext in ("js", "ts", "cjs", "mjs")
        )
        if cmd[:2] == ["npx", "hardhat"] and not has_config:
            return subprocess.CompletedProcess(
                cmd, 1, "", "Error HHE3: No Hardhat config file found."
            )
        return subprocess.CompletedProcess(
            cmd, 0, "Compiled 4 Solidity files\n\n  4 passing\n", ""
        )

    return _run


def test_monorepo_builds_each_package_not_the_configless_root(
    tmp_path: Path,
) -> None:
    """`_hardhat_build` ran `cwd=repo` unconditionally and nothing in the module
    consulted `find_project_root` / `project_roots` / `scope.target.projectRoot`.
    On a monorepo with no root config, `npx hardhat compile` at the root exited
    HHE3 "No Hardhat config file found", and that non-zero exit was written down
    as `buildStatus: "failed"` — a claim about source that compiles clean in
    every package. (#3708)
    """
    repo = _monorepo(tmp_path)
    calls: list[tuple[list[str], str]] = []

    with _with_sandbox(), patch(
        "audit_core.phases.p1_fingerprinting.environment_setup.run",
        _hardhat_aware_run(calls),
    ), patch(
        "audit_core.phases.p1_fingerprinting.environment_setup.which",
        return_value=True,
    ):
        env = run_environment_setup(repo, {"target": {"framework": "hardhat"}}, {})

    compiles = [cwd for cmd, cwd in calls if cmd[:3] == ["npx", "hardhat", "compile"]]
    assert compiles == [
        str(repo / "contracts" / "alpha"), str(repo / "contracts" / "beta"),
    ]
    assert str(repo) not in compiles
    assert env.buildStatus == "ok"
    assert env.buildSuccess is True
    # Both packages' suites are counted, not just the last one's.
    assert env.testResults.passed == 8


def test_no_build_config_anywhere_is_not_attempted_not_failed(
    tmp_path: Path,
) -> None:
    """`detect_framework` reaches "hardhat" from a root package.json devDep with
    no config file anywhere. Running the toolchain there could only fail, and
    that failure was reported as the target's. A build that was never resolved
    must report `not-attempted`. (#3708)
    """
    import json as _json

    (tmp_path / "package.json").write_text(
        _json.dumps({"name": "x", "devDependencies": {"hardhat": "3.11.1"}})
    )
    calls: list[tuple[list[str], str]] = []

    with _with_sandbox(), patch(
        "audit_core.phases.p1_fingerprinting.environment_setup.run",
        _hardhat_aware_run(calls),
    ), patch(
        "audit_core.phases.p1_fingerprinting.environment_setup.which",
        return_value=True,
    ):
        env = run_environment_setup(tmp_path, {}, {})

    assert env.framework == "hardhat"
    assert [cmd for cmd, _ in calls if cmd[:2] == ["npx", "hardhat"]] == []
    assert env.buildStatus == "not-attempted"
    assert "Build not attempted for hardhat" in env.notes


def test_via_ir_is_null_when_project_roots_disagree(tmp_path: Path) -> None:
    """`viaIR` was written per root, last-writer-wins, and defaulted to `False`
    when nothing was read at all — so the artefact asserted a compile setting it
    never measured, and `false` is the one answer that is wrong for every
    package of a monorepo that does enable via-IR. (#3708)
    """
    repo = _monorepo(tmp_path, via_ir={"alpha": True, "beta": False})
    calls: list[tuple[list[str], str]] = []

    with _with_sandbox(), patch(
        "audit_core.phases.p1_fingerprinting.environment_setup.run",
        _hardhat_aware_run(calls),
    ), patch(
        "audit_core.phases.p1_fingerprinting.environment_setup.which",
        return_value=True,
    ):
        env = run_environment_setup(repo, {"target": {"framework": "hardhat"}}, {})

    assert env.viaIR is None
    assert "contracts/alpha" in env.notes and "contracts/beta" in env.notes
    assert env.to_dict()["viaIR"] is None
    # ...and the optimizer, which every root agrees on, survives it. Deciding
    # the two together discarded a unanimous reading because a different
    # setting differed.
    assert env.optimizer is not None and env.optimizer.runs == 200
    assert env.optimizerSource == "hardhat-build-info"


def test_agreeing_project_roots_still_report_the_reading(tmp_path: Path) -> None:
    """The conflict rule must not swallow a measurement every root agrees on —
    including the single-root case, which is every target that worked before.
    (#3708)
    """
    repo = _monorepo(tmp_path, via_ir={"alpha": True, "beta": True})

    with _with_sandbox(), patch(
        "audit_core.phases.p1_fingerprinting.environment_setup.run",
        _hardhat_aware_run([]),
    ), patch(
        "audit_core.phases.p1_fingerprinting.environment_setup.which",
        return_value=True,
    ):
        env = run_environment_setup(repo, {"target": {"framework": "hardhat"}}, {})

    assert env.viaIR is True
    assert env.optimizer is not None and env.optimizer.runs == 200
    assert env.optimizerSource == "hardhat-build-info"


def test_a_root_level_config_still_wins_outright(tmp_path: Path) -> None:
    """The descent must only fire when the root has no config of its own, so a
    single-project repo — and a workspace whose root IS a project — builds
    exactly where it always did. (#3708)
    """
    repo = _monorepo(tmp_path)
    (repo / "hardhat.config.ts").write_text("export default {};\n")
    calls: list[tuple[list[str], str]] = []

    with _with_sandbox(), patch(
        "audit_core.phases.p1_fingerprinting.environment_setup.run",
        _hardhat_aware_run(calls),
    ), patch(
        "audit_core.phases.p1_fingerprinting.environment_setup.which",
        return_value=True,
    ):
        run_environment_setup(repo, {"target": {"framework": "hardhat"}}, {})

    compiles = [cwd for cmd, cwd in calls if cmd[:3] == ["npx", "hardhat", "compile"]]
    assert compiles == [str(repo)]


def test_a_package_with_no_solidity_is_not_built(tmp_path: Path) -> None:
    """A workspace member carrying a hardhat config and no `.sol` is a
    deploy/tooling or service package — the observed monorepo has two — and
    building it can only add a failure that says nothing about the contracts.
    (#3708)
    """
    repo = _monorepo(tmp_path)
    _write(repo / "api" / "hardhat.config.ts", "export default {};\n")
    calls: list[tuple[list[str], str]] = []

    with _with_sandbox(), patch(
        "audit_core.phases.p1_fingerprinting.environment_setup.run",
        _hardhat_aware_run(calls),
    ), patch(
        "audit_core.phases.p1_fingerprinting.environment_setup.which",
        return_value=True,
    ):
        run_environment_setup(repo, {"target": {"framework": "hardhat"}}, {})

    compiles = [cwd for cmd, cwd in calls if cmd[:3] == ["npx", "hardhat", "compile"]]
    assert str(repo / "api") not in compiles
    assert len(compiles) == 2


def test_workspace_installs_once_at_the_top(tmp_path: Path) -> None:
    """`pnpm install` inside a member of a pnpm workspace is wrong; one install
    at the workspace root populates every member. (#3708)
    """
    repo = _monorepo(tmp_path)
    calls: list[tuple[list[str], str]] = []

    with _with_sandbox(), patch(
        "audit_core.phases.p1_fingerprinting.environment_setup.run",
        _hardhat_aware_run(calls),
    ), patch(
        "audit_core.phases.p1_fingerprinting.environment_setup.which",
        return_value=True,
    ):
        run_environment_setup(repo, {"target": {"framework": "hardhat"}}, {})

    installs = [(cmd, cwd) for cmd, cwd in calls if cmd[1:2] == ["install"]]
    assert installs == [(["pnpm", "install", "--ignore-scripts"], str(repo))]


def test_one_failing_package_still_fails_the_build(tmp_path: Path) -> None:
    """Aggregating across roots must not turn a real compile failure into an
    "ok": `buildSuccess` is `all()` over every package. (#3708)
    """
    repo = _monorepo(tmp_path)
    bad = str(repo / "contracts" / "beta")

    def _run(cmd, cwd=None, **kwargs):
        if cmd[:3] == ["npx", "hardhat", "compile"] and str(cwd) == bad:
            return subprocess.CompletedProcess(cmd, 1, "", "CompilerError: boom")
        return subprocess.CompletedProcess(cmd, 0, "Compiled 4 Solidity files\n", "")

    with _with_sandbox(), patch(
        "audit_core.phases.p1_fingerprinting.environment_setup.run", _run,
    ), patch(
        "audit_core.phases.p1_fingerprinting.environment_setup.which",
        return_value=True,
    ):
        env = run_environment_setup(repo, {"target": {"framework": "hardhat"}}, {})

    assert env.buildSuccess is False
    assert env.buildStatus == "failed"


def test_a_failing_package_is_named_in_the_note(tmp_path: Path) -> None:
    """One "tallies are UNKNOWN" sentence per package, all identical, told a
    reader nothing about WHICH package's tallies were unknown. (#3708)
    """
    repo = _monorepo(tmp_path)
    bad = str(repo / "contracts" / "beta")

    def _run(cmd, cwd=None, **kwargs):
        if cmd[:3] == ["npx", "hardhat", "test"] and str(cwd) == bad:
            return subprocess.CompletedProcess(cmd, 1, "", "Error: boom")
        return subprocess.CompletedProcess(cmd, 0, "  4 passing\n", "")

    with _with_sandbox(), patch(
        "audit_core.phases.p1_fingerprinting.environment_setup.run", _run,
    ), patch(
        "audit_core.phases.p1_fingerprinting.environment_setup.which",
        return_value=True,
    ):
        env = run_environment_setup(repo, {"target": {"framework": "hardhat"}}, {})

    assert "npx hardhat test in contracts/beta exited 1" in env.notes
    assert "in contracts/alpha exited" not in env.notes
