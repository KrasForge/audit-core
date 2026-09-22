"""Tests for Phase 5A — Automated Test Prep."""

from __future__ import annotations

import json
import subprocess
from unittest.mock import patch

import pytest

from audit_core.phases.p5_dynamic_analysis.automated_test_prep import (
    _collect_coverage,
    _detect_framework,
    _extract_erc4626_targets,
    _extract_vendored_diffs,
    _is_sep41,
    _scope_boa_addresses,
    generate_boa_fork_scaffold,
    generate_erc4626_scaffold,
    parse_ape_test_json,
    parse_cargo_test_output,
    parse_forge_test_json,
    parse_hardhat_coverage,
    parse_hardhat_spec_output,
    parse_hardhat_test_json,
    parse_invcon_plus_output,
    parse_invsol_output,
    parse_trace2inv_output,
    run_automated_test_prep,
    run_differential_scaffold_generation,
    run_existing_test_suite,
    run_invariant_discovery,
)
from audit_core.runner import FORK_ENV

_ATP = "audit_core.phases.p5_dynamic_analysis.automated_test_prep"


@pytest.fixture(autouse=True)
def _sandbox_present(monkeypatch):
    """Pin a sandbox backend so the untrusted-build gate is host-independent.

    ``untrusted_build_gate()`` refuses to run the target's build/test scripts
    when the host has no sandbox backend AND ``AUDIT_CORE_ALLOW_UNTRUSTED_BUILD``
    is unset — which is a CI runner's state (no ``bwrap``). Without this these
    build-executing tests pass on a dev box that has bwrap and fail in CI, since
    the gate short-circuits before the mocked ``run``. Pinning a backend makes
    the gate resolve to allowed+isolated deterministically; the refusal tests
    that need the no-sandbox path patch ``sandbox_backend`` to ``""`` locally,
    which overrides this within their block.
    """
    monkeypatch.setattr("audit_core.untrusted.sandbox_backend", lambda: "bwrap")


def _completed(stdout="", stderr="", rc=0):
    return subprocess.CompletedProcess([], rc, stdout=stdout, stderr=stderr)


# ── framework detection ──────────────────────────────────────────────────

class TestDetectFramework:
    def test_from_scope(self, tmp_path):
        scope = {"target": {"framework": "foundry"}}
        assert _detect_framework(tmp_path, scope) == "foundry"

    def test_foundry_toml(self, tmp_path):
        (tmp_path / "foundry.toml").touch()
        assert _detect_framework(tmp_path, {}) == "foundry"

    def test_hardhat_ts(self, tmp_path):
        (tmp_path / "hardhat.config.ts").touch()
        assert _detect_framework(tmp_path, {}) == "hardhat"

    def test_hardhat_js(self, tmp_path):
        (tmp_path / "hardhat.config.js").touch()
        assert _detect_framework(tmp_path, {}) == "hardhat"

    def test_ape(self, tmp_path):
        (tmp_path / "ape-config.yaml").touch()
        assert _detect_framework(tmp_path, {}) == "ape"

    def test_none(self, tmp_path):
        assert _detect_framework(tmp_path, {}) == ""

    def test_scope_overrides_filesystem(self, tmp_path):
        (tmp_path / "foundry.toml").touch()
        scope = {"target": {"framework": "hardhat"}}
        assert _detect_framework(tmp_path, scope) == "hardhat"


# ── forge test parser ────────────────────────────────────────────────────

# Real `forge test --json` shape: single-nested "path:Contract" → suite dict,
# with test_results a dict keyed by the test signature and gas under `kind`.
FORGE_TEST_SAMPLE = json.dumps({
    "src/Vault.sol:VaultTest": {
        "duration": {"secs": 0, "nanos": 1},
        "test_results": {
            "test_deposit()": {"status": "Success"},
            "test_withdraw()": {"status": "Success"},
            "test_overflow()": {"status": "Failure"},
            "test_skip()": {"status": "Skipped"},
        },
        "warnings": [],
    }
})


class TestParseForgeTest:
    def test_parse_sample(self):
        r = parse_forge_test_json(FORGE_TEST_SAMPLE)
        assert r.framework == "foundry"
        assert r.totalTests == 4
        assert r.passed == 2
        assert r.failed == 1
        assert r.skipped == 1

    def test_failed_names(self):
        r = parse_forge_test_json(FORGE_TEST_SAMPLE)
        assert "test_overflow()" in r.failedTests

    def test_empty(self):
        r = parse_forge_test_json("")
        assert r.framework == "foundry"
        assert r.totalTests == 0

    def test_invalid_json(self):
        r = parse_forge_test_json("not json")
        assert r.totalTests == 0

    def test_multiple_suites(self):
        data = {
            "src/A.sol:ATest": {"test_results": {"t1()": {"status": "Success"}}},
            "src/B.sol:BTest": {"test_results": {"t2()": {"status": "Failure"}}},
        }
        r = parse_forge_test_json(json.dumps(data))
        assert r.totalTests == 2
        assert r.passed == 1
        assert r.failed == 1

    def test_gas_report_populated(self):
        # gas is read from the tagged `kind` enum: Unit nests {gas}, Standard
        # carries a bare int. (#1109)
        data = {"src/Vault.sol:VaultTest": {"test_results": {
            "test_deposit()": {"status": "Success", "kind": {"Unit": {"gas": 45000}}},
            "test_withdraw()": {"status": "Success", "kind": {"Standard": 120000}},
            "test_skip()": {"status": "Skipped"},
        }}}
        r = parse_forge_test_json(json.dumps(data))
        assert r.gasReport == {"test_deposit()": 45000, "test_withdraw()": 120000}

    def test_gas_report_empty_when_no_gas(self):
        r = parse_forge_test_json(FORGE_TEST_SAMPLE)
        assert r.gasReport == {}

    def test_gas_report_skips_zero(self):
        data = {"src/A.sol:ATest": {"test_results": {
            "t1()": {"status": "Success", "kind": {"Unit": {"gas": 0}}},
            "t2()": {"status": "Success", "kind": {"Unit": {"gas": 50000}}},
        }}}
        r = parse_forge_test_json(json.dumps(data))
        assert r.gasReport == {"t2()": 50000}


# ── hardhat test parser ──────────────────────────────────────────────────

HH_TEST_SAMPLE = json.dumps({
    "stats": {"tests": 10, "passes": 8, "failures": 1, "pending": 1},
    "failures": [{"fullTitle": "Vault should not overflow"}],
})


class TestParseHardhatTest:
    def test_parse_sample(self):
        r = parse_hardhat_test_json(HH_TEST_SAMPLE)
        assert r.framework == "hardhat"
        assert r.totalTests == 10
        assert r.passed == 8
        assert r.failed == 1
        assert r.skipped == 1

    def test_failed_names(self):
        r = parse_hardhat_test_json(HH_TEST_SAMPLE)
        assert "Vault should not overflow" in r.failedTests

    def test_empty(self):
        r = parse_hardhat_test_json("")
        assert r.totalTests == 0

    def test_invalid_json(self):
        r = parse_hardhat_test_json("{nope")
        assert r.totalTests == 0


# ── ape test parser ──────────────────────────────────────────────────────

APE_SAMPLE = """\
=========================== test session starts ============================
collected 5 items
tests/test_vault.py .....
========================== 4 passed, 1 failed, 0 skipped ====================
FAILED tests/test_vault.py::test_edge_case
"""


class TestParseApeTest:
    def test_parse_sample(self):
        r = parse_ape_test_json(APE_SAMPLE)
        assert r.framework == "ape"
        assert r.passed == 4
        assert r.failed == 1
        assert r.skipped == 0
        assert r.totalTests == 5

    def test_failed_names(self):
        r = parse_ape_test_json(APE_SAMPLE)
        assert any("test_edge_case" in f for f in r.failedTests)

    def test_empty(self):
        r = parse_ape_test_json("")
        assert r.totalTests == 0

    def test_failed_before_passed(self):
        # pytest/ape put failures first on a failing run; the count must not
        # be lost to a passed-first assumption (regression).
        r = parse_ape_test_json("===== 1 failed, 4 passed, 2 skipped in 0.1s =====")
        assert r.passed == 4
        assert r.failed == 1
        assert r.skipped == 2
        assert r.totalTests == 7


# ── invariant parsers ────────────────────────────────────────────────────

TRACE2INV_SAMPLE = json.dumps([
    {"property": "balance >= 0", "confidence": "high", "category": "safety"},
    {"invariant": "totalSupply <= cap", "confidence": "medium", "category": ""},
])

INVCON_SAMPLE = json.dumps({
    "invariants": [
        {"property": "x > 0", "verified": True, "category": "bound"},
        {"property": "y < 100", "verified": False, "category": "range"},
    ]
})

INVSOL_SAMPLE = json.dumps([
    {"property": "owner != address(0)", "confidence": "low", "category": "access"},
])


class TestParseTrace2inv:
    def test_parse_list(self):
        result = parse_trace2inv_output(TRACE2INV_SAMPLE)
        assert len(result) == 2
        assert result[0].source == "trace2inv"
        assert result[0].property == "balance >= 0"
        assert result[0].confidence == "high"

    def test_invariant_key(self):
        result = parse_trace2inv_output(TRACE2INV_SAMPLE)
        assert result[1].property == "totalSupply <= cap"

    def test_empty(self):
        assert parse_trace2inv_output("") == []

    def test_invalid_json(self):
        assert parse_trace2inv_output("{bad") == []


class TestParseInvconPlus:
    def test_parse_dict_wrapper(self):
        result = parse_invcon_plus_output(INVCON_SAMPLE)
        assert len(result) == 2
        assert result[0].source == "invcon-plus"
        assert result[0].confidence == "high"  # verified=True
        assert result[1].confidence == "medium"

    def test_empty(self):
        assert parse_invcon_plus_output("") == []


class TestParseInvsol:
    def test_parse_list(self):
        result = parse_invsol_output(INVSOL_SAMPLE)
        assert len(result) == 1
        assert result[0].source == "invsol"
        assert result[0].confidence == "low"

    def test_empty(self):
        assert parse_invsol_output("") == []


# ── ERC-4626 extraction ─────────────────────────────────────────────────

class TestExtractErc4626:
    def test_top_level(self):
        fp = {"ercsDetected": ["ERC-4626"], "category": "Vault"}
        assert _extract_erc4626_targets(fp) == ["Vault"]

    def test_per_contract(self):
        fp = {
            "ercsDetected": [],
            "topRiskContracts": [
                {"name": "MyVault", "ercsDetected": ["ERC4626"]},
                {"name": "Oracle", "ercsDetected": ["ERC-20"]},
            ],
        }
        assert _extract_erc4626_targets(fp) == ["MyVault"]

    def test_none(self):
        assert _extract_erc4626_targets({}) == []

    def test_no_duplicates(self):
        fp = {
            "ercsDetected": ["ERC-4626"],
            "category": "MyVault",
            "topRiskContracts": [
                {"name": "MyVault", "ercsDetected": ["ERC-4626"]},
            ],
        }
        targets = _extract_erc4626_targets(fp)
        assert targets.count("MyVault") == 1


# ── vendored diffs extraction ───────────────────────────────────────────

class TestExtractVendoredDiffs:
    def test_modified(self):
        prov = {"vendoredDeps": [
            {"name": "openzeppelin", "modified": True},
            {"name": "solmate", "modified": False},
        ]}
        result = _extract_vendored_diffs(prov)
        assert len(result) == 1
        assert result[0]["name"] == "openzeppelin"

    def test_empty(self):
        assert _extract_vendored_diffs({}) == []


# ── scaffold generation ─────────────────────────────────────────────────

class TestGenerateErc4626Scaffold:
    def test_contains_test_functions(self):
        code = generate_erc4626_scaffold("Vault")
        assert "test_diff_previewDeposit" in code
        assert "test_diff_previewMint" in code
        assert "test_diff_previewRedeem" in code
        assert "test_diff_previewWithdraw" in code

    def test_target_name_in_contract(self):
        code = generate_erc4626_scaffold("MyVault")
        assert "DiffPreviewVsExecution_MyVault" in code

    def test_sanitises_name(self):
        code = generate_erc4626_scaffold("My-Vault.v2")
        assert "DiffPreviewVsExecution_My_Vault_v2" in code

    def test_each_preview_test_asserts_a_rounding_direction(self):
        """Regression for #1121: every generated differential preview test must
        carry a real directional assertion, so no preview test is assertion-free.

        ERC-4626 rounding: deposit/redeem round DOWN (actual >= preview →
        ``assertGe``); mint/withdraw round UP (actual <= preview → ``assertLe``).
        """
        code = generate_erc4626_scaffold("Vault")
        expected = {
            "test_diff_previewDeposit": "assertGe",
            "test_diff_previewMint": "assertLe",
            "test_diff_previewRedeem": "assertGe",
            "test_diff_previewWithdraw": "assertLe",
        }
        for fn, assertion in expected.items():
            marker = f"function {fn}("
            assert marker in code, f"{fn} missing from scaffold"
            seg = code.split(marker, 1)[1]
            nxt = seg.find("function test_diff_")
            body = seg if nxt == -1 else seg[:nxt]
            # Directional assertion is present and actually compares preview vs
            # the executed result — never an empty / no-op assert.
            assert assertion in body, f"{fn} must assert {assertion} (rounding direction)"
            assert "preview" in body and "actual" in body, f"{fn} asserts nothing"
        # The old previewMint no-op placeholder must be gone, and exact-equality
        # (direction-less) asserts must no longer be emitted.
        assert "If we get here without revert" not in code
        assert "assertEq" not in code


class TestRunDifferentialScaffolds:
    def test_erc4626(self, tmp_path):
        fp = {"ercsDetected": ["ERC-4626"], "category": "Vault"}
        scaffolds = run_differential_scaffold_generation(
            tmp_path, fp, {}, output_dir=tmp_path,
        )
        assert len(scaffolds) == 1
        assert scaffolds[0].target == "Vault"
        assert (tmp_path / "scaffolds").is_dir()

    def test_vendored(self, tmp_path):
        prov = {"vendoredDeps": [
            {"name": "oz", "modified": True, "originalPath": "a", "modifiedPath": "b"},
        ]}
        scaffolds = run_differential_scaffold_generation(
            tmp_path, {}, prov, output_dir=tmp_path,
        )
        assert len(scaffolds) == 1
        assert scaffolds[0].target == "oz"

    def test_empty(self, tmp_path):
        scaffolds = run_differential_scaffold_generation(
            tmp_path, {}, {}, output_dir=tmp_path,
        )
        assert scaffolds == []


# ── run_existing_test_suite ──────────────────────────────────────────────

class TestUntrustedSuiteGate:
    """#3332 — Phase 5 runs the target's own test suite, i.e. the target's own
    code, which is exactly what Phase 1 gates before building. It never asked,
    so advancing one phase bypassed that gate entirely."""

    def test_suite_refused_when_the_host_cannot_isolate(self, tmp_path, monkeypatch):
        (tmp_path / "foundry.toml").touch()
        monkeypatch.delenv("AUDIT_CORE_ALLOW_UNTRUSTED_BUILD", raising=False)
        with patch("audit_core.untrusted.sandbox_backend", return_value=""), \
                patch(f"{_ATP}.which", return_value=True), \
                patch(f"{_ATP}.run") as mock_run:
            r = run_existing_test_suite(tmp_path, {})
        mock_run.assert_not_called()
        # Empty ≠ clean: 0 passed / 0 failed must carry why it is unknown.
        assert r.totalTests == 0
        assert "no sandbox backend" in (r.skippedReason or "")

    def test_suite_runs_isolated_when_it_can(self, tmp_path, monkeypatch):
        (tmp_path / "foundry.toml").touch()
        monkeypatch.delenv("AUDIT_CORE_ALLOW_UNTRUSTED_BUILD", raising=False)
        with patch("audit_core.untrusted.sandbox_backend", return_value="bwrap"), \
                patch(f"{_ATP}.which", return_value=True), \
                patch(f"{_ATP}.run", return_value=_completed(stdout="{}")) as mock_run:
            run_existing_test_suite(tmp_path, {})
        # The isolation has to be *requested*: run() leaves it to the
        # AUDIT_CORE_SANDBOX policy otherwise, and that defaults to off.
        assert mock_run.call_args.kwargs["sandbox"] is True


class TestHardhatReporterFallback:
    """#3333 — `--reporter` is not a `test` task param on Hardhat < ~2.11, so
    the command dies with HH305 before running a test. The JSON parser then
    sees nothing and #1123's rule stamps the run "compile-failed": a healthy
    445-test suite reported as a codebase that does not compile."""

    _HH305 = (
        "Error HH305: Unrecognized param --reporter\n\n"
        "For more info go to https://hardhat.org/HH305\n"
    )
    _SPEC = "\n  445 passing (25s)\n  1 failing\n  2 pending\n"

    def test_hh305_retries_with_the_default_reporter(self, tmp_path, monkeypatch):
        (tmp_path / "hardhat.config.js").touch()
        monkeypatch.setattr("audit_core.untrusted.sandbox_backend", lambda: "bwrap")
        calls: list[list[str]] = []

        def fake(cmd, cwd, **kwargs):
            calls.append(list(cmd))
            if "--reporter" in cmd:
                return _completed(stdout="", stderr=self._HH305, rc=1)
            return _completed(stdout=self._SPEC, rc=1)

        with patch(f"{_ATP}.which", return_value=True), \
                patch(f"{_ATP}.run", side_effect=fake):
            r = run_existing_test_suite(tmp_path, {})

        assert ["npx", "hardhat", "test"] in calls
        assert r.status != "compile-failed"
        assert (r.passed, r.failed, r.skipped) == (445, 1, 2)
        assert r.totalTests == 448

    def test_a_modern_hardhat_keeps_the_json_reporter(self, tmp_path, monkeypatch):
        # The fallback must not cost the richer JSON output (failure names, and
        # a tally that does not depend on scraping mocha's epilogue).
        (tmp_path / "hardhat.config.js").touch()
        monkeypatch.setattr("audit_core.untrusted.sandbox_backend", lambda: "bwrap")
        calls: list[list[str]] = []

        def fake(cmd, cwd, **kwargs):
            calls.append(list(cmd))
            return _completed(stdout=HH_TEST_SAMPLE)

        with patch(f"{_ATP}.which", return_value=True), \
                patch(f"{_ATP}.run", side_effect=fake):
            r = run_existing_test_suite(tmp_path, {})

        test_calls = [c for c in calls if c[:3] == ["npx", "hardhat", "test"]]
        assert len(test_calls) == 1          # no retry
        assert "--reporter" in test_calls[0]
        assert r.failedTests == ["Vault should not overflow"]


class TestParseHardhatSpecOutput:
    def test_full_epilogue(self):
        r = parse_hardhat_spec_output("  445 passing (25s)\n  1 failing\n  2 pending\n")
        assert (r.passed, r.failed, r.skipped, r.totalTests) == (445, 1, 2, 448)

    def test_passing_only(self):
        r = parse_hardhat_spec_output("\n  12 passing (1s)\n")
        assert (r.passed, r.failed, r.totalTests) == (12, 0, 12)

    def test_no_epilogue_is_zero_not_a_crash(self):
        assert parse_hardhat_spec_output("nothing here").totalTests == 0
        assert parse_hardhat_spec_output("").totalTests == 0


class TestForkCredentialPassthrough:
    """#3333 — `child_env` builds every child's environment by allowlist and
    names "a fork harness its RPC URL" as the exemplar of a declared need, but
    no caller ever declared one. Fork suites therefore ran with no endpoint,
    aborted in `before all`, and were tallied as ordinary failures: a healthy
    445/446 suite measured as 62/15."""

    def _run_suite(self, tmp_path, monkeypatch, stdout="", rc=0, fork_env=None):
        (tmp_path / "foundry.toml").touch()
        monkeypatch.setattr("audit_core.untrusted.sandbox_backend", lambda: "bwrap")
        # Start from a host with no fork endpoint, so the assertions are about
        # what this run declares rather than what the CI machine happens to set.
        for name in FORK_ENV:
            monkeypatch.delenv(name, raising=False)
        for name, value in (fork_env or {}).items():
            monkeypatch.setenv(name, value)
        captured: dict = {}

        def fake(cmd, cwd, **kwargs):
            captured.update(kwargs)
            return _completed(stdout=stdout, rc=rc)

        with patch(f"{_ATP}.which", return_value=True), \
                patch(f"{_ATP}.run", side_effect=fake):
            r = run_existing_test_suite(tmp_path, {})
        return r, captured

    def test_suite_declares_the_fork_endpoint(self, tmp_path, monkeypatch):
        _, captured = self._run_suite(tmp_path, monkeypatch, stdout="{}")
        assert "ALCHEMY_KEY" in captured["env_passthrough"]
        assert "ETH_RPC_URL" in captured["env_passthrough"]

    def test_exposed_credentials_are_recorded_by_name(self, tmp_path, monkeypatch):
        # Handing a credential to the target's own test code is a real exposure,
        # so the artifact records it rather than leaving it to be inferred.
        r, _ = self._run_suite(
            tmp_path, monkeypatch, stdout="{}",
            fork_env={"ALCHEMY_KEY": "super-secret-value"},
        )
        assert r.credentialsExposed == ["ALCHEMY_KEY"]
        # …by name only — never the value.
        assert "super-secret-value" not in json.dumps(r.__dict__)


class TestForkSetupFailureIsNotATestFailure:
    """#3333 — a suite whose fork setup never reached a chain did not *fail*, it
    never ran. Counting those aborts as failures hands 5B/5C a baseline that
    understates the suite by an order of magnitude."""

    _FORK_ABORT = json.dumps({
        "stats": {"tests": 15, "passes": 0, "failures": 15, "pending": 0},
        "failures": [{
            "fullTitle": 'Manager - Clean "before all" hook for "Initial state"',
            "err": {"message": "getaddrinfo ENOTFOUND eth-mainnet.alchemyapi.io"},
        }],
    })

    def _suite(self, tmp_path, monkeypatch, stdout):
        (tmp_path / "hardhat.config.js").touch()
        monkeypatch.setattr("audit_core.untrusted.sandbox_backend", lambda: "bwrap")
        for name in FORK_ENV:
            monkeypatch.delenv(name, raising=False)
        with patch(f"{_ATP}.which", return_value=True), \
                patch(f"{_ATP}.run", return_value=_completed(stdout=stdout, rc=1)):
            return run_existing_test_suite(tmp_path, {})

    def test_fork_aborts_degrade_rather_than_read_as_failures(
        self, tmp_path, monkeypatch
    ):
        r = self._suite(tmp_path, monkeypatch, self._FORK_ABORT)
        assert r.status == "degraded"
        assert "UNKNOWN, not failing" in r.skippedReason
        # …and it says how to fix it, since no endpoint was available at all.
        assert "ALCHEMY_KEY" in r.skippedReason

    def test_a_real_assertion_failure_stays_a_failure(self, tmp_path, monkeypatch):
        # The guard must be narrow: if it swallowed ordinary failures it would
        # become a way to explain away real regressions.
        real = json.dumps({
            "stats": {"tests": 3, "passes": 2, "failures": 1, "pending": 0},
            "failures": [{
                "fullTitle": "Vault should not overflow",
                "err": {"message": "expected 100 to equal 99"},
            }],
        })
        r = self._suite(tmp_path, monkeypatch, real)
        assert r.status == "ok"
        assert r.failed == 1

    def test_connection_error_outside_setup_stays_a_failure(
        self, tmp_path, monkeypatch
    ):
        # A test that itself asserts on network behaviour can legitimately
        # produce a connection error; only an abort in the suite's own setup
        # hook means nothing executed.
        in_test = json.dumps({
            "stats": {"tests": 3, "passes": 2, "failures": 1, "pending": 0},
            "failures": [{
                "fullTitle": "Oracle handles ECONNREFUSED from the feed",
                "err": {"message": "ECONNREFUSED"},
            }],
        })
        r = self._suite(tmp_path, monkeypatch, in_test)
        assert r.status == "ok"


class TestRunExistingTestSuite:
    def test_skip_tools(self, tmp_path):
        (tmp_path / "foundry.toml").touch()
        r = run_existing_test_suite(tmp_path, {}, skip_tools=True)
        assert r.totalTests == 0
        assert r.framework == "foundry"

    def test_no_framework(self, tmp_path):
        r = run_existing_test_suite(tmp_path, {})
        assert r.framework == ""

    @patch("audit_core.phases.p5_dynamic_analysis.automated_test_prep.which")
    @patch("audit_core.phases.p5_dynamic_analysis.automated_test_prep.run")
    def test_forge(self, mock_run, mock_which, tmp_path):
        mock_which.return_value = True
        mock_run.return_value = _completed(stdout=FORGE_TEST_SAMPLE)
        (tmp_path / "foundry.toml").touch()
        r = run_existing_test_suite(tmp_path, {}, output_dir=tmp_path)
        assert r.framework == "foundry"
        assert r.totalTests == 4

    @patch("audit_core.phases.p5_dynamic_analysis.automated_test_prep.which")
    @patch("audit_core.phases.p5_dynamic_analysis.automated_test_prep.run")
    def test_compile_failure_is_distinct_from_clean(
        self, mock_run, mock_which, tmp_path
    ):
        # #1123: a build/compile failure exits non-zero and parses to zero tests.
        # That must surface as status="compile-failed" — NOT a clean 0-failed
        # baseline, which would be a false all-clear into 5B/5C. (soroban/cargo
        # path: a single run() call, no coverage subprocess.)
        (tmp_path / "Cargo.toml").write_text('[dependencies]\nsoroban-sdk = "20"\n')
        mock_which.return_value = True
        mock_run.return_value = _completed(
            stderr="error[E0433]: failed to resolve\n"
                   "error: could not compile `vault` due to previous error",
            rc=101,
        )
        r = run_existing_test_suite(tmp_path, {})
        assert r.totalTests == 0
        assert r.failed == 0                    # 0 failed …
        assert r.status == "compile-failed"     # … but NOT read as clean

    @patch("audit_core.phases.p5_dynamic_analysis.automated_test_prep.which")
    @patch("audit_core.phases.p5_dynamic_analysis.automated_test_prep.run")
    def test_zero_returncode_is_clean(self, mock_run, mock_which, tmp_path):
        # A zero exit with parsed results is a clean baseline (status "ok"),
        # not the compile-failed sentinel.
        (tmp_path / "Cargo.toml").write_text('[dependencies]\nsoroban-sdk = "20"\n')
        mock_which.return_value = True
        mock_run.return_value = _completed(
            stdout="test tests::t_ok ... ok\ntest result: ok. 1 passed; 0 failed",
            rc=0,
        )
        r = run_existing_test_suite(tmp_path, {})
        assert r.totalTests == 1
        assert r.status == "ok"


# ── coverage collection (5A.1 → 5B coverage-gap feed) ────────────────────

# `forge coverage --report summary` table — columns: File | Lines | Stmts |
# Branches | Funcs. Header/separator/Total rows never match the .sol parser.
FORGE_COVERAGE_SAMPLE = (
    "| File            | % Lines        | % Statements   | % Branches    | % Funcs       |\n"
    "|-----------------|----------------|----------------|---------------|---------------|\n"
    "| src/Vault.sol   | 80.00% (8/10)  | 75.00% (6/8)   | 50.00% (2/4)  | 100.00% (2/2) |\n"
    "| src/Unused.sol  | 0.00% (0/5)    | 0.00% (0/5)    | 0.00% (0/2)   | 0.00% (0/1)   |\n"
    "| Total           | 53.33% (8/15)  | 46.15% (6/13)  | 33.33% (2/6)  | 66.67% (2/3)  |\n"
)

# `hardhat coverage` (solidity-coverage) istanbul table.
HARDHAT_COVERAGE_SAMPLE = """\
--------------|----------|----------|----------|----------|----------------|
File          |  % Stmts | % Branch |  % Funcs |  % Lines |Uncovered Lines |
--------------|----------|----------|----------|----------|----------------|
 contracts/   |    75.00 |    50.00 |   100.00 |    80.00 |                |
  Vault.sol   |    75.00 |    50.00 |   100.00 |    80.00 |             42 |
  Unused.sol  |     0.00 |     0.00 |     0.00 |     0.00 |          1,2,3 |
--------------|----------|----------|----------|----------|----------------|
All files     |    46.15 |    33.33 |    66.67 |    53.33 |                |
--------------|----------|----------|----------|----------|----------------|
"""


class TestCoverageCollection:
    @patch("audit_core.phases.p5_dynamic_analysis.automated_test_prep.which")
    @patch("audit_core.phases.p5_dynamic_analysis.automated_test_prep.run")
    def test_collect_invokes_forge_coverage_when_available(
        self, mock_run, mock_which, tmp_path
    ):
        # #1122: coverage must actually be run and populated (was never invoked,
        # so results.coverage stayed {} and the 5B gap feed was always empty).
        mock_which.return_value = True
        mock_run.return_value = _completed(stdout=FORGE_COVERAGE_SAMPLE)
        cov = _collect_coverage(tmp_path, "foundry", output_dir=tmp_path)
        # assert the invocation/gating, not real forge
        assert mock_run.call_args.args[0][:2] == ["forge", "coverage"]
        assert cov["collected"] is True
        assert cov["tool"] == "forge coverage"
        # zero-coverage file surfaces for the 5B coverage-gap feed
        assert "src/Unused.sol" in cov["zeroCoverage"]
        # overall line pct is numeric so 5B's baseline reducer can consume it
        assert isinstance(cov["line"], float)

    @patch("audit_core.phases.p5_dynamic_analysis.automated_test_prep.run")
    @patch(
        "audit_core.phases.p5_dynamic_analysis.automated_test_prep.which",
        return_value=False,
    )
    def test_collect_degrades_when_tool_absent(
        self, mock_which, mock_run, tmp_path
    ):
        # Tool absent → flagged, empty (no numeric coverage), no subprocess,
        # no crash. (#1122)
        cov = _collect_coverage(tmp_path, "foundry", output_dir=tmp_path)
        assert cov["collected"] is False
        assert "line" not in cov
        mock_run.assert_not_called()

    @patch("audit_core.phases.p5_dynamic_analysis.automated_test_prep.which")
    @patch("audit_core.phases.p5_dynamic_analysis.automated_test_prep.run")
    def test_suite_run_attaches_coverage(self, mock_run, mock_which, tmp_path):
        # End-to-end: run_existing_test_suite runs the suite AND attaches the
        # coverage report onto results.coverage.
        mock_which.return_value = True

        def _dispatch(cmd, **kwargs):
            if cmd[:2] == ["forge", "coverage"]:
                return _completed(stdout=FORGE_COVERAGE_SAMPLE)
            return _completed(stdout=FORGE_TEST_SAMPLE)

        mock_run.side_effect = _dispatch
        (tmp_path / "foundry.toml").touch()
        r = run_existing_test_suite(tmp_path, {}, output_dir=tmp_path)
        assert r.totalTests == 4  # suite parsing unchanged
        assert r.coverage["collected"] is True
        assert "src/Unused.sol" in r.coverage["zeroCoverage"]

    def test_parse_hardhat_coverage_summary(self):
        summary = parse_hardhat_coverage(HARDHAT_COVERAGE_SAMPLE)
        assert summary["line"] == 53.33
        assert summary["function"] == 66.67
        assert "Unused.sol" in summary["zeroCoverage"]

    def test_parse_hardhat_coverage_empty(self):
        assert parse_hardhat_coverage("no coverage table here") == {}


# ── run_invariant_discovery ──────────────────────────────────────────────

class TestRunInvariantDiscovery:
    def test_skip_tools(self, tmp_path):
        r = run_invariant_discovery(tmp_path, {}, {}, skip_tools=True)
        assert r == []

    @patch("audit_core.phases.p5_dynamic_analysis.automated_test_prep.which")
    @patch("audit_core.phases.p5_dynamic_analysis.automated_test_prep.run")
    def test_invsol(self, mock_run, mock_which, tmp_path):
        (tmp_path / "src").mkdir()
        mock_which.side_effect = lambda n: n == "invsol"
        mock_run.return_value = _completed(stdout=INVSOL_SAMPLE)
        scope = {"target": {"srcDir": "src"}}
        r = run_invariant_discovery(tmp_path, {}, scope, output_dir=tmp_path)
        assert len(r) == 1
        assert r[0].source == "invsol"

    @patch("audit_core.phases.p5_dynamic_analysis.automated_test_prep.which")
    @patch("audit_core.phases.p5_dynamic_analysis.automated_test_prep.run")
    def test_postdeploy_engines_run_from_scope_chains(
        self, mock_run, mock_which, tmp_path
    ):
        # #1114: the deployed address + RPC live on scope.chains[] (addresses /
        # rpcUrl), NOT on TargetRepo. With a deployment present, trace2inv and
        # invcon-plus must both fire — the old target.address/rpcUrl gate never did.
        mock_which.side_effect = lambda n: n in {"trace2inv", "invcon-plus"}

        def _dispatch(cmd, **kwargs):
            if cmd[0] == "trace2inv":
                return _completed(stdout=TRACE2INV_SAMPLE)
            if cmd[0] == "invcon-plus":
                return _completed(stdout=INVCON_SAMPLE)
            return _completed(stdout="")

        mock_run.side_effect = _dispatch
        addr = "0xabc0000000000000000000000000000000000001"
        scope = {
            "chains": [
                {
                    "name": "mainnet",
                    "chainId": 1,
                    "addresses": {"Vault": addr},
                    "rpcUrl": "https://rpc.example",
                }
            ]
        }
        r = run_invariant_discovery(tmp_path, {}, scope, output_dir=tmp_path)
        assert {"trace2inv", "invcon-plus"} <= {i.source for i in r}
        cmds = [call.args[0] for call in mock_run.call_args_list]
        # trace2inv invoked with the scope.chains[] address + rpcUrl
        assert any(
            c[0] == "trace2inv" and addr in c and "https://rpc.example" in c
            for c in cmds
        )

    @patch("audit_core.phases.p5_dynamic_analysis.automated_test_prep.which")
    @patch("audit_core.phases.p5_dynamic_analysis.automated_test_prep.run")
    def test_postdeploy_skipped_when_source_only(
        self, mock_run, mock_which, tmp_path
    ):
        # Source-only scope (no chains → no deployment): post-deploy engines are
        # skipped cleanly — no crash on the old nonexistent-field access. (#1114)
        mock_which.side_effect = lambda n: n in {"trace2inv", "invcon-plus"}
        mock_run.return_value = _completed(stdout="")
        scope = {"target": {"srcDir": "src"}}
        r = run_invariant_discovery(tmp_path, {}, scope, output_dir=tmp_path)
        assert r == []
        called_tools = [call.args[0][0] for call in mock_run.call_args_list]
        assert "trace2inv" not in called_tools
        assert "invcon-plus" not in called_tools

    @patch("audit_core.phases.p5_dynamic_analysis.automated_test_prep.which")
    @patch("audit_core.phases.p5_dynamic_analysis.automated_test_prep.run")
    def test_invcon_runs_without_rpc(self, mock_run, mock_which, tmp_path):
        # invcon-plus needs only the deployed address; trace2inv needs a live RPC.
        # A chain with addresses but no rpcUrl runs invcon-plus, skips trace2inv.
        mock_which.side_effect = lambda n: n in {"trace2inv", "invcon-plus"}
        mock_run.return_value = _completed(stdout=INVCON_SAMPLE)
        scope = {"chains": [{"addresses": {"T": "0xdef"}}]}  # no rpcUrl
        r = run_invariant_discovery(tmp_path, {}, scope, output_dir=tmp_path)
        called_tools = [call.args[0][0] for call in mock_run.call_args_list]
        assert "invcon-plus" in called_tools
        assert "trace2inv" not in called_tools
        assert all(i.source == "invcon-plus" for i in r)


# ── orchestrator ─────────────────────────────────────────────────────────

class TestRunAutomatedTestPrep:
    def test_skip_tools(self, tmp_path):
        result = run_automated_test_prep(
            tmp_path, {}, {}, {}, output_dir=tmp_path, skip_tools=True,
        )
        assert result.existingSuiteResults.totalTests == 0
        assert result.discoveredInvariants == []
        assert result.differentialScaffolds == []

    def test_to_dict(self, tmp_path):
        result = run_automated_test_prep(
            tmp_path, {}, {}, {}, output_dir=tmp_path, skip_tools=True,
        )
        d = result.to_dict()
        assert "existingSuiteResults" in d
        assert "discoveredInvariants" in d
        assert "differentialScaffolds" in d

    def test_erc4626_scaffolds(self, tmp_path):
        fp = {"ercsDetected": ["ERC-4626"], "category": "Vault"}
        result = run_automated_test_prep(
            tmp_path, {}, fp, {}, output_dir=tmp_path, skip_tools=True,
        )
        assert len(result.differentialScaffolds) == 1


# ── Soroban: framework detection ─────────────────────────────────────────

class TestDetectFrameworkSoroban:
    def test_soroban_cargo_toml(self, tmp_path):
        (tmp_path / "Cargo.toml").write_text(
            '[dependencies]\nsoroban-sdk = "20"\n'
        )
        assert _detect_framework(tmp_path, {}) == "soroban"

    def test_generic_cargo_toml(self, tmp_path):
        (tmp_path / "Cargo.toml").write_text(
            '[dependencies]\nserde = "1"\n'
        )
        assert _detect_framework(tmp_path, {}) == "cargo"

    def test_soroban_overrides_foundry(self, tmp_path):
        # When only Cargo.toml with soroban-sdk is present (no foundry.toml), soroban wins
        (tmp_path / "Cargo.toml").write_text("[dependencies]\nsoroban-sdk = \"20\"\n")
        assert _detect_framework(tmp_path, {}) == "soroban"


# ── Soroban: cargo test output parser ─────────────────────────────────────

class TestParseCargoTestOutput:
    def test_empty(self):
        result = parse_cargo_test_output("")
        assert result.totalTests == 0

    def test_single_pass(self):
        raw = "test token::tests::test_transfer ... ok\ntest result: ok. 1 passed; 0 failed"
        result = parse_cargo_test_output(raw)
        assert result.passed == 1
        assert result.failed == 0
        assert result.framework == "soroban"

    def test_single_fail(self):
        raw = "test token::tests::test_overflow ... FAILED\ntest result: FAILED. 0 passed; 1 failed"
        result = parse_cargo_test_output(raw)
        assert result.failed == 1
        assert result.passed == 0
        assert "token::tests::test_overflow" in result.failedTests

    def test_ignored_counted_as_skipped(self):
        raw = "test token::tests::test_noop ... ignored\ntest result: ok. 0 passed; 0 failed; 1 ignored\n"
        result = parse_cargo_test_output(raw)
        assert result.skipped == 1
        assert result.passed == 0

    def test_mixed(self):
        raw = (
            "test a::test_one ... ok\n"
            "test a::test_two ... FAILED\n"
            "test a::test_skip ... ignored\n"
            "test result: FAILED. 1 passed; 1 failed; 1 ignored"
        )
        result = parse_cargo_test_output(raw)
        assert result.totalTests == 3
        assert result.passed == 1
        assert result.failed == 1
        assert result.skipped == 1

    def test_summary_only_fallback(self):
        raw = "test result: ok. 5 passed; 0 failed; 2 ignored"
        result = parse_cargo_test_output(raw)
        assert result.totalTests == 7
        assert result.passed == 5


# ── Soroban: run_existing_test_suite cargo dispatch ───────────────────────

class TestRunExistingTestSuiteSoroban:
    def _completed(self, stdout="", rc=0):
        m = type("CP", (), {})()
        m.stdout = stdout
        m.stderr = ""
        m.returncode = rc
        return m

    @patch("audit_core.phases.p5_dynamic_analysis.automated_test_prep.which")
    @patch("audit_core.phases.p5_dynamic_analysis.automated_test_prep.run")
    def test_cargo_dispatch_soroban(self, mock_run, mock_which, tmp_path):
        (tmp_path / "Cargo.toml").write_text("[dependencies]\nsoroban-sdk = \"20\"\n")
        cargo_out = (
            "test tests::test_ok ... ok\n"
            "test result: ok. 1 passed; 0 failed"
        )
        mock_which.return_value = "/usr/bin/cargo"
        mock_run.return_value = self._completed(stdout=cargo_out)
        result = run_existing_test_suite(tmp_path, {})
        assert result.framework == "soroban"
        assert result.totalTests == 1
        assert result.passed == 1

    def test_cargo_dispatch_no_cargo_binary(self, tmp_path):
        (tmp_path / "Cargo.toml").write_text("[dependencies]\nsoroban-sdk = \"20\"\n")
        with patch(
            "audit_core.phases.p5_dynamic_analysis.automated_test_prep.which",
            return_value=None,
        ):
            result = run_existing_test_suite(tmp_path, {})
        # Falls back gracefully — no tests, no crash
        assert result.totalTests == 0


# ── Soroban: invariant discovery (Kani) ──────────────────────────────────

class TestRunInvariantDiscoverySoroban:
    def _completed(self, stdout="", rc=0):
        m = type("CP", (), {})()
        m.stdout = stdout
        m.stderr = ""
        m.returncode = rc
        return m

    @patch("audit_core.phases.p5_dynamic_analysis.automated_test_prep.which")
    @patch("audit_core.phases.p5_dynamic_analysis.automated_test_prep.run")
    def test_kani_dispatch(self, mock_run, mock_which, tmp_path):
        (tmp_path / "Cargo.toml").write_text("[dependencies]\nsoroban-sdk = \"20\"\n")
        kani_json = json.dumps([
            {"property": "kani::invariant::transfer_preserves_supply", "status": "satisfied"},
            {"property": "kani::invariant::no_reentrancy", "status": "violated"},
        ])
        # framework comes from the Cargo.toml marker (scope empty) — not fp. (#1111)
        mock_which.return_value = "/usr/bin/kani"
        mock_run.return_value = self._completed(stdout=kani_json)
        invs = run_invariant_discovery(tmp_path, {}, {})
        assert len(invs) == 2
        sources = {i.source for i in invs}
        assert "kani" in sources
        # #1124: Kani emits lowercase "satisfied" → the proven property is high
        # confidence (the old `== "SATISFIED"` never matched).
        by_prop = {i.property: i for i in invs}
        assert by_prop["kani::invariant::transfer_preserves_supply"].confidence == "high"
        assert by_prop["kani::invariant::no_reentrancy"].confidence == "medium"

    def test_kani_not_available(self, tmp_path):
        (tmp_path / "Cargo.toml").write_text("[dependencies]\nsoroban-sdk = \"20\"\n")
        fp = {"framework": "soroban"}
        with patch(
            "audit_core.phases.p5_dynamic_analysis.automated_test_prep.which",
            return_value=None,
        ):
            invs = run_invariant_discovery(tmp_path, fp, {})
        assert invs == []

    @patch("audit_core.phases.p5_dynamic_analysis.automated_test_prep.which")
    @patch("audit_core.phases.p5_dynamic_analysis.automated_test_prep.run")
    def test_kani_non_array_json_ignored(self, mock_run, mock_which, tmp_path):
        (tmp_path / "Cargo.toml").write_text("[dependencies]\nsoroban-sdk = \"20\"\n")
        fp = {"framework": "soroban"}
        mock_which.return_value = "/usr/bin/kani"
        mock_run.return_value = self._completed(stdout='{"error": "build failed"}')
        invs = run_invariant_discovery(tmp_path, fp, {})
        assert invs == []


# ── Soroban: SEP-41 scaffold helpers ─────────────────────────────────────

class TestSep41Helpers:
    def test_is_sep41_true(self):
        assert _is_sep41({"ercsDetected": ["SEP-41"]}) is True

    def test_is_sep41_no_hyphen(self):
        assert _is_sep41({"ercsDetected": ["SEP41"]}) is True

    def test_is_sep41_false(self):
        assert _is_sep41({"ercsDetected": ["ERC-20"]}) is False

    def test_is_sep41_empty(self):
        assert _is_sep41({}) is False

    def test_is_sep41_none(self):
        assert _is_sep41({"ercsDetected": None}) is False


# ── Soroban: differential scaffold generation ────────────────────────────

class TestDifferentialScaffoldSoroban:
    # #1111: framework is resolved from scope.target (or the filesystem), not the
    # fingerprint — so these pass framework via `scope`, not `fp`.
    _SCOPE_SOROBAN = {"target": {"framework": "soroban"}}

    def test_sep41_scaffold_generated(self, tmp_path):
        fp = {"ercsDetected": ["SEP-41"]}
        scaffolds = run_differential_scaffold_generation(
            tmp_path, fp, {}, output_dir=tmp_path, scope=self._SCOPE_SOROBAN)
        assert len(scaffolds) == 1
        assert scaffolds[0].scaffoldPath.endswith(".rs")

    def test_sep41_scaffold_file_written(self, tmp_path):
        fp = {"ercsDetected": ["SEP-41"]}
        run_differential_scaffold_generation(
            tmp_path, fp, {}, output_dir=tmp_path, scope=self._SCOPE_SOROBAN)
        rs_files = list(tmp_path.rglob("*.rs"))
        assert len(rs_files) == 1
        content = rs_files[0].read_text()
        assert "transfer" in content or "total_supply" in content

    def test_soroban_no_sep41_no_scaffold(self, tmp_path):
        fp = {"ercsDetected": ["SEP-20"]}
        scaffolds = run_differential_scaffold_generation(
            tmp_path, fp, {}, output_dir=tmp_path, scope=self._SCOPE_SOROBAN)
        assert scaffolds == []

    def test_evm_path_unchanged(self, tmp_path):
        fp = {"ercsDetected": ["ERC-4626"], "category": "Vault"}
        scaffolds = run_differential_scaffold_generation(tmp_path, fp, {}, output_dir=tmp_path)
        assert len(scaffolds) == 1
        path = scaffolds[0].scaffoldPath
        assert path.endswith(".sol") or path.endswith(".t.sol") or path.endswith(".json")

    def test_orchestrator_sep41(self, tmp_path):
        fp = {"ercsDetected": ["SEP-41"]}
        result = run_automated_test_prep(
            tmp_path, self._SCOPE_SOROBAN, fp, {}, output_dir=tmp_path, skip_tools=True,
        )
        assert len(result.differentialScaffolds) == 1


# ── #1793 regressions ────────────────────────────────────────────────────


class TestCargoTestFlag1793:
    @patch("audit_core.phases.p5_dynamic_analysis.automated_test_prep.which")
    @patch("audit_core.phases.p5_dynamic_analysis.automated_test_prep.run")
    def test_cargo_cmd_has_no_bogus_test_output_flag(
        self, mock_run, mock_which, tmp_path
    ):
        # #1793 High: `--test-output immediate` is not a libtest flag; it aborted
        # the harness (exit 101, 0 test lines) and stamped every passing Soroban
        # suite "compile-failed". The command must no longer carry it, and a
        # passing suite must parse cleanly (status "ok", not "compile-failed").
        (tmp_path / "Cargo.toml").write_text('[dependencies]\nsoroban-sdk = "20"\n')
        mock_which.return_value = "/usr/bin/cargo"
        mock_run.return_value = _completed(
            stdout="test tests::t_ok ... ok\ntest result: ok. 1 passed; 0 failed",
            rc=0,
        )
        r = run_existing_test_suite(tmp_path, {})
        cmd = mock_run.call_args_list[0].args[0]
        assert cmd[:3] == ["cargo", "test", "--all"]
        assert "--test-output" not in cmd
        assert r.totalTests == 1
        assert r.passed == 1
        assert r.status == "ok"


class TestBoaScaffold1793:
    def test_generated_scaffold_is_valid_python(self):
        # #1793 High: the `{contract_lines}` placeholder sat at column 0 while the
        # rest of the template was indented 4 spaces, so textwrap.dedent stripped
        # nothing → `import os` stayed indented → IndentationError. The emitted
        # module must now compile.
        entries = [{"name": "Vault", "address": "0xaaa", "chainId": 1}]
        code = generate_boa_fork_scaffold(entries)
        compile(code, "<boa_scaffold>", "exec")  # no IndentationError
        # top-level statements land at column 0
        assert "\nimport os" in code
        assert "\nVault = boa.from_etherscan" in code

    def test_empty_entries_scaffold_compiles(self):
        # The `pass  # add addresses` fallback must also be emitted at column 0.
        code = generate_boa_fork_scaffold([])
        compile(code, "<boa_scaffold_empty>", "exec")

    def test_digit_leading_var_is_prefixed(self):
        # #1793 Medium: a list-shaped chains[].addresses names the var addr[:8]
        # (e.g. "0xABC123") — all-alphanumeric, so re.sub leaves it, and a
        # digit-leading identifier is a SyntaxError. It must be prefixed and the
        # whole module must compile.
        entries = [{"name": "0xABC123", "address": "0xABC123def", "chainId": 1}]
        code = generate_boa_fork_scaffold(entries)
        compile(code, "<boa_scaffold_digit>", "exec")
        assert "c_0xABC123 = boa.from_etherscan" in code
        assert "\n0xABC123 = boa.from_etherscan" not in code


class TestScopeBoaAddresses1793:
    def test_non_dict_chain_entry_is_skipped(self):
        # #1793 Medium: a bare-string chains[] entry raised AttributeError on
        # `.get`, aborting 5A. It must be skipped, dict entries still collected.
        scope = {
            "chains": [
                "not-a-dict",
                {"chainId": 1, "addresses": {"Vault": "0x1"}},
            ]
        }
        entries = _scope_boa_addresses(scope)
        assert entries == [{"name": "Vault", "address": "0x1", "chainId": 1}]

    def test_none_chains_does_not_crash(self):
        assert _scope_boa_addresses({"chains": None}) == []


class TestInvariantParsersScalarNull1793:
    # #1793 Low: `items = data if isinstance(data,list) else data.get(...)` sat
    # outside the JSON try/except; a tool emitting null/a scalar hit `.get` on a
    # non-dict → AttributeError, crashing 5A.2. Parsers must degrade to [].
    @pytest.mark.parametrize(
        "parser",
        [parse_trace2inv_output, parse_invcon_plus_output, parse_invsol_output],
    )
    @pytest.mark.parametrize(
        "raw",
        ["null", "5", '"a string"', "true", '{"invariants": null}', '{"invariants": "x"}'],
    )
    def test_scalar_null_malformed_degrade_to_empty(self, parser, raw):
        assert parser(raw) == []

    @patch("audit_core.phases.p5_dynamic_analysis.automated_test_prep.which")
    @patch("audit_core.phases.p5_dynamic_analysis.automated_test_prep.run")
    def test_kani_scalar_json_does_not_crash(self, mock_run, mock_which, tmp_path):
        # The kani path's `except (JSONDecodeError, TypeError)` does NOT cover the
        # AttributeError from `null.get("results")`; the shape guard must. (#1793)
        (tmp_path / "Cargo.toml").write_text('[dependencies]\nsoroban-sdk = "20"\n')
        mock_which.side_effect = lambda n: n == "kani"
        mock_run.return_value = _completed(stdout="null")
        assert run_invariant_discovery(tmp_path, {}, {}) == []


class TestDetectFrameworkNull1793:
    def test_null_framework_does_not_crash(self, tmp_path):
        # #1793 Low: `{"target": {"framework": null}}` → `.get("framework","")`
        # returns None → None.lower() crashed. Must fall through to heuristics.
        assert _detect_framework(tmp_path, {"target": {"framework": None}}) == ""

    def test_null_framework_falls_back_to_filesystem(self, tmp_path):
        (tmp_path / "foundry.toml").touch()
        scope = {"target": {"framework": None}}
        assert _detect_framework(tmp_path, scope) == "foundry"


# ── Phase 5 review: 5A test-prep regressions ─────────────────────────────


class TestNotRunIsNotClean2244:
    def test_skip_tools_is_not_run(self, tmp_path):
        # All three not-run paths returned the default status "ok" with zero
        # counts, empty coverage and no reason — indistinguishable from a
        # genuinely passing empty suite, which 5B then copied forward as an
        # established clean baseline. (#2244)
        (tmp_path / "foundry.toml").touch()
        res = run_existing_test_suite(tmp_path, {}, skip_tools=True)
        assert res.framework == "foundry"
        assert res.status == "not-run"
        assert "skip-tools" in res.skippedReason

    @patch("audit_core.phases.p5_dynamic_analysis.automated_test_prep.which")
    def test_framework_detected_but_binary_absent_is_not_run(self, mock_which, tmp_path):
        (tmp_path / "foundry.toml").touch()
        mock_which.return_value = False
        res = run_existing_test_suite(tmp_path, {})
        assert res.status == "not-run"
        assert "forge not found on PATH" in res.skippedReason

    def test_unsupported_framework_is_not_run(self, tmp_path):
        # scope_recon.detect_framework can emit truffle/brownie, which have no
        # runner here.
        res = run_existing_test_suite(tmp_path, {"target": {"framework": "truffle"}})
        assert res.status == "not-run"
        assert "truffle" in res.skippedReason

    def test_no_framework_is_not_run(self, tmp_path):
        res = run_existing_test_suite(tmp_path, {})
        assert res.status == "not-run"
        assert res.skippedReason

    def test_5b_carries_the_not_run_status_forward(self):
        from audit_core.phases.p5_dynamic_analysis.semi_automated_testing import (
            _finalise_agg,
        )

        agg = _finalise_agg({}, {"existingSuiteResults": {
            "passed": 0, "failed": 0, "status": "not-run",
            "skippedReason": "skipped (--skip-tools)",
        }})
        assert agg["existingSuiteStatus"] == "not-run"
        assert agg["existingSuiteSkippedReason"] == "skipped (--skip-tools)"

    def test_5b_leaves_a_real_run_unflagged(self):
        from audit_core.phases.p5_dynamic_analysis.semi_automated_testing import (
            _finalise_agg,
        )

        agg = _finalise_agg({}, {"existingSuiteResults": {
            "passed": 7, "failed": 0, "status": "ok"}})
        assert agg["existingSuiteStatus"] == "ok"
        assert "existingSuiteSkippedReason" not in agg


class TestCoverageUnmeasuredIsNotZero2245:
    @patch("audit_core.phases.p5_dynamic_analysis.automated_test_prep.which")
    @patch("audit_core.phases.p5_dynamic_analysis.automated_test_prep.run")
    def test_failed_forge_coverage_is_not_collected(self, mock_run, mock_which, tmp_path):
        # The Foundry branch set collected:True unconditionally and read the
        # numbers off records_to_test_coverage([]), which defaults every
        # percentage to 0.0 — a failed run was indistinguishable from a genuine
        # 0%, and 5B reported "the existing suite had 0% coverage". (#2245)
        mock_which.return_value = True
        mock_run.return_value = _completed(
            stderr="Error: failed to resolve file: source not found", rc=1)
        cov = _collect_coverage(tmp_path, "foundry")
        assert cov["collected"] is False
        assert "unmeasured" in cov["skippedReason"]
        assert "line" not in cov

    @patch("audit_core.phases.p5_dynamic_analysis.automated_test_prep.which")
    @patch("audit_core.phases.p5_dynamic_analysis.automated_test_prep.run")
    def test_real_table_is_still_collected(self, mock_run, mock_which, tmp_path):
        mock_which.return_value = True
        mock_run.return_value = _completed(stdout=(
            "| File          | % Lines       | % Statements  | % Branches   | % Funcs      |\n"
            "|---------------|---------------|---------------|--------------|--------------|\n"
            "| src/Vault.sol | 80.00% (8/10) | 75.00% (6/8)  | 50.00% (1/2) | 100.00% (2/2)|\n"
        ))
        cov = _collect_coverage(tmp_path, "foundry")
        assert cov["collected"] is True
        assert cov["line"] > 0


class TestHardhatCompilePreamble2282:
    def test_compile_preamble_does_not_zero_the_suite(self):
        # `npx hardhat test --reporter json` prefixes stdout with compile
        # output, which broke json.loads; the #1123 guard only fires on a
        # non-zero exit, so a fully passing suite read as 0 tests / status ok.
        # (#2282)
        raw = (
            "Compiled 3 Solidity files successfully (evm target: paris).\n"
            + json.dumps({
                "stats": {"tests": 7, "passes": 7, "failures": 0, "pending": 0},
                "failures": [],
            })
        )
        res = parse_hardhat_test_json(raw)
        assert res.totalTests == 7
        assert res.passed == 7

    def test_plain_json_still_parses(self):
        raw = json.dumps({"stats": {"tests": 2, "passes": 1, "failures": 1,
                                    "pending": 0}, "failures": []})
        res = parse_hardhat_test_json(raw)
        assert (res.totalTests, res.passed, res.failed) == (2, 1, 1)

    def test_unparseable_output_still_degrades(self):
        assert parse_hardhat_test_json("Compiled 3 files.\nError: boom").totalTests == 0


class TestApeCollectionErrors2283:
    def test_errors_are_counted_and_flagged(self):
        # pytest/ape reports collection and fixture failures under `error(s)`.
        # They were neither counted nor surfaced, and because totalTests > 0 the
        # #1123 non-zero-exit guard did not fire either: three quarters of the
        # suite never executed while test-prep.json claimed zero failures.
        # (#2283)
        res = parse_ape_test_json("=== 1 passed, 3 errors in 4.21s ===")
        assert res.passed == 1
        assert res.failed == 3
        assert res.totalTests == 4
        assert res.status == "errored"
        assert "never executed" in res.skippedReason

    def test_singular_error_is_counted(self):
        res = parse_ape_test_json("=== 2 passed, 1 error in 1.00s ===")
        assert res.failed == 1
        assert res.status == "errored"

    def test_clean_run_is_unchanged(self):
        res = parse_ape_test_json("=== 4 passed, 2 skipped in 1.00s ===")
        assert (res.passed, res.failed, res.skipped) == (4, 0, 2)
        assert res.status == "ok"
        assert res.skippedReason == ""


class TestTimeoutIsNotCompileFailure2327:
    @patch("audit_core.phases.p5_dynamic_analysis.automated_test_prep.which")
    @patch("audit_core.phases.p5_dynamic_analysis.automated_test_prep.run")
    def test_rc124_is_a_timeout(self, mock_run, mock_which, tmp_path):
        # runner.run converts a timeout into rc 124, and the only post-run check
        # was `rc != 0 and totalTests == 0` → "compile-failed", so a suite that
        # compiled fine and simply exceeded its budget was described as one that
        # does not compile. (#2327)
        (tmp_path / "foundry.toml").touch()
        mock_which.return_value = True
        mock_run.return_value = _completed(stdout="{partial", rc=124)
        res = run_existing_test_suite(tmp_path, {})
        assert res.status == "timeout"
        assert "exceeded its" in res.skippedReason

    @patch("audit_core.phases.p5_dynamic_analysis.automated_test_prep.which")
    @patch("audit_core.phases.p5_dynamic_analysis.automated_test_prep.run")
    def test_real_compile_failure_is_still_compile_failed(
            self, mock_run, mock_which, tmp_path):
        (tmp_path / "foundry.toml").touch()
        mock_which.return_value = True
        mock_run.return_value = _completed(stderr="Compiler run failed", rc=1)
        res = run_existing_test_suite(tmp_path, {})
        assert res.status == "compile-failed"
        assert res.skippedReason


class TestErc4626ScaffoldIsWireable2279:
    def test_scaffold_carries_a_setup_and_a_todo(self):
        # Left at address(0) with no setUp, the first high-level call in every
        # test reverts on the extcodesize check, so the differential lane
        # produced reverts instead of a rounding-direction check — with nothing
        # telling the reviewer to wire it. (#2279)
        code = generate_erc4626_scaffold("Vault")
        assert "function setUp() public" in code
        assert "TODO(auditor)" in code
        assert "wire vault/token addresses first" in code

    def test_supplied_addresses_are_still_used(self):
        code = generate_erc4626_scaffold("Vault", "0xAAA", "0xBBB")
        assert "IERC4626(0xAAA)" in code
        assert "IERC20(0xBBB)" in code


class TestBoaUsesForkMode2280:
    def test_scaffold_forks_rather_than_going_live(self):
        # `boa.set_network_env(url)` puts boa in LIVE-network mode, where a
        # state-changing property test attempts a real transaction instead of
        # simulating against forked state. (#2280)
        code = generate_boa_fork_scaffold(
            [{"name": "Vault", "address": "0xabc", "chainId": 1}])
        assert "boa.fork(FORK_URL)" in code
        assert "boa.set_network_env(FORK_URL)" not in code


class TestErc4626TargetsFromAttackSurface2281:
    def test_per_contract_targets_come_from_attack_surface(self):
        # The per-contract ERC list lives on attack-surface.json under
        # `attackSurface`, not on the fingerprint (#1119), so the per-contract
        # branch never fired and the scaffold was always named after
        # fingerprint["category"] or the literal "Vault". (#2281)
        fingerprint = {"ercsDetected": [], "category": "lending"}
        surface = {"attackSurface": [
            {"name": "YieldVault", "ercsDetected": ["ERC-4626"]},
            {"name": "Router", "ercsDetected": ["ERC-20"]},
        ]}
        assert _extract_erc4626_targets(fingerprint, surface) == ["YieldVault"]

    def test_legacy_fingerprint_shape_is_still_honoured(self):
        fingerprint = {"topRiskContracts": [
            {"name": "OldVault", "ercsDetected": ["ERC4626"]}]}
        assert _extract_erc4626_targets(fingerprint) == ["OldVault"]


# ── nested build roots ───────────────────────────────────────────────────

class TestNestedSuiteRoot:
    """#3801 — 5A.1 detected the framework with the nested-aware
    `find_project_root` (#3406) and then invoked the suite tool with
    ``cwd=repo`` regardless. On a per-chain monorepo (`repo/ether/` Hardhat,
    `repo/tron/`, nothing at the top) that is `npx hardhat test` run where no
    Hardhat config exists: HHE3, exit 1, zero tests parsed, and #1123's guard
    stamps the result "compile-failed". A 122-test suite that passes in 10s was
    recorded as a codebase that does not compile, and 5B's mutation lane was
    about to take that as its baseline."""

    _HHE3 = "Error HHE3: No Hardhat config file found.\n"
    #: What a healthy run of the target's own suite looks like: hardhat's
    #: compile preamble, then the mocha JSON body (#2282).
    _JSON = (
        "Compiled 21 Solidity files successfully (evm target: paris).\n"
        '{"stats": {"tests": 123, "passes": 122, "failures": 0, '
        '"pending": 1}, "failures": []}'
    )

    @staticmethod
    def _nested_hardhat(repo):
        ether = repo / "ether"
        (ether / "contracts").mkdir(parents=True)
        (ether / "hardhat.config.ts").write_text("export default {};\n")
        (ether / "contracts" / "A.sol").write_text("contract A {}\n")
        return ether

    def test_the_suite_runs_in_the_nested_root(self, tmp_path, monkeypatch):
        ether = self._nested_hardhat(tmp_path)
        monkeypatch.setattr("audit_core.untrusted.sandbox_backend", lambda: "bwrap")
        cwds: list[str] = []

        def fake(cmd, cwd, **kwargs):
            cwds.append(str(cwd))
            # Only a run rooted where the config is produces tests.
            if str(cwd) != str(ether):
                return _completed(stdout="", stderr=self._HHE3, rc=1)
            return _completed(stdout=self._JSON, rc=0)

        with patch(f"{_ATP}.which", return_value=True), \
                patch(f"{_ATP}.run", side_effect=fake):
            r = run_existing_test_suite(tmp_path, {})

        assert cwds and set(cwds) == {str(ether)}
        assert r.status != "compile-failed"
        assert (r.passed, r.skipped) == (122, 1)
        # The root driven is recorded, not left to be inferred.
        assert r.projectRoot == "ether"
        assert r.candidateRoots == ["ether"]

    def test_a_root_level_project_still_runs_at_the_repo_root(self, tmp_path,
                                                              monkeypatch):
        # The #3708 rule this reuses: a config at the repo root wins outright,
        # so no layout that resolved before resolves differently now.
        (tmp_path / "foundry.toml").touch()
        monkeypatch.setattr("audit_core.untrusted.sandbox_backend", lambda: "bwrap")
        cwds: list[str] = []

        def fake(cmd, cwd, **kwargs):
            cwds.append(str(cwd))
            return _completed(stdout="{}")

        with patch(f"{_ATP}.which", return_value=True), \
                patch(f"{_ATP}.run", side_effect=fake):
            r = run_existing_test_suite(tmp_path, {})

        assert set(cwds) == {str(tmp_path)}
        assert r.projectRoot == ""
        assert r.candidateRoots == ["."]

    def test_every_candidate_root_is_recorded_not_just_the_one_driven(
            self, tmp_path, monkeypatch):
        # Picking one silently is how the other half of a monorepo goes
        # unaudited; the reader has to be able to see what was left.
        self._nested_hardhat(tmp_path)
        second = tmp_path / "zksync"
        (second / "contracts").mkdir(parents=True)
        (second / "hardhat.config.ts").write_text("export default {};\n")
        (second / "contracts" / "B.sol").write_text("contract B {}\n")
        monkeypatch.setattr("audit_core.untrusted.sandbox_backend", lambda: "bwrap")

        with patch(f"{_ATP}.which", return_value=True), \
                patch(f"{_ATP}.run", return_value=_completed(stdout=self._JSON)):
            r = run_existing_test_suite(tmp_path, {})

        assert r.projectRoot == "ether"
        assert sorted(r.candidateRoots) == ["ether", "zksync"]

    def test_coverage_is_collected_from_the_same_root(self, tmp_path, monkeypatch):
        # A coverage run rooted at the repo fails the same way the suite run
        # did, and an empty coverage dict feeds 5B's gap aggregation.
        ether = self._nested_hardhat(tmp_path)
        monkeypatch.setattr("audit_core.untrusted.sandbox_backend", lambda: "bwrap")
        cov_cwds: list[str] = []

        def fake(cmd, cwd, **kwargs):
            if "coverage" in cmd:
                cov_cwds.append(str(cwd))
            return _completed(stdout=self._JSON)

        with patch(f"{_ATP}.which", return_value=True), \
                patch(f"{_ATP}.run", side_effect=fake):
            run_existing_test_suite(tmp_path, {})

        assert cov_cwds == [str(ether)]
