"""The weird-token differential harness. (#3301)

The end-to-end acceptance criteria need a real Foundry toolchain, so they are
marked and skipped when ``forge`` is absent; the generation, routing and parsing
halves are pure and always run.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from audit_core.phases.p5_dynamic_analysis.differential_harness import (
    BASELINE,
    MAX_SEED_SEQUENCES,
    TOKEN_MOCKS,
    Injection,
    differential_from_repo,
    find_injection,
    find_ledger,
    generate_suite,
    parse_divergences,
    parse_unattributed_failures,
    resolve_token_compat,
    run_differential,
    run_differential_harness,
    select_dimensions,
    select_seed_sequences,
    write_mocks,
)

UNSAFE = """\
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.13;

interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
}

contract UnsafeVault {
    mapping(address => uint256) public credited;

    function deposit(address assetId, uint256 amount) external {
        require(IERC20(assetId).transferFrom(msg.sender, address(this), amount), "xfer");
        credited[msg.sender] += amount;
    }
}
"""

SAFE = """\
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.13;

contract SafeVault {
    mapping(address => uint256) public credited;

    function _balanceOf(address token, address who) private view returns (uint256) {
        (bool ok, bytes memory data) = token.staticcall(
            abi.encodeWithSignature("balanceOf(address)", who));
        require(ok && data.length >= 32, "bal");
        return abi.decode(data, (uint256));
    }

    function deposit(address assetId, uint256 amount) external {
        uint256 before = _balanceOf(assetId, address(this));
        (bool ok, bytes memory data) = assetId.call(abi.encodeWithSignature(
            "transferFrom(address,address,uint256)", msg.sender, address(this), amount));
        require(ok && (data.length == 0 || abi.decode(data, (bool))), "xfer");
        credited[msg.sender] += _balanceOf(assetId, address(this)) - before;
    }
}
"""

HARDWIRED = """\
pragma solidity ^0.8.13;
contract Fixed {
    function poke(uint256 n) external { total += n; }
}
"""


class TestMockSet:
    def test_the_three_missing_dimensions_now_exist(self) -> None:
        """The set had no no-return/USDT, blocklist or pausable mock — and the
        first is the dimension the ground truth names most often."""
        assert {"no-return", "blocklist", "pausable"} <= set(TOKEN_MOCKS)

    def test_a_compliant_baseline_exists(self) -> None:
        """The oracle is comparison, so the baseline is not optional."""
        assert BASELINE in TOKEN_MOCKS

    def test_no_mock_imports_forge_std(self) -> None:
        """These land in the target's own test tree; a pre-0.8.13 target cannot
        compile forge-std, and a mock that breaks `forge build` for the whole
        repository is worse than no mock."""
        for mock in TOKEN_MOCKS.values():
            assert "forge-std" not in mock.source, mock.dimension

    def test_no_return_mock_really_returns_nothing(self) -> None:
        src = TOKEN_MOCKS["no-return"].source
        assert "function transfer(address to, uint256 amount) public {" in src
        assert "returns (bool)" not in src

    def test_mocks_land_in_the_foundry_test_tree(self, tmp_path: Path) -> None:
        """Not audit-output/: a mock the compiler never sees proves nothing."""
        written = write_mocks(tmp_path, ["no-return"])
        assert all(p.startswith("test/audit-core/mocks/") for p in written)
        assert (tmp_path / "test/audit-core/mocks/NoReturnToken.sol").is_file()
        assert (tmp_path / "test/audit-core/mocks/StandardToken.sol").is_file()


class TestOracleSoundness:
    def test_dimensions_without_a_generic_oracle_are_not_auto_driven(self) -> None:
        """A blocklist/pausable token reverting, or a rebasing balance moving, is
        the token behaving as designed. Asserting parity on it would fire on
        correct code — worse than no relation at all."""
        for dim in ("blocklist", "pausable", "rebasing"):
            assert TOKEN_MOCKS[dim].oracle == "state-consistency"
            assert TOKEN_MOCKS[dim].auto_driven is False

    def test_no_return_uses_revert_parity(self) -> None:
        assert TOKEN_MOCKS["no-return"].oracle == "revert-parity"

    def test_fee_on_transfer_uses_credited_vs_arrived(self) -> None:
        """Raw balance parity would fire on every correct contract, because the
        fee token genuinely delivers less."""
        assert TOKEN_MOCKS["fee-on-transfer"].oracle == "ledger-vs-delta"

    def test_fee_dimension_is_dropped_without_a_ledger(self, tmp_path: Path) -> None:
        no_ledger = UNSAFE.replace("mapping(address => uint256) public credited;", "")
        no_ledger = no_ledger.replace("credited[msg.sender] += amount;", "")
        result = run_differential_harness(
            tmp_path, target_contract="UnsafeVault", import_path="src/U.sol",
            source_text=no_ledger, execute=False,
        )
        assert "fee-on-transfer" not in result["drivenDimensions"]
        reasons = {m["dimension"]: m["reason"] for m in result["mockOnlyDimensions"]}
        assert "ledger" in reasons["fee-on-transfer"]


class TestRouting:
    def test_no_matrix_runs_everything_and_says_it_is_a_fallback(self) -> None:
        dims, reason = select_dimensions(None)
        assert set(dims) == set(TOKEN_MOCKS) - {BASELINE}
        assert "fallback" in reason

    def test_a_vacuous_matrix_is_not_read_as_clean(self) -> None:
        """`examined: False` means nothing was looked at (#3302) — it must not
        route to 'no dimension applies'."""
        dims, reason = select_dimensions({"summary": {"examined": False}})
        assert dims
        assert "examined nothing" in reason

    def test_an_all_safe_matrix_indicates_no_run(self) -> None:
        dims, reason = select_dimensions({"summary": {
            "examined": True,
            "unsafeCounts": dict.fromkeys(("noReturnTransfer", "feeOnTransfer", "rebasing", "blocklist", "pausable", "zeroDecimals"), 0),
            "unknownCounts": dict.fromkeys(("noReturnTransfer", "feeOnTransfer", "rebasing", "blocklist", "pausable", "zeroDecimals"), 0),
        }})
        assert dims == []
        assert "no differential run is indicated" in reason

    def test_an_unsafe_dimension_is_selected(self) -> None:
        dims, reason = select_dimensions({"summary": {
            "examined": True,
            "unsafeCounts": {"noReturnTransfer": 3},
            "unknownCounts": {},
        }})
        assert dims == ["no-return"]
        assert "noReturnTransfer" in reason

    def test_an_undetermined_dimension_is_selected_too(self) -> None:
        """`unknown` is 'we could not decide', which is a reason to run the
        dynamic check, not a reason to skip it."""
        dims, _ = select_dimensions({"summary": {
            "examined": True, "unsafeCounts": {},
            "unknownCounts": {"noReturnTransfer": 2},
        }})
        assert dims == ["no-return"]


# The two artifacts that carry the same matrix. `token-compatibility.json` IS
# the payload; `composability.json` nests it one level down, and the harness
# used to read only the second — so a run of the dedicated tool routed nothing.
# (#3391)
_MATRIX = {
    "tokenCompatibilityMatrix": [{"function": "deposit"}],
    "summary": {
        "examined": True,
        "unsafeCounts": {"noReturnTransfer": 1},
        "unknownCounts": {},
    },
}
_TOKEN_COMPAT_JSON = _MATRIX
_COMPOSABILITY_JSON = {"tokenCompatibilityMatrix": _MATRIX, "summary": {}}


class TestMatrixSource:
    """Which p1 artifact answered, and that either one can. (#3391)"""

    def test_the_dedicated_artifact_routes(self) -> None:
        matrix, source = resolve_token_compat(_TOKEN_COMPAT_JSON, None)
        assert source == "p1_fingerprinting/token-compatibility.json"
        assert select_dimensions(matrix)[0] == ["no-return"]

    def test_the_aggregate_still_routes(self) -> None:
        matrix, source = resolve_token_compat(None, _COMPOSABILITY_JSON)
        assert source == "p1_fingerprinting/composability.json"
        assert select_dimensions(matrix)[0] == ["no-return"]

    def test_the_dedicated_artifact_wins_when_both_are_present(self) -> None:
        _matrix, source = resolve_token_compat(
            _TOKEN_COMPAT_JSON, _COMPOSABILITY_JSON,
        )
        assert source == "p1_fingerprinting/token-compatibility.json"

    def test_an_aggregate_handed_in_under_the_wrong_keyword_is_unwrapped(
        self,
    ) -> None:
        """The discriminator is the nested value's TYPE: a list is the row list
        of the dedicated artifact, a dict is the aggregate's sub-scan."""
        matrix, source = resolve_token_compat(_COMPOSABILITY_JSON, None)
        assert source == "p1_fingerprinting/composability.json"
        assert select_dimensions(matrix)[0] == ["no-return"]

    def test_neither_artifact_reports_no_source(self) -> None:
        assert resolve_token_compat(None, None) == (None, "")
        assert resolve_token_compat({}, {}) == (None, "")

    def test_a_malformed_artifact_degrades_to_the_fallback(self) -> None:
        assert resolve_token_compat("nope", ["nope"]) == (None, "")

    def test_the_artifact_records_which_matrix_routed(self, tmp_path: Path) -> None:
        result = run_differential_harness(
            tmp_path, target_contract="UnsafeVault", import_path="src/U.sol",
            source_text=UNSAFE, token_compat=_TOKEN_COMPAT_JSON, execute=False,
        )
        assert result["matrixSource"] == "p1_fingerprinting/token-compatibility.json"
        assert result["summary"]["routedByMatrix"] is True
        assert result["dimensions"] == ["no-return"]

    def test_an_absent_matrix_is_not_reported_as_a_routing_decision(
        self, tmp_path: Path,
    ) -> None:
        """A blind full-mock run and "the matrix said run everything" produced
        the same dimension list; only `routedByMatrix` tells them apart."""
        result = run_differential_harness(
            tmp_path, target_contract="UnsafeVault", import_path="src/U.sol",
            source_text=UNSAFE, execute=False,
        )
        assert result["matrixSource"] == ""
        assert result["summary"]["routedByMatrix"] is False
        assert "fallback" in result["routing"]

    def test_a_target_with_no_weird_token_surface_instantiates_none(
        self, tmp_path: Path,
    ) -> None:
        """The #3391 acceptance: an all-safe matrix means no mock is written and
        the artifact says why."""
        checks = ("noReturnTransfer", "feeOnTransfer", "rebasing", "blocklist",
                  "pausable", "zeroDecimals")
        all_safe = {"summary": {
            "examined": True,
            "unsafeCounts": dict.fromkeys(checks, 0),
            "unknownCounts": dict.fromkeys(checks, 0),
        }}
        result = run_differential_harness(
            tmp_path, target_contract="UnsafeVault", import_path="src/U.sol",
            source_text=UNSAFE, token_compat=all_safe, execute=False,
        )
        assert result["dimensions"] == []
        assert result["mocks"] == []
        assert not (tmp_path / "test/audit-core/mocks").exists()
        assert "no differential run is indicated" in result["skippedReason"]
        assert result["summary"]["routedByMatrix"] is True


class TestInjection:
    def test_finds_a_caller_supplied_asset_parameter(self) -> None:
        inj = find_injection(UNSAFE)
        assert inj is not None
        assert inj.kind == "param"
        assert inj.function == "deposit"
        assert inj.signature == "deposit(address,uint256)"
        assert inj.param_index == 0

    def test_finds_a_constructor_token(self) -> None:
        src = """
        contract V {
          constructor(address underlying, uint256 cap) {}
          function poke() external {}
        }
        """
        inj = find_injection(src)
        assert inj is not None and inj.kind == "constructor" and inj.ctor_index == 0

    def test_a_hardwired_token_has_no_injection_point(self) -> None:
        assert find_injection(HARDWIRED) is None

    def test_hardwired_target_is_reported_not_silently_passed(self, tmp_path: Path) -> None:
        result = run_differential_harness(
            tmp_path, target_contract="Fixed", import_path="src/F.sol",
            source_text=HARDWIRED, execute=False,
        )
        assert result["generated"] is False
        # The reason states what was CHECKED, not a fact about the target: the
        # old wording asserted "no external function takes an asset/token
        # address" about a contract with two of them in one signature. (#3527)
        assert "could not determine" in result["skippedReason"]
        assert "UNDECIDED" in result["skippedReason"]
        assert result["summary"]["verdict"].startswith("not run")

    def test_finds_the_public_ledger(self) -> None:
        assert find_ledger(UNSAFE) == "credited"

    def test_a_nested_ledger_is_not_offered(self) -> None:
        """A `holder => asset => amount` getter takes two arguments; generating a
        one-argument call against it would not compile."""
        src = "contract V { mapping(address => mapping(address => uint256)) public bal; }"
        assert find_ledger(src) == ""


class TestSuiteGeneration:
    def _suite(self, dims: list[str], ledger: str = "credited") -> str:
        return generate_suite(
            target_contract="UnsafeVault", import_path="src/Unsafe.sol",
            injection=find_injection(UNSAFE) or Injection(kind="param"),
            dimensions=dims, source_text=UNSAFE, ledger=ledger,
        )

    def test_emits_one_test_per_dimension(self) -> None:
        suite = self._suite(["no-return", "weird-decimals"])
        assert "testDifferential_no_return" in suite
        assert "testDifferential_weird_decimals" in suite

    def test_every_driven_dimension_asserts_revert_parity(self) -> None:
        suite = self._suite(["no-return"])
        assert "revert-parity in deposit" in suite

    def test_fee_dimension_asserts_credited_vs_arrived_not_balance_parity(self) -> None:
        suite = self._suite(["fee-on-transfer"])
        assert "credited-vs-arrived" in suite
        assert "tb.credited(actor)" in suite
        assert "balance-parity" not in suite

    def test_suite_imports_the_target_globally_too(self) -> None:
        """A struct/enum parameter type must be in scope for the synthesised
        arguments to resolve."""
        suite = self._suite(["no-return"])
        assert 'import {UnsafeVault} from "src/Unsafe.sol";' in suite
        assert 'import "src/Unsafe.sol";' in suite


SEED = {
    "id": "S-01", "title": "Router double-payout via fulfill",
    "sourceArtifact": "attack-trees.json",
    "steps": [
        {"function": "deposit", "fromStep": "router calls deposit",
         "signature": "deposit(address,uint256)"},
        {"function": "deposit", "fromStep": "user calls deposit again",
         "signature": "deposit(address,uint256)"},
    ],
}
SEED_NO_ABI = {
    "id": "S-02", "title": "Timelock bypass",
    "steps": [{"function": "deposit", "fromStep": "call deposit"}],
}


class TestSeedConsumption:
    """The whole point of a differential is IDENTICAL sequences against
    different tokens, so the sequences p2 enumerated belong here. (#3320)"""

    def _suite(self, seeds: list[dict] | None) -> str:
        return generate_suite(
            target_contract="UnsafeVault", import_path="src/Unsafe.sol",
            injection=find_injection(UNSAFE) or Injection(kind="param"),
            dimensions=["no-return"], source_text=UNSAFE, ledger="credited",
            seeds=seeds,
        )

    def test_a_seeded_run_is_distinguishable_from_an_unseeded_one(self) -> None:
        """The acceptance criterion: not folded into the same numbers."""
        unseeded = self._suite(None)
        seeded = self._suite([SEED])
        assert "function testDifferentialSeeded_" not in unseeded
        assert "function testDifferentialSeeded_no_return_S_01" in seeded
        # The plain single-call test survives alongside it.
        assert "testDifferential_no_return(" in seeded

    def test_the_same_sequence_runs_against_both_tokens(self) -> None:
        suite = self._suite([SEED])
        assert suite.count(
            'abi.encodeWithSignature("deposit(address,uint256)", address(a), amount)'
        ) >= 3
        assert "okSeedA0" in suite and "okSeedB0" in suite

    def test_every_prelude_step_carries_revert_parity(self) -> None:
        """The two runs differ in nothing but the token, so a step that
        succeeds against the compliant token and reverts against the weird one
        is attributable to the token."""
        suite = self._suite([SEED])
        assert suite.count("AUDITCORE-DIVERGENCE no-return revert-parity") == 4

    def test_a_step_with_no_abi_signature_is_reported_not_guessed(self) -> None:
        """A low-level call to a fabricated selector fails silently and looks
        exactly like a step that ran."""
        usable, skipped = select_seed_sequences([SEED_NO_ABI])
        assert usable == []
        assert skipped[0]["id"] == "S-02"
        assert "no usable ABI signature" in skipped[0]["reason"]
        assert "function testDifferentialSeeded_" not in self._suite([SEED_NO_ABI])

    def test_a_malformed_signature_is_refused_not_spliced_in(self) -> None:
        """scenario-seeds.json is on disk and hand-editable, and a malformed
        signature would go straight into the generated Solidity."""
        for bad in ("deposit(", "deposit address,uint256)", "(uint256)", ""):
            seed = {"id": "S-99", "steps": [
                {"function": "deposit", "signature": bad},
            ]}
            assert select_seed_sequences([seed])[0] == [], bad

    def test_the_sequence_budget_is_recorded_not_silent(self) -> None:
        many = [
            {"id": f"S-{i:02d}", "steps": [
                {"function": "deposit", "signature": "deposit(address,uint256)"},
            ] * (10 - i)}
            for i in range(6)
        ]
        usable, skipped = select_seed_sequences(many)
        assert len(usable) == MAX_SEED_SEQUENCES
        # Longest first: the deepest state is worth the build time.
        assert [s["id"] for s in usable] == ["S-00", "S-01", "S-02"]
        assert {s["id"] for s in skipped} == {"S-03", "S-04", "S-05"}
        assert all("budget" in s["reason"] for s in skipped)

    def test_an_unseeded_run_says_so_rather_than_staying_silent(
        self, tmp_path: Path,
    ) -> None:
        result = run_differential_harness(
            tmp_path, target_contract="UnsafeVault", import_path="src/U.sol",
            source_text=UNSAFE, execute=False,
        )
        assert result["seedSequences"] == []
        assert "unseeded" in result["seeding"]
        assert result["summary"]["seedSequenceCount"] == 0

    def test_a_seeded_run_records_which_sequences_it_replayed(
        self, tmp_path: Path,
    ) -> None:
        result = run_differential_harness(
            tmp_path, target_contract="UnsafeVault", import_path="src/U.sol",
            source_text=UNSAFE, seeds={"seeds": [SEED, SEED_NO_ABI]},
            execute=False,
        )
        assert result["seedSequences"] == ["S-01"]
        assert [s["id"] for s in result["seedsSkipped"]] == ["S-02"]
        assert "replayed 1 p2 scenario sequence(s)" in result["seeding"]

    def test_a_malformed_seeds_artifact_is_a_no_op(self, tmp_path: Path) -> None:
        for bad in ({}, {"seeds": "nope"}, {"seeds": [None, 7]}):
            result = run_differential_harness(
                tmp_path, target_contract="UnsafeVault", import_path="src/U.sol",
                source_text=UNSAFE, seeds=bad, execute=False,
            )
            assert result["seedSequences"] == []


class TestDivergenceParsing:
    def test_parses_the_tagged_assertion(self) -> None:
        out = (
            "[FAIL: assertion failed: AUDITCORE-DIVERGENCE no-return "
            "revert-parity in deposit] testDifferential_no_return()"
        )
        assert parse_divergences(out) == [{
            "dimension": "no-return", "parity": "revert-parity",
            "function": "deposit",
            "note": "the same call to deposit() behaved differently against a "
                    "no-return token than against the compliant baseline "
                    "(revert-parity)",
        }]

    def test_repeated_output_is_deduped(self) -> None:
        line = "AUDITCORE-DIVERGENCE no-return revert-parity in deposit"
        assert len(parse_divergences(f"{line}\n{line}\n{line}")) == 1

    def test_clean_output_yields_nothing(self) -> None:
        assert parse_divergences("Suite result: ok. 3 passed; 0 failed") == []


_FORGE_ALL_FAILED = """\
Ran 3 tests for auditcore-p5/audit-core/Differential.t.sol:DifferentialTest
[FAIL: ZeroAddress(); counterexample: calldata=0x542dc31a args=[9879 [9.8e3]]] \
testDifferentialSeeded_fee_on_transfer_S_1(uint256) (runs: 0)
[FAIL: ZeroAddress(); counterexample: calldata=0x24144db4 args=[1218 [1.2e3]]] \
testDifferentialSeeded_no_return_S_1(uint256) (runs: 0)
[FAIL: ZeroAddress()] testDifferentialSeeded_weird_decimals_S_1(uint256) (runs: 0)
Suite result: FAILED. 0 passed; 3 failed; 0 skipped
"""
_FORGE_REAL_DIVERGENCE = """\
Ran 1 test for auditcore-p5/audit-core/Differential.t.sol:DifferentialTest
[FAIL: AUDITCORE-DIVERGENCE no-return revert-parity in deposit: true != false] \
testDifferential_no_return(uint256) (runs: 1)
Suite result: FAILED. 0 passed; 1 failed; 0 skipped
"""


class TestUnattributedFailures:
    """A test that aborted in its own setup decided nothing. (#3690)

    The generated constructor arguments are type-correct placeholders and
    nothing checks the constructor accepts them, so a target that rejects
    ``address(0)`` reverts both deployments and no comparison ever happens.
    Foundry calls that ``[FAIL: ZeroAddress()]``, which carries no divergence
    tag, and "forge ran and no tag appeared" was reported as ``no divergence``.
    """

    def test_a_setup_revert_is_not_a_divergence(self) -> None:
        assert parse_divergences(_FORGE_ALL_FAILED) == []
        failures = parse_unattributed_failures(_FORGE_ALL_FAILED)
        assert len(failures) == 3
        assert failures[0]["reason"] == "ZeroAddress()"
        assert "UNDECIDED" in failures[0]["note"]

    def test_a_real_divergence_is_never_counted_as_unattributed(self) -> None:
        """Both come out of forge as `[FAIL: ...]`; only the tag separates
        them, and mistaking one for the other loses a finding."""
        assert parse_unattributed_failures(_FORGE_REAL_DIVERGENCE) == []
        assert len(parse_divergences(_FORGE_REAL_DIVERGENCE)) == 1

    def test_the_same_failure_reported_twice_counts_once(self) -> None:
        """forge prints the failing tests again in its summary block."""
        doubled = _FORGE_ALL_FAILED + _FORGE_ALL_FAILED
        assert len(parse_unattributed_failures(doubled)) == 3

    def test_an_all_failed_campaign_is_undecided_not_clean(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        from audit_core.phases.p5_dynamic_analysis import differential_harness as dh

        monkeypatch.setattr(
            dh, "run_forge_suite",
            lambda *a, **k: {
                "tool": "forge test (differential)", "ran": True, "ok": True,
                "skippedReason": "", "output": _FORGE_ALL_FAILED,
                "divergences": [],
            },
        )
        campaign = dh.run_differential(tmp_path)
        assert campaign["ok"] is False
        assert len(campaign["unattributedFailures"]) == 3
        assert "UNDECIDED" in campaign["skippedReason"]

    def test_the_verdict_says_not_decided(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        from audit_core.phases.p5_dynamic_analysis import differential_harness as dh

        monkeypatch.setattr(
            dh, "run_forge_suite",
            lambda *a, **k: {
                "tool": "forge test (differential)", "ran": True, "ok": True,
                "skippedReason": "", "output": _FORGE_ALL_FAILED,
                "divergences": [],
            },
        )
        result = dh.run_differential_harness(
            tmp_path, target_contract="UnsafeVault", import_path="src/Unsafe.sol",
            source_text=UNSAFE, execute=True,
        )
        assert result["summary"]["verdict"].startswith("not decided")
        assert result["summary"]["unattributedFailureCount"] == 3
        assert result["summary"]["divergenceCount"] == 0


class TestHonestDegradation:
    def test_absent_suite_is_not_run_not_clean(self, tmp_path: Path) -> None:
        result = run_differential(tmp_path)
        assert result["ran"] is False
        assert result["ok"] is False
        assert result["skippedReason"]

    def test_skip_tools_is_reported(self, tmp_path: Path) -> None:
        assert "skip-tools" in run_differential(tmp_path, skip_tools=True)["skippedReason"]

    def test_a_campaign_that_never_ran_never_reports_no_divergence(
        self, tmp_path: Path,
    ) -> None:
        result = run_differential_harness(
            tmp_path, target_contract="Fixed", import_path="src/F.sol",
            source_text=HARDWIRED, execute=True,
        )
        assert result["summary"]["verdict"] == "not run: result unknown, NOT clean"
        assert result["summary"]["divergenceCount"] == 0


CTOR_ONLY = """\
// SPDX-License-Identifier: MIT
pragma solidity 0.8.27;

contract CtorVault {
    mapping(address => uint256) public credited;
    address public underlying;

    constructor(address vault_, address underlying_) {
        if (vault_ == address(0)) revert();
        underlying = underlying_;
    }

    function poke() external { credited[msg.sender] += 1; }
}
"""
CTOR_SEED = {
    "id": "S-11", "title": "poke once", "sourceArtifact": "attack-trees.json",
    "steps": [{"function": "poke", "fromStep": "call poke",
               "signature": "poke()"}],
}


class TestConstructorInjectionEmitsCompilableSolidity:
    """A constructor injection resolves no function to drive. (#3689)

    ``find_injection`` returns that ``Injection`` with ``function`` and
    ``signature`` empty, and the emitter interpolated both anyway, shipping
    ``abi.encodeWithSignature("", )`` — ``Error (6933): Expected primary
    expression`` — into the target's own Foundry test tree under
    ``generated: true``, which failed ``forge build`` for the entire repo.
    """

    def _suite(self, seeds: list[dict] | None) -> str:
        inj = find_injection(CTOR_ONLY)
        assert inj is not None and inj.kind == "constructor"
        return generate_suite(
            target_contract="CtorVault", import_path="src/CtorVault.sol",
            injection=inj, dimensions=["no-return"], source_text=CTOR_ONLY,
            seeds=seeds,
        )

    def test_never_emits_an_empty_signature_or_a_dangling_comma(self) -> None:
        suite = self._suite([CTOR_SEED])
        assert 'abi.encodeWithSignature("", )' not in suite
        assert 'abi.encodeWithSignature("")' not in suite
        assert '", )' not in suite

    def test_a_zero_argument_seed_step_encodes_without_a_comma(self) -> None:
        assert 'abi.encodeWithSignature("poke()")' in self._suite([CTOR_SEED])

    def test_no_assertion_trails_off_with_an_empty_function_name(self) -> None:
        suite = self._suite([CTOR_SEED])
        assert 'revert-parity in "' not in suite
        assert "revert-parity in poke" in suite

    def test_the_seed_sequence_carries_the_differential(self) -> None:
        """The token varies at construction, so the prelude IS the comparison."""
        suite = self._suite([CTOR_SEED])
        assert "testDifferentialSeeded_no_return_S_11" in suite
        # and no undriven single-call test, which would assert nothing at all
        assert "testDifferential_no_return(" not in suite

    def test_unseeded_constructor_injection_generates_nothing_and_says_why(
        self, tmp_path: Path,
    ) -> None:
        result = run_differential_harness(
            tmp_path, target_contract="CtorVault",
            import_path="src/CtorVault.sol", source_text=CTOR_ONLY,
            execute=False,
        )
        assert result["generated"] is False
        assert not (tmp_path / "test" / "audit-core" / "Differential.t.sol").exists()
        assert "CONSTRUCTION" in result["skippedReason"]
        assert "UNDECIDED" in result["skippedReason"]
        assert result["summary"]["verdict"] == "not run: result unknown, NOT clean"

    def test_a_constructor_run_says_the_call_oracles_are_not_asserted(
        self, tmp_path: Path,
    ) -> None:
        result = run_differential_harness(
            tmp_path, target_contract="CtorVault",
            import_path="src/CtorVault.sol", source_text=CTOR_ONLY,
            seeds={"seeds": [CTOR_SEED]}, execute=False,
        )
        assert result["generated"] is True
        assert "CONSTRUCTION" in result["injectedCall"]
        assert "NOT asserted" in result["injectedCall"]

    def test_a_parameter_injection_still_drives_its_call(
        self, tmp_path: Path,
    ) -> None:
        """The fix must not disarm the ordinary path it does not apply to."""
        result = run_differential_harness(
            tmp_path, target_contract="UnsafeVault",
            import_path="src/Unsafe.sol", source_text=UNSAFE, execute=False,
        )
        assert result["generated"] is True
        assert result["injectedCall"].startswith("deposit(address,uint256)")
        suite = (tmp_path / "test" / "audit-core" / "Differential.t.sol").read_text()
        assert 'abi.encodeWithSignature("deposit(address,uint256)", ' in suite
        assert "testDifferential_no_return(" in suite


# ── end-to-end, needs Foundry ───────────────────────────────────────────


def _foundry_project(tmp_path: Path, name: str, source: str) -> Path:
    repo = tmp_path / "proj"
    (repo / "src").mkdir(parents=True, exist_ok=True)
    (repo / f"src/{name}.sol").write_text(source)
    (repo / "foundry.toml").write_text(
        '[profile.default]\nsrc = "src"\nout = "out"\nlibs = ["lib"]\n'
        'test = "test"\n'
    )
    std = Path.home() / ".foundry" / "forge-std-cache"
    lib = repo / "lib" / "forge-std"
    lib.parent.mkdir(parents=True, exist_ok=True)
    if std.is_dir():
        shutil.copytree(std, lib)
    else:
        subprocess.run(
            ["forge", "install", "foundry-rs/forge-std", "--no-git"],
            cwd=repo, capture_output=True, timeout=300, check=False,
        )
    return repo


needs_forge = pytest.mark.skipif(
    shutil.which("forge") is None, reason="forge not installed",
)


@needs_forge
def test_unsafe_target_reports_the_usdt_divergence(tmp_path: Path) -> None:
    """A protocol that requires the bool return breaks on USDT — the exact bug
    class the ground truth names ("does not work on non-standard compliant
    tokens like USDT")."""
    repo = _foundry_project(tmp_path, "Unsafe", UNSAFE)
    result = differential_from_repo(repo, [("src/Unsafe.sol", UNSAFE)])
    assert result["campaign"]["ran"] is True, result["campaign"]["skippedReason"]
    found = {(d["dimension"], d["parity"]) for d in result["divergences"]}
    assert ("no-return", "revert-parity") in found
    assert ("fee-on-transfer", "credited-vs-arrived") in found


@needs_forge
def test_safe_target_reports_no_divergence(tmp_path: Path) -> None:
    """A protocol that tolerates a missing return value and credits the measured
    balance delta must come back clean — the mocks must not fire on correct
    code."""
    repo = _foundry_project(tmp_path, "Safe", SAFE)
    result = differential_from_repo(repo, [("src/Safe.sol", SAFE)])
    assert result["campaign"]["ran"] is True, result["campaign"]["skippedReason"]
    assert result["divergences"] == []
    assert result["summary"]["verdict"] == "no divergence"


@needs_forge
def test_generated_files_do_not_break_forge_build(tmp_path: Path) -> None:
    repo = _foundry_project(tmp_path, "Safe", SAFE)
    differential_from_repo(repo, [("src/Safe.sol", SAFE)], execute=False)
    proc = subprocess.run(
        ["forge", "build"], cwd=repo, capture_output=True, text=True,
        timeout=600, check=False,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr


@needs_forge
def test_writes_the_artifact(tmp_path: Path) -> None:
    repo = _foundry_project(tmp_path, "Safe", SAFE)
    out = tmp_path / "out"
    differential_from_repo(
        repo, [("src/Safe.sol", SAFE)], execute=False, output_dir=out,
    )
    data = json.loads((out / "differential-harness.json").read_text())
    assert data["generated"] is True
    assert data["suite"] == "test/audit-core/Differential.t.sol"
