"""The p3 producer that finally drives the monotonicity domain (#3367 / #3101).

The domain itself is covered elsewhere; this covers the orchestrator that feeds
it, which is the half that did not exist. Without it the whole family was
reachable only through `invariant_synth.monotonic`, which catches a rewindable
index only if the fuzzer happened to produce the decreasing sequence.

Two properties carry this module. A pre-0.8 pragma must skip the contract, not
report directions that hold only until an overflow. And a variable whose *name*
promises growth the code does not hold is a p4 question, not a candidate
invariant: promoting it would put a claim the analysis just refuted into the
Houdini pool.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from audit_core.phases.p3_automated_triage.monotonicity_analysis import (
    build_monotonicity,
    checked_arithmetic,
    run_monotonicity,
)

REWARDS = ("src/Rewards.sol", """pragma solidity ^0.8.20;
contract Rewards {
    uint256 public rewardIndex;
    uint256 public nonce;
    uint256 public totalSupply;

    function accrue(uint256 d) external { rewardIndex = rewardIndex + d; }
    function bump() external { nonce = nonce + 1; }
    function mint(uint256 a) external { totalSupply = totalSupply + a; }
    // The name says rewardIndex only grows; this path moves it backwards.
    function rescue(uint256 a) external { rewardIndex = rewardIndex - a; }
}
""")
WRAPPING = ("src/Old.sol", """pragma solidity ^0.7.6;
contract Old {
    uint256 public nonce;
    function bump() external { nonce = nonce + 1; }
}
""")


class TestPragmaGate:
    def test_only_0_8_and_later_counts_as_checked(self) -> None:
        assert checked_arithmetic("pragma solidity ^0.8.20;")
        assert checked_arithmetic("pragma solidity >=0.8.0 <0.9.0;")
        assert not checked_arithmetic("pragma solidity ^0.7.6;")

    def test_an_absent_pragma_reads_as_unchecked(self) -> None:
        # Conservative in the direction that matters: an unreadable pragma must
        # not buy a direction an overflow would break.
        assert not checked_arithmetic("")
        assert not checked_arithmetic("contract C {}")

    def test_a_wrapping_contract_is_named_not_silently_absent(self) -> None:
        r = build_monotonicity([WRAPPING])
        assert r.wrappingArithmetic == ["Old"]
        assert r.candidates == []
        assert r.contracts[0].status == "skipped"


class TestVerdicts:
    def test_an_only_incremented_variable_becomes_a_candidate(self) -> None:
        r = build_monotonicity([REWARDS])
        assert r.status == "run"
        invariants = {c["invariant"] for c in r.candidates}
        assert "nonce is non-decreasing" in invariants
        assert "totalSupply is non-decreasing" in invariants

    def test_a_candidate_carries_the_entry_points_it_was_read_off(self) -> None:
        r = build_monotonicity([REWARDS])
        nonce = next(c for c in r.candidates if c["variable"] == "nonce")
        assert nonce["entryPoints"] == ["bump"]

    def test_a_decided_direction_lowers_to_a_two_state_monitor(self) -> None:
        r = build_monotonicity([REWARDS])
        seeds = {s["invariant"] for s in r.monitorSeeds}
        assert "nonce >= prev_nonce" in seeds


class TestReviewLeads:
    def test_a_name_that_promises_growth_the_code_breaks_is_a_p4_question(self) -> None:
        r = build_monotonicity([REWARDS])
        assert [x["variable"] for x in r.reviewLeads] == ["rewardIndex"]
        assert "decreases it" in r.reviewLeads[0]["reason"]

    def test_that_variable_is_not_also_a_candidate(self) -> None:
        # Promoting it would put a claim the analysis just refuted into the
        # Houdini pool.
        r = build_monotonicity([REWARDS])
        assert all(c["variable"] != "rewardIndex" for c in r.candidates)


class TestHonestAbsence:
    def test_no_contract_is_unknown_not_clean(self) -> None:
        r = build_monotonicity([])
        assert r.status == "skipped"
        assert "UNKNOWN" in r.skippedReason

    def test_the_notes_bound_the_claim_to_the_function_set(self) -> None:
        r = build_monotonicity([REWARDS])
        assert "outside the parsed contract is not accounted for" in r.notes
        assert "emits NO" in r.notes


class TestShell:
    def test_it_writes_the_artifact(self, tmp_path: Path) -> None:
        run_monotonicity([REWARDS], output_dir=tmp_path)
        assert (tmp_path / "monotonicity.json").is_file()

    def test_malformed_input_does_not_crash(self) -> None:
        for bad in (None, [], [("x.sol", None)], [("x.sol", "")]):
            assert build_monotonicity(bad).status == "skipped"


# ── a bare exact pragma is not pre-0.8 (#3508) ─────────────────────────────

class TestTheBarePragmaIsReadCorrectly:
    """`pragma solidity 0.8.4;` -- exact, no caret -- is the dominant spelling in
    2021-era contest snapshots. The comparator was REQUIRED, so it matched
    nothing and `checked_arithmetic` fell through to its unchecked default,
    skipping all 19 contracts with "pragma <0.8 without SafeMath". Both halves
    of that reason were false. (#3508)"""

    def test_the_reported_pragma(self):
        assert checked_arithmetic("pragma solidity 0.8.4;") is True

    def test_the_boundary(self):
        for text, expected in (
            ("pragma solidity 0.8.4;", True),
            ("pragma solidity ^0.8.4;", True),
            ("pragma solidity =0.8.13;", True),
            ("pragma solidity >=0.8.0 <0.9.0;", True),
            ("pragma solidity 0.7.6;", False),
            ("pragma solidity ^0.7.6;", False),
            ("pragma solidity >=0.7.0 <0.9.0;", False),
            ("// no pragma at all", False),
        ):
            assert checked_arithmetic(text) is expected, text

    def test_the_lowest_pragma_in_the_file_decides(self):
        # A file admitting 0.7 compiles under 0.7, where an addition wraps.
        assert checked_arithmetic(
            "pragma solidity 0.8.4;\npragma solidity 0.7.6;") is False


_MATURED_CHECKPOINT = """\
pragma solidity 0.8.4;
contract VaultTracker {
    uint256 public exchangeRate;
    function addNotional(uint256 a) external { exchangeRate += a; }
}
"""


class TestACheckedTargetIsNotSkipped:
    def test_the_contract_is_analysed(self):
        result = build_monotonicity([("VaultTracker.sol", _MATURED_CHECKPOINT)])
        assert result.status == "run"
        assert result.wrappingArithmetic == []
        assert result.candidates, "a checked 0.8 target must yield candidates"

    def test_a_pre_08_target_is_still_withheld(self):
        result = build_monotonicity([
            ("V.sol", _MATURED_CHECKPOINT.replace("0.8.4", "0.7.6")),
        ])
        assert result.wrappingArithmetic == ["VaultTracker"]


class TestSkippingEveryContractIsNotACleanRun:
    """Reporting `status: "run"` with every count at zero is indistinguishable
    from "this target has no monotonic variables". Had the artifact said
    "detected pragma <0.8", the misdetection would have been obvious. (#3508)"""

    def _all_skipped(self):
        return build_monotonicity([
            ("V.sol", _MATURED_CHECKPOINT.replace("0.8.4", "0.7.6")),
        ])

    def test_the_status_is_not_run(self):
        assert self._all_skipped().status == "skipped"

    def test_the_reason_counts_the_causes(self):
        reason = self._all_skipped().skippedReason
        assert "all 1 parsed contract(s) were skipped" in reason
        assert "UNKNOWN about the target's monotonicity" in reason

    def test_the_reason_names_the_pragma_reading(self):
        # The half that would have made the misdetection obvious immediately.
        reason = self._all_skipped().skippedReason
        assert "read as PRE-0.8 from their pragma" in reason

    def test_a_decided_contract_keeps_the_status_run(self):
        result = build_monotonicity([("V.sol", _MATURED_CHECKPOINT)])
        assert result.status == "run"
        assert result.skippedReason == ""


def test_wrapping_arithmetic_names_contracts_that_actually_wrap():
    """`wrappingArithmetic` was `[c for c in contracts if not
    c.checkedArithmetic]` — the PRAGMA verdict. On a 0.8.4 target with 13
    deliberate `unchecked` blocks it was therefore `[]`, while the artefact's
    own evidence records said "writes inside an unchecked block" on the very
    writes the flagship bug corrupts. An operator scanning for "does this
    contract wrap" read `[]` and moved on. (#3652)"""
    from audit_core.phases.p3_automated_triage.monotonicity_analysis import (
        build_monotonicity,
    )

    art = build_monotonicity([("T.sol",
        "pragma solidity ^0.8.4;\n"
        "contract Staking {\n"
        "    uint256 public totalGlobalShares;\n"
        "    function burn(uint256 n) external {\n"
        "        unchecked { totalGlobalShares -= n; }\n"
        "    }\n"
        "}\n")])
    assert "Staking" in art.wrappingArithmetic
    # ...and the pragma question keeps its own, correctly-named answer: this
    # contract is 0.8.4, so it was never skipped for a wrapping pragma.
    assert art.preCheckedArithmeticPragma == []


def test_a_checked_contract_with_no_unchecked_block_is_not_listed():
    from audit_core.phases.p3_automated_triage.monotonicity_analysis import (
        build_monotonicity,
    )

    art = build_monotonicity([("T.sol",
        "pragma solidity ^0.8.4;\n"
        "contract Plain {\n"
        "    uint256 public total;\n"
        "    function add(uint256 n) external {\n"
        "        total += n;\n"
        "    }\n"
        "}\n")])
    assert art.wrappingArithmetic == []
    assert art.preCheckedArithmeticPragma == []
