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
