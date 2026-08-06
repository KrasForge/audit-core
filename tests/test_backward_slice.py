"""Backward slice / dependency cone — the variable-pack supplier (#3360)."""

from __future__ import annotations

from audit_core.logic.absint.octagon import MAX_PACK_VARIABLES, pack_from_slice
from audit_core.logic.absint.relational import ZoneLane
from audit_core.phases.p3_automated_triage.backward_slice import (
    slice_sources,
)
from audit_core.phases.p5_dynamic_analysis.invariant_derivation import (
    _octagon_sum_bounds,
)

#: `feeRate` and `pendingFees` reach `totalShares` only through TWO internal
#: calls (deposit -> _credit -> _shares); `unrelatedCounter` reaches it not at all.
VAULT = """
pragma solidity ^0.8.20;

contract Vault {
    uint256 public totalShares;
    uint256 public pendingFees;
    uint256 public feeRate;
    uint256 public unrelatedCounter;
    uint256 public paused;

    function deposit(uint256 amount) external {
        _credit(amount);
    }

    function _credit(uint256 amount) internal {
        uint256 minted = _shares(amount);
        totalShares = totalShares + minted;
    }

    function _shares(uint256 amount) internal view returns (uint256) {
        return amount * feeRate + pendingFees;
    }

    function poke() external {
        unrelatedCounter = unrelatedCounter + 1;
    }
}
"""

OPAQUE = """
pragma solidity ^0.8.20;

contract Opaque {
    uint256 public total;
    uint256 public seed;

    function set(uint256 v) external {
        total = seed + v;
    }

    function raw(uint256 v) external {
        assembly { sstore(0, v) }
    }
}
"""

SOURCES = [("src/Vault.sol", VAULT)]


class TestTheCone:
    def test_an_influence_two_calls_away_is_included_and_an_unrelated_one_is_not(self):
        # The forward half of B4 has always been able to answer "does this reach
        # that?"; the backward question — which variables can affect this cell —
        # had no answer at all, and it is the one a variable pack asks. Crossing
        # the call boundary is the whole difficulty: `feeRate` is read inside
        # `_shares`, two internal calls from the deposit that moves `totalShares`.
        cone = slice_sources(SOURCES, "totalShares")
        assert cone.status == "run"
        assert {"feeRate", "pendingFees"} <= set(cone.names)
        assert "unrelatedCounter" not in cone.names
        assert "paused" not in cone.names
        assert set(cone.functions) == {"deposit", "_credit", "_shares"}

    def test_depth_orders_the_cone_nearest_influence_first(self):
        cone = slice_sources(SOURCES, "totalShares")
        by_name = {v.name: v for v in cone.variables}
        assert by_name["totalShares"].depth == 0
        assert by_name["minted"].depth < by_name["feeRate"].depth
        assert cone.names[0] == "totalShares"

    def test_a_parameter_is_resolved_back_to_the_caller_argument(self):
        # The reverse of TaintEngine._seed_params. Without it the cone stops at
        # the helper's parameter and never reaches the caller's variable.
        cone = slice_sources(SOURCES, "totalShares")
        amount = next(v for v in cone.variables if v.name == "amount")
        assert "deposit" in amount.functions

    def test_the_statements_are_recorded_so_the_cone_can_be_read_back(self):
        cone = slice_sources(SOURCES, "totalShares")
        assert any("totalShares = totalShares + minted" in s
                   for s in cone.statements)


class TestItIsAScopingHeuristicOnly:
    def test_assembly_is_reported_as_incompleteness_not_as_unaffected(self):
        # The taint model is regex plus brace matching, so a write through
        # assembly is invisible to it. The rule is non-negotiable: that shows up
        # as a SHORT cone, never as a claim that nothing else can affect the
        # target. Nothing here is named "unaffected".
        cone = slice_sources([("src/Opaque.sol", OPAQUE)], "total")
        assert cone.status == "run"
        assert any("assembly" in note for note in cone.incomplete)
        assert "scoping heuristic" in cone.notes
        assert "never establishes" in cone.notes

    def test_an_unknown_target_is_skipped_rather_than_reported_clean(self):
        # An empty cone from a target nothing writes and an empty cone from a
        # target that does not exist are different results, and collapsing them
        # would let a typo read as "nothing influences this".
        cone = slice_sources(SOURCES, "noSuchCell")
        assert cone.status == "skipped"
        assert cone.skippedReason
        assert cone.pack() == ()

    def test_no_sources_degrades_instead_of_raising(self):
        cone = slice_sources([], "totalShares")
        assert cone.status == "skipped"
        assert "def-use relation is empty" in cone.skippedReason

    def test_a_depth_cap_is_recorded(self):
        cone = slice_sources(SOURCES, "totalShares", max_depth=1)
        assert any("def-use hop" in note for note in cone.incomplete)

    def test_a_variable_cap_is_recorded(self):
        cone = slice_sources(SOURCES, "totalShares", max_variables=2)
        assert len(cone.variables) == 2
        assert any("variable cap" in note for note in cone.incomplete)


class TestItFeedsTheRelationalDomains:
    def test_the_pack_is_storage_only_and_target_first(self):
        # A local that shuttles a value between two slots is in the cone and is
        # not a pack member: a contract invariant relates storage, and a state
        # sample carries storage.
        cone = slice_sources(SOURCES, "totalShares")
        assert cone.pack() == ("totalShares", "feeRate", "pendingFees")
        assert "minted" not in cone.pack()

    def test_pack_from_slice_reads_the_artifact_shape(self):
        cone = slice_sources(SOURCES, "totalShares")
        pack = pack_from_slice(cone.to_dict(), limit=MAX_PACK_VARIABLES)
        assert pack.variables == ("totalShares", "feeRate", "pendingFees")
        assert "octagon packed over 3" in pack.notes

    def test_a_cell_the_samples_do_not_carry_is_dropped_with_a_reason(self):
        cone = slice_sources(SOURCES, "totalShares")
        pack = pack_from_slice(cone.to_dict(), observed={"totalShares", "feeRate"})
        assert pack.variables == ("totalShares", "feeRate")
        assert any("no observed value" in note for note in pack.dropped)

    def test_the_cap_is_reported_rather_than_silently_truncating(self):
        cone = slice_sources(SOURCES, "totalShares")
        pack = pack_from_slice(cone.to_dict(), limit=2)
        assert pack.variables == ("totalShares", "feeRate")
        assert any("pack cap" in note for note in pack.dropped)

    def test_a_malformed_block_degrades_instead_of_raising(self):
        # This block is read from disk, so a list where a mapping was expected
        # must not take the derivation down.
        assert pack_from_slice(None).variables == ()
        assert pack_from_slice(["a", "b"]).variables == ("a", "b")
        assert pack_from_slice({"pack": "not a list"}).variables == ()

    def test_a_relational_domain_runs_over_the_slice(self):
        # The consumer's actual requirement: the pack has to be small enough for
        # an O(n^3) closure and has to be nameable by the domain.
        cone = slice_sources(SOURCES, "totalShares")
        lane = ZoneLane(cone.pack())
        assert len(lane.variables) <= MAX_PACK_VARIABLES
        assert set(lane.zones.variables) == set(cone.pack())

    def test_the_derivation_falls_back_to_the_slice_when_custody_cannot_pack(self):
        # The wiring. `pack_from_custody` was the only supplier, so a target with
        # no value-flow.json got no octagon derivation at all — the run returned
        # None and the sum fragment was never reached. The cone supplies a pack
        # from the source alone.
        samples = [
            {"totalShares": 100, "feeRate": 2, "pendingFees": 5},
            {"totalShares": 140, "feeRate": 2, "pendingFees": 9},
        ]
        assert _octagon_sum_bounds(samples, None, {"deposit": ["totalShares"]}) is None
        run = _octagon_sum_bounds(
            samples, None, {"deposit": ["totalShares"]}, SOURCES)
        assert run is not None
        assert run.pack.variables[0] == "totalShares"
        assert len(run.pack.variables) >= 2
