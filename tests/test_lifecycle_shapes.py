"""Lifecycles that are not spelled with an enum. (#3309)

Connext's `TransactionManager` has a textbook prepared → fulfilled | cancelled
machine and both producers reported nothing, because both only recognised the
Solidity `enum` spelling. The state is a struct field plus a sentinel, and a
mapping whose value *is* the state.

The selection rule is structural on purpose — guarded on entry AND written on a
completing path — so a name heuristic cannot make every `bool paused` a
lifecycle, and a plain `require(amount > 0)` input check is not one either.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from audit_core.phases.p2_threat_modeling.lifecycle_shapes import (
    find_lifecycle_shapes,
    lifecycle_report,
)
from audit_core.phases.p4_manual_review.lifecycle_review import run_lifecycle_review

CONNEXT = """
contract TransactionManager {
  mapping(bytes32 => bytes32) public variantTransactionData;

  function prepare(uint256 amount) external payable returns (bytes32) {
    require(amount > 0, "#P:002");
    variantTransactionData[digest] = hashVariantTransactionData(amount, expiry, block.number);
  }
  function fulfill(TransactionData calldata txData) external returns (bytes32) {
    require(txData.preparedBlockNumber > 0, "#F:031");
    variantTransactionData[digest] = hashVariantTransactionData(txData.amount, txData.expiry, 0);
  }
  function cancel(TransactionData calldata txData) external returns (bytes32) {
    require(txData.preparedBlockNumber > 0, "#C:031");
    variantTransactionData[digest] = hashVariantTransactionData(txData.amount, txData.expiry, 0);
  }
}
"""

BOOLEAN = """
contract Claim {
  mapping(address => bool) public claimed;
  function claim(address who) external {
    require(!claimed[who], "already");
    claimed[who] = true;
  }
}
"""

NO_LIFECYCLE = """
contract Counter {
  uint256 public total;
  function add(uint256 amount) external {
    require(amount > 0, "zero");
    total += amount;
  }
}
"""


def _shapes(src: str = CONNEXT) -> dict:
    return {s.stateVariable: s for s in find_lifecycle_shapes(src, "TM.sol")}


class TestNonEnumShapes:
    def test_the_sentinel_field_is_detected(self) -> None:
        """`preparedBlockNumber > 0` guards entry in fulfill and cancel."""
        s = _shapes()["preparedBlockNumber"]
        assert s.shape == "sentinel-field"
        assert set(s.entryGuards) == {"fulfill", "cancel"}

    def test_the_mapping_commitment_is_detected(self) -> None:
        """The mapping's value IS the state: written on entry, rewritten on the
        completing paths."""
        s = _shapes()["variantTransactionData"]
        assert s.shape == "mapping-commitment"
        assert "prepare" in s.completingWrites

    def test_a_boolean_flag_pair_is_detected(self) -> None:
        s = _shapes(BOOLEAN)["claimed"]
        assert s.shape == "boolean-flag"
        assert s.entryGuards == ("claim",)
        assert s.completingWrites == ("claim",)

    def test_the_completion_write_need_not_be_an_assignment(self) -> None:
        """Connext retires the state by recomputing the commitment with a literal
        0, not by `preparedBlockNumber = 0`. Requiring the assignment misses the
        very case this exists for."""
        assert "preparedBlockNumber" in _shapes()
        assert "preparedBlockNumber = 0" not in CONNEXT


class TestSelectivity:
    def test_a_plain_input_check_is_not_a_lifecycle(self) -> None:
        """`require(amount > 0)` guards nothing that completes."""
        assert find_lifecycle_shapes(NO_LIFECYCLE, "C.sol") == []

    def test_a_read_only_variable_is_not_a_lifecycle(self) -> None:
        src = """
        contract C {
          bool public paused;
          function f() external { require(!paused, "p"); doThing(); }
        }
        """
        assert find_lifecycle_shapes(src, "C.sol") == []

    def test_a_write_only_variable_is_not_a_lifecycle(self) -> None:
        src = """
        contract C {
          bool public flagged;
          function f() external { flagged = true; }
        }
        """
        assert find_lifecycle_shapes(src, "C.sol") == []

    def test_declarations_in_comments_are_ignored(self) -> None:
        src = "contract C {\n  // bool public claimed;\n}\n"
        assert find_lifecycle_shapes(src, "C.sol") == []


class TestReportHonesty:
    def test_none_detected_names_the_shapes_searched(self) -> None:
        """"none found" must be readable against how hard anyone looked — the
        confusion that hid Connext's lifecycle."""
        report = lifecycle_report([], enums_found=0)
        note = report["summary"]["note"]
        assert "none found" in note
        assert "sentinel-field" in note and "mapping-commitment" in note

    def test_enum_and_non_enum_counts_are_separate(self) -> None:
        report = lifecycle_report(list(_shapes().values()), enums_found=2)
        assert report["summary"]["enumMachines"] == 2
        assert report["summary"]["nonEnumMachines"] == 2

    def test_shapes_are_counted_by_kind(self) -> None:
        report = lifecycle_report(list(_shapes().values()), enums_found=0)
        assert report["byShape"] == {
            "sentinel-field": 1, "mapping-commitment": 1,
        }


class TestLifecycleReviewConsumesThem:
    def test_a_non_enum_lifecycle_produces_review_items(self) -> None:
        """The #3309 acceptance: `lifecycle_review` produces items for the
        no-exit / stuck-state hazards instead of "nothing to review here"."""
        sm = lifecycle_report(list(_shapes().values()), enums_found=0)
        result = run_lifecycle_review({}, sm)
        assert result["stateCount"] == 2
        states = {i["state"] for i in result["items"]}
        assert any("preparedBlockNumber" in s for s in states)

    def test_each_item_carries_a_reviewer_prompt(self) -> None:
        sm = lifecycle_report(list(_shapes().values()), enums_found=0)
        result = run_lifecycle_review({}, sm)
        assert all(i["reviewerPrompt"] for i in result["items"])

    def test_the_empty_note_no_longer_blames_the_contract(self) -> None:
        result = run_lifecycle_review({}, lifecycle_report([], enums_found=0))
        assert "none detected" in result["notes"]
        assert "nothing to review here" not in result["notes"]

    def test_enum_states_still_flow_through_unchanged(self) -> None:
        attack_surface = {"lifecycle": [
            {"state": "Active", "entryFunctions": ["open"],
             "exitFunctions": ["close"]},
        ]}
        assert run_lifecycle_review(attack_surface)["stateCount"] == 1
