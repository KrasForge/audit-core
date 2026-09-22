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


# ── #3411: bool storage lifecycles, and no more parameter false-positives ───

# The reported target's real shape (Kuiper, C4 2021-09): three boolean-flag
# lifecycles declared in plain sight, and a `require(amount > 0)` on a function
# parameter that the sentinel shape claimed instead.
_AUCTION = """
contract Auction {
    bool public override auctionOngoing;
    bool public override hasBonded;
    bool public override initialized;

    function initialize(address basket_, address factory_) public override {
        require(!initialized);
        initialized = true;
    }

    function startAuction() public override {
        require(!auctionOngoing);
        auctionOngoing = true;
    }

    function bondForRebalance() public override {
        require(auctionOngoing);
        require(!hasBonded);
        hasBonded = true;
    }

    function settleAuction() public override {
        require(auctionOngoing);
        require(hasBonded);
        auctionOngoing = false;
    }
}
"""

_BASKET = """
contract Basket {
    function mintTo(uint256 amount, address to) public {
        require(amount > 0);
        _mint(to, amount);
    }

    function burn(uint256 amount) public {
        require(amount > 0);
        _burn(msg.sender, amount);
    }
}
"""


class TestBooleanStorageLifecycles:
    def _by_var(self, source: str) -> dict:
        return {s.stateVariable: s
                for s in find_lifecycle_shapes(source, "contracts/C.sol")}

    def test_a_bool_declared_with_several_modifiers_is_found(self):
        # `bool public override auctionOngoing;` matched nothing: the
        # declaration pattern allowed exactly one optional visibility keyword,
        # so the shape that was searched for could not see the shape that was
        # there.
        shapes = self._by_var(_AUCTION)
        assert {"auctionOngoing", "hasBonded", "initialized"} <= set(shapes)
        for name in ("auctionOngoing", "hasBonded", "initialized"):
            assert shapes[name].shape == "boolean-flag"

    def test_the_flags_carry_their_guards_and_completing_writes(self):
        shapes = self._by_var(_AUCTION)
        ongoing = shapes["auctionOngoing"]
        assert "startAuction" in ongoing.completingWrites
        assert {"bondForRebalance", "settleAuction"} <= set(ongoing.entryGuards)

    def test_a_require_on_a_parameter_is_not_a_lifecycle(self):
        # `amount` is a function parameter with a non-zero require. "active
        # (non-zero) to completed (zero)" is not a state machine; it is input
        # validation — and it was the *only* thing this producer reported.
        assert "amount" not in self._by_var(_BASKET)

    def test_a_struct_field_read_through_a_qualifier_still_qualifies(self):
        # The #3309 case must keep working: the parameter exclusion is on bare
        # names, and `txData.preparedBlockNumber` is not one.
        source = """
        contract T {
            function fulfill(TxData calldata txData, uint256 amount) external {
                require(txData.preparedBlockNumber > 0);
                variantTransactionData[d] = hash(amount, expiry, 0);
            }
            function cancel(TxData calldata txData) external {
                require(txData.preparedBlockNumber > 0);
                variantTransactionData[d] = hash(amount, expiry, 0);
            }
        }
        """
        assert "preparedBlockNumber" in self._by_var(source)

    def test_a_local_bool_is_not_storage(self):
        source = """
        contract C {
            function f() external {
                bool ok = true;
                require(ok);
            }
        }
        """
        assert "ok" not in self._by_var(source)

    def test_a_guard_inside_a_modifier_counts(self):
        source = """
        contract C {
            bool public closed;
            modifier whenOpen() { require(!closed); _; }
            function close() external whenOpen { closed = true; }
        }
        """
        assert "closed" in self._by_var(source)

    def test_paired_flags_become_one_machine_over_their_product(self):
        # The unreachable-abort bug is only visible in the product space, so the
        # combination is emitted as its own shape alongside the individual flags.
        shapes = find_lifecycle_shapes(_AUCTION, "contracts/Auction.sol")
        product = [s for s in shapes if s.shape == "boolean-set"]
        assert len(product) == 1
        assert "auctionOngoing" in product[0].stateVariable
        assert "hasBonded" in product[0].stateVariable
        assert len(product[0].states) >= 4

    def test_the_searched_shapes_name_the_product_shape_too(self):
        report = lifecycle_report([], enums_found=0)
        assert "boolean-set" in report["shapesSearched"]


class TestDetectedLifecyclesReachAConsumer:
    def test_a_non_enum_lifecycle_is_promoted_into_machines(self, tmp_path):
        # `machines: []` meant design_model_check got nothing from
        # actions_from_state_machine and fell back to bare function names, which
        # carry no guards and no effects. A detected lifecycle that reaches no
        # consumer is equivalent to not detecting it. (#3411)
        from audit_core.phases.p2_threat_modeling.state_machine_analysis import (
            run_state_machine_analysis,
        )

        (tmp_path / "contracts").mkdir()
        (tmp_path / "contracts" / "Auction.sol").write_text(_AUCTION)
        report = run_state_machine_analysis(tmp_path)

        assert report.machines, "a detected lifecycle must become a machine"
        by_var = {m.stateVariable: m for m in report.machines}
        assert "auctionOngoing" in by_var
        assert by_var["auctionOngoing"].shape == "boolean-flag"
        assert by_var["auctionOngoing"].transitions
        assert report.totalTransitionsExtracted > 0

    def test_the_promoted_machine_keeps_its_shape_label(self, tmp_path):
        from audit_core.phases.p2_threat_modeling.state_machine_analysis import (
            run_state_machine_analysis,
        )

        (tmp_path / "contracts").mkdir()
        (tmp_path / "contracts" / "Auction.sol").write_text(_AUCTION)
        report = run_state_machine_analysis(tmp_path)
        assert {m.shape for m in report.machines} <= {
            "boolean-flag", "boolean-set", "sentinel-field",
            "mapping-commitment"}
        # …and the side field still carries the same lifecycles, so nothing that
        # read `nonEnumLifecycles` regresses.
        assert report.nonEnumLifecycles


# ── #3639: a "0 means enabled" sentinel is a lifecycle too ────────────────


class TestBothSentinelPolarities:
    """`_SENTINEL_GUARD` recognised only `> 0` / `!= 0`.

    A sentinel encoded the other way round — 0 means ENABLED, non-zero means
    retired — matched nothing and was never a candidate. On a staking target
    whose `disabledEpoch` carries a comment saying exactly that,
    `state-machine-analysis.json` reported `machines: []` and said "none
    found", which vacated `design_model_check`: all 19 actions came out
    `guard: TRUE` with no effect, and both `AG(EF exit)` reachability
    properties went unasked.
    """

    ZERO_IS_LIVE = """contract T {
    struct V { uint128 disabledEpoch; }
    mapping(uint256 => V) validators;
    function disable(uint256 id) external {
        V storage v = validators[id];
        require(v.disabledEpoch == 0, "already disabled");
        v.disabledEpoch = uint128(block.number);
    }
    function isLive(uint256 id) external {
        require(validators[id].disabledEpoch == 0, "dead");
    }
}"""

    NONZERO_IS_LIVE = """contract T {
    struct D { uint256 preparedBlockNumber; }
    mapping(bytes32 => uint256) prepared;
    function fulfill(D calldata txData) external {
        require(txData.preparedBlockNumber > 0, "not prepared");
        prepared[keccak256("x")] = 0;
    }
    function cancel(D calldata txData) external {
        require(txData.preparedBlockNumber > 0, "not prepared");
    }
}"""

    def _shapes(self, src):
        return [s for s in find_lifecycle_shapes(src, "x.sol")
                if s.shape == "sentinel-field"]

    def test_a_zero_is_enabled_sentinel_is_found(self):
        [shape] = self._shapes(self.ZERO_IS_LIVE)
        assert shape.stateVariable == "disabledEpoch"

    def test_its_states_are_not_the_inverse_of_the_code(self):
        """Reporting the wrong polarity inverts the state machine every
        consumer downstream then reasons about."""
        [shape] = self._shapes(self.ZERO_IS_LIVE)
        assert shape.states == ("initial (zero)", "retired (non-zero)")
        assert "zero-valued require" in shape.note

    def test_an_index_qualified_read_counts_as_qualified(self):
        """`validators[id].disabledEpoch` is how a struct-member sentinel is
        read in practice; the old qualifier group could not match across `]`,
        so the read fell through as unqualified and was dropped for not being
        contract storage — which a struct member deliberately is not."""
        src = """contract T {
    struct V { uint128 d; }
    mapping(uint256 => V) vs;
    function a(uint256 i) external { require(vs[i].d == 0, "x"); vs[i].d = 1; }
    function b(uint256 i) external { require(vs[i].d == 0, "y"); }
}"""
        assert [s.stateVariable for s in self._shapes(src)] == ["d"]

    def test_the_original_polarity_still_works(self):
        [shape] = self._shapes(self.NONZERO_IS_LIVE)
        assert shape.stateVariable == "preparedBlockNumber"
        assert shape.states == ("active (non-zero)", "completed (zero)")

    def test_a_lone_input_check_is_still_not_a_lifecycle(self):
        """The structural gates carry the zero-false-positive load: storage or
        qualified, AND either a clear or two guard sites."""
        src = """contract T {
    function deposit(uint256 amount) external { require(amount == 0, "no"); }
}"""
        assert self._shapes(src) == []


class TestMappedStructWrittenThroughAStorageAlias:
    """A mapped-struct lifecycle mutated through a `T storage` alias and
    retired with `delete`. (#3697)

    Arcadia's Dutch liquidation auction — the protocol's most important
    lifecycle — was reported as no machine at all. The mapping declaration was
    matched; every WRITE was missed. `auctionInformation_.inAuction = true`
    assigns to a local pointer, and `delete auctionInformation[account]` carries
    no `=` for an assignment scan to find, so the mapping looked read-only and
    the shape's "written on at least two paths" gate discarded it.
    """

    AUCTION = """contract Liquidator {
    mapping(address => AuctionInformation) public auctionInformation;

    struct AuctionInformation {
        uint32 startTime;
        bool inAuction;
    }

    function liquidateAccount(address account) external {
        AuctionInformation storage auctionInformation_ = auctionInformation[account];
        if (auctionInformation_.inAuction) revert AuctionOngoing();
        auctionInformation_.inAuction = true;
        auctionInformation_.startTime = uint32(block.timestamp);
    }

    function bid(address account) external {
        AuctionInformation storage auctionInformation_ = auctionInformation[account];
        if (!auctionInformation_.inAuction) revert NotForSale();
        _endAuction(account);
    }

    function _endAuction(address account) internal {
        delete auctionInformation[account];
    }
}"""

    def _commitments(self, src):
        return [s for s in find_lifecycle_shapes(src, "x.sol")
                if s.shape == "mapping-commitment"]

    def test_the_auction_lifecycle_is_detected(self) -> None:
        [shape] = self._commitments(self.AUCTION)
        assert shape.stateVariable == "auctionInformation"

    def test_the_entry_and_the_delete_are_both_completing_writes(self) -> None:
        """The two write forms that name the variable without assigning to it:
        an alias member write, and a `delete`."""
        [shape] = self._commitments(self.AUCTION)
        assert "liquidateAccount" in shape.completingWrites
        assert "_endAuction" in shape.completingWrites

    def test_binding_an_alias_is_not_itself_a_write(self) -> None:
        """A mapping only ever READ through storage pointers stays read-only:
        binding a pointer changes no state, so this must not become a machine."""
        src = """contract T {
    mapping(address => S) public entries;
    struct S { uint256 amount; }
    function viewOne(address a) external returns (uint256) {
        S storage s = entries[a];
        return s.amount;
    }
    function viewTwo(address a) external returns (uint256) {
        S storage s = entries[a];
        return s.amount + 1;
    }
}"""
        assert self._commitments(src) == []
