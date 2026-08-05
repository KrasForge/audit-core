"""The symbolic storage-slot map (#3352, wiring #2097)."""

from __future__ import annotations

import pytest

from audit_core.logic.storage_slots import KECCAK_INJECTIVITY, OPAQUE
from audit_core.phases.p1_fingerprinting.storage_layout_viz import erc7201_slot
from audit_core.phases.p1_fingerprinting.storage_slot_map import (
    build_slot_map,
    declared_layout,
    diff_slot_maps,
    type_size,
)

_PACKED = """
contract Vault {
    address public owner; bool public paused; uint256 public total;
    uint256[5] public buckets;
    mapping(address => uint256) public balances;
    uint256[] public queue;
    uint256 constant FEE = 3;
    uint256 immutable CAP = 9;
    function poke(uint256 v) external {
        uint256 local = v;
        assembly { sstore(0x02, local) }
        assembly { sstore(add(0x10, 3), local) }
        assembly { sstore(balances.slot, local) }
        assembly { sstore(add(shl(1, local), 7), local) }
    }
}
"""

#: A contract holding ALL of its state in an ERC-7201 namespace. This is the
#: shape `storage_layout_viz` renders as an empty diagram.
_NAMESPACED = """
contract Namespaced {
    /// @custom:storage-location erc7201:example.main
    struct MainStorage { uint256 a; uint256 b; address c; }
    function _s() private pure returns (MainStorage storage $) {
        assembly { $.slot := 0x183a6125c38840424c4a85fa12bab2ab606c4b6d0e7cc73c0c06ba5300eab500 }
    }
}
"""


def _by_owner(source: str) -> dict:
    m = build_slot_map([("src/T.sol", source)])
    return {a.owner: a for c in m.contracts for a in c.accesses}


class TestTheLayoutMatchesSolc:
    def test_value_types_pack_and_the_slot_advances_correctly(self):
        got = _by_owner(_PACKED)
        assert (got["owner"].value, got["paused"].value) == (0, 0)  # 20 + 1 bytes
        assert got["total"].value == 1
        assert got["buckets"].value == 2

    def test_a_fixed_array_owns_every_word_it_spans(self):
        # `uint256[5]` is 160 bytes and owns five slots. Advancing by one put
        # every following variable four slots too low, so the computed layout
        # disagreed with solc's — and an aliasing check reading it would clear an
        # overlap that is real. (#3352)
        got = _by_owner(_PACKED)
        assert got["buckets"].span == 5
        assert got["buckets"].region == (2, 7)
        assert got["balances"].base == "7"  # 2 + 5, not 3

    def test_declarations_sharing_a_line_are_all_counted(self):
        # A line-anchored pattern saw only the first of `address a; bool b;
        # uint256 c;`, which does not merely lose rows — it shifts every
        # following slot.
        names = [v.name for v in declared_layout(
            "{ address public a; bool public b; uint256 public c; }")]
        assert names == ["a", "b", "c"]

    def test_constant_and_immutable_occupy_no_slot(self):
        got = _by_owner(_PACKED)
        assert "FEE" not in got and "CAP" not in got

    def test_a_local_is_not_a_state_variable(self):
        assert "local" not in _by_owner(_PACKED)

    @pytest.mark.parametrize("typ,size", [
        ("address", 20), ("bool", 1), ("uint8", 1), ("uint128", 16),
        ("uint256", 32), ("bytes32", 32), ("bytes4", 4),
        ("mapping(address => uint256)", 32), ("uint256[]", 32),
        ("uint256[5]", 160), ("uint128[4]", 64), ("string", 32),
    ])
    def test_type_sizes(self, typ, size):
        assert type_size(typ) == size


class TestSymbolicAddresses:
    def test_each_access_carries_the_address_it_writes(self):
        got = _by_owner(_PACKED)
        assert got["balances"].render() == "keccak256(key . 7)"
        assert got["queue"].render() == "keccak256(8) + i"
        assert got["owner"].render() == "slot 0"

    def test_an_assembly_literal_reduces_to_a_constant(self):
        m = build_slot_map([("src/T.sol", _PACKED)])
        plain = [a for c in m.contracts for a in c.accesses
                 if a.owner == "assembly sstore" and a.kind == "constant"]
        assert [a.value for a in plain] == [2]

    def test_add_of_two_literals_reduces(self):
        got = _by_owner(_PACKED)
        assert got["assembly sstore (add(0x10, 3))"].value == 19

    def test_a_mapping_dot_slot_reduces_to_the_BASE_slot(self):
        # `balances.slot` in assembly names the mapping's base — a concrete
        # number — not one of its hashed elements. Reading it off the element
        # expression reported every `<mapping>.slot` as opaque, so the commonest
        # assembly idiom in the language never reduced. (#3352)
        got = _by_owner(_PACKED)
        assert got["assembly sstore (balances.slot)"].value == 7

    def test_an_irreducible_slot_is_opaque_and_keeps_its_whole_text(self):
        # The recorded text is the lead an auditor follows. A pattern that picked
        # a nesting depth captured the bare word `add` and named nothing.
        m = build_slot_map([("src/T.sol", _PACKED)])
        [opaque] = [a for c in m.contracts for a in c.accesses if a.kind == OPAQUE]
        assert opaque.text == "add(shl(1, local), 7)"
        assert m.unresolved == 1

    def test_an_unresolved_slot_is_counted_not_dropped(self):
        # "the map lists no assembly access" and "the map could not read the
        # assembly access" must not look the same to the p3 aliasing check.
        m = build_slot_map([("src/T.sol", _PACKED)])
        assert m.unresolved == 1
        assert "unknown" in m.notes and "lead to confirm" in m.notes


class TestNonVacuousOnNamespacedStorage:
    def test_a_fully_namespaced_contract_still_maps(self):
        # The acceptance criterion: sol2uml draws nothing here, so the artefact
        # was vacuous for exactly the contracts an upgrade baseline needs. (#3352)
        m = build_slot_map([("src/NS.sol", _NAMESPACED)])
        [ns] = [a for c in m.contracts for a in c.accesses if a.kind == "erc7201"]
        assert ns.value == erc7201_slot("example.main")
        assert ns.base == "example.main"

    def test_the_namespace_span_comes_from_the_struct(self):
        m = build_slot_map([("src/NS.sol", _NAMESPACED)])
        [ns] = [a for c in m.contracts for a in c.accesses if a.kind == "erc7201"]
        assert ns.span == 3  # uint256, uint256, address

    def test_two_contracts_in_one_file_do_not_share_a_namespace(self):
        # Attributing every namespace to every contract would make two unrelated
        # contracts look like they collide.
        src = _NAMESPACED + "\ncontract Other { uint256 public x; }\n"
        m = build_slot_map([("src/NS.sol", src)])
        owners = {c.contract: [a.kind for a in c.accesses] for c in m.contracts}
        assert "erc7201" in owners["Namespaced"]
        assert "erc7201" not in owners["Other"]


class TestTheAssumptionTravels:
    def test_the_map_records_what_its_disjointness_rests_on(self):
        m = build_slot_map([("src/T.sol", _PACKED)])
        assert m.to_dict()["assumptions"] == [KECCAK_INJECTIVITY]


class TestAssemblyDriftAcrossAnUpgrade:
    _BASE = ("contract P { uint256 public a; "
             "function f(uint256 v) external { assembly { sstore(0x10, v) } } }")
    _HEAD = ("contract P { uint256 public a; "
             "function f(uint256 v) external { assembly { sstore(0x20, v) } } }")

    def test_a_moved_assembly_slot_is_reported(self):
        base = build_slot_map([("src/P.sol", self._BASE)]).to_dict()
        head = build_slot_map([("src/P.sol", self._HEAD)]).to_dict()
        drift = diff_slot_maps(base, head)
        assert len(drift) == 2
        assert any("no longer written" in d for d in drift)
        assert any("only after the upgrade" in d for d in drift)

    def test_an_unchanged_assembly_slot_is_not_drift(self):
        same = build_slot_map([("src/P.sol", self._BASE)]).to_dict()
        assert diff_slot_maps(same, same) == []

    def test_the_declared_diff_alone_cannot_see_it(self):
        # The point of feeding the map into #3312: solc's storageLayout
        # describes the variables it assigned, and an `sstore` to a computed slot
        # is not one of them, so the declared diff reports a clean upgrade.
        from audit_core.phases.p1_fingerprinting.storage_layout_viz import (
            diff_storage_layouts,
        )
        layout = {"storage": [{"label": "a", "slot": "0", "offset": 0,
                               "type": "t_uint256", "contract": "P"}], "types": {}}
        assert diff_storage_layouts(layout, layout).safe
        fed = diff_storage_layouts(
            layout, layout,
            base_slot_map=build_slot_map([("src/P.sol", self._BASE)]).to_dict(),
            head_slot_map=build_slot_map([("src/P.sol", self._HEAD)]).to_dict())
        assert not fed.safe and fed.assemblySlotDrift


class TestGracefulDegradation:
    @pytest.mark.parametrize("bad", [
        None, [], [None], [("only-one",)], [("src/T.sol", None)],
        [("src/T.sol", 42)], "not-a-list", [("src/T.sol", "contract Truncated {")],
    ])
    def test_malformed_input_does_not_crash(self, bad):
        assert build_slot_map(bad).to_dict()["status"] in ("run", "skipped")

    def test_no_source_is_skipped_not_a_clean_map(self):
        m = build_slot_map([])
        assert m.status == "skipped"
        assert "nothing was read" in m.skippedReason

    @pytest.mark.parametrize("bad", [None, {}, {"contracts": "text"},
                                     {"contracts": [None, 7]}])
    def test_diff_tolerates_a_malformed_map(self, bad):
        assert diff_slot_maps(bad, bad) == []
