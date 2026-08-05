"""Symbolic storage-slot aliasing (#3352)."""

from __future__ import annotations

import pytest

from audit_core.logic.storage_slots import KECCAK_INJECTIVITY
from audit_core.phases.p1_fingerprinting.storage_layout_viz import erc7201_slot
from audit_core.phases.p3_automated_triage.slot_alias_scan import (
    find_alias_issues,
    fold_into_static_analysis,
    scan_findings,
)

_CANONICAL = f"0x{erc7201_slot('example.main'):064x}"

#: A proxy that keeps its own state in sequential slots. The implementation
#: counts from zero into the same space, so `implementation` and `admin` sit on
#: whatever the logic contract declared first.
BAD_PROXY = """
contract BadProxy {
    address public implementation;
    address public admin;
    fallback() external payable {
        address impl = implementation;
        assembly { let r := delegatecall(gas(), impl, 0, calldatasize(), 0, 0) }
    }
}
"""
#: The same proxy done right: the pointers live at an EIP-1967 constant slot, so
#: the contract declares no sequential storage at all.
GOOD_PROXY = """
contract GoodProxy {
    bytes32 private constant _IMPL =
        0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc;
    fallback() external payable {
        assembly {
            let impl := sload(_IMPL)
            let r := delegatecall(gas(), impl, 0, calldatasize(), 0, 0)
        }
    }
}
"""

#: `buckets` owns slots 1..5, so an assembly write to slot 3 lands inside it —
#: and nothing in the declared layout says so.
BAD_ASSEMBLY = """
contract BadAsm {
    uint256 public total;
    uint256[5] public buckets;
    function poke(uint256 v) external { assembly { sstore(0x03, v) } }
}
"""
#: The same shape writing past the declared region.
GOOD_ASSEMBLY = """
contract GoodAsm {
    uint256 public total;
    uint256[5] public buckets;
    function poke(uint256 v) external { assembly { sstore(0x40, v) } }
}
"""

BAD_NAMESPACE = """
contract BadNs {
    /// @custom:storage-location erc7201:example.main
    struct MainStorage { uint256 a; }
    function _s() private pure returns (MainStorage storage $) {
        assembly { $.slot := 0x0000000000000000000000000000000000000000000000000000000000001234 }
    }
}
"""
GOOD_NAMESPACE = f"""
contract GoodNs {{
    /// @custom:storage-location erc7201:example.main
    struct MainStorage {{ uint256 a; uint256 b; }}
    bytes32 private constant MainStorageLocation = {_CANONICAL};
    function _s() private pure returns (MainStorage storage $) {{
        assembly {{ $.slot := MainStorageLocation }}
    }}
}}
"""

BAD_COLLISION = """
contract Collides {
    /// @custom:storage-location erc7201:dup.ns
    struct A { uint256 x; }
    /// @custom:storage-location erc7201:dup.ns
    struct B { uint256 y; }
}
"""
GOOD_COLLISION = """
contract Distinct {
    /// @custom:storage-location erc7201:first.ns
    struct A { uint256 x; }
    /// @custom:storage-location erc7201:second.ns
    struct B { uint256 y; }
}
"""

BAD_GAP = """
contract GappedBad {
    uint256 public total;
    uint256[50] private __gap;
    uint256 public addedLater;
}
"""
GOOD_GAP = """
contract GappedGood {
    uint256 public total;
    uint256 public other;
    uint256[50] private __gap;
}
"""

_CASES = [
    ("proxy-implementation-slot-clash", BAD_PROXY, GOOD_PROXY),
    ("assembly-slot-aliases-declared", BAD_ASSEMBLY, GOOD_ASSEMBLY),
    ("erc7201-noncanonical-base", BAD_NAMESPACE, GOOD_NAMESPACE),
    ("erc7201-namespace-collision", BAD_COLLISION, GOOD_COLLISION),
    ("state-after-storage-gap", BAD_GAP, GOOD_GAP),
]


@pytest.mark.parametrize("shape,bad,_good", _CASES, ids=[c[0] for c in _CASES])
def test_bad_fixture_flags(shape, bad, _good):
    shapes = [i.shape for i in find_alias_issues([("src/T.sol", bad)])]
    assert shape in shapes, f"{shape} not raised: {shapes}"


@pytest.mark.parametrize("shape,_bad,good", _CASES, ids=[c[0] for c in _CASES])
def test_good_fixture_is_quiet(shape, _bad, good):
    # Zero false positives is the discipline: the deliberately-safe shape must
    # stay silent, or the detector costs an auditor more than it saves.
    assert find_alias_issues([("src/T.sol", good)]) == []


class TestTheReductionIsSymbolicNotSyntactic:
    def test_the_assembly_slot_is_compared_against_a_REGION_not_a_slot(self):
        # `buckets` is a uint256[5] at slot 1, so it owns 1..5. No declaration
        # names slot 3, and a check that compared declared slot numbers would
        # clear the write. The span is what makes the containment answerable.
        # (#3352)
        [issue] = find_alias_issues([("src/T.sol", BAD_ASSEMBLY)])
        assert "slots 1..5" in issue.rationale

    def test_a_hash_derived_region_does_not_collide_with_a_declared_slot(self):
        # A mapping element lives at keccak256(key . base) and a declared value
        # type at slot n. Reaching the low sequential range takes a keccak
        # coincidence, so this is disjoint and must not be flagged.
        src = """
        contract M {
            uint256 public total;
            mapping(address => uint256) public balances;
            function poke(uint256 v) external { assembly { sstore(0x00, v) } }
        }
        """
        shapes = [i.shape for i in find_alias_issues([("src/T.sol", src)])]
        assert "assembly-slot-aliases-declared" in shapes  # slot 0 IS `total`
        assert shapes.count("assembly-slot-aliases-declared") == 1  # not the mapping

    def test_an_opaque_assembly_slot_is_not_a_finding(self):
        # The Houdini discipline (#3093): what the domain cannot reduce is a
        # lead to confirm, never a silent finding. A computed slot that does not
        # reduce must not be guessed into an alias either way.
        src = """
        contract Opaque {
            uint256 public total;
            function poke(uint256 v) external { assembly { sstore(add(shl(1, v), 7), v) } }
        }
        """
        assert find_alias_issues([("src/T.sol", src)]) == []

    def test_every_finding_carries_the_keccak_assumption(self):
        # Disjointness here is always modulo keccak. A verdict that did not say
        # so would read as a proof it is not. (#3352)
        for _shape, bad, _good in _CASES:
            for issue in find_alias_issues([("src/T.sol", bad)]):
                assert KECCAK_INJECTIVITY in issue.assumptions


class TestStaticAnalysisFold:
    def test_findings_land_in_static_analysis(self):
        findings = scan_findings([("src/T.sol", BAD_PROXY)])
        assert findings
        data = fold_into_static_analysis(None, findings)
        [run] = data["runs"]
        assert run["tool"] == "slot-alias-scan"
        assert run["findings"][0]["description"].startswith("[storage-aliasing]")

    def test_fold_appends_to_an_existing_artifact(self):
        existing = {"runs": [{"tool": "other-scan", "findings": []}]}
        data = fold_into_static_analysis(
            existing, scan_findings([("src/T.sol", BAD_GAP)]))
        assert [r["tool"] for r in data["runs"]] == ["other-scan", "slot-alias-scan"]
        assert existing["runs"] == [{"tool": "other-scan", "findings": []}]


class TestGracefulDegradation:
    @pytest.mark.parametrize("bad", [
        None, [], [None], [("only-one-element",)], [("src/T.sol", None)],
        [("src/T.sol", 42)], "not-a-list", [("src/T.sol", "contract Broken {")],
    ])
    def test_malformed_input_does_not_crash(self, bad):
        assert isinstance(find_alias_issues(bad), list)

    def test_fold_tolerates_a_non_dict_existing(self):
        assert "runs" in fold_into_static_analysis("nonsense", [])
