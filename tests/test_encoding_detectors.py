"""Golden fixtures for the encoding / assembly detectors (#450)."""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.encoding_scan import (
    find_encoding_issues,
)

PACKED_COLLISION = """
contract C {
    function id(string calldata a, string calldata b) external pure returns (bytes32) {
        return keccak256(abi.encodePacked(a, b));
    }
}
"""

PACKED_SAFE_FIXED = """
contract C {
    function id(address a, uint256 n) external pure returns (bytes32) {
        return keccak256(abi.encodePacked(a, n));
    }
}
"""

PACKED_SINGLE_DYNAMIC = """
contract C {
    function id(string calldata a, uint256 n) external pure returns (bytes32) {
        return keccak256(abi.encodePacked(a, n));
    }
}
"""

ENCODE_INSTEAD = """
contract C {
    function id(string calldata a, string calldata b) external pure returns (bytes32) {
        return keccak256(abi.encode(a, b));
    }
}
"""

CODESIZE_GATE = """
contract C {
    function only_eoa(address a) external view {
        require(a.code.length == 0, "no contracts");
    }
}
"""


def _shapes(src: str) -> set[str]:
    return {i.shape for i in find_encoding_issues([("E.sol", src)])}


def test_two_dynamic_args_flagged():
    assert "encodepacked-collision" in _shapes(PACKED_COLLISION)


def test_fixed_args_quiet():
    assert "encodepacked-collision" not in _shapes(PACKED_SAFE_FIXED)


def test_single_dynamic_arg_quiet():
    assert "encodepacked-collision" not in _shapes(PACKED_SINGLE_DYNAMIC)


def test_abi_encode_quiet():
    assert "encodepacked-collision" not in _shapes(ENCODE_INSTEAD)


def test_codesize_gate_flagged():
    assert "extcodesize-eoa-check" in _shapes(CODESIZE_GATE)
