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

PACKED_FIXED_BYTES32 = """
contract C {
    function id(uint256 x, uint256 y) external pure returns (bytes32) {
        return keccak256(abi.encodePacked(bytes32(x), bytes32(y)));
    }
}
"""

PACKED_DYNAMIC_BYTES_CAST = """
contract C {
    function id(uint256 x, uint256 y) external pure returns (bytes32) {
        return keccak256(abi.encodePacked(bytes(lib.enc(x)), bytes(lib.enc(y))));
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


def test_fixed_bytes32_casts_quiet():
    # #1063: bytes32 is fixed-width, not dynamic — packing two bytes32 casts is
    # unambiguous and must not be flagged as a collision.
    assert "encodepacked-collision" not in _shapes(PACKED_FIXED_BYTES32)


def test_dynamic_bytes_casts_flagged():
    # A dynamic `bytes(...)` cast (no trailing width) is still collision-prone.
    assert "encodepacked-collision" in _shapes(PACKED_DYNAMIC_BYTES_CAST)


def test_single_dynamic_arg_quiet():
    assert "encodepacked-collision" not in _shapes(PACKED_SINGLE_DYNAMIC)


def test_abi_encode_quiet():
    assert "encodepacked-collision" not in _shapes(ENCODE_INSTEAD)


def test_codesize_gate_flagged():
    assert "extcodesize-eoa-check" in _shapes(CODESIZE_GATE)
