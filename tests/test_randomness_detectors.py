"""Golden fixtures for the randomness / time-dependence detectors (#370)."""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.randomness_scan import (
    find_randomness_issues,
)

PREVRANDAO = """
contract Lottery {
    function draw() external view returns (uint256) {
        return uint256(block.prevrandao) % players.length;
    }
}
"""

KECCAK_SEED = """
contract Raffle {
    function pick() external view returns (uint256) {
        return uint256(keccak256(abi.encode(block.timestamp, msg.sender))) % 100;
    }
}
"""

MODULO_TIMESTAMP = """
contract Game {
    function roll() external view returns (uint256) {
        return block.timestamp % 6;
    }
}
"""

BLOCKNUM_CLOCK = """
contract Vesting {
    function elapsed() external view returns (uint256) {
        return (block.number - start) * 12;
    }
}
"""

BLOCKNUM_TIME_UNIT = """
contract Lock {
    function unlockBlock() external view returns (uint256) {
        return start + 3 days / 12;
    }
    function check() external view returns (bool) {
        return block.number > start + 7 days;
    }
}
"""

# Uses a VRF result and block.timestamp for coarse time: clean.
SAFE = """
contract Clean {
    function outcome(uint256 vrfWord) external view returns (uint256) {
        return vrfWord % players.length;
    }
    function expired(uint256 deadline) external view returns (bool) {
        return block.timestamp > deadline;
    }
}
"""


def _shapes(src: str) -> set[str]:
    return {i.shape for i in find_randomness_issues([("C.sol", src)])}


def test_prevrandao_flagged():
    assert "weak-randomness" in _shapes(PREVRANDAO)


def test_keccak_block_seed_flagged():
    assert "weak-randomness" in _shapes(KECCAK_SEED)


def test_modulo_timestamp_flagged():
    assert "weak-randomness" in _shapes(MODULO_TIMESTAMP)


def test_blocknum_arithmetic_flagged():
    assert "block-number-as-clock" in _shapes(BLOCKNUM_CLOCK)


def test_blocknum_time_unit_flagged():
    assert "block-number-as-clock" in _shapes(BLOCKNUM_TIME_UNIT)


def test_safe_is_quiet():
    assert _shapes(SAFE) == set()


# #1680: the entropy source appears only inside a block comment / string.
COMMENT_ONLY = """
contract C {
    /* return uint256(block.prevrandao) % players.length; */
    function ok() external pure {}
}
"""

STRING_ONLY = """
contract C {
    function note() external pure returns (string memory) {
        return "uint256(block.prevrandao) % n";
    }
}
"""


def test_block_comment_only_quiet():
    assert _shapes(COMMENT_ONLY) == set()


def test_string_literal_only_quiet():
    assert _shapes(STRING_ONLY) == set()
