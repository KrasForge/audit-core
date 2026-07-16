"""Regression fixtures for randomness_scan's FN/FP fixes (#1903).

Complements the golden set in ``test_randomness_detectors.py``:
  * blockhash cast used as an RNG seed with the modulo on a *later* line;
  * keccak256 of block data spanning multiple lines;
  * ``block.number`` co-occurring with an *unrelated* numeric divide (FP).
"""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.randomness_scan import (
    find_randomness_issues,
    scan_findings,
)


def _shapes(src: str) -> set[str]:
    return {i.shape for i in find_randomness_issues([("C.sol", src)])}


def _weak(src: str) -> list:
    return [i for i in find_randomness_issues([("C.sol", src)])
            if i.shape == "weak-randomness"]


# -- FN: blockhash cast seed, modulo on a later line -------------------------

BLOCKHASH_CAST = """
contract Raffle {
    function draw(uint256 n) external view returns (uint256) {
        uint256 rand = uint256(blockhash(block.number - 1));
        return rand % n;
    }
}
"""


def test_blockhash_cast_seed_flagged():
    # Before the fix the blockhash line had neither keccak256 nor `%`, and the
    # `%` sat a line below, so the whole seed was missed.
    assert "weak-randomness" in _shapes(BLOCKHASH_CAST)


def test_blockhash_cast_anchored_to_cast_line():
    issues = _weak(BLOCKHASH_CAST)
    assert issues
    assert any("blockhash" in i.snippet for i in issues)


# -- FN: keccak256 of block data spanning several lines ----------------------

KECCAK_MULTILINE = """
contract Lotto {
    function pick() external view returns (uint256) {
        uint256 seed = uint256(keccak256(abi.encodePacked(
            block.timestamp,
            block.number
        )));
        return seed;
    }
}
"""


def test_keccak_block_multiline_flagged():
    # keccak256( opener and the block.* source are on different lines, so the
    # per-line pass never saw them together.
    assert "weak-randomness" in _shapes(KECCAK_MULTILINE)


def test_keccak_multiline_no_duplicate_on_single_line():
    # A same-line keccak-of-block must yield exactly one weak-randomness finding
    # (the cross-line pass must not double-report it).
    src = """
contract G {
    function r() external view returns (uint256) {
        return uint256(keccak256(abi.encode(block.timestamp))) % 100;
    }
}
"""
    assert len(_weak(src)) == 1


# -- FP: block.number co-occurring with an unrelated numeric divide ----------

BLOCKNUM_FP = """
contract C {
    function f(uint256 x) external view returns (uint256) {
        if (block.number > 0) return x / 4;
        return x;
    }
}
"""


def test_block_number_unrelated_divide_not_flagged():
    # `/ 4` is unrelated to block.number; the co-occurrence must not fire.
    assert "block-number-as-clock" not in _shapes(BLOCKNUM_FP)


def test_block_number_real_clock_still_flagged():
    # Guard against over-tightening: a genuine per-block time assumption still
    # trips the detector.
    src = """
contract V {
    function elapsed() external view returns (uint256) {
        return (block.number - start) * 12;
    }
}
"""
    assert "block-number-as-clock" in _shapes(src)


def test_block_number_direct_operand_flagged():
    src = """
contract V {
    function secs() external view returns (uint256) {
        return block.number * 12;
    }
}
"""
    assert "block-number-as-clock" in _shapes(src)


# -- comment / string stripping still applies to the new patterns ------------

def test_blockhash_cast_in_comment_quiet():
    src = """
contract C {
    // uint256 rand = uint256(blockhash(block.number - 1));
    function ok() external pure {}
}
"""
    assert _shapes(src) == set()


def test_keccak_multiline_in_block_comment_quiet():
    src = """
contract C {
    /* uint256 seed = uint256(keccak256(abi.encodePacked(
        block.timestamp,
        block.number
    ))); */
    function ok() external pure {}
}
"""
    assert _shapes(src) == set()


# -- the new detection folds into the static-analysis output -----------------

def test_scan_findings_blockhash_cast_high_severity():
    findings = scan_findings([("C.sol", BLOCKHASH_CAST)])
    weak = [f for f in findings if f.detector == "weak-randomness"]
    assert weak
    assert weak[0].severity == "high"
    assert weak[0].description.startswith("[randomness-time]")
