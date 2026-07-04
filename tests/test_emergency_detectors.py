"""Golden fixtures for the emergency-stop detectors (#425)."""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.emergency_scan import (
    find_emergency_issues,
)

ONE_WAY_PAUSE = """
contract C {
    function pause() external onlyOwner {
        _pause();
    }
}
"""

PAUSE_AND_UNPAUSE = """
contract C {
    function pause() external onlyOwner {
        _pause();
    }
    function unpause() external onlyOwner {
        _unpause();
    }
}
"""

UNPROTECTED_PAUSE = """
contract C {
    function pause() external {
        _pause();
    }
    function unpause() external onlyOwner {
        _unpause();
    }
}
"""

GUARDED_PAUSE = """
contract C {
    function pause() external onlyRole(PAUSER_ROLE) {
        _pause();
    }
    function unpause() external onlyRole(PAUSER_ROLE) {
        _unpause();
    }
}
"""


def _shapes(src: str) -> set[str]:
    return {i.shape for i in find_emergency_issues([("C.sol", src)])}


def test_pause_without_unpause_flagged():
    assert "pause-without-unpause" in _shapes(ONE_WAY_PAUSE)


def test_pause_and_unpause_quiet():
    assert "pause-without-unpause" not in _shapes(PAUSE_AND_UNPAUSE)


def test_unprotected_pause_flagged():
    assert "unprotected-pause" in _shapes(UNPROTECTED_PAUSE)


def test_guarded_pause_quiet():
    assert _shapes(GUARDED_PAUSE) == set()
