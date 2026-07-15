"""Golden fixtures and wiring tests for the transient-storage transient-scan pass."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

from audit_core.cli import main
from audit_core.phases.p3_automated_triage.transient_scan import find_transient_issues

# Bad (13.13): a TSTORE lock set to 1 and never cleared — it persists for the
# rest of the transaction, bricking later calls that check it.
BAD_LOCK_NOT_CLEARED = """
contract C {
    uint256 constant LOCK_SLOT = 0x1;
    function claim() external {
        assembly { tstore(LOCK_SLOT, 1) }
        _doWork();
    }
}
"""

# Bad (13.13): the lock is reset at the end, but an early `return` sits between
# the set and the reset — that exit path leaks the lock.
BAD_LOCK_PARTIAL_EXIT = """
contract C {
    uint256 constant GUARD_SLOT = 0x2;
    function process(uint256 x) external {
        assembly { tstore(GUARD_SLOT, 1) }
        if (x == 0) {
            return;
        }
        _run(x);
        assembly { tstore(GUARD_SLOT, 0) }
    }
}
"""

# Bad (13.14): a transient approval set and never zeroed — it stays live for
# every later call in the same tx (or a bundled multicall).
BAD_APPROVAL_SURVIVES = """
contract C {
    uint256 constant APPROVAL_SLOT = 0x3;
    function temporaryApprove(address spender, uint256 amt) external {
        assembly { tstore(APPROVAL_SLOT, amt) }
    }
}
"""

# Good: the lock is set and cleared with no early return between them.
GOOD_LOCK_CLEARED = """
contract C {
    uint256 constant LOCK_SLOT = 0x1;
    function safeClaim() external {
        assembly { tstore(LOCK_SLOT, 1) }
        _doWork();
        assembly { tstore(LOCK_SLOT, 0) }
    }
}
"""

# Good: the transient approval is scoped — set, used, then zeroed at the end of
# the operation that set it.
GOOD_APPROVAL_SCOPED = """
contract C {
    uint256 constant APPROVAL_SLOT = 0x3;
    function scopedApprove(address spender, uint256 amt) external {
        assembly { tstore(APPROVAL_SLOT, amt) }
        _spend(spender);
        assembly { tstore(APPROVAL_SLOT, 0) }
    }
}
"""

# Not a transient-storage contract at all — out of scope.
NOT_TRANSIENT = """
contract C {
    mapping(address => uint256) public bal;
    function transfer(address to, uint256 a) external { bal[to] += a; }
}
"""

# Good: the lock is set in `claim` but reset by a shared internal `_clearLock`
# helper. The reset lives in a *different* body, so a per-function view wrongly
# reads it as never-cleared (the High false positive).
CROSS_FUNCTION_HELPER_CLEAR = """
contract C {
    uint256 constant LOCK_SLOT = 0x1;
    function claim() external {
        assembly { tstore(LOCK_SLOT, 1) }
        _doWork();
        _clearLock();
    }
    function _clearLock() internal {
        assembly { tstore(LOCK_SLOT, 0) }
    }
}
"""

# Good: the classic transient-reentrancy modifier — `claim` sets the lock, the
# `unlockAtEnd` modifier zeroes it after the body runs. Modifiers are not scanned
# as `function` bodies, so the clear must be picked up file-wide.
MODIFIER_CLEAR = """
contract C {
    uint256 constant LOCK_SLOT = 0x7;
    modifier unlockAtEnd() {
        _;
        assembly { tstore(LOCK_SLOT, 0) }
    }
    function claim() external unlockAtEnd {
        assembly { tstore(LOCK_SLOT, 1) }
        _doWork();
    }
}
"""

# Bad, but the only "clear" is inside a comment — it does not actually reset the
# lock, so the not-cleared finding must still fire (comment must not create a
# phantom clear / false negative).
COMMENTED_CLEAR = """
contract C {
    uint256 constant LOCK_SLOT = 0x1;
    function claim() external {
        assembly { tstore(LOCK_SLOT, 1) }
        // tstore(LOCK_SLOT, 0)   <- commented out, does NOT clear
        _doWork();
    }
}
"""

# Good: the live lock is set and cleared; a commented-out `tstore(GHOST_SLOT, 1)`
# must not register as a phantom set (false positive).
COMMENTED_SET = """
contract C {
    uint256 constant LOCK_SLOT = 0x1;
    function safeClaim() external {
        assembly { tstore(LOCK_SLOT, 1) }
        _doWork();
        assembly { tstore(LOCK_SLOT, 0) }
        // tstore(GHOST_SLOT, 1)   <- commented out, NOT a real set
    }
}
"""

# Bad: a never-cleared lock whose function has a signature spanning several lines
# — the reported line must anchor to the `tstore`, not shift up the signature.
MULTILINE_SIG = """
contract C {
    uint256 constant LOCK_SLOT = 0x1;
    function claim(
        address a,
        uint256 b,
        uint256 c
    ) external {
        assembly { tstore(LOCK_SLOT, 1) }
        _doWork();
    }
}
"""


def _shapes(src: str) -> set[str]:
    return {i.shape for i in find_transient_issues([("C.sol", src)])}


def test_lock_not_cleared_flagged():
    assert "transient-lock-not-cleared" in _shapes(BAD_LOCK_NOT_CLEARED)


def test_lock_partial_exit_flagged():
    assert "transient-lock-cleared-on-partial-exit" in _shapes(BAD_LOCK_PARTIAL_EXIT)


def test_approval_survives_tx_flagged():
    assert "transient-approval-survives-tx" in _shapes(BAD_APPROVAL_SURVIVES)


def test_cleared_lock_quiet():
    assert _shapes(GOOD_LOCK_CLEARED) == set()


def test_scoped_approval_quiet():
    assert _shapes(GOOD_APPROVAL_SCOPED) == set()


def test_non_transient_ignored():
    assert _shapes(NOT_TRANSIENT) == set()


def test_lock_not_cleared_not_double_flagged_as_approval():
    # A plain lock must not also raise the approval-survives shape.
    assert _shapes(BAD_LOCK_NOT_CLEARED) == {"transient-lock-not-cleared"}


def test_cross_function_helper_clear_not_flagged():
    # The reset lives in a sibling `_clearLock()` helper — per-function analysis
    # must not report the lock as never-cleared (High false positive).
    assert _shapes(CROSS_FUNCTION_HELPER_CLEAR) == set()


def test_modifier_clear_not_flagged():
    # A transient-reentrancy modifier zeroes the lock after the body; the file-wide
    # clear must suppress the not-cleared finding.
    assert _shapes(MODIFIER_CLEAR) == set()


def test_commented_clear_still_flagged():
    # A `// tstore(slot, 0)` in a comment is not a real clear — the lock is still
    # never reset, so the not-cleared finding must fire (no phantom clear / FN).
    assert "transient-lock-not-cleared" in _shapes(COMMENTED_CLEAR)


def test_commented_set_not_flagged():
    # A commented-out `tstore(GHOST_SLOT, 1)` must not be read as a live set; the
    # live lock is set and cleared, so nothing should fire (no phantom set / FP).
    assert _shapes(COMMENTED_SET) == set()


def test_multiline_signature_line_accuracy():
    # The reported line must anchor to the `tstore`, not undercount the newlines
    # of a multi-line signature.
    issues = find_transient_issues([("C.sol", MULTILINE_SIG)])
    issue = next(i for i in issues if i.shape == "transient-lock-not-cleared")
    expected = MULTILINE_SIG.count(
        "\n", 0, MULTILINE_SIG.index("tstore(LOCK_SLOT, 1)")) + 1
    assert issue.line == expected


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "C.sol").write_text(BAD_LOCK_NOT_CLEARED)
    return repo


def test_cli_writes_static_analysis(tmp_path, monkeypatch):
    repo = _repo(tmp_path)
    out = tmp_path / "out"
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "transient-scan", str(repo), "--output-dir", str(out)])
    main()
    sa = json.loads(
        (out / "p3_automated_triage" / "static-analysis.json").read_text())
    run = next(r for r in sa["runs"] if r["tool"] == "transient-scan")
    assert any(
        f["detector"] == "transient-lock-not-cleared" for f in run["findings"])


def test_mcp_tool_folds(tmp_path):
    from audit_core.mcp_server import transient_scan

    repo = _repo(tmp_path)
    out = tmp_path / "out"
    payload = asyncio.run(transient_scan(str(repo), str(out)))
    assert any(r["tool"] == "transient-scan" for r in payload["runs"])
