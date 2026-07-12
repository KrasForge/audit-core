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
