"""Golden fixtures and wiring tests for the checkpoint-scan pass (#1589).

Covers taxonomy rows 10.6 (checkpoint binary-search off-by-one) and 10.8
(delegation checkpoint not moved on transfer). The OZ ``Checkpoints`` /
``ERC20Votes`` reference implementations must stay quiet.
"""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

from audit_core.cli import main
from audit_core.phases.p3_automated_triage.checkpoint_scan import (
    find_checkpoint_issues,
)

# ── 10.6 checkpoint binary-search off-by-one ────────────────────────────────

# Good: the OZ `ERC20Votes._checkpointsLookup` upper-lookup — strict `>`,
# `low = mid + 1`, `high = mid`, and a `high == 0 ? 0 : ...` empty-history guard.
GOOD_LOOKUP = """
contract Good {
    struct Checkpoint { uint32 fromBlock; uint224 votes; }
    mapping(address => Checkpoint[]) private _checkpoints;

    function _checkpointsLookup(Checkpoint[] storage ckpts, uint256 blockNumber)
        private view returns (uint256)
    {
        uint256 high = ckpts.length;
        uint256 low = 0;
        while (low < high) {
            uint256 mid = (low + high) / 2;
            if (ckpts[mid].fromBlock > blockNumber) {
                high = mid;
            } else {
                low = mid + 1;
            }
        }
        return high == 0 ? 0 : ckpts[high - 1].votes;
    }
}
"""

# Bad: non-strict `>=` boundary comparator — a query on a checkpoint block picks
# the wrong side.
BAD_NONSTRICT = """
contract BadCmp {
    struct Checkpoint { uint32 fromBlock; uint224 votes; }
    function getPastVotes(Checkpoint[] storage ckpts, uint256 blockNumber)
        internal view returns (uint256)
    {
        uint256 high = ckpts.length;
        uint256 low = 0;
        while (low < high) {
            uint256 mid = (low + high) / 2;
            if (ckpts[mid].fromBlock >= blockNumber) {
                high = mid;
            } else {
                low = mid + 1;
            }
        }
        return high == 0 ? 0 : ckpts[high - 1].votes;
    }
}
"""

# Bad: `low = mid` drops the `+ 1`.
BAD_LOW_EQ_MID = """
contract BadLow {
    struct Checkpoint { uint32 fromBlock; uint224 votes; }
    function _checkpointsLookup(Checkpoint[] storage ckpts, uint256 blockNumber)
        private view returns (uint256)
    {
        uint256 high = ckpts.length;
        uint256 low = 0;
        while (low < high) {
            uint256 mid = (low + high) / 2;
            if (ckpts[mid].fromBlock > blockNumber) {
                high = mid;
            } else {
                low = mid;
            }
        }
        return high == 0 ? 0 : ckpts[high - 1].votes;
    }
}
"""

# Bad: empty-history dereference `ckpts[high - 1]` with no `high == 0` guard.
BAD_NO_EMPTY_GUARD = """
contract BadEmpty {
    struct Checkpoint { uint32 fromBlock; uint224 votes; }
    function getPriorVotes(Checkpoint[] storage ckpts, uint256 blockNumber)
        internal view returns (uint256)
    {
        uint256 high = ckpts.length;
        uint256 low = 0;
        while (low < high) {
            uint256 mid = (low + high) / 2;
            if (ckpts[mid].fromBlock > blockNumber) {
                high = mid;
            } else {
                low = mid + 1;
            }
        }
        return ckpts[high - 1].votes;
    }
}
"""

# ── 10.8 delegation checkpoint not moved on transfer ────────────────────────

# Good: OZ `ERC20Votes` — the `_afterTokenTransfer` hook moves the voting power.
GOOD_VOTES = """
contract GoodVotes {
    struct Checkpoint { uint32 fromBlock; uint224 votes; }
    mapping(address => address) private _delegates;
    mapping(address => Checkpoint[]) private _checkpoints;

    function delegates(address account) public view returns (address) {
        return _delegates[account];
    }

    function delegate(address delegatee) public {
        _delegate(msg.sender, delegatee);
    }

    function _delegate(address delegator, address delegatee) internal {
        address current = _delegates[delegator];
        _delegates[delegator] = delegatee;
        _moveVotingPower(current, delegatee, _balanceOf(delegator));
    }

    function _afterTokenTransfer(address from, address to, uint256 amount) internal {
        super._afterTokenTransfer(from, to, amount);
        _moveVotingPower(delegates(from), delegates(to), amount);
    }

    function _moveVotingPower(address src, address dst, uint256 amount) private {
        _writeCheckpoint(_checkpoints[src], amount);
        _writeCheckpoint(_checkpoints[dst], amount);
    }

    function _writeCheckpoint(Checkpoint[] storage ckpts, uint256 amount) private {}
    function _balanceOf(address a) internal view returns (uint256) { return 0; }
}
"""

# Bad: overrides the transfer hook but never moves the delegatee's checkpoint.
BAD_HOOK_NO_MOVE = """
contract BadHook {
    struct Checkpoint { uint32 fromBlock; uint224 votes; }
    mapping(address => address) private _delegates;
    mapping(address => Checkpoint[]) private _checkpoints;

    function delegate(address delegatee) public {
        _delegates[msg.sender] = delegatee;
    }

    function _afterTokenTransfer(address from, address to, uint256 amount) internal {
        super._afterTokenTransfer(from, to, amount);
        _lastMoved = block.timestamp;
    }

    function _moveVotingPower(address src, address dst, uint256 amount) private {
        _writeCheckpoint(_checkpoints[src], amount);
    }

    function _writeCheckpoint(Checkpoint[] storage ckpts, uint256 amount) private {}
    uint256 private _lastMoved;
}
"""

# Bad: same but on the v5 `_update` hook.
BAD_UPDATE_NO_MOVE = """
contract BadUpdate {
    struct Checkpoint { uint32 fromBlock; uint224 votes; }
    mapping(address => address) private _delegates;

    function delegate(address delegatee) public {
        _delegates[msg.sender] = delegatee;
    }

    function _update(address from, address to, uint256 value) internal {
        super._update(from, to, value);
    }

    function _moveDelegateVotes(address src, address dst, uint256 amount) private {}
}
"""

# Bad: delegation is defined but there is no transfer hook at all, so a plain
# transfer never moves the checkpoint.
BAD_NO_HOOK = """
contract BadNoHook {
    struct Checkpoint { uint32 fromBlock; uint224 votes; }
    mapping(address => address) private _delegates;
    mapping(address => Checkpoint[]) private _checkpoints;

    function delegate(address delegatee) public {
        address current = _delegates[msg.sender];
        _delegates[msg.sender] = delegatee;
        _moveVotingPower(current, delegatee, 1);
    }

    function _moveVotingPower(address src, address dst, uint256 amount) private {
        _writeCheckpoint(_checkpoints[src], amount);
        _writeCheckpoint(_checkpoints[dst], amount);
    }

    function _writeCheckpoint(Checkpoint[] storage ckpts, uint256 amount) private {}
}
"""

# Not a checkpoint / votes contract at all.
NOT_VOTES = """
contract Plain {
    function transfer(address to, uint256 a) external { bal[to] += a; }
}
"""


def _shapes(src: str) -> set[str]:
    return {i.shape for i in find_checkpoint_issues([("C.sol", src)])}


# -- 10.6 --------------------------------------------------------------------

def test_nonstrict_comparator_flagged():
    assert "checkpoint-binary-search-offbyone" in _shapes(BAD_NONSTRICT)


def test_low_eq_mid_flagged():
    assert "checkpoint-binary-search-offbyone" in _shapes(BAD_LOW_EQ_MID)


def test_missing_empty_guard_flagged():
    assert "checkpoint-binary-search-offbyone" in _shapes(BAD_NO_EMPTY_GUARD)


def test_oz_lookup_quiet():
    assert _shapes(GOOD_LOOKUP) == set()


# -- 10.8 --------------------------------------------------------------------

def test_hook_without_move_flagged():
    assert "delegation-not-moved-on-transfer" in _shapes(BAD_HOOK_NO_MOVE)


def test_update_without_move_flagged():
    assert "delegation-not-moved-on-transfer" in _shapes(BAD_UPDATE_NO_MOVE)


def test_delegation_without_hook_flagged():
    assert "delegation-not-moved-on-transfer" in _shapes(BAD_NO_HOOK)


def test_oz_votes_quiet():
    assert _shapes(GOOD_VOTES) == set()


def test_non_votes_ignored():
    assert _shapes(NOT_VOTES) == set()


# -- wiring ------------------------------------------------------------------

def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "Votes.sol").write_text(BAD_HOOK_NO_MOVE)
    (repo / "src" / "Lookup.sol").write_text(BAD_NONSTRICT)
    return repo


def test_cli_writes_static_analysis(tmp_path, monkeypatch):
    repo = _repo(tmp_path)
    out = tmp_path / "out"
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "checkpoint-scan", str(repo), "--output-dir", str(out)])
    main()
    sa = json.loads(
        (out / "p3_automated_triage" / "static-analysis.json").read_text())
    run = next(r for r in sa["runs"] if r["tool"] == "checkpoint-scan")
    detectors = {f["detector"] for f in run["findings"]}
    assert "delegation-not-moved-on-transfer" in detectors
    assert "checkpoint-binary-search-offbyone" in detectors


def test_mcp_tool_folds(tmp_path):
    from audit_core.mcp_server import checkpoint_scan

    repo = _repo(tmp_path)
    out = tmp_path / "out"
    payload = asyncio.run(checkpoint_scan(str(repo), str(out)))
    assert any(r["tool"] == "checkpoint-scan" for r in payload["runs"])
