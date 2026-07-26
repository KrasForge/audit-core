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


# -- #1899 regression: defer-to-votes-aware-super is not a finding -----------

# FP: a thin subclass overrides the OZ v5 `_update` hook but only chains
# `super._update(...)` (the required `override(ERC20, ERC20Votes)` pattern where
# `ERC20Votes._update` moves the delegated voting power). It holds a bare
# `checkpoints` member but implements no move machinery of its own, so the move
# is legitimately deferred to the parent — must stay quiet.
SUB_DEFERS_TO_SUPER = """
contract SubVotes is ERC20, ERC20Votes {
    mapping(address => uint256) public checkpoints;

    function delegate(address delegatee) public override {
        super.delegate(delegatee);
    }

    function _update(address from, address to, uint256 value)
        internal override(ERC20, ERC20Votes)
    {
        super._update(from, to, value);
    }
}
"""

# FP: a thin subclass that inherits ERC20Votes, defines `delegate`, holds a bare
# `checkpoints` member, and overrides no transfer hook at all — the inherited
# votes-aware parent supplies the move-on-transfer hook. Must stay quiet.
SUB_NO_HOOK_INHERITS = """
contract ThinNoHook is ERC20Votes {
    mapping(address => uint256) public checkpoints;

    function delegate(address delegatee) public override {
        super.delegate(delegatee);
    }
}
"""

# Still a bug: the contract implements its own move machinery (`_moveVotingPower`)
# yet its `_update` hook only chains `super._update` and never calls the move — a
# real vote-corruption bug, not a deferral. Must stay flagged.
OWN_MACHINERY_SUPER_ONLY = """
contract OwnVotes {
    mapping(address => uint256) public checkpoints;
    mapping(address => address) private _delegates;

    function delegate(address d) public { _delegates[msg.sender] = d; }

    function _update(address from, address to, uint256 value) internal {
        super._update(from, to, value);
    }

    function _moveVotingPower(address s, address d, uint256 a) private {}
}
"""

# A correct strict-`>` lookup whose *comment* mentions the wrong `>= blockNumber`
# comparator. Comment stripping must keep it quiet (no comment-driven FP).
COMMENT_NONSTRICT = """
contract CommentGood {
    struct Checkpoint { uint32 fromBlock; uint224 votes; }
    function _checkpointsLookup(Checkpoint[] storage ckpts, uint256 blockNumber)
        private view returns (uint256)
    {
        uint256 high = ckpts.length;
        uint256 low = 0;
        while (low < high) {
            uint256 mid = (low + high) / 2;
            // earlier drafts wrongly used ckpts[mid].fromBlock >= blockNumber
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


def test_super_defer_subclass_quiet():
    assert _shapes(SUB_DEFERS_TO_SUPER) == set()


def test_no_hook_inheriting_subclass_quiet():
    assert _shapes(SUB_NO_HOOK_INHERITS) == set()


def test_own_machinery_super_only_still_flagged():
    assert "delegation-not-moved-on-transfer" in _shapes(OWN_MACHINERY_SUPER_ONLY)


def test_comment_nonstrict_comparator_not_flagged():
    assert _shapes(COMMENT_NONSTRICT) == set()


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


# -- #2567 regression: the comparator is judged with the branch it drives -----

# FP: the mirror image of the OZ upper-lookup — `if (key <= q) low = mid + 1;
# else high = mid;` — is the same search written the other way round and returns
# the identical index. Judging the comparator on its own flagged it as an
# off-by-one. Must stay quiet.
MIRRORED_LOOKUP = """
contract Mirrored {
    struct Checkpoint { uint32 fromBlock; uint224 votes; }

    function _checkpointsLookup(Checkpoint[] storage ckpts, uint256 blockNumber)
        private view returns (uint256)
    {
        uint256 high = ckpts.length;
        uint256 low = 0;
        while (low < high) {
            uint256 mid = (low + high) / 2;
            if (ckpts[mid].fromBlock <= blockNumber) {
                low = mid + 1;
            } else {
                high = mid;
            }
        }
        return high == 0 ? 0 : ckpts[high - 1].votes;
    }
}
"""

# Still a bug, written without braces: the non-strict `>=` drives `high = mid`,
# so the checkpoint written at exactly `blockNumber` is dropped. Must stay flagged.
BAD_NONSTRICT_BRACELESS = """
contract BadCmpBraceless {
    struct Checkpoint { uint32 fromBlock; uint224 votes; }

    function getPastVotes(Checkpoint[] storage ckpts, uint256 blockNumber)
        internal view returns (uint256)
    {
        uint256 high = ckpts.length;
        uint256 low = 0;
        while (low < high) {
            uint256 mid = (low + high) / 2;
            if (ckpts[mid].fromBlock >= blockNumber) high = mid;
            else low = mid + 1;
        }
        return high == 0 ? 0 : ckpts[high - 1].votes;
    }
}
"""


def test_mirrored_upper_lookup_quiet():
    # `if (fromBlock <= blockNumber) low = mid + 1; else high = mid;` is logically
    # identical to the OZ reference, but the comparator was matched anywhere in the
    # function without checking which branch it drove, so a correct checkpoint
    # search was reported as a high-severity off-by-one. (#2567)
    assert _shapes(MIRRORED_LOOKUP) == set()


def test_nonstrict_driving_upper_still_flagged_braceless():
    # The narrowing fix must not silence the real bug: a non-strict `>=` guarding
    # `high = mid` drops the checkpoint at exactly `blockNumber`, brace-less
    # branches included. (#2567)
    assert "checkpoint-binary-search-offbyone" in _shapes(BAD_NONSTRICT_BRACELESS)


# -- #2568 regression: an abstract votes base is not a missing hook -----------

# FP: OZ v5 `contracts/governance/utils/Votes.sol`, the canonical ERC-5805 base.
# It owns delegation and the checkpoint machinery but holds no token balances —
# it defines `_transferVotingUnits` for the derived token's `_update` to call and
# leaves `_getVotingUnits` abstract. The hook lives in `ERC20Votes.sol`, a
# different file, so its absence here is the design. Must stay quiet.
OZ_V5_VOTES_BASE = """
abstract contract Votes is Context, EIP712, Nonces, IERC5805 {
    mapping(address account => address) private _delegatee;
    mapping(address delegatee => Checkpoints.Trace208) private _delegateCheckpoints;

    function delegates(address account) public view virtual returns (address) {
        return _delegatee[account];
    }

    function delegate(address delegatee) public virtual {
        address account = _msgSender();
        _delegate(account, delegatee);
    }

    function _delegate(address account, address delegatee) internal virtual {
        address oldDelegate = delegates(account);
        _delegatee[account] = delegatee;
        _moveDelegateVotes(oldDelegate, delegatee, _getVotingUnits(account));
    }

    function _transferVotingUnits(address from, address to, uint256 amount)
        internal virtual
    {
        _moveDelegateVotes(delegates(from), delegates(to), amount);
    }

    function _moveDelegateVotes(address from, address to, uint256 amount) private {
        _push(_delegateCheckpoints[from], _subtract, SafeCast.toUint208(amount));
    }

    function _writeCheckpoint(uint256 amount) private {}

    function _getVotingUnits(address) internal view virtual returns (uint256);
}
"""

# Still a bug: this contract only *calls* `_transferVotingUnits` (it defines no
# such primitive and no abstract voting-unit accessor), so it is the consumer, not
# an abstract base — delegation with no move-on-transfer hook stays flagged.
CALLS_TRANSFER_UNITS_NO_HOOK = """
contract CallsUnits {
    struct Checkpoint { uint32 fromBlock; uint224 votes; }
    mapping(address => address) private _delegates;
    mapping(address => Checkpoint[]) private _checkpoints;
    mapping(address => uint256) private _balances;

    function delegate(address delegatee) public {
        _delegates[msg.sender] = delegatee;
        _transferVotingUnits(msg.sender, delegatee, _balances[msg.sender]);
    }

    function _writeCheckpoint(Checkpoint[] storage ckpts, uint256 a) private {}
}
"""


def test_oz_v5_votes_base_quiet():
    # Rule 10.8b fired on OZ v5 `Votes.sol` itself: it defines `_delegate` /
    # `_moveDelegateVotes` and deliberately exposes `_transferVotingUnits` for the
    # derived token's `_update`, which lives in `ERC20Votes.sol` — a high-severity
    # false alarm on the canonical ERC-5805 base. (#2568)
    assert _shapes(OZ_V5_VOTES_BASE) == set()


def test_calling_transfer_voting_units_without_hook_still_flagged():
    # The abstract-base carve-out keys on *defining* the primitive: a contract that
    # merely calls `_transferVotingUnits` is the consumer that owes the
    # move-on-transfer hook, so it must stay flagged. (#2568)
    assert ("delegation-not-moved-on-transfer"
            in _shapes(CALLS_TRANSFER_UNITS_NO_HOOK))
