"""Golden fixtures and wiring tests for the attested-settlement-scan pass."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

from audit_core.cli import main
from audit_core.phases.p3_automated_triage.attested_settlement_scan import (
    find_attested_settlement_issues,
)

# Bad: the live settlement root is swapped instantly with no timelock / delay —
# whoever holds the setter retroactively dilutes or redirects accrued balances.
BAD_ROOT_NO_TIMELOCK = """
contract Airdrop {
    bytes32 public merkleRoot;
    address public owner;
    function setMerkleRoot(bytes32 newRoot) external {
        require(msg.sender == owner, "not owner");
        merkleRoot = newRoot;
    }
}
"""

# Bad: the claim verifies the proof over `account` but pays msg.sender —
# anyone can relay a valid proof and divert the payout.
BAD_CLAIM_REDIRECT = """
contract Distributor {
    bytes32 public merkleRoot;
    IERC20 public token;
    mapping(uint256 => bool) public claimed;
    function claim(
        uint256 index, address account, uint256 amount, bytes32[] calldata proof
    ) external {
        require(!claimed[index], "claimed");
        bytes32 leaf = keccak256(abi.encodePacked(index, account, amount));
        require(MerkleProof.verify(proof, merkleRoot, leaf), "bad proof");
        claimed[index] = true;
        token.transfer(msg.sender, amount);
    }
}
"""

# Bad: the settlement root is mutable, but the claim marks the leaf spent by
# index alone (not scoped to the root) — the same leaf replays under a new root.
BAD_NULLIFIER_INDEX_ONLY = """
contract RewardDistributor {
    bytes32 public merkleRoot;
    bytes32 public pendingRoot;
    address public owner;
    IERC20 public token;
    mapping(uint256 => bool) public claimed;
    function updateMerkleRoot(bytes32 newRoot) external {
        require(msg.sender == owner);
        require(block.timestamp > activationTime, "staged");
        merkleRoot = newRoot;
    }
    function claim(
        uint256 index, address account, uint256 amount, bytes32[] calldata proof
    ) external {
        require(!claimed[index], "claimed");
        bytes32 leaf = keccak256(abi.encodePacked(index, account, amount));
        require(MerkleProof.verify(proof, merkleRoot, leaf), "bad proof");
        claimed[index] = true;
        token.transfer(account, amount);
    }
}
"""

# Bad: unclaimed funds swept out with no grace period / deadline — can seize a
# still-valid claim before its earner submits.
BAD_SWEEP_NO_DEADLINE = """
contract Payout {
    bytes32 public merkleRoot;
    IERC20 public token;
    address public treasury;
    function sweepUnclaimed() external {
        token.transfer(treasury, token.balanceOf(address(this)));
    }
}
"""

# Good: a correctly-built distributor — the root swap is staged behind a delay,
# the claim pays the proof-committed earner, the nullifier is scoped to the root
# (nested mapping), and the sweep is gated on the claim window having closed.
GOOD_DISTRIBUTOR = """
contract SafeDistributor {
    bytes32 public merkleRoot;
    bytes32 public pendingRoot;
    uint256 public activationTime;
    uint256 public claimDeadline;
    address public owner;
    address public treasury;
    IERC20 public token;
    mapping(bytes32 => mapping(uint256 => bool)) public claimed;

    function queueRoot(bytes32 newRoot) external {
        require(msg.sender == owner, "not owner");
        pendingRoot = newRoot;
        activationTime = block.timestamp + 2 days;
    }

    function updateMerkleRoot() external {
        require(block.timestamp >= activationTime, "timelock");
        merkleRoot = pendingRoot;
    }

    function claim(
        uint256 index, address account, uint256 amount, bytes32[] calldata proof
    ) external {
        require(!claimed[merkleRoot][index], "claimed");
        bytes32 leaf = keccak256(abi.encodePacked(index, account, amount));
        require(MerkleProof.verify(proof, merkleRoot, leaf), "bad proof");
        claimed[merkleRoot][index] = true;
        token.safeTransfer(account, amount);
    }

    function sweepUnclaimed() external {
        require(block.timestamp > claimDeadline, "window open");
        token.transfer(treasury, token.balanceOf(address(this)));
    }
}
"""

# Not an attested-settlement / distributor surface at all.
NOT_DISTRIBUTOR = """
contract Token {
    function transfer(address to, uint256 a) external { bal[to] += a; }
}
"""


def _shapes(src: str) -> set[str]:
    return {i.shape for i in find_attested_settlement_issues([("C.sol", src)])}


def test_root_swappable_no_timelock_flagged():
    assert "attested-root-swappable-no-timelock" in _shapes(BAD_ROOT_NO_TIMELOCK)


def test_claim_redirect_flagged():
    assert "attested-claim-redirect" in _shapes(BAD_CLAIM_REDIRECT)


def test_replayable_nullifier_flagged():
    assert "attested-claim-replayable-nullifier" in _shapes(
        BAD_NULLIFIER_INDEX_ONLY)


def test_sweep_no_deadline_flagged():
    assert "attested-sweep-no-deadline" in _shapes(BAD_SWEEP_NO_DEADLINE)


def test_timelocked_root_not_flagged():
    # The staged/timelocked root swap is not retroactive-rug material.
    assert "attested-root-swappable-no-timelock" not in _shapes(GOOD_DISTRIBUTOR)


def test_earner_bound_claim_not_flagged():
    # Paying the proof-committed `account` is not a redirect.
    assert "attested-claim-redirect" not in _shapes(GOOD_DISTRIBUTOR)


def test_root_scoped_nullifier_not_flagged():
    # A (root, index)-scoped nullifier is reset by a root update — no replay.
    assert "attested-claim-replayable-nullifier" not in _shapes(GOOD_DISTRIBUTOR)


def test_deadline_gated_sweep_not_flagged():
    assert "attested-sweep-no-deadline" not in _shapes(GOOD_DISTRIBUTOR)


def test_good_distributor_quiet():
    assert _shapes(GOOD_DISTRIBUTOR) == set()


def test_non_distributor_ignored():
    assert _shapes(NOT_DISTRIBUTOR) == set()


def test_immutable_root_claim_no_false_replay():
    # BAD_CLAIM_REDIRECT has an index-only nullifier but no root setter, so the
    # root is immutable — the replay-across-roots shape must not fire there.
    assert "attested-claim-replayable-nullifier" not in _shapes(
        BAD_CLAIM_REDIRECT)


# --- comment / string stripping (no strip_noncode → false neg/pos) ----------

# Bad: still an instant, timelock-free root swap — the only "delay"/"queue"
# tokens live in a comment and a revert string, so a raw-body match would
# wrongly suppress the High attested-root-swappable-no-timelock finding.
BAD_ROOT_TIMELOCK_WORD_IN_COMMENT = """
contract Airdrop {
    bytes32 public merkleRoot;
    address public owner;
    function setMerkleRoot(bytes32 newRoot) external {
        require(msg.sender == owner, "not owner");
        // no delay / queue / timelock here, the swap is immediate
        merkleRoot = newRoot;
    }
}
"""

BAD_ROOT_TIMELOCK_WORD_IN_STRING = """
contract Airdrop {
    bytes32 public merkleRoot;
    address public owner;
    function setMerkleRoot(bytes32 newRoot) external {
        require(msg.sender == owner, "queue the root via governance first");
        merkleRoot = newRoot;
    }
}
"""

# Bad: an ungated sweep whose only "deadline" token is a TODO comment — a
# raw-body match would wrongly suppress attested-sweep-no-deadline.
BAD_SWEEP_DEADLINE_WORD_IN_COMMENT = """
contract Payout {
    bytes32 public merkleRoot;
    IERC20 public token;
    address public treasury;
    function sweepUnclaimed() external {
        // TODO: add a deadline / claimWindow gate before mainnet
        token.transfer(treasury, token.balanceOf(address(this)));
    }
}
"""

# Bad: mutable root + index-only nullifier (a real replay), but a comment
# mentions `claimed[root][index]`; a raw-body match on the root-scoped-nullifier
# pattern would wrongly suppress attested-claim-replayable-nullifier.
BAD_NULLIFIER_ROOT_SCOPE_IN_COMMENT = """
contract RewardDistributor {
    bytes32 public merkleRoot;
    address public owner;
    IERC20 public token;
    mapping(uint256 => bool) public claimed;
    function setMerkleRoot(bytes32 newRoot) external {
        require(msg.sender == owner);
        merkleRoot = newRoot;
    }
    function claim(
        uint256 index, address account, uint256 amount, bytes32[] calldata proof
    ) external {
        require(!claimed[index], "claimed");
        bytes32 leaf = keccak256(abi.encodePacked(index, account, amount));
        require(MerkleProof.verify(proof, merkleRoot, leaf), "bad proof");
        // future: scope to claimed[root][index] so a root swap resets replay
        claimed[index] = true;
        token.transfer(account, amount);
    }
}
"""

# Good: a setter that never assigns the live root — the only `root =` is in a
# comment. A raw-body match on the root-assign pattern would misfire a High.
COMMENTED_ROOT_ASSIGN_NO_SWAP = """
contract Proposer {
    bytes32 public merkleRoot;
    event RootProposed(bytes32 r);
    function commitRoot(bytes32 newRoot) external {
        // this does not set the live root = it only proposes it off-chain
        emit RootProposed(newRoot);
    }
}
"""


def test_comment_timelock_word_does_not_suppress_root_swap():
    # "delay"/"queue" inside a comment must not hide the High root-swap finding.
    assert "attested-root-swappable-no-timelock" in _shapes(
        BAD_ROOT_TIMELOCK_WORD_IN_COMMENT)


def test_string_timelock_word_does_not_suppress_root_swap():
    # "queue" inside a revert string must not hide the High root-swap finding.
    assert "attested-root-swappable-no-timelock" in _shapes(
        BAD_ROOT_TIMELOCK_WORD_IN_STRING)


def test_comment_deadline_word_does_not_suppress_sweep():
    assert "attested-sweep-no-deadline" in _shapes(
        BAD_SWEEP_DEADLINE_WORD_IN_COMMENT)


def test_comment_root_scope_does_not_suppress_replay():
    assert "attested-claim-replayable-nullifier" in _shapes(
        BAD_NULLIFIER_ROOT_SCOPE_IN_COMMENT)


def test_commented_root_assign_no_false_root_swap():
    # A `root =` that lives only in a comment must not trip the root-swap High.
    assert "attested-root-swappable-no-timelock" not in _shapes(
        COMMENTED_ROOT_ASSIGN_NO_SWAP)


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "Airdrop.sol").write_text(BAD_ROOT_NO_TIMELOCK)
    return repo


def test_cli_writes_static_analysis(tmp_path, monkeypatch):
    repo = _repo(tmp_path)
    out = tmp_path / "out"
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "attested-settlement-scan", str(repo),
         "--output-dir", str(out)])
    main()
    sa = json.loads(
        (out / "p3_automated_triage" / "static-analysis.json").read_text())
    run = next(
        r for r in sa["runs"] if r["tool"] == "attested-settlement-scan")
    assert any(
        f["detector"] == "attested-root-swappable-no-timelock"
        for f in run["findings"])


def test_mcp_tool_folds(tmp_path):
    from audit_core.mcp_server import attested_settlement_scan

    repo = _repo(tmp_path)
    out = tmp_path / "out"
    payload = asyncio.run(attested_settlement_scan(str(repo), str(out)))
    assert any(
        r["tool"] == "attested-settlement-scan" for r in payload["runs"])
