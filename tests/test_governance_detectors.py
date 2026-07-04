"""Golden fixtures for the governance / flash-loan detectors (#382)."""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.governance_scan import (
    find_governance_issues,
)

LIVE_BALANCE = """
contract Gov {
    mapping(uint256 => uint256) public proposalVotes;
    function castVote(uint256 proposalId, bool support) external {
        uint256 weight = token.balanceOf(msg.sender);
        proposalVotes[proposalId] += weight;
    }
}
"""

SNAPSHOT_VOTING = """
contract Gov {
    mapping(uint256 => uint256) public proposalVotes;
    function castVote(uint256 proposalId, bool support) external {
        uint256 weight = token.getPastVotes(msg.sender, proposalSnapshot[proposalId]);
        proposalVotes[proposalId] += weight;
    }
}
"""

DOUBLE_EXEC = """
contract Gov {
    struct Proposal { address target; bytes data; }
    mapping(uint256 => Proposal) public proposals;
    function execute(uint256 proposalId) external {
        Proposal storage p = proposals[proposalId];
        (bool ok, ) = p.target.call(p.data);
        require(ok);
    }
}
"""

GUARDED_EXEC = """
contract Gov {
    struct Proposal { address target; bytes data; bool executed; }
    mapping(uint256 => Proposal) public proposals;
    function execute(uint256 proposalId) external {
        Proposal storage p = proposals[proposalId];
        require(!p.executed, "done");
        p.executed = true;
        (bool ok, ) = p.target.call(p.data);
        require(ok);
    }
}
"""

# Not governance at all.
NOT_GOV = """
contract Token {
    function transfer(address to, uint256 amount) external {
        uint256 bal = balanceOf(msg.sender);
        balances[to] += amount;
    }
}
"""


def _shapes(src: str) -> set[str]:
    return {i.shape for i in find_governance_issues([("G.sol", src)])}


def test_live_balance_voting_flagged():
    assert "live-balance-voting" in _shapes(LIVE_BALANCE)


def test_snapshot_voting_quiet():
    assert "live-balance-voting" not in _shapes(SNAPSHOT_VOTING)


def test_double_execution_flagged():
    assert "proposal-double-execution" in _shapes(DOUBLE_EXEC)


def test_guarded_execution_quiet():
    assert "proposal-double-execution" not in _shapes(GUARDED_EXEC)


def test_non_governance_ignored():
    assert _shapes(NOT_GOV) == set()
