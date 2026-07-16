"""Regression tests for governance_scan detector fixes (issue #1870).

Covers three defects:
  * Medium (false-negative): ``proposal-double-execution`` was suppressed by the
    case-insensitive substring ``executed`` appearing anywhere in the file — e.g.
    the OZ ``ProposalExecuted`` event name or a comment — making it inert on
    standard governors. The guard must be an actual executed-flag *write*, scoped
    to the function body.
  * Low (false-negative): ``has_snapshot`` was file-level, so one ``getPastVotes``
    anywhere cleared every live-``balanceOf`` function in the file.
  * Low (false-positive): the scope / detector regexes matched tokens inside
    comments and string literals (no ``strip_noncode``).
"""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.governance_scan import (
    find_governance_issues,
    scan_findings,
)


def _shapes(src: str) -> set[str]:
    return {i.shape for i in find_governance_issues([("G.sol", src)])}


def _issues(src: str):
    return find_governance_issues([("G.sol", src)])


# -- Medium: ProposalExecuted event / comment must not suppress ---------------

DOUBLE_EXEC_WITH_EVENT = """
contract Gov {
    struct Proposal { address target; bytes data; }
    mapping(uint256 => Proposal) public proposals;
    event ProposalExecuted(uint256 id);
    function execute(uint256 proposalId) external {
        Proposal storage p = proposals[proposalId];
        (bool ok, ) = p.target.call(p.data);
        require(ok);
        emit ProposalExecuted(proposalId);
    }
}
"""

DOUBLE_EXEC_WITH_COMMENT = """
contract Gov {
    struct Proposal { address target; bytes data; }
    mapping(uint256 => Proposal) public proposals;
    function execute(uint256 proposalId) external {
        // the proposal is already executed guard lives elsewhere
        Proposal storage p = proposals[proposalId];
        (bool ok, ) = p.target.call(p.data);
        require(ok);
    }
}
"""

# Reads / compares the flag but never writes it -> still double-executable.
DOUBLE_EXEC_COMPARE_ONLY = """
contract Gov {
    struct Proposal { address target; bytes data; bool executed; }
    mapping(uint256 => Proposal) public proposals;
    function execute(uint256 proposalId) external {
        Proposal storage p = proposals[proposalId];
        require(p.executed == false, "done");
        (bool ok, ) = p.target.call(p.data);
        require(ok);
    }
}
"""

# A string literal that spells an executed write must not count as a real guard.
DOUBLE_EXEC_STRING_LITERAL = """
contract Gov {
    struct Proposal { address target; bytes data; }
    mapping(uint256 => Proposal) public proposals;
    function execute(uint256 proposalId) external {
        Proposal storage p = proposals[proposalId];
        require(keccak256(bytes("executed = true")) != bytes32(0));
        (bool ok, ) = p.target.call(p.data);
        require(ok);
    }
}
"""

# A genuine executed-flag write in the body -> guarded, must stay quiet even with
# the ProposalExecuted event present.
GUARDED_EXEC_WITH_EVENT = """
contract Gov {
    struct Proposal { address target; bytes data; bool executed; }
    mapping(uint256 => Proposal) public proposals;
    event ProposalExecuted(uint256 id);
    function execute(uint256 proposalId) external {
        Proposal storage p = proposals[proposalId];
        require(!p.executed, "done");
        p.executed = true;
        (bool ok, ) = p.target.call(p.data);
        require(ok);
        emit ProposalExecuted(proposalId);
    }
}
"""


def test_proposal_executed_event_does_not_suppress():
    assert "proposal-double-execution" in _shapes(DOUBLE_EXEC_WITH_EVENT)


def test_executed_comment_does_not_suppress():
    assert "proposal-double-execution" in _shapes(DOUBLE_EXEC_WITH_COMMENT)


def test_executed_comparison_is_not_a_write_guard():
    assert "proposal-double-execution" in _shapes(DOUBLE_EXEC_COMPARE_ONLY)


def test_executed_string_literal_does_not_suppress():
    assert "proposal-double-execution" in _shapes(DOUBLE_EXEC_STRING_LITERAL)


def test_genuine_executed_write_stays_quiet():
    assert "proposal-double-execution" not in _shapes(GUARDED_EXEC_WITH_EVENT)


# -- Low: snapshot check must be function-scoped, not file-level --------------

MIXED_SNAPSHOT_AND_LIVE = """
contract Gov {
    mapping(uint256 => uint256) public proposalVotes;
    function castVoteSafe(uint256 proposalId, bool support) external {
        uint256 weight = token.getPastVotes(msg.sender, proposalSnapshot[proposalId]);
        proposalVotes[proposalId] += weight;
    }
    function castVoteBuggy(uint256 proposalId, bool support) external {
        uint256 weight = token.balanceOf(msg.sender);
        proposalVotes[proposalId] += weight;
    }
}
"""


def test_mixed_file_flags_only_live_balance_function():
    issues = [i for i in _issues(MIXED_SNAPSHOT_AND_LIVE)
              if i.shape == "live-balance-voting"]
    assert len(issues) == 1
    assert issues[0].snippet == "function castVoteBuggy"


# -- Low: comment / string false positives -----------------------------------

BALANCEOF_ONLY_IN_COMMENT = """
contract Gov {
    mapping(uint256 => uint256) public proposalVotes;
    function castVote(uint256 proposalId, uint256 weight) external {
        // legacy path used balanceOf(msg.sender); weight is now passed in
        proposalVotes[proposalId] += weight;
    }
}
"""

GOV_KEYWORD_ONLY_IN_STRING = """
contract Vault {
    string public constant DOC = "Governor proposal castVote reference";
    mapping(address => uint256) public credited;
    function deposit(uint256 weight) external {
        uint256 bal = token.balanceOf(msg.sender);
        credited[msg.sender] += weight;
    }
}
"""


def test_balanceof_in_comment_is_not_flagged():
    assert "live-balance-voting" not in _shapes(BALANCEOF_ONLY_IN_COMMENT)


def test_governance_keyword_only_in_string_is_out_of_scope():
    # The only governance tokens live inside a string literal; after stripping it
    # the file is not governance-scoped, so the live-balanceOf deposit path (which
    # would otherwise trip on the `weight` token) is not flagged.
    assert _shapes(GOV_KEYWORD_ONLY_IN_STRING) == set()


# -- scan_findings wiring unchanged ------------------------------------------

def test_scan_findings_shape_and_severity_preserved():
    findings = scan_findings([("G.sol", DOUBLE_EXEC_WITH_EVENT)])
    dbl = [f for f in findings if f.detector == "proposal-double-execution"]
    assert dbl and dbl[0].severity == "high" and dbl[0].confidence == "low"
    assert dbl[0].description.startswith("[governance]")
