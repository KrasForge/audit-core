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

Extended with the reachability / dataflow fixes: ``proposal-double-execution``
fired on OZ Governor v5's internal ``_executeOperations`` helper (#2562), and
``live-balance-voting`` fired on any ``balanceOf`` in a governance-scoped
function regardless of whether the balance fed a vote weight (#2804).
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

# -- #2562: the executed-flag guard of an internal helper lives in its caller ---

# The OZ Contracts v5 Governor shape: the public `execute` marks the proposal
# executed and then delegates the action loop to the internal `_executeOperations`.
OZ_GOVERNOR_V5 = """
contract Governor {
    mapping(uint256 => ProposalCore) private _proposals;
    event ProposalExecuted(uint256 proposalId);

    function execute(
        address[] memory targets,
        uint256[] memory values,
        bytes[] memory calldatas,
        bytes32 descriptionHash
    ) public payable virtual returns (uint256) {
        uint256 proposalId = hashProposal(targets, values, calldatas, descriptionHash);
        _validateStateBitmap(proposalId, _encodeStateBitmap(ProposalState.Succeeded));
        _proposals[proposalId].executed = true;
        emit ProposalExecuted(proposalId);
        _executeOperations(proposalId, targets, values, calldatas, descriptionHash);
        return proposalId;
    }

    function _executeOperations(
        uint256 proposalId,
        address[] memory targets,
        uint256[] memory values,
        bytes[] memory calldatas,
        bytes32 descriptionHash
    ) internal virtual {
        for (uint256 i = 0; i < targets.length; ++i) {
            (bool success, bytes memory returndata) =
                targets[i].call{value: values[i]}(calldatas[i]);
            Address.verifyCallResult(success, returndata);
        }
    }
}
"""

# Same helper shape, but nothing in the file ever marks a proposal executed — the
# proposal really can be run twice, so the helper must still be reported.
UNGUARDED_INTERNAL_EXEC = """
contract Gov {
    struct Proposal { address target; bytes data; }
    mapping(uint256 => Proposal) public proposals;
    function execute(uint256 proposalId) external {
        _executeProposal(proposals[proposalId]);
    }
    function _executeProposal(Proposal storage p) internal {
        (bool ok, ) = p.target.call(p.data);
        require(ok);
    }
}
"""


def test_internal_exec_helper_guarded_by_its_caller_stays_quiet():
    # OZ Governor v5 writes `_proposals[id].executed = true` in the public
    # `execute` and delegates the low-level call loop to the internal
    # `_executeOperations`; scoping the guard to the helper's own body flagged
    # every standard v5 governor as double-executable. (#2562)
    assert "proposal-double-execution" not in _shapes(OZ_GOVERNOR_V5)


def test_internal_exec_helper_with_no_guard_anywhere_still_flagged():
    # The reachability fix must not blanket-mute internal helpers: a file that
    # never marks a proposal executed is genuinely double-executable. (#2562)
    issues = [i for i in _issues(UNGUARDED_INTERNAL_EXEC)
              if i.shape == "proposal-double-execution"]
    assert [i.snippet for i in issues] == ["function _executeProposal"]


# -- #2804: the balance must actually feed a vote weight ----------------------

# A treasury payout keyed by proposalId: it reads the contract's own balance, and
# no balance feeds any vote weight.
TREASURY_SELF_BALANCE = """
contract GovernorTreasury {
    struct Payment { address to; uint256 amount; }
    mapping(uint256 => Payment) public payments;
    function executeProposal(uint256 proposalId) external onlyGovernor {
        Payment storage p = payments[proposalId];
        require(token.balanceOf(address(this)) >= p.amount, "insufficient");
        token.transfer(p.to, p.amount);
    }
}
"""

# A balance read on a third party that flows into a cap check, not a vote tally.
NON_WEIGHT_BALANCE_READ = """
contract GovernorTimelock {
    mapping(uint256 => address) public recipients;
    function queueProposal(uint256 proposalId) external {
        address to = recipients[proposalId];
        uint256 bal = token.balanceOf(to);
        require(bal < cap, "over cap");
    }
}
"""

# Not vote-named, but the live balance is added straight into the vote tally.
TALLY_FROM_LIVE_BALANCE = """
contract Governor {
    mapping(uint256 => uint256) public proposalVotes;
    function tally(uint256 proposalId, address voter) external {
        proposalVotes[proposalId] += token.balanceOf(voter);
    }
}
"""


def test_self_balance_in_governance_function_is_not_voting_weight():
    # `balanceOf(address(this))` is the contract's own treasury balance; it was
    # reported as flash-loanable voting weight merely because the enclosing
    # function mentions `proposalId`. (#2804)
    assert "live-balance-voting" not in _shapes(TREASURY_SELF_BALANCE)


def test_balance_not_flowing_into_a_weight_is_withheld():
    # A balance read that feeds a cap check is not voting weight; the shape fired
    # on any `balanceOf` in a function whose body merely mentions `proposalId`,
    # so the signal could not be established and must be withheld. (#2804)
    assert "live-balance-voting" not in _shapes(NON_WEIGHT_BALANCE_READ)


def test_balance_flowing_into_vote_tally_still_flagged():
    # The dataflow requirement must not cost recall: a live balance added into a
    # vote tally is the flash-loan bug even when the function isn't vote-named.
    # (#2804)
    issues = [i for i in _issues(TALLY_FROM_LIVE_BALANCE)
              if i.shape == "live-balance-voting"]
    assert [i.snippet for i in issues] == ["function tally"]


def test_scan_findings_shape_and_severity_preserved():
    findings = scan_findings([("G.sol", DOUBLE_EXEC_WITH_EVENT)])
    dbl = [f for f in findings if f.detector == "proposal-double-execution"]
    assert dbl and dbl[0].severity == "high" and dbl[0].confidence == "low"
    assert dbl[0].description.startswith("[governance]")
