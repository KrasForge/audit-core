"""Tests for graph-fact consumption in the reentrancy pass (#258)."""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.reentrancy_pass import (
    find_cross_function_reentrancy,
    graph_facts_from_artefact,
    run_reentrancy_pass,
)

# The external call is an interface method call the source regex does not match,
# so the graph facts are needed to identify it.
INTERFACE_CALL = """
contract Bank {
    mapping(address => uint256) public balance;
    IPool pool;
    function withdraw(uint256 amount) external {
        pool.notify(amount);
        balance[msg.sender] -= amount;
    }
    function transfer(address to, uint256 amount) external {
        balance[msg.sender] -= amount;
    }
}
"""

GRAPH = {
    "callGraph": {
        "externalCalls": [
            {"fromFunction": "Bank.withdraw", "toFunction": "IPool.notify",
             "callType": "external"}
        ],
        "sinks": [{"function": "Bank.withdraw", "contract": "Bank"}],
        "cycles": [{"nodes": ["Bank.withdraw"], "involvesValueTransfer": True}],
    }
}


def test_graph_facts_extraction_shortens_names():
    facts = graph_facts_from_artefact(GRAPH)
    assert "withdraw" in facts.external_call_functions
    assert "withdraw" in facts.value_transfer_functions
    assert "withdraw" in facts.sinks


def test_regex_alone_misses_interface_call():
    # without graph facts the interface call is not recognised as external
    assert find_cross_function_reentrancy([("Bank.sol", INTERFACE_CALL)]) == []


def test_graph_facts_recover_the_finding():
    facts = graph_facts_from_artefact(GRAPH)
    findings = find_cross_function_reentrancy([("Bank.sol", INTERFACE_CALL)], facts)
    assert findings
    assert findings[0].function == "withdraw"
    assert findings[0].sibling == "transfer"
    assert findings[0].state_var == "balance"


def test_empty_graph_facts_flag_nothing():
    facts = graph_facts_from_artefact({})
    assert find_cross_function_reentrancy([("Bank.sol", INTERFACE_CALL)], facts) == []


def test_run_pass_combines_both_detectors():
    facts = graph_facts_from_artefact(GRAPH)
    findings = run_reentrancy_pass([("Bank.sol", INTERFACE_CALL)], facts)
    kinds = {f.kind for f in findings}
    assert "cross-function" in kinds
