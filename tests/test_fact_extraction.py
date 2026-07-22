"""AST → Datalog taint-fact extraction, lighting up taint.dl (#2055)."""

from __future__ import annotations

from audit_core.logic.fact_extraction import extract_taint_facts, taint_flows_from_ast

# A tainted parameter (`target`) flows through a local assignment into a
# selfdestruct sink — the canonical source→sink reachability the ruleset flags.
VULN = """
contract Kill {
    function boom(address target) external {
        address dest = target;
        selfdestruct(dest);
    }
}
"""

# Safe: the selfdestruct target is a hardcoded owner, not attacker input.
SAFE = """
contract Safe {
    address owner;
    function boom() external {
        selfdestruct(owner);
    }
}
"""


class TestFactExtraction:
    def test_param_of_and_source(self):
        facts = extract_taint_facts([("Kill.sol", VULN)])
        assert ("boom", 0, "Kill.boom:target") in facts["param_of"]
        assert ("Kill.boom:target",) in facts["source"]

    def test_assign_edge(self):
        facts = extract_taint_facts([("Kill.sol", VULN)])
        assert ("Kill.boom:dest", "Kill.boom:target") in facts["assign"]

    def test_sink_extracted(self):
        facts = extract_taint_facts([("Kill.sol", VULN)])
        assert ("Kill.boom:dest", "selfdestruct") in facts["sink"]

    def test_internal_function_params_are_not_sources(self):
        src = "contract C { function h(uint256 x) internal { } }"
        facts = extract_taint_facts([("C.sol", src)])
        assert facts["source"] == []
        assert ("h", 0, "C.h:x") in facts["param_of"]


class TestEndToEndTaint:
    def test_vulnerable_flow_is_flagged(self):
        flows = taint_flows_from_ast([("Kill.sol", VULN)])
        assert flows, "attacker-controlled selfdestruct target must flag"
        assert any(f.sink == "selfdestruct" for f in flows)
        assert any("target" in f.variable or "dest" in f.variable for f in flows)

    def test_safe_flow_is_not_flagged(self):
        flows = taint_flows_from_ast([("Safe.sol", SAFE)])
        assert flows == []

    def test_accepts_prebuilt_source_units(self):
        from audit_core.frontend import parse_sources

        units = parse_sources([("Kill.sol", VULN)])
        facts = extract_taint_facts(units)
        assert ("Kill.boom:target",) in facts["source"]
