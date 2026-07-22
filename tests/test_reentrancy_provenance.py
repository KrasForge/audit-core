"""Datalog why-provenance threaded onto reentrancy findings (#2051).

A finding surfaced from the logic rules now carries the proof that produced it —
the rules that fired and the base facts that satisfied them — so a reviewer or
the p7 dispute lane sees a machine-checkable justification, not just a
conclusion, and the p8 report can show it "reached because facts X via rules R".
"""

from __future__ import annotations

from audit_core.logic import Datalog
from audit_core.logic.provenance import leaf_facts, rule_chain
from audit_core.phases.p3_automated_triage.reentrancy_pass import (
    run_reentrancy_pass,
    scan_findings,
)

# A read-only reentrancy: a view getter exposes _reserve, which a sibling writes
# AFTER an external call.
BAD = """
contract Pool {
    uint256 private _reserve;
    function get_virtual_price() external view returns (uint256) {
        return _reserve;
    }
    function remove_liquidity(uint256 amount) external {
        (bool ok,) = msg.sender.call{value: amount}("");
        require(ok);
        _reserve -= amount;
    }
}
"""


class TestFindingCarriesProvenance:
    def test_finding_has_derivation(self):
        findings = run_reentrancy_pass([("Pool.sol", BAD)])
        assert findings
        f = findings[0]
        assert f.derivation, "a logic-derived finding must carry its proof"
        # The proof names the rule that fired and the base facts it used.
        assert any(step.startswith("via ") for step in f.derivation)
        assert any("reads(" in step or "dirty(" in step for step in f.derivation)

    def test_provenance_surfaces_in_static_analysis_description(self):
        sa = scan_findings([("Pool.sol", BAD)])
        assert sa
        assert "derived" in sa[0].description
        assert "readonly" in sa[0].description  # the rule that fired

    def test_derivation_serialises_in_to_dict(self):
        findings = run_reentrancy_pass([("Pool.sol", BAD)])
        d = findings[0].to_dict()
        assert isinstance(d["derivation"], list) and d["derivation"]


class TestRuleChainHelper:
    def test_rule_chain_lists_fired_rules(self):
        engine = Datalog().add_rules("q(X) :- p(X).\nr(X) :- q(X).\n")
        engine.add_fact("p", ("a",))
        model = engine.run(provenance=True)
        # A two-level derivation fired two distinct rules.
        assert len(rule_chain(model.why("r", ("a",)))) == 2
        # A base fact has no rule chain.
        assert rule_chain(model.why("p", ("a",))) == []

    def test_leaf_facts_and_rule_chain_are_complementary(self):
        engine = Datalog().add_rules("r(X) :- p(X).\n")
        engine.add_fact("p", ("a",))
        model = engine.run(provenance=True)
        deriv = model.why("r", ("a",))
        assert leaf_facts(deriv) == ['p("a")']
        assert rule_chain(deriv)  # at least the r rule
