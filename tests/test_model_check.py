"""model_check — temporal-property library + runner + counterexample → scenario (#2108)."""

from __future__ import annotations

from audit_core.modelcheck.driver import ModelCheckResult
from audit_core.modelcheck.model_check import (
    ExploitScenario,
    ScenarioStep,
    check_properties,
    conservation,
    model_check,
    ordering_independent,
    property_library,
    safety_always,
    scenario_from_result,
    solvency,
)
from audit_core.modelcheck.model_extract import (
    Action,
    Adversary,
    ProtocolModel,
    StateVar,
)
from audit_core.modelcheck.properties import no_deadlock, no_permanent_lock


class TestPropertyConstructors:
    def test_safety_always(self):
        p = safety_always("nonneg", "x >= 0")
        assert p.kind == "safety" and p.formula == "[](x >= 0)"

    def test_solvency(self):
        p = solvency("assets", "liabilities")
        assert p.name == "solvency" and "assets >= liabilities" in p.formula

    def test_conservation(self):
        p = conservation("totalSupply", "sumBalances")
        assert "totalSupply == sumBalances" in p.formula

    def test_ordering_independent(self):
        p = ordering_independent("price")
        assert p.name == "ordering_independent" and "price" in p.formula


class TestPropertyLibrary:
    def test_emits_solvency_for_asset_liability_pair(self):
        model = ProtocolModel(
            name="Lending",
            state_vars=(StateVar("totalAssets"), StateVar("totalDebt")),
        )
        names = {p.name for p in property_library(model)}
        assert "solvency" in names

    def test_emits_pause_properties(self):
        model = ProtocolModel(name="P", state_vars=(StateVar("paused", "Bool"),))
        names = {p.name for p in property_library(model)}
        assert "pause_reachable" in names and "no_permanent_lock" in names

    def test_emits_ordering_when_adversary_moves_oracle(self):
        model = ProtocolModel(name="Amm", adversary=Adversary(oracle_var="price"))
        names = {p.name for p in property_library(model)}
        assert "ordering_independent" in names

    def test_no_deadlock_over_actions(self):
        model = ProtocolModel(name="P", actions=(Action("a"), Action("b")))
        names = {p.name for p in property_library(model)}
        assert "no_deadlock" in names


class TestScenarioFromResult:
    def _violated(self) -> ModelCheckResult:
        return ModelCheckResult(
            tool="tlc",
            status="violated",
            invariant="solvency",
            counterexample=(
                {"action": "borrow", "sender": "eve", "debt": "100"},
                {"action": "oracleUpdate", "actor": "eve", "price": "1"},
                {"action": "liquidate", "sender": "eve"},
            ),
        )

    def test_none_when_not_violated(self):
        holds = ModelCheckResult("tlc", "holds", "solvency")
        assert scenario_from_result(holds) is None

    def test_builds_steps(self):
        scen = scenario_from_result(self._violated())
        assert isinstance(scen, ExploitScenario)
        assert scen.violated_property == "solvency"
        assert [s.action for s in scen.steps] == ["borrow", "oracleUpdate", "liquidate"]

    def test_actor_extracted_from_various_keys(self):
        scen = scenario_from_result(self._violated())
        assert scen.steps[0].actor == "eve"  # sender
        assert scen.steps[1].actor == "eve"  # actor

    def test_scenario_to_dict_drops_control_keys(self):
        scen = scenario_from_result(self._violated())
        d = scen.steps[0].to_dict()
        assert "action" in d and "actor" in d
        assert "state" in d and "debt" in d["state"]
        assert "sender" not in d["state"]


class TestStep:
    def test_step_to_dict_minimal(self):
        s = ScenarioStep("attacker", "swap", {})
        assert s.to_dict() == {"actor": "attacker", "action": "swap"}


class TestRunnerDegrades:
    def test_a_property_the_machines_cannot_decide_is_skipped_with_a_reason(self):
        results = check_properties([
            safety_always("p", "x >= 0"), no_permanent_lock("paused", "not paused")])
        assert [r.status for r in results] == ["skipped", "skipped"]
        assert "no transition" in results[0].skipped_reason
        assert "fairness" in results[1].skipped_reason

    def test_the_verdict_on_deadlocks_is_taken_over(self):
        said = ModelCheckResult("logos", "holds", "no_deadlock")
        assert check_properties([no_deadlock(["a"])], said) == [said]


class TestModelCheckProducer:
    def test_artifact_shape_without_spec(self):
        model = ProtocolModel(
            name="Vault",
            state_vars=(StateVar("totalAssets"), StateVar("totalDebt"), StateVar("paused", "Bool")),
            actions=(Action("deposit"), Action("withdraw")),
        )
        art = model_check(model)
        assert art["model"] == "Vault"
        assert art["summary"]["checked"] == len(art["properties"])
        # Logos was not asked → all skipped, none violated.
        assert art["summary"]["skipped"] == art["summary"]["checked"]
        assert art["scenarios"] == []

    def test_explicit_properties_override_library(self):
        model = ProtocolModel(name="P")
        art = model_check(model, properties=[conservation("a", "b")])
        assert [p["name"] for p in art["properties"]] == ["conservation"]
