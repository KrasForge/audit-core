"""Counterexample trace → PoC seed (#2088)."""

from __future__ import annotations

from audit_core.modelcheck.counterexample import (
    result_to_foundry,
    seed_from_result,
    trace_to_foundry,
)
from audit_core.modelcheck.driver import ModelCheckResult

VIOLATED = ModelCheckResult(
    tool="quint",
    status="violated",
    invariant="solvent",
    counterexample=(
        {"action": "deposit", "balance": "100"},
        {"action": "manipulate", "balance": "100"},
        {"action": "drain", "balance": "0"},
    ),
)
HELD = ModelCheckResult("quint", "holds", "solvent")


class TestSeed:
    def test_steps_from_actions(self):
        seed = seed_from_result(VIOLATED)
        assert seed is not None
        assert seed.steps == ("deposit", "manipulate", "drain")
        assert seed.invariant == "solvent"

    def test_held_result_has_no_seed(self):
        assert seed_from_result(HELD) is None

    def test_missing_action_falls_back_to_stepn(self):
        r = ModelCheckResult("quint", "violated", "inv", ({"x": "1"},))
        seed = seed_from_result(r)
        assert seed.steps == ("step0",)


class TestFoundryRendering:
    def test_skeleton_has_calls_per_step(self):
        poc = trace_to_foundry(seed_from_result(VIOLATED))
        assert "contract Exploit_solvent is Test" in poc
        assert "target.deposit();" in poc
        assert "target.manipulate();" in poc
        assert "target.drain();" in poc

    def test_state_detail_in_comment(self):
        poc = trace_to_foundry(seed_from_result(VIOLATED))
        assert "balance=100" in poc

    def test_invariant_becomes_assertion_comment(self):
        poc = trace_to_foundry(seed_from_result(VIOLATED))
        assert "// assert(solvent);" in poc

    def test_custom_contract_name(self):
        poc = trace_to_foundry(seed_from_result(VIOLATED), contract="Vault")
        assert "Vault internal target;" in poc
        assert "target = new Vault();" in poc


class TestOneStep:
    def test_result_to_foundry(self):
        assert "target.deposit();" in result_to_foundry(VIOLATED)

    def test_held_returns_none(self):
        assert result_to_foundry(HELD) is None
