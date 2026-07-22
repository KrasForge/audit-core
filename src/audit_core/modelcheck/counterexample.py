"""Counterexample trace → PoC seed (p6) (#2088).

When a design-level property fails, the checker returns a concrete
counterexample — a sequence of actions/states reaching the bad state. That trace
is the *outline* of a PoC: the action sequence maps to the transaction calls, and
the violated invariant maps to the failing assertion. This turns a
:class:`~audit_core.modelcheck.driver.ModelCheckResult` counterexample into a
Foundry test skeleton the p6 exploit-dev phase completes — so a proven design bug
starts as a runnable scaffold, not a blank file.
"""

from __future__ import annotations

from dataclasses import dataclass

from audit_core.modelcheck.driver import ModelCheckResult

_ACTION_KEYS = ("action", "_action", "step", "event", "tx")


@dataclass(frozen=True, slots=True)
class PocSeed:
    """The structured seed of a PoC derived from a counterexample."""

    invariant: str
    steps: tuple[str, ...]
    states: tuple[dict, ...]

    def to_dict(self) -> dict:
        return {"invariant": self.invariant, "steps": list(self.steps),
                "states": [dict(s) for s in self.states]}


def _action_of(state: dict, index: int) -> str:
    for key in _ACTION_KEYS:
        if key in state and state[key]:
            return str(state[key]).strip().strip('"')
    return f"step{index}"


def seed_from_result(result: ModelCheckResult) -> PocSeed | None:
    """Extract the PoC seed from a *violated* model-check result (else ``None``)."""
    if not result.violated:
        return None
    steps = tuple(_action_of(s, i) for i, s in enumerate(result.counterexample))
    return PocSeed(result.invariant, steps, tuple(result.counterexample))


def _sol_ident(name: str) -> str:
    import re
    ident = re.sub(r"\W+", "_", name).strip("_")
    return ident or "step"


def trace_to_foundry(seed: PocSeed, *, contract: str = "Target") -> str:
    """Render a Foundry PoC skeleton from a counterexample seed."""
    lines = [
        "// SPDX-License-Identifier: UNLICENSED",
        "pragma solidity ^0.8.0;",
        "",
        'import "forge-std/Test.sol";',
        "",
        f"contract Exploit_{_sol_ident(seed.invariant) or 'Property'} is Test {{",
        f"    {contract} internal target;",
        "",
        "    function setUp() public {",
        f"        target = new {contract}();",
        "    }",
        "",
        "    // Reproduces the model-checker counterexample for invariant:",
        f"    //   {seed.invariant}",
        "    function test_Counterexample() public {",
    ]
    for i, step in enumerate(seed.steps):
        state = seed.states[i] if i < len(seed.states) else {}
        detail = ", ".join(f"{k}={v}" for k, v in state.items() if k not in _ACTION_KEYS)
        comment = f"  // state: {detail}" if detail else ""
        lines.append(f"        target.{_sol_ident(step)}();{comment}")
    lines.append("        // The violated invariant becomes the failing assertion:")
    lines.append(f"        // assert({seed.invariant});")
    lines.append("    }")
    lines.append("}")
    return "\n".join(lines) + "\n"


def result_to_foundry(result: ModelCheckResult, *, contract: str = "Target") -> str | None:
    """One-step: a violated result → a Foundry PoC skeleton (``None`` if not violated)."""
    seed = seed_from_result(result)
    return None if seed is None else trace_to_foundry(seed, contract=contract)
