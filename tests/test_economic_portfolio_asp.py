"""Tests for economic attack-portfolio optimization via clingo (#2012).

The knapsack behaviour is clingo-gated; the graceful-degradation path is tested
unconditionally by forcing the module's HAS_CLINGO flag off.
"""

from __future__ import annotations

import pytest

from audit_core.phases.p6_exploit_development import economic_portfolio_asp as epa
from audit_core.phases.p6_exploit_development.economic_portfolio_asp import (
    run_economic_portfolio,
)

# A: 80k cost / 200k profit (margin 120k). B: 90k / 150k (margin 60k).
# C flash-loan: 5k / 300k (margin 295k, ~0 upfront). Budget 100k.
_LEDGER = {"entries": [
    {"assumption": "A drain", "attackCost": 80000, "attackProfit": 200000},
    {"assumption": "B manipulate", "attackCost": 90000, "attackProfit": 150000},
    {"assumption": "C flash-loan sandwich", "attackCost": 5000,
     "attackProfit": 300000, "inputs": {"flashLoanUsd": 10_000_000}},
]}


def test_skipped_when_clingo_absent(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(epa, "HAS_CLINGO", False)
    d = run_economic_portfolio(_LEDGER, capital_budget_usd=100000).to_dict()
    assert d["status"] == "skipped"
    assert "clingo" in d["skippedReason"]
    assert d["attacksConsidered"] == 3
    assert d["selectedAttacks"] == []


@pytest.mark.skipif(not epa.HAS_CLINGO, reason="clingo not installed")
def test_knapsack_picks_flashloan_plus_best_capital_feasible() -> None:
    d = run_economic_portfolio(_LEDGER, capital_budget_usd=100000).to_dict()
    assert d["status"] == "run"
    picked = {e["assumption"] for e in d["selectedAttacks"]}
    # C (flash, 0 upfront) + A (80k upfront) fit the 100k budget; B pushes over it.
    assert picked == {"A drain", "C flash-loan sandwich"}
    assert d["totalNetProfitUsd"] == 415000.0
    assert d["capitalUsedUsd"] == 80000.0


@pytest.mark.skipif(not epa.HAS_CLINGO, reason="clingo not installed")
def test_capital_constraint_binds() -> None:
    # With only 10k capital, only the flash-loan attack (0 upfront) is feasible.
    d = run_economic_portfolio(_LEDGER, capital_budget_usd=10000).to_dict()
    picked = {e["assumption"] for e in d["selectedAttacks"]}
    assert picked == {"C flash-loan sandwich"}
    assert d["capitalUsedUsd"] == 0.0


@pytest.mark.skipif(not epa.HAS_CLINGO, reason="clingo not installed")
def test_negative_margin_never_selected() -> None:
    d = run_economic_portfolio({"entries": [
        {"assumption": "loss", "attackCost": 100000, "attackProfit": 10000},
    ]}, capital_budget_usd=1_000_000).to_dict()
    assert d["status"] == "run"
    assert d["selectedAttacks"] == []


@pytest.mark.skipif(not epa.HAS_CLINGO, reason="clingo not installed")
def test_mcp_wiring(tmp_path) -> None:
    import asyncio
    import json

    from audit_core.mcp_server import mcp

    # The input stays in p6 and the OUTPUT lands in p7: p7 ranks what p6
    # measured, which is the whole rule the #3548 split follows. #3546 moved
    # `economic_optimum`'s phase gate and a92d435d (2026-08-08) moved its output
    # directory to match; this test still looked for the artefact under
    # `p6_exploit_development/` and had been failing on the `.exists()` since.
    p6 = tmp_path / "audit-output" / "p6_exploit_development"
    p6.mkdir(parents=True)
    (p6 / "profitability-ledger.json").write_text(json.dumps(_LEDGER))
    asyncio.run(mcp.call_tool(
        "economic_optimum", {"repo": str(tmp_path), "capital_budget_usd": 100000}))
    p7 = tmp_path / "audit-output" / "p7_severity_triage"
    out = p7 / "economic-optimum.json"
    assert out.exists()
    data = json.loads(out.read_text())
    assert data["status"] == "run"
    assert data["totalNetProfitUsd"] == 415000.0
    assert (p7 / "economic-optimum.md").exists()
    # …and it does not also leave a copy behind in the phase it left.
    assert not (p6 / "economic-optimum.json").exists()


def test_stated_self_funded_capital_source_is_not_flash_loanable() -> None:
    """A row the ledger priced as self-funded is charged capital. (#3765)

    The direct-custody estimator writes ``flashLoanFeeBps`` /
    ``flashLoanFeeUsd`` keys onto every row and says how the attack is actually
    funded in ``inputs.capitalSource`` (#3760). Matching "flash" against
    ``json.dumps(inputs)`` read those KEY NAMES, so a row stating
    ``capitalSource: "self-funded"`` with a zero fee was flagged
    ``flashLoan: true`` and exempted from the knapsack's capital constraint.
    """
    row = {
        "assumption": "cost to drain direct custody exceeds the custodied value",
        "attackCost": 500.0,
        "attackProfit": 115_719.0,
        "inputs": {
            "custodiedValueUsd": 115_719.0,
            "flashLoanFeeBps": 9,
            "flashLoanFeeUsd": 0.0,
            "capitalSource": "self-funded",
        },
    }
    assert epa._is_flash_loanable(row) is False
    # …and the key names alone, with no stated capitalSource, are not a signal.
    assert epa._is_flash_loanable(
        {"assumption": "drain custody", "inputs": {"flashLoanFeeUsd": 0.0}}) is False
    # A stated borrow still reads as one.
    assert epa._is_flash_loanable(
        {"assumption": "drain custody",
         "inputs": {"capitalSource": "flash-loan"}}) is True


@pytest.mark.skipif(not epa.HAS_CLINGO, reason="clingo not installed")
def test_self_funded_row_consumes_capital_budget() -> None:
    """The budget binds on a self-funded row instead of being free. (#3765)"""
    ledger = {"entries": [{
        "assumption": "cost to drain direct custody exceeds the custodied value",
        "attackCost": 500.0,
        "attackProfit": 115_719.0,
        "inputs": {"flashLoanFeeUsd": 0.0, "capitalSource": "self-funded"},
    }]}
    d = run_economic_portfolio(ledger, capital_budget_usd=230_000).to_dict()
    assert d["selectedAttacks"][0]["flashLoan"] is False
    assert d["capitalUsedUsd"] == 500.0
    # …and a budget under the upfront cost excludes it entirely.
    tight = run_economic_portfolio(ledger, capital_budget_usd=100).to_dict()
    assert tight["selectedAttacks"] == []
