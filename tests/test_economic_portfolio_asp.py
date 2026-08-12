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
