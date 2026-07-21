"""Tests for static invariant discharge with z3 (#2014).

The solver behaviour is z3-gated; the graceful-degradation path is tested
unconditionally by forcing the module's HAS_Z3 flag off.
"""

from __future__ import annotations

import pytest

from audit_core.phases.p5_dynamic_analysis import invariant_discharge as idis
from audit_core.phases.p5_dynamic_analysis.invariant_discharge import (
    classify,
    run_invariant_discharge,
)

_DERIVATION = {"candidateInvariants": [
    {"id": "erc4626_share_solvency", "family": "erc4626", "machineCheckable": True,
     "contract": "Vault",
     "expression": "T.convertToAssets(T.totalSupply()) <= T.totalAssets()"},
    {"id": "trivial_taut", "family": "x", "machineCheckable": True,
     "expression": "T.x() <= T.x()"},
    {"id": "vacuous", "family": "x", "machineCheckable": True,
     "expression": "T.x() < T.x()"},
    {"id": "descriptive_only", "family": "x", "machineCheckable": False,
     "expression": ""},
]}


def test_skipped_when_z3_absent(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(idis, "HAS_Z3", False)
    d = run_invariant_discharge(_DERIVATION).to_dict()
    assert d["status"] == "skipped"
    assert "z3" in d["skippedReason"]
    assert d["candidatesConsidered"] == 4
    assert d["machineCheckable"] == 3
    assert d["verdicts"] == []


# ── classifier (z3 required) ─────────────────────────────────────────────────

@pytest.mark.skipif(not idis.HAS_Z3, reason="z3 not installed")
@pytest.mark.parametrize("expr,want", [
    ("T.x() <= T.x()", "tautology"),
    ("T.a() <= T.a() + T.b()", "tautology"),          # b >= 0
    ("T.x() < T.x()", "contradiction"),
    ("T.convertToAssets(T.totalSupply()) <= T.totalAssets()", "contingent"),
    ("T.reserve0() * T.reserve1() >= T.kLast()", "contingent"),
    ("T.convertToShares(T.convertToAssets(1e18)) <= 1e18", "contingent"),
])
def test_classify(expr: str, want: str) -> None:
    assert classify(expr) == want


@pytest.mark.skipif(not idis.HAS_Z3, reason="z3 not installed")
def test_fixedpoint_monotone_lemma_proves() -> None:
    assert idis._monotone_preservation_proven() is True


@pytest.mark.skipif(not idis.HAS_Z3, reason="z3 not installed")
def test_run_discharge_counts_and_flags_degenerate() -> None:
    d = run_invariant_discharge(_DERIVATION).to_dict()
    assert d["status"] == "run"
    assert d["machineCheckable"] == 3
    assert d["tautologies"] == 1
    assert d["contradictions"] == 1
    assert d["contingent"] == 1
    by_id = {v["id"]: v for v in d["verdicts"]}
    assert by_id["trivial_taut"]["degenerate"] is True
    assert by_id["vacuous"]["degenerate"] is True
    assert by_id["erc4626_share_solvency"]["degenerate"] is False
    # the contingent <= bound gets the CHC preservation lemma
    assert by_id["erc4626_share_solvency"]["preservation"] != ""


@pytest.mark.skipif(not idis.HAS_Z3, reason="z3 not installed")
def test_mcp_wiring(tmp_path) -> None:
    import asyncio
    import json

    from audit_core.mcp_server import mcp

    p5 = tmp_path / "audit-output" / "p5_dynamic_analysis"
    p5.mkdir(parents=True)
    (p5 / "invariant-derivation.json").write_text(json.dumps(_DERIVATION))
    asyncio.run(mcp.call_tool("invariant_discharge", {"repo": str(tmp_path)}))
    out = p5 / "invariant-discharge.json"
    assert out.exists()
    data = json.loads(out.read_text())
    assert data["status"] == "run"
    assert data["tautologies"] == 1
    assert (p5 / "invariant-discharge.md").exists()
