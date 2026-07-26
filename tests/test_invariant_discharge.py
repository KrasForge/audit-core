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


# ── Phase 5 review: invariant-discharge regressions ──────────────────────


def test_classify_degrades_without_z3(monkeypatch):
    # `classify` is a module-level public function that referenced `z3.Solver()`
    # with no HAS_Z3 guard — only `run_invariant_discharge` checked — so a
    # direct caller in a z3-less environment got `NameError: name 'z3' is not
    # defined` instead of the module's documented graceful degradation. (#2341)
    monkeypatch.setattr(idis, "HAS_Z3", False)
    assert idis.classify("a <= b") == idis.UNAVAILABLE


def test_subtraction_detection_distinguishes_unary_minus():
    # An invariant whose whole content is "this subtraction does not underflow"
    # is a tautology over unbounded reals but a genuine uint256 property. (#2314)
    assert idis._has_subtraction("totalAssets() >= totalAssets() - fees()")
    assert idis._has_subtraction("x >= (a - b)")
    assert not idis._has_subtraction("a <= b")
    assert not idis._has_subtraction("a <= -1")


@pytest.mark.skipif(not idis.HAS_Z3, reason="requires z3")
def test_reals_only_tautology_is_not_degenerate():
    # `t0 >= t0 - t1` with `t1 >= 0` is unsat-to-falsify over ℝ, so it was
    # flagged degenerate and the reviewer/fuzz lane were told to discard it —
    # although over uint256 it is exactly the underflow property worth fuzzing.
    # (#2314)
    res = idis.run_invariant_discharge({"candidateInvariants": [{
        "id": "INV-1", "machineCheckable": True,
        "expression": "totalAssets() >= totalAssets() - fees()",
    }]})
    v = res.verdicts[0]
    assert v.verdict == "tautology"
    assert v.degenerate is False
    assert "underflow" in v.note


@pytest.mark.skipif(not idis.HAS_Z3, reason="requires z3")
def test_preservation_label_does_not_claim_a_per_invariant_proof():
    # The CHC lemma is input-independent — it takes no arguments and its query
    # is constant — so labelling each contingent bound
    # "preserved-under-monotone-transition" advertised a proof about that
    # invariant that was never made. (#2313)
    res = idis.run_invariant_discharge({"candidateInvariants": [{
        "id": "INV-1", "machineCheckable": True,
        "expression": "totalBorrows() <= totalSupply()",
    }]})
    label = res.verdicts[0].preservation
    assert label
    assert "not verified for this protocol" in label
