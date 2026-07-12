"""Tests for sway-prove / cardano-prove invariant property-harnesses (#1698)."""

from __future__ import annotations

import sys

from audit_core.cardano import prove as cardano_prove
from audit_core.cli import main
from audit_core.sway import prove as sway_prove

_INVARIANTS = [
    {"id": "inv-supply-conservation", "statement": "sum of balances == total supply",
     "category": "accounting"},
    {"id": "inv-access", "statement": "only owner can pause", "category": "access-control"},
]


class TestSwayProve:
    def test_one_test_per_invariant(self):
        src = sway_prove.generate_harness(_INVARIANTS)["invariants_test.sw"]
        assert src.count("fn prove_") == 2
        assert "prove_inv_supply_conservation" in src
        assert "sum of balances == total supply" in src

    def test_empty(self):
        src = sway_prove.generate_harness([])["invariants_test.sw"]
        assert "no invariants found" in src

    def test_dedup_names(self):
        dupes = [{"id": "x", "statement": "a"}, {"id": "x", "statement": "b"}]
        src = sway_prove.generate_harness(dupes)["invariants_test.sw"]
        assert "prove_x(" in src and "prove_x_2(" in src


class TestCardanoProve:
    def test_one_test_per_invariant(self):
        src = cardano_prove.generate_harness(_INVARIANTS)["invariants_test.ak"]
        assert src.count("test prove_") == 2
        assert "only owner can pause" in src

    def test_empty(self):
        src = cardano_prove.generate_harness([])["invariants_test.ak"]
        assert "no invariants found" in src


def test_sway_prove_cli(tmp_path, monkeypatch):
    import audit_core.sway.threat_model as tm
    monkeypatch.setattr(tm, "run_threat_model", lambda p: {"invariants": _INVARIANTS})
    prog = tmp_path / "p"
    prog.mkdir()
    out = tmp_path / "gen"
    monkeypatch.setattr(
        sys, "argv", ["audit-core", "sway-prove", str(prog), "--output-dir", str(out)])
    main()
    files = list(out.glob("*.sw"))
    assert files and "prove_inv_access" in files[0].read_text()


def test_cardano_prove_cli(tmp_path, monkeypatch):
    import audit_core.cardano.threat_model as tm
    monkeypatch.setattr(tm, "run_threat_model", lambda p: {"invariants": _INVARIANTS})
    prog = tmp_path / "p"
    prog.mkdir()
    out = tmp_path / "gen"
    monkeypatch.setattr(
        sys, "argv", ["audit-core", "cardano-prove", str(prog), "--output-dir", str(out)])
    main()
    files = list(out.glob("*.ak"))
    assert files and "test prove_" in files[0].read_text()
