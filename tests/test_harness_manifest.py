"""Tests for invariant-harness file writing and manifest (#252)."""

from __future__ import annotations

from audit_core.phases.p5_dynamic_analysis.invariant_harness import (
    EntryPoint,
    Invariant,
    fold_into_test_workspace,
    write_harness,
)

ENTRY_POINTS = [
    EntryPoint("deposit", ("uint256", "address"), "nonpayable"),
    EntryPoint("totalAssets", (), "view"),
]
INVARIANTS = [Invariant("solvency", "target.totalAssets() >= target.totalDebt()")]


def _write(tmp_path):
    return write_harness(tmp_path, "Vault", "src/Vault.sol", ENTRY_POINTS, INVARIANTS)


def test_writes_both_files(tmp_path):
    manifest = _write(tmp_path)
    handler = tmp_path / "test" / "audit-core" / "Handler.sol"
    suite = tmp_path / "test" / "audit-core" / "Invariants.t.sol"
    assert handler.is_file() and suite.is_file()
    assert "contract Handler is Test {" in handler.read_text()
    assert "function invariant_solvency()" in suite.read_text()
    assert manifest["generatedFiles"] == [
        "test/audit-core/Handler.sol", "test/audit-core/Invariants.t.sol"]


def test_manifest_records_functions_and_invariants(tmp_path):
    manifest = _write(tmp_path)
    assert manifest["contract"] == "Vault"
    assert manifest["functions"] == ["deposit"]  # view excluded
    assert manifest["invariants"] == ["solvency"]


def test_rewrite_is_idempotent(tmp_path):
    _write(tmp_path)
    _write(tmp_path)
    suite = tmp_path / "test" / "audit-core" / "Invariants.t.sol"
    assert suite.read_text().count("contract Invariants is Test {") == 1


def test_fold_into_test_workspace(tmp_path):
    manifest = _write(tmp_path)
    data = fold_into_test_workspace(None, manifest)
    assert data["handlerScaffolds"][0]["contract"] == "Vault"
    assert "test/audit-core/Handler.sol" in data["invariantHarnesses"]
    assert "test/audit-core/Invariants.t.sol" in data["invariantHarnesses"]


def test_fold_preserves_existing(tmp_path):
    manifest = _write(tmp_path)
    existing = {"handlerScaffolds": [{"contract": "Old"}], "invariantHarnesses": ["x.sol"]}
    data = fold_into_test_workspace(existing, manifest)
    assert len(data["handlerScaffolds"]) == 2
    assert "x.sol" in data["invariantHarnesses"]
