"""Tests for the one-command Move pipeline runner (`move-run`, #700)."""

from __future__ import annotations

import json
import shutil
import sys

from audit_core.cli import main

APTOS_MOD = """
module admin::vault {
    use std::signer;
    use aptos_framework::coin::Coin;

    struct AdminCap has key, store { id: u64 }
    struct Vault has key { balance: Coin<u64>, total: u64 }

    public entry fun deposit(user: &signer, amount: u64) acquires Vault {
        let v = borrow_global_mut<Vault>(signer::address_of(user));
        v.total = v.total + amount;
    }
}
"""


def _aptos_pkg(tmp_path):
    pkg = tmp_path / "pkg"
    (pkg / "sources").mkdir(parents=True)
    (pkg / "sources" / "vault.move").write_text(APTOS_MOD)
    return pkg


def _run(monkeypatch, argv):
    monkeypatch.setattr(sys, "argv", ["audit-core", *argv])
    main()


class TestMoveRunCli:
    def test_writes_all_artefacts_and_summary(self, tmp_path, monkeypatch, capsys):
        pkg = _aptos_pkg(tmp_path)
        out = tmp_path / "out"

        _run(monkeypatch, ["move-run", str(pkg), "--output-dir", str(out), "--skip-tools"])

        move_out = out / "move"
        for name in (
            "fingerprint.json",
            "threat-model.json",
            "findings.json",
            "exploit-prep.json",
            "run-summary.json",
        ):
            assert (move_out / name).is_file(), name

        summary = json.loads(capsys.readouterr().out)
        assert summary["stepsCompleted"]  # at least some steps ran
        assert "detect" in summary["stepsCompleted"]
        assert set(summary["findingCounts"]) == {"high", "medium", "low", "info"}
        assert "fingerprint.json" in summary["artefacts"]
        assert isinstance(summary["toolsAvailable"], list)

    def test_tolerates_missing_prover_binary(self, tmp_path, monkeypatch):
        """No prover binary on PATH must not fail the run (graceful degradation)."""
        pkg = _aptos_pkg(tmp_path)
        out = tmp_path / "out"
        monkeypatch.setattr(shutil, "which", lambda *_a, **_k: None)

        # No --skip-tools: prover step still resolves via graceful degradation.
        _run(monkeypatch, ["move-run", str(pkg), "--output-dir", str(out)])

        summary = json.loads((out / "move" / "run-summary.json").read_text())
        assert "move-prover" in summary["stepsCompleted"]
        assert summary["stepsFailed"] == []

    def test_bridge_flag_writes_validated_findings(self, tmp_path, monkeypatch):
        pkg = _aptos_pkg(tmp_path)
        out = tmp_path / "out"

        _run(
            monkeypatch,
            ["move-run", str(pkg), "--output-dir", str(out), "--skip-tools", "--bridge"],
        )

        bridged = json.loads((out / "move" / "validated-findings.json").read_text())
        assert "findings" in bridged
