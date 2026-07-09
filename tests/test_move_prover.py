"""Tests for the invariant-driven Move Prover formal layer (p5, #655)."""

from __future__ import annotations

import json

from audit_core.move_lang import prover, toolspec

# A minimal slice of the p2 threat-model invariant shape.
INVARIANTS = [
    {
        "id": "resource-conservation",
        "statement": "Resources are conserved; never implicitly copied or dropped.",
        "chain": "both",
        "category": {"id": "resource-leak", "severity": "high", "title": "Resource"},
        "evidence": {"resources": ["0xA::bank::Vault"]},
    },
    {
        "id": "coin-balance-conservation",
        "statement": "Coin / Balance value is conserved across mint / burn.",
        "chain": "both",
        "category": {"id": "native-value-accounting", "severity": "high", "title": "V"},
        "evidence": {"valueTypes": ["Coin", "Balance"]},
    },
    {
        "id": "capability-non-leak",
        "statement": "Capabilities never reach an untrusted caller.",
        "chain": "both",
        "category": {"id": "capability-leak", "severity": "high", "title": "Cap"},
        "evidence": {"capabilities": ["0xA::bank::AdminCap"]},
    },
]

FAIL_OUTPUT = """
error: post-condition does not hold
   ┌─ sources/bank.move:12:5
   │
12 │     ensures result == old(balance);
"""

PASS_OUTPUT = """
[INFO] preparing module 0xA::bank
verification successful
proved 3 properties
"""

MOD = """
module 0xA::bank {
    struct Vault has key { balance: u64 }
    struct AdminCap has key, store {}
    public fun deposit(amount: u64) {}
}
"""


def _pkg(tmp_path):
    pkg = tmp_path / "sources"
    pkg.mkdir()
    (pkg / "bank.move").write_text(MOD)
    return tmp_path


class TestSpecGen:
    def test_emits_schema_per_invariant(self):
        specs = prover.generate_specs(INVARIANTS)
        assert "spec <MODULE> {" in specs
        assert "spec schema ResourceConservation {" in specs
        assert "spec schema CoinBalanceConservation {" in specs
        assert "spec schema CapabilityNonLeak {" in specs

    def test_emits_all_clause_kinds_with_todo(self):
        specs = prover.generate_specs(INVARIANTS)
        assert "// requires " in specs
        assert "// aborts_if " in specs
        assert "// ensures " in specs
        assert "// TODO" in specs
        # tailored value-conservation hint is present
        assert "value is conserved" in specs
        # evidence is carried through as a comment
        assert "Evidence: valueTypes" in specs

    def test_empty_invariants_still_scaffolds(self):
        specs = prover.generate_specs([])
        assert "spec <MODULE> {" in specs
        assert specs.rstrip().endswith("}")


class TestParse:
    def test_parses_violation(self):
        parsed = prover.parse_prover_output(FAIL_OUTPUT)
        assert parsed["proven"] is False
        assert len(parsed["violations"]) == 1
        assert parsed["violations"][0]["line"] == 12

    def test_parses_success(self):
        parsed = prover.parse_prover_output(PASS_OUTPUT)
        assert parsed["proven"] is True
        assert parsed["violations"] == []


class TestRun:
    def test_toolspec_registered(self):
        import audit_core.move_lang.integrations  # noqa: F401

        assert any(t.name == "move-prove" for t in toolspec.all_tools())

    def test_graceful_when_binary_absent(self, tmp_path, monkeypatch):
        monkeypatch.setattr(prover.shutil, "which", lambda name: None)
        out = tmp_path / "move"
        res = prover.run_prover(_pkg(tmp_path), invariants=INVARIANTS, output_dir=out)
        assert res["available"] is False
        assert res["ran"] is False
        assert "not found" in res["skippedReason"]
        # scaffold + payload are still written
        assert (out / "prover" / "specs.spec.move").is_file()
        assert (out / "move-prover.json").is_file()

    def test_skip_tools(self, tmp_path, monkeypatch):
        monkeypatch.setattr(prover.shutil, "which", lambda name: "/usr/bin/move")
        res = prover.run_prover(tmp_path, invariants=INVARIANTS, skip_tools=True)
        assert res["ran"] is False
        assert res["skippedReason"] == "skipped (--skip-tools)"

    def test_mocked_success_path(self, tmp_path, monkeypatch):
        class _Proc:
            returncode = 0
            stdout = PASS_OUTPUT
            stderr = ""

        monkeypatch.setattr(prover.shutil, "which", lambda name: "/usr/bin/move")
        monkeypatch.setattr(prover, "run", lambda *a, **k: _Proc())
        res = prover.run_prover(tmp_path, invariants=INVARIANTS)
        assert res["available"] is True
        assert res["ran"] is True
        assert res["ok"] is True
        assert res["proven"] is True
        assert res["findings"] == []

    def test_mocked_violation_becomes_finding(self, tmp_path, monkeypatch):
        class _Proc:
            returncode = 1
            stdout = FAIL_OUTPUT
            stderr = ""

        monkeypatch.setattr(prover.shutil, "which", lambda name: "/usr/bin/move")
        monkeypatch.setattr(prover, "run", lambda *a, **k: _Proc())
        res = prover.run_prover(tmp_path, invariants=INVARIANTS)
        assert res["ok"] is False
        assert res["findings"][0]["detector"] == "move.prover"
        assert res["counts"]["violated"] == 1

    def test_defaults_to_threat_model_invariants(self, tmp_path, monkeypatch):
        monkeypatch.setattr(prover.shutil, "which", lambda name: None)
        res = prover.run_prover(_pkg(tmp_path))
        # threat_model seeds the five headline invariants
        ids = {inv["id"] for inv in res["invariants"]}
        assert "resource-conservation" in ids


def test_cli_end_to_end(tmp_path, monkeypatch):
    import sys

    from audit_core.cli import main

    # Force the missing-binary path so the run is deterministic and offline.
    monkeypatch.setattr(prover.shutil, "which", lambda name: None)

    pkg = _pkg(tmp_path)
    out = tmp_path / "out"
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "move-prover", str(pkg), "--output-dir", str(out)],
    )
    main()

    payload = json.loads((out / "move" / "move-prover.json").read_text())
    assert payload["available"] is False
    assert payload["framework"] == "move"
    assert (out / "move" / "prover" / "specs.spec.move").is_file()


def test_cli_reads_existing_threat_model(tmp_path, monkeypatch):
    import sys

    from audit_core.cli import main

    monkeypatch.setattr(prover.shutil, "which", lambda name: None)

    pkg = _pkg(tmp_path)
    out = tmp_path / "out"
    move_dir = out / "move"
    move_dir.mkdir(parents=True)
    (move_dir / "threat-model.json").write_text(json.dumps({"invariants": INVARIANTS}))

    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "move-prover", str(pkg), "--output-dir", str(out)],
    )
    main()

    payload = json.loads((move_dir / "move-prover.json").read_text())
    ids = {inv["id"] for inv in payload["invariants"]}
    assert ids == {"resource-conservation", "coin-balance-conservation",
                   "capability-non-leak"}
