"""Tests for Move Prover spec generation and run (#72)."""

from __future__ import annotations

from audit_core.move_lang import toolspec
from audit_core.move_lang.dynamic import prover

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

MOD = '''
module 0xA::bank {
    struct Vault has key { balance: u64 }
    public fun deposit(amount: u64) {}
    fun helper() {}
}
'''


def _pkg(tmp_path):
    pkg = tmp_path / "sources"
    pkg.mkdir()
    (pkg / "bank.move").write_text(MOD)
    return tmp_path


class TestSpecGen:
    def test_generates_spec_blocks(self, tmp_path):
        specs = prover.generate_specs(_pkg(tmp_path))
        assert "spec bank {" in specs
        assert "spec deposit {" in specs
        # private helper is not spec'd
        assert "spec helper" not in specs


class TestParse:
    def test_parses_violation(self):
        parsed = prover.parse_prover_output(FAIL_OUTPUT)
        assert parsed["proven"] is False
        assert len(parsed["violations"]) == 1
        v = parsed["violations"][0]
        assert "does not hold" in v["message"]
        assert v["file"].endswith("bank.move")
        assert v["line"] == 12

    def test_parses_success(self):
        parsed = prover.parse_prover_output(PASS_OUTPUT)
        assert parsed["proven"] is True
        assert parsed["violations"] == []


class TestRun:
    def test_toolspec_registered(self):
        import audit_core.move_lang.integrations  # noqa: F401

        assert any(t.name == "move-prover" for t in toolspec.all_tools())

    def test_skip_tools(self, tmp_path):
        res = prover.run_prover(tmp_path, skip_tools=True)
        assert res["ran"] is False and res["findings"] == []

    def test_graceful_without_binary(self, tmp_path, monkeypatch):
        monkeypatch.setattr(prover, "which", lambda name: False)
        res = prover.run_prover(tmp_path)
        assert res["ran"] is False
        assert "not found" in res["skippedReason"]

    def test_violation_becomes_finding(self, tmp_path, monkeypatch):
        class _Proc:
            returncode = 1
            stdout = FAIL_OUTPUT
            stderr = ""

        monkeypatch.setattr(prover, "which", lambda name: True)
        monkeypatch.setattr(prover, "run", lambda *a, **k: _Proc())
        res = prover.run_prover(tmp_path)
        assert res["ran"] is True
        assert res["ok"] is False
        assert res["findings"][0]["detector"] == "move.prover"

    def test_proven_when_success(self, tmp_path, monkeypatch):
        class _Proc:
            returncode = 0
            stdout = PASS_OUTPUT
            stderr = ""

        monkeypatch.setattr(prover, "which", lambda name: True)
        monkeypatch.setattr(prover, "run", lambda *a, **k: _Proc())
        res = prover.run_prover(tmp_path)
        assert res["proven"] is True
        assert res["findings"] == []


def test_cli_gen_specs(tmp_path, monkeypatch):
    import sys

    from audit_core.cli import main

    pkg = _pkg(tmp_path)
    out = tmp_path / "out"
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "move-prove", str(pkg), "--gen-specs", "--output-dir", str(out)],
    )
    main()
    assert (out / "move" / "specs.spec.move").is_file()
