"""Tests for dynamic run/ingest (anchor test / Trident) (#55)."""

from __future__ import annotations

from audit_core.solana import toolspec
from audit_core.solana.dynamic import run as dyn

# Captured Trident output with a seeded invariant violation.
TRIDENT_OUTPUT = """
   Running fuzz target
   thread 'fuzz' panicked at 'Invariant failed: total supply not conserved after withdraw'
   coverage: 812 edges
"""

# Captured anchor test (mocha) output with a failure.
ANCHOR_OUTPUT = """
  vault
    1) allows withdraw beyond balance

  1 passing (2s)
  1 failing
"""


class TestParseViolations:
    def test_parses_trident_invariant(self):
        v = dyn.parse_violations(TRIDENT_OUTPUT)
        assert any(x["kind"] == "invariant" for x in v)
        assert any("supply not conserved" in x["message"] for x in v)

    def test_parses_anchor_failure(self):
        v = dyn.parse_violations(ANCHOR_OUTPUT)
        assert any(x["kind"] == "test-failure" for x in v)
        assert any("withdraw beyond balance" in x["message"] for x in v)

    def test_deduplicates(self):
        text = "panicked at 'boom'\npanicked at 'boom'"
        assert len(dyn.parse_violations(text)) == 1

    def test_clean_output_no_violations(self):
        assert dyn.parse_violations("2 passing (1s)\ncoverage: 100 edges") == []


class TestRunDynamic:
    def test_trident_toolspec_registered(self):
        import audit_core.solana.integrations  # noqa: F401

        assert any(t.name == "trident" for t in toolspec.all_tools())

    def test_skip_tools(self, tmp_path):
        res = dyn.run_dynamic(tmp_path, tool="anchor", skip_tools=True)
        assert res["ran"] is False and res["findings"] == []

    def test_graceful_without_binary(self, tmp_path, monkeypatch):
        monkeypatch.setattr("audit_core.runner.which", lambda name: False)
        res = dyn.run_dynamic(tmp_path, tool="trident")
        assert res["ran"] is False
        assert "not found" in res["skippedReason"]

    def test_seeded_violation_becomes_finding(self, tmp_path, monkeypatch):
        class _Proc:
            returncode = 101
            stdout = TRIDENT_OUTPUT
            stderr = ""

        monkeypatch.setattr("audit_core.runner.which", lambda name: True)
        monkeypatch.setattr(dyn, "run", lambda *a, **k: _Proc())
        res = dyn.run_dynamic(tmp_path, tool="trident")
        assert res["ran"] is True
        assert res["ok"] is False
        assert res["findings"]
        assert res["findings"][0]["detector"] == "solana.dynamic"


def test_cli_writes_artifact(tmp_path, monkeypatch):
    import sys

    from audit_core.cli import main

    prog = tmp_path / "p"
    prog.mkdir()
    out = tmp_path / "out"
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "solana-dynamic", str(prog), "--skip-tools", "--output-dir", str(out)],
    )
    main()
    assert (out / "solana" / "dynamic.json").is_file()
