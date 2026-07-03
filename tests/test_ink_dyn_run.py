"""Tests for the drink! run/ingest (#106)."""

from __future__ import annotations

from audit_core.ink import toolspec
from audit_core.ink.dynamic import run as dyn

FAIL_OUTPUT = """
running 2 tests
test scenario_flip ... ok
test invariant_state_consistent ... FAILED

failures:

---- invariant_state_consistent stdout ----
thread 'invariant_state_consistent' panicked at 'supply not conserved'

test result: FAILED. 1 passed; 1 failed
"""

PASS_OUTPUT = """
test scenario_flip ... ok
test result: ok. 1 passed; 0 failed
"""


class TestParse:
    def test_parses_failure(self):
        fails = dyn.parse_failures(FAIL_OUTPUT)
        assert any("invariant_state_consistent" in f["message"] for f in fails)
        assert any(f["kind"] == "panic" for f in fails)

    def test_clean(self):
        assert dyn.parse_failures(PASS_OUTPUT) == []

    def test_dedup(self):
        assert len(dyn.parse_failures("panicked at 'x'\npanicked at 'x'")) == 1


class TestRun:
    def test_toolspec_registered(self):
        import audit_core.ink.integrations  # noqa: F401

        assert any(t.name == "drink" for t in toolspec.all_tools())

    def test_skip_tools(self, tmp_path):
        res = dyn.run_drink(tmp_path, skip_tools=True)
        assert res["ran"] is False and res["findings"] == []

    def test_graceful_without_binary(self, tmp_path, monkeypatch):
        monkeypatch.setattr(dyn, "which", lambda name: False)
        res = dyn.run_drink(tmp_path)
        assert res["ran"] is False
        assert "not found" in res["skippedReason"]

    def test_seeded_violation_becomes_finding(self, tmp_path, monkeypatch):
        class _Proc:
            returncode = 101
            stdout = FAIL_OUTPUT
            stderr = ""

        monkeypatch.setattr(dyn, "which", lambda name: True)
        monkeypatch.setattr(dyn, "run", lambda *a, **k: _Proc())
        res = dyn.run_drink(tmp_path)
        assert res["ran"] is True and res["ok"] is False
        assert res["findings"][0]["detector"] == "ink.drink"


def test_cli_writes_artifact(tmp_path, monkeypatch):
    import sys

    from audit_core.cli import main

    pkg = tmp_path / "p"
    pkg.mkdir()
    out = tmp_path / "out"
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "ink-drink", str(pkg), "--skip-tools", "--output-dir", str(out)],
    )
    main()
    assert (out / "ink" / "drink.json").is_file()
