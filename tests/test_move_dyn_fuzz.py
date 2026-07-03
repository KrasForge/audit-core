"""Tests for the Move test/fuzz path (#73)."""

from __future__ import annotations

from audit_core.move_lang.dynamic import fuzz

FAIL_OUTPUT = """
Running Move unit tests
[ PASS    ] 0xA::bank::test_deposit
[ FAIL    ] 0xA::bank::test_withdraw_overflow
Test failure: arithmetic error, aborted with code 26113
Test result: FAILED. Total tests: 2; passed: 1; failed: 1
"""

PASS_OUTPUT = """
[ PASS ] 0xA::bank::test_deposit
Test result: OK. Total tests: 1; passed: 1; failed: 0
"""


class TestParse:
    def test_parses_failure(self):
        fails = fuzz.parse_failures(FAIL_OUTPUT)
        assert any("test_withdraw_overflow" in f["message"] for f in fails)
        assert any(f["kind"] == "abort" for f in fails)

    def test_clean_output(self):
        assert fuzz.parse_failures(PASS_OUTPUT) == []

    def test_dedup(self):
        assert len(fuzz.parse_failures("[ FAIL ] t\n[ FAIL ] t")) == 1


class TestRun:
    def test_skip_tools(self, tmp_path):
        res = fuzz.run_fuzz(tmp_path, skip_tools=True)
        assert res["ran"] is False and res["findings"] == []

    def test_graceful_without_binary(self, tmp_path, monkeypatch):
        monkeypatch.setattr(fuzz, "which", lambda name: False)
        res = fuzz.run_fuzz(tmp_path, chain="sui")
        assert res["ran"] is False
        assert "sui not found" in res["skippedReason"]

    def test_seeded_failure_becomes_finding(self, tmp_path, monkeypatch):
        class _Proc:
            returncode = 1
            stdout = FAIL_OUTPUT
            stderr = ""

        monkeypatch.setattr(fuzz, "which", lambda name: True)
        monkeypatch.setattr(fuzz, "run", lambda *a, **k: _Proc())
        res = fuzz.run_fuzz(tmp_path)
        assert res["ran"] is True
        assert res["ok"] is False
        assert res["findings"]
        assert res["findings"][0]["detector"] == "move.fuzz"


def test_cli_writes_artifact(tmp_path, monkeypatch):
    import sys

    from audit_core.cli import main

    pkg = tmp_path / "p"
    pkg.mkdir()
    out = tmp_path / "out"
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "move-fuzz", str(pkg), "--skip-tools", "--output-dir", str(out)],
    )
    main()
    assert (out / "move" / "fuzz.json").is_file()
