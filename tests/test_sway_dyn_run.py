"""Tests for sway dynamic run/ingest (forc test) (#1692)."""

from __future__ import annotations

from audit_core.sway import toolspec
from audit_core.sway.dynamic import run as dyn

# Captured `forc test` output with a failing test that reverts.
FORC_OUTPUT = """
   Compiling vault (/proj)
    Finished debug in 3.1s
     Running 2 tests, filtered 0 tests
      test test_deposit_ok ... ok (12ms, 5000 gas)
      test test_conserves_supply ... FAILED (9ms, 4200 gas), revert code: 42

   failures:
      test test_conserves_supply, revert code: 42

   test result: FAILED. 1 passed; 1 failed; 0 ignored;
"""

ASSERT_OUTPUT = """
      test test_bounds ... FAILED
   thread panicked at 'assertion failed: balance <= cap'
"""


class TestParseViolations:
    def test_parses_revert(self):
        v = dyn.parse_violations(FORC_OUTPUT)
        assert any(x["kind"] == "revert" for x in v)
        assert any("test_conserves_supply" in x["message"] for x in v)

    def test_parses_assertion(self):
        v = dyn.parse_violations(ASSERT_OUTPUT)
        assert any(x["kind"] == "assertion" for x in v)

    def test_deduplicates(self):
        text = "panicked at 'boom'\npanicked at 'boom'"
        assert len(dyn.parse_violations(text)) == 1

    def test_clean_output_no_violations(self):
        assert dyn.parse_violations("test result: OK. 2 passed; 0 failed;") == []


class TestRunDynamic:
    def test_toolspec_registered(self):
        import audit_core.sway.dynamic.run  # noqa: F401

        assert any(t.name == "forc-test" for t in toolspec.all_tools())

    def test_skip_tools(self, tmp_path):
        res = dyn.run_dynamic(tmp_path, skip_tools=True)
        assert res["ran"] is False and res["findings"] == []

    def test_graceful_without_binary(self, tmp_path, monkeypatch):
        monkeypatch.setattr("audit_core.runner.which", lambda name: False)
        res = dyn.run_dynamic(tmp_path)
        assert res["ran"] is False
        assert "not found" in res["skippedReason"]

    def test_seeded_violation_becomes_finding(self, tmp_path, monkeypatch):
        class _Proc:
            returncode = 101
            stdout = FORC_OUTPUT
            stderr = ""

        monkeypatch.setattr("audit_core.runner.which", lambda name: True)
        monkeypatch.setattr(dyn, "run", lambda *a, **k: _Proc())
        res = dyn.run_dynamic(tmp_path)
        assert res["ran"] is True
        assert res["ok"] is False
        assert res["findings"]
        assert res["findings"][0]["detector"] == "sway.dynamic"


def test_cli_writes_artifact(tmp_path, monkeypatch):
    import sys

    from audit_core.cli import main

    prog = tmp_path / "p"
    prog.mkdir()
    out = tmp_path / "out"
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "sway-dynamic", str(prog), "--skip-tools", "--output-dir", str(out)],
    )
    main()
    assert (out / "sway" / "dynamic.json").is_file()
