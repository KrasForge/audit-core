"""Tests for cardano dynamic run/ingest (aiken check) (#1693)."""

from __future__ import annotations

from audit_core.cardano import toolspec
from audit_core.cardano.dynamic import run as dyn

# Captured `aiken check` output with one passing and one failing test.
AIKEN_OUTPUT = """
    Compiling acme/vault 0.0.0
      Testing ...

    ┍━ vault ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    │ PASS [mem: 1000, cpu: 200000] deposit_ok
    │ FAIL [mem: 1200, cpu: 300000] conserves_supply
    ┕━ 2 tests | 1 passed | 1 failed
"""


class TestParseViolations:
    def test_parses_failing_test(self):
        v = dyn.parse_violations(AIKEN_OUTPUT)
        assert any(x["kind"] == "test-failure" for x in v)
        assert any("conserves_supply" in x["message"] for x in v)

    def test_ignores_passing_tests(self):
        v = dyn.parse_violations(AIKEN_OUTPUT)
        assert not any("deposit_ok" in x["message"] for x in v)

    def test_deduplicates(self):
        text = "FAIL [x] t_one\nFAIL [y] t_one"
        assert len(dyn.parse_violations(text)) == 1

    def test_clean_output_no_violations(self):
        assert dyn.parse_violations("2 tests | 2 passed | 0 failed") == []


class TestRunDynamic:
    def test_toolspec_registered(self):
        import audit_core.cardano.dynamic.run  # noqa: F401

        assert any(t.name == "aiken-test" for t in toolspec.all_tools())

    def test_skip_tools(self, tmp_path):
        res = dyn.run_dynamic(tmp_path, skip_tools=True)
        assert res["ran"] is False and res["findings"] == []

    def test_graceful_without_binary(self, tmp_path, monkeypatch):
        monkeypatch.setattr("audit_core.runner.which", lambda name: False)
        res = dyn.run_dynamic(tmp_path)
        assert res["ran"] is False
        assert "not found" in res["skippedReason"]

    def test_no_manifest_skips(self, tmp_path, monkeypatch):
        monkeypatch.setattr("audit_core.runner.which", lambda name: True)
        res = dyn.run_dynamic(tmp_path)
        assert res["ran"] is False
        assert "aiken.toml" in res["skippedReason"]

    def test_seeded_violation_becomes_finding(self, tmp_path, monkeypatch):
        (tmp_path / "aiken.toml").write_text("name = 'acme/vault'\n")

        class _Proc:
            returncode = 1
            stdout = AIKEN_OUTPUT
            stderr = ""

        monkeypatch.setattr("audit_core.runner.which", lambda name: True)
        monkeypatch.setattr(dyn, "run", lambda *a, **k: _Proc())
        res = dyn.run_dynamic(tmp_path)
        assert res["ran"] is True
        assert res["ok"] is False
        assert res["findings"]
        assert res["findings"][0]["detector"] == "cardano.dynamic"


def test_cli_writes_artifact(tmp_path, monkeypatch):
    import sys

    from audit_core.cli import main

    prog = tmp_path / "p"
    prog.mkdir()
    out = tmp_path / "out"
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "cardano-dynamic", str(prog), "--skip-tools", "--output-dir", str(out)],
    )
    main()
    assert (out / "cardano" / "dynamic.json").is_file()
