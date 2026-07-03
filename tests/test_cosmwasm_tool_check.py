"""Tests for the cosmwasm-check integration (#114)."""

from __future__ import annotations

from audit_core.cosmwasm import toolspec
from audit_core.cosmwasm.integrations import cosmwasm_check as cc

FAIL_OUTPUT = "contract.wasm: failed\nError: missing required export instantiate"
PASS_OUTPUT = "Available capabilities: {staking}\ncontract.wasm: pass\nAll contracts (1) passed checks!"


def _wasm(tmp_path):
    rel = tmp_path / "target" / "wasm32-unknown-unknown" / "release"
    rel.mkdir(parents=True)
    (rel / "contract.wasm").write_bytes(b"\x00")
    return tmp_path


class TestParse:
    def test_parses_failure(self):
        out = cc.parse_output(FAIL_OUTPUT)
        assert any("missing required export" in f["message"] for f in out)

    def test_clean(self):
        assert cc.parse_output(PASS_OUTPUT) == []


class TestRun:
    def test_toolspec_registered(self):
        import audit_core.cosmwasm.integrations  # noqa: F401

        assert any(t.name == "cosmwasm-check" for t in toolspec.all_tools())

    def test_skip_tools(self, tmp_path):
        res = cc.run_cosmwasm_check(tmp_path, skip_tools=True)
        assert res["ran"] is False and res["findings"] == []

    def test_graceful_without_binary(self, tmp_path, monkeypatch):
        monkeypatch.setattr(cc, "which", lambda name: False)
        res = cc.run_cosmwasm_check(tmp_path)
        assert res["ran"] is False
        assert "not found" in res["skippedReason"]

    def test_skips_without_wasm(self, tmp_path, monkeypatch):
        monkeypatch.setattr(cc, "which", lambda name: True)
        res = cc.run_cosmwasm_check(tmp_path)
        assert res["ran"] is False
        assert "no Wasm" in res["skippedReason"]

    def test_failure_becomes_finding(self, tmp_path, monkeypatch):
        class _Proc:
            returncode = 1
            stdout = FAIL_OUTPUT
            stderr = ""

        monkeypatch.setattr(cc, "which", lambda name: True)
        monkeypatch.setattr(cc, "run", lambda *a, **k: _Proc())
        res = cc.run_cosmwasm_check(_wasm(tmp_path))
        assert res["ran"] is True and res["ok"] is False
        assert res["findings"][0]["detector"] == "cosmwasm.cosmwasm-check"


def test_cli_writes_artifact(tmp_path, monkeypatch):
    import sys

    from audit_core.cli import main

    pkg = tmp_path / "p"
    pkg.mkdir()
    out = tmp_path / "out"
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "cosmwasm-check", str(pkg), "--skip-tools", "--output-dir", str(out)],
    )
    main()
    assert (out / "cosmwasm" / "cosmwasm-check.json").is_file()
