"""Tests for the Sec3 X-ray integration and shared external plumbing (#41)."""

from __future__ import annotations

from audit_core.solana import toolspec
from audit_core.solana.integrations import _external, sec3


class TestExternalPlumbing:
    def test_map_category(self):
        assert _external.map_category("missing signer check") == "missing-signer-check"
        assert _external.map_category("arbitrary CPI") == "arbitrary-cpi"
        assert _external.map_category("unknown thing") == "external-finding"

    def test_map_severity(self):
        assert _external.map_severity("Critical") == "high"
        assert _external.map_severity("warning") == "medium"
        assert _external.map_severity("") == "medium"

    def test_normalise_list_payload(self):
        payload = [
            {"title": "Missing signer", "severity": "high", "file": "lib.rs", "line": "12"},
            {"message": "PDA bump issue", "level": "low"},
        ]
        findings = _external.normalise("solana.sec3-xray", payload)
        assert findings[0].category == "missing-signer-check"
        assert findings[0].line == 12
        assert findings[1].category == "pda-seed-handling"
        assert findings[1].severity == "low"

    def test_normalise_container_keys(self):
        payload = {"findings": [{"title": "sysvar spoof", "severity": "medium"}]}
        findings = _external.normalise("d", payload)
        assert findings[0].category == "sysvar-spoofing"


class TestSec3:
    def test_toolspec_registered(self):
        import audit_core.solana.integrations  # noqa: F401

        assert any(t.name == "sec3-xray" for t in toolspec.all_tools())

    def test_skip_tools(self, tmp_path):
        res = sec3.run_sec3(tmp_path, skip_tools=True)
        assert res["ran"] is False
        assert res["findings"] == []

    def test_graceful_without_binary(self, tmp_path, monkeypatch):
        monkeypatch.setattr("audit_core.runner.which", lambda name: False)
        res = sec3.run_sec3(tmp_path)
        assert res["ran"] is False
        assert "not found" in res["skippedReason"]

    def test_parses_analyzer_output(self, tmp_path, monkeypatch):
        class _Proc:
            returncode = 0
            stdout = '{"issues": [{"title": "Owner check missing", "severity": "high"}]}'
            stderr = ""

        monkeypatch.setattr("audit_core.runner.which", lambda name: True)
        monkeypatch.setattr(_external, "run", lambda *a, **k: _Proc())
        res = sec3.run_sec3(tmp_path)
        assert res["ran"] is True
        assert res["findings"][0]["category"] == "missing-owner-check"


def test_cli_writes_artifact(tmp_path, monkeypatch):
    import sys

    from audit_core.cli import main

    prog = tmp_path / "p"
    prog.mkdir()
    out = tmp_path / "out"
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "solana-sec3", str(prog), "--skip-tools", "--output-dir", str(out)],
    )
    main()
    assert (out / "solana" / "sec3-xray.json").is_file()
