"""Tests for the move-analyzer integration (#64)."""

from __future__ import annotations

from audit_core.move_lang import toolspec
from audit_core.move_lang.integrations import _external, move_analyzer


class TestExternalPlumbing:
    def test_map_category(self):
        assert _external.map_category("capability leak") == "capability-leak"
        assert _external.map_category("arithmetic overflow") == "arithmetic-overflow"
        assert _external.map_category("unrelated") == "external-finding"

    def test_map_severity(self):
        assert _external.map_severity("Error") == "high"
        assert _external.map_severity("hint") == "info"

    def test_normalise_diagnostics_key(self):
        payload = {"diagnostics": [
            {"message": "missing acquires", "severity": "warning", "file": "m.move", "line": "3"},
        ]}
        findings = _external.normalise("move.move-analyzer", payload)
        assert findings[0].category == "resource-leak"
        assert findings[0].line == 3


class TestMoveAnalyzer:
    def test_toolspec_registered(self):
        import audit_core.move_lang.integrations  # noqa: F401

        assert any(t.name == "move-analyzer" for t in toolspec.all_tools())

    def test_skip_tools(self, tmp_path):
        res = move_analyzer.run_move_analyzer(tmp_path, skip_tools=True)
        assert res["ran"] is False and res["findings"] == []

    def test_graceful_without_binary(self, tmp_path, monkeypatch):
        monkeypatch.setattr("audit_core.runner.which", lambda name: False)
        res = move_analyzer.run_move_analyzer(tmp_path)
        assert res["ran"] is False
        assert "not found" in res["skippedReason"]

    def test_parses_output(self, tmp_path, monkeypatch):
        class _Proc:
            returncode = 0
            stdout = '{"diagnostics": [{"message": "phantom type misuse", "severity": "error"}]}'
            stderr = ""

        monkeypatch.setattr("audit_core.runner.which", lambda name: True)
        monkeypatch.setattr(_external, "run", lambda *a, **k: _Proc())
        res = move_analyzer.run_move_analyzer(tmp_path)
        assert res["ran"] is True
        assert res["findings"][0]["category"] == "generic-type-confusion"


def test_cli_writes_artifact(tmp_path, monkeypatch):
    import sys

    from audit_core.cli import main

    pkg = tmp_path / "p"
    pkg.mkdir()
    out = tmp_path / "out"
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "move-analyze", str(pkg), "--skip-tools", "--output-dir", str(out)],
    )
    main()
    assert (out / "move" / "move-analyzer.json").is_file()
