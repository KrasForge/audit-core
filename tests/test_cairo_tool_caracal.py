"""Tests for the Caracal integration and shared Cairo external plumbing (#81)."""

from __future__ import annotations

from audit_core.cairo import toolspec
from audit_core.cairo.integrations import _external, caracal


class TestExternalPlumbing:
    def test_map_category(self):
        assert _external.map_category("felt252 overflow") == "felt-overflow"
        assert _external.map_category("reentrancy via call") == "reentrancy"
        assert _external.map_category("class hash upgrade") == "library-call-upgrade"
        assert _external.map_category("something else") == "external-finding"

    def test_map_severity(self):
        assert _external.map_severity("High") == "high"
        assert _external.map_severity("informational") == "info"

    def test_normalise_results_key(self):
        payload = {"results": [
            {"message": "storage collision", "impact": "Medium", "file": "c.cairo", "line": "9"},
        ]}
        findings = _external.normalise("cairo.caracal", payload)
        assert findings[0].category == "storage-collision"
        assert findings[0].severity == "medium"
        assert findings[0].line == 9


class TestCaracal:
    def test_toolspec_registered(self):
        import audit_core.cairo.integrations  # noqa: F401

        assert any(t.name == "caracal" for t in toolspec.all_tools())

    def test_skip_tools(self, tmp_path):
        res = caracal.run_caracal(tmp_path, skip_tools=True)
        assert res["ran"] is False and res["findings"] == []

    def test_graceful_without_binary(self, tmp_path, monkeypatch):
        monkeypatch.setattr("audit_core.runner.which", lambda name: False)
        res = caracal.run_caracal(tmp_path)
        assert res["ran"] is False
        assert "not found" in res["skippedReason"]

    def test_parses_output(self, tmp_path, monkeypatch):
        class _Proc:
            returncode = 0
            stdout = '{"results": [{"message": "reentrancy", "impact": "high"}]}'
            stderr = ""

        monkeypatch.setattr("audit_core.runner.which", lambda name: True)
        monkeypatch.setattr(_external, "run", lambda *a, **k: _Proc())
        res = caracal.run_caracal(tmp_path)
        assert res["ran"] is True
        assert res["findings"][0]["category"] == "reentrancy"


def test_cli_writes_artifact(tmp_path, monkeypatch):
    import sys

    from audit_core.cli import main

    pkg = tmp_path / "p"
    pkg.mkdir()
    out = tmp_path / "out"
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "cairo-caracal", str(pkg), "--skip-tools", "--output-dir", str(out)],
    )
    main()
    assert (out / "cairo" / "caracal.json").is_file()
