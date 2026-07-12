"""Tests for the amarna (Cairo 0) integration (#82)."""

from __future__ import annotations

from audit_core.cairo import toolspec
from audit_core.cairo.integrations import _external, amarna


def test_toolspec_registered():
    import audit_core.cairo.integrations  # noqa: F401

    assert any(t.name == "amarna" for t in toolspec.all_tools())


def test_skip_tools(tmp_path):
    res = amarna.run_amarna(tmp_path, skip_tools=True)
    assert res["ran"] is False and res["findings"] == []


def test_graceful_without_binary(tmp_path, monkeypatch):
    monkeypatch.setattr("audit_core.runner.which", lambda name: False)
    res = amarna.run_amarna(tmp_path)
    assert res["ran"] is False
    assert "not found" in res["skippedReason"]


def test_parses_output(tmp_path, monkeypatch):
    class _Proc:
        returncode = 0
        stdout = '[{"title": "unused arguments felt", "severity": "info"}]'
        stderr = ""

    monkeypatch.setattr("audit_core.runner.which", lambda name: True)
    monkeypatch.setattr(_external, "run", lambda *a, **k: _Proc())
    res = amarna.run_amarna(tmp_path)
    assert res["ran"] is True
    assert res["findings"][0]["detector"] == "cairo.amarna"
    assert res["findings"][0]["category"] == "felt-overflow"


def test_cli_writes_artifact(tmp_path, monkeypatch):
    import sys

    from audit_core.cli import main

    pkg = tmp_path / "p"
    pkg.mkdir()
    out = tmp_path / "out"
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "cairo-amarna", str(pkg), "--skip-tools", "--output-dir", str(out)],
    )
    main()
    assert (out / "cairo" / "amarna.json").is_file()
