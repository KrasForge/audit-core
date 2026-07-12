"""Tests for the Soteria integration (#42)."""

from __future__ import annotations

from audit_core.solana import toolspec
from audit_core.solana.integrations import _external, soteria


def test_toolspec_registered():
    import audit_core.solana.integrations  # noqa: F401

    assert any(t.name == "soteria" for t in toolspec.all_tools())


def test_skip_tools(tmp_path):
    res = soteria.run_soteria(tmp_path, skip_tools=True)
    assert res["ran"] is False
    assert res["findings"] == []


def test_graceful_without_binary(tmp_path, monkeypatch):
    monkeypatch.setattr("audit_core.runner.which", lambda name: False)
    res = soteria.run_soteria(tmp_path)
    assert res["ran"] is False
    assert "not found" in res["skippedReason"]


def test_parses_output(tmp_path, monkeypatch):
    class _Proc:
        returncode = 0
        stdout = '{"results": [{"title": "Unchecked arithmetic overflow", "severity": "medium"}]}'
        stderr = ""

    monkeypatch.setattr("audit_core.runner.which", lambda name: True)
    monkeypatch.setattr(_external, "run", lambda *a, **k: _Proc())
    res = soteria.run_soteria(tmp_path)
    assert res["ran"] is True
    assert res["findings"][0]["category"] == "unchecked-math"
    assert res["findings"][0]["detector"] == "solana.soteria"


def test_cli_writes_artifact(tmp_path, monkeypatch):
    import sys

    from audit_core.cli import main

    prog = tmp_path / "p"
    prog.mkdir()
    out = tmp_path / "out"
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "solana-soteria", str(prog), "--skip-tools", "--output-dir", str(out)],
    )
    main()
    assert (out / "solana" / "soteria.json").is_file()
