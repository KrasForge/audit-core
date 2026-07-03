"""Tests for the ink! cargo-audit integration (#99)."""

from __future__ import annotations

from audit_core.ink import toolspec
from audit_core.ink.integrations import cargo_audit
from audit_core.rust_wasm import cargo


def test_toolspec_registered():
    import audit_core.ink.integrations  # noqa: F401

    assert any(t.name == "cargo-audit" for t in toolspec.all_tools())


def test_skip_tools(tmp_path):
    res = cargo_audit.run_cargo_audit(tmp_path, skip_tools=True)
    assert res["ran"] is False and res["findings"] == []


def test_graceful_without_binary(tmp_path, monkeypatch):
    monkeypatch.setattr(cargo, "which", lambda name: False)
    res = cargo_audit.run_cargo_audit(tmp_path)
    assert res["ran"] is False
    assert "not" in res["skippedReason"].lower()


def test_reuses_shared_helper_and_normalises(tmp_path, monkeypatch):
    fake = cargo.ToolResult(
        tool="cargo audit", ran=True, ok=False,
        findings=[{"id": "RUSTSEC-2022-0003", "package": "foo", "version": "1.2", "title": "x"}],
    )
    monkeypatch.setattr(cargo_audit, "cargo_audit", lambda p: fake)
    res = cargo_audit.run_cargo_audit(tmp_path)
    assert res["findings"][0]["detector"] == "ink.cargo-audit"
    assert res["findings"][0]["category"] == "dependency-advisory"
    assert "RUSTSEC-2022-0003" in res["findings"][0]["message"]


def test_cli_writes_artifact(tmp_path, monkeypatch):
    import sys

    from audit_core.cli import main

    pkg = tmp_path / "p"
    pkg.mkdir()
    out = tmp_path / "out"
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "ink-cargo-audit", str(pkg), "--skip-tools", "--output-dir", str(out)],
    )
    main()
    assert (out / "ink" / "cargo-audit.json").is_file()
