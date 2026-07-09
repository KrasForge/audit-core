"""Tests for the Soroban cargo-audit integration (pack parity)."""

from __future__ import annotations

from audit_core.rust_wasm import cargo
from audit_core.soroban import toolspec
from audit_core.soroban.integrations import cargo_audit


def test_toolspec_registered():
    import audit_core.soroban.integrations.cargo_audit  # noqa: F401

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
        findings=[{"id": "RUSTSEC-2021-0139", "package": "bar",
                   "version": "0.3", "title": "vuln"}],
    )
    monkeypatch.setattr(cargo_audit, "cargo_audit", lambda p: fake)
    res = cargo_audit.run_cargo_audit(tmp_path)
    assert res["findings"][0]["detector"] == "soroban.cargo-audit"
    assert res["findings"][0]["category"] == "dependency-advisory"
    assert "RUSTSEC-2021-0139" in res["findings"][0]["message"]


def test_cli_writes_artifact(tmp_path, monkeypatch):
    import sys

    from audit_core.cli import main

    pkg = tmp_path / "p"
    pkg.mkdir()
    out = tmp_path / "out"
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "soroban-cargo-audit", str(pkg), "--skip-tools",
         "--output-dir", str(out)],
    )
    main()
    assert (out / "soroban" / "cargo-audit.json").is_file()
