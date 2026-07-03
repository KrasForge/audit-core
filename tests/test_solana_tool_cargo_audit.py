"""Tests for the Solana cargo-audit integration (#40)."""

from __future__ import annotations

from audit_core.rust_wasm import cargo
from audit_core.solana import toolspec
from audit_core.solana.integrations import cargo_audit


def test_toolspec_registered():
    import audit_core.solana.integrations  # noqa: F401

    assert any(t.name == "cargo-audit" for t in toolspec.all_tools())


def test_skip_tools(tmp_path):
    res = cargo_audit.run_cargo_audit(tmp_path, skip_tools=True)
    assert res["ran"] is False
    assert res["findings"] == []


def test_graceful_without_binary(tmp_path, monkeypatch):
    monkeypatch.setattr(cargo, "which", lambda name: False)
    res = cargo_audit.run_cargo_audit(tmp_path)
    assert res["ran"] is False
    assert "not" in res["skippedReason"].lower()


def test_advisory_normalised_to_finding():
    adv = {"id": "RUSTSEC-2020-0001", "package": "foo", "version": "1.0.0", "title": "bad"}
    f = cargo_audit._advisory_to_finding(adv)
    assert f.detector == "solana.cargo-audit"
    assert f.category == "dependency-advisory"
    assert "RUSTSEC-2020-0001" in f.message
    assert "foo 1.0.0" in f.message


def test_run_folds_advisories(tmp_path, monkeypatch):
    fake = cargo.ToolResult(
        tool="cargo audit", ran=True, ok=False,
        findings=[{"id": "RUSTSEC-2021-0002", "package": "bar", "version": "2.0", "title": "x"}],
    )
    monkeypatch.setattr(cargo_audit, "cargo_audit", lambda p: fake)
    res = cargo_audit.run_cargo_audit(tmp_path)
    assert len(res["findings"]) == 1
    assert res["findings"][0]["category"] == "dependency-advisory"


def test_cli_writes_artifact(tmp_path, monkeypatch):
    import sys

    from audit_core.cli import main

    prog = tmp_path / "p"
    prog.mkdir()
    out = tmp_path / "out"
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "solana-cargo-audit", str(prog),
         "--skip-tools", "--output-dir", str(out)],
    )
    main()
    assert (out / "solana" / "cargo-audit.json").is_file()
