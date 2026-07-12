"""Tests for Solana build orchestration and the tool registry (#39)."""

from __future__ import annotations

from audit_core.solana import toolspec
from audit_core.solana.integrations import build


def _write_program(tmp_path, anchor: bool):
    prog = tmp_path / "program"
    (prog / "src").mkdir(parents=True)
    (prog / "src" / "lib.rs").write_text("// program")
    (prog / "Cargo.toml").write_text('[package]\nname = "p"\n')
    if anchor:
        (prog / "Anchor.toml").write_text("[programs.localnet]\n")
    return prog


class TestToolSpecs:
    def test_build_tools_registered(self):
        import audit_core.solana.integrations  # noqa: F401

        names = {t.name for t in toolspec.all_tools()}
        assert {"anchor", "cargo-build-sbf"} <= names

    def test_doctor_report_shape(self):
        import audit_core.solana.integrations  # noqa: F401

        report = toolspec.doctor()
        assert report
        for entry in report:
            assert set(entry) >= {"name", "binary", "available", "purpose", "installHint"}
            assert isinstance(entry["available"], bool)


class TestBuild:
    def test_skip_tools(self, tmp_path):
        prog = _write_program(tmp_path, anchor=True)
        res = build.run_build(prog, skip_tools=True)
        assert res["ran"] is False
        assert "skip" in res["skippedReason"].lower()
        assert res["tool"] == "anchor build"

    def test_missing_binary_graceful(self, tmp_path, monkeypatch):
        prog = _write_program(tmp_path, anchor=False)
        monkeypatch.setattr("audit_core.runner.which", lambda name: False)
        res = build.run_build(prog)
        assert res["ran"] is False
        assert "not found" in res["skippedReason"]
        assert res["tool"] == "cargo build-sbf"

    def test_collects_existing_artifacts(self, tmp_path, monkeypatch):
        prog = _write_program(tmp_path, anchor=True)
        (prog / "target" / "idl").mkdir(parents=True)
        (prog / "target" / "idl" / "p.json").write_text("{}")
        (prog / "target" / "deploy").mkdir(parents=True)
        (prog / "target" / "deploy" / "p.so").write_bytes(b"\x00")
        monkeypatch.setattr("audit_core.runner.which", lambda name: False)
        res = build.run_build(prog)
        assert res["idl"] == ["target/idl/p.json"]
        assert res["so"] == ["target/deploy/p.so"]


def test_doctor_command_json(tmp_path, monkeypatch, capsys):
    import sys

    from audit_core.cli import main

    monkeypatch.setattr(sys, "argv", ["audit-core", "solana-doctor", "--json"])
    main()
    import json

    report = json.loads(capsys.readouterr().out)
    assert any(t["name"] == "anchor" for t in report)
