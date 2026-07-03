"""Tests for ink! cargo-contract build orchestration (#98)."""

from __future__ import annotations

from audit_core.ink import toolspec
from audit_core.ink.integrations import build


class TestToolSpecs:
    def test_cargo_contract_registered(self):
        import audit_core.ink.integrations  # noqa: F401

        assert any(t.name == "cargo-contract" for t in toolspec.all_tools())

    def test_doctor_shape(self):
        import audit_core.ink.integrations  # noqa: F401

        for entry in toolspec.doctor():
            assert set(entry) >= {"name", "binary", "available", "purpose", "installHint"}


class TestBuild:
    def test_skip_tools(self, tmp_path):
        res = build.run_build(tmp_path, skip_tools=True)
        assert res["ran"] is False
        assert "skip" in res["skippedReason"].lower()

    def test_missing_binary_graceful(self, tmp_path, monkeypatch):
        monkeypatch.setattr(build, "which", lambda name: False)
        res = build.run_build(tmp_path)
        assert res["ran"] is False
        assert "not found" in res["skippedReason"]

    def test_collects_artifacts(self, tmp_path, monkeypatch):
        tgt = tmp_path / "target" / "ink"
        tgt.mkdir(parents=True)
        (tgt / "flipper.contract").write_text("{}")
        (tgt / "flipper.wasm").write_bytes(b"\x00")
        monkeypatch.setattr(build, "which", lambda name: False)
        res = build.run_build(tmp_path)
        assert res["contract"] == ["target/ink/flipper.contract"]
        assert res["wasm"] == ["target/ink/flipper.wasm"]


def test_doctor_command_json(monkeypatch, capsys):
    import sys

    from audit_core.cli import main

    monkeypatch.setattr(sys, "argv", ["audit-core", "ink-doctor", "--json"])
    main()
    import json

    report = json.loads(capsys.readouterr().out)
    assert any(t["name"] == "cargo-contract" for t in report)


def test_build_command(tmp_path, monkeypatch):
    import sys

    from audit_core.cli import main

    pkg = tmp_path / "p"
    pkg.mkdir()
    monkeypatch.setattr(sys, "argv", ["audit-core", "ink-build", str(pkg), "--skip-tools"])
    main()
