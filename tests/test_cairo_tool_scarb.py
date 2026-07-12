"""Tests for Cairo scarb build orchestration (#80)."""

from __future__ import annotations

from audit_core.cairo import toolspec
from audit_core.cairo.integrations import build


class TestToolSpecs:
    def test_scarb_registered(self):
        import audit_core.cairo.integrations  # noqa: F401

        assert any(t.name == "scarb" for t in toolspec.all_tools())

    def test_doctor_shape(self):
        import audit_core.cairo.integrations  # noqa: F401

        for entry in toolspec.doctor():
            assert set(entry) >= {"name", "binary", "available", "purpose", "installHint"}


class TestBuild:
    def test_skip_tools(self, tmp_path):
        res = build.run_build(tmp_path, skip_tools=True)
        assert res["ran"] is False
        assert "skip" in res["skippedReason"].lower()

    def test_missing_binary_graceful(self, tmp_path, monkeypatch):
        monkeypatch.setattr("audit_core.runner.which", lambda name: False)
        res = build.run_build(tmp_path)
        assert res["ran"] is False
        assert "not found" in res["skippedReason"]

    def test_collects_artifacts(self, tmp_path, monkeypatch):
        tgt = tmp_path / "target" / "dev"
        tgt.mkdir(parents=True)
        (tgt / "vault.contract_class.json").write_text("{}")
        monkeypatch.setattr("audit_core.runner.which", lambda name: False)
        res = build.run_build(tmp_path)
        assert res["sierra"] == ["target/dev/vault.contract_class.json"]


def test_doctor_command_json(monkeypatch, capsys):
    import sys

    from audit_core.cli import main

    monkeypatch.setattr(sys, "argv", ["audit-core", "cairo-doctor", "--json"])
    main()
    import json

    report = json.loads(capsys.readouterr().out)
    assert any(t["name"] == "scarb" for t in report)


def test_build_command(tmp_path, monkeypatch):
    import sys

    from audit_core.cli import main

    pkg = tmp_path / "p"
    pkg.mkdir()
    monkeypatch.setattr(sys, "argv", ["audit-core", "cairo-build", str(pkg), "--skip-tools"])
    main()
