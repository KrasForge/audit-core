"""Tests for Move aptos build orchestration and the tool registry (#62)."""

from __future__ import annotations

from audit_core.move_lang import toolspec
from audit_core.move_lang.integrations import build


class TestToolSpecs:
    def test_aptos_registered(self):
        import audit_core.move_lang.integrations  # noqa: F401

        assert any(t.name == "aptos" for t in toolspec.all_tools())

    def test_doctor_report_shape(self):
        import audit_core.move_lang.integrations  # noqa: F401

        for entry in toolspec.doctor():
            assert set(entry) >= {"name", "binary", "available", "purpose", "installHint"}
            assert isinstance(entry["available"], bool)


class TestBuild:
    def test_skip_tools(self, tmp_path):
        res = build.run_build(tmp_path, chain="aptos", skip_tools=True)
        assert res["ran"] is False
        assert "skip" in res["skippedReason"].lower()
        assert res["tool"] == "aptos move compile"

    def test_test_action_label(self, tmp_path):
        res = build.run_build(tmp_path, chain="aptos", test=True, skip_tools=True)
        assert res["tool"] == "aptos move test"

    def test_missing_binary_graceful(self, tmp_path, monkeypatch):
        monkeypatch.setattr(build, "which", lambda name: False)
        res = build.run_build(tmp_path, chain="aptos")
        assert res["ran"] is False
        assert "not found" in res["skippedReason"]

    def test_unsupported_chain(self, tmp_path):
        res = build.run_build(tmp_path, chain="nope", skip_tools=True)
        assert res["ran"] is False
        assert "unsupported" in res["skippedReason"]


def test_doctor_command_json(monkeypatch, capsys):
    import sys

    from audit_core.cli import main

    monkeypatch.setattr(sys, "argv", ["audit-core", "move-doctor", "--json"])
    main()
    import json

    report = json.loads(capsys.readouterr().out)
    assert any(t["name"] == "aptos" for t in report)


def test_build_command(tmp_path, monkeypatch):
    import sys

    from audit_core.cli import main

    pkg = tmp_path / "p"
    pkg.mkdir()
    monkeypatch.setattr(
        sys, "argv", ["audit-core", "move-build", str(pkg), "--chain", "aptos", "--skip-tools"]
    )
    main()  # should not raise
