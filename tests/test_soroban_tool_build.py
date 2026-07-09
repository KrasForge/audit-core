"""Tests for the Soroban build orchestration (pack parity)."""

from __future__ import annotations

import json

from audit_core.soroban import toolspec
from audit_core.soroban.integrations import build


class TestToolSpecs:
    def test_stellar_cli_registered(self):
        import audit_core.soroban.integrations.build  # noqa: F401

        assert any(t.name == "stellar-cli" for t in toolspec.all_tools())

    def test_doctor_shape(self):
        import audit_core.soroban.integrations.build  # noqa: F401

        for entry in toolspec.doctor():
            assert set(entry) >= {"name", "binary", "available", "purpose", "installHint"}


class TestBuild:
    def test_skip_tools(self, tmp_path):
        res = build.run_build(tmp_path, skip_tools=True)
        assert res["ran"] is False
        assert "skip" in res["skippedReason"].lower()

    def test_missing_toolchain_graceful(self, tmp_path, monkeypatch):
        monkeypatch.setattr(build, "which", lambda name: False)
        res = build.run_build(tmp_path)
        assert res["ran"] is False
        assert "found" in res["skippedReason"]

    def test_collects_wasm(self, tmp_path, monkeypatch):
        tgt = tmp_path / "target" / "wasm32-unknown-unknown" / "release"
        tgt.mkdir(parents=True)
        (tgt / "vault.wasm").write_bytes(b"\x00")
        monkeypatch.setattr(build, "which", lambda name: False)
        res = build.run_build(tmp_path)
        assert res["wasm"] == ["target/wasm32-unknown-unknown/release/vault.wasm"]

    def test_prefers_stellar(self, tmp_path, monkeypatch):
        calls = {}

        def fake_run(cmd, cwd, timeout=600):
            calls["cmd"] = cmd

            class P:
                returncode = 0

            return P()

        monkeypatch.setattr(build, "which", lambda name: name == "stellar")
        monkeypatch.setattr(build, "run", fake_run)
        res = build.run_build(tmp_path)
        assert calls["cmd"][:2] == ["stellar", "contract"]
        assert res["ran"] is True and res["ok"] is True

    def test_falls_back_to_cargo(self, tmp_path, monkeypatch):
        calls = {}

        def fake_run(cmd, cwd, timeout=600):
            calls["cmd"] = cmd

            class P:
                returncode = 0

            return P()

        monkeypatch.setattr(build, "which", lambda name: name == "cargo")
        monkeypatch.setattr(build, "run", fake_run)
        build.run_build(tmp_path)
        assert calls["cmd"][0] == "cargo"
        assert "wasm32-unknown-unknown" in calls["cmd"]


def test_build_command_writes_artifact(tmp_path, monkeypatch):
    import sys

    from audit_core.cli import main

    pkg = tmp_path / "p"
    pkg.mkdir()
    out = tmp_path / "out"
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "soroban-build", str(pkg), "--skip-tools",
         "--output-dir", str(out)],
    )
    main()
    artifact = out / "soroban" / "build.json"
    assert artifact.is_file()
    assert json.loads(artifact.read_text())["ran"] is False
