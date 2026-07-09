"""Tests for the rust_wasm build orchestration + doctor (pack parity)."""

from __future__ import annotations

import json

from audit_core.rust_wasm import toolspec
from audit_core.rust_wasm.integrations import build


class TestToolSpecs:
    def test_cargo_registered(self):
        import audit_core.rust_wasm.integrations.build  # noqa: F401

        assert any(t.name == "cargo" for t in toolspec.all_tools())

    def test_doctor_shape(self):
        import audit_core.rust_wasm.integrations.build  # noqa: F401

        for entry in toolspec.doctor():
            assert set(entry) >= {"name", "binary", "available", "purpose", "installHint"}


class TestBuild:
    def test_skip_tools(self, tmp_path):
        res = build.run_build(tmp_path, skip_tools=True)
        assert res["ran"] is False
        assert "skip" in res["skippedReason"].lower()

    def test_missing_cargo_graceful(self, tmp_path, monkeypatch):
        from audit_core.rust_wasm import cargo

        monkeypatch.setattr(cargo, "which", lambda name: False)
        res = build.run_build(tmp_path)
        assert res["ran"] is False
        assert "not found" in res["skippedReason"]

    def test_collects_wasm(self, tmp_path, monkeypatch):
        from audit_core.rust_wasm import cargo

        tgt = tmp_path / "target" / "wasm32-unknown-unknown" / "release"
        tgt.mkdir(parents=True)
        (tgt / "flipper.wasm").write_bytes(b"\x00")
        monkeypatch.setattr(cargo, "which", lambda name: False)
        res = build.run_build(tmp_path)
        assert res["wasm"] == ["target/wasm32-unknown-unknown/release/flipper.wasm"]

    def test_uses_wasm_target(self, tmp_path, monkeypatch):
        from audit_core.rust_wasm import cargo

        calls = {}

        def fake_run(cmd, cwd, timeout=600):
            calls["cmd"] = cmd

            class P:
                returncode = 0
                stdout = ""
                stderr = ""

            return P()

        monkeypatch.setattr(cargo, "which", lambda name: True)
        monkeypatch.setattr(cargo, "run", fake_run)
        build.run_build(tmp_path)
        assert "wasm32-unknown-unknown" in calls["cmd"]


def test_doctor_command_json(monkeypatch, capsys):
    import sys

    from audit_core.cli import main

    monkeypatch.setattr(sys, "argv", ["audit-core", "rust-wasm-doctor", "--json"])
    main()
    report = json.loads(capsys.readouterr().out)
    names = {t["name"] for t in report}
    assert {"cargo", "cargo-audit"} <= names


def test_build_command_writes_artifact(tmp_path, monkeypatch):
    import sys

    from audit_core.cli import main

    pkg = tmp_path / "p"
    pkg.mkdir()
    out = tmp_path / "out"
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "rust-wasm-build", str(pkg), "--skip-tools",
         "--output-dir", str(out)],
    )
    main()
    assert (out / "rust_wasm" / "build.json").is_file()
