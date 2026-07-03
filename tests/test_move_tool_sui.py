"""Tests for Move sui build orchestration (#63)."""

from __future__ import annotations

from audit_core.move_lang import toolspec
from audit_core.move_lang.integrations import build


def test_sui_toolspec_registered():
    import audit_core.move_lang.integrations  # noqa: F401

    assert any(t.name == "sui" for t in toolspec.all_tools())


def test_sui_compile_label(tmp_path):
    res = build.run_build(tmp_path, chain="sui", skip_tools=True)
    assert res["tool"] == "sui move build"


def test_sui_test_label(tmp_path):
    res = build.run_build(tmp_path, chain="sui", test=True, skip_tools=True)
    assert res["tool"] == "sui move test"


def test_sui_missing_binary_graceful(tmp_path, monkeypatch):
    monkeypatch.setattr(build, "which", lambda name: False)
    res = build.run_build(tmp_path, chain="sui")
    assert res["ran"] is False
    assert "not found" in res["skippedReason"]


def test_sui_invokes_build(tmp_path, monkeypatch):
    calls = {}

    class _Proc:
        returncode = 0

    def _run(cmd, cwd, timeout):
        calls["cmd"] = cmd
        return _Proc()

    monkeypatch.setattr(build, "which", lambda name: True)
    monkeypatch.setattr(build, "run", _run)
    res = build.run_build(tmp_path, chain="sui")
    assert res["ran"] is True
    assert calls["cmd"][:3] == ["sui", "move", "build"]
