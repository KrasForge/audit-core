"""The offline runner's self-check must fail when something is wrong. (AUDIT-212)"""

from __future__ import annotations

import json
import shutil
import subprocess

import pytest

from audit_core import runner
from audit_core import runner_doctor as rd


def test_one_broken_check_does_not_hide_the_others(monkeypatch):
    def check_first(_):
        raise RuntimeError("boom")

    def check_second(_):
        return rd.Check("second", True, "fine")

    monkeypatch.setattr(rd, "CHECKS", (check_first, check_second))
    result = rd.run_runner_doctor()
    assert result["ok"] is False
    assert [(c["name"], c["ok"]) for c in result["checks"]] == [("first", False), ("second", True)]
    assert "boom" in rd.format_report(result) and "not ready" in rd.format_report(result)


def test_a_machine_without_a_sandbox_is_not_ready(monkeypatch, tmp_path):
    monkeypatch.setattr(rd, "sandbox_backend", lambda: "")
    assert rd.check_sandbox(tmp_path / "s").ok is False


def test_a_reachable_host_fails_the_offline_check(monkeypatch, tmp_path):
    class Socket:
        def __enter__(self):
            return self

        def __exit__(self, *_):
            return None

    monkeypatch.setattr(rd.socket, "create_connection", lambda *a, **k: Socket())
    monkeypatch.setattr(rd.socket, "getaddrinfo", lambda *a: [])
    check = rd.check_offline(tmp_path)
    assert not check.ok and "DNS" in check.detail


@pytest.mark.parametrize("ran", [True, False])
def test_ffi_that_worked_fails_the_check(monkeypatch, tmp_path, ran):
    def fake(cmd, *, cwd, **_):
        if ran:
            (cwd / "ffi-ran").touch()
        shell = "Success" if ran else "Failure"
        out = json.dumps({"t": {"test_results": {
            "test_shell()": {"status": shell}, "test_plain()": {"status": "Success"}}}})
        return subprocess.CompletedProcess(cmd, 0, out, "")

    monkeypatch.setattr(rd, "run", fake)
    assert rd.check_ffi(tmp_path / "p").ok is (not ran)


@pytest.mark.skipif(runner.sandbox_backend() != "bwrap", reason="no bubblewrap here")
def test_the_real_sandbox_holds(tmp_path):
    assert rd.check_sandbox(tmp_path / "s").ok


@pytest.mark.skipif(not shutil.which("forge"), reason="forge not installed")
def test_the_doctor_calls_a_tool_that_cannot_compile_broken(monkeypatch, tmp_path):
    monkeypatch.setattr(rd, "COMPILERS", ("0.4.1",))
    assert rd.check_compile(tmp_path / "c").ok is False
