"""Tests for the shared subprocess runner (#1060)."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path
from unittest.mock import patch

from audit_core.runner import (
    SKIP_TOOLS_REASON,
    run,
    tool_envelope,
    tool_skip_reason,
    which,
)


def test_nonzero_exit_does_not_raise(tmp_path: Path):
    result = run(["false"], cwd=tmp_path)
    assert result.returncode != 0


def test_timeout_returns_124_not_raises(tmp_path: Path):
    # #1060: a hanging tool must degrade gracefully — run() catches
    # TimeoutExpired and returns a non-zero CompletedProcess instead of raising.
    def _raise(*args, **kwargs):
        raise subprocess.TimeoutExpired(cmd=["forge", "coverage"], timeout=5,
                                        output="partial", stderr="")

    with patch("audit_core.runner.subprocess.run", side_effect=_raise):
        result = run(["forge", "coverage"], cwd=tmp_path, timeout=5)

    assert isinstance(result, subprocess.CompletedProcess)
    assert result.returncode == 124
    assert result.stdout == "partial"
    assert "timed out" in result.stderr


def test_timeout_handles_bytes_and_none_output(tmp_path: Path):
    def _raise(*args, **kwargs):
        raise subprocess.TimeoutExpired(cmd=["x"], timeout=1, output=b"bytes",
                                        stderr=None)

    with patch("audit_core.runner.subprocess.run", side_effect=_raise):
        result = run(["x"], cwd=tmp_path, timeout=1)

    assert result.returncode == 124
    assert result.stdout == "bytes"
    assert "timed out" in result.stderr


def test_missing_binary_returns_127_not_raises(tmp_path: Path):
    # #1060: a binary that is not on PATH (or a stale/incorrect `which` guard)
    # must degrade like a timeout — run() catches FileNotFoundError and returns
    # a return-code-127 CompletedProcess instead of aborting the phase.
    result = run(["definitely-not-a-real-binary-xyz", "--version"], cwd=tmp_path)
    assert isinstance(result, subprocess.CompletedProcess)
    assert result.returncode == 127
    assert result.stdout == ""
    assert "could not be executed" in result.stderr


def test_oserror_returns_127(tmp_path: Path):
    # A non-executable file (PermissionError is an OSError) degrades the same way.
    def _raise(*args, **kwargs):
        raise PermissionError(13, "Permission denied")

    with patch("audit_core.runner.subprocess.run", side_effect=_raise):
        result = run(["tool"], cwd=tmp_path)

    assert result.returncode == 127
    assert "could not be executed" in result.stderr


# ── which() PATH lookup (#1672) ──────────────────────────────────────────────

def test_which_finds_present_binary():
    # #1672: which() must use the stdlib (shutil.which) rather than shelling out
    # to an external `which` binary, which is absent on minimal containers.
    name = shutil.which("sh") or shutil.which("ls")
    assert name is not None, "expected a common binary (sh/ls) on PATH"
    # Pass the bare name; which() resolves it via PATH.
    assert which(Path(name).name) is True


def test_which_missing_binary_is_false():
    assert which("definitely-not-a-real-binary-xyz123") is False


# ── shared tool-skip envelope (#1655) ────────────────────────────────────────

def test_tool_skip_reason_skip_tools_wins():
    assert tool_skip_reason("slither", skip_tools=True) == SKIP_TOOLS_REASON


def test_tool_skip_reason_missing_binary():
    with patch("audit_core.runner.which", return_value=False):
        assert tool_skip_reason("slither") == "slither not found on PATH"


def test_tool_skip_reason_missing_binary_with_hint():
    with patch("audit_core.runner.which", return_value=False):
        assert tool_skip_reason("tact", install_hint="npm i -g @tact-lang/compiler") == (
            "tact not found on PATH (npm i -g @tact-lang/compiler)"
        )


def test_tool_skip_reason_available_is_empty():
    with patch("audit_core.runner.which", return_value=True):
        assert tool_skip_reason("slither") == ""


def test_tool_envelope_available_should_run():
    with patch("audit_core.runner.which", return_value=True):
        env, should_run = tool_envelope("slither", "slither")
    assert should_run is True
    assert env == {"tool": "slither", "ran": False, "ok": False, "skippedReason": ""}


def test_tool_envelope_missing_does_not_run():
    with patch("audit_core.runner.which", return_value=False):
        env, should_run = tool_envelope("slither", "slither")
    assert should_run is False
    assert env["skippedReason"] == "slither not found on PATH"


def test_tool_envelope_skip_tools_does_not_run():
    env, should_run = tool_envelope("slither", "slither", skip_tools=True)
    assert should_run is False
    assert env["skippedReason"] == SKIP_TOOLS_REASON
