"""Tests for the shared subprocess runner (#1060)."""

from __future__ import annotations

import subprocess
from pathlib import Path
from unittest.mock import patch

from audit_core.runner import run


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
