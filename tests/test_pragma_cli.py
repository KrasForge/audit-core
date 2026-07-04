"""Tests for the pragma-scan CLI command and MCP tool (#432)."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

from audit_core.cli import main

SRC = """// SPDX-License-Identifier: MIT
pragma solidity ^0.7.6;

contract C {
    uint256 public x;
}
"""


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "C.sol").write_text(SRC)
    return repo


def test_cli_writes_static_analysis(tmp_path, monkeypatch):
    repo = _repo(tmp_path)
    out = tmp_path / "out"
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "pragma-scan", str(repo), "--output-dir", str(out)])
    main()
    sa = json.loads((out / "p3_automated_triage" / "static-analysis.json").read_text())
    run = next(r for r in sa["runs"] if r["tool"] == "pragma-scan")
    detectors = {f["detector"] for f in run["findings"]}
    assert "floating-pragma" in detectors
    assert "outdated-pragma" in detectors


def test_mcp_tool_folds(tmp_path):
    from audit_core.mcp_server import pragma_scan

    repo = _repo(tmp_path)
    out = tmp_path / "out"
    payload = asyncio.run(pragma_scan(str(repo), str(out)))
    assert any(r["tool"] == "pragma-scan" for r in payload["runs"])
