"""Tests for the validation-scan CLI command and MCP tool (#414)."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

from audit_core.cli import main

SRC = """
contract C {
    address public feed;
    function setFeed(address newFeed) external onlyOwner {
        feed = newFeed;
    }
    function arm(address spender) external {
        token.approve(spender, type(uint256).max);
    }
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
        ["audit-core", "validation-scan", str(repo), "--output-dir", str(out)])
    main()
    sa = json.loads((out / "p3_automated_triage" / "static-analysis.json").read_text())
    run = next(r for r in sa["runs"] if r["tool"] == "validation-scan")
    detectors = {f["detector"] for f in run["findings"]}
    assert "missing-zero-address-check" in detectors
    assert "unbounded-approval" in detectors


def test_mcp_tool_folds(tmp_path):
    from audit_core.mcp_server import validation_scan

    repo = _repo(tmp_path)
    out = tmp_path / "out"
    payload = asyncio.run(validation_scan(str(repo), str(out)))
    assert any(r["tool"] == "validation-scan" for r in payload["runs"])
