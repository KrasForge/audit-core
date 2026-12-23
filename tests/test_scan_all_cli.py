"""Tests for the scan-all CLI command and MCP tool (#457)."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

from audit_core.cli import main
from audit_core.phases.p3_automated_triage.scan_all import registered_tools

SRC = """
pragma solidity ^0.7.0;

contract Bad {
    address public owner;
    function setOwner(address o) external { owner = o; }
    function draw() external view returns (uint256) {
        return uint256(block.prevrandao) % 10;
    }
    function pay(address to, uint256 amount) external { to.transfer(amount); }
}
"""


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "Bad.sol").write_text(SRC)
    return repo


def test_cli_writes_every_pass_run(tmp_path, monkeypatch):
    repo = _repo(tmp_path)
    out = tmp_path / "out"
    monkeypatch.setattr(
        sys, "argv", ["audit-core", "scan-all", str(repo), "--output-dir", str(out)])
    main()
    sa = json.loads((out / "p3_automated_triage" / "static-analysis.json").read_text())
    tools = {r["tool"] for r in sa["runs"]}
    assert set(registered_tools()) <= tools
    # findings from several different passes are present
    detectors = {f["detector"] for r in sa["runs"] for f in r["findings"]}
    assert "missing-zero-address-check" in detectors
    assert "weak-randomness" in detectors
    assert "fixed-gas-stipend" in detectors


def test_mcp_tool_folds(tmp_path):
    from audit_core.mcp_server import scan_all

    repo = _repo(tmp_path)
    out = tmp_path / "out"
    payload = asyncio.run(scan_all(str(repo), str(out)))
    tools = {r["tool"] for r in payload["runs"]}
    assert set(registered_tools()) <= tools
