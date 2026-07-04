"""Tests for the erc20-scan CLI command and MCP tool (fourth wave Z)."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

from audit_core.cli import main

SRC = """
contract C {
    IERC20 token;
    function pay(address to, uint256 amount) external {
        token.transfer(to, amount);
    }
    function allow(address spender, uint256 amount) external {
        token.approve(spender, amount);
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
        ["audit-core", "erc20-scan", str(repo), "--output-dir", str(out)])
    main()
    sa = json.loads((out / "p3_automated_triage" / "static-analysis.json").read_text())
    run = next(r for r in sa["runs"] if r["tool"] == "erc20-scan")
    detectors = {f["detector"] for f in run["findings"]}
    assert "unchecked-erc20-transfer" in detectors
    assert "unchecked-erc20-approve" in detectors


def test_mcp_tool_folds(tmp_path):
    from audit_core.mcp_server import erc20_scan

    repo = _repo(tmp_path)
    out = tmp_path / "out"
    payload = asyncio.run(erc20_scan(str(repo), str(out)))
    assert any(r["tool"] == "erc20-scan" for r in payload["runs"])
