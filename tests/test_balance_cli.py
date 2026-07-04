"""Tests for the balance-scan CLI command and MCP tool (fourth wave AA)."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

from audit_core.cli import main

SRC = """
contract C {
    uint256 public totalDeposits;
    IERC20 token;
    function check() external view {
        require(address(this).balance >= totalDeposits, "shortfall");
    }
    function empty() external view returns (bool) {
        return token.balanceOf(address(this)) == 0;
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
        ["audit-core", "balance-scan", str(repo), "--output-dir", str(out)])
    main()
    sa = json.loads((out / "p3_automated_triage" / "static-analysis.json").read_text())
    run = next(r for r in sa["runs"] if r["tool"] == "balance-scan")
    detectors = {f["detector"] for f in run["findings"]}
    assert "self-balance-accounting" in detectors
    assert "strict-balance-equality" in detectors


def test_mcp_tool_folds(tmp_path):
    from audit_core.mcp_server import balance_scan

    repo = _repo(tmp_path)
    out = tmp_path / "out"
    payload = asyncio.run(balance_scan(str(repo), str(out)))
    assert any(r["tool"] == "balance-scan" for r in payload["runs"])
