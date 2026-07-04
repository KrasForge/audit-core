"""Tests for the gas-scan CLI command and MCP tool (#408)."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

from audit_core.cli import main

SRC = """
contract Payout {
    function pay(address payable to, uint256 amount) external {
        to.transfer(amount);
        (bool ok, bytes memory ret) = to.call{value: amount}("");
        require(ok);
    }
}
"""


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "Payout.sol").write_text(SRC)
    return repo


def test_cli_writes_static_analysis(tmp_path, monkeypatch):
    repo = _repo(tmp_path)
    out = tmp_path / "out"
    monkeypatch.setattr(
        sys, "argv", ["audit-core", "gas-scan", str(repo), "--output-dir", str(out)])
    main()
    sa = json.loads((out / "p3_automated_triage" / "static-analysis.json").read_text())
    run = next(r for r in sa["runs"] if r["tool"] == "gas-scan")
    detectors = {f["detector"] for f in run["findings"]}
    assert "fixed-gas-stipend" in detectors
    assert "unbounded-returndata-copy" in detectors


def test_mcp_tool_folds(tmp_path):
    from audit_core.mcp_server import gas_scan

    repo = _repo(tmp_path)
    out = tmp_path / "out"
    payload = asyncio.run(gas_scan(str(repo), str(out)))
    assert any(r["tool"] == "gas-scan" for r in payload["runs"])
