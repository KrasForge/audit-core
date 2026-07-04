"""Tests for the mev-scan CLI command and MCP tool (#347)."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

from audit_core.cli import main

SRC = """
contract Trader {
    IRouter router;
    function go(uint256 amountIn, address[] calldata path) external {
        router.swapExactTokensForTokens(amountIn, 0, path, msg.sender, block.timestamp);
    }
}
"""


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "Trader.sol").write_text(SRC)
    return repo


def test_cli_writes_static_analysis(tmp_path, monkeypatch):
    repo = _repo(tmp_path)
    out = tmp_path / "out"
    monkeypatch.setattr(
        sys, "argv", ["audit-core", "mev-scan", str(repo), "--output-dir", str(out)])
    main()
    sa = json.loads((out / "p3_automated_triage" / "static-analysis.json").read_text())
    run = next(r for r in sa["runs"] if r["tool"] == "mev-scan")
    detectors = {f["detector"] for f in run["findings"]}
    assert "missing-slippage" in detectors
    assert "unprotected-deadline" in detectors


def test_mcp_tool_folds(tmp_path):
    from audit_core.mcp_server import mev_scan

    repo = _repo(tmp_path)
    out = tmp_path / "out"
    payload = asyncio.run(mev_scan(str(repo), str(out)))
    assert any(r["tool"] == "mev-scan" for r in payload["runs"])
