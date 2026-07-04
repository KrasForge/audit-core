"""Tests for the dos-scan CLI command and MCP tool (#341)."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

from audit_core.cli import main

SRC = """
contract Airdrop {
    address[] public recipients;
    function payout() external {
        for (uint256 i = 0; i < recipients.length; i++) {
            payable(recipients[i]).transfer(1 ether);
        }
    }
}
"""


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "Airdrop.sol").write_text(SRC)
    return repo


def test_cli_writes_static_analysis(tmp_path, monkeypatch):
    repo = _repo(tmp_path)
    out = tmp_path / "out"
    monkeypatch.setattr(
        sys, "argv", ["audit-core", "dos-scan", str(repo), "--output-dir", str(out)])
    main()
    sa = json.loads((out / "p3_automated_triage" / "static-analysis.json").read_text())
    run = next(r for r in sa["runs"] if r["tool"] == "dos-scan")
    detectors = {f["detector"] for f in run["findings"]}
    assert "unbounded-loop" in detectors
    assert "call-in-loop" in detectors


def test_mcp_tool_folds(tmp_path):
    from audit_core.mcp_server import dos_scan

    repo = _repo(tmp_path)
    out = tmp_path / "out"
    payload = asyncio.run(dos_scan(str(repo), str(out)))
    assert any(r["tool"] == "dos-scan" for r in payload["runs"])
