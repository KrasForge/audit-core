"""Tests for the l2-scan CLI command and MCP tool (#1715)."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

from audit_core.cli import main

SRC = """
contract L2Receiver {
    address public l1Owner;
    function setConfig(uint256 v) external {
        require(msg.sender == l1Owner, "not owner");
    }
}
"""


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "L2Receiver.sol").write_text(SRC)
    return repo


def test_cli_writes_static_analysis(tmp_path, monkeypatch):
    repo = _repo(tmp_path)
    out = tmp_path / "out"
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "l2-scan", str(repo), "--output-dir", str(out)])
    main()
    sa = json.loads((out / "p3_automated_triage" / "static-analysis.json").read_text())
    run = next(r for r in sa["runs"] if r["tool"] == "l2-scan")
    detectors = {f["detector"] for f in run["findings"]}
    assert "l2-alias-check-missing" in detectors


def test_mcp_tool_folds(tmp_path):
    from audit_core.mcp_server import l2_scan

    repo = _repo(tmp_path)
    out = tmp_path / "out"
    payload = asyncio.run(l2_scan(str(repo), str(out)))
    assert any(r["tool"] == "l2-scan" for r in payload["runs"])
