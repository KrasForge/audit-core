"""Tests for the ethvalue-scan CLI command and MCP tool (#439)."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

from audit_core.cli import main

SRC = """
contract Batch {
    mapping(address => uint256) public credit;
    function deposit(address[] calldata tos) external payable {
        for (uint256 i; i < tos.length; i++) {
            credit[tos[i]] += msg.value;
        }
    }
}
"""


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "Batch.sol").write_text(SRC)
    return repo


def test_cli_writes_static_analysis(tmp_path, monkeypatch):
    repo = _repo(tmp_path)
    out = tmp_path / "out"
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "ethvalue-scan", str(repo), "--output-dir", str(out)])
    main()
    sa = json.loads((out / "p3_automated_triage" / "static-analysis.json").read_text())
    run = next(r for r in sa["runs"] if r["tool"] == "ethvalue-scan")
    detectors = {f["detector"] for f in run["findings"]}
    assert "msgvalue-in-loop" in detectors
    assert "locked-ether" in detectors


def test_mcp_tool_folds(tmp_path):
    from audit_core.mcp_server import ethvalue_scan

    repo = _repo(tmp_path)
    out = tmp_path / "out"
    payload = asyncio.run(ethvalue_scan(str(repo), str(out)))
    assert any(r["tool"] == "ethvalue-scan" for r in payload["runs"])
