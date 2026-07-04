"""Tests for the randomness-scan CLI command and MCP tool (#371)."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

from audit_core.cli import main

SRC = """
contract Lottery {
    function draw() external view returns (uint256) {
        return uint256(keccak256(abi.encode(block.timestamp, msg.sender))) % players.length;
    }
    function elapsed() external view returns (uint256) {
        return (block.number - start) * 12;
    }
}
"""


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "Lottery.sol").write_text(SRC)
    return repo


def test_cli_writes_static_analysis(tmp_path, monkeypatch):
    repo = _repo(tmp_path)
    out = tmp_path / "out"
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "randomness-scan", str(repo), "--output-dir", str(out)])
    main()
    sa = json.loads((out / "p3_automated_triage" / "static-analysis.json").read_text())
    run = next(r for r in sa["runs"] if r["tool"] == "randomness-scan")
    detectors = {f["detector"] for f in run["findings"]}
    assert "weak-randomness" in detectors
    assert "block-number-as-clock" in detectors


def test_mcp_tool_folds(tmp_path):
    from audit_core.mcp_server import randomness_scan

    repo = _repo(tmp_path)
    out = tmp_path / "out"
    payload = asyncio.run(randomness_scan(str(repo), str(out)))
    assert any(r["tool"] == "randomness-scan" for r in payload["runs"])
