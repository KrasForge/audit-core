"""Tests for the governance-scan CLI command and MCP tool (#383)."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

from audit_core.cli import main

SRC = """
contract Gov {
    mapping(uint256 => uint256) public proposalVotes;
    function castVote(uint256 proposalId, bool support) external {
        uint256 weight = token.balanceOf(msg.sender);
        proposalVotes[proposalId] += weight;
    }
}
"""


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "Gov.sol").write_text(SRC)
    return repo


def test_cli_writes_static_analysis(tmp_path, monkeypatch):
    repo = _repo(tmp_path)
    out = tmp_path / "out"
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "governance-scan", str(repo), "--output-dir", str(out)])
    main()
    sa = json.loads((out / "p3_automated_triage" / "static-analysis.json").read_text())
    run = next(r for r in sa["runs"] if r["tool"] == "governance-scan")
    assert any(f["detector"] == "live-balance-voting" for f in run["findings"])


def test_mcp_tool_folds(tmp_path):
    from audit_core.mcp_server import governance_scan

    repo = _repo(tmp_path)
    out = tmp_path / "out"
    payload = asyncio.run(governance_scan(str(repo), str(out)))
    assert any(r["tool"] == "governance-scan" for r in payload["runs"])
