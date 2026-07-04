"""Tests for the oracle-scan CLI command and MCP tool (#316)."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

from audit_core.cli import main

SRC = """
contract Consumer {
    function getPrice() public view returns (uint256) {
        (, int256 price, , , ) = feed.latestRoundData();
        return uint256(price);
    }
}
"""


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "Consumer.sol").write_text(SRC)
    return repo


def test_cli_writes_static_analysis(tmp_path, monkeypatch):
    repo = _repo(tmp_path)
    out = tmp_path / "out"
    monkeypatch.setattr(
        sys, "argv", ["audit-core", "oracle-scan", str(repo), "--output-dir", str(out)])
    main()
    sa = json.loads((out / "p3_automated_triage" / "static-analysis.json").read_text())
    run = next(r for r in sa["runs"] if r["tool"] == "oracle-scan")
    assert any(f["detector"] == "stale-oracle" for f in run["findings"])


def test_mcp_tool_folds(tmp_path):
    from audit_core.mcp_server import oracle_scan

    repo = _repo(tmp_path)
    out = tmp_path / "out"
    payload = asyncio.run(oracle_scan(str(repo), str(out)))
    assert any(r["tool"] == "oracle-scan" for r in payload["runs"])
