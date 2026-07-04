"""Tests for the oracle-guard-scan CLI command and MCP tool (sixth wave AD)."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

from audit_core.cli import main

SRC = """
contract C {
    AggregatorV3Interface feed;
    function price() external view returns (int256) {
        (, int256 answer,,,) = feed.latestRoundData();
        return answer;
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
        ["audit-core", "oracle-guard-scan", str(repo), "--output-dir", str(out)])
    main()
    sa = json.loads((out / "p3_automated_triage" / "static-analysis.json").read_text())
    run = next(r for r in sa["runs"] if r["tool"] == "oracle-guard-scan")
    detectors = {f["detector"] for f in run["findings"]}
    assert "unchecked-chainlink-bounds" in detectors
    assert "missing-sequencer-uptime" in detectors


def test_mcp_tool_folds(tmp_path):
    from audit_core.mcp_server import oracle_guard_scan

    repo = _repo(tmp_path)
    out = tmp_path / "out"
    payload = asyncio.run(oracle_guard_scan(str(repo), str(out)))
    assert any(r["tool"] == "oracle-guard-scan" for r in payload["runs"])
