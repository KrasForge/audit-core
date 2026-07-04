"""Tests for the context-hazard-scan CLI command and MCP tool (seventh wave AG)."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

from audit_core.cli import main

SRC = """
contract C is Initializable {
    address public immutable owner;
    function initialize(address o) external initializer {
        owner = o;
    }
    function refund() external view returns (uint256) {
        require(tx.gasprice <= 100 gwei, "too high");
        return tx.gasprice * 21000;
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
        ["audit-core", "context-hazard-scan", str(repo), "--output-dir", str(out)])
    main()
    sa = json.loads((out / "p3_automated_triage" / "static-analysis.json").read_text())
    run = next(r for r in sa["runs"] if r["tool"] == "context-hazard-scan")
    detectors = {f["detector"] for f in run["findings"]}
    assert "immutable-in-upgradeable" in detectors
    assert "tx-gasprice-dependence" in detectors


def test_mcp_tool_folds(tmp_path):
    from audit_core.mcp_server import context_hazard_scan

    repo = _repo(tmp_path)
    out = tmp_path / "out"
    payload = asyncio.run(context_hazard_scan(str(repo), str(out)))
    assert any(r["tool"] == "context-hazard-scan" for r in payload["runs"])
