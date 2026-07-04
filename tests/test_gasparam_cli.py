"""Tests for the gasparam-scan CLI command and MCP tool (fourth wave AB)."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

from audit_core.cli import main

SRC = """
contract C {
    function poke(address target) external {
        (bool ok, ) = target.call{gas: 100000}("");
        require(ok);
    }
    function run() external view {
        require(gasleft() > 100000, "oog");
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
        ["audit-core", "gasparam-scan", str(repo), "--output-dir", str(out)])
    main()
    sa = json.loads((out / "p3_automated_triage" / "static-analysis.json").read_text())
    run = next(r for r in sa["runs"] if r["tool"] == "gasparam-scan")
    detectors = {f["detector"] for f in run["findings"]}
    assert "hardcoded-call-gas" in detectors
    assert "gasleft-branch" in detectors


def test_mcp_tool_folds(tmp_path):
    from audit_core.mcp_server import gasparam_scan

    repo = _repo(tmp_path)
    out = tmp_path / "out"
    payload = asyncio.run(gasparam_scan(str(repo), str(out)))
    assert any(r["tool"] == "gasparam-scan" for r in payload["runs"])
