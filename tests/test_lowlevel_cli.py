"""Tests for the lowlevel-scan CLI command and MCP tool (#365)."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

from audit_core.cli import main

SRC = """
contract Forwarder {
    function execute(address target, bytes calldata data) external {
        target.call(data);
    }
}
"""


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "Forwarder.sol").write_text(SRC)
    return repo


def test_cli_writes_static_analysis(tmp_path, monkeypatch):
    repo = _repo(tmp_path)
    out = tmp_path / "out"
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "lowlevel-scan", str(repo), "--output-dir", str(out)])
    main()
    sa = json.loads((out / "p3_automated_triage" / "static-analysis.json").read_text())
    run = next(r for r in sa["runs"] if r["tool"] == "lowlevel-scan")
    detectors = {f["detector"] for f in run["findings"]}
    assert "unchecked-call" in detectors
    assert "arbitrary-call" in detectors


def test_mcp_tool_folds(tmp_path):
    from audit_core.mcp_server import lowlevel_scan

    repo = _repo(tmp_path)
    out = tmp_path / "out"
    payload = asyncio.run(lowlevel_scan(str(repo), str(out)))
    assert any(r["tool"] == "lowlevel-scan" for r in payload["runs"])
