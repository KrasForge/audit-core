"""Tests for the bridge-scan CLI command and MCP tool (#389)."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

from audit_core.cli import main

SRC = """
contract App is OApp {
    function _lzReceive(Origin calldata origin, bytes calldata message) internal override {
        (address to, uint256 amount) = abi.decode(message, (address, uint256));
        _mint(to, amount);
    }
}
"""


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "App.sol").write_text(SRC)
    return repo


def test_cli_writes_static_analysis(tmp_path, monkeypatch):
    repo = _repo(tmp_path)
    out = tmp_path / "out"
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "bridge-scan", str(repo), "--output-dir", str(out)])
    main()
    sa = json.loads((out / "p3_automated_triage" / "static-analysis.json").read_text())
    run = next(r for r in sa["runs"] if r["tool"] == "bridge-scan")
    assert any(f["detector"] == "untrusted-remote" for f in run["findings"])


def test_mcp_tool_folds(tmp_path):
    from audit_core.mcp_server import bridge_scan

    repo = _repo(tmp_path)
    out = tmp_path / "out"
    payload = asyncio.run(bridge_scan(str(repo), str(out)))
    assert any(r["tool"] == "bridge-scan" for r in payload["runs"])
