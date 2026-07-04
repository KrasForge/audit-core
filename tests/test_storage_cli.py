"""Tests for the storage-scan CLI command and MCP tool (#445)."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

from audit_core.cli import main

SRC = """
contract C {
    mapping(address => uint256) public balances;
    struct Item { uint256 x; }
    Item[] items;
    function wipe() external {
        delete balances;
    }
    function bad(uint256 i) external {
        Item storage it;
        it.x = i;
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
        ["audit-core", "storage-scan", str(repo), "--output-dir", str(out)])
    main()
    sa = json.loads((out / "p3_automated_triage" / "static-analysis.json").read_text())
    run = next(r for r in sa["runs"] if r["tool"] == "storage-scan")
    detectors = {f["detector"] for f in run["findings"]}
    assert "delete-mapping-noop" in detectors
    assert "uninitialized-storage-pointer" in detectors


def test_mcp_tool_folds(tmp_path):
    from audit_core.mcp_server import storage_scan

    repo = _repo(tmp_path)
    out = tmp_path / "out"
    payload = asyncio.run(storage_scan(str(repo), str(out)))
    assert any(r["tool"] == "storage-scan" for r in payload["runs"])
