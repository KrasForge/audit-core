"""Tests for the encoding-scan CLI command and MCP tool (#451)."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

from audit_core.cli import main

SRC = """
contract C {
    function id(string calldata a, string calldata b) external pure returns (bytes32) {
        return keccak256(abi.encodePacked(a, b));
    }
    function only_eoa(address a) external view {
        require(a.code.length == 0, "no contracts");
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
        ["audit-core", "encoding-scan", str(repo), "--output-dir", str(out)])
    main()
    sa = json.loads((out / "p3_automated_triage" / "static-analysis.json").read_text())
    run = next(r for r in sa["runs"] if r["tool"] == "encoding-scan")
    detectors = {f["detector"] for f in run["findings"]}
    assert "encodepacked-collision" in detectors
    assert "extcodesize-eoa-check" in detectors


def test_mcp_tool_folds(tmp_path):
    from audit_core.mcp_server import encoding_scan

    repo = _repo(tmp_path)
    out = tmp_path / "out"
    payload = asyncio.run(encoding_scan(str(repo), str(out)))
    assert any(r["tool"] == "encoding-scan" for r in payload["runs"])
