"""Tests for the identifier-scan CLI command and MCP tool (seventh wave AF)."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

from audit_core.cli import main

# A parameter shadowing a state variable, and a Cyrillic "a" (chr(0x0430)) in a
# string; chr() keeps this test file ASCII.
SRC = (
    "contract C {\n"
    "    address public owner;\n"
    "    function setOwner(address owner) external {\n"
    "        owner = owner;\n"
    "    }\n"
    "    function tag() external pure returns (string memory) {\n"
    '        return "p' + chr(0x0430) + 'yload";\n'
    "    }\n"
    "}\n"
)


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
        ["audit-core", "identifier-scan", str(repo), "--output-dir", str(out)])
    main()
    sa = json.loads((out / "p3_automated_triage" / "static-analysis.json").read_text())
    run = next(r for r in sa["runs"] if r["tool"] == "identifier-scan")
    detectors = {f["detector"] for f in run["findings"]}
    assert "state-variable-shadowing" in detectors
    assert "confusable-homoglyph" in detectors


def test_mcp_tool_folds(tmp_path):
    from audit_core.mcp_server import identifier_scan

    repo = _repo(tmp_path)
    out = tmp_path / "out"
    payload = asyncio.run(identifier_scan(str(repo), str(out)))
    assert any(r["tool"] == "identifier-scan" for r in payload["runs"])
