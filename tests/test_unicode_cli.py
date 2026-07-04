"""Tests for the unicode-scan CLI command and MCP tool (fifth wave AC)."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

from audit_core.cli import main

# A right-to-left override in a comment and a zero-width space in an identifier,
# built with chr() so this test file stays ASCII.
SRC = (
    "contract C {\n"
    "    // " + chr(0x202E) + "yleno nimda\n"
    "    uint256 admin" + chr(0x200B) + "ister = 1;\n"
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
        ["audit-core", "unicode-scan", str(repo), "--output-dir", str(out)])
    main()
    sa = json.loads((out / "p3_automated_triage" / "static-analysis.json").read_text())
    run = next(r for r in sa["runs"] if r["tool"] == "unicode-scan")
    detectors = {f["detector"] for f in run["findings"]}
    assert "bidi-control-character" in detectors
    assert "invisible-character" in detectors


def test_mcp_tool_folds(tmp_path):
    from audit_core.mcp_server import unicode_scan

    repo = _repo(tmp_path)
    out = tmp_path / "out"
    payload = asyncio.run(unicode_scan(str(repo), str(out)))
    assert any(r["tool"] == "unicode-scan" for r in payload["runs"])
