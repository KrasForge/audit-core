"""Tests for the arithmetic-scan CLI command and MCP tool (#323)."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

from audit_core.cli import main

SRC = "contract C { function f(uint256 a) external { uint128 x = uint128(a); } }"


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "C.sol").write_text(SRC)
    return repo


def test_cli_writes_static_analysis(tmp_path, monkeypatch):
    repo = _repo(tmp_path)
    out = tmp_path / "out"
    monkeypatch.setattr(
        sys, "argv", ["audit-core", "arithmetic-scan", str(repo), "--output-dir", str(out)])
    main()
    sa = json.loads((out / "p3_automated_triage" / "static-analysis.json").read_text())
    run = next(r for r in sa["runs"] if r["tool"] == "arithmetic-scan")
    assert any(f["detector"] == "unsafe-downcast" for f in run["findings"])


def test_mcp_tool_folds(tmp_path):
    from audit_core.mcp_server import arithmetic_scan

    repo = _repo(tmp_path)
    out = tmp_path / "out"
    payload = asyncio.run(arithmetic_scan(str(repo), str(out)))
    assert any(r["tool"] == "arithmetic-scan" for r in payload["runs"])
