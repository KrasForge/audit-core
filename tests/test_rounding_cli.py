"""Tests for the rounding-scan CLI command and MCP tool (#238)."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

from audit_core.cli import main

VAULT = """
contract Vault {
    function redeem(uint shares) public returns (uint) {
        return shares.mulDivUp(totalAssets, totalSupply);
    }
    function quote(uint a, uint b, uint c) public returns (uint) {
        return a / b * c;
    }
}
"""


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "Vault.sol").write_text(VAULT)
    return repo


def test_cli_writes_static_analysis(tmp_path, monkeypatch):
    repo = _repo(tmp_path)
    out = tmp_path / "out"
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "rounding-scan", str(repo), "--output-dir", str(out)],
    )
    main()
    sa = out / "p3_automated_triage" / "static-analysis.json"
    assert sa.is_file()
    data = json.loads(sa.read_text())
    run = next(r for r in data["runs"] if r["tool"] == "rounding-scan")
    assert run["findings"]
    assert run["findings"][0]["confidence"] != ""


def test_cli_merges_with_existing_runs(tmp_path, monkeypatch):
    repo = _repo(tmp_path)
    out = tmp_path / "out"
    sa = out / "p3_automated_triage" / "static-analysis.json"
    sa.parent.mkdir(parents=True)
    sa.write_text(json.dumps({"runs": [{"tool": "slither", "command": "",
                                        "pathFilters": [], "findings": []}]}))
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "rounding-scan", str(repo), "--output-dir", str(out)],
    )
    main()
    data = json.loads(sa.read_text())
    tools = {r["tool"] for r in data["runs"]}
    assert {"slither", "rounding-scan"} <= tools


def test_mcp_tool_folds_findings(tmp_path):
    from audit_core.mcp_server import rounding_scan

    repo = _repo(tmp_path)
    out = tmp_path / "out"
    payload = asyncio.run(rounding_scan(str(repo), str(out)))
    on_disk = json.loads(
        (out / "p3_automated_triage" / "static-analysis.json").read_text())
    assert payload == on_disk
    assert any(r["tool"] == "rounding-scan" for r in payload["runs"])
