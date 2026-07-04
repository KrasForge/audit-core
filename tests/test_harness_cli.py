"""Tests for the gen-invariants CLI command and MCP tool (#253)."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

from audit_core.cli import main

VAULT = """
pragma solidity ^0.8.13;
contract Vault {
    function deposit(uint256 assets, address receiver) public returns (uint256) {}
    function withdraw(uint256 assets) external returns (uint256) {}
    function totalAssets() public view returns (uint256) {}
}
"""


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "Vault.sol").write_text(VAULT)
    return repo


def _with_invariants(out: Path) -> None:
    d = out / "p2_threat_modeling"
    d.mkdir(parents=True)
    (d / "invariants.json").write_text(json.dumps({
        "accounting": [{"id": "solvency",
                        "expression": "target.totalAssets() >= 0",
                        "description": "assets non-negative"}],
        "authorization": [], "lifecycle": [], "economic": [],
    }))


def test_cli_generates_suite_and_manifest(tmp_path, monkeypatch):
    repo = _repo(tmp_path)
    out = tmp_path / "out"
    _with_invariants(out)
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "gen-invariants", str(repo), "--output-dir", str(out)],
    )
    main()
    assert (repo / "test" / "audit-core" / "Handler.sol").is_file()
    suite = repo / "test" / "audit-core" / "Invariants.t.sol"
    assert "invariant_solvency" in suite.read_text()

    tw = json.loads((out / "p5_dynamic_analysis" / "test-workspace.json").read_text())
    assert tw["handlerScaffolds"][0]["contract"] == "Vault"
    assert "test/audit-core/Handler.sol" in tw["invariantHarnesses"]


def test_cli_run_folds_test_results(tmp_path, monkeypatch):
    from audit_core.phases.p5_dynamic_analysis import invariant_harness as ih

    repo = _repo(tmp_path)
    out = tmp_path / "out"
    _with_invariants(out)

    class _Proc:
        returncode = 1
        stdout = "[FAIL. Reason: solvency] invariant_solvency() (runs: 1)"
        stderr = ""

    monkeypatch.setattr(ih, "which", lambda name: True)
    monkeypatch.setattr(ih, "run", lambda *a, **k: _Proc())
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "gen-invariants", str(repo), "--output-dir", str(out), "--run"],
    )
    main()
    tr = json.loads((out / "p5_dynamic_analysis" / "test-results.json").read_text())
    assert tr["violations"][0]["property"] == "invariant_solvency"


def test_mcp_tool_writes_workspace(tmp_path):
    from audit_core.mcp_server import gen_invariants

    repo = _repo(tmp_path)
    out = tmp_path / "out"
    _with_invariants(out)
    manifest = asyncio.run(gen_invariants(str(repo), str(out)))
    assert manifest["contract"] == "Vault"
    assert (repo / "test" / "audit-core" / "Invariants.t.sol").is_file()
