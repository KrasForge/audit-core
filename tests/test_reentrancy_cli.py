"""Tests for the reentrancy CLI command and MCP tool (#260)."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

from audit_core.cli import main

POOL = """
contract Pool {
    uint256 private _reserve;
    function get_virtual_price() external view returns (uint256) { return _reserve; }
    function remove_liquidity(uint256 amount) external {
        (bool ok,) = msg.sender.call{value: amount}("");
        _reserve -= amount;
    }
}
"""


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "Pool.sol").write_text(POOL)
    return repo


def test_cli_writes_static_analysis(tmp_path, monkeypatch):
    repo = _repo(tmp_path)
    out = tmp_path / "out"
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "reentrancy", str(repo), "--output-dir", str(out)],
    )
    main()
    sa = out / "p3_automated_triage" / "static-analysis.json"
    data = json.loads(sa.read_text())
    run = next(r for r in data["runs"] if r["tool"] == "reentrancy-scan")
    assert run["findings"]
    assert run["findings"][0]["detector"] == "read-only-reentrancy"


def test_cli_merges_with_existing(tmp_path, monkeypatch):
    repo = _repo(tmp_path)
    out = tmp_path / "out"
    sa = out / "p3_automated_triage" / "static-analysis.json"
    sa.parent.mkdir(parents=True)
    sa.write_text(json.dumps({"runs": [{"tool": "slither", "command": "",
                                        "pathFilters": [], "findings": []}]}))
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "reentrancy", str(repo), "--output-dir", str(out)],
    )
    main()
    tools = {r["tool"] for r in json.loads(sa.read_text())["runs"]}
    assert {"slither", "reentrancy-scan"} <= tools


def test_cli_uses_graph_facts_when_present(tmp_path, monkeypatch):
    # An interface-call reentrancy the regex misses, recovered via graph facts.
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "Bank.sol").write_text(
        "contract Bank {\n"
        "    mapping(address => uint256) public balance;\n"
        "    IPool pool;\n"
        "    function withdraw(uint256 a) external { pool.notify(a); balance[msg.sender] -= a; }\n"
        "    function transfer(address to, uint256 a) external { balance[msg.sender] -= a; }\n"
        "}\n")
    out = tmp_path / "out"
    g = out / "p1_fingerprinting"
    g.mkdir(parents=True)
    (g / "graph-analysis.json").write_text(json.dumps(
        {"callGraph": {"externalCalls": [{"fromFunction": "Bank.withdraw"}]}}))
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "reentrancy", str(repo), "--output-dir", str(out)],
    )
    main()
    sa = json.loads((out / "p3_automated_triage" / "static-analysis.json").read_text())
    run = next(r for r in sa["runs"] if r["tool"] == "reentrancy-scan")
    assert any(f["detector"] == "cross-function-reentrancy" for f in run["findings"])


def test_mcp_tool_folds_findings(tmp_path):
    from audit_core.mcp_server import reentrancy

    repo = _repo(tmp_path)
    out = tmp_path / "out"
    payload = asyncio.run(reentrancy(str(repo), str(out)))
    assert any(r["tool"] == "reentrancy-scan" for r in payload["runs"])
