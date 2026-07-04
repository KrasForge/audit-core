"""Tests for the vault-scan CLI command and MCP tool (#377)."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

from audit_core.cli import main

SRC = """
contract Vault is ERC4626 {
    function deposit(uint256 assets) external returns (uint256 shares) {
        shares = assets * totalSupply() / totalAssets();
        _mint(msg.sender, shares);
    }
}
"""


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "Vault.sol").write_text(SRC)
    return repo


def test_cli_writes_static_analysis(tmp_path, monkeypatch):
    repo = _repo(tmp_path)
    out = tmp_path / "out"
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "vault-scan", str(repo), "--output-dir", str(out)])
    main()
    sa = json.loads((out / "p3_automated_triage" / "static-analysis.json").read_text())
    run = next(r for r in sa["runs"] if r["tool"] == "vault-scan")
    assert any(f["detector"] == "inflation-attack" for f in run["findings"])


def test_mcp_tool_folds(tmp_path):
    from audit_core.mcp_server import vault_scan

    repo = _repo(tmp_path)
    out = tmp_path / "out"
    payload = asyncio.run(vault_scan(str(repo), str(out)))
    assert any(r["tool"] == "vault-scan" for r in payload["runs"])
