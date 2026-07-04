"""Tests for the account-compat-scan CLI command and MCP tool (sixth wave AE)."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

from audit_core.cli import main

SRC = """
contract C {
    function move(address nft, address to, uint256 tokenId) external {
        IERC721(nft).transferFrom(msg.sender, to, tokenId);
    }
    function auth(bytes32 h, uint8 v, bytes32 r, bytes32 s, address owner) external {
        address signer = ecrecover(h, v, r, s);
        require(signer == owner, "bad sig");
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
        ["audit-core", "account-compat-scan", str(repo), "--output-dir", str(out)])
    main()
    sa = json.loads((out / "p3_automated_triage" / "static-analysis.json").read_text())
    run = next(r for r in sa["runs"] if r["tool"] == "account-compat-scan")
    detectors = {f["detector"] for f in run["findings"]}
    assert "unsafe-erc721-transfer" in detectors
    assert "missing-erc1271-support" in detectors


def test_mcp_tool_folds(tmp_path):
    from audit_core.mcp_server import account_compat_scan

    repo = _repo(tmp_path)
    out = tmp_path / "out"
    payload = asyncio.run(account_compat_scan(str(repo), str(out)))
    assert any(r["tool"] == "account-compat-scan" for r in payload["runs"])
