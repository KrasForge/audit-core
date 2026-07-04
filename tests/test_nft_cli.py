"""Tests for the nft-scan CLI command and MCP tool (#420)."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

from audit_core.cli import main

SRC = """
contract NFT {
    mapping(address => uint256) public minted;
    function mint(address to, uint256 id) external {
        _safeMint(to, id);
        minted[to] += 1;
    }
    function mintBatch(address to, uint256[] calldata ids, uint256[] calldata amounts) external {
        for (uint256 i; i < ids.length; i++) {
            balances[to][ids[i]] += amounts[i];
        }
    }
}
"""


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "NFT.sol").write_text(SRC)
    return repo


def test_cli_writes_static_analysis(tmp_path, monkeypatch):
    repo = _repo(tmp_path)
    out = tmp_path / "out"
    monkeypatch.setattr(
        sys, "argv", ["audit-core", "nft-scan", str(repo), "--output-dir", str(out)])
    main()
    sa = json.loads((out / "p3_automated_triage" / "static-analysis.json").read_text())
    run = next(r for r in sa["runs"] if r["tool"] == "nft-scan")
    detectors = {f["detector"] for f in run["findings"]}
    assert "erc721-safemint-reentrancy" in detectors
    assert "erc1155-length-mismatch" in detectors


def test_mcp_tool_folds(tmp_path):
    from audit_core.mcp_server import nft_scan

    repo = _repo(tmp_path)
    out = tmp_path / "out"
    payload = asyncio.run(nft_scan(str(repo), str(out)))
    assert any(r["tool"] == "nft-scan" for r in payload["runs"])
