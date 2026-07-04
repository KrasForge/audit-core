"""Tests for the token-scan / signature-scan CLI commands and MCP tools (#266)."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

from audit_core.cli import main

TOKEN = "function f() external { IERC20(t).transfer(to, amount); }"
SIG = """
contract T {
    function permit(address o, uint8 v, bytes32 r, bytes32 s) external {
        bytes32 d = keccak256(abi.encode(x, o));
        address rec = ecrecover(d, v, r, s);
    }
}
"""


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "T.sol").write_text(TOKEN)
    (repo / "src" / "P.sol").write_text(SIG)
    return repo


def _run_cli(repo: Path, out: Path, cmd: str, monkeypatch):
    monkeypatch.setattr(sys, "argv", ["audit-core", cmd, str(repo), "--output-dir", str(out)])
    main()
    return json.loads((out / "p3_automated_triage" / "static-analysis.json").read_text())


def test_token_scan_cli(tmp_path, monkeypatch):
    data = _run_cli(_repo(tmp_path), tmp_path / "out", "token-scan", monkeypatch)
    run = next(r for r in data["runs"] if r["tool"] == "token-scan")
    assert any(f["detector"] == "unchecked-transfer" for f in run["findings"])


def test_signature_scan_cli(tmp_path, monkeypatch):
    data = _run_cli(_repo(tmp_path), tmp_path / "out", "signature-scan", monkeypatch)
    run = next(r for r in data["runs"] if r["tool"] == "signature-scan")
    assert run["findings"]


def test_both_scans_accumulate(tmp_path, monkeypatch):
    repo = _repo(tmp_path)
    out = tmp_path / "out"
    _run_cli(repo, out, "token-scan", monkeypatch)
    data = _run_cli(repo, out, "signature-scan", monkeypatch)
    tools = {r["tool"] for r in data["runs"]}
    assert {"token-scan", "signature-scan"} <= tools


def test_mcp_tools(tmp_path):
    from audit_core.mcp_server import signature_scan, token_scan

    repo = _repo(tmp_path)
    out = tmp_path / "out"
    t = asyncio.run(token_scan(str(repo), str(out)))
    assert any(r["tool"] == "token-scan" for r in t["runs"])
    s = asyncio.run(signature_scan(str(repo), str(out)))
    assert any(r["tool"] == "signature-scan" for r in s["runs"])
