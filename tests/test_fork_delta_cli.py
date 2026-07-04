"""Tests for the fork-delta CLI command and MCP tool (#231)."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

from audit_core.cli import main
from audit_core.phases.p1_fingerprinting.fork_delta import base_source

BASE = base_source("uniswap-v2-core", "1.0.0", "UniswapV2ERC20")


def _repo_with_fork(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    fork = BASE.replace(
        "require(deadline >= block.timestamp",
        "require(deadline <= block.timestamp",
    )
    (repo / "src" / "Token.sol").write_text(fork)
    # A vendored library that must be skipped, not reported as a fork of itself.
    (repo / "lib").mkdir()
    (repo / "lib" / "ERC20.sol").write_text(BASE)
    return repo


def test_cli_writes_fork_delta(tmp_path, monkeypatch):
    repo = _repo_with_fork(tmp_path)
    out = tmp_path / "out"
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "fork-delta", str(repo), "--output-dir", str(out)],
    )
    main()
    path = out / "p1_fingerprinting" / "fork-delta.json"
    assert path.is_file()
    data = json.loads(path.read_text())
    assert len(data["forks"]) == 1
    assert data["forks"][0]["forkBase"] == "uniswap-v2-core"
    assert data["forks"][0]["file"] == "src/Token.sol"
    assert data["reviewOrder"]


def test_cli_alias_fd(tmp_path, monkeypatch):
    repo = _repo_with_fork(tmp_path)
    out = tmp_path / "out"
    monkeypatch.setattr(
        sys, "argv", ["audit-core", "fd", str(repo), "--output-dir", str(out)],
    )
    main()
    assert (out / "p1_fingerprinting" / "fork-delta.json").is_file()


def test_mcp_tool_returns_same_payload(tmp_path):
    from audit_core.mcp_server import fork_delta

    repo = _repo_with_fork(tmp_path)
    out = tmp_path / "out"
    payload = asyncio.run(fork_delta(str(repo), str(out)))
    on_disk = json.loads((out / "p1_fingerprinting" / "fork-delta.json").read_text())
    assert payload == on_disk
    assert payload["forks"][0]["forkBase"] == "uniswap-v2-core"
