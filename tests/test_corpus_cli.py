"""Tests for the checklist CLI command and MCP tool (#245)."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

from audit_core.cli import main


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "Vault.sol").write_text(
        "function deposit(uint a) public { if (totalSupply == 0) { s = a; } }")
    return repo


def _with_fingerprint(out: Path) -> None:
    fp_dir = out / "p1_fingerprinting"
    fp_dir.mkdir(parents=True)
    (fp_dir / "fingerprint.json").write_text(json.dumps(
        {"category": "defi-vault", "ercsDetected": ["ERC4626"]}))


def test_cli_writes_checklist(tmp_path, monkeypatch):
    repo = _repo(tmp_path)
    out = tmp_path / "out"
    _with_fingerprint(out)
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "checklist", str(repo), "--output-dir", str(out)],
    )
    main()
    path = out / "p2_threat_modeling" / "checklist.json"
    assert path.is_file()
    data = json.loads(path.read_text())
    ids = {it["id"] for it in data["items"]}
    assert "first-depositor-inflation" in ids


def test_cli_alias_cl_and_markdown(tmp_path, monkeypatch):
    repo = _repo(tmp_path)
    out = tmp_path / "out"
    _with_fingerprint(out)
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "cl", str(repo), "--output-dir", str(out), "--markdown"],
    )
    main()
    assert (out / "p2_threat_modeling" / "checklist.md").is_file()


def test_mcp_tool_returns_same_payload(tmp_path):
    from audit_core.mcp_server import checklist

    repo = _repo(tmp_path)
    out = tmp_path / "out"
    _with_fingerprint(out)
    payload = asyncio.run(checklist(str(repo), str(out)))
    on_disk = json.loads(
        (out / "p2_threat_modeling" / "checklist.json").read_text())
    assert payload == on_disk
    assert payload["items"]
