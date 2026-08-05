"""Tests for the invariant-suite CLI command and MCP tool (#3313).

Replaces the gen-invariants wiring tests: that tool emitted one unimplemented
stub per derived property and encoded 0 of 2705 across ten engagements, so it
was removed rather than rewired. These cover the CLI/MCP surface of what took
its place — the consolidated invariants compiled into fuzz + formal harnesses.
"""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

from audit_core.cli import main

CONSOLIDATED = {
    "invariants": [
        {"id": "INV-001", "description": "assets never below debt",
         "expression": "target.totalAssets() >= target.totalDebt()",
         "evidence": "hand-recorded", "locus": "Vault", "witness": ""},
        {"id": "INV-002", "description": "only owner may set the fee",
         "expression": "", "evidence": "policy", "locus": "Vault"},
        {"id": "INV-003", "description": "node is never its own successor",
         "expression": "target.next(1) != 1", "evidence": "proven-violable",
         "locus": "Vault", "witness": "test/poc/PocSelfLoop.t.sol"},
    ]
}


def _repo(tmp_path: Path, *, consolidated: dict | None = None) -> Path:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "Vault.sol").write_text("pragma solidity ^0.8.13;\n")
    p5 = repo / "audit-output" / "p5_dynamic_analysis"
    p5.mkdir(parents=True)
    (p5 / "invariants-consolidated.json").write_text(
        json.dumps(CONSOLIDATED if consolidated is None else consolidated))
    return repo


def _artifact(repo: Path) -> dict:
    return json.loads(
        (repo / "audit-output" / "p5_dynamic_analysis" / "invariant-suite.json")
        .read_text())


def test_cli_writes_fuzz_and_formal_harnesses(tmp_path, monkeypatch):
    repo = _repo(tmp_path)
    monkeypatch.setattr(sys, "argv", ["audit-core", "invariant-suite", str(repo)])
    main()

    art = _artifact(repo)
    assert art["status"] == "generated"
    assert art["encoded"] == 2          # the prose-only entry earns nothing
    assert art["targetType"] == "Vault"

    test_dir = repo / "test" / "audit-core"
    assert (test_dir / "ConsolidatedInvariants.t.sol").is_file()
    assert (test_dir / "EchidnaConsolidated.sol").is_file()
    assert (test_dir / "HalmosConsolidated.t.sol").is_file()


def test_cli_emits_a_regression_gate_for_proven_properties(tmp_path, monkeypatch):
    repo = _repo(tmp_path)
    monkeypatch.setattr(sys, "argv", ["audit-core", "invariant-suite", str(repo)])
    main()
    regression = repo / "test" / "audit-core" / "RegressionInvariants.t.sol"
    assert regression.is_file()
    assert "PocSelfLoop.t.sol" in regression.read_text()


def test_cli_writes_nothing_when_no_property_is_encodable(tmp_path, monkeypatch):
    # The failure this tool exists to avoid: a directory of unimplemented
    # bodies reads as coverage while asserting nothing.
    repo = _repo(tmp_path, consolidated={"invariants": [
        {"id": "INV-001", "description": "prose", "expression": "",
         "evidence": "policy"},
    ]})
    monkeypatch.setattr(sys, "argv", ["audit-core", "invariant-suite", str(repo)])
    main()
    assert _artifact(repo)["status"] == "no-encodable-properties"
    assert not (repo / "test" / "audit-core").exists()


def test_cli_honours_an_explicit_test_dir(tmp_path, monkeypatch):
    repo = _repo(tmp_path)
    dest = tmp_path / "elsewhere"
    monkeypatch.setattr(sys, "argv", [
        "audit-core", "invariant-suite", str(repo), "--test-dir", str(dest)])
    main()
    assert (dest / "ConsolidatedInvariants.t.sol").is_file()


def test_mcp_tool_writes_the_artifact(tmp_path):
    from audit_core.mcp_server import invariant_suite

    repo = _repo(tmp_path)
    result = asyncio.run(invariant_suite(repo=str(repo)))
    body = result.get("summary", result)
    assert body["status"] == "generated"
    assert (repo / "test" / "audit-core" / "ConsolidatedInvariants.t.sol").is_file()
