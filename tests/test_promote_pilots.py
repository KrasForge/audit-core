"""Tests for the promoted correlation / taint MCP tools + CLI subcommands (#2018).

The declarative correlation (#1987) and taint (#1988) pilots ship as first-class
`correlate` / `taint_scan` tools with mirrored CLI subcommands. These cover the
orchestrator wrappers and the CLI↔MCP name parity; the underlying rule behaviour
is covered by test_correlation_rules.py / test_taint_datalog.py.
"""

from __future__ import annotations

import json
from pathlib import Path

from audit_core.models import Correlation, TaintScan
from audit_core.output_location import default_output_dir
from audit_core.phases.p3_automated_triage.correlation_rules import run_correlation
from audit_core.phases.p3_automated_triage.taint_datalog import run_taint_scan

# ── correlate orchestrator ───────────────────────────────────────────────────

def test_run_correlation_flattens_runs_and_decides() -> None:
    sa = {"runs": [{"findings": [
        {"detector": "unchecked-transfer", "file": "src/Vault.sol:10"},
        {"detector": "reentrancy-benign", "file": "src/Vault.sol:20"},
        {"detector": "some-detector", "file": "src/Lonely.sol"},
    ]}]}
    tm = {"riskClusters": [{"contract": "Vault.sol"}]}
    result = run_correlation(sa, tm)
    assert isinstance(result, Correlation)
    assert result.status == "run"
    assert result.findingsAnalyzed == 3
    # high-signal detector → promoted anywhere; benign → blocked; ordinary
    # out-of-scope → needs review.
    assert result.promotedCount == 1
    assert result.blockedCount == 1
    assert result.needsReviewCount == 1
    # provenance travels with the decision.
    assert any("always_promote_detector" in w for w in result.promoted[0].why)


def test_run_correlation_accepts_bare_findings_list_shape() -> None:
    sa = {"findings": [{"detector": "unchecked-transfer", "file": "A.sol"}]}
    result = run_correlation(sa, None)
    assert result.promotedCount == 1


def test_run_correlation_no_findings() -> None:
    result = run_correlation({"runs": []}, None)
    assert result.status == "no-findings"
    assert result.findingsAnalyzed == 0
    assert result.to_dict()["promoted"] == []


# ── taint orchestrator ───────────────────────────────────────────────────────

def test_run_taint_scan_skipped_when_requested(tmp_path: Path) -> None:
    result = run_taint_scan(tmp_path, skip_tools=True)
    assert isinstance(result, TaintScan)
    assert result.status == "skipped"
    assert result.ran is False
    assert result.skippedReason
    assert result.flowCount == 0


def test_run_taint_scan_to_dict_shape(tmp_path: Path) -> None:
    d = run_taint_scan(tmp_path, skip_tools=True).to_dict()
    assert set(d) >= {"status", "tool", "ran", "skippedReason", "flows", "flowCount"}


# ── MCP ↔ CLI parity ─────────────────────────────────────────────────────────

def test_correlate_cli_and_mcp_parity() -> None:
    import audit_core.mcp_server as m
    from audit_core.cli import build_parser

    tools = m.mcp._tool_manager._tools
    assert "correlate" in tools and "taint_scan" in tools

    parser = build_parser(include_packs=False)
    sub = next(a for a in parser._subparsers._actions
               if hasattr(a, "choices") and a.choices)
    assert "correlate" in sub.choices
    assert "taint-scan" in sub.choices


def test_correlate_tool_writes_artifact(tmp_path: Path) -> None:
    import asyncio

    from audit_core.mcp_server import mcp

    sa_dir = tmp_path / "audit-output" / "p3_automated_triage"
    sa_dir.mkdir(parents=True)
    (sa_dir / "static-analysis.json").write_text(json.dumps(
        {"runs": [{"findings": [
            {"detector": "unchecked-transfer", "file": "src/Vault.sol:1"}]}]}))
    asyncio.run(mcp.call_tool("correlate", {"repo": str(tmp_path)}))
    out = sa_dir / "correlation.json"
    assert out.exists()
    data = json.loads(out.read_text())
    assert data["promotedCount"] == 1
    assert (sa_dir / "correlation.md").exists()


def test_taint_scan_tool_writes_artifact(tmp_path: Path) -> None:
    import asyncio

    from audit_core.mcp_server import mcp

    asyncio.run(mcp.call_tool("taint_scan", {
        "repo": str(tmp_path), "skip_tools": True}))
    out = (default_output_dir(tmp_path) / "p3_automated_triage"
           / "taint.json")
    assert out.exists()
    data = json.loads(out.read_text())
    assert data["status"] == "skipped"
