"""An apply step with nothing to apply to fails loudly (AUDIT-202)."""

from __future__ import annotations

import asyncio
import inspect
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

from audit_core import cli, mcp_server
from audit_core.prerequisites import (
    APPLY_PREREQUISITES,
    MissingPrerequisiteArtifactError,
    require_apply_input,
)

CLI = {
    "apply_invariant_expressions": "invariant-expressions-apply",
    "apply_finding_proposals": "finding-proposals-apply",
    "apply_untested_invariant_expressions": "untested-invariant-expressions-apply",
    "apply_invariant_repairs": "invariant-repairs-apply",
    "apply_author_field_proposals": "author-fields-apply",
    "apply_refutations": "refutations-apply",
    "apply_severity_decisions": "severity-decisions-apply",
    "apply_report_writeups": "report-writeups-apply",
    "apply_rootcause_verdicts": "rootcause-verdicts-apply",
}


def test_every_apply_tool_declares_a_prerequisite() -> None:
    tools = {n for n in mcp_server.mcp._tool_manager._tools if n.startswith("apply_")}
    assert tools == set(APPLY_PREREQUISITES) == set(CLI)
    commands = set(cli._subparser_action(cli.build_parser(include_packs=False)).choices)
    assert set(CLI.values()) <= commands
    assert {p.produced_by for p in APPLY_PREREQUISITES.values()} <= commands


@pytest.mark.parametrize("step", sorted(CLI))
def test_mcp_raises(step: str, tmp_path: Path) -> None:
    with pytest.raises(MissingPrerequisiteArtifactError, match="Nothing was applied"):
        asyncio.run(getattr(mcp_server, step)(
            repo=str(tmp_path), proposals=[{"id": "x"}], output_dir=str(tmp_path / "o")))
    assert not list((tmp_path / "o").rglob("*.json"))


@pytest.mark.parametrize("step", sorted(CLI))
def test_cli_exits_non_zero(step: str, tmp_path: Path) -> None:
    (tmp_path / "p.json").write_text("[]")
    done = subprocess.run(
        [sys.executable, "-m", "audit_core.cli", CLI[step], str(tmp_path),
         "--proposals", str(tmp_path / "p.json"), "--output-dir", str(tmp_path / "o")],
        capture_output=True, text=True, env={"PATH": "/usr/bin", "AUDIT_CORE_PHASE_GATE": "off"})
    assert done.returncode == 2, done.stderr
    assert re.search(r"Run `audit-core [a-z-]+` first", done.stderr)


@pytest.mark.parametrize("body", ["{", "[]"])
def test_an_unreadable_artefact_is_a_missing_one(body: str, tmp_path: Path) -> None:
    path = tmp_path / "p8_reporting" / "report.json"
    path.parent.mkdir()
    path.write_text(body)
    with pytest.raises(MissingPrerequisiteArtifactError):
        require_apply_input("apply_report_writeups", tmp_path)


def test_a_named_path_is_not_replaced_by_the_default(tmp_path: Path) -> None:
    path = tmp_path / "p8_reporting" / "report.json"
    path.parent.mkdir()
    path.write_text(json.dumps({"findings": []}))
    assert require_apply_input("apply_report_writeups", tmp_path) == {"findings": []}
    with pytest.raises(MissingPrerequisiteArtifactError, match="typo.json"):
        require_apply_input("apply_report_writeups", tmp_path, tmp_path / "typo.json")


def test_apply_tools_are_coroutines_taking_proposals() -> None:
    assert all("proposals" in inspect.signature(getattr(mcp_server, s)).parameters for s in CLI)
