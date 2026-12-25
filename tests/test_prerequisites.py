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


def test_every_prerequisite_file_declares_a_dataclass_model() -> None:
    import dataclasses

    for step, spec in APPLY_PREREQUISITES.items():
        assert len(spec.models) == len(spec.files), f"{step} files/models mismatch"
        assert all(dataclasses.is_dataclass(m) for m in spec.models), step


@pytest.mark.parametrize(
    "step,filename",
    [
        (step, filename)
        for step, spec in sorted(APPLY_PREREQUISITES.items())
        for filename in spec.files
    ],
)
def test_schema_sabotage_unknown_top_level_key_rejected(
    step: str, filename: str, tmp_path: Path,
) -> None:
    """Sabotaged prerequisite JSON with unknown top-level keys fails closed."""
    spec = APPLY_PREREQUISITES[step]
    path = tmp_path / spec.phase_dir / filename
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"sabotagedUnknownField": "evil"}), encoding="utf-8")
    with pytest.raises(MissingPrerequisiteArtifactError, match="schema validation"):
        require_apply_input(step, tmp_path)


@pytest.mark.parametrize(
    "step,filename,payload",
    [
        ("apply_invariant_expressions", "invariants.json", {"accounting": "not-a-list"}),
        ("apply_invariant_expressions", "invariants.json", {"accounting": [{"bogus": 1}]}),
        ("apply_finding_proposals", "finding-proposal-tasks.json", {"taskCount": "five"}),
        ("apply_finding_proposals", "review-workspace.json", {"attackChecklist": [42]}),
        ("apply_finding_proposals", "review-prep.json", {"laneRouting": "not-an-object"}),
        ("apply_untested_invariant_expressions", "untested-invariants.json", {"invariants": "bad"}),
        ("apply_untested_invariant_expressions", "untested-invariant-expression-tasks.json", {"tasks": [{"unknownNested": 1}]}),
        ("apply_invariant_repairs", "invariant-suite.json", {"buildVerified": "yes"}),
        ("apply_author_field_proposals", "validated-findings.json", {"findings": [{"id": 123}]}),
        ("apply_refutations", "refutation-tasks.json", {"tasks": "not-a-list"}),
        ("apply_refutations", "validated-findings.json", {"findings": [{"sabotage": True}]}),
        ("apply_severity_decisions", "triaged-findings.json", {"findings": [99]}),
        ("apply_report_writeups", "report.json", {"meta": "not-an-object"}),
        ("apply_report_writeups", "report.json", {"findings": [{"id": "F-1", "bogusNested": 1}]}),
        ("apply_rootcause_verdicts", "remediation.json", {"fixes": "not-a-list"}),
        ("apply_rootcause_verdicts", "rootcause-verdict-tasks.json", {"taskCount": True}),
    ],
)
def test_schema_sabotage_wrong_types_and_nested_drift_rejected(
    step: str, filename: str, payload: dict, tmp_path: Path,
) -> None:
    """Wrong field types, bool-for-int, and nested unknown keys fail closed."""
    spec = APPLY_PREREQUISITES[step]
    path = tmp_path / spec.phase_dir / filename
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(MissingPrerequisiteArtifactError, match="schema validation"):
        require_apply_input(step, tmp_path)


@pytest.mark.parametrize("step", sorted(CLI))
def test_mcp_rejects_schema_invalid_prerequisite(step: str, tmp_path: Path) -> None:
    """Every apply_* MCP bridge rejects schema-invalid prerequisite JSON without writing."""
    spec = APPLY_PREREQUISITES[step]
    out = tmp_path / "o"
    target = out / spec.phase_dir / spec.files[0]
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps({"sabotaged": 123}), encoding="utf-8")
    with pytest.raises(MissingPrerequisiteArtifactError, match="schema validation"):
        asyncio.run(getattr(mcp_server, step)(
            repo=str(tmp_path), proposals=[{"id": "x"}], output_dir=str(out)))


@pytest.mark.parametrize("step", sorted(CLI))
def test_cli_exits_2_on_schema_invalid_prerequisite(step: str, tmp_path: Path) -> None:
    """Every apply_* CLI bridge exits 2 on schema-invalid prerequisite JSON."""
    spec = APPLY_PREREQUISITES[step]
    out = tmp_path / "o"
    target = out / spec.phase_dir / spec.files[0]
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps({"sabotaged": 123}), encoding="utf-8")
    (tmp_path / "p.json").write_text("[]", encoding="utf-8")
    done = subprocess.run(
        [sys.executable, "-m", "audit_core.cli", CLI[step], str(tmp_path),
         "--proposals", str(tmp_path / "p.json"), "--output-dir", str(out)],
        capture_output=True, text=True, env={"PATH": "/usr/bin", "AUDIT_CORE_PHASE_GATE": "off"})
    assert done.returncode == 2, done.stderr
    assert "schema validation" in done.stderr


def test_explicit_path_is_also_schema_validated(tmp_path: Path) -> None:
    custom = tmp_path / "custom-report.json"
    custom.write_text(json.dumps({"findings": "wrong-type"}), encoding="utf-8")
    with pytest.raises(MissingPrerequisiteArtifactError, match="schema validation"):
        require_apply_input("apply_report_writeups", tmp_path, custom)


def test_all_golden_prerequisite_templates_pass_require_apply_input(tmp_path: Path) -> None:
    from audit_core.init import _templates_root

    tmpl_root = _templates_root()
    for step, spec in sorted(APPLY_PREREQUISITES.items()):
        for filename in spec.files:
            src = tmpl_root / spec.phase_dir / filename
            if not src.is_file():
                continue
            out = tmp_path / step / filename.replace(".json", "")
            dst = out / spec.phase_dir / filename
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_text(src.read_text(encoding="utf-8"), encoding="utf-8")
            loaded = require_apply_input(step, out)
            assert isinstance(loaded, dict)
