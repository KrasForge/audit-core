"""CLI ↔ MCP ↔ ledger agreement: three ways the two surfaces disagreed.

1. The MCP recorder graded a skip by `result["skippedReason"]` at the top level.
   Under `AUDIT_CORE_MCP_TERSE` (this repo's default) that field is nested in
   `summary`, so a tool that decided nothing closed its phase as `ran` in terse
   mode and as `skipped` in full mode and on the CLI.
2. `rerun_command` derived the CLI argv by an underscore/dash swap, which exits 2
   with `invalid choice` for every tool named or shaped differently on the CLI.
3. The phase surface mapped `tools_report` to `doctor` (the consistency linter)
   and had no CLI name for the invariant-expression pairs, so `audit-core tools`
   and `invariant-expressions-apply` never reached the ledger.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest

from audit_core import mcp_server as ms
from audit_core.cli import _subparser_action, build_parser
from audit_core.phase_closure import canonical_tool
from audit_core.phase_surface import RERUN_SHAPE
from audit_core.tool_defects import NoCliRerun, rerun_command

_PARSER = build_parser()


def _parses(argv: list[str]) -> bool:
    try:
        _PARSER.parse_args(argv[3:])
    except SystemExit:
        return False
    return True


# ── 2. rerun_command ────────────────────────────────────────────────────


@pytest.mark.parametrize("tool", sorted(ms._ALL_TOOLS))
def test_every_mcp_tools_rerun_command_parses_or_is_refused(tool: str) -> None:
    try:
        argv = rerun_command(tool, "/repo", "/out")
    except NoCliRerun as exc:
        assert str(exc), "a refusal must say why"
        return
    assert argv[:3] == ["python", "-m", "audit_core.cli"]
    assert _parses(argv), f"{tool}: rerun argv does not parse: {argv}"


def test_every_mcp_tool_has_a_rerun_shape() -> None:
    assert set(RERUN_SHAPE) == set(ms._ALL_TOOLS)


@pytest.mark.parametrize(("tool", "cli"), [
    ("known_exploit_matching", "known-exploits"),
    ("promote_to_exploit_candidate", None),
    ("build_targets", "targets"),
    ("tools_report", "tools"),
])
def test_renamed_tools_rerun_under_their_cli_name(tool: str, cli: str | None) -> None:
    if cli is None:
        with pytest.raises(NoCliRerun, match="--finding-id"):
            rerun_command(tool, "/repo", "/out")
        return
    assert rerun_command(tool, "/repo", "/out")[3] == cli


def test_pack_bridge_is_refused_with_its_real_shape() -> None:
    with pytest.raises(NoCliRerun, match="pack-bridge.*pack"):
        rerun_command("pack_bridge", "/repo", "/out")


def test_mcp_only_tools_are_refused() -> None:
    with pytest.raises(NoCliRerun, match="MCP-only"):
        rerun_command("set_phase", "/repo", "/out")


def test_validate_and_sarif_take_the_output_dir_positionally() -> None:
    assert rerun_command("validate", "/repo", "/out")[3:] == ["validate", "/out"]
    assert rerun_command("export_sarif", "/repo", "/out")[3:] == ["sarif", "/out"]


def test_tools_report_passes_the_repo_as_a_flag() -> None:
    argv = rerun_command("tools_report", "/repo", "/out")
    assert argv[3:] == ["tools", "--repo", "/repo", "--output-dir", "/out"]


def test_record_tool_defect_records_and_explains_a_refused_rerun(tmp_path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    out = ms.record_tool_defect(
        str(repo), "pack_bridge", "symptom", "diagnosis",
        output_dir=str(tmp_path / "out"), verdict="target-property")
    assert out["defectCount"] == 1
    assert out["rerunCommand"] == ""
    assert "pack-bridge" in out["rerunRefused"]


# ── 3. CLI names reach the ledger ───────────────────────────────────────


@pytest.mark.parametrize(("cli", "tool"), [
    ("tools", "tools_report"),
    ("invariant-expressions-prepare", "prepare_invariant_expressions"),
    ("invariant-expressions-apply", "apply_invariant_expressions"),
    ("untested-invariant-expressions-prepare",
     "prepare_untested_invariant_expressions"),
    ("untested-invariant-expressions-apply",
     "apply_untested_invariant_expressions"),
])
def test_cli_subcommand_resolves_to_its_ledger_key(cli: str, tool: str) -> None:
    assert canonical_tool(cli) == tool


def test_the_consistency_linter_does_not_close_the_tool_report() -> None:
    assert canonical_tool("doctor") is None


def test_every_phase_tool_with_a_cli_twin_is_ledgered_from_the_cli() -> None:
    """A phase-tagged MCP tool whose CLI subcommand exists must map back."""
    from audit_core.phase_surface import TOOLS

    choices = _subparser_action(_PARSER).choices
    for tool, _cli, _phase in TOOLS:
        shape_cli = RERUN_SHAPE[tool][0]
        if shape_cli and shape_cli in choices:
            assert canonical_tool(shape_cli) == tool, tool


# ── 1. terse and full mode grade a skip the same ────────────────────────


def _waive_through(out: Path, last: int) -> None:
    from audit_core.phase_closure import record_waiver

    out.mkdir(parents=True, exist_ok=True)
    for n in range(last + 1):
        record_waiver(out, f"p{n}", ("*",), "test", via="mcp")


def _halmos_status(tmp_path: Path, terse: bool, monkeypatch) -> dict:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True, exist_ok=True)
    (repo / "src" / "A.sol").write_text(
        "pragma solidity ^0.8.0; contract A { function f() external {} }\n")
    out = tmp_path / f"out{int(terse)}"
    _waive_through(out, 4)
    monkeypatch.setattr(ms, "_terse", terse)
    asyncio.run(ms.mcp._tool_manager.call_tool(
        "halmos_check", {"repo": str(repo), "output_dir": str(out)}))
    ledger = json.loads((out / "phase-ledger.json").read_text())
    return ledger["runs"]["halmos_check"]


def test_a_skip_is_graded_the_same_in_terse_and_full_mode(
    tmp_path, monkeypatch,
) -> None:
    monkeypatch.setenv("AUDIT_CORE_PHASE_GATE", "on")
    full = _halmos_status(tmp_path, False, monkeypatch)
    terse = _halmos_status(tmp_path, True, monkeypatch)
    if full.get("decided") is not False:
        pytest.skip("halmos_check decided something on this host")
    assert full["status"] == "skipped"
    assert terse["status"] == full["status"]


def test_record_phase_run_reads_a_skip_from_a_terse_digest(
    tmp_path, monkeypatch,
) -> None:
    """A digest that carries its skip only in `summary` still grades a skip."""
    from audit_core import phase_closure

    monkeypatch.setenv("AUDIT_CORE_PHASE_GATE", "on")
    out = tmp_path / "out"
    _waive_through(out, 2)
    phase_closure.reset_decisions()
    ms._record_phase_run(
        "mythril_analysis", {"output_dir": str(out)},
        {"summary": {"skippedReason": "myth not on PATH"}})
    run = json.loads((out / "phase-ledger.json").read_text())["runs"][
        "mythril_analysis"]
    assert run["status"] == "skipped"
    assert run["undecidedReason"] == "myth not on PATH"

