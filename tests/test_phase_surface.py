"""The committed phase surface must match the live tool registry.

``src/audit_core/phase_surface.py`` is what the phase-order gate holds a phase
to: the set of tools that phase owes before the next one may run. It is
generated, because deriving it live would make the CLI import the MCP server —
and therefore the ``mcp`` package — for every subcommand.

Generated data that nothing re-checks is generated data that goes stale, and a
stale surface here is not a cosmetic drift: a tool missing from the table is a
tool the gate silently stops requiring. So this regenerates and compares, the
same contract ``test_phase_checklists.py`` holds the skill checklists to.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

from audit_core import phase_closure as pc
from audit_core.phase_surface import SATISFIED_BY, SCAN_ALL_STANDALONE, TOOLS

_REPO_ROOT = Path(__file__).resolve().parents[1]
_GEN = _REPO_ROOT / "scripts" / "gen_phase_surface.py"
_TARGET = _REPO_ROOT / "src" / "audit_core" / "phase_surface.py"


def _load_generator():
    name = "_gen_phase_surface"
    spec = importlib.util.spec_from_file_location(name, _GEN)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def test_the_committed_surface_is_not_stale() -> None:
    assert _TARGET.read_text() == _load_generator()._build(), (
        "phase_surface.py no longer matches the live tool registry — regenerate "
        "with `PYTHONPATH=src python scripts/gen_phase_surface.py`"
    )


def test_every_phase_owns_at_least_one_tool() -> None:
    for phase in pc.PHASES:
        assert pc.expected_tools(phase), f"{phase} has no tools; the gate would be vacuous"


def test_every_row_names_a_real_cli_subcommand() -> None:
    from audit_core.cli import _subparser_action, build_parser

    known = set(_subparser_action(build_parser()).choices)
    missing = [c for _t, c, _p in TOOLS if c and c not in known]
    assert not missing, f"phase_surface names non-existent subcommands: {missing}"


#: The only phase tool that legitimately has no CLI subcommand. Kept here as
#: well as in the generator so the guard is pinned from both sides. (#3856)
_CLI_LESS = {"check_external_server_env"}


def test_no_phase_tool_silently_loses_its_cli_subcommand() -> None:
    """A `""` cli column makes a CLI run of that tool unrecordable. (#3856)

    `prepare_invariant_expressions` / `apply_invariant_expressions` (p2) and
    their p4 `untested_` twins were absent from the generator's `_NAME_MAP`, so
    the guessed subcommand (`prepare-invariant-expressions`) was not in the
    parser and the row fell back to `("tool", "", phase)`. The real subcommands
    exist and run fine; `canonical_tool("invariant-expressions-prepare")`
    returned None, `_record_phase_run` returned early, and four tools could run
    to completion and write their artifacts without ever reaching the ledger.
    p2 then could not close except by a waiver asserting the tools did not
    apply — a false statement about the pair that produced 55 of the phase's 58
    invariant expressions.
    """
    unpaired = sorted(t for t, c, _p in TOOLS if not c and t not in _CLI_LESS)
    assert not unpaired, (
        f"these tools resolved to no CLI subcommand and can never be recorded "
        f"from the CLI: {unpaired}"
    )


@pytest.mark.parametrize("subcommand,tool", [
    ("invariant-expressions-prepare", "prepare_invariant_expressions"),
    ("invariant-expressions-apply", "apply_invariant_expressions"),
    ("untested-invariant-expressions-prepare",
     "prepare_untested_invariant_expressions"),
    ("untested-invariant-expressions-apply",
     "apply_untested_invariant_expressions"),
])
def test_the_authoring_subcommands_resolve_to_their_ledger_key(
    subcommand: str, tool: str,
) -> None:
    """The name `phase_status` reports must be reachable from the CLI. (#3856)"""
    assert pc.canonical_tool(subcommand) == tool


def test_a_cli_invoked_prepare_lands_in_the_ledger(tmp_path, monkeypatch) -> None:
    """End to end: run the subcommand, read the row back. (#3856)"""
    import json

    from audit_core.cli import main

    out = tmp_path / "out"
    (out / "p2_threat_modeling").mkdir(parents=True)
    (out / "p2_threat_modeling" / "invariants.json").write_text(json.dumps(
        {"invariants": [{"id": "inv-1", "statement": "supply <= cap",
                         "expression": "", "category": "accounting"}]},
    ))
    repo = tmp_path / "repo"
    (repo / "contracts").mkdir(parents=True)
    (repo / "contracts" / "A.sol").write_text(
        "pragma solidity ^0.8.24;\ncontract A { uint256 public x; }\n")

    # conftest turns the gate off session-wide, and `record_run` no-ops when the
    # gate is off — the ledger exists to serve the gate. Turn it back on for
    # this one test, and keep DIAGNOSTIC so the ORDER gate does not refuse a p2
    # command on an output dir with no p0/p1.
    monkeypatch.setenv("AUDIT_CORE_PHASE_GATE", "on")
    monkeypatch.setenv("AUDIT_CORE_DIAGNOSTIC", "1")
    monkeypatch.setattr(sys, "argv", [
        "audit-core", "invariant-expressions-prepare", str(repo),
        "--output-dir", str(out),
    ])
    main()

    ledger = json.loads((out / "phase-ledger.json").read_text())
    assert "prepare_invariant_expressions" in ledger["runs"]
    assert ledger["runs"]["prepare_invariant_expressions"]["via"] == "cli"


def test_every_row_names_a_real_mcp_tool() -> None:
    from audit_core.mcp_server import _ALL_TOOLS

    missing = [t for t, _c, _p in TOOLS if t not in _ALL_TOOLS]
    assert not missing, f"phase_surface names non-existent MCP tools: {missing}"


def test_phases_are_the_pipeline_phases() -> None:
    assert {p for _t, _c, p in TOOLS} <= set(pc.PHASES)


def test_the_aggregate_runner_covers_the_scanners_it_claims() -> None:
    p3 = pc.expected_tools("p3")
    assert set(SATISFIED_BY["scan_all"]) <= p3
    assert len(SATISFIED_BY["scan_all"]) > 50, (
        "scan_all should account for the whole p3 detector fleet"
    )


def test_scan_all_accounts_for_exactly_what_it_runs() -> None:
    """MUST NOT REGRESS. ``SATISFIED_BY`` was derived from ``p3-scan:*`` GROUP
    membership, which is a superset of what the aggregate runs by exactly the
    nine standalone passes. One ``scan_all`` call therefore recorded
    ``taint_scan``, ``conservation_scan``, ``vyper_scan`` and six more as
    accounted for on a run where nothing had executed them — while the p3 skill
    told the auditor to run them separately and reconcile. The only thing
    between an unrun pass and a closed phase was the auditor's memory.
    """
    from audit_core.phases.p3_automated_triage.scan_all import registered_tools

    ran = {t.replace("-", "_") for t in registered_tools()}
    assert set(SATISFIED_BY["scan_all"]) == ran


def test_the_standalone_passes_are_the_difference_and_are_not_laundered() -> None:
    p3_scan = set(SATISFIED_BY["scan_all"]) | set(SCAN_ALL_STANDALONE)
    assert not (set(SCAN_ALL_STANDALONE) & set(SATISFIED_BY["scan_all"]))
    assert set(SCAN_ALL_STANDALONE) <= pc.expected_tools("p3")
    # The nine are a real, non-empty exclusion; a fix that emptied this set
    # would silently restore the laundering.
    assert len(SCAN_ALL_STANDALONE) >= 9
    assert len(p3_scan) > len(SATISFIED_BY["scan_all"])


def test_a_scan_all_run_leaves_the_standalone_passes_open(tmp_path) -> None:
    """The measurement: on the TCG-VAULT shape, `scan_all` alone used to close
    p3's detector fleet outright. Each standalone pass is now its own line in
    ``phase_status``'s ``open`` list until it is run or waived."""
    out = tmp_path / "audit-output"
    out.mkdir()
    pc.record_run(out, "scan_all", via="test")
    p3 = next(c for c in pc.closure(out) if c.phase == "p3")
    assert set(SCAN_ALL_STANDALONE) <= set(p3.open_tools)


def test_a_standalone_pass_still_closes_as_waived_when_genuinely_na(tmp_path) -> None:
    """MUST NOT REGRESS: holding them open must not make a Solidity-only target
    unclosable. ``vyper_scan`` with no ``.vy`` sources is N/A, and a waiver with
    a reason is exactly the recorded decision the completeness contract wants."""
    out = tmp_path / "audit-output"
    out.mkdir()
    pc.record_run(out, "scan_all", via="test")
    pc.record_waiver(out, "p3", ("vyper_scan",), "no .vy sources in scope")
    p3 = next(c for c in pc.closure(out) if c.phase == "p3")
    assert "vyper_scan" not in p3.open_tools
    assert "vyper_scan" in p3.waived


@pytest.mark.parametrize("tool", ["phase_status", "phase_waive", "validate", "set_phase"])
def test_control_tools_are_outside_every_phase(tool: str) -> None:
    """A gated status tool would make a blocked phase impossible to diagnose."""
    assert pc.phase_of_tool(tool) is None
