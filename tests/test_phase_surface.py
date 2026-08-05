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
from audit_core.phase_surface import SATISFIED_BY, TOOLS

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


@pytest.mark.parametrize("tool", ["phase_status", "phase_waive", "validate", "set_phase"])
def test_control_tools_are_outside_every_phase(tool: str) -> None:
    """A gated status tool would make a blocked phase impossible to diagnose."""
    assert pc.phase_of_tool(tool) is None
