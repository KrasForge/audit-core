#!/usr/bin/env python3
"""Generate ``src/audit_core/phase_surface.py`` — the phase's expected tool set.

The phase-order gate needs to answer one question before it lets a phase-N tool
run: *is every tool of every earlier phase accounted for?* That needs the
per-phase tool surface as **data both entrypoints can read**. The MCP server
derives it live from its own registry (``_GROUP_MAP``), but the CLI must not
import the server — that would make ``audit-core`` depend on the ``mcp``
package for every subcommand — so the table is generated here and committed.

``tests/test_phase_surface.py`` regenerates it and fails when the committed copy
no longer matches the live surface, exactly like the phase-skill checklists.

    PYTHONPATH=src python scripts/gen_phase_surface.py [--check]
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[1]
_TARGET = _REPO_ROOT / "src" / "audit_core" / "phase_surface.py"

# MCP tool → CLI subcommand where the two names differ by more than the default
# underscore/dash swap. Same list the CLI↔MCP parity test pins; the generator
# verifies every entry against the live parser, so an entry that goes stale
# fails here rather than silently recording a phase-gate run under a name the
# table does not contain.
_NAME_MAP: dict[str, str] = {
    "export_sarif": "sarif",
    "tools_report": "doctor",
    "build_targets": "targets",
    "economic_attack_paths": "economic-paths",
    "known_exploit_matching": "known-exploits",
    "vm_semantic_diff": "vm-diff",
    "scenario_harness_generator": "scenario-harness",
    "assumption_liveness_analysis": "assumption-liveness",
    "config_interaction_analysis": "config-interaction",
    "message_lifecycle_analysis": "message-lifecycle",
    "oapp_integration_misuse_analysis": "oapp-integration-misuse",
    "promote_to_exploit_candidate": "promote-candidate",
    "prepare_severity_decisions": "severity-decisions-prepare",
    "apply_severity_decisions": "severity-decisions-apply",
    "prepare_author_fields": "author-fields-prepare",
    "apply_author_field_proposals": "author-fields-apply",
    "prepare_refutations": "refutations-prepare",
    "apply_refutations": "refutations-apply",
    "prepare_rootcause_verdicts": "rootcause-verdicts-prepare",
    "apply_rootcause_verdicts": "rootcause-verdicts-apply",
    "prepare_finding_proposals": "finding-proposals-prepare",
    "apply_finding_proposals": "finding-proposals-apply",
    "prepare_report_writeups": "report-writeups-prepare",
    "apply_report_writeups": "report-writeups-apply",
}

#: Producers that invoke another phase tool INTERNALLY, rather than the operator
#: invoking it.
#:
#: `triage_output` imports and calls `cross_referencing` (Phase 3.2.2) directly,
#: and its note — "Phase 3.2.2 promoted N suspicious to confirmed" — proves it
#: ran. But ledger recording happens at the CLI/MCP dispatch layer (`via: "cli"`
#: / `via: "mcp"` on every entry), so nothing stamps the ledger for a tool
#: reached that way and the p3 surface could never reconcile. That is a
#: different bug from a wrong STATUS: this is NO RECORD for a tool that ran.
#: `SATISFIED_BY` already expresses "running X accounts for Y" for `scan_all`
#: and its detectors; this is the same relation. (#3585)
_INTERNAL_RUNNERS: dict[str, tuple[str, ...]] = {
    "triage_output": ("cross_referencing",),
}

_HEADER = '''"""The per-phase tool surface the phase-order gate holds a phase to.

GENERATED FILE — do not edit by hand. Regenerate with:

    PYTHONPATH=src python scripts/gen_phase_surface.py

``TOOLS`` is one row per phase-tagged tool: ``(mcp_tool, cli_subcommand, phase)``.
A tool with no CLI subcommand (MCP session controls) carries ``""``. Only tools
tagged with an audit phase appear — the always-on ``core`` utilities are not
part of any phase's completeness contract and are never gated.

``SATISFIED_BY`` records the aggregate runners: running ``scan_all`` runs every
Phase-3 ``*_scan`` detector, so it closes them out without 69 separate ledger
entries. Without this the p3 surface could never be closed by the one command
CLAUDE.md tells you to use.
"""

from __future__ import annotations
'''


def _phase_of_group(group: str) -> str:
    """``p3-scan:erc`` → ``p3``; a phase group is already its own phase."""
    return group.split("-", 1)[0]


def _build() -> str:
    sys.path.insert(0, str(_REPO_ROOT / "src"))
    from audit_core import mcp_phases
    from audit_core.cli import _subparser_action, build_parser
    from audit_core.mcp_server import _ALL_TOOLS

    parser = build_parser()
    cli_names = set(_subparser_action(parser).choices)

    group_map = mcp_phases.build_group_map(_ALL_TOOLS)
    rows: list[tuple[str, str, str]] = []
    scan_tools: list[str] = []
    for tool, group in sorted(group_map.items()):
        # A `core` tool is cross-phase and not part of any phase's completeness
        # contract — UNLESS `GATE_PHASE_OVERRIDE` names its phase. #2937 added
        # the p0 pre-flight (`tools_report`, `check_external_server_env`) to the
        # generated checklist because a run could otherwise close Phase 0 having
        # never probed the toolchain; it did not add them here, so the checklist
        # said 15 and the ledger expected 13 and the completeness contract had
        # two denominators. The override is the one place that decides. (#3555)
        if group == "core" and tool not in mcp_phases.GATE_PHASE_OVERRIDE:
            continue
        cli = _NAME_MAP.get(tool, tool.replace("_", "-"))
        if cli not in cli_names:
            cli = ""
        # `gate_phase`, not the group: the ORDER gate takes the earliest
        # phase a multi-phase tool may legitimately run in. (#3522)
        rows.append((tool, cli, mcp_phases.gate_phase(tool, group)))
        if group.startswith("p3-scan:"):
            scan_tools.append(tool)

    stale = [t for t, c in _NAME_MAP.items() if c not in cli_names]
    if stale:
        raise SystemExit(
            "error: _NAME_MAP entries name a CLI subcommand that does not "
            f"exist: {', '.join(sorted(stale))}"
        )

    out = [_HEADER, "TOOLS: tuple[tuple[str, str, str], ...] = ("]
    out += [f'    ("{t}", "{c}", "{p}"),' for t, c, p in rows]
    out.append(")")
    out.append("")
    out.append("#: tool → the tools its single run also accounts for.")
    out.append("SATISFIED_BY: dict[str, tuple[str, ...]] = {")
    out.append('    "scan_all": (')
    out += [f'        "{t}",' for t in sorted(scan_tools)]
    out.append("    ),")
    for runner, subsumed in sorted(_INTERNAL_RUNNERS.items()):
        out.append(f'    "{runner}": (')
        out += [f'        "{s}",' for s in subsumed]
        out.append("    ),")
    out.append("}")
    out.append("")
    return "\n".join(out)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--check", action="store_true",
                    help="write nothing; exit non-zero if the committed file is stale")
    args = ap.parse_args()

    generated = _build()
    if args.check:
        current = _TARGET.read_text() if _TARGET.is_file() else ""
        if current != generated:
            print(f"stale: {_TARGET.relative_to(_REPO_ROOT)} — regenerate with "
                  "`python scripts/gen_phase_surface.py`", file=sys.stderr)
            return 1
        print("phase_surface.py is up to date")
        return 0
    _TARGET.write_text(generated)
    print(f"wrote {_TARGET.relative_to(_REPO_ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
