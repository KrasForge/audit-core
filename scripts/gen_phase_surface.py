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
    # The four that were missing. Every other prepare/apply pair is here, and
    # these two pairs put the noun first in the CLI spelling too — but nothing
    # NOTICED they were absent, because an unmapped tool falls back to `""`
    # rather than failing. See `_CLI_LESS`. (#3856)
    "prepare_invariant_expressions": "invariant-expressions-prepare",
    "apply_invariant_expressions": "invariant-expressions-apply",
    "prepare_untested_invariant_expressions":
        "untested-invariant-expressions-prepare",
    "apply_untested_invariant_expressions":
        "untested-invariant-expressions-apply",
}

#: Phase tools that genuinely have no CLI subcommand, and may carry ``""``.
#:
#: The generator checked ONE direction — a `_NAME_MAP` entry naming a
#: subcommand that does not exist fails loudly — and let the other direction
#: degrade in silence: a tool whose guessed subcommand is not in the parser just
#: became `("tool", "", phase)`. That row makes `canonical_tool()` return None
#: for the real subcommand, `_record_phase_run` returns early, and the tool runs
#: to completion, writes its artifact and is NEVER RECORDED. `phase_status`
#: then reports it `open` forever, so the phase can only be closed by a waiver —
#: which asserts the tool did not apply, a false statement about a tool that
#: produced the phase's main deliverable. Four of the five ``""`` rows were this
#: bug. Anything not named here is now an error. (#3856)
_CLI_LESS: frozenset[str] = frozenset({
    "check_external_server_env",
})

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

#: Why `SATISFIED_BY["scan_all"]` is derived from `_PASSES` and not from group
#: membership. Carried into the generated file so the reason travels with the
#: data.
_SATISFIED_BY_NOTE = """#: tool → the tools its single run also accounts for.
#:
#: Derived from ``scan_all._PASSES`` — what the aggregate actually runs — and
#: NOT from ``p3-scan:*`` group membership. Those two sets differ by the nine
#: detectors deliberately kept out of the curated aggregate, and taking the
#: group meant one ``scan_all`` call recorded ``taint_scan``,
#: ``conservation_scan``, ``vyper_scan`` and six more as accounted for when
#: nothing had run them. The p3 skill tells the auditor to run those standalone
#: and reconcile them; the gate was simultaneously reporting them closed, so the
#: only thing standing between an unrun pass and a closed phase was the
#: auditor's memory. They are listed in :data:`SCAN_ALL_STANDALONE` and stay OPEN
#: until each is run or waived N/A with a reason."""

_STANDALONE_NOTE = """#: p3 detectors that ``scan_all`` deliberately does NOT run — the opt-in
#: standalone passes, derived by subtracting ``scan_all._PASSES`` from the
#: ``p3-scan:*`` surface. Every restatement of this list (skill checklists,
#: docs) is generated from here; it had drifted twice before, most recently
#: naming seven while nine were excluded, and the two it omitted had neither a
#: CLI subcommand nor an MCP tool. (#3301)"""

_HEADER = '''"""The per-phase tool surface the phase-order gate holds a phase to.

GENERATED FILE — do not edit by hand. Regenerate with:

    PYTHONPATH=src python scripts/gen_phase_surface.py

``TOOLS`` is one row per phase-tagged tool: ``(mcp_tool, cli_subcommand, phase)``.
A tool with no CLI subcommand (MCP session controls) carries ``""``. Only tools
tagged with an audit phase appear — the always-on ``core`` utilities are not
part of any phase's completeness contract and are never gated.

``SATISFIED_BY`` records the aggregate runners: running ``scan_all`` runs the
curated Phase-3 ``*_scan`` aggregate, so it closes those out without 64 separate
ledger entries. Without this the p3 surface could never be closed by the one
command CLAUDE.md tells you to use. It covers what ``scan_all._PASSES`` really
runs — the standalone passes in ``SCAN_ALL_STANDALONE`` are excluded and stay
open until they are run or waived.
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

    from audit_core.phases.p3_automated_triage.scan_all import registered_tools

    # What `scan_all` ACTUALLY runs, as ledger keys. Deriving this from the
    # aggregate's own registry is the whole point: see `_aggregate_closes`.
    aggregated = {t.replace("-", "_") for t in registered_tools()}

    group_map = mcp_phases.build_group_map(_ALL_TOOLS)
    rows: list[tuple[str, str, str]] = []
    scan_tools: list[str] = []
    standalone: list[str] = []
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
            (scan_tools if tool in aggregated else standalone).append(tool)

    stale = [t for t, c in _NAME_MAP.items() if c not in cli_names]
    if stale:
        raise SystemExit(
            "error: _NAME_MAP entries name a CLI subcommand that does not "
            f"exist: {', '.join(sorted(stale))}"
        )
    # The other direction (#3856): a tool that fell back to `""` is unrecordable
    # from the CLI forever, so it must be a deliberate, named decision.
    unpaired = sorted(t for t, c, _p in rows if not c and t not in _CLI_LESS)
    if unpaired:
        raise SystemExit(
            "error: these phase tools resolved to no CLI subcommand, so a CLI "
            "run of them could never reach the phase ledger. Add the real "
            "subcommand to _NAME_MAP, or add the tool to _CLI_LESS if it truly "
            f"has none: {', '.join(unpaired)}"
        )
    # A `_PASSES` entry whose ledger key is not a phase-tagged tool would drop
    # out of `SATISFIED_BY` silently and leave a detector `scan_all` really does
    # run open forever. Fail here instead.
    orphans = sorted(aggregated - {t for t, _c, _p in rows})
    if orphans:
        raise SystemExit(
            "error: scan_all._PASSES names run tools with no phase-tagged MCP "
            f"tool: {', '.join(orphans)}"
        )

    out = [_HEADER, "TOOLS: tuple[tuple[str, str, str], ...] = ("]
    out += [f'    ("{t}", "{c}", "{p}"),' for t, c, p in rows]
    out.append(")")
    out.append("")
    out.append(_SATISFIED_BY_NOTE)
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
    out.append(_STANDALONE_NOTE)
    out.append("SCAN_ALL_STANDALONE: tuple[str, ...] = (")
    out += [f'    "{t}",' for t in sorted(standalone)]
    out.append(")")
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
