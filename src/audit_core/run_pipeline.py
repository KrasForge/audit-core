"""One-command pipeline runner (``audit-core run``).

Runs the fully-automated phases (0 → 3) in dependency order, threading each
artefact into the next via disk (each step's CLI handler already knows its
``p<n>_*/`` path), and running ``validate`` between phase groups so a bad
artefact can't silently poison downstream. Phases 4–9 are manual /
semi-automated and are intentionally left out of the default sweep.

Within the swept phases the rule is "run everything that is offline and needs
no operator input". The only Phase-0 producers deliberately left out are the
four that capture human-supplied engagement facts the runner cannot invent —
``engagement-source`` (the bounty/repo links), ``intake`` (questionnaire
answers), ``engagement-terms`` (rules of engagement) and ``scope-signoff``
(the client's sign-off record). (#2988)

Each step is executed as a subprocess of the CLI, which reuses every handler's
existing wiring and isolates failures — and, because it goes through the CLI's
own dispatch, records itself in the phase ledger the phase-order gate reads. A
sweep therefore leaves phases 0-3 accounted for *except* what it deliberately
skipped, which is exactly what the operator has to decide about before phase 4.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

from audit_core.engagement_mode import get_mode
from audit_core.validate import validate_audit_output

# Ordered automated sweep. (phase, subcommand). Phase 3 finishes with the
# aggregate detector sweep + triage.
PIPELINE: list[tuple[int, str]] = [
    # Phase 0 — scoping
    (0, "scope-recon"),
    (0, "provenance-check"),
    (0, "target-profile"),
    # `sbom`, `effort-estimate` and `deployment-set` are fully offline —
    # deployment enumeration only probes on-chain when `--rpc` is passed, which
    # the runner never does — and need no operator input, yet the sweep skipped
    # them: `p0_scoping/` came out of a full run with no `sbom.json` and no
    # `deployment-set.json`, so the unpinned-dependency / known-buggy-solc flags
    # were never raised and the handlers that read the deployment set (p2
    # `cross-instance-invariants`, p5 `fork-test` / `two-instance-harness`)
    # degraded to nothing on a pipeline run while a hand-driven run worked.
    # (#2988)
    (0, "sbom"),
    (0, "effort-estimate"),
    (0, "deployment-set"),
    (0, "scope-conflicts"),
    # Phase 1 — fingerprinting
    (1, "environment-setup"),
    (1, "surface-scan"),
    (1, "control-plane-scan"),
    (1, "value-flow-scan"),
    (1, "dependency-scan"),
    (1, "test-scan"),
    (1, "metadata-fingerprint"),
    (1, "selector-fingerprint"),
    (1, "abi-fingerprint"),
    (1, "structural-fingerprint"),
    (1, "similarity-fingerprint"),
    (1, "fingerprinting-questions"),
    (1, "doc-recon"),
    (1, "skeleton"),
    (1, "ercc"),   # erc-compliance
    (1, "value-flow-completeness"),
    (1, "zk-provenance"),
    (1, "forge-coverage"),
    (1, "hardhat-coverage"),
    (1, "graph-analysis"),
    # Phase 1 — visualizations. All three `visualizations.json` producers were
    # omitted, so `audit-core run` left that artefact empty and `graph-analysis`
    # (which reads it) had nothing to parse — the whole graph leg produced
    # nothing on a pipeline run, while a hand-driven run worked. (#2689)
    (1, "source-level-arch-viz"),
    (1, "storage-layout-viz"),
    (1, "bytecode-arch-viz"),
    # Phase 1 — composability & integration surface (offline, run after graph/value-flow)
    (1, "fork-delta"),
    (1, "return-value-assumptions"),
    (1, "token-compatibility-matrix"),
    (1, "read-only-reentrancy"),
    (1, "permit2-scan"),
    (1, "integration-packs-scan"),
    (1, "composability-scan"),
    # Phase 2 — threat modeling
    (2, "trust-boundaries"),
    (2, "boundary-analysis"),
    (2, "environment-audit"),
    (2, "threat-tooling"),
    (2, "review-planning"),
    (2, "spec-reconstruction"),
    (2, "threat-outputs"),
    # Phase 2 — extended analyses (offline, run after the threat model exists)
    (2, "adversary-hypotheses"),
    (2, "cross-chain-code-scan"),
    (2, "config-interaction"),
    (2, "assumption-liveness"),
    (2, "state-machine-analysis"),
    (2, "expected-policies"),
    # After the machine and the policies exist: the design model is built FROM
    # them, and the AG(EF exit) reachability pass has nothing to quantify over
    # without the extracted machine. (#3362)
    (2, "design-model-check"),
    (2, "checklist"),
    # Phase 3 — automated triage
    (3, "standard-static-analyzers"),
    (3, "scan-all"),
    (3, "triage-workflow"),
    # `triage-output` declares `correlation.json` and
    # `known-exploit-matches.json` as required inputs, but the sweep never ran
    # their producers, so every `audit-core run` stamped `triage.json` and
    # `phase3-synthesis.json` incomplete and `validate` reported two errors on
    # any target. Both are offline and need no operator input. They read the
    # `triage.json` that `triage-workflow` has just written, and
    # `triage-output` reads what they write, so they go between the two.
    (3, "correlate"),
    (3, "known-exploits"),
    (3, "coverage-analysis"),
    (3, "triage-output"),
]

# Subcommands that accept ``--skip-tools`` (others degrade gracefully anyway).
_SKIP_TOOLS_CMDS = {
    "scope-recon", "scope-conflicts", "provenance-check", "surface-scan", "control-plane-scan",
    "value-flow-scan", "dependency-scan", "test-scan", "metadata-fingerprint",
    "selector-fingerprint", "abi-fingerprint", "structural-fingerprint",
    "similarity-fingerprint", "doc-recon", "environment-audit", "threat-tooling",
    "review-planning", "spec-reconstruction", "standard-static-analyzers",
    "coverage-analysis", "expected-policies", "design-model-check",
}


def select_steps(
    frm: int = 0, to: int = 3, only: int | None = None
) -> list[tuple[int, str]]:
    """The ordered steps to run, filtered by phase selection."""
    if only is not None:
        return [(p, c) for (p, c) in PIPELINE if p == only]
    return [(p, c) for (p, c) in PIPELINE if frm <= p <= to]


def _run_step(
    repo: Path, output_dir: Path, cmd: str, skip_tools: bool
) -> tuple[bool, str]:
    argv = [
        sys.executable, "-m", "audit_core.cli",
        # The sweep is a *declared* partial run: it deliberately omits the four
        # p0 producers that capture human-supplied engagement facts (above), so
        # p0 is never closed and the phase-order gate would refuse the first p1
        # step. Each step still records itself in the ledger, so the gate holds
        # at the boundary that matters — the operator's own first phase-4
        # command, which stays blocked until those omissions are run or waived.
        "--allow-open-phases",
        cmd, str(repo), "--output-dir", str(output_dir),
    ]
    if skip_tools and cmd in _SKIP_TOOLS_CMDS:
        argv.append("--skip-tools")
    proc = subprocess.run(argv, capture_output=True, text=True)
    if proc.returncode == 0:
        return True, ""
    err = (proc.stderr.strip() or proc.stdout.strip())[-500:]
    return False, err


def run_pipeline(
    repo: Path,
    output_dir: Path,
    *,
    frm: int = 0,
    to: int = 3,
    only: int | None = None,
    skip_tools: bool = False,
    keep_going: bool = False,
    validate_between: bool = True,
    mode: str = "",
    base: str = "",
) -> dict:
    """Run the automated sweep and return a structured run summary.

    *mode* is recorded in the ledger first, so the steps it waives are left out.
    Without one the mode already recorded applies.
    """
    from audit_core.phase_closure import (
        TOOL_PHASE,
        canonical_tool,
        engagement_mode,
        set_engagement_mode,
    )

    repo = Path(repo).resolve()
    output_dir = Path(output_dir).resolve()
    output_dir.mkdir(parents=True, exist_ok=True)

    if mode:
        set_engagement_mode(output_dir, mode, base=base, via="run")
    active = get_mode(engagement_mode(output_dir).get("name"))

    def waived(cmd: str) -> bool:
        tool = canonical_tool(cmd)
        return tool is not None and active.waives(tool, TOOL_PHASE[tool])

    steps = [(p, c) for p, c in select_steps(frm, to, only) if not waived(c)]
    summary: dict = {
        "repo": str(repo),
        "outputDir": str(output_dir),
        "steps": [],
        "validations": [],
        "toolsSkipped": skip_tools,
        "mode": active.name,
        "aborted": False,
    }

    last_phase: int | None = None
    for phase, cmd in steps:
        if validate_between and last_phase is not None and phase != last_phase:
            summary["validations"].append(_validation_record(output_dir, last_phase))
        ok, err = _run_step(repo, output_dir, cmd, skip_tools)
        summary["steps"].append(
            {"phase": phase, "command": cmd, "ok": ok, "error": err}
        )
        last_phase = phase
        if not ok and not keep_going:
            summary["aborted"] = True
            summary["abortedAt"] = cmd
            break

    if last_phase is not None:
        summary["validations"].append(_validation_record(output_dir, last_phase))

    ran = summary["steps"]
    summary["phasesRun"] = sorted({s["phase"] for s in ran})
    summary["ok"] = sum(1 for s in ran if s["ok"])
    summary["failed"] = sum(1 for s in ran if not s["ok"])
    return summary


def _validation_record(output_dir: Path, after_phase: int) -> dict:
    result = validate_audit_output(output_dir)
    return {
        "afterPhase": after_phase,
        "errorCount": result.get("errorCount", 0),
        "warningCount": result.get("warningCount", 0),
    }


def format_summary(summary: dict) -> str:
    """Human-readable run summary."""
    lines: list[str] = []
    lines.append(f"Pipeline run: {summary['repo']}")
    lines.append(f"Output: {summary['outputDir']}")
    lines.append("")
    for s in summary["steps"]:
        mark = "✓" if s["ok"] else "✗"
        line = f"  {mark} [p{s['phase']}] {s['command']}"
        if not s["ok"]:
            line += f": {s['error'].splitlines()[-1] if s['error'] else 'failed'}"
        lines.append(line)
    lines.append("")
    for v in summary["validations"]:
        lines.append(
            f"  validate after phase {v['afterPhase']}: "
            f"{v['errorCount']} errors, {v['warningCount']} warnings"
        )
    lines.append("")
    status = "ABORTED" if summary["aborted"] else "done"
    lines.append(
        f"{status}: {summary['ok']} ok, {summary['failed']} failed "
        f"across phases {summary['phasesRun']}"
    )
    return "\n".join(lines)
