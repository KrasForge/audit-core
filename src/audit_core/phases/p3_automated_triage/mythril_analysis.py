"""
Phase 3.1.5 — Mythril symbolic execution (standalone pass)

Runs ``myth analyze`` over the in-scope Solidity (or, for a bytecode-only
target, the in-scope addresses) and folds the run into ``static-analysis.json``.

→ appends to ``static-analysis.json``

**Why this is its own pass.** (#3334) Mythril is symbolic execution: it costs
minutes per contract where every other Layer-1/2 analyzer costs seconds, and it
self-caps at 10 targets precisely because it cannot be run over a whole codebase.
Bundled inside ``standard_static_analyzers`` it dominated that tool's wall-clock
— on a 50-file Hardhat target the combined pass ran >12 minutes and blew past the
MCP 120s foreground limit, so the *cheap, high-signal* analyzers (slither,
aderyn, solhint, semgrep, wake, c4udit) that triage actually keys off could not
return until the expensive one finished. Splitting it means the fast pass stays
fast and mythril is opted into deliberately, with its own timeout budget.

Separating it does **not** make it optional: it stays a registered p3 tool, so
the phase ledger still demands it be run, skipped, degraded or waived before the
phase can close. What changes is only *when* you pay for it.
"""

from __future__ import annotations

from pathlib import Path

from audit_core.models import StaticAnalysis, StaticAnalysisRun
from audit_core.phases.p3_automated_triage.standard_static_analyzers import (
    _build_notes,
    _find_solidity_project_root,
    _in_scope_sol_files,
    _rebase_paths,
    _scope_addresses,
    run_mythril,
)
from audit_core.runner import log, which

PHASE = "3.1.5"


def _log(msg: str) -> None:
    log(PHASE, msg)


def run_mythril_analysis(
    repo: Path,
    scope: dict,
    fingerprint: dict,
    attack_surface: dict,
    threat_model: dict,
    *,
    output_dir: Path | None = None,
    skip_tools: bool = False,
    max_targets: int = 10,
    timeout_per_target: int = 600,
) -> StaticAnalysis:
    """Phase 3.1.5 — run mythril over the in-scope targets.

    Mirrors the target selection ``standard_static_analyzers`` used before the
    split — in-scope ``.sol`` rebased onto the detected Solidity project root,
    falling back to ``scope.chains[].addresses`` for a bytecode-only target — so
    moving the tool out changes *when* it runs, never *what* it looks at.
    """
    _log("starting mythril analysis")

    notes = _build_notes(threat_model, attack_surface)
    runs: list[StaticAnalysisRun] = []

    if skip_tools:
        _log("skip_tools=True, skipping mythril")
        return StaticAnalysis(runs=runs, notes=notes)

    if not which("myth"):
        # Absent binary is the graceful-degradation path, not a failure — but it
        # must still be visible, or "no mythril findings" reads as "clean".
        _log("mythril not found, skipping")
        return StaticAnalysis(runs=runs, notes=notes)

    sol_files = _in_scope_sol_files(repo, scope)
    sol_root = _find_solidity_project_root(repo)
    if sol_root != repo:
        _log(f"detected Solidity project root: {sol_root}")
    sol_files_rooted = _rebase_paths(sol_files, repo, sol_root)
    addr_targets = _scope_addresses(scope) if not sol_files else []
    _log(f"in-scope .sol files: {len(sol_files)}, addresses: {len(addr_targets)}")

    runs.append(run_mythril(
        sol_root,
        sol_files_rooted,
        addresses=addr_targets,
        output_dir=output_dir,
        max_targets=max_targets,
        timeout_per_target=timeout_per_target,
        # The cap decides what the pass can find, so the ORDER it is filled in
        # matters as much as the cap itself. (#3518)
        scope=scope,
    ))

    return StaticAnalysis(runs=runs, notes=notes)
