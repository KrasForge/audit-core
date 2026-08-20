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
    _anchor_run_paths,
    _build_notes,
    _find_solidity_project_roots,
    _in_scope_sol_files,
    _merge_runs_by_root,
    _partition_by_root,
    _rebase_paths,
    _root_label,
    _scope_addresses,
    run_mythril,
)
from audit_core.runner import log, save_raw, which

PHASE = "3.1.5"


def _log(msg: str) -> None:
    log(PHASE, msg)


def allocate_target_budget(sizes: list[int], cap: int) -> list[int]:
    """Share a GLOBAL cap of *cap* targets across per-root bucket *sizes*. Pure.

    Breadth-first: every root gets its first target before any root gets its
    second, and a root whose bucket is exhausted stops taking a share. Mythril
    costs minutes per contract, so the cap is a wall-clock budget and must stay
    global — running ``max_targets`` files in each of 16 roots is 16x the run
    the operator asked for. Spending the whole budget inside one root instead
    is the failure this replaces: with the cap at 10 and 16 roots, one file
    from each of 10 trees says far more about the target than 10 files from
    one. A root that gets 0 is reported, never dropped silently. (#3729)
    """
    budgets = [0] * len(sizes)
    remaining = max(0, cap)
    while remaining > 0 and any(b < s for b, s in zip(budgets, sizes, strict=True)):
        for index, size in enumerate(sizes):
            if remaining <= 0:
                break
            if budgets[index] < size:
                budgets[index] += 1
                remaining -= 1
    return budgets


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
    split — in-scope ``.sol`` rebased onto the Solidity project roots, falling
    back to ``scope.chains[].addresses`` for a bytecode-only target — so moving
    the tool out changes *when* it runs, never *what* it looks at.

    On a repo holding several independent project roots the pass runs once per
    root, sharing *max_targets* between them; see
    :func:`allocate_target_budget`. (#3729)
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
    addr_targets = _scope_addresses(scope) if not sol_files else []
    _log(f"in-scope .sol files: {len(sol_files)}, addresses: {len(addr_targets)}")

    if not sol_files:
        # Bytecode-only target: nothing to partition, and the addresses are
        # analysed on-chain rather than from a project root.
        runs.append(run_mythril(
            repo,
            [],
            addresses=addr_targets,
            output_dir=output_dir,
            max_targets=max_targets,
            timeout_per_target=timeout_per_target,
            scope=scope,
        ))
        return StaticAnalysis(runs=runs, notes=notes)

    # Once per project root, not once in total. `myth analyze` runs with
    # cwd=<root> and is handed paths relative to it, so a single root on a
    # multi-project repo pointed the analyzer at files that do not exist there:
    # every target died inside mythril's own `load_code` before analysis
    # started, and the pass recorded "0 findings across 0 files". (#3729)
    sol_roots = _find_solidity_project_roots(repo) or [repo]
    buckets = _partition_by_root(sol_files, repo, sol_roots)
    # The cap is a WALL-CLOCK budget — mythril is minutes per contract — so it
    # stays global and is shared out across the roots rather than applied to
    # each of them: `--max-targets 10` over 16 roots must not become 160
    # symbolic executions. Breadth first, so the budget buys the widest set of
    # trees it can before it buys a second file in any of them.
    budgets = (
        # One root is the ordinary single-project repo: forward the cap
        # verbatim, so nothing about that path changes.
        [max_targets] if len(buckets) == 1
        else allocate_target_budget([len(files) for _, files in buckets],
                                    max_targets)
    )
    if len(buckets) > 1:
        _log(
            f"multi-project repo: {len(buckets)} Solidity project roots, "
            f"sharing the {max_targets}-target cap across them"
        )
    save_raw(output_dir, "mythril-project-roots", "\n".join(
        f"{_root_label(repo, root)}\t{min(budget, len(files))} of "
        f"{len(files)} in-scope .sol"
        for (root, files), budget in zip(buckets, budgets, strict=True)
    ) or "(none)")

    rooted: list[tuple[str, StaticAnalysisRun]] = []
    for (sol_root, bucket_files), budget in zip(buckets, budgets, strict=True):
        label = _root_label(repo, sol_root)
        if budget <= 0:
            # Named, not silent: a root the budget never reached is UNDECIDED,
            # and it is the one thing a reader of a capped run has to know.
            rooted.append((label, StaticAnalysisRun(
                tool="mythril",
                command="myth analyze <contracts>",
                pathFilters=[],
                findings=[],
                status="skipped",
                skippedReason=(
                    f"the {max_targets}-target mythril cap was spent on other "
                    f"project roots, so none of this root's "
                    f"{len(bucket_files)} in-scope file(s) was analysed. This "
                    f"is UNKNOWN, not clean"
                ),
                analysedTargets=0,
                totalTargets=len(bucket_files),
            )))
            continue
        _log(
            f"project root {label}: {min(budget, len(bucket_files))} of "
            f"{len(bucket_files)} in-scope .sol within the cap"
        )
        row = run_mythril(
            sol_root,
            # ``sol_files`` are relative to *repo*; mythril runs with
            # cwd=sol_root, so rebase them or every path argument misses.
            _rebase_paths(bucket_files, repo, sol_root),
            addresses=[],
            output_dir=output_dir,
            max_targets=budget,
            timeout_per_target=timeout_per_target,
            # The cap decides what the pass can find, so the ORDER it is filled
            # in matters as much as the cap itself. (#3518)
            scope=scope,
        )
        # Anchor before merging: a finding mythril reported as
        # `contracts/core/Vault.sol` names a different file in each tree.
        _anchor_run_paths(row, repo, sol_root)
        rooted.append((label, row))

    runs.extend(_merge_runs_by_root(rooted, len(buckets)))
    return StaticAnalysis(runs=runs, notes=notes)
