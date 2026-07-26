"""
Phase 8 — Unified Coverage Dashboard (#1296)

The pipeline computes several coverage signals but scatters them across
artefacts: ``coverage-analysis.json`` (zero-coverage funcs, mutation score),
``static-analysis.json`` (which detectors fired), the p4 review-lane
workspace, ``test-results.json`` (fuzz / invariant runs) and p10
``monitoring.json`` (post-deployment watches). No single artefact answered
"what did this audit actually examine, and with what depth?"

This module merges those signals into one ``coverage.json`` — a per-contract
matrix over the analysis tiers (static / manual / fuzz / invariant / mutation
/ monitored), with the gaps (a critical contract with zero fuzzing) surfaced
instead of buried. It builds ON the #1308 machine-checked-vs-descriptive
invariant split rather than duplicating it.

Pure builder: ``build_coverage_dashboard`` takes the already-loaded upstream
dicts and returns a :class:`CoverageDashboard`. Degrades cleanly — every input
is optional; missing artefacts simply leave their tier unpopulated.
"""

from __future__ import annotations

from audit_core.models import (
    COVERAGE_TIERS,
    ContractCoverage,
    CoverageDashboard,
    CoverageGap,
    CoverageInvariantSummary,
    CoverageTierTotals,
)
from audit_core.runner import log

PHASE = "8"

# Fuzz/property test methods (test-results.json ``testRuns[].method``) that
# count as dynamic exercise of a contract.
_FUZZ_METHODS = frozenset(
    {"invariant-fuzz", "stateful-fuzz", "differential", "adversarial", "fuzz"},
)
_INVARIANT_METHODS = frozenset({"invariant-fuzz", "formal"})


def _log(msg: str) -> None:
    log(PHASE, msg)


def _contract_key(raw: object) -> str:
    """Normalise a file path / contract ref to a bare contract name.

    ``src/Vault.sol`` → ``Vault``; ``Vault.sol`` → ``Vault``;
    ``src/Vault.sol:Vault`` → ``Vault``; ``Vault.deposit`` → ``Vault``;
    ``Vault`` → ``Vault``.
    """
    s = str(raw or "").strip()
    if not s:
        return ""
    # path:Contract form → take the explicit contract name
    if ":" in s:
        s = s.rsplit(":", 1)[1].strip() or s.rsplit(":", 1)[0].strip()
    # drop directories
    s = s.rsplit("/", 1)[-1]
    if s.endswith(".sol"):
        s = s[: -len(".sol")]
    # Contract.function → contract
    if "." in s:
        s = s.split(".", 1)[0]
    return s.strip()


def _as_list(v: object) -> list:
    return v if isinstance(v, list) else []


def _as_int(v: object, default: int = 0) -> int:
    """Coerce ``v`` to ``int``, degrading to ``default`` on null/non-numeric.

    Guards the ``int(...)`` folds in :func:`_invariant_summary` so a malformed
    count (e.g. a non-numeric string) degrades gracefully instead of raising.
    """
    if isinstance(v, bool):
        return int(v)
    if isinstance(v, (int, float)):
        return int(v)
    if isinstance(v, str):
        try:
            return int(v.strip())
        except ValueError:
            return default
    return default


class _Acc:
    """Per-contract accumulator built up while scanning the artefacts."""

    def __init__(self, name: str) -> None:
        self.name = name
        self.staticAnalyzed = False
        self.detectors: set[str] = set()
        self.manuallyReviewed = False
        self.reviewLanes: set[str] = set()
        self.fuzzed = False
        self.invariantTested = False
        self.mutationTested = False
        self.monitored = False


def _scan_static(static_analysis: dict, contracts: dict[str, _Acc]) -> list[str]:
    """p3 static-analysis → per-contract detectors + global detectors run."""
    detectors_run: set[str] = set()
    for run in _as_list(static_analysis.get("runs")):
        if not isinstance(run, dict):
            continue
        tool = str(run.get("tool") or "").strip()
        if tool:
            detectors_run.add(tool)
        for f in _as_list(run.get("findings")):
            if not isinstance(f, dict):
                continue
            det = str(f.get("detector") or "").strip()
            if det:
                detectors_run.add(det)
            key = _contract_key(f.get("file"))
            if not key:
                continue
            acc = contracts.setdefault(key, _Acc(key))
            acc.staticAnalyzed = True
            if det:
                acc.detectors.add(det)
    return sorted(detectors_run)


#: ``(ReviewWorkspace field, entry key holding the contract ref, lane tag)``.
#: Every field name here MUST be one a 4B producer actually writes:
#: ``accessControlMatrix`` sat in this table but is not a ReviewWorkspace field
#: at all, so the access-control lane tag could never reach coverage.json, while
#: two keys 4B *does* write went unread. A generated scaffold is review-lane
#: coverage only — it must never touch the ``fuzzed`` tier, which requires an
#: executed run with a verdict (#2241). (#2485)
_REVIEW_LANE_FIELDS = (
    ("accountingEquations", "contract", "accounting"),
    ("mevSurfaces", "file", "mev"),
    ("attackChecklist", "contract", "attack-checklist"),
    ("fuzzScaffolds", "contract", "fuzz-scaffold"),
)


def _scan_review(review_workspace: dict, contracts: dict[str, _Acc]) -> None:
    """p4 review-workspace → which contracts a reviewer actually opened."""
    for field_name, key_field, lane in _REVIEW_LANE_FIELDS:
        for entry in _as_list(review_workspace.get(field_name)):
            if not isinstance(entry, dict):
                continue
            key = _contract_key(entry.get(key_field) or entry.get("contract"))
            if not key:
                continue
            acc = contracts.setdefault(key, _Acc(key))
            acc.manuallyReviewed = True
            acc.reviewLanes.add(lane)


def _scan_diff_targets(review_workspace: dict, contracts: dict[str, _Acc]) -> None:
    """4B.2 fork-diff loci → the ``fork-diff`` review lane (#2485).

    ``DiffTarget`` carries no ``file`` key — the changed paths live in the
    list-valued ``modifiedFiles`` — so it cannot ride ``_REVIEW_LANE_FIELDS``.
    Those paths point *into a vendored dependency*, so a path is only folded
    onto a contract the matrix already knows about: seeding a fresh row from
    out-of-scope dependency code would manufacture an "uncovered contract" gap
    for code nobody was ever asked to audit.
    """
    for entry in _as_list(review_workspace.get("diffTargets")):
        if not isinstance(entry, dict):
            continue
        for raw in _as_list(entry.get("modifiedFiles")):
            acc = contracts.get(_contract_key(raw))
            if acc is None:
                continue
            acc.manuallyReviewed = True
            acc.reviewLanes.add("fork-diff")


#: SuiteRun.result values that are NOT a verdict: the deliberate placeholders
#: `carry_forward_workspace` emits for a merely configured campaign, a generated
#: scaffold or a triaged-but-unrun property, plus the undecided outcomes. None of
#: them means the contract was exercised. (#2241)
_NON_VERDICT_RESULTS = frozenset({
    "configured", "not-configured", "generated", "scaffolded", "pending",
    "planned", "skip", "skipped", "inconclusive", "timeout", "error",
    "not-run", "compile-failed",
})


def _scan_tests(test_results: dict, contracts: dict[str, _Acc]) -> None:
    """p5 test-results → fuzz / invariant exercise per contract."""
    for run in _as_list(test_results.get("testRuns")):
        if not isinstance(run, dict):
            continue
        method = str(run.get("method") or "").strip().lower()
        key = _contract_key(run.get("target"))
        if not key:
            continue
        # A 5B placeholder is NOT an executed run. `carry_forward_workspace`
        # emits SuiteRuns with `result` of "configured" / "generated" /
        # "pending" precisely to preserve a *plan* that never executed — but the
        # tier was decided from `method` alone, so with no fuzzer installed p8
        # told the client `Vault: fuzzed=True, invariantTested=True` for a
        # campaign that never ran. Only a real verdict counts. (#2241)
        if str(run.get("result") or "").strip().lower() in _NON_VERDICT_RESULTS:
            continue
        acc = contracts.setdefault(key, _Acc(key))
        # Classified on the run's ``method``: a "fuzz"-ish method counts as
        # dynamic exercise, ``invariant``/``formal`` additionally flags the
        # invariant tier. The docstring used to also promise "any run carrying a
        # checked property" — no property field was ever read. (#2206)
        if method in _FUZZ_METHODS or "fuzz" in method:
            acc.fuzzed = True
        if method in _INVARIANT_METHODS or "invariant" in method:
            acc.invariantTested = True


def _scan_mutation(
    mutation_results: dict,
    coverage_analysis: dict,
    contracts: dict[str, _Acc],
) -> float | None:
    """p5 mutation-results / p3 coverage-analysis → mutation tier + score."""
    for entry in _as_list(mutation_results.get("byFile")):
        if not isinstance(entry, dict):
            continue
        key = _contract_key(entry.get("file"))
        if not key:
            continue
        acc = contracts.setdefault(key, _Acc(key))
        acc.mutationTested = True

    # A mutation score is only meaningful when mutants were actually generated
    # and run. Guard on the mutant count regardless of the score's numeric type
    # so a float ``0.0`` with zero mutants is reported as "not measured" (None)
    # rather than a misleading real-looking 0% score. A ``0.0`` with mutants
    # actually run *is* a real measurement (0% killed) and is kept.
    score = mutation_results.get("mutationScore")
    if not isinstance(score, (int, float)) or (
        mutation_results.get("totalMutants", 0) == 0
    ):
        score = None
    if score is None:
        summ = coverage_analysis.get("summary")
        if isinstance(summ, dict):
            cs = summ.get("mutationScore")
            if isinstance(cs, (int, float)):
                score = float(cs)
    return float(score) if isinstance(score, (int, float)) else None


def _scan_monitoring(monitoring: dict, contracts: dict[str, _Acc]) -> None:
    """p10 monitoring → contracts under a live post-deployment watch."""
    cont = monitoring.get("continuousAudit")
    watched = _as_list(cont.get("watchedContracts")) if isinstance(cont, dict) else []
    for raw in watched:
        key = _contract_key(raw)
        if not key:
            continue
        acc = contracts.setdefault(key, _Acc(key))
        acc.monitored = True


def _invariant_summary(
    invariant_manifest: dict | None,
    monitoring: dict,
) -> CoverageInvariantSummary:
    """Fold the #1308 machine-checked/descriptive split + p10 monitored count."""
    summ = CoverageInvariantSummary()
    m = invariant_manifest or {}
    checked = _as_list(m.get("machineChecked"))
    descriptive = _as_list(m.get("descriptiveOnly"))
    checked_count = m.get("machineCheckedCount")
    descriptive_count = m.get("descriptiveOnlyCount")
    summ.total = _as_int(m.get("total")) or (len(checked) + len(descriptive))
    summ.machineCheckedCount = (
        int(checked_count) if isinstance(checked_count, int) else len(checked)
    )
    summ.descriptiveOnlyCount = (
        int(descriptive_count) if isinstance(descriptive_count, int)
        else len(descriptive)
    )
    ic = monitoring.get("invariantCoverage")
    if isinstance(ic, dict):
        summ.monitored = _as_int(ic.get("monitored"))
        # When no machine-checked manifest was supplied, fall back to the p10
        # invariant→monitor matrix total so the count is not silently zero.
        if summ.total == 0:
            summ.total = _as_int(ic.get("total"))
    return summ


def _zero_coverage_functions(coverage_analysis: dict, review_workspace: dict) -> list[str]:
    """Union of the zero-coverage function lists the pipeline already emits."""
    seen: dict[str, None] = {}
    for fn in _as_list(coverage_analysis.get("zeroCoverageFunctions")):
        s = str(fn or "").strip()
        if s:
            seen.setdefault(s, None)
    gaps = review_workspace.get("coverageGaps")
    if isinstance(gaps, dict):
        for fn in _as_list(gaps.get("zeroCoverageFunctions")):
            s = str(fn or "").strip()
            if s:
                seen.setdefault(s, None)
    return list(seen)


def _priority(missing: list[str], critical: bool) -> str:
    """Gap priority for a not-fully-covered contract.

    A contract flagged critical (a high/critical static finding, or on the
    zero-coverage list) that is missing dynamic exercise (fuzz/invariant) is a
    ``high`` gap. Otherwise scale by how many tiers are missing.
    """
    if not missing:
        return ""
    if critical and (
        "fuzzed" in missing or "invariantTested" in missing
    ):
        return "high"
    if len(missing) >= 4:
        return "high"
    if len(missing) >= 2:
        return "medium"
    return "low"


def build_coverage_dashboard(
    *,
    static_analysis: dict | None = None,
    coverage_analysis: dict | None = None,
    review_workspace: dict | None = None,
    test_results: dict | None = None,
    mutation_results: dict | None = None,
    monitoring: dict | None = None,
    invariant_manifest: dict | None = None,
) -> CoverageDashboard:
    """Merge the siloed coverage signals into one per-contract matrix (#1296)."""
    static_analysis = static_analysis or {}
    coverage_analysis = coverage_analysis or {}
    review_workspace = review_workspace or {}
    test_results = test_results or {}
    mutation_results = mutation_results or {}
    monitoring = monitoring or {}

    contracts: dict[str, _Acc] = {}

    # Seed the contract universe from the coverage-analysis signals too, so a
    # contract that is *only* known as zero-coverage still gets a matrix row.
    for raw in _as_list(coverage_analysis.get("zeroCoverage")):
        key = _contract_key(raw)
        if key:
            contracts.setdefault(key, _Acc(key))
    for entry in _as_list(coverage_analysis.get("lowBranchCoverage")):
        if isinstance(entry, dict):
            key = _contract_key(entry.get("contract"))
            if key:
                contracts.setdefault(key, _Acc(key))

    detectors_run = _scan_static(static_analysis, contracts)
    _scan_review(review_workspace, contracts)
    _scan_tests(test_results, contracts)
    mutation_score = _scan_mutation(mutation_results, coverage_analysis, contracts)
    _scan_monitoring(monitoring, contracts)
    # Last: the fork-diff lane only tags contracts the matrix already knows, so
    # it has to see the full universe every other scan contributed. (#2485)
    _scan_diff_targets(review_workspace, contracts)

    # Contracts flagged critical: any high/critical static finding, or on the
    # coverage-analysis zero-coverage list.
    critical: set[str] = set()
    for run in _as_list(static_analysis.get("runs")):
        if not isinstance(run, dict):
            continue
        for f in _as_list(run.get("findings")):
            if not isinstance(f, dict):
                continue
            sev = str(f.get("severity") or "").strip().lower()
            if sev in ("critical", "high"):
                k = _contract_key(f.get("file"))
                if k:
                    critical.add(k)
    for raw in _as_list(coverage_analysis.get("zeroCoverage")):
        k = _contract_key(raw)
        if k:
            critical.add(k)

    totals = CoverageTierTotals()
    rows: list[ContractCoverage] = []
    fully: list[str] = []
    uncovered: list[str] = []
    gaps: list[CoverageGap] = []

    for name in sorted(contracts):
        acc = contracts[name]
        flags = {t: bool(getattr(acc, t)) for t in COVERAGE_TIERS}
        covered = sorted(t for t in COVERAGE_TIERS if flags[t])
        missing = [t for t in COVERAGE_TIERS if not flags[t]]
        prio = _priority(missing, name in critical)

        row = ContractCoverage(
            contract=name,
            staticAnalyzed=acc.staticAnalyzed,
            detectors=sorted(acc.detectors),
            manuallyReviewed=acc.manuallyReviewed,
            reviewLanes=sorted(acc.reviewLanes),
            fuzzed=acc.fuzzed,
            invariantTested=acc.invariantTested,
            mutationTested=acc.mutationTested,
            monitored=acc.monitored,
            tiersCovered=len(covered),
            missingTiers=missing,
            priority=prio,
        )
        rows.append(row)

        for t in COVERAGE_TIERS:
            if flags[t]:
                setattr(totals, t, getattr(totals, t) + 1)

        if not covered:
            uncovered.append(name)
        if not missing:
            fully.append(name)
        else:
            note = ""
            if name in critical:
                note = "critical contract with incomplete analysis coverage"
            gaps.append(CoverageGap(
                contract=name,
                missingTiers=missing,
                priority=prio,
                note=note,
            ))

    # Order gaps by severity (high → low), then most tiers missing, then name.
    _prio_rank = {"high": 0, "medium": 1, "low": 2, "": 3}
    gaps.sort(key=lambda g: (
        _prio_rank.get(g.priority, 3), -len(g.missingTiers), g.contract,
    ))

    dashboard = CoverageDashboard(
        contracts=rows,
        totalContracts=len(rows),
        tiers=list(COVERAGE_TIERS),
        tierTotals=totals,
        detectorsRun=detectors_run,
        mutationScore=mutation_score,
        invariants=_invariant_summary(invariant_manifest, monitoring),
        fullyCovered=fully,
        uncovered=uncovered,
        gaps=gaps,
        zeroCoverageFunctions=_zero_coverage_functions(
            coverage_analysis, review_workspace,
        ),
        notes="",
    )

    _log(
        f"coverage dashboard: {len(rows)} contracts, "
        f"{len(fully)} fully covered, {len(uncovered)} uncovered, "
        f"{len(gaps)} with gaps",
    )
    return dashboard
