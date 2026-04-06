"""
Phase 1.5.1 — forge coverage

Runs ``forge coverage`` to measure line, branch, function, and statement
coverage.  Cross-references results with attack-surface and actor data to
identify untested critical paths and privileged functions.

→ updates attack-surface.json  testCoverage section
"""

from __future__ import annotations

import re
from pathlib import Path

from audit_core.models import CoverageAnalysis, CoverageBranchEntry
from audit_core.runner import log, run, save_raw, which

PHASE = "1.5.1"


def _log(msg: str) -> None:
    log(PHASE, msg)


# ── forge coverage parsing ──────────────────────────────────────────────────

# Example line from ``forge coverage --report summary``:
# | src/Vault.sol | 85.71% (6/7) | 66.67% (4/6) | 50.00% (3/6) | 100.00% (2/2) |
_COV_LINE = re.compile(
    r"\|\s*(\S+\.sol)\s*\|"
    r"\s*([\d.]+)%\s*\([^)]*\)\s*\|"
    r"\s*([\d.]+)%\s*\([^)]*\)\s*\|"
    r"\s*([\d.]+)%\s*\([^)]*\)\s*\|"
    r"\s*([\d.]+)%\s*\([^)]*\)\s*\|"
)

# Columns: file | lines% | stmts% | branch% | funcs%


def parse_forge_coverage(output: str) -> list[dict]:
    """Parse ``forge coverage --report summary`` into per-file records.

    Each record: ``{"file": ..., "line": ..., "statement": ...,
    "branch": ..., "function": ...}``.
    """
    records: list[dict] = []
    for m in _COV_LINE.finditer(output):
        records.append({
            "file": m.group(1),
            "line": float(m.group(2)),
            "statement": float(m.group(3)),
            "branch": float(m.group(4)),
            "function": float(m.group(5)),
        })
    return records


# ── coverage classification ────────────────────────────────────────────────


def classify_zero_coverage(records: list[dict]) -> list[str]:
    """Return file paths with 0% line *and* 0% function coverage."""
    return [r["file"] for r in records if r["line"] == 0.0 and r["function"] == 0.0]


def classify_low_branch(
    records: list[dict],
    threshold: float = 50.0,
) -> list[CoverageBranchEntry]:
    """Return files whose branch coverage is below *threshold*
    but not at pure zero (those go to zeroCoverage instead)."""
    entries: list[CoverageBranchEntry] = []
    for r in records:
        if r["branch"] < threshold and not (r["line"] == 0.0 and r["function"] == 0.0):
            entries.append(CoverageBranchEntry(
                contract=r["file"],
                statement=r["statement"],
                branch=r["branch"],
            ))
    return sorted(entries, key=lambda e: e.branch)


# ── cross-reference with attack surface / actors ───────────────────────────


def find_untested_critical_paths(
    zero_coverage: list[str],
    low_branch: list[CoverageBranchEntry],
    attack_surface: dict,
) -> list[str]:
    """Identify critical paths that lack testing.

    Cross-references zero-coverage and low-branch files with
    attack-surface entries (high-priority items) to flag
    untested critical areas.
    """
    critical: list[str] = []

    uncovered_set = set(zero_coverage)
    low_branch_set = {e.contract for e in low_branch}

    # From attack surface entries
    for entry in attack_surface.get("attackSurface", []):
        target = entry.get("target", "")
        priority = entry.get("priority", "")
        if priority != "high":
            continue
        if target in uncovered_set:
            critical.append(f"{target} (zero coverage, high-priority target)")
        elif target in low_branch_set:
            critical.append(f"{target} (low branch coverage, high-priority target)")

    # From lifecycle — untested lifecycle transitions
    for lc in attack_surface.get("lifecycle", []):
        state = lc.get("state", "")
        for fn_path in lc.get("entryFunctions", []):
            if fn_path in uncovered_set:
                critical.append(f"{state} lifecycle ({fn_path}, zero coverage)")

    # From async boundaries — untested async flows
    for ab in attack_surface.get("asyncBoundaries", []):
        pattern = ab.get("pattern", "")
        for bf in ab.get("files", []):
            if bf in uncovered_set:
                critical.append(f"{pattern} async flow ({bf}, zero coverage)")

    return _unique(critical)


def find_untested_privileged_functions(
    zero_coverage: list[str],
    low_branch: list[CoverageBranchEntry],
    actors: dict,
) -> list[str]:
    """From actors data, find privileged functions with no coverage.

    Actors have ``powers`` lists like ``["setFee", "pause/unpause", "upgrade"]``.
    If the function name appears in a zero-coverage file, flag it.
    """
    untested: list[str] = []
    uncovered_set = set(zero_coverage)
    low_branch_files = {e.contract for e in low_branch}

    for actor in actors.get("actors", []):
        for power in actor.get("powers", []):
            # Power names are function names like "setFee", "pause/unpause"
            untested.append(power)

    if not untested:
        return []

    # If we have zero-coverage files, *any* privileged function is at risk
    # Filter to only those whose files are in zero/low coverage
    # Since we can't precisely map power→file without deeper analysis,
    # flag all powers when zero-coverage files exist
    if uncovered_set or low_branch_files:
        return _unique(untested)

    return []


def check_adversarial_tests(fingerprint: dict) -> bool:
    """Check whether adversarial tests exist from test scan data."""
    test_scan = fingerprint.get("testScan", {})
    if test_scan.get("adversarialTestsExist"):
        return True
    if test_scan.get("invariantTestCount", 0) > 0:
        return True
    if test_scan.get("revertTestCount", 0) > 0:
        return True
    return False


def _unique(items: list[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for x in items:
        if x not in seen:
            seen.add(x)
            out.append(x)
    return out


# ── orchestrator ────────────────────────────────────────────────────────────


def run_forge_coverage(
    repo: Path,
    scope: dict,
    fingerprint: dict,
    attack_surface: dict,
    actors: dict,
    *,
    output_dir: Path | None = None,
    skip_tools: bool = False,
) -> CoverageAnalysis:
    """Phase 1.5.1 — run forge coverage and analyze results.

    Returns a populated CoverageAnalysis.
    """
    _log("starting forge coverage analysis")

    records: list[dict] = []

    if not skip_tools and which("forge"):
        _log("running forge coverage --report summary")
        result = run(
            ["forge", "coverage", "--report", "summary"],
            cwd=repo,
            timeout=600,
        )
        save_raw(output_dir, "forge-coverage-summary", result.stdout)
        if result.stderr:
            save_raw(output_dir, "forge-coverage-summary-stderr", result.stderr)

        if result.returncode == 0:
            records = parse_forge_coverage(result.stdout)
            _log(f"parsed {len(records)} contract coverage records")
        else:
            _log(f"forge coverage failed (exit {result.returncode})")

        # Also run LCOV report for detailed data (if summary succeeded)
        if result.returncode == 0:
            _log("running forge coverage --report lcov")
            lcov_result = run(
                ["forge", "coverage", "--report", "lcov"],
                cwd=repo,
                timeout=600,
            )
            if lcov_result.returncode == 0 and (repo / "lcov.info").exists():
                lcov_content = (repo / "lcov.info").read_text(errors="replace")
                save_raw(output_dir, "forge-coverage-lcov", lcov_content)
                _log("saved lcov.info")
            else:
                _log("lcov report not generated")
    elif skip_tools:
        _log("skipping forge (--skip-tools)")
    else:
        _log("forge not found on PATH")

    # Classify coverage
    zero_cov = classify_zero_coverage(records)
    low_branch = classify_low_branch(records)
    _log(f"zero coverage: {len(zero_cov)} files")
    _log(f"low branch coverage: {len(low_branch)} files")

    # Cross-reference
    untested_critical = find_untested_critical_paths(
        zero_cov, low_branch, attack_surface,
    )
    _log(f"untested critical paths: {len(untested_critical)}")

    untested_privileged = find_untested_privileged_functions(
        zero_cov, low_branch, actors,
    )
    _log(f"untested privileged functions: {len(untested_privileged)}")

    adversarial = check_adversarial_tests(fingerprint)
    _log(f"adversarial tests exist: {adversarial}")

    result = CoverageAnalysis(
        zeroCoverage=zero_cov,
        lowBranchCoverage=low_branch,
        untestedCriticalPaths=untested_critical,
        untestedPrivilegedFunctions=untested_privileged,
        adversarialTestsExist=adversarial,
    )

    # Save raw summary
    lines = [
        "=== Phase 1.5.1 — Forge Coverage Analysis ===",
        "",
        f"Contracts scanned: {len(records)}",
        f"Zero coverage: {len(zero_cov)}",
        f"Low branch coverage (<50%): {len(low_branch)}",
        f"Untested critical paths: {len(untested_critical)}",
        f"Untested privileged functions: {len(untested_privileged)}",
        f"Adversarial tests exist: {adversarial}",
        "",
        "--- Zero Coverage ---",
        *([f"  {f}" for f in zero_cov] or ["  (none)"]),
        "",
        "--- Low Branch Coverage ---",
        *([
            f"  {e.contract}: statement={e.statement}%, branch={e.branch}%"
            for e in low_branch
        ] or ["  (none)"]),
        "",
        "--- Untested Critical Paths ---",
        *([f"  {p}" for p in untested_critical] or ["  (none)"]),
        "",
        "--- Untested Privileged Functions ---",
        *([f"  {f}" for f in untested_privileged] or ["  (none)"]),
        "",
        "--- Per-File Coverage ---",
        *([
            f"  {r['file']}: line={r['line']}% stmt={r['statement']}% "
            f"branch={r['branch']}% func={r['function']}%"
            for r in records
        ] or ["  (none — forge not available or failed)"]),
    ]
    save_raw(output_dir, "forge-coverage-analysis", "\n".join(lines))

    _log("done")
    return result
