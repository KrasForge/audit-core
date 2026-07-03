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

from audit_core.models import CoverageAnalysis, CoverageBranchEntry, SuiteCoverage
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


# ── LCOV-based coverage parsing ─────────────────────────────────────────────

_LCOV_SF = re.compile(r"^SF:(.+)$", re.MULTILINE)


def _extract_lcov_int(block: str, pattern: str) -> int:
    """Extract an integer from an LCOV summary record (e.g. LF:42)."""
    m = re.search(pattern, block, re.MULTILINE)
    return int(m.group(1)) if m else 0


def parse_lcov_to_records(raw: str) -> list[dict]:
    """Parse LCOV tracefile into per-file coverage records.

    Returns list of ``{"file", "line", "statement", "branch", "function"}``
    with percentage values, matching the format of ``parse_forge_coverage``.
    """
    records: list[dict] = []
    blocks = raw.split("end_of_record")

    for block in blocks:
        sf_match = _LCOV_SF.search(block)
        if not sf_match:
            continue
        source_file = sf_match.group(1).strip()

        # Line coverage from LF (found) / LH (hit)
        lf = _extract_lcov_int(block, r"^LF:(\d+)$")
        lh = _extract_lcov_int(block, r"^LH:(\d+)$")

        # Function coverage from FNF / FNH
        fnf = _extract_lcov_int(block, r"^FNF:(\d+)$")
        fnh = _extract_lcov_int(block, r"^FNH:(\d+)$")

        # Branch coverage from BRF / BRH
        brf = _extract_lcov_int(block, r"^BRF:(\d+)$")
        brh = _extract_lcov_int(block, r"^BRH:(\d+)$")

        line_pct = round(lh / lf * 100, 2) if lf else 0.0
        func_pct = round(fnh / fnf * 100, 2) if fnf else 0.0
        branch_pct = round(brh / brf * 100, 2) if brf else 0.0
        # Statement ≈ line for LCOV (no separate statement counter)
        stmt_pct = line_pct

        records.append({
            "file": source_file,
            "line": line_pct,
            "statement": stmt_pct,
            "branch": branch_pct,
            "function": func_pct,
        })

    return records


def records_to_test_coverage(
    records: list[dict],
) -> tuple[SuiteCoverage, list[str], list[str]]:
    """Convert per-file coverage records to a SuiteCoverage dataclass.

    Returns ``(SuiteCoverage, zeroCoverage, lowBranchCoverage)`` matching
    the shape expected by ``test_scan.py``.
    """
    cov = SuiteCoverage()
    zero_cov: list[str] = []
    low_branch: list[str] = []

    if not records:
        return cov, zero_cov, low_branch

    lines_pcts: list[float] = []
    stmts_pcts: list[float] = []
    branch_pcts: list[float] = []
    func_pcts: list[float] = []

    for r in records:
        l_pct = r["line"]
        s_pct = r["statement"]
        b_pct = r["branch"]
        f_pct = r["function"]

        lines_pcts.append(l_pct)
        stmts_pcts.append(s_pct)
        branch_pcts.append(b_pct)
        func_pcts.append(f_pct)

        if l_pct == 0.0 and f_pct == 0.0:
            zero_cov.append(r["file"])
        if b_pct < 50.0:
            low_branch.append(r["file"])

    cov.linePercent = round(sum(lines_pcts) / len(lines_pcts), 2)
    cov.statementPercent = round(sum(stmts_pcts) / len(stmts_pcts), 2)
    cov.branchPercent = round(sum(branch_pcts) / len(branch_pcts), 2)
    cov.functionPercent = round(sum(func_pcts) / len(func_pcts), 2)
    cov.zeroCoverage = zero_cov
    cov.lowBranchCoverage = low_branch

    return cov, zero_cov, low_branch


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
        # Primary: LCOV structured output
        _log("running forge coverage --report lcov")
        lcov_result = run(
            ["forge", "coverage", "--report", "lcov"],
            cwd=repo,
            timeout=600,
        )
        lcov_path = repo / "lcov.info"
        if lcov_result.returncode == 0 and lcov_path.exists():
            lcov_content = lcov_path.read_text(errors="replace")
            save_raw(output_dir, "forge-coverage-lcov", lcov_content)
            records = parse_lcov_to_records(lcov_content)
            _log(f"parsed {len(records)} contract coverage records from lcov")

        # Fallback: summary table (regex-based)
        if not records:
            _log("running forge coverage --report summary (fallback)")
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
                _log(f"parsed {len(records)} records from summary (fallback)")
            else:
                _log(f"forge coverage failed (exit {result.returncode})")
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

    analysis = CoverageAnalysis(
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
    return analysis
