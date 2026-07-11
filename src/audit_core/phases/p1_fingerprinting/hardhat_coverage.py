"""
Phase 1.5.2 — Hardhat Coverage

Runs ``npx hardhat coverage`` to measure line, branch, function, and
statement coverage for Hardhat-based projects.  Cross-references results
with attack-surface and actor data (reusing the same classification and
cross-referencing logic as 1.5.1).

→ updates attack-surface.json  testCoverage section
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from audit_core.models import CoverageAnalysis
from audit_core.phases.p1_fingerprinting.forge_coverage import (
    check_adversarial_tests,
    classify_low_branch,
    classify_zero_coverage,
    find_untested_critical_paths,
    find_untested_privileged_functions,
)
from audit_core.runner import log, run, save_raw, which

PHASE = "1.5.2"


def _log(msg: str) -> None:
    log(PHASE, msg)


# ── hardhat coverage parsing ───────────────────────────────────────────────

# ``npx hardhat coverage`` terminal output (Istanbul table):
#
# -------------|---------|----------|---------|---------|-------------------
# File         | % Stmts | % Branch | % Funcs | % Lines | Uncovered Line #s
# -------------|---------|----------|---------|---------|-------------------
# contracts/   |         |          |         |         |
#  Vault.sol   |   85.71 |    41.67 |     100 |   83.33 | 45,67
#  Token.sol   |     100 |      100 |     100 |     100 |
# -------------|---------|----------|---------|---------|-------------------
# All files    |   92.31 |    66.67 |     100 |   91.67 |
# -------------|---------|----------|---------|---------|-------------------

_HH_TABLE_LINE = re.compile(
    r"^\s*(\S+\.sol)\s*\|\s*([\d.]+)\s*\|\s*([\d.]+)\s*\|\s*([\d.]+)\s*\|\s*([\d.]+)\s*\|",
    re.MULTILINE,
)

# Columns: file | stmts% | branch% | funcs% | lines%

_HH_DIR_PREFIX = re.compile(
    r"^\s*(\S+/)\s*\|\s*\|\s*\|\s*\|\s*\|",
    re.MULTILINE,
)


def parse_hardhat_coverage(output: str) -> list[dict]:
    """Parse ``npx hardhat coverage`` Istanbul table into per-file records.

    Each record: ``{"file": ..., "line": ..., "statement": ...,
    "branch": ..., "function": ...}``.
    """
    # Detect directory prefix lines to reconstruct full paths
    # e.g. " contracts/" on a line by itself means subsequent files are under contracts/
    dir_positions: list[tuple[int, str]] = []
    for m in _HH_DIR_PREFIX.finditer(output):
        dir_positions.append((m.start(), m.group(1).strip()))

    records: list[dict] = []
    for m in _HH_TABLE_LINE.finditer(output):
        filename = m.group(1).strip()
        stmts = float(m.group(2))
        branch = float(m.group(3))
        funcs = float(m.group(4))
        lines = float(m.group(5))

        # Find the closest preceding directory prefix
        prefix = ""
        for pos, dir_name in reversed(dir_positions):
            if pos < m.start():
                prefix = dir_name
                break

        full_path = prefix + filename if prefix else filename

        records.append({
            "file": full_path,
            "line": lines,
            "statement": stmts,
            "branch": branch,
            "function": funcs,
        })

    return records


# ── JSON coverage report parsing ──────────────────────────────────────────

def parse_hardhat_coverage_json(coverage_path: Path) -> list[dict]:
    """Parse ``coverage/coverage-final.json`` as fallback.

    The JSON format has per-file entries with statement/branch/function maps.
    """
    try:
        data = json.loads(coverage_path.read_text(errors="replace"))
    except (json.JSONDecodeError, OSError):
        return []

    records: list[dict] = []
    for filepath, info in data.items():
        s_map = info.get("s", {})
        b_map = info.get("b", {})
        f_map = info.get("f", {})

        s_total = len(s_map)
        s_hit = sum(1 for v in s_map.values() if v > 0) if s_total else 0
        b_total = sum(len(v) for v in b_map.values()) if b_map else 0
        b_hit = sum(1 for v in b_map.values() for c in v if c > 0) if b_total else 0
        f_total = len(f_map)
        f_hit = sum(1 for v in f_map.values() if v > 0) if f_total else 0

        s_pct = round(s_hit / s_total * 100, 2) if s_total else 0.0
        # A branchless file is N/A (sentinel -1), not 0% branch coverage, so it
        # is excluded from low-branch flagging rather than dragging the file
        # down. (#925)
        b_pct = round(b_hit / b_total * 100, 2) if b_total else -1.0
        f_pct = round(f_hit / f_total * 100, 2) if f_total else 0.0
        l_pct = s_pct  # Istanbul treats lines ≈ statements

        records.append({
            "file": filepath,
            "line": l_pct,
            "statement": s_pct,
            "branch": b_pct,
            "function": f_pct,
        })

    return records


# ── orchestrator ────────────────────────────────────────────────────────────

def run_hardhat_coverage(
    repo: Path,
    scope: dict,
    fingerprint: dict,
    attack_surface: dict,
    actors: dict,
    *,
    output_dir: Path | None = None,
    skip_tools: bool = False,
) -> CoverageAnalysis:
    """Phase 1.5.2 — run hardhat coverage and analyze results.

    Returns a populated CoverageAnalysis.
    """
    _log("starting hardhat coverage analysis")

    records: list[dict] = []

    if not skip_tools and which("npx"):
        _log("running npx hardhat coverage")
        result = run(
            ["npx", "hardhat", "coverage"],
            cwd=repo,
            timeout=900,
        )
        save_raw(output_dir, "hardhat-coverage-stdout", result.stdout)
        if result.stderr:
            save_raw(output_dir, "hardhat-coverage-stderr", result.stderr)

        if result.returncode == 0:
            # Primary: JSON coverage report
            json_path = repo / "coverage" / "coverage-final.json"
            if json_path.exists():
                records = parse_hardhat_coverage_json(json_path)
                _log(f"parsed {len(records)} records from coverage-final.json")

            # Fallback: terminal table (regex-based)
            if not records:
                records = parse_hardhat_coverage(result.stdout)
                _log(f"parsed {len(records)} contract coverage records from terminal (fallback)")

            # Save lcov.info if generated
            lcov_path = repo / "coverage" / "lcov.info"
            if lcov_path.exists():
                lcov_content = lcov_path.read_text(errors="replace")
                save_raw(output_dir, "hardhat-coverage-lcov", lcov_content)
                _log("saved lcov.info")
        else:
            _log(f"hardhat coverage failed (exit {result.returncode})")

            # Try JSON fallback even on non-zero exit
            json_path = repo / "coverage" / "coverage-final.json"
            if json_path.exists():
                records = parse_hardhat_coverage_json(json_path)
                _log(f"parsed {len(records)} records from coverage-final.json (fallback)")
    elif skip_tools:
        _log("skipping npx (--skip-tools)")
    else:
        _log("npx not found on PATH")

    # Classify (reuse forge_coverage classifiers)
    zero_cov = classify_zero_coverage(records)
    low_branch = classify_low_branch(records)
    _log(f"zero coverage: {len(zero_cov)} files")
    _log(f"low branch coverage: {len(low_branch)} files")

    # Cross-reference (reuse forge_coverage cross-ref functions)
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

    cov_result = CoverageAnalysis(
        zeroCoverage=zero_cov,
        lowBranchCoverage=low_branch,
        untestedCriticalPaths=untested_critical,
        untestedPrivilegedFunctions=untested_privileged,
        adversarialTestsExist=adversarial,
    )

    # Save raw summary
    lines = [
        "=== Phase 1.5.2 — Hardhat Coverage Analysis ===",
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
        ] or ["  (none — hardhat not available or failed)"]),
    ]
    save_raw(output_dir, "hardhat-coverage-analysis", "\n".join(lines))

    _log("done")
    return cov_result
