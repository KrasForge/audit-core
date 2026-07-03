"""
Phase 3.3 -- Coverage Analysis

Runs coverage tools (``forge coverage`` / ``npx hardhat coverage``),
interprets results as blind-spot detection, and prioritises
zero-coverage and low-branch-coverage contracts for the manual review
queue.

→ writes ``coverage-analysis.json``
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from audit_core.phases.p1_fingerprinting.forge_coverage import (
    parse_lcov_to_records,
)
from audit_core.runner import log, run, save_raw, which

PHASE = "3.3"


def _log(msg: str) -> None:
    log(PHASE, msg)


# ── forge coverage parsing ──────────────────────────────────────────────────

_COV_LINE = re.compile(
    r"\|\s*(\S+\.sol)\s*\|"
    r"\s*([\d.]+)%\s*\([^)]*\)\s*\|"
    r"\s*([\d.]+)%\s*\([^)]*\)\s*\|"
    r"\s*([\d.]+)%\s*\([^)]*\)\s*\|"
    r"\s*([\d.]+)%\s*\([^)]*\)\s*\|"
)


def parse_forge_coverage(output: str) -> list[dict]:
    """Parse ``forge coverage --report summary`` output.

    Returns list of ``{"file", "line", "statement", "branch", "function"}``
    records.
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


# ── hardhat coverage parsing ────────────────────────────────────────────────

_HH_LINE = re.compile(
    r"^\s*(\S+\.sol)\s+\|\s*([\d.]+)\s*\|\s*([\d.]+)\s*\|\s*([\d.]+)\s*\|\s*([\d.]+)",
    re.MULTILINE,
)


def parse_hardhat_coverage(output: str) -> list[dict]:
    """Parse ``npx hardhat coverage`` Istanbul table output.

    Returns list of ``{"file", "statement", "branch", "function", "line"}``
    records.
    """
    records: list[dict] = []
    for m in _HH_LINE.finditer(output):
        records.append({
            "file": m.group(1),
            "statement": float(m.group(2)),
            "branch": float(m.group(3)),
            "function": float(m.group(4)),
            "line": float(m.group(5)),
        })
    return records


# ── classification ──────────────────────────────────────────────────────────

def classify_zero_coverage(records: list[dict]) -> list[str]:
    """Return file paths with 0% line *and* 0% function coverage."""
    return [r["file"] for r in records if r["line"] == 0.0 and r["function"] == 0.0]


def classify_low_branch(
    records: list[dict],
    threshold: float = 50.0,
) -> list[dict]:
    """Return files with branch coverage below *threshold* (non-zero).

    Returns list of ``{"contract", "statement", "branch"}`` dicts.
    """
    entries: list[dict] = []
    for r in records:
        if r["branch"] < threshold and not (r["line"] == 0.0 and r["function"] == 0.0):
            entries.append({
                "contract": r["file"],
                "statement": r["statement"],
                "branch": r["branch"],
            })
    return sorted(entries, key=lambda e: e["branch"])


# ── prioritisation ──────────────────────────────────────────────────────────

SENSITIVE_PATTERNS = (
    "vault", "pool", "staking", "reward", "yield",
    "bridge", "settlement", "mint", "redeem", "withdraw",
    "deposit", "swap", "liquidat", "oracle", "fee",
    "treasury", "escrow",
)


def prioritise_review_targets(
    zero_coverage: list[str],
    low_branch: list[dict],
    attack_surface: dict,
    happy_path: list[dict] | None = None,
) -> list[dict]:
    """Build prioritised review targets from coverage blind spots.

    Each target: ``{"file", "reason", "priority"}`` where priority
    is ``"critical"`` or ``"high"``.
    """
    targets: list[dict] = []
    seen: set[str] = set()

    # High-priority attack-surface entries with zero coverage
    high_targets = set()
    for entry in attack_surface.get("attackSurface", []):
        if entry.get("priority") == "high":
            high_targets.add(entry.get("target", ""))

    for f in zero_coverage:
        if f in seen:
            continue
        seen.add(f)
        if f in high_targets:
            targets.append({
                "file": f,
                "reason": "zero coverage + high-priority attack surface target",
                "priority": "critical",
            })
        elif _matches_sensitive_pattern(f):
            targets.append({
                "file": f,
                "reason": "zero coverage + sensitive pattern in filename",
                "priority": "critical",
            })
        else:
            targets.append({
                "file": f,
                "reason": "zero coverage",
                "priority": "high",
            })

    for entry in low_branch:
        contract = entry["contract"]
        if contract in seen:
            continue
        seen.add(contract)
        branch = entry["branch"]
        if contract in high_targets:
            targets.append({
                "file": contract,
                "reason": f"low branch coverage ({branch}%) + high-priority target",
                "priority": "critical",
            })
        elif _matches_sensitive_pattern(contract):
            targets.append({
                "file": contract,
                "reason": f"low branch coverage ({branch}%) + sensitive pattern",
                "priority": "high",
            })
        else:
            targets.append({
                "file": contract,
                "reason": f"low branch coverage ({branch}%)",
                "priority": "high",
            })

    for entry in (happy_path or []):
        fname = entry["file"]
        if fname in seen:
            continue
        seen.add(fname)
        branch = entry["branch"]
        if fname in high_targets:
            targets.append({
                "file": fname,
                "reason": f"happy-path-only (branch {branch}%) + high-priority target",
                "priority": "critical",
            })
        elif _matches_sensitive_pattern(fname):
            targets.append({
                "file": fname,
                "reason": f"happy-path-only (branch {branch}%) + sensitive pattern",
                "priority": "high",
            })
        else:
            targets.append({
                "file": fname,
                "reason": f"happy-path-only (branch {branch}%)",
                "priority": "high",
            })

    return targets


def _matches_sensitive_pattern(filename: str) -> bool:
    """Check if a filename matches any sensitive pattern."""
    lower = filename.lower()
    return any(p in lower for p in SENSITIVE_PATTERNS)


def identify_happy_path_only(
    records: list[dict],
    statement_threshold: float = 80.0,
    branch_threshold: float = 40.0,
) -> list[dict]:
    """Find contracts with high statement coverage but low branch coverage.

    These are "happy-path-only" tested -- statement > *statement_threshold*
    but branch < *branch_threshold*.
    Returns ``{"file", "statement", "branch"}`` dicts.
    """
    results: list[dict] = []
    for r in records:
        if r["statement"] > statement_threshold and r["branch"] < branch_threshold:
            results.append({
                "file": r["file"],
                "statement": r["statement"],
                "branch": r["branch"],
            })
    return results


# ── LCOV detailed parsing ──────────────────────────────────────────────────

_LCOV_SF = re.compile(r"^SF:(.+)$", re.MULTILINE)
_LCOV_FN = re.compile(r"^FN:(\d+),(.+)$", re.MULTILINE)
_LCOV_FNDA = re.compile(r"^FNDA:(\d+),(.+)$", re.MULTILINE)


def parse_lcov(raw: str) -> list[dict]:
    """Parse LCOV tracefile into per-function hit counts.

    Returns list of ``{"file", "function", "line", "hits"}`` records.
    """
    records: list[dict] = []
    blocks = raw.split("end_of_record")

    for block in blocks:
        sf_match = _LCOV_SF.search(block)
        if not sf_match:
            continue
        source_file = sf_match.group(1).strip()

        # Build function name → line mapping
        fn_lines: dict[str, int] = {}
        for m in _LCOV_FN.finditer(block):
            fn_lines[m.group(2)] = int(m.group(1))

        # Build function name → hit count mapping
        for m in _LCOV_FNDA.finditer(block):
            hits = int(m.group(1))
            fn_name = m.group(2)
            records.append({
                "file": source_file,
                "function": fn_name,
                "line": fn_lines.get(fn_name, 0),
                "hits": hits,
            })

    return records


def classify_zero_coverage_functions(lcov_records: list[dict]) -> list[dict]:
    """Return functions with zero hits from LCOV data.

    Returns list of ``{"file", "function", "line"}`` dicts.
    """
    return [
        {"file": r["file"], "function": r["function"], "line": r["line"]}
        for r in lcov_records if r["hits"] == 0
    ]


# ── Gambit mutation testing ────────────────────────────────────────────────


def _parse_gambit_json(raw: str) -> list[dict]:
    """Parse Gambit JSON output into mutant records.

    Returns list of ``{"file", "line", "type", "killed"}`` dicts.
    """
    records: list[dict] = []
    try:
        data = json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        return records

    mutants = data if isinstance(data, list) else data.get("mutants", [])
    for m in mutants:
        records.append({
            # Prefer the per-file path; "sourceroot" is the (shared) source
            # root directory, so grouping mutation scores by it would collapse
            # every file into one bogus entry.
            "file": m.get("file", m.get("sourceroot", "")),
            "line": m.get("line", 0),
            "type": m.get("name", m.get("type", "")),
            "killed": m.get("killed", False),
        })

    return records


def compute_mutation_score(mutants: list[dict]) -> dict:
    """Compute per-file mutation kill rates.

    Returns ``{"overallScore": float, "files": [{"file", "total", "killed", "score"}]}``.
    """
    from collections import defaultdict
    per_file: dict[str, dict] = defaultdict(lambda: {"total": 0, "killed": 0})
    for m in mutants:
        f = m["file"]
        per_file[f]["total"] += 1
        if m["killed"]:
            per_file[f]["killed"] += 1

    file_scores: list[dict] = []
    total_all = 0
    killed_all = 0
    for f, counts in sorted(per_file.items()):
        score = (counts["killed"] / counts["total"] * 100) if counts["total"] else 0.0
        file_scores.append({
            "file": f,
            "total": counts["total"],
            "killed": counts["killed"],
            "score": round(score, 2),
        })
        total_all += counts["total"]
        killed_all += counts["killed"]

    overall = (killed_all / total_all * 100) if total_all else 0.0
    return {"overallScore": round(overall, 2), "files": file_scores}


def run_gambit(
    repo: Path,
    sol_files: list[str],
    *,
    output_dir: Path | None = None,
    max_targets: int = 10,
    timeout_per_target: int = 300,
) -> dict:
    """Run ``gambit mutate`` and compute mutation scores."""
    all_mutants: list[dict] = []
    targets = sol_files[:max_targets]
    if len(sol_files) > max_targets:
        _log(f"WARNING: gambit capped at {max_targets}/{len(sol_files)} files — {len(sol_files) - max_targets} files will NOT be mutation-tested")

    for sol in targets:
        cmd = ["gambit", "mutate", "--solc", "solc", sol, "--json"]
        _log(f"gambit mutate {sol}")
        result = run(cmd, cwd=repo, timeout=timeout_per_target)

        combined = (result.stdout or "") + "\n" + (result.stderr or "")
        safe_name = Path(sol).stem
        save_raw(output_dir, f"gambit-{safe_name}", combined)

        all_mutants.extend(_parse_gambit_json(result.stdout or ""))

    _log(f"gambit: {len(all_mutants)} mutants across {len(targets)} files")

    return compute_mutation_score(all_mutants)


# ── Forge gas snapshot ─────────────────────────────────────────────────────


def _parse_forge_snapshot(raw: str) -> list[dict]:
    """Parse ``forge snapshot`` output.

    Supports two formats:
    - JSON: ``{"test_name": gas_value, ...}``
    - Text: ``test_name() (gas: 12345)``
    """
    records: list[dict] = []

    # Try JSON first
    try:
        data = json.loads(raw)
        if isinstance(data, dict):
            for name, gas in data.items():
                if isinstance(gas, (int, float)):
                    records.append({"test": name, "gas": int(gas)})
            return records
    except (json.JSONDecodeError, TypeError):
        pass

    # Fall back to text parsing
    snap_re = re.compile(r"^(.+?)\s*\(gas:\s*(\d+)\)", re.MULTILINE)
    for m in snap_re.finditer(raw):
        records.append({"test": m.group(1).strip(), "gas": int(m.group(2))})

    return records


def identify_gas_outliers(
    snapshots: list[dict],
    percentile: float = 90.0,
) -> list[dict]:
    """Identify tests with gas costs above the given percentile.

    Returns ``{"test", "gas", "reason"}`` dicts for outliers.
    """
    if not snapshots:
        return []
    gas_values = sorted(s["gas"] for s in snapshots)
    idx = int(len(gas_values) * percentile / 100)
    threshold = gas_values[min(idx, len(gas_values) - 1)]

    outliers: list[dict] = []
    for s in snapshots:
        if s["gas"] >= threshold:
            outliers.append({
                "test": s["test"],
                "gas": s["gas"],
                "reason": f"gas cost {s['gas']} >= p{int(percentile)} threshold {threshold}",
            })

    return outliers


def run_forge_snapshot(
    repo: Path,
    *,
    output_dir: Path | None = None,
) -> dict:
    """Run ``forge snapshot`` and identify gas outliers."""
    cmd = ["forge", "snapshot"]
    _log("forge snapshot")
    result = run(cmd, cwd=repo, timeout=600)

    combined = (result.stdout or "") + "\n" + (result.stderr or "")
    save_raw(output_dir, "forge-snapshot", combined)

    snapshots = _parse_forge_snapshot(result.stdout or "")
    outliers = identify_gas_outliers(snapshots)
    _log(f"forge snapshot: {len(snapshots)} tests, {len(outliers)} gas outliers")

    return {
        "totalTests": len(snapshots),
        "outliers": outliers,
    }


# ── coverage tool runners ───────────────────────────────────────────────────

def _try_forge_coverage(
    repo: Path, output_dir: Path | None,
) -> tuple[list[dict], str]:
    """Run forge coverage (LCOV, then summary fallback). Returns (records, tool)."""
    if not which("forge"):
        return [], ""
    records: list[dict] = []

    # Primary: LCOV structured output
    _log("running forge coverage --report lcov")
    lcov_result = run(
        ["forge", "coverage", "--report", "lcov"], cwd=repo, timeout=600,
    )
    lcov_path = repo / "lcov.info"
    if lcov_result.returncode == 0 and lcov_path.exists():
        lcov_content = lcov_path.read_text(errors="replace")
        save_raw(output_dir, "forge-coverage-lcov", lcov_content)
        records = parse_lcov_to_records(lcov_content)
        if records:
            _log(f"parsed {len(records)} coverage records from lcov")
            return records, "forge"

    # Fallback: summary table (regex-based)
    _log("running forge coverage --report summary (fallback)")
    result = run(
        ["forge", "coverage", "--report", "summary"], cwd=repo, timeout=600,
    )
    save_raw(output_dir, "forge-coverage-summary", result.stdout)
    if result.stderr:
        save_raw(output_dir, "forge-coverage-stderr", result.stderr)
    if result.returncode == 0:
        records = parse_forge_coverage(result.stdout)
        if records:
            _log(f"parsed {len(records)} records from summary (fallback)")
            return records, "forge"
    else:
        _log(f"forge coverage failed (exit {result.returncode})")
    return [], ""


def _try_hardhat_coverage(
    repo: Path, output_dir: Path | None,
) -> tuple[list[dict], str]:
    """Run hardhat coverage (JSON, then terminal fallback). Returns (records, tool)."""
    if not which("npx"):
        return [], ""
    _log("running npx hardhat coverage")
    result = run(["npx", "hardhat", "coverage"], cwd=repo, timeout=900)
    combined = (result.stdout or "") + "\n" + (result.stderr or "")
    save_raw(output_dir, "hardhat-coverage", combined)

    records: list[dict] = []
    # Primary: JSON coverage report
    json_path = repo / "coverage" / "coverage-final.json"
    if result.returncode == 0 and json_path.exists():
        try:
            cov_data = json.loads(json_path.read_text(errors="replace"))
            for filepath, info in cov_data.items():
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
                b_pct = round(b_hit / b_total * 100, 2) if b_total else 0.0
                f_pct = round(f_hit / f_total * 100, 2) if f_total else 0.0
                records.append({
                    "file": filepath,
                    "line": s_pct,
                    "statement": s_pct,
                    "branch": b_pct,
                    "function": f_pct,
                })
            if records:
                _log(f"parsed {len(records)} coverage records from JSON")
                return records, "hardhat"
        except (json.JSONDecodeError, OSError):
            pass

    # Fallback: terminal table (regex-based)
    if result.returncode == 0:
        records = parse_hardhat_coverage(result.stdout)
        if records:
            _log(f"parsed {len(records)} coverage records from terminal (fallback)")
            return records, "hardhat"
    else:
        _log(f"hardhat coverage failed (exit {result.returncode})")
    return [], ""


def _collect_coverage(
    repo: Path, fingerprint: dict, output_dir: Path | None,
) -> tuple[list[dict], str]:
    """Run the coverage tool matching the detected framework first.

    Falls back to the other tool. Trying the right tool first avoids wasting
    a full (failing) forge run on a hardhat project before falling back.
    """
    from audit_core.phases.p1_fingerprinting.environment_setup import (
        detect_framework,
    )

    framework = (fingerprint.get("framework") or "").lower()
    if not framework:
        framework = detect_framework(repo, "")

    if framework == "hardhat":
        _log("detected hardhat — trying hardhat coverage first")
        attempts = (_try_hardhat_coverage, _try_forge_coverage)
    else:
        # foundry / mixed / unknown → forge first (faster, and the default)
        if framework in ("foundry", "mixed"):
            _log(f"detected {framework} — trying forge coverage first")
        attempts = (_try_forge_coverage, _try_hardhat_coverage)

    for attempt in attempts:
        records, tool_used = attempt(repo, output_dir)
        if records:
            return records, tool_used
    _log("no coverage data obtained from any tool")
    return [], ""


# ── orchestrator ────────────────────────────────────────────────────────────

def run_coverage_analysis(
    repo: Path,
    fingerprint: dict,
    attack_surface: dict,
    *,
    output_dir: Path | None = None,
    skip_tools: bool = False,
) -> dict:
    """Phase 3.3 -- run coverage tools and analyse results.

    Returns a dict suitable for writing as ``coverage-analysis.json``.
    """
    _log("starting coverage analysis")

    records: list[dict] = []
    tool_used = ""

    if not skip_tools:
        records, tool_used = _collect_coverage(repo, fingerprint, output_dir)
    else:
        _log("skipping tools (--skip-tools)")

    # Classify
    zero_cov = classify_zero_coverage(records)
    low_branch = classify_low_branch(records)
    happy_path = identify_happy_path_only(records)
    _log(f"zero coverage: {len(zero_cov)} files")
    _log(f"low branch: {len(low_branch)} files")
    _log(f"happy-path-only: {len(happy_path)} files")

    # ── LCOV detailed function-level analysis ───────────────────────────
    zero_cov_functions: list[dict] = []
    lcov_path = repo / "lcov.info"
    if lcov_path.exists():
        _log("parsing lcov.info for function-level coverage")
        lcov_content = lcov_path.read_text(errors="replace")
        lcov_records = parse_lcov(lcov_content)
        zero_cov_functions = classify_zero_coverage_functions(lcov_records)
        _log(f"lcov: {len(zero_cov_functions)} zero-coverage functions")

    # ── Gambit mutation testing ─────────────────────────────────────────
    mutation_score: dict = {}
    if not skip_tools and which("gambit"):
        # Collect sol files for gambit
        gambit_files: list[str] = []
        for p in repo.rglob("*.sol"):
            rel = str(p.relative_to(repo))
            if not any(seg in rel for seg in ("test/", "lib/", "node_modules/", "script/")):
                gambit_files.append(rel)
        if gambit_files:
            mutation_score = run_gambit(repo, sorted(gambit_files), output_dir=output_dir)
    elif not skip_tools:
        _log("gambit not found -- skipping mutation testing")

    # ── Forge gas snapshot ──────────────────────────────────────────────
    gas_snapshot: dict = {}
    if not skip_tools and which("forge"):
        gas_snapshot = run_forge_snapshot(repo, output_dir=output_dir)
    elif not skip_tools:
        _log("forge not found -- skipping gas snapshot")

    # Prioritise
    review_targets = prioritise_review_targets(zero_cov, low_branch, attack_surface, happy_path)
    _log(f"review targets: {len(review_targets)}")

    # Build result
    output: dict = {
        "tool": tool_used,
        "contractsScanned": len(records),
        "zeroCoverage": zero_cov,
        "lowBranchCoverage": low_branch,
        "happyPathOnly": happy_path,
        "reviewTargets": review_targets,
        "zeroCoverageFunctions": zero_cov_functions,
        "mutationScore": mutation_score,
        "gasSnapshot": gas_snapshot,
        "summary": {
            "zeroCoverageCount": len(zero_cov),
            "lowBranchCount": len(low_branch),
            "happyPathOnlyCount": len(happy_path),
            "criticalTargets": len([t for t in review_targets if t["priority"] == "critical"]),
            "highTargets": len([t for t in review_targets if t["priority"] == "high"]),
            "zeroCoverageFunctionCount": len(zero_cov_functions),
            "mutationScore": mutation_score.get("overallScore", None),
            "gasOutlierCount": len(gas_snapshot.get("outliers", [])),
        },
        "notes": _build_notes(records, zero_cov, low_branch, happy_path),
    }

    # Save summary
    summary_lines = [
        "=== Phase 3.3 -- Coverage Analysis ===",
        "",
        f"Tool: {tool_used or '(none)'}",
        f"Contracts scanned: {len(records)}",
        f"Zero coverage: {len(zero_cov)}",
        f"Low branch coverage (<50%): {len(low_branch)}",
        f"Happy-path-only: {len(happy_path)}",
        f"Review targets: {len(review_targets)}",
        "",
        "--- Zero Coverage ---",
        *([f"  {f}" for f in zero_cov] or ["  (none)"]),
        "",
        "--- Low Branch Coverage ---",
        *([f"  {e['contract']}: stmt={e['statement']}% branch={e['branch']}%"
           for e in low_branch] or ["  (none)"]),
        "",
        "--- Happy-Path-Only ---",
        *([f"  {e['file']}: stmt={e['statement']}% branch={e['branch']}%"
           for e in happy_path] or ["  (none)"]),
        "",
        "--- Review Targets ---",
        *([f"  [{t['priority']}] {t['file']}: {t['reason']}"
           for t in review_targets] or ["  (none)"]),
        "",
    ]
    save_raw(output_dir, "phase-3.3-summary", "\n".join(summary_lines))

    return output


def _build_notes(
    records: list[dict],
    zero_cov: list[str],
    low_branch: list[dict],
    happy_path: list[dict],
) -> str:
    """Build a human-readable notes string."""
    if not records:
        return "No coverage data available"
    parts: list[str] = []
    if zero_cov:
        parts.append(f"{len(zero_cov)} contracts with zero coverage")
    if low_branch:
        parts.append(f"{len(low_branch)} contracts with low branch coverage")
    if happy_path:
        parts.append(f"{len(happy_path)} contracts with happy-path-only testing")
    if not parts:
        return "All contracts have adequate coverage"
    return "; ".join(parts)
