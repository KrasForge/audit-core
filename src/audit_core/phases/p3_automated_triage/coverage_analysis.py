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
import os
import re
from pathlib import Path

from audit_core.phases.p1_fingerprinting.forge_coverage import (
    parse_lcov_to_records,
)
from audit_core.runner import (
    invalidate_build_info,
    log,
    run,
    save_raw,
    which,
)

PHASE = "3.3"


def _log(msg: str) -> None:
    log(PHASE, msg)


# ── production-path filtering ───────────────────────────────────────────────
#
# Coverage tools report test / mock / script files alongside production
# sources. Those are not review blind spots, so they must be excluded from the
# zero-coverage / low-branch / happy-path lists (and their summary counts)
# rather than inflating them. (#1852)
# Directory names (matched on ``/`` boundaries, case-insensitively) that mark a
# non-production tree. Anchoring on path segments — rather than the old bare
# substring test — is what stops ``latest/``, ``greatest/``, ``attest/``,
# ``contest/`` from being mistaken for a ``test/`` directory and silently
# dropping the production files under them. (#1852)
_NON_PRODUCTION_DIRS = frozenset({"script", "scripts", "test", "tests"})

# Vendored dependency trees. They are not review blind spots either, but they
# are kept apart from ``_NON_PRODUCTION_DIRS`` so the coverage classifiers'
# notion of "production" is unchanged — only the mutation-target list drops
# them. (#2773)
_VENDOR_DIRS = frozenset({"lib", "node_modules"})


def _is_production_path(path: str) -> bool:
    """Whether *path* is a production source file (not a test/mock/script).

    Directory names are matched on ``/`` boundaries so that ``latest/`` /
    ``greatest/`` / ``attest/`` / ``contest/`` are no longer mistaken for a
    ``test/`` directory. ``mock`` is still matched as a substring of any
    segment (directory or filename) so ``mocks/``, ``__mocks__/`` and
    ``MockToken.sol`` remain excluded. (#1852)
    """
    segs = path.split("/")
    if any(d.lower() in _NON_PRODUCTION_DIRS for d in segs[:-1]):
        return False
    return not any("mock" in s.lower() for s in segs)


def _read_artefact(path: Path) -> dict:
    """Best-effort read of an upstream artefact — ``{}`` when unavailable.

    A missing, unreadable or malformed upstream file must degrade the lookup
    that consumes it, never raise. (#2618)
    """
    try:
        data = json.loads(path.read_text(errors="replace"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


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
    """Return file paths with 0% line *and* 0% function coverage.

    Test / mock / script files are excluded — they are not production review
    blind spots and would otherwise inflate the count. (#1852)
    Files with nothing to cover are skipped as well: ``0/0`` coverable lines is
    a "no data" sentinel, not an untested file. (#2783)
    """
    return [
        r["file"] for r in records
        if _has_lines(r) and r["line"] == 0.0 and r["function"] == 0.0
        and _is_production_path(r["file"])
    ]


def _has_lines(r: dict) -> bool:
    """Whether a record actually has coverable lines.

    A file with zero coverable lines — a bare ``mod``/re-export module, an
    interface, a file the instrumenter never reached — comes back as 0.0% from
    tarpaulin and from LCOV's ``LF:0``, the same ``0/0`` sentinel
    :func:`_has_branches` already guards for branches. Reading it as "0% covered"
    put files with nothing to cover on the review queue as blind spots. Records
    signal this via an explicit ``hasLines`` flag or an LCOV ``lf``
    (lines-found) count; absent both, lines are assumed present. (#2783)
    """
    if "hasLines" in r:
        return bool(r["hasLines"])
    if "lf" in r:
        return r["lf"] > 0
    return True


def _has_branches(r: dict) -> bool:
    """Whether a record actually has branches to cover.

    A branch percentage of ``0.0`` is a "no branch data" sentinel — tarpaulin
    never reports branches and hardhat yields 0.0 for branchless files (libraries,
    getters, constants) — so it must not be read as 0% covered. Records may signal
    this via an explicit ``hasBranch`` flag or an LCOV ``brf`` (branches-found)
    count; absent both, branches are assumed present. (#1057)
    """
    if "hasBranch" in r:
        return bool(r["hasBranch"])
    if "brf" in r:
        return r["brf"] > 0
    return True


def classify_low_branch(
    records: list[dict],
    threshold: float = 50.0,
) -> list[dict]:
    """Return files with branch coverage below *threshold* (non-zero).

    Files with no branch data / no branches are skipped, not treated as 0%. (#1057)
    Test / mock / script files are excluded from the blind-spot count. (#1852)
    Returns list of ``{"contract", "statement", "branch"}`` dicts.
    """
    entries: list[dict] = []
    for r in records:
        if _has_branches(r) and r["branch"] < threshold \
                and not (r["line"] == 0.0 and r["function"] == 0.0) \
                and _is_production_path(r["file"]):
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

SOROBAN_SENSITIVE_PATTERNS = (
    "token", "vault", "pool", "staking", "reward",
    "bridge", "mint", "withdraw", "deposit", "swap",
    "liquidat", "oracle", "fee", "treasury", "escrow",
    "admin", "auth", "upgrade", "storage", "ttl",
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
        if f in seen or not _is_production_path(f):
            continue
        seen.add(f)
        if f in high_targets:
            targets.append({
                "file": f,
                "reason": "zero coverage + high-priority attack surface target",
                "priority": "critical",
            })
        elif _matches_review_sensitive_pattern(f):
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
        if contract in seen or not _is_production_path(contract):
            continue
        seen.add(contract)
        branch = entry["branch"]
        if contract in high_targets:
            targets.append({
                "file": contract,
                "reason": f"low branch coverage ({branch}%) + high-priority target",
                "priority": "critical",
            })
        elif _matches_review_sensitive_pattern(contract):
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
        if fname in seen or not _is_production_path(fname):
            continue
        seen.add(fname)
        branch = entry["branch"]
        if fname in high_targets:
            targets.append({
                "file": fname,
                "reason": f"happy-path-only (branch {branch}%) + high-priority target",
                "priority": "critical",
            })
        elif _matches_review_sensitive_pattern(fname):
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


#: Rungs of the 3.17 value/privilege Score, lowest first; the top two map to
#: ``critical``. Provisional until measured on bugbench.
BLIND_SPOT_LEVELS = ["none", "low", "significant", "high"]
_BLIND_SPOT_CRITICAL_LEVEL = 2
_BLIND_SPOT_SKELETON_CHARS = 24_000


def jev_score_review_targets(
    repo: Path | None, targets: list[dict], zero_cov_functions: list[dict],
    output_dir: Path | None,
) -> list[dict]:
    """Grade each blind spot by what its untested code controls. The shell.

    ``priority`` came from a filename substring: an uncovered view helper in
    ``FeeMath.sol`` was ``critical`` and an uncovered ``withdraw`` in a neutral
    file ``high``. With TYPESAFE_API_KEY set, one Score per target file over its
    uncovered function bodies (the file's skeleton when function coverage is
    unknown) decides it, the substring value stays as ``heuristicValue``, and
    the list is ordered by the Score. *targets* unchanged without a key.
    (Jev 3.17, #3839)
    """
    from audit_core import jev

    if not targets or not jev.enabled():
        return targets
    from audit_core.jev import Score
    from audit_core.jev_state import function_state
    from audit_core.phases.p3_automated_triage import jev_triage as jt

    q = Score("How much value or privilege does this untested code control? "
              "Judge from what the uncovered functions do: moving funds, changing "
              "prices or shares, or granting roles rank high; views and pure helpers low.",
              BLIND_SPOT_LEVELS)
    items, owners = [], []
    for t in targets:
        f = str(t.get("file") or "")
        bodies = {}
        for zf in zero_cov_functions:
            zfile = str(zf.get("file") or "")
            if zfile and (zfile.endswith(f) or f.endswith(zfile)) and zf.get("line"):
                st = function_state(repo, f, int(zf["line"]))
                if st.get("function"):
                    bodies[str(st.get("name"))] = st["function"]
        state: dict = {"file": jt.rel_path(repo, f)}
        if bodies:
            state["uncoveredFunctions"] = bodies
        else:
            text = jt._read(repo, f)
            if text is None:
                continue
            try:
                from audit_core.phases.p1_fingerprinting.skeleton import skeletonize

                skel = skeletonize(text, Path(f).suffix or ".sol")
            except Exception:  # noqa: BLE001 - the skeleton is an aid
                skel = text
            if len(skel) > _BLIND_SPOT_SKELETON_CHARS:
                continue
            state["skeleton"] = skel
        items.append((state, {"control": q}))
        owners.append(t)
    if not items:
        return targets
    with jev.session(jt.jev_root(output_dir), phase=jt.PHASE) as js:
        results = js.ask_many(items, consumers=[
            f"{jt.P3_DIR}/coverage-analysis.json#reviewTargets[{t.get('file', '')}]"
            for t in owners])
    scored: dict[int, int] = {}
    for t, res in zip(owners, results):
        ans = res.get("control") if res.ok else None
        if ans is None:
            continue
        lvl = ans.level()
        scored[id(t)] = lvl
        t["heuristicValue"] = t["priority"]
        t["priority"] = "critical" if lvl >= _BLIND_SPOT_CRITICAL_LEVEL else "high"
        t.update(jt.prov(ans, jevLevel=BLIND_SPOT_LEVELS[lvl]))
    if not scored:
        return targets
    rank = {"critical": 0, "high": 1}
    return sorted(targets, key=lambda t: (rank.get(t["priority"], 2),
                                          -scored.get(id(t), -1)))


def _matches_sensitive_pattern(filename: str) -> bool:
    """Check if a filename matches any sensitive pattern."""
    lower = filename.lower()
    return any(p in lower for p in SENSITIVE_PATTERNS)


def _matches_soroban_sensitive_pattern(filename: str) -> bool:
    """Check if a Rust filename matches any Soroban-sensitive pattern."""
    lower = filename.lower()
    return any(p in lower for p in SOROBAN_SENSITIVE_PATTERNS)


def _matches_review_sensitive_pattern(filename: str) -> bool:
    """Sensitive-name check routed by ecosystem.

    Rust / Soroban modules (``*.rs``) use ``SOROBAN_SENSITIVE_PATTERNS`` while
    everything else uses the Solidity ``SENSITIVE_PATTERNS`` — so Soroban blind
    spots like ``admin.rs`` / ``auth.rs`` / ``ttl.rs`` / ``upgrade.rs`` are
    ranked as sensitive (critical when zero-coverage) instead of plain. (#1852)
    """
    if filename.endswith(".rs"):
        return _matches_soroban_sensitive_pattern(filename)
    return _matches_sensitive_pattern(filename)


def identify_happy_path_only(
    records: list[dict],
    statement_threshold: float = 80.0,
    branch_threshold: float = 40.0,
) -> list[dict]:
    """Find contracts with high statement coverage but low branch coverage.

    These are "happy-path-only" tested -- statement > *statement_threshold*
    but branch < *branch_threshold*.
    Test / mock / script files are excluded from the blind-spot count. (#1852)
    Returns ``{"file", "statement", "branch"}`` dicts.
    """
    results: list[dict] = []
    for r in records:
        if _has_branches(r) and r["statement"] > statement_threshold \
                and r["branch"] < branch_threshold \
                and _is_production_path(r["file"]):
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

    Test / mock / script files are excluded, like every sibling classifier —
    this was the only blind-spot classifier without the filter, so an unexercised
    helper in ``test/`` or a mock counted as a production review blind spot and
    inflated ``zeroCoverageFunctions`` / ``zeroCoverageFunctionCount``. (#2774)

    Returns list of ``{"file", "function", "line"}`` dicts.
    """
    return [
        {"file": r["file"], "function": r["function"], "line": r["line"]}
        for r in lcov_records
        if r["hits"] == 0 and _is_production_path(r["file"])
    ]


# ── Gambit mutation testing ────────────────────────────────────────────────


def _parse_gambit_json(raw: str) -> list[dict]:
    """Parse Gambit JSON output into mutant records.

    ``gambit mutate`` only *generates* mutants — it never runs the test suite —
    so its JSON carries no ``killed`` key.  We therefore default the verdict to
    ``None`` ("no verdict") rather than ``False``: defaulting to ``False`` made
    every generated mutant look "survived" and fabricated a 0% kill-rate. (#1019)

    Returns list of ``{"file", "line", "type", "killed"}`` dicts, where
    ``killed`` is ``True``/``False`` when a verdict exists or ``None`` when the
    mutant was generated but never executed.
    """
    records: list[dict] = []
    try:
        data = json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        return records

    mutants = data if isinstance(data, list) else data.get("mutants", [])
    for m in mutants:
        records.append({
            "file": m.get("file", m.get("sourceroot", "")),
            "line": m.get("line", 0),
            "type": m.get("name", m.get("type", "")),
            "killed": m.get("killed", None),
        })

    return records


def compute_mutation_score(mutants: list[dict]) -> dict:
    """Compute per-file mutation kill rates.

    A mutant whose ``killed`` verdict is ``None`` was *generated but never
    executed* (e.g. ``gambit mutate`` only produces mutants; it does not run the
    suite).  Such mutants carry no verdict and are excluded from the denominator
    — counting them as "survived" fabricates a 0% kill-rate for every repo.
    When *no* mutant has a verdict, the score is reported as unmeasured
    (``overallScore=None``, ``measured=False``) instead of ``0.0``. (#1019)

    Returns ``{"overallScore": float|None, "measured": bool,
    "mutantsGenerated": int,
    "files": [{"file", "total", "killed", "score"}]}``.
    """
    from collections import defaultdict
    per_file: dict[str, dict] = defaultdict(
        lambda: {"total": 0, "measured": 0, "killed": 0})
    for m in mutants:
        f = m["file"]
        per_file[f]["total"] += 1
        killed = m.get("killed")
        if killed is None:
            continue  # generated but never executed — no verdict
        per_file[f]["measured"] += 1
        if killed:
            per_file[f]["killed"] += 1

    file_scores: list[dict] = []
    total_measured = 0
    killed_all = 0
    total_all = 0
    for f, counts in sorted(per_file.items()):
        measured = counts["measured"]
        score = (counts["killed"] / measured * 100) if measured else None
        file_scores.append({
            "file": f,
            "total": counts["total"],
            "killed": counts["killed"],
            "score": round(score, 2) if score is not None else None,
        })
        total_measured += measured
        killed_all += counts["killed"]
        total_all += counts["total"]

    if total_measured == 0:
        # Mutants may have been generated, but none were executed — reporting
        # 0% here would falsely flag every file as weakly tested.
        return {
            "overallScore": None,
            "measured": False,
            "mutantsGenerated": total_all,
            "files": file_scores,
        }

    overall = killed_all / total_measured * 100
    return {
        "overallScore": round(overall, 2),
        "measured": True,
        "mutantsGenerated": total_all,
        "files": file_scores,
    }


def _gambit_target_files(repo: Path) -> list[str]:
    """Production ``.sol`` paths worth mutation-testing, relative to *repo*.

    The old filter was a bare substring test (``"test/" in rel``), so production
    directories such as ``src/attest/``, ``src/latest/`` and ``src/contest/``
    were silently dropped from the mutation targets — the exact bug class
    ``_is_production_path`` was added to this file to fix (#1852). Segments are
    matched on ``/`` boundaries now, with the vendored trees (``lib/``,
    ``node_modules/``) excluded on top. (#2773)
    """
    targets: list[str] = []
    for p in repo.rglob("*.sol"):
        rel = p.relative_to(repo).as_posix()
        if any(s.lower() in _VENDOR_DIRS for s in rel.split("/")[:-1]):
            continue
        if _is_production_path(rel):
            targets.append(rel)
    return sorted(targets)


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
        _log(f"WARNING: gambit capped at {max_targets}/{len(sol_files)} files, {len(sol_files) - max_targets} files will NOT be mutation-tested")

    results_file = repo / "gambit_out" / "gambit_results.json"
    for sol in targets:
        # Clear any stale results from the previous target first: gambit writes
        # to a fixed path, so a target that fails without regenerating it would
        # otherwise re-read — and double-count — the previous target's
        # mutants. (#1852)
        try:
            results_file.unlink()
        except OSError:
            pass

        cmd = ["gambit", "mutate", "--solc", "solc", sol, "--json"]
        _log(f"gambit mutate {sol}")
        result = run(cmd, cwd=repo, timeout=timeout_per_target)

        combined = (result.stdout or "") + "\n" + (result.stderr or "")
        safe_name = Path(sol).stem
        save_raw(output_dir, f"gambit-{safe_name}", combined)

        # gambit writes mutants to gambit_out/gambit_results.json, not stdout,
        # so parsing stdout usually yields nothing. (#1019)
        raw = ""
        if results_file.exists():
            raw = results_file.read_text(errors="replace")
        elif result.stdout:
            raw = result.stdout
        all_mutants.extend(_parse_gambit_json(raw))

    _log(
        f"gambit: generated {len(all_mutants)} mutants across {len(targets)} "
        "files (not executed, kill-rate unmeasured)"
    )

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
    """Run ``forge snapshot --json`` and identify gas outliers."""
    # ``--json`` (doc 3.3.D / 3.3.2) emits ``{"test": gas}`` for clean parsing;
    # the text table folds the ``[PASS]`` prefix into the test name. (#1059)
    cmd = ["forge", "snapshot", "--json"]
    _log("forge snapshot --json")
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


# ── orchestrator ────────────────────────────────────────────────────────────

# ── cargo-tarpaulin coverage ────────────────────────────────────────────────


def parse_tarpaulin_json(raw: str) -> list[dict]:
    """Parse ``cargo tarpaulin --out Json`` output into coverage records.

    Tarpaulin JSON is a list of file-level entries with covered/coverable
    lines and optional function information.  Returns the same
    ``{"file", "line", "statement", "branch", "function"}`` shape used
    by the Solidity parsers.
    """
    records: list[dict] = []
    try:
        data = json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        return records

    # Tarpaulin JSON wraps data in a list (one entry per run).
    entries: list[dict] = []
    if isinstance(data, list):
        for item in data:
            if isinstance(item, dict) and "files" in item:
                entries.extend(item["files"])
            elif isinstance(item, dict) and "path" in item:
                entries.append(item)
    elif isinstance(data, dict) and "files" in data:
        entries = data["files"]

    per_file: dict[str, dict] = {}
    for entry in entries:
        path = entry.get("path", "")
        # ``cargo tarpaulin --out Json`` emits ``path`` as an array of path
        # segments; join to a single hashable string. A bare list is truthy and
        # would otherwise reach ``path not in per_file`` and raise
        # ``TypeError: unhashable type: 'list'``. (#1852)
        if isinstance(path, list):
            path = os.path.join(*path) if path else ""
        if not path:
            continue
        if path not in per_file:
            per_file[path] = {"covered": 0, "coverable": 0}
        covered = entry.get("covered", 0)
        coverable = entry.get("coverable", 0)
        per_file[path]["covered"] += covered
        per_file[path]["coverable"] += coverable

    for path, counts in sorted(per_file.items()):
        coverable = counts["coverable"]
        covered = counts["covered"]
        pct = round(covered / coverable * 100, 2) if coverable else 0.0
        records.append({
            "file": path,
            "line": pct,
            "statement": pct,
            "branch": 0.0,  # tarpaulin does not report branch separately
            "function": pct,
            "hasBranch": False,  # no branch data — do not read 0.0 as 0% (#1057)
            # 0 coverable lines is "nothing to cover", not 0% covered (#2783)
            "hasLines": coverable > 0,
        })

    return records


def run_cargo_tarpaulin(
    repo: Path,
    *,
    output_dir: Path | None = None,
    timeout: int = 600,
) -> tuple[list[dict], str]:
    """Run ``cargo tarpaulin`` and return ``(records, lcov_content)``.

    Attempts JSON output first, then falls back to LCOV.
    Returns ``(records, lcov_raw)`` where *lcov_raw* is non-empty only
    when LCOV output was available.
    """
    _log("running cargo tarpaulin --out Json Lcov")
    result = run(
        ["cargo", "tarpaulin", "--out", "Json", "Lcov", "--output-dir", str(output_dir or repo)],
        cwd=repo,
        timeout=timeout,
    )
    combined = (result.stdout or "") + "\n" + (result.stderr or "")
    save_raw(output_dir, "cargo-tarpaulin", combined)

    records: list[dict] = []
    lcov_content = ""

    # JSON output
    json_path = (output_dir or repo) / "tarpaulin-report.json"
    if json_path.exists():
        raw = json_path.read_text(errors="replace")
        records = parse_tarpaulin_json(raw)
        if records:
            _log(f"parsed {len(records)} coverage records from tarpaulin JSON")

    # LCOV output (for function-level analysis)
    lcov_path = (output_dir or repo) / "lcov.info"
    if lcov_path.exists():
        lcov_content = lcov_path.read_text(errors="replace")
        if not records:
            records = parse_lcov_to_records(lcov_content)
            _log(f"parsed {len(records)} coverage records from tarpaulin LCOV (fallback)")

    if not records:
        _log(f"cargo tarpaulin produced no results (exit {result.returncode})")

    return records, lcov_content


# ── cargo-mutants (Rust mutation testing) ───────────────────────────────────


def _parse_cargo_mutants_json(raw: str) -> list[dict]:
    """Parse ``cargo mutants`` outcomes JSON.

    Returns list of ``{"file", "line", "type", "killed"}`` dicts
    compatible with :func:`compute_mutation_score`.
    """
    records: list[dict] = []
    try:
        data = json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        return records

    outcomes = data if isinstance(data, list) else data.get("outcomes", [])
    for o in outcomes:
        if not isinstance(o, dict):
            continue
        scen = o.get("scenario")
        summary = o.get("summary", o.get("status", ""))
        # The baseline (unmutated) run has a bare-string scenario, and Unviable
        # mutants never compile — neither is a testable mutant, so exclude both
        # from the denominator. Guarding the scenario type also avoids the
        # AttributeError from `"Baseline".get(...)`. (#1058)
        if isinstance(scen, str) or summary in ("Unviable", "Baseline"):
            continue
        mutant = o if "function" in o else (
            scen.get("mutant", o) if isinstance(scen, dict) else o)
        killed = summary in ("CaughtMutant", "Timeout")
        records.append({
            "file": mutant.get("source_file", mutant.get("file", "")),
            "line": mutant.get("line", 0),
            "type": mutant.get("genre", mutant.get("type", "")),
            "killed": killed,
        })

    return records


def run_cargo_mutants(
    repo: Path,
    *,
    output_dir: Path | None = None,
    timeout: int = 600,
) -> dict:
    """Run ``cargo mutants`` and compute mutation scores."""
    _log("running cargo mutants --json")
    result = run(
        ["cargo", "mutants", "--json"],
        cwd=repo,
        timeout=timeout,
    )
    combined = (result.stdout or "") + "\n" + (result.stderr or "")
    save_raw(output_dir, "cargo-mutants", combined)

    # cargo mutants writes outcomes.json in mutants.out/
    mutants_dir = repo / "mutants.out"
    outcomes_path = mutants_dir / "outcomes.json"
    raw = ""
    if outcomes_path.exists():
        raw = outcomes_path.read_text(errors="replace")
    elif result.stdout:
        raw = result.stdout

    mutants = _parse_cargo_mutants_json(raw)
    _log(f"cargo mutants: {len(mutants)} mutants")

    return compute_mutation_score(mutants)


# ── coverage tool helpers ───────────────────────────────────────────────────


def _is_a_foundry_project(repo: Path) -> bool:
    """True when *repo* (or its discovered project root) is a Foundry project.

    `forge coverage` on a Hardhat project with no Foundry setup finds 0 tests
    and emits a 0% table, which was then written down as *measured* zero
    coverage. Checking first is what turns that into "not applicable". (#3417)
    """
    from audit_core.phases.p0_scoping.scope_recon import find_project_root

    root, _ = find_project_root(repo)
    return (root / "foundry.toml").is_file() or (repo / "foundry.toml").is_file()


def _no_tests_executed(records: list[dict]) -> bool:
    """True when every record is at zero, i.e. the runner executed nothing.

    A test suite that runs covers *something*. All-zero across every contract is
    the signature of a runner that found no tests, not of a codebase whose tests
    all miss. The reported target had 16 passing Hardhat tests exercising all
    three contracts, and `forge coverage` — with no Foundry project to run —
    produced exactly this. (#3417)
    """
    if not records:
        return False
    # Any positive hit anywhere is evidence a test ran. Both shapes are checked:
    # the forge/hardhat summary carries percentages, LCOV carries raw counts —
    # and LCOV uses ``-1`` for "this file has no branch/function data", which is
    # an absence of data rather than a covered zero, so only ``> 0`` counts.
    for record in records:
        for key in ("lh", "brh", "fnh", "line", "statement", "branch", "function"):
            try:
                if float(record.get(key) or 0) > 0:
                    return False
            except (TypeError, ValueError):
                continue
    return True


def _try_forge_coverage(
    repo: Path, output_dir: Path | None,
) -> tuple[list[dict], str]:
    """Try forge coverage (LCOV then summary fallback). Returns (records, tool)."""
    records: list[dict] = []

    if not _is_a_foundry_project(repo):
        _log("no foundry.toml, forge coverage does not apply here")
        return [], ""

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
        if records:
            _log(f"parsed {len(records)} coverage records from lcov")
            return records, "forge"

    _log("running forge coverage --report summary (fallback)")
    result = run(
        ["forge", "coverage", "--report", "summary"],
        cwd=repo,
        timeout=600,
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
    """Try hardhat coverage (JSON then terminal fallback). Returns (records, tool)."""
    records: list[dict] = []

    _log("running npx hardhat coverage")
    result = run(
        ["npx", "hardhat", "coverage"],
        cwd=repo,
        timeout=900,
    )
    combined = (result.stdout or "") + "\n" + (result.stderr or "")
    save_raw(output_dir, "hardhat-coverage", combined)
    # The second producer of the #3474 poisoning, and the one that proved
    # enumerating them does not hold: p1's `hardhat_coverage` was cleaned up,
    # then THIS ran in the same audit and left the cache instrumented again, so
    # every slither-backed tool in p4/p5 would have hit `InvalidCompilation`
    # and reported 0. `slither_compile_flags` also detects the state centrally;
    # this keeps the artifacts correct for anything that does not go through it.
    dropped = invalidate_build_info(repo)
    if dropped:
        _log(
            f"dropped {', '.join(dropped)}: solidity-coverage instrumented the "
            f"sources this build describes"
        )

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
                    "hasBranch": b_total > 0,  # branchless files: 0.0 ≠ 0% (#1057)
                    "hasLines": s_total > 0,  # nothing to cover ≠ 0% (#2783)
                })
            if records:
                _log(f"parsed {len(records)} coverage records from JSON")
                return records, "hardhat"
        except (json.JSONDecodeError, OSError):
            pass

    if not records and result.returncode == 0:
        records = parse_hardhat_coverage(result.stdout)
        if records:
            _log(f"parsed {len(records)} coverage records from terminal (fallback)")
            return records, "hardhat"

    if result.returncode != 0:
        _log(f"hardhat coverage failed (exit {result.returncode})")

    return [], ""


# ── orchestrator ────────────────────────────────────────────────────────────

def _resolve_framework(
    repo: Path,
    fingerprint: dict,
    environment: dict | None,
    output_dir: Path | None,
) -> str:
    """Resolve the framework that routes the coverage tools.

    The framework lives on Environment (``detect_framework`` → environment.json),
    not on the Fingerprint, and neither caller of :func:`run_coverage_analysis`
    passes ``environment=`` — so the Soroban and hardhat-first branches only ever
    fired when p1 happened to copy the framework onto fingerprint.json, and a
    Soroban target otherwise took the Solidity path (forge/hardhat instead of
    tarpaulin and cargo-mutants) and reported no coverage at all. Resolve it in
    decreasing order of authority: the explicit argument, the fingerprint,
    environment.json / scope.json from the artefact tree around *output_dir*,
    and finally the repo's own config files — so routing no longer depends on a
    keyword argument nothing supplies. Mirrors the chain in
    ``standard_static_analyzers`` (#1010). (#2618)
    """
    framework = (
        (environment or {}).get("framework")
        or (fingerprint or {}).get("framework")
        or ""
    )
    if not framework and output_dir is not None:
        # ``output_dir`` is the phase dir (``<out>/p3_automated_triage``); the
        # audit-output root is accepted too so a caller that passes it resolves.
        for root in (output_dir.parent, output_dir):
            env = _read_artefact(root / "p1_fingerprinting" / "environment.json")
            scope = _read_artefact(root / "p0_scoping" / "scope.json")
            framework = (
                env.get("framework")
                or (scope.get("target") or {}).get("framework")
                or ""
            )
            if framework:
                break
    if not framework:
        # Last resort: the detector environment.json is itself built from.
        from audit_core.phases.p1_fingerprinting.environment_setup import (
            detect_framework,
        )
        framework = detect_framework(repo, "")
    return str(framework or "").lower()


def run_coverage_analysis(
    repo: Path,
    fingerprint: dict,
    attack_surface: dict,
    *,
    output_dir: Path | None = None,
    skip_tools: bool = False,
    environment: dict | None = None,
) -> dict:
    """Phase 3.3 -- run coverage tools and analyse results.

    Returns a dict suitable for writing as ``coverage-analysis.json``.
    """
    _log("starting coverage analysis")

    records: list[dict] = []
    framework = _resolve_framework(repo, fingerprint, environment, output_dir)
    # Substring match for Soroban, consistent with the P1 dispatchers — a
    # "soroban-workspace" style value must still route to the Rust tools. (#2618)
    is_soroban = "soroban" in framework
    is_hardhat = framework in ("hardhat", "mixed")
    tool_used = ""
    lcov_raw = ""  # may be populated by tarpaulin for function-level analysis

    if not skip_tools:
        if is_soroban:
            # ── Soroban / Rust coverage via cargo-tarpaulin ─────────────
            if which("cargo"):
                records, lcov_raw = run_cargo_tarpaulin(
                    repo, output_dir=output_dir,
                )
                if records:
                    tool_used = "cargo-tarpaulin"
            else:
                _log("cargo not found, skipping tarpaulin")

            if not records:
                _log("no coverage data obtained from Rust tools")
        else:
            # ── Solidity coverage (forge / hardhat) ─────────────────────
            # When framework is explicitly hardhat, try hardhat first
            if is_hardhat:
                if which("npx"):
                    _log("framework=hardhat, trying hardhat coverage first")
                    records, tool_used = _try_hardhat_coverage(repo, output_dir)
                if not records and which("forge"):
                    _log("hardhat coverage failed, falling back to forge")
                    records, tool_used = _try_forge_coverage(repo, output_dir)
            else:
                # Try forge first, then hardhat
                if which("forge"):
                    records, tool_used = _try_forge_coverage(repo, output_dir)
                if not records and which("npx"):
                    records, tool_used = _try_hardhat_coverage(repo, output_dir)

            if not records:
                _log("no coverage data obtained from any tool")
    else:
        _log("skipping tools (--skip-tools)")

    # ── measured, or merely attempted? ──────────────────────────────────
    #
    # `mutationScore` already gets this right — `{"measured": false}`,
    # unambiguous — and coverage had no equivalent, so a caller could not tell
    # "we measured 0%" from "we could not measure". The difference is not
    # academic: 3 contracts were flagged zeroCoverage and 38 functions listed
    # individually by name and line — the shape of a precise measurement — for a
    # target whose 16 Hardhat tests exercise all three, and two loci were then
    # promoted to `priority: "critical"` *because of* the false zero. That
    # competes for p4 hours against loci ranked on real evidence. (#3417)
    measured = bool(records)
    coverage_limitation = ""
    if skip_tools:
        coverage_limitation = "coverage not measured: --skip-tools"
        measured = False
    elif not records:
        coverage_limitation = (
            f"coverage not measured: no runner produced data for framework "
            f"{framework or '(undetected)'}. Absence of coverage is UNKNOWN "
            f"here, not zero"
        )
    elif _no_tests_executed(records):
        measured = False
        coverage_limitation = (
            f"coverage not measured: {tool_used or 'the runner'} executed no "
            f"tests, so every contract reads as 0%. That is 0 of 0, not 0 of N: "
            f"UNKNOWN, not zero coverage. Check the runner matches the "
            f"project's framework ({framework or 'undetected'})"
        )
    if not measured and records:
        _log(coverage_limitation)
        # An unmeasured run contributes no classifications. Populating them with
        # every function in the codebase is what made the artifact actively
        # misinform rather than merely fail to inform.
        records = []
        tool_used = ""

    # Classify
    zero_cov = classify_zero_coverage(records)
    low_branch = classify_low_branch(records)
    happy_path = identify_happy_path_only(records)
    # happy-path-only is a refinement of low-branch; keep the two lists disjoint
    # so the summary counts don't count the same file twice. (#1852)
    _happy_files = {e["file"] for e in happy_path}
    low_branch = [e for e in low_branch if e["contract"] not in _happy_files]
    _log(f"zero coverage: {len(zero_cov)} files")
    _log(f"low branch: {len(low_branch)} files")
    _log(f"happy-path-only: {len(happy_path)} files")

    # ── LCOV detailed function-level analysis ───────────────────────────
    #
    # Gated on `measured` for the same reason as the classifications above: the
    # 38 individually-named zero-coverage functions were the most convincing
    # part of a measurement that never happened. (#3417)
    zero_cov_functions: list[dict] = []
    if not measured:
        pass
    elif lcov_raw:
        # Soroban path: tarpaulin already provided LCOV content
        _log("parsing tarpaulin LCOV for function-level coverage")
        lcov_records = parse_lcov(lcov_raw)
        zero_cov_functions = classify_zero_coverage_functions(lcov_records)
        _log(f"lcov: {len(zero_cov_functions)} zero-coverage functions")
    else:
        lcov_path = repo / "lcov.info"
        if lcov_path.exists():
            _log("parsing lcov.info for function-level coverage")
            lcov_content = lcov_path.read_text(errors="replace")
            lcov_records = parse_lcov(lcov_content)
            zero_cov_functions = classify_zero_coverage_functions(lcov_records)
            _log(f"lcov: {len(zero_cov_functions)} zero-coverage functions")

    # ── Mutation testing ────────────────────────────────────────────────
    mutation_score: dict = {}
    if is_soroban:
        if not skip_tools and which("cargo"):
            mutation_score = run_cargo_mutants(repo, output_dir=output_dir)
        elif not skip_tools:
            _log("cargo not found, skipping mutation testing")
    else:
        if not skip_tools and which("gambit"):
            # Collect sol files for gambit (segment-anchored, see #2773)
            gambit_files = _gambit_target_files(repo)
            if gambit_files:
                mutation_score = run_gambit(repo, gambit_files, output_dir=output_dir)
        elif not skip_tools:
            _log("gambit not found -- skipping mutation testing")

    # ── Forge gas snapshot (Solidity only) ──────────────────────────────
    gas_snapshot: dict = {}
    if not is_soroban:
        if not skip_tools and which("forge"):
            gas_snapshot = run_forge_snapshot(repo, output_dir=output_dir)
        elif not skip_tools:
            _log("forge not found -- skipping gas snapshot")

    # Prioritise
    review_targets = prioritise_review_targets(zero_cov, low_branch, attack_surface, happy_path)
    # Jev 3.17: a Score over the untested body replaces the filename test.
    # Unchanged without a key. (#3839)
    review_targets = jev_score_review_targets(
        repo, review_targets, zero_cov_functions, output_dir)
    _log(f"review targets: {len(review_targets)}")

    # Build result
    output: dict = {
        "tool": tool_used,
        #: False when no coverage number is available, mirroring
        #: ``mutationScore.measured``. When False every classification below is
        #: empty by construction. (#3417)
        "measured": measured,
        "coverageLimitation": coverage_limitation,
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


def _same_file(a: str, b: str) -> bool:
    """Whether two path strings name the same file.

    Equal, or one is a path-suffix of the other at a ``/`` boundary. A bare
    string-suffix check (``a.endswith(b)``) wrongly matches ``src/MyToken.sol``
    against ``Token.sol``; anchoring on ``/`` avoids that false positive. (#1852)
    """
    return a == b or a.endswith("/" + b) or b.endswith("/" + a)


def find_uncovered_custody_contracts(
    coverage: dict,
    value_flow: dict,
) -> list[dict]:
    """Intersect zero-coverage contracts with value-custody files.

    Filters ``zeroCoverage`` entries to production source paths (skipping
    ``script/``, ``test/``, ``tests/``, and mock directories), then checks
    which of those files are in ``valueCustody.direct`` or
    ``valueCustody.accountingOnly``.

    Each entry::

        {"file": str, "custodyType": "direct" | "accounting"}
    """
    zero_cov: list[str] = coverage.get("zeroCoverage", [])
    custody = value_flow.get("valueCustody", {})
    direct: list[str] = custody.get("direct", [])
    accounting: list[str] = custody.get("accountingOnly", [])

    prod_zero = [f for f in zero_cov if _is_production_path(f)]

    results: list[dict] = []
    seen: set[str] = set()
    for f in prod_zero:
        if f in seen:
            continue
        if any(_same_file(f, c) for c in direct):
            results.append({"file": f, "custodyType": "direct"})
            seen.add(f)
        elif any(_same_file(f, c) for c in accounting):
            results.append({"file": f, "custodyType": "accounting"})
            seen.add(f)

    return results
