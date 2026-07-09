"""
Phase 0.5 — Effort Estimation (SLOC × Complexity Model)

Turns a locked scope into a staffing/window decision *before* a start date or
fixed price is committed. Size axis = nSLOC (logical lines); difficulty axis =
a per-segment complexity multiplier. Either anticipates the Phase 1 count with a
fast pre-scan or consumes ``fingerprint.json.scope.nsloc`` when Phase 1 has run.

Offline-first: pure line counting plus regex complexity signals. No RPC, no
paid APIs. Produces ``effort-estimate.json``.
"""

from __future__ import annotations

import re
from datetime import date
from pathlib import Path

from audit_core.models import EffortEstimate, EffortSegment
from audit_core.runner import log

PHASE = "0.5"

# Baseline throughput: nSLOC of standard-complexity Solidity a single auditor
# covers per day in a thorough multi-pass review (docs 0.5 §5.2).
BASELINE_NSLOC_PER_DAY = 500

# Fraction of a full engagement spent on pure code review (the rest is setup,
# PoC development, and report writing). auditorDaysTotal = review / this.
_REVIEW_FRACTION = 0.7

# Complexity multipliers (docs 0.5 §5.3): signal → (multiplier, factor label).
_COMPLEXITY_SIGNALS: list[tuple[re.Pattern[str], float, str]] = [
    (re.compile(r"\bassembly\s*(?:\(\s*\"memory-safe\"\s*\))?\s*\{"), 2.0,
     "inline-assembly"),
    (re.compile(
        r"Verifier|verify_?proof|snark|plonk|groth16|circom|pairing|bn254"
        r"|zk[_-]?proof|ecPairing",
        re.IGNORECASE), 3.0, "novel-crypto-zk"),
    (re.compile(
        r"mulDiv|FullMath|PRBMath|FixedPoint|UD60x18|SD59x18|\bWAD\b|\bRAY\b"
        r"|sqrt\(|exp\(|ln\(|pow\(",
        re.IGNORECASE), 2.0, "advanced-math"),
    (re.compile(
        r"LayerZero|Hyperlane|IMailbox|CCIP|_lzReceive|lzSend|sendMessage"
        r"|receiveMessage|crossChain|IBridge",
        re.IGNORECASE), 1.75, "cross-chain"),
    (re.compile(
        r"UUPSUpgradeable|_authorizeUpgrade|TransparentUpgradeableProxy"
        r"|BeaconProxy|DiamondCut|delegatecall\b",
        re.IGNORECASE), 1.4, "upgradeable"),
]

_TIER_BY_MULTIPLIER: list[tuple[float, str]] = [
    (2.5, "very-complex"),
    (1.75, "complex"),
    (1.2, "standard"),
    (0.0, "trivial"),
]


def _log(msg: str) -> None:
    log(PHASE, msg)


def count_nsloc(files: list[Path]) -> int:
    """Non-blank, non-comment logical line count over Solidity/Rust files."""
    # Reuse the Phase 1 counter so pre-scan and locked estimates agree.
    from audit_core.phases.p1_fingerprinting.surface_scan import (
        _count_nsloc_native,
    )

    return _count_nsloc_native(files)


def _tier_for(multiplier: float) -> str:
    for threshold, tier in _TIER_BY_MULTIPLIER:
        if multiplier >= threshold:
            return tier
    return "standard"


def _in_scope_files(repo: Path, scope: dict) -> list[Path]:
    """Resolve the in-scope Solidity/Rust files, or fall back to source dirs."""
    framework = scope.get("target", {}).get("framework", "")
    in_scope = scope.get("inScope", [])
    if in_scope:
        return [repo / f for f in in_scope]
    ext = "*.rs" if framework == "soroban" else "*.sol"
    files: list[Path] = []
    for d in ("src", "contracts", "solidity", "protocol"):
        src = repo / d
        if src.is_dir():
            files.extend(sorted(src.rglob(ext)))
    return files


def _segment_key(repo: Path, path: Path) -> str:
    """Group files into a review segment by their top-level source subdir."""
    try:
        rel = path.resolve().relative_to(repo.resolve())
    except (ValueError, OSError):
        rel = path
    parts = rel.parts
    # Strip a leading src/contracts/ wrapper so segments are meaningful.
    if parts and parts[0] in ("src", "contracts", "solidity", "protocol"):
        parts = parts[1:]
    if len(parts) >= 2:
        return parts[0]
    return parts[0] if parts else "root"


def build_segments(repo: Path, scope: dict) -> list[EffortSegment]:
    """Split in-scope code into segments and score each for complexity."""
    by_segment: dict[str, list[Path]] = {}
    for f in _in_scope_files(repo, scope):
        p = f if isinstance(f, Path) else Path(f)
        if not p.is_file():
            continue
        by_segment.setdefault(_segment_key(repo, p), []).append(p)

    segments: list[EffortSegment] = []
    for name in sorted(by_segment):
        files = by_segment[name]
        nsloc = count_nsloc(files)
        if nsloc == 0:
            continue
        multiplier = 1.0
        factors: list[str] = []
        for f in files:
            try:
                text = f.read_text(errors="replace")
            except OSError:
                continue
            for pat, mult, label in _COMPLEXITY_SIGNALS:
                if label not in factors and pat.search(text):
                    factors.append(label)
                    multiplier = max(multiplier, mult)
        auditor_days = round(nsloc * multiplier / BASELINE_NSLOC_PER_DAY, 2)
        segments.append(EffortSegment(
            name=name,
            nsloc=nsloc,
            complexityTier=_tier_for(multiplier),
            multiplier=multiplier,
            auditorDays=auditor_days,
            factors=factors,
        ))
    return segments


def _window_days(scope: dict) -> int:
    """Calendar days between engagement start and end dates, if both present."""
    eng = scope.get("engagement", {})
    start, end = eng.get("startDate", ""), eng.get("endDate", "")
    if not start or not end:
        return 0
    try:
        d0 = date.fromisoformat(start[:10])
        d1 = date.fromisoformat(end[:10])
    except ValueError:
        return 0
    return max(0, (d1 - d0).days)


def run_effort_estimate(
    repo: Path,
    scope: dict,
    fingerprint: dict | None = None,
    *,
    auditors: int = 1,
    output_dir: Path | None = None,
) -> EffortEstimate:
    """Build effort-estimate.json from scope + optional fingerprint nSLOC.

    Parameters
    ----------
    repo:
        Path to the target repository.
    scope:
        Parsed scope.json (inScope, engagement dates).
    fingerprint:
        Parsed fingerprint.json if Phase 1 has run — its authoritative
        ``scope.nsloc`` replaces the pre-scan count.
    auditors:
        Number of auditors the calendar estimate is divided across.
    """
    _log("starting effort estimate")
    est = EffortEstimate(baselineNslocPerDay=BASELINE_NSLOC_PER_DAY)
    est.auditors = max(1, auditors)

    est.segments = build_segments(repo, scope)
    prescan_nsloc = sum(s.nsloc for s in est.segments)

    fp_nsloc = 0
    if fingerprint:
        fp_nsloc = int(fingerprint.get("scope", {}).get("nsloc", 0) or 0)
    if fp_nsloc > 0:
        est.nslocTotal = fp_nsloc
        est.nslocSource = "fingerprint"
        # If the pre-scan and the authoritative count diverge >25%, flag it —
        # usually hidden dependency code or a mis-declared scope (docs 0.5 §5.1).
        if prescan_nsloc and abs(fp_nsloc - prescan_nsloc) / fp_nsloc > 0.25:
            est.levers.append(
                f"pre-scan nSLOC ({prescan_nsloc}) diverges >25% from Phase 1 "
                f"count ({fp_nsloc}) — re-open the scope conversation"
            )
    else:
        est.nslocTotal = prescan_nsloc
        est.nslocSource = "pre-scan"

    est.reviewDaysTotal = round(sum(s.auditorDays for s in est.segments), 2)
    # If fingerprint nSLOC differs from the segment sum, scale review days so the
    # total tracks the authoritative count while preserving the complexity mix.
    if est.nslocSource == "fingerprint" and prescan_nsloc and fp_nsloc:
        est.reviewDaysTotal = round(
            est.reviewDaysTotal * fp_nsloc / prescan_nsloc, 2)

    est.auditorDaysTotal = round(est.reviewDaysTotal / _REVIEW_FRACTION, 2)
    est.calendarDaysNeeded = round(est.auditorDaysTotal / est.auditors, 2)

    est.windowDays = _window_days(scope)
    if est.windowDays <= 0:
        est.coverageGate = "unknown"
        est.levers.append(
            "no engagement window — set engagement.startDate/endDate to gate")
    elif est.windowDays >= est.calendarDaysNeeded:
        est.coverageGate = "pass"
    else:
        est.coverageGate = "fail"
        shortfall = round(est.calendarDaysNeeded - est.windowDays, 2)
        est.levers.extend([
            f"window short by ~{shortfall} calendar-days at {est.auditors} "
            f"auditor(s)",
            f"add auditors: ~{est.calendarDaysNeeded / max(1, est.windowDays):.1f}"
            f"× current headcount fits the window",
            "or cut scope to the highest-value segments",
        ])

    _log(
        f"nSLOC={est.nslocTotal} ({est.nslocSource}), "
        f"review={est.reviewDaysTotal}d, calendar={est.calendarDaysNeeded}d, "
        f"window={est.windowDays}d, gate={est.coverageGate}"
    )
    return est
