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
from datetime import date, timedelta
from pathlib import Path

from audit_core.models import EffortEstimate, EffortSegment
from audit_core.runner import log

PHASE = "0.5"

# Baseline throughput: nSLOC of standard-complexity Solidity a single auditor
# covers per day in a thorough multi-pass review (docs 0.5 §5.2).
BASELINE_NSLOC_PER_DAY = 500

# Overhead on top of pure review for report, PoC, QA, and client Q&A
# (docs 0.5 §5.4): auditor_days = review_days × (1 + overhead). ≈0.35, raised
# toward 0.5 for public-competition reporting / heavy PoC expectations.
_DEFAULT_OVERHEAD = 0.35

# Fraction of the engagement window that is usable review capacity — keep 20%
# slack for the report and re-test (docs 0.5 §5.4).
_USABLE_FRACTION = 0.80

# Product of per-segment complexity multipliers is clamped to this band
# (docs 0.5 §5.3): capped at ×4.0 (beyond this needs a specialist, not a bigger
# number); reducing factors do not stack below ×0.5.
_MULTIPLIER_CAP = 4.0
_MULTIPLIER_FLOOR = 0.5

# Complexity multipliers (docs 0.5 §5.3): signal → (multiplier, factor label).
# Factors on the same segment compose *multiplicatively*, not by max().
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
    (re.compile(
        r"flashLoan|flashMint|IFlashLoanRecipient|onFlashLoan|beforeSwap"
        r"|afterSwap|IHooks\b|_hook|adapter",
        re.IGNORECASE), 1.5, "heavy-composition"),
]

# Complexity tier by (clamped) multiplier. ×1.0 is the standard-complexity
# baseline (docs 0.5 §5.3), so anything at/above it is standard→very-complex;
# only reducing factors (fork / prior-audit discounts push the product below
# ×1.0) fall through to "trivial" via the terminal return in ``_tier_for``.
_TIER_BY_MULTIPLIER: list[tuple[float, str]] = [
    (2.5, "very-complex"),
    (1.75, "complex"),
    (1.0, "standard"),
]

# Source-file extensions to glob when scope has no explicit ``inScope`` list,
# keyed by target framework (#1745). Solidity is the default; recognized
# non-Solidity ecosystems glob their own source so the pre-scan isn't blind to
# Vyper/Cairo/Move/Rust/Sway/… targets — which would otherwise resolve zero
# in-scope files and hand back a false coverage PASS on 0 review-days.
_EXT_BY_FRAMEWORK: dict[str, tuple[str, ...]] = {
    "soroban": ("*.rs",),
    "solana": ("*.rs",),
    "anchor": ("*.rs",),
    "stylus": ("*.rs",),
    "ink": ("*.rs",),
    "cosmwasm": ("*.rs",),
    "near": ("*.rs",),
    "vyper": ("*.vy",),
    "cairo": ("*.cairo",),
    "starknet": ("*.cairo",),
    "move": ("*.move",),
    "aptos": ("*.move",),
    "sui": ("*.move",),
    "sway": ("*.sw",),
    "fuel": ("*.sw",),
    "ton": ("*.fc", "*.func", "*.tact"),
    "cardano": ("*.ak",),
    "aiken": ("*.ak",),
}
_DEFAULT_SOURCE_EXTS: tuple[str, ...] = ("*.sol",)


def _log(msg: str) -> None:
    log(PHASE, msg)


def _dict(value: object) -> dict:
    """Return ``value`` if it's a dict, else ``{}``.

    Upstream JSON (scope / fingerprint / target-profile) is untrusted: a key can
    be present-but-``null`` or hold a scalar, so ``d.get(k, {})`` is not enough —
    it returns the ``None``/scalar and the next ``.get`` throws. Guarding here
    keeps the tool degrading gracefully instead of aborting (#1745).
    """
    return value if isinstance(value, dict) else {}


def _int(value: object, default: int = 0) -> int:
    """Best-effort int from untrusted JSON; ``default`` on null / non-numeric."""
    try:
        return int(float(value))  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return default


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
    return "trivial"  # below the ×1.0 baseline → reducing factors only


def _in_scope_files(repo: Path, scope: dict) -> list[Path]:
    """Resolve the in-scope source files, or fall back to source dirs."""
    framework = str(_dict(scope.get("target")).get("framework", "")).lower()
    in_scope = scope.get("inScope", [])
    if in_scope:
        return [repo / f for f in in_scope]
    exts = _EXT_BY_FRAMEWORK.get(framework, _DEFAULT_SOURCE_EXTS)
    files: list[Path] = []
    for d in ("src", "contracts", "solidity", "protocol"):
        src = repo / d
        if src.is_dir():
            for ext in exts:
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


def _codebase_factors(
    target_profile: dict | None,
) -> list[tuple[float, str]]:
    """Codebase-wide reducing factors from target-profile (docs 0.5 §5.3).

    Fork-from-audited and well-documented+prior-audits apply to every segment,
    so they are collected once and multiplied into each segment's product.
    """
    sel = _dict(_dict(target_profile).get("selection"))
    factors: list[tuple[float, str]] = []
    if sel.get("forkedFromKnown"):
        factors.append((0.6, "forked-from-audited"))
    if sel.get("previousAuditsAvailable"):
        factors.append((0.8, "well-documented-prior-audits"))
    return factors


def build_segments(
    repo: Path, scope: dict, target_profile: dict | None = None,
) -> list[EffortSegment]:
    """Split in-scope code into segments and score each for complexity.

    Complexity factors compose *multiplicatively* (docs 0.5 §5.3), clamped to
    ``[×0.5, ×4.0]``: e.g. inline assembly (×2.0) on an advanced-math library
    (×2.0) → ×4.0, not the old ``max()`` of ×2.0.
    """
    sel = _dict(_dict(target_profile).get("selection"))
    zk_math = bool(sel.get("zkOrMathHeavy"))
    global_factors = _codebase_factors(target_profile)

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
        matched: list[tuple[float, str]] = []
        seen: set[str] = set()
        for f in files:
            try:
                text = f.read_text(errors="replace")
            except OSError:
                continue
            for pat, mult, label in _COMPLEXITY_SIGNALS:
                if label not in seen and pat.search(text):
                    seen.add(label)
                    matched.append((mult, label))
        # target-profile hint: treat a math/ZK-heavy target as advanced-math
        # when the source regex didn't already flag a math/crypto factor.
        if zk_math and not (seen & {"advanced-math", "novel-crypto-zk"}):
            matched.append((2.0, "advanced-math"))
            seen.add("advanced-math")

        multiplier = 1.0
        for mult, _label in matched + global_factors:
            multiplier *= mult
        # Cap the product at ×4.0 and floor reducing factors at ×0.5 (§5.3).
        multiplier = round(min(_MULTIPLIER_CAP, max(_MULTIPLIER_FLOOR, multiplier)), 4)

        factors = [label for _, label in matched]
        factors += [label for _, label in global_factors]
        review_days = round(nsloc * multiplier / BASELINE_NSLOC_PER_DAY, 2)
        segments.append(EffortSegment(
            name=name,
            nsloc=nsloc,
            complexityTier=_tier_for(multiplier),
            multiplier=multiplier,
            auditorDays=review_days,
            factors=factors,
        ))
    return segments


def _window_dates(scope: dict) -> tuple[date, date] | None:
    eng = _dict(scope.get("engagement"))
    start, end = eng.get("startDate", ""), eng.get("endDate", "")
    # Untrusted dates may be null, numeric, or otherwise non-string — degrade to
    # "no window" rather than letting ``start[:10]`` raise TypeError (#1745).
    if not isinstance(start, str) or not isinstance(end, str) or not start or not end:
        return None
    try:
        d0 = date.fromisoformat(start[:10])
        d1 = date.fromisoformat(end[:10])
    except ValueError:
        return None
    return (d0, d1) if d1 >= d0 else None


def _window_days(scope: dict) -> int:
    """Calendar days between engagement start and end dates, if both present."""
    dates = _window_dates(scope)
    return (dates[1] - dates[0]).days if dates else 0


def _business_days(scope: dict) -> int:
    """Count weekdays (Mon–Fri) in the inclusive engagement window (docs §5.4).

    The coverage gate is measured in usable *business* days, not raw calendar
    days — a 10-calendar-day window spanning a weekend is not 10 review-days.
    """
    dates = _window_dates(scope)
    if not dates:
        return 0
    d0, d1 = dates
    days, cur = 0, d0
    while cur <= d1:
        if cur.weekday() < 5:  # Mon–Fri
            days += 1
        cur += timedelta(days=1)
    return days


def _parallel_efficiency(auditors: int) -> float:
    """Team parallel efficiency (docs 0.5 §5.4): coordination cost grows with
    headcount — 1.0 solo, ≈0.85 for 2, ≈0.75 for 3+."""
    if auditors <= 1:
        return 1.0
    if auditors == 2:
        return 0.85
    return 0.75


def compute_coverage(
    review_days: float,
    auditors: int,
    window_business_days: int,
    *,
    overhead: float = _DEFAULT_OVERHEAD,
) -> tuple[float, float, float, float, str]:
    """Docs 0.5 §5.4 coverage formula.

    Returns ``(auditorDays, parallelEfficiency, calendarDays, usableCapacity,
    gate)`` where::

        auditor_days   = review_days × (1 + overhead)
        calendar_days  = auditor_days / (auditors × parallel_efficiency)
        usable         = window_business_days × 0.80
        GATE           = calendar_days ≤ usable ? PASS : FAIL
    """
    auditors = max(1, auditors)
    auditor_days = round(review_days * (1 + overhead), 2)
    eff = _parallel_efficiency(auditors)
    calendar_days = round(auditor_days / (auditors * eff), 2)
    usable = round(window_business_days * _USABLE_FRACTION, 2)
    if window_business_days <= 0:
        gate = "unknown"
    else:
        gate = "pass" if calendar_days <= usable else "fail"
    return auditor_days, eff, calendar_days, usable, gate


def run_effort_estimate(
    repo: Path,
    scope: dict,
    fingerprint: dict | None = None,
    *,
    auditors: int = 1,
    overhead: float = _DEFAULT_OVERHEAD,
    target_profile: dict | None = None,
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
    overhead:
        Non-review overhead fraction (docs §5.4, ≈0.35; raise toward 0.5 for
        public-competition reporting / heavy PoC expectations). Exposed on both
        wrappers as the CLI ``audit-core effort-estimate --overhead`` arg and the
        MCP ``effort_estimate`` ``overhead`` param; both default to
        ``_DEFAULT_OVERHEAD`` when unset (#1745).
    target_profile:
        Parsed target-profile.json — its ``selection`` signals
        (``forkedFromKnown``, ``previousAuditsAvailable``, ``zkOrMathHeavy``)
        feed the per-segment complexity multipliers.
    """
    _log("starting effort estimate")
    est = EffortEstimate(baselineNslocPerDay=BASELINE_NSLOC_PER_DAY)
    est.auditors = max(1, auditors)
    est.overheadFraction = overhead

    est.segments = build_segments(repo, scope, target_profile)
    prescan_nsloc = sum(s.nsloc for s in est.segments)

    fp_nsloc = 0
    if fingerprint:
        fp_nsloc = _int(_dict(_dict(fingerprint).get("scope")).get("nsloc", 0))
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
    if est.nslocSource == "fingerprint" and fp_nsloc:
        if prescan_nsloc:
            # Fingerprint nSLOC differs from the segment sum: scale review days
            # so the total tracks the authoritative count while preserving the
            # complexity mix.
            est.reviewDaysTotal = round(
                est.reviewDaysTotal * fp_nsloc / prescan_nsloc, 2)
        else:
            # Pre-scan resolved zero in-scope files (a non-Solidity target the
            # fallback glob can't see, or inScope paths that don't resolve at
            # ``repo / f``) yet Phase 1 counted real code. Derive a flat ×1.0
            # estimate off the authoritative count instead of leaving review
            # days at 0 — otherwise the coverage gate green-lights the
            # engagement with a self-contradictory false PASS (#1745).
            est.reviewDaysTotal = round(fp_nsloc / BASELINE_NSLOC_PER_DAY, 2)
            est.levers.append(
                f"degraded estimate: pre-scan resolved no in-scope files — "
                f"review-days derived flat from the Phase 1 nSLOC ({fp_nsloc}) "
                f"at ×1.0 complexity; resolve the scope paths for a per-segment "
                f"model"
            )

    est.windowDays = _window_days(scope)
    est.windowBusinessDays = _business_days(scope)

    # docs 0.5 §5.4: auditor-days = review × (1+overhead); calendar-days =
    # auditor-days / (auditors × parallel-efficiency); usable = business-days ×
    # 0.80; gate PASSes iff calendar-days ≤ usable capacity.
    (est.auditorDaysTotal, est.parallelEfficiency, est.calendarDaysNeeded,
     est.usableCapacityDays, est.coverageGate) = compute_coverage(
        est.reviewDaysTotal, est.auditors, est.windowBusinessDays,
        overhead=overhead,
    )

    # A zero-work "pass" is a self-contradictory false green-light: when the
    # pre-scan resolved no reviewable code AND no Phase 1 fingerprint supplied a
    # count, calendar-days is 0 and the gate PASSes against any window even
    # though the scope declares files we simply failed to measure. Force the gate
    # to "unknown" so the engagement isn't silently cleared (mirrors the
    # fingerprint-path guard, #1745).
    if (est.coverageGate == "pass" and est.nslocTotal <= 0
            and est.nslocSource != "fingerprint"):
        declared = [s for s in (scope.get("inScope") or []) if isinstance(s, str)]
        if declared:
            est.coverageGate = "unknown"
            est.levers.append(
                f"pre-scan resolved no reviewable code although scope declares "
                f"{len(declared)} in-scope path(s) and no Phase 1 fingerprint was "
                f"supplied — cannot gate coverage; resolve the scope paths or run "
                f"Phase 1 first"
            )

    if est.coverageGate == "unknown" and est.windowBusinessDays <= 0:
        # "unknown" specifically because no engagement window was set (the
        # zero-work case above sets "unknown" while a window exists and carries
        # its own explanatory lever, so don't mislabel it here).
        est.levers.append(
            "no engagement window — set engagement.startDate/endDate to gate")
    elif est.coverageGate == "fail":
        shortfall = round(est.calendarDaysNeeded - est.usableCapacityDays, 2)
        fit = est.calendarDaysNeeded / max(0.01, est.usableCapacityDays)
        est.levers.extend([
            f"calendar-days ({est.calendarDaysNeeded}) exceed usable capacity "
            f"({est.usableCapacityDays}) by ~{shortfall} at {est.auditors} "
            f"auditor(s)",
            f"add auditors: ~{fit:.1f}× current headcount fits the window",
            "or cut scope to the highest-value segments",
        ])

    _log(
        f"nSLOC={est.nslocTotal} ({est.nslocSource}), "
        f"review={est.reviewDaysTotal}d, auditor={est.auditorDaysTotal}d, "
        f"calendar={est.calendarDaysNeeded}d, "
        f"usable={est.usableCapacityDays}d ({est.windowBusinessDays} biz-days), "
        f"gate={est.coverageGate}"
    )
    return est
