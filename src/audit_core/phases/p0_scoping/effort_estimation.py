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
from audit_core.runner import log, save_raw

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
    # ×3.0 is the single largest amplifier in the model, so its alternatives are
    # anchored (#2819): the old unanchored `pairing` fired on the English
    # participles in `// repairing the accounting bug` / `// despairing about
    # gas`, and a bare case-insensitive `Verifier` scored a plain ECDSA
    # `SignatureVerifier` as novel crypto — tripling a segment's review-days off
    # prose. Only ZK-flavoured verifier names (Groth16Verifier, PlonkVerifier,
    # IVerifier, …) count now.
    (re.compile(
        r"\bverify_?proof\b|snarks?\b|\bplonk|\bgroth16\b|\bcircom\b"
        r"|\bpairing\b|ecpairing|\bbn254\b|\bzk[_-]?proof\b|\bIVerifier\b"
        r"|\b(?:zk|snark|plonk|groth16|halo2|stark|nova|risc0|sp1)\w*verifier\b",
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

# Source dirs globbed when the scope declares no explicit ``inScope`` list.
_SOURCE_DIRS: tuple[str, ...] = ("src", "contracts", "solidity", "protocol")

# Cap on a single source read, mirroring ``target_profile._MAX_READ_BYTES``
# (#1749). An in-repo multi-GB blob — or a symlink to one — listed in ``inScope``
# used to be slurped whole into memory by the complexity scan (#2825).
_MAX_READ_BYTES = 5_000_000

# Comment syntax by source extension: ``(line markers, (open, close) blocks)``.
# The Phase 1 counter only knows ``//`` and ``/* */``, so the Vyper/FunC
# extensions ``_EXT_BY_FRAMEWORK`` deliberately globs had their ``#``, ``"""``
# and ``;;`` comment lines counted as logical code — a 17× nSLOC overstatement on
# a comment-heavy Vyper file, straight into the review-day budget (#2807).
_C_STYLE_PROFILE: tuple[tuple[str, ...], tuple[tuple[str, str], ...]] = (
    ("//",), (("/*", "*/"),),
)
_COMMENT_PROFILES: dict[
    str, tuple[tuple[str, ...], tuple[tuple[str, str], ...]]
] = {
    ".vy": (("#",), (('"""', '"""'), ("'''", "'''"))),
    ".fc": ((";;",), (("{-", "-}"),)),
    ".func": ((";;",), (("{-", "-}"),)),
}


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


def _read_capped(path: Path) -> str | None:
    """Read up to ``_MAX_READ_BYTES`` chars of ``path``; ``None`` on OSError."""
    try:
        with path.open("r", errors="replace") as fh:
            return fh.read(_MAX_READ_BYTES)
    except OSError:
        return None


def _profile_for(path: Path) -> tuple[tuple[str, ...], tuple[tuple[str, str], ...]]:
    """Comment syntax for ``path``, defaulting to the C-style ``//`` + ``/* */``."""
    return _COMMENT_PROFILES.get(path.suffix.lower(), _C_STYLE_PROFILE)


def _strip_line(
    line: str,
    closing: str,
    line_markers: tuple[str, ...],
    block_pairs: tuple[tuple[str, str], ...],
) -> tuple[str, str]:
    """Return ``(code outside comments, still-open block delimiter)`` (#2807)."""
    out: list[str] = []
    i, n = 0, len(line)
    while i < n:
        if closing:
            end = line.find(closing, i)
            if end == -1:
                return "".join(out), closing
            i, closing = end + len(closing), ""
            continue
        cut, opener, close_tok = -1, "", ""
        for mark in line_markers:
            pos = line.find(mark, i)
            if pos != -1 and (cut == -1 or pos < cut):
                cut, opener, close_tok = pos, mark, ""
        for open_tok, close in block_pairs:
            pos = line.find(open_tok, i)
            if pos != -1 and (cut == -1 or pos < cut):
                cut, opener, close_tok = pos, open_tok, close
        if cut == -1:
            out.append(line[i:])
            break
        out.append(line[i:cut])
        if not close_tok:  # line comment — the rest of the line is prose
            break
        i, closing = cut + len(opener), close_tok
    return "".join(out), closing


def _count_nsloc_profiled(
    files: list[Path],
    line_markers: tuple[str, ...],
    block_pairs: tuple[tuple[str, str], ...],
) -> int:
    """Count non-blank, non-comment lines under a non-C-style comment syntax."""
    total = 0
    for f in files:
        text = _read_capped(f)
        if text is None:
            continue
        closing = ""  # block-comment state is per file, as in Phase 1
        for line in text.splitlines():
            code, closing = _strip_line(line, closing, line_markers, block_pairs)
            if code.strip():
                total += 1
    return total


def count_nsloc(files: list[Path]) -> int:
    """Non-blank, non-comment logical line count over the in-scope source.

    C-style sources (Solidity/Rust/Cairo/Move/Sway/Tact/Aiken) go through the
    Phase 1 counter so pre-scan and locked estimates agree; the extensions whose
    comment syntax it does not model — hash/docstring-commented Vyper,
    ``;;``-commented FunC — are counted here against their own profile instead
    of having every comment line billed as reviewable code (#2807).
    """
    from audit_core.phases.p1_fingerprinting.surface_scan import (
        _count_nsloc_native,
    )

    c_style: list[Path] = []
    by_suffix: dict[str, list[Path]] = {}
    for f in files:
        suffix = f.suffix.lower()
        if suffix in _COMMENT_PROFILES:
            by_suffix.setdefault(suffix, []).append(f)
        else:
            c_style.append(f)

    total = _count_nsloc_native(c_style) if c_style else 0
    for suffix, group in by_suffix.items():
        line_markers, block_pairs = _COMMENT_PROFILES[suffix]
        total += _count_nsloc_profiled(group, line_markers, block_pairs)
    return total


def _code_text(path: Path) -> str | None:
    """Comment-stripped source for signal matching; ``None`` when unreadable.

    Complexity multipliers are meant to reflect *code*, not prose: matching the
    raw text let an English participle in a comment fire the ×3.0
    novel-crypto-zk factor and triple a segment's review-days (#2819). The read
    is capped, so an oversized in-scope blob can't exhaust memory (#2825).
    """
    text = _read_capped(path)
    if text is None:
        return None
    line_markers, block_pairs = _profile_for(path)
    out: list[str] = []
    closing = ""
    for line in text.splitlines():
        code, closing = _strip_line(line, closing, line_markers, block_pairs)
        out.append(code)
    return "\n".join(out)


def _tier_for(multiplier: float) -> str:
    for threshold, tier in _TIER_BY_MULTIPLIER:
        if multiplier >= threshold:
            return tier
    return "trivial"  # below the ×1.0 baseline → reducing factors only


def _in_scope_files(repo: Path, scope: dict) -> list[Path]:
    """Resolve the in-scope source files, or fall back to source dirs.

    Mirrors the hardened ``target_profile._resolve_source_files`` (#1749), which
    this used to be a weaker copy of. ``inScope`` is untrusted: a non-string
    entry (an object-shaped scope table, a stray ``null``) crashed the whole tool
    on ``repo / entry`` instead of degrading (#2612); a directory entry — what
    competition scope tables actually list — was dropped by the later
    ``is_file()`` gate, collapsing the estimate to 0 nSLOC (#2794); and an
    absolute path or ``..`` traversal escaped the repo and was read and scanned
    (#2825).
    """
    framework = str(_dict(scope.get("target")).get("framework", "")).lower()
    exts = _EXT_BY_FRAMEWORK.get(framework, _DEFAULT_SOURCE_EXTS)
    in_scope = scope.get("inScope")
    if isinstance(in_scope, list) and in_scope:
        repo_root = repo.resolve()
        files: list[Path] = []
        for entry in in_scope:
            if not isinstance(entry, str):
                continue
            candidate = repo / entry
            try:
                resolved = candidate.resolve()
            except OSError:
                continue
            if not resolved.is_relative_to(repo_root):
                continue  # absolute path or ../ traversal escapes the repo
            if resolved.is_dir():
                for ext in exts:
                    files.extend(sorted(resolved.rglob(ext)))
            else:
                files.append(candidate)
        return files

    files = []
    for d in _SOURCE_DIRS:
        src = repo / d
        if src.is_dir():
            for ext in exts:
                files.extend(sorted(src.rglob(ext)))
    return files


def _segment_key(repo: Path, path: Path) -> str:
    """Group files into a review segment by their top-level source subdir.

    A file sitting directly under the source root belongs to a shared "root"
    segment. The old pair of branches both returned ``parts[0]``, so such a file
    became its own single-file segment — and because complexity factors compose
    multiplicatively *within* a segment, byte-identical code scored ×2.0 twice
    when flat in ``src/`` but ×4.0 once under ``src/core/``, i.e. the estimate
    tracked directory nesting rather than the code (#2799).
    """
    try:
        rel = path.resolve().relative_to(repo.resolve())
    except (ValueError, OSError):
        rel = path
    parts = rel.parts
    # Strip a leading src/contracts/ wrapper so segments are meaningful.
    if parts and parts[0] in _SOURCE_DIRS:
        parts = parts[1:]
    return parts[0] if len(parts) >= 2 else "root"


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
            text = _code_text(f)
            if text is None:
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


# ── typed-model (Jev) consumer, row 0.9 (#3712) ─────────────────────────────

#: The base multiplier a typed tier stands for: each tier's lower bound in
#: ``_TIER_BY_MULTIPLIER`` (and ×0.75 for "trivial", which that table reaches
#: only through reducing factors). The codebase-wide reducing factors still
#: multiply in and the product is clamped as before, so the Score is one input
#: to the same deterministic formula, not a replacement for it. (#3768)
_TIER_BASE_MULTIPLIER = {
    "trivial": 0.75, "standard": 1.0, "complex": 1.75, "very-complex": 2.5,
}


def _code_tier(seg: EffortSegment, global_factors: list[tuple[float, str]]) -> str:
    """The keyword tier of *seg*'s CODE: its signals' product before the
    codebase-wide discounts, which grade the engagement and not the code."""
    by_label = {label: mult for _, mult, label in _COMPLEXITY_SIGNALS}
    by_label.setdefault("advanced-math", 2.0)
    discounts = {label for _, label in global_factors}
    product = 1.0
    for label in seg.factors:
        if label not in discounts:
            product *= by_label.get(label, 1.0)
    return _tier_for(min(_MULTIPLIER_CAP, max(_MULTIPLIER_FLOOR, product)))


def apply_segment_tier(seg: EffortSegment, answer, global_factors: list[tuple[float, str]]
                       ) -> str:
    """Grade *seg* from its 0.9 Score. Returns a limitation, or ``""``. Pure-ish.

    The Score grades the segment's code, so it is compared with the keyword
    tier of the code (before the fork / prior-audit discounts). When they
    agree nothing changes, which keeps the estimate of plain code identical
    to today's. When they differ the tier's base multiplier replaces the
    keyword product, the discounts still multiply in, the product is clamped,
    and ``complexityTier`` is derived from it exactly as the keyword path
    derives it. A Score below ``SEGMENT_TIER_CONFIDENCE`` leaves the keyword
    result in place and returns the limitation. The keyword multiplier,
    review-days and factors are kept in ``jev.complexityTier.heuristicValue``.
    Prose "pairing" tripled review-days (#2819); the Score reads the code.
    """
    from audit_core.phases.p0_scoping import jev_p0

    tiers = jev_p0.SEGMENT_TIERS
    level = answer.level()
    tier = tiers[level] if 0 <= level < len(tiers) else ""
    conf = answer.confidence if answer.confidence is not None else 0.0
    heuristic = {"complexityTier": seg.complexityTier, "multiplier": seg.multiplier,
                 "auditorDays": seg.auditorDays, "factors": list(seg.factors)}
    confident = bool(tier) and conf >= jev_p0.SEGMENT_TIER_CONFIDENCE
    applied = confident and tier != _code_tier(seg, global_factors)
    seg.jev["complexityTier"] = jev_p0.stamp(
        answer, heuristic, value=tier if confident else "unknown", applied=applied)
    if not confident:
        return (f"segment {seg.name}: the typed complexity grade was not confident "
                f"({conf:.2f}), so the keyword tier {seg.complexityTier} stands.")
    if not applied:
        return ""
    multiplier = _TIER_BASE_MULTIPLIER[tier]
    for mult, _label in global_factors:
        multiplier *= mult
    multiplier = round(min(_MULTIPLIER_CAP, max(_MULTIPLIER_FLOOR, multiplier)), 4)
    seg.complexityTier = _tier_for(multiplier)
    seg.multiplier = multiplier
    seg.auditorDays = round(seg.nsloc * multiplier / BASELINE_NSLOC_PER_DAY, 2)
    seg.factors = [f"jev-tier:{tier}", *(label for _, label in global_factors)]
    return ""


def _jev_segment_tiers(js, repo: Path, scope: dict, target_profile: dict | None,
                       est: EffortEstimate) -> None:
    """0.9 shell: one Score per segment over its skeletons and flagged bodies."""
    from audit_core.phases.p0_scoping import jev_p0

    contracts = _dict(_dict(_dict(_dict(target_profile).get("selection")).get("jev"))
                      .get("zkOrMathHeavy")).get("contracts")
    math_answers = contracts if isinstance(contracts, dict) else {}
    by_segment: dict[str, list[str]] = {}
    for f in _in_scope_files(repo, scope):
        p = f if isinstance(f, Path) else Path(f)
        if not p.is_file():
            continue
        try:
            rel = str(p.resolve().relative_to(repo.resolve()))
        except (ValueError, OSError):
            continue
        by_segment.setdefault(_segment_key(repo, p), []).append(rel)
    items, segs = [], []
    for seg in est.segments:
        files = []
        for rel in by_segment.get(seg.name, []):
            text = jev_p0.read_text(repo, rel)
            st = jev_p0.file_skeleton(repo, rel, text)
            if "skeleton" not in st or text is None:
                continue
            st["flaggedFunctions"] = jev_p0.flagged_bodies(text)
            if rel in math_answers:
                st["mathHeavy"] = math_answers[rel]
            files.append(st)
        if not files:
            continue
        items.append(({"segment": seg.name, "files": files},
                      {"tier": jev_p0.SEGMENT_TIER}))
        segs.append(seg)
    results = js.ask_many(items, consumers=[
        f"p0_scoping/effort-estimate.json#segments[{seg.name}].complexityTier"
        for seg in segs])
    global_factors = _codebase_factors(target_profile)
    limits = []
    for seg, res in zip(segs, results, strict=True):
        ans = res.get("tier")
        if ans is None:
            seg.jev["complexityTier"] = {"heuristicValue": seg.complexityTier,
                                         "skippedReason": res.skippedReason}
            continue
        limit = apply_segment_tier(seg, ans, global_factors)
        if limit:
            limits.append(limit)
    if limits:
        est.notes = " ".join(filter(None, [est.notes, *limits]))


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
    """Calendar days in the *inclusive* engagement window, if both dates present.

    Inclusive to agree with ``_business_days`` (#3032): the exclusive count made
    a single-day engagement report ``windowDays=0`` next to
    ``windowBusinessDays=1``, two contradictory numbers in the client-facing
    terms that ``rules_of_engagement`` reads side by side.
    """
    dates = _window_dates(scope)
    return (dates[1] - dates[0]).days + 1 if dates else 0


def _business_days(scope: dict) -> int:
    """Count weekdays (Mon–Fri) in the inclusive engagement window (docs §5.4).

    The coverage gate is measured in usable *business* days, not raw calendar
    days — a 10-calendar-day window spanning a weekend is not 10 review-days.

    Closed-form rather than a day-by-day walk (#2786): the old loop was O(window)
    and raised an unhandled ``OverflowError`` when the cursor stepped past
    ``date.max``, aborting the tool on the schema-valid open-ended sentinel
    ``endDate: "9999-12-31"``.
    """
    dates = _window_dates(scope)
    if not dates:
        return 0
    d0, d1 = dates
    total = (d1 - d0).days + 1
    full_weeks, rem = divmod(total, 7)
    return full_weeks * 5 + sum(
        1 for i in range(rem) if (d0.weekday() + i) % 7 < 5)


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
    # Overhead is additive slack on top of review, so it can never be negative.
    # ``--overhead -2`` (argparse has no bounds) used to produce negative
    # auditor-days and calendar-days and hence an automatic PASS on any window,
    # with the report printing "review × -1.00" (#3037).
    overhead = max(0.0, overhead)
    auditor_days = round(review_days * (1 + overhead), 2)
    eff = _parallel_efficiency(auditors)
    calendar_days = round(auditor_days / (auditors * eff), 2)
    usable = round(window_business_days * _USABLE_FRACTION, 2)
    if window_business_days <= 0:
        gate = "unknown"
    else:
        gate = "pass" if calendar_days <= usable else "fail"
    return auditor_days, eff, calendar_days, usable, gate


def _zero_work_lever(scope: dict, est: EffortEstimate) -> str:
    """Diagnostic for a coverage gate that would otherwise PASS on 0 review-days.

    Names the actual reason the size axis came out empty so the operator can fix
    it, instead of the artifact reading as a clean green-light (#2615).
    """
    if est.nslocTotal > 0:
        return (
            f"gate would PASS on 0 review-days although the model counted "
            f"{est.nslocTotal} nSLOC ({est.nslocSource}). The size and effort "
            f"axes contradict each other, so coverage cannot be gated"
        )
    in_scope = scope.get("inScope")
    entries = in_scope if isinstance(in_scope, list) else []
    if entries:
        declared = [s for s in entries if isinstance(s, str)]
        if declared:
            return (
                f"pre-scan resolved no reviewable code although scope declares "
                f"{len(declared)} in-scope path(s). Cannot gate coverage. "
                f"Resolve the scope paths or run Phase 1 first"
            )
        return (
            f"scope.inScope holds {len(entries)} entry/entries but none is a "
            f"path string. Cannot gate coverage. Fix the scope table"
        )
    return (
        "no inScope declared and the fallback glob found no source under "
        f"{'/'.join(_SOURCE_DIRS)}. Cannot gate coverage. Point the scope at "
        "the real source root or run Phase 1 first"
    )


def _render_summary(est: EffortEstimate) -> str:
    """A human-readable digest for ``raw/`` — deliberately *not* the JSON
    artefact (the caller owns the canonical ``effort-estimate.json`` write)."""
    lines = [
        "Phase 0.5: effort estimate (nSLOC × complexity)",
        "",
        f"nSLOC total               : {est.nslocTotal} ({est.nslocSource})",
        f"baseline nSLOC/auditor-day: {est.baselineNslocPerDay}",
        f"segments                  : {len(est.segments)}",
    ]
    for s in est.segments:
        lines.append(
            f"  - {s.name}  {s.nsloc} nSLOC  ×{s.multiplier} "
            f"[{s.complexityTier}]  {s.auditorDays}d"
            + (f"  ({', '.join(s.factors)})" if s.factors else "")
        )
    lines.extend([
        f"review-days               : {est.reviewDaysTotal}",
        f"auditor-days              : {est.auditorDaysTotal} "
        f"(review × {1 + est.overheadFraction:.2f})",
        f"calendar-days needed      : {est.calendarDaysNeeded} "
        f"({est.auditors} auditor(s), efficiency {est.parallelEfficiency})",
        f"usable capacity           : {est.usableCapacityDays}d of "
        f"{est.windowBusinessDays} business day(s) / {est.windowDays} calendar",
        f"coverage gate             : {est.coverageGate.upper()}",
        f"levers                    : {len(est.levers)}",
    ])
    for lever in est.levers:
        lines.append(f"  - {lever}")
    return "\n".join(lines) + "\n"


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
    output_dir:
        Phase-0 output directory. Both wrappers already pass it, but it was
        accepted and never read *and* never documented, so nothing said whether
        it was inert on purpose (#3122). It now carries the same meaning as in
        the sibling 0.B runner: a human-readable segment digest is written to
        ``<output_dir>/raw/effort-estimate-summary.txt``. ``None`` writes no
        digest; the caller still owns the canonical ``effort-estimate.json``.
    """
    _log("starting effort estimate")
    est = EffortEstimate(baselineNslocPerDay=BASELINE_NSLOC_PER_DAY)
    est.auditors = max(1, auditors)
    # Clamp here too, so the artifact records the overhead actually applied
    # rather than the negative one the caller passed (#3037).
    if overhead < 0:
        est.levers.append(
            f"overhead {overhead} is negative, so it is clamped to 0.0. Overhead is "
            f"additive slack on review time, so it cannot reduce auditor-days"
        )
        overhead = 0.0
    est.overheadFraction = overhead

    est.segments = build_segments(repo, scope, target_profile)
    # 0.9: a typed Score per segment grades its complexity tier; the keyword
    # multiplier stays beside it and the review-days formula is unchanged.
    # Off without TYPESAFE_API_KEY. (#3768)
    from audit_core.phases.p0_scoping import jev_p0

    with jev_p0.session(output_dir) as js:
        if js.enabled:
            _jev_segment_tiers(js, repo, scope, target_profile, est)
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
                f"count ({fp_nsloc}). Re-open the scope conversation"
            )
    else:
        est.nslocTotal = prescan_nsloc
        est.nslocSource = "pre-scan"

    # Aggregate the *unrounded* per-segment review-days and round once at the
    # end; ``EffortSegment.auditorDays`` stays rounded for display only. Rounding
    # each segment to 2 dp first threw the total away on small segments — a
    # 4-nSLOC segment rounded to 0.0 days, and the fingerprint rescale below then
    # multiplied 0.0 by anything, PASSing the gate on a 20 000-nSLOC target
    # (#2609) — and on larger ones the residual was amplified by the scale
    # factor, so *adding* in-scope code could lower the estimate by 40% (#2813).
    review_days_exact = sum(
        s.nsloc * s.multiplier / BASELINE_NSLOC_PER_DAY for s in est.segments)
    est.reviewDaysTotal = round(review_days_exact, 2)
    if est.nslocSource == "fingerprint" and fp_nsloc:
        if prescan_nsloc:
            # Fingerprint nSLOC differs from the segment sum: scale review days
            # so the total tracks the authoritative count while preserving the
            # complexity mix.
            est.reviewDaysTotal = round(
                review_days_exact * fp_nsloc / prescan_nsloc, 2)
        else:
            # Pre-scan resolved zero in-scope files (a non-Solidity target the
            # fallback glob can't see, or inScope paths that don't resolve at
            # ``repo / f``) yet Phase 1 counted real code. Derive a flat ×1.0
            # estimate off the authoritative count instead of leaving review
            # days at 0 — otherwise the coverage gate green-lights the
            # engagement with a self-contradictory false PASS (#1745).
            est.reviewDaysTotal = round(fp_nsloc / BASELINE_NSLOC_PER_DAY, 2)
            est.levers.append(
                f"degraded estimate: pre-scan resolved no in-scope files. "
                f"Review-days derived flat from the Phase 1 nSLOC ({fp_nsloc}) "
                f"at ×1.0 complexity. Resolve the scope paths for a per-segment "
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

    # A zero-work "pass" is a self-contradictory false green-light: calendar-days
    # is 0, so the gate clears any window even though we simply failed to measure
    # the code. Force "unknown" for *every* such case and vary only the
    # diagnostic. The old guard fired only when ``inScope`` was declared — a repo
    # whose sources sit outside src/contracts/solidity/protocol with no inScope
    # was cleared silently, with no levers at all (#2615) — and skipped the
    # fingerprint path entirely, so a mis-declared scope on a large target slipped
    # through as well (#2609).
    if est.coverageGate == "pass" and est.reviewDaysTotal <= 0:
        est.coverageGate = "unknown"
        est.levers.append(_zero_work_lever(scope, est))

    if est.coverageGate == "unknown" and est.windowBusinessDays <= 0:
        # "unknown" specifically because no engagement window was set (the
        # zero-work case above sets "unknown" while a window exists and carries
        # its own explanatory lever, so don't mislabel it here).
        est.levers.append(
            "no engagement window: set engagement.startDate/endDate to gate")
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

    # Persist the digest only once the estimate is final — the gate and levers
    # above are part of what makes it worth reading (#3122). The digest is
    # ancillary to the estimate, so an unwritable output dir degrades to "no
    # digest" rather than throwing the computed estimate away.
    if output_dir is not None:
        try:
            save_raw(output_dir, "effort-estimate-summary", _render_summary(est))
        except OSError as exc:
            _log(f"could not write raw digest to {output_dir}: {exc}")

    _log(
        f"nSLOC={est.nslocTotal} ({est.nslocSource}), "
        f"review={est.reviewDaysTotal}d, auditor={est.auditorDaysTotal}d, "
        f"calendar={est.calendarDaysNeeded}d, "
        f"usable={est.usableCapacityDays}d ({est.windowBusinessDays} biz-days), "
        f"gate={est.coverageGate}"
    )
    return est
