"""
Phase 3.2.1 — Triage Workflow

Sorts, deduplicates, and classifies raw static-analysis findings
into confirmed leads, suspicious items, and dismissed false positives.

→ writes ``triage.json``
"""

from __future__ import annotations

from pathlib import Path

from audit_core.models import (
    ConfirmedLead,
    DismissedItem,
    ExtraReviewTarget,
    SuspiciousItem,
    Triage,
)
from audit_core.runner import log, save_raw

PHASE = "3.2.1"


def _log(msg: str) -> None:
    log(PHASE, msg)


# ── DASP-10 classification ─────────────────────────────────────────────────

#: DASP-10 vulnerability categories mapped from detector keywords.
_DASP_10: list[tuple[str, list[str]]] = [
    ("DASP-1: Reentrancy", [
        "reentrancy", "reentrant", "read-only-reentrancy",
    ]),
    ("DASP-2: Access Control", [
        "missing-auth", "unprotected", "suicidal", "tx-origin",
        "access-control", "authorization", "privilege",
    ]),
    ("DASP-3: Arithmetic", [
        "overflow", "underflow", "divide-before-multiply",
        "precision", "rounding",
    ]),
    ("DASP-4: Unchecked Returns", [
        "unused-return", "unchecked-send", "unchecked-lowlevel",
        "unchecked-call",
    ]),
    ("DASP-5: Denial of Service", [
        "dos", "gas-limit", "unbounded-loop", "unbounded",
    ]),
    ("DASP-6: Bad Randomness", [
        "weak-prng", "blockhash", "randomness",
    ]),
    ("DASP-7: Front-Running", [
        "front-running", "sandwich", "mev",
    ]),
    ("DASP-8: Time Manipulation", [
        "timestamp", "block-number", "block.timestamp",
    ]),
    ("DASP-9: Short Addresses", [
        "short-address", "calldata",
    ]),
    ("DeFi-1: Flash Loan Manipulation", [
        "flash-loan", "flashloan", "flash-mint", "callback-manipulation",
    ]),
    ("DeFi-2: Oracle Manipulation", [
        "oracle", "price-manipulation", "stale-price", "twap",
        "spot-price", "oracle-manipulation",
    ]),
    ("DeFi-3: Governance Manipulation", [
        "governance", "vote-manipulation", "flash-governance",
        "proposal", "quorum",
    ]),
    ("DeFi-4: Cross-Chain / L2", [
        "cross-chain", "bridge", "sequencer", "l2",
        "message-replay", "relayer",
    ]),
]


def classify_dasp10(detector: str) -> str:
    """Map a detector name to a DASP-10 category.

    Returns the DASP-10 label or ``"DASP-10: Unknown"`` if no match.
    """
    det_lower = detector.lower()
    for label, keywords in _DASP_10:
        for kw in keywords:
            if kw in det_lower:
                return label
    return "DASP-10: Unknown"


# ── SARIF ingest ───────────────────────────────────────────────────────────


def ingest_sarif_runs(static_analysis: dict) -> list[dict]:
    """Find any SARIF-format runs and re-parse them.

    Returns a list of extra finding dicts extracted from SARIF runs
    that may have been stored in ``static_analysis["sarifFiles"]``.
    """
    from audit_core.phases.p3_automated_triage.custom_pattern_matching import (
        parse_sarif,
    )
    extras: list[dict] = []
    for sarif_raw in static_analysis.get("sarifFiles", []):
        for finding in parse_sarif(sarif_raw):
            extras.append({
                "detector": finding.detector,
                "severity": finding.severity,
                "file": finding.file,
                "line": finding.line,
                "description": finding.description,
                "confidence": finding.confidence,
                "tool": "sarif-import",
            })
    return extras


# ── severity ordering ─────────────────────────────────────────────────────

_SEVERITY_ORDER: dict[str, int] = {
    "high": 0,
    "medium": 1,
    "low": 2,
    "informational": 3,
    "info": 3,
    "optimization": 4,
    "warning": 2,
    "error": 0,
}


def _severity_rank(severity: str) -> int:
    """Return sort rank for a severity string (lower = more severe)."""
    return _SEVERITY_ORDER.get(severity.lower().strip(), 5)


# ── root-cause correlation grouping ────────────────────────────────────────

def assign_correlation_groups(
    confirmed: list[ConfirmedLead],
    suspicious: list[SuspiciousItem],
) -> None:
    """Assign ``correlationGroup`` to findings that share (file, DASP category).

    Findings in the same file with the same vulnerability category are
    likely related to the same root cause (e.g. Slither ``reentrancy-eth``
    and ``reentrancy-no-eth`` on ``Vault.sol``).  The group ID is
    ``<file>:<DASP-category>``, allowing downstream phases to collapse
    correlated findings.

    Mutates the input lists in-place.
    """
    from collections import Counter

    pair_counter: Counter[str] = Counter()
    # Count occurrences per (file, category)
    for item in (*confirmed, *suspicious):
        cat = item.category
        f = item.file
        if cat and f and cat != "DASP-10: Unknown":
            pair_counter[f"{f}:{cat}"] += 1

    # Only assign groups where 2+ findings share the same (file, category)
    multi_groups = {k for k, v in pair_counter.items() if v >= 2}

    for item in (*confirmed, *suspicious):
        key = f"{item.file}:{item.category}"
        if key in multi_groups:
            item.correlationGroup = key


# ── flatten & sort ─────────────────────────────────────────────────────────

def _flatten_findings(static_analysis: dict) -> list[dict]:
    """Flatten all runs[].findings[] into a single list with tool tag."""
    findings: list[dict] = []
    for run_entry in static_analysis.get("runs", []):
        tool = run_entry.get("tool", "")
        for f in run_entry.get("findings", []):
            entry = dict(f)
            entry["tool"] = tool
            findings.append(entry)
    return findings


def sort_findings(findings: list[dict]) -> list[dict]:
    """Sort findings by severity (High → Medium → Low → Info)."""
    return sorted(findings, key=lambda f: _severity_rank(f.get("severity", "")))


# ── deduplication ──────────────────────────────────────────────────────────

def deduplicate_findings(findings: list[dict]) -> list[dict]:
    """Deduplicate findings by (detector, file, line).

    When multiple tools report the same root cause, keep the one
    with the highest severity.
    """
    seen: dict[tuple[str, str, int], dict] = {}
    for f in findings:
        key = (f.get("detector", ""), f.get("file", ""), f.get("line", 0))
        if key in seen:
            existing = seen[key]
            if _severity_rank(f.get("severity", "")) < _severity_rank(
                existing.get("severity", "")
            ):
                seen[key] = f
        else:
            seen[key] = f
    return list(seen.values())


# ── false positive classification ──────────────────────────────────────────

#: Patterns that are likely false positives — (detector_substring, file/context pattern)
_FP_RULES: list[tuple[str, str, str]] = [
    # (detector pattern, file/context pattern, reason)
    ("reentrancy", "view", "Reentrancy on view function — no state mutation"),
    ("reentrancy", "nonreentrant", "Reentrancy with nonReentrant guard"),
    ("uninitialized", "default", "Uninitialized variable with default-is-correct"),
    ("unused-return", "", "Unused return value on known-safe call"),
    ("strict-equality", "enum", "Strict equality on enum comparison — exact by design"),
    ("missing-zero-check", "constructor", "Missing zero-address check in constructor — deployer controls input"),
    ("constable-states", "", "State variable could be constant — informational"),
    ("naming-convention", "", "Naming convention violation — style only"),
    ("solc-version", "", "Compiler version pragma — informational"),
    ("dead-code", "", "Dead code detection — informational"),
    ("pragma", "", "Pragma-related finding — informational"),
    ("assembly", "", "Inline assembly usage — flagged but may be intentional"),
]

_TEST_PATH_SEGMENTS = ("test/", "tests/", "test_", ".t.sol", "mock/", "mocks/",
                       "Mock", "script/", "scripts/")


def _is_test_file(file_path: str) -> bool:
    """Check if a file path looks like a test/mock file."""
    return any(seg in file_path for seg in _TEST_PATH_SEGMENTS)


def _match_fp_rule(finding: dict) -> str | None:
    """Return dismissal reason if the finding matches a known FP pattern."""
    detector = finding.get("detector", "").lower()
    description = finding.get("description", "").lower()
    file_path = finding.get("file", "").lower()
    combined = f"{detector} {description} {file_path}"

    for det_pattern, ctx_pattern, reason in _FP_RULES:
        if det_pattern and det_pattern not in detector:
            continue
        if ctx_pattern and ctx_pattern not in combined:
            continue
        return reason

    return None


def _is_informational(finding: dict) -> bool:
    """Check if a finding is informational/optimization severity."""
    sev = finding.get("severity", "").lower().strip()
    return sev in ("informational", "info", "optimization")


# ── risk cluster matching ──────────────────────────────────────────────────

def _matches_risk_cluster(finding: dict, risk_clusters: list[dict]) -> str:
    """Return the name of a matching risk cluster, or empty string."""
    if not risk_clusters:
        return ""

    detector = finding.get("detector", "").lower()
    description = finding.get("description", "").lower()
    combined = f"{detector} {description}"

    for rc in risk_clusters:
        name = rc.get("name", "")
        keywords = rc.get("keywords", [])
        # Match by name or keywords
        if name.lower() in combined:
            return name
        for kw in keywords:
            if kw.lower() in combined:
                return name

    return ""


# ── zero coverage check ──────────────────────────────────────────────────

def _is_zero_coverage(finding: dict, zero_coverage_files: list[str]) -> bool:
    """Check if the finding is in a zero-coverage file."""
    if not zero_coverage_files:
        return False
    file_path = finding.get("file", "")
    return any(zc in file_path or file_path in zc for zc in zero_coverage_files)


# ── review queue matching ────────────────────────────────────────────────

def _is_critical_function(finding: dict, review_queue: list[dict]) -> bool:
    """Check if the finding affects a function in the review queue."""
    if not review_queue:
        return False
    file_path = finding.get("file", "")
    for entry in review_queue:
        rq_file = entry.get("file", entry.get("contract", ""))
        if rq_file and rq_file in file_path:
            return True
    return False


# ── orchestrator ───────────────────────────────────────────────────────────

def run_triage_workflow(
    static_analysis: dict,
    threat_model: dict,
    fingerprint: dict,
    attack_surface: dict,
    *,
    output_dir: Path | None = None,
) -> Triage:
    """Phase 3.2.1 — triage workflow.

    Sorts and deduplicates raw findings, then classifies them into:
    - **confirmedLeads**: matches risk cluster or critical function
    - **suspicious**: high/medium severity, no clear FP match
    - **dismissed**: matches a known false-positive pattern
    - **extraReviewTargets**: findings in files not on the review queue

    Returns a :class:`Triage`.
    """
    _log("starting triage workflow")

    # ── flatten & sort & dedup ──────────────────────────────────────────
    raw = _flatten_findings(static_analysis)

    # Ingest any SARIF runs stored alongside the static analysis
    raw.extend(ingest_sarif_runs(static_analysis))

    _log(f"raw findings: {len(raw)}")

    sorted_findings = sort_findings(raw)
    deduped = deduplicate_findings(sorted_findings)
    _log(f"after dedup: {len(deduped)} (removed {len(raw) - len(deduped)} duplicates)")

    # ── DASP-10 tag each finding ────────────────────────────────────────
    for f in deduped:
        f["dasp10"] = classify_dasp10(f.get("detector", ""))

    # ── gather context ──────────────────────────────────────────────────
    risk_clusters = threat_model.get("riskClusters", [])
    review_queue = threat_model.get("reviewQueue", [])
    zero_coverage = (
        attack_surface.get("testCoverage", {}).get("zeroCoverage", [])
        or fingerprint.get("testCoverage", {}).get("zeroCoverage", [])
    )

    # Files already on the review queue
    rq_files = set()
    for rq in review_queue:
        f = rq.get("file", rq.get("contract", ""))
        if f:
            rq_files.add(f)

    # ── classify findings ───────────────────────────────────────────────
    confirmed: list[ConfirmedLead] = []
    suspicious: list[SuspiciousItem] = []
    dismissed: list[DismissedItem] = []
    extra_targets: set[str] = set()

    for f in deduped:
        file_path = f.get("file", "")

        # 1. Dismiss test/mock files
        if _is_test_file(file_path):
            dismissed.append(DismissedItem(
                detector=f.get("detector", ""),
                file=file_path,
                line=f.get("line", 0),
                dismissalReason="Finding in test/mock file",
            ))
            continue

        # 2. Check known FP patterns
        fp_reason = _match_fp_rule(f)
        if fp_reason and _is_informational(f):
            dismissed.append(DismissedItem(
                detector=f.get("detector", ""),
                file=file_path,
                line=f.get("line", 0),
                dismissalReason=fp_reason,
            ))
            continue

        # 3. Check risk cluster match
        cluster = _matches_risk_cluster(f, risk_clusters)

        # 4. Check zero coverage
        in_zero_cov = _is_zero_coverage(f, zero_coverage)

        # 5. Check critical function
        is_critical = _is_critical_function(f, review_queue)

        # Classify
        sev_rank = _severity_rank(f.get("severity", ""))
        dasp_category = f.get("dasp10", "")

        if cluster or (is_critical and sev_rank <= 1):
            reason_parts = []
            if cluster:
                reason_parts.append(f"matches risk cluster '{cluster}'")
            if is_critical:
                reason_parts.append("affects critical function")
            if in_zero_cov:
                reason_parts.append("in zero-coverage area")
            confirmed.append(ConfirmedLead(
                detector=f.get("detector", ""),
                file=file_path,
                line=f.get("line", 0),
                matchesRiskCluster=cluster,
                reason="; ".join(reason_parts),
                category=dasp_category,
            ))
        elif sev_rank <= 1:
            # High/Medium without cluster match — suspicious
            reason = f"high/medium finding"
            if in_zero_cov:
                reason += " in zero-coverage area — can't dismiss"
            suspicious.append(SuspiciousItem(
                detector=f.get("detector", ""),
                file=file_path,
                line=f.get("line", 0),
                reason=reason,
                category=dasp_category,
            ))
        elif fp_reason:
            dismissed.append(DismissedItem(
                detector=f.get("detector", ""),
                file=file_path,
                line=f.get("line", 0),
                dismissalReason=fp_reason,
            ))
        elif _is_informational(f):
            dismissed.append(DismissedItem(
                detector=f.get("detector", ""),
                file=file_path,
                line=f.get("line", 0),
                dismissalReason="Informational/optimization — low priority",
            ))
        else:
            # Low severity, no FP match — suspicious
            reason = "low severity, no clear FP match"
            if in_zero_cov:
                reason += " — in zero-coverage area"
            suspicious.append(SuspiciousItem(
                detector=f.get("detector", ""),
                file=file_path,
                line=f.get("line", 0),
                reason=reason,
                category=dasp_category,
            ))

        # Track extra review targets — files not on existing review queue
        if file_path and file_path not in rq_files:
            extra_targets.add(file_path)

    # Build extra review target entries
    extra_review: list[ExtraReviewTarget] = []
    for fp in sorted(extra_targets):
        extra_review.append(ExtraReviewTarget(
            file=fp,
            function="",
            reason="scanner found findings in file not on review queue",
        ))

    # ── root-cause correlation ──────────────────────────────────────────
    assign_correlation_groups(confirmed, suspicious)

    _log(
        f"classified: {len(confirmed)} confirmed, "
        f"{len(suspicious)} suspicious, {len(dismissed)} dismissed, "
        f"{len(extra_review)} extra targets"
    )

    result = Triage(
        confirmedLeads=confirmed,
        suspicious=suspicious,
        dismissed=dismissed,
        extraReviewTargets=extra_review,
    )

    # ── save summary ────────────────────────────────────────────────────
    summary_lines = [
        "=== Phase 3.2.1 — Triage Workflow ===",
        "",
        f"Raw findings: {len(raw)}",
        f"After dedup: {len(deduped)}",
        f"Confirmed leads: {len(confirmed)}",
        f"Suspicious: {len(suspicious)}",
        f"Dismissed: {len(dismissed)}",
        f"Extra review targets: {len(extra_review)}",
        "",
        "--- Confirmed Leads ---",
    ]
    for c in confirmed:
        summary_lines.append(f"  [{c.detector}] {c.file}:{c.line} — {c.reason}")
    summary_lines.append("")
    summary_lines.append("--- Suspicious ---")
    for s in suspicious:
        summary_lines.append(f"  [{s.detector}] {s.file}:{s.line} — {s.reason}")
    summary_lines.append("")
    summary_lines.append("--- Dismissed ---")
    for d in dismissed:
        summary_lines.append(
            f"  [{d.detector}] {d.file}:{d.line} — {d.dismissalReason}"
        )
    summary_lines.append("")
    save_raw(output_dir, "phase-3.2.1-summary", "\n".join(summary_lines))

    return result
