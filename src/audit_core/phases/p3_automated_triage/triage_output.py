"""
Phase 3.2.4 — Triage Output

Final aggregation of the triage pipeline (3.2.1 → 3.2.2 → 3.2.3).
Validates the triage structure, generates a human-readable summary
report, and produces the final ``triage.json`` consumed by
Phase 4 (manual review) and Phase 5 (dynamic testing).

→ writes final ``triage.json`` and ``triage-summary.md``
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

PHASE = "3.2.4"


def _log(msg: str) -> None:
    log(PHASE, msg)


# ── validation ─────────────────────────────────────────────────────────────

def validate_triage(triage: dict) -> list[str]:
    """Validate triage structure.  Returns a list of warning strings."""
    warnings: list[str] = []

    for key in ("confirmedLeads", "suspicious", "dismissed", "extraReviewTargets"):
        if key not in triage:
            warnings.append(f"missing key: {key}")
        elif not isinstance(triage[key], list):
            warnings.append(f"{key} is not a list")

    for i, c in enumerate(triage.get("confirmedLeads", [])):
        if not isinstance(c, dict):
            continue
        if not c.get("detector"):
            warnings.append(f"confirmedLeads[{i}] missing detector")
        if not c.get("file"):
            warnings.append(f"confirmedLeads[{i}] missing file")
        if not c.get("reason"):
            warnings.append(f"confirmedLeads[{i}] missing reason")

    for i, s in enumerate(triage.get("suspicious", [])):
        if not isinstance(s, dict):
            continue
        if not s.get("detector"):
            warnings.append(f"suspicious[{i}] missing detector")
        if not s.get("file"):
            warnings.append(f"suspicious[{i}] missing file")

    for i, d in enumerate(triage.get("dismissed", [])):
        if not isinstance(d, dict):
            continue
        if not d.get("detector"):
            warnings.append(f"dismissed[{i}] missing detector")
        if not d.get("dismissalReason"):
            warnings.append(f"dismissed[{i}] missing dismissalReason")

    for i, e in enumerate(triage.get("extraReviewTargets", [])):
        if not isinstance(e, dict):
            continue
        if not e.get("file"):
            warnings.append(f"extraReviewTargets[{i}] missing file")

    return warnings


# ── statistics ─────────────────────────────────────────────────────────────

def compute_stats(triage: Triage) -> dict:
    """Compute summary statistics from a Triage object."""
    confirmed = triage.confirmedLeads
    suspicious = triage.suspicious
    dismissed = triage.dismissed
    extra = triage.extraReviewTargets

    total = len(confirmed) + len(suspicious) + len(dismissed)

    # Unique files across all categories
    files: set[str] = set()
    for c in confirmed:
        if c.file:
            files.add(c.file)
    for s in suspicious:
        if s.file:
            files.add(s.file)
    for d in dismissed:
        if d.file:
            files.add(d.file)

    # Unique detectors
    detectors: set[str] = set()
    for c in confirmed:
        if c.detector:
            detectors.add(c.detector)
    for s in suspicious:
        if s.detector:
            detectors.add(s.detector)
    for d in dismissed:
        if d.detector:
            detectors.add(d.detector)

    # Risk clusters matched
    risk_clusters: set[str] = set()
    for c in confirmed:
        if c.matchesRiskCluster:
            risk_clusters.add(c.matchesRiskCluster)

    fp_rate = len(dismissed) / total * 100 if total else 0.0

    # Per-detector hit rates
    detector_stats: dict[str, dict[str, int]] = {}
    for c in confirmed:
        det = c.detector
        if det:
            detector_stats.setdefault(det, {"confirmed": 0, "suspicious": 0, "dismissed": 0})
            detector_stats[det]["confirmed"] += 1
    for s in suspicious:
        det = s.detector
        if det:
            detector_stats.setdefault(det, {"confirmed": 0, "suspicious": 0, "dismissed": 0})
            detector_stats[det]["suspicious"] += 1
    for di in dismissed:
        det = di.detector
        if det:
            detector_stats.setdefault(det, {"confirmed": 0, "suspicious": 0, "dismissed": 0})
            detector_stats[det]["dismissed"] += 1

    detector_hit_rates: dict[str, dict] = {}
    for det, counts in sorted(detector_stats.items()):
        det_total = counts["confirmed"] + counts["suspicious"] + counts["dismissed"]
        precision = (
            counts["confirmed"] / det_total * 100 if det_total else 0.0
        )
        detector_hit_rates[det] = {
            **counts,
            "total": det_total,
            "precision": round(precision, 1),
        }

    return {
        "totalFindings": total,
        "confirmedLeads": len(confirmed),
        "suspicious": len(suspicious),
        "dismissed": len(dismissed),
        "extraReviewTargets": len(extra),
        "uniqueFiles": len(files),
        "uniqueDetectors": len(detectors),
        "riskClustersMatched": sorted(risk_clusters),
        "falsePositiveRate": round(fp_rate, 1),
        "detectorHitRates": detector_hit_rates,
    }


# ── markdown report ────────────────────────────────────────────────────────

def generate_summary_report(triage: Triage, stats: dict) -> str:
    """Generate a human-readable markdown summary report."""
    lines: list[str] = []
    lines.append("# Scanner Triage Summary")
    lines.append("")
    lines.append("## Statistics")
    lines.append("")
    lines.append(f"- **Total findings processed**: {stats['totalFindings']}")
    lines.append(f"- **Confirmed leads**: {stats['confirmedLeads']}")
    lines.append(f"- **Suspicious**: {stats['suspicious']}")
    lines.append(f"- **Dismissed (false positives)**: {stats['dismissed']}")
    lines.append(f"- **Extra review targets**: {stats['extraReviewTargets']}")
    lines.append(f"- **Unique files affected**: {stats['uniqueFiles']}")
    lines.append(f"- **Unique detectors**: {stats['uniqueDetectors']}")
    lines.append(f"- **False positive rate**: {stats['falsePositiveRate']}%")
    if stats["riskClustersMatched"]:
        lines.append(
            f"- **Risk clusters matched**: {', '.join(stats['riskClustersMatched'])}"
        )
    lines.append("")

    # Per-detector hit rates
    hit_rates = stats.get("detectorHitRates", {})
    if hit_rates:
        lines.append("## Per-Detector Hit Rates")
        lines.append("")
        lines.append("| Detector | Confirmed | Suspicious | Dismissed | Total | Precision |")
        lines.append("|----------|-----------|------------|-----------|-------|-----------|")
        for det, hr in hit_rates.items():
            lines.append(
                f"| {det} | {hr['confirmed']} | {hr['suspicious']} | "
                f"{hr['dismissed']} | {hr['total']} | {hr['precision']}% |"
            )
        lines.append("")

    # Confirmed leads
    lines.append("## Confirmed Leads (add to manual review queue)")
    lines.append("")
    if triage.confirmedLeads:
        for i, c in enumerate(triage.confirmedLeads, 1):
            cluster = f", matches risk cluster {c.matchesRiskCluster}" if c.matchesRiskCluster else ""
            cat = f" [{c.category}]" if c.category else ""
            conf = f" (confidence: {c.confidence})" if c.confidence else ""
            lines.append(
                f"{i}. [Detector: {c.detector}] [{c.file}:{c.line}] — "
                f"{c.reason}{cluster}{cat}{conf}"
            )
    else:
        lines.append("_No confirmed leads._")
    lines.append("")

    # Suspicious
    lines.append("## Suspicious (needs manual verification)")
    lines.append("")
    if triage.suspicious:
        for i, s in enumerate(triage.suspicious, 1):
            cat = f" [{s.category}]" if s.category else ""
            conf = f" (confidence: {s.confidence})" if s.confidence else ""
            lines.append(
                f"{i}. [Detector: {s.detector}] [{s.file}:{s.line}] — {s.reason}{cat}{conf}"
            )
    else:
        lines.append("_No suspicious items._")
    lines.append("")

    # Dismissed
    lines.append("## Dismissed (false positives)")
    lines.append("")
    if triage.dismissed:
        for i, d in enumerate(triage.dismissed, 1):
            lines.append(
                f"{i}. [Detector: {d.detector}] [{d.file}:{d.line}] — "
                f"{d.dismissalReason}"
            )
    else:
        lines.append("_No dismissed items._")
    lines.append("")

    # Extra review targets
    lines.append("## Extra Review Targets (scanner found something fingerprinting missed)")
    lines.append("")
    if triage.extraReviewTargets:
        for i, e in enumerate(triage.extraReviewTargets, 1):
            fn = f" → {e.function}" if e.function else ""
            lines.append(f"{i}. [{e.file}{fn}] — {e.reason}")
    else:
        lines.append("_No extra review targets._")
    lines.append("")

    # Notes
    if triage.notes:
        lines.append("## Notes")
        lines.append("")
        lines.append(triage.notes)
        lines.append("")

    return "\n".join(lines)


# ── review queue merge ─────────────────────────────────────────────────────

def build_review_queue_additions(triage: Triage) -> list[dict]:
    """Build review queue entries from confirmed leads and extra targets.

    Returns a list of dicts compatible with ``reviewQueue[]`` in
    ``threat-model.json``, ready to be merged by the caller.
    """
    additions: list[dict] = []
    seen: set[str] = set()

    for c in triage.confirmedLeads:
        key = c.file
        if key and key not in seen:
            additions.append({
                "priority": 1,
                "entryPoint": f"{c.file}:{c.line}",
                "reason": c.reason,
                "source": "triage-confirmed",
            })
            seen.add(key)

    for e in triage.extraReviewTargets:
        key = e.file
        if key and key not in seen:
            additions.append({
                "priority": 2,
                "entryPoint": f"{e.file}" + (f":{e.function}" if e.function else ""),
                "reason": e.reason,
                "source": "triage-extra",
            })
            seen.add(key)

    return additions


# ── orchestrator ───────────────────────────────────────────────────────────

def run_triage_output(
    triage: dict,
    *,
    output_dir: Path | None = None,
) -> Triage:
    """Phase 3.2.4 — triage output.

    Validates, computes stats, generates the human-readable summary
    report, and produces the final ``triage.json``.

    Returns the validated :class:`Triage`.
    """
    _log("starting triage output")

    # ── validate ────────────────────────────────────────────────────────
    warnings = validate_triage(triage)
    if warnings:
        for w in warnings:
            _log(f"validation warning: {w}")

    # ── reconstruct Triage ──────────────────────────────────────────────
    result = Triage(
        confirmedLeads=[
            ConfirmedLead(**c) for c in triage.get("confirmedLeads", [])
        ],
        suspicious=[
            SuspiciousItem(**s) for s in triage.get("suspicious", [])
        ],
        dismissed=[
            DismissedItem(**d) for d in triage.get("dismissed", [])
        ],
        extraReviewTargets=[
            ExtraReviewTarget(**e) for e in triage.get("extraReviewTargets", [])
        ],
        notes=triage.get("notes", ""),
    )

    # ── statistics ──────────────────────────────────────────────────────
    stats = compute_stats(result)
    _log(
        f"stats: {stats['totalFindings']} total, "
        f"{stats['confirmedLeads']} confirmed, "
        f"{stats['suspicious']} suspicious, "
        f"{stats['dismissed']} dismissed, "
        f"FP rate {stats['falsePositiveRate']}%"
    )

    # ── summary report ──────────────────────────────────────────────────
    report = generate_summary_report(result, stats)
    save_raw(output_dir, "triage-summary", report)

    # ── review queue additions ──────────────────────────────────────────
    rq_additions = build_review_queue_additions(result)
    _log(f"review queue additions: {len(rq_additions)}")

    # ── save raw outputs ────────────────────────────────────────────────
    import json

    save_raw(output_dir, "triage-stats", json.dumps(stats, indent=2))
    save_raw(
        output_dir,
        "triage-review-queue-additions",
        json.dumps(rq_additions, indent=2),
    )

    if warnings:
        save_raw(output_dir, "triage-validation-warnings", "\n".join(warnings))

    return result
