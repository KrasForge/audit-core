"""
Phase 3.2.4 — Triage Output

Final aggregation of the triage pipeline (3.2.1 → 3.2.2 → 3.2.3).
Validates the triage structure, generates a human-readable summary
report, and produces the final ``triage.json`` consumed by
Phase 4 (manual review) and Phase 5 (dynamic testing).

→ writes final ``triage.json`` and ``triage-summary.md``
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import fields
from pathlib import Path
from typing import Any

from audit_core.artifact_io import write_text
from audit_core.attribution import load_history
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


def _as_list(value: object) -> list:
    """Return *value* if it is a list, else an empty list.

    Guards the validator and the ``Triage`` reconstruction against a
    present-but-``null`` (or otherwise non-list) key in a persisted
    ``triage.json``: ``triage.get(key, [])`` returns ``None`` for an explicit
    ``null`` value, and ``enumerate(None)`` / iterating a scalar would raise
    ``TypeError`` on exactly the malformed input we exist to flag.
    """
    return value if isinstance(value, list) else []


def _coerce_fields(cls: type, data: dict) -> dict:
    """Filter *data* to the keyword arguments *cls* actually declares.

    A persisted ``triage.json`` written by a newer/older build may carry a
    field the dataclass no longer declares (version drift); splatting it
    straight into ``cls(**data)`` would raise ``TypeError: unexpected keyword
    argument``.  Dropping unknown keys keeps reconstruction robust.
    """
    known = {f.name for f in fields(cls)}
    return {k: v for k, v in data.items() if k in known}


# ── validation ─────────────────────────────────────────────────────────────

def validate_triage(triage: dict) -> list[str]:
    """Validate triage structure.  Returns a list of warning strings."""
    warnings: list[str] = []

    for key in ("confirmedLeads", "suspicious", "dismissed", "extraReviewTargets"):
        if key not in triage:
            warnings.append(f"missing key: {key}")
        elif not isinstance(triage[key], list):
            warnings.append(f"{key} is not a list")

    for i, c in enumerate(_as_list(triage.get("confirmedLeads"))):
        if not isinstance(c, dict):
            continue
        if not c.get("detector"):
            warnings.append(f"confirmedLeads[{i}] missing detector")
        if not c.get("file"):
            warnings.append(f"confirmedLeads[{i}] missing file")
        if not c.get("reason"):
            warnings.append(f"confirmedLeads[{i}] missing reason")

    for i, s in enumerate(_as_list(triage.get("suspicious"))):
        if not isinstance(s, dict):
            continue
        if not s.get("detector"):
            warnings.append(f"suspicious[{i}] missing detector")
        if not s.get("file"):
            warnings.append(f"suspicious[{i}] missing file")

    for i, d in enumerate(_as_list(triage.get("dismissed"))):
        if not isinstance(d, dict):
            continue
        if not d.get("detector"):
            warnings.append(f"dismissed[{i}] missing detector")
        if not d.get("dismissalReason"):
            warnings.append(f"dismissed[{i}] missing dismissalReason")

    for i, e in enumerate(_as_list(triage.get("extraReviewTargets"))):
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
                f"{i}. [Detector: {c.detector}] [{c.file}:{c.line}]: "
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
                f"{i}. [Detector: {s.detector}] [{s.file}:{s.line}]: {s.reason}{cat}{conf}"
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
                f"{i}. [Detector: {d.detector}] [{d.file}:{d.line}]: "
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
            fn = f", {e.function}" if e.function else ""
            lines.append(f"{i}. [{e.file}{fn}]: {e.reason}")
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

    One entry is emitted per file (a reviewer works a whole file at a time),
    but when several confirmed leads land in the same file their context is
    folded into that single entry's ``reason`` rather than being silently
    dropped in favour of only the first lead.
    """
    additions: list[dict] = []
    seen: set[str] = set()
    confirmed_by_file: dict[str, dict] = {}

    for c in triage.confirmedLeads:
        key = c.file
        if not key:
            continue
        entry = confirmed_by_file.get(key)
        if entry is None:
            entry = {
                "priority": 1,
                "entryPoint": f"{c.file}:{c.line}",
                "reason": c.reason,
                "source": "triage-confirmed",
            }
            confirmed_by_file[key] = entry
            additions.append(entry)
            seen.add(key)
        elif c.reason:
            # Secondary lead in the same file — keep its context instead of
            # collapsing it into the first lead's entry and dropping the rest.
            detail = f"{c.reason} (line {c.line})" if c.line else c.reason
            entry["reason"] = (
                f"{entry['reason']}; {detail}" if entry["reason"] else detail
            )

    files: list[str] = list(confirmed_by_file)
    for e in triage.extraReviewTargets:
        key = e.file
        if key and key not in seen:
            additions.append({
                "priority": 2,
                "entryPoint": f"{e.file}" + (f":{e.function}" if e.function else ""),
                "reason": e.reason,
                "source": "triage-extra",
            })
            files.append(key)
            seen.add(key)

    from audit_core import jev

    if jev.enabled():
        additions = _typed_priorities(additions, files, triage)
    return additions


def _typed_priorities(additions: list[dict], files: list[str], triage: Triage) -> list[dict]:
    """Row 3.15: order the additions by their leads' true-positive probabilities.

    No new question: each file's priority is ``2 - p``, where ``p`` is the
    highest recorded row 3.8 probability among the file's confirmed and
    suspicious leads, so a file with one strong lead outranks one with ten weak
    ones and the 1-is-most-urgent scale is kept. A file with no recorded answer
    keeps its 1 or 2. The binary value is kept as ``heuristicValue``, and the
    list is re-sorted on the result (stable, so ties keep today's order).
    (#3826)
    """
    from audit_core.jev_questions import true_positive_record

    best: dict[str, dict] = {}
    rows: list[Any] = [*triage.confirmedLeads, *triage.suspicious]
    for row in rows:
        rec = true_positive_record(row)
        if rec is None or not row.file:
            continue
        try:
            p = float(rec.get("probability"))  # type: ignore[arg-type]
        except (TypeError, ValueError):
            continue
        if row.file not in best or p > best[row.file]["probability"]:
            best[row.file] = {"decisionId": rec["decisionId"], "probability": round(p, 4)}
    if not best:
        return additions
    for entry, file in zip(additions, files, strict=True):
        ev = best.get(file)
        if ev is None:
            continue
        heuristic = entry["priority"]
        entry["priority"] = round(2 - ev["probability"], 4)
        entry["jev"] = {"priority": {**ev, "heuristicValue": heuristic}}
    return sorted(additions, key=lambda e: e["priority"])


# ── orchestrator ───────────────────────────────────────────────────────────

def order_by_history(triage: Triage, weights: Mapping[str, float]) -> None:
    """Order both queues by severity, then by the detector's record. Drops nothing."""
    # Here, because triage_workflow imports this module through fp_classification.
    from audit_core.phases.p3_automated_triage.triage_workflow import _severity_rank

    def key(row: ConfirmedLead | SuspiciousItem) -> tuple[int, float]:
        # A detector with no record is neither good nor bad.
        return _severity_rank(row.severity), -(row.pastLift or 1.0)

    for queue in (triage.confirmedLeads, triage.suspicious):
        for row in queue:
            row.pastLift = weights.get(row.detector or row.tool)
        queue.sort(key=key)


def run_triage_output(
    triage: dict,
    *,
    correlation: dict | None = None,
    output_dir: Path | None = None,
    history: tuple[Mapping[str, float], str] | None = None,
) -> Triage:
    """Phase 3.2.4 — triage output.

    Validates, computes stats, generates the human-readable summary
    report, and produces the final ``triage.json``.

    ``correlation`` is ``correlation.json``. Its verdicts drive the queue rather
    than sitting beside it as a parallel opinion: each finding carries the
    decision and its ground facts, a ``blocked`` verdict suppresses, and any
    disagreement with the imperative path is recorded. (#3315)

    ``history`` is what past audits say about each detector, as
    :func:`audit_core.attribution.load_history` returns it (the default).

    Returns the validated :class:`Triage`.
    """
    _log("starting triage output")
    triage = apply_correlation(triage, correlation)
    applied = triage.get("correlationApplied")
    if isinstance(applied, dict):
        _log(applied.get("note", ""))

    # ── validate ────────────────────────────────────────────────────────
    warnings = validate_triage(triage)
    if warnings:
        for w in warnings:
            _log(f"validation warning: {w}")

    # ── reconstruct Triage ──────────────────────────────────────────────
    result = Triage(
        confirmedLeads=[
            ConfirmedLead(**_coerce_fields(ConfirmedLead, c))
            for c in _as_list(triage.get("confirmedLeads"))
            if isinstance(c, dict)
        ],
        suspicious=[
            SuspiciousItem(**_coerce_fields(SuspiciousItem, s))
            for s in _as_list(triage.get("suspicious"))
            if isinstance(s, dict)
        ],
        dismissed=[
            DismissedItem(**_coerce_fields(DismissedItem, d))
            for d in _as_list(triage.get("dismissed"))
            if isinstance(d, dict)
        ],
        extraReviewTargets=[
            ExtraReviewTarget(**_coerce_fields(ExtraReviewTarget, e))
            for e in _as_list(triage.get("extraReviewTargets"))
            if isinstance(e, dict)
        ],
        notes=triage.get("notes", ""),
    )

    weights, note = load_history() if history is None else history
    if note:
        _log(note)
        # The pipeline runs this step on its own output, so say it once.
        if note not in result.notes:
            result.notes = f"{result.notes}; {note}" if result.notes else note
    if weights:
        order_by_history(result, weights)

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


# ── phase 3 synthesis ──────────────────────────────────────────────────────

def _synthesis_digest(result: dict) -> str:
    """A one-line-per-section human digest of the synthesis artifact. (#2596)

    ``raw/`` is where an auditor skims what a step produced; re-dumping the
    whole JSON there duplicated the artifact without being readable.  Counts
    per section (and the triage totals) are what that reader wants — the
    artifact itself is one directory up.
    """
    stats = (result.get("meta") or {}).get("triageStats") or {}
    lines = ["# Phase 3 Synthesis"]
    if stats:
        lines.append(
            "triage: "
            + ", ".join(f"{k}={v}" for k, v in sorted(stats.items()))
        )
    for key, value in result.items():
        if isinstance(value, list):
            lines.append(f"{key}: {len(value)}")
    return "\n".join(lines) + "\n"


def run_phase3_synthesis(
    triage: dict,
    static_analysis: dict,
    known_exploits: dict,
    coverage_analysis: dict,
    threat_model: dict,
    invariants: dict,
    value_flow: dict,
    *,
    graph_analysis: dict | None = None,
    output_dir: Path | None = None,
    repo: Path | None = None,
) -> dict:
    """Phase 3 synthesis — consolidate all Phase 3 artifacts into one JSON.

    Aggregates results from every cross-artifact synthesis helper into a
    single ``phase3-synthesis.json`` consumed by Phase 4+.  Mirrors the role
    that ``threat-model.json`` plays at the end of Phase 2.

    Parameters
    ----------
    triage:
        ``triage.json`` artifact (Phase 3.2.4 output).
    static_analysis:
        ``static-analysis.json`` artifact.
    known_exploits:
        ``known-exploit-matches.json`` artifact.
    coverage_analysis:
        ``coverage-analysis.json`` artifact.
    threat_model:
        ``threat-model.json`` from Phase 2 (used for cross-referencing).
    invariants:
        ``invariants.json`` from Phase 2.
    value_flow:
        ``value-flow.json`` from Phase 1.
    graph_analysis:
        Optional ``graph-analysis.json`` from Phase 1.
    output_dir:
        Directory to write ``phase3-synthesis.json`` (plus a human digest
        under ``raw/``).  ``None`` writes nothing and only returns the result.

    Returns
    -------
    dict
        The full Phase 3 synthesis artifact.
    """
    import datetime
    import json

    _log("starting phase 3 synthesis")

    # ── cross_referencing helpers ────────────────────────────────────
    # ── bytecode synthesis helpers ───────────────────────────────────
    from audit_core.phases.p3_automated_triage.bytecode_evm_analysis import (
        cross_ref_bytecode_with_triage,
        find_dangerous_opcode_in_custody,
        find_dead_code_in_custody,
        find_metamorphic_custody_risk,
        find_transient_storage_risks,
        find_upgrade_diff_risks,
        score_gas_cliff_functions,
        score_high_entropy_contracts,
    )
    from audit_core.phases.p3_automated_triage.coverage_analysis import (
        find_uncovered_custody_contracts,
    )
    from audit_core.phases.p3_automated_triage.cross_referencing import (
        build_audit_synopsis,
        correlate_spec_drift_with_triage,
        cross_ref_custody_with_triage,
        find_invariants_threatened_by_triage,
        find_uncovered_risk_clusters,
        find_unvalidated_hypotheses,
        score_attack_tree_leaf_coverage,
        synthesize_review_priority_queue,
    )

    # ── known exploit + coverage helpers ────────────────────────────
    from audit_core.phases.p3_automated_triage.known_exploit_matcher import (
        prioritize_exploit_matches,
    )

    # ── typed-model answers (row 3.16) ──────────────────────────────
    # Off, or without the repo, `typed` is None and every ranker below is
    # the boost stack and token test it always was. (#3834)
    typed = None
    from audit_core import jev

    if repo is not None and jev.enabled():
        from audit_core.phases.p3_automated_triage.cross_referencing import (
            invariant_lead_pairs,
            leaf_lead_pairs,
        )
        from audit_core.phases.p3_automated_triage.jev_p3 import ask_synthesis

        typed = ask_synthesis(
            repo, threat_model or {}, invariants or {}, triage or {},
            heuristic_inv=invariant_lead_pairs(invariants or {}, triage or {}),
            heuristic_leaf=leaf_lead_pairs(threat_model or {}, triage or {}),
            output_dir=output_dir)

    # ── run cross_referencing synthesis ─────────────────────────────
    _log("running cross-referencing synthesis")
    custody_cross_ref = cross_ref_custody_with_triage(value_flow, triage)
    threatened_invariants = find_invariants_threatened_by_triage(
        invariants, triage, typed=typed)
    uncovered_clusters = find_uncovered_risk_clusters(threat_model, triage)
    attack_tree_coverage = score_attack_tree_leaf_coverage(threat_model, triage, typed=typed)
    review_priority_queue = synthesize_review_priority_queue(
        threat_model, triage, coverage_analysis, known_exploits, typed=typed,
    )
    unvalidated_hypotheses = find_unvalidated_hypotheses(threat_model, triage)
    spec_drift_correlations = correlate_spec_drift_with_triage(threat_model, triage)
    audit_synopsis = build_audit_synopsis(
        threat_model, invariants, triage, coverage_analysis, known_exploits, typed=typed,
    )

    # ── run bytecode synthesis ───────────────────────────────────────
    _log("running bytecode synthesis")
    bytecode_cross_ref = cross_ref_bytecode_with_triage(static_analysis, triage)
    metamorphic_custody_risks = find_metamorphic_custody_risk(static_analysis, value_flow)
    dangerous_opcode_in_custody = find_dangerous_opcode_in_custody(static_analysis, value_flow)
    upgrade_diff_risks = find_upgrade_diff_risks(static_analysis, triage)
    high_entropy_contracts = score_high_entropy_contracts(static_analysis, value_flow)
    transient_storage_risks = find_transient_storage_risks(static_analysis, triage)
    dead_code_in_custody = find_dead_code_in_custody(static_analysis, value_flow)
    gas_cliff_functions = score_gas_cliff_functions(static_analysis, threat_model)

    # ── run known exploit + coverage synthesis ───────────────────────
    _log("running known-exploit and coverage synthesis")
    prioritized_exploits = prioritize_exploit_matches(known_exploits, triage)
    uncovered_custody = find_uncovered_custody_contracts(coverage_analysis, value_flow)

    # ── run graph synthesis (optional) ──────────────────────────────
    cfg_hotspots: list[dict] = []
    hook_custody_risks: list[dict] = []
    tainted_flows_to_custody: list[dict] = []
    ro_reentrancy: list[dict] = []
    external_call_cycles: list[dict] = []
    unprotected_fan_in: list[dict] = []
    taint_flows_corroborated: list[dict] = []
    dead_code_security_context: list[dict] = []

    if graph_analysis:
        _log("running graph synthesis")
        from audit_core.phases.p1_fingerprinting.graph_analysis import (
            correlate_taint_flows_with_triage,
            cross_ref_cfg_hotspots_with_triage,
            find_dead_code_in_security_context,
            find_hook_custody_risks,
            find_ro_reentrancy_with_triage,
            find_tainted_flows_to_custody,
            find_unprotected_fan_in_with_custody,
            score_external_call_cycles,
        )
        cfg_hotspots = cross_ref_cfg_hotspots_with_triage(graph_analysis, triage)
        hook_custody_risks = find_hook_custody_risks(graph_analysis, value_flow)
        tainted_flows_to_custody = find_tainted_flows_to_custody(graph_analysis, value_flow)
        ro_reentrancy = find_ro_reentrancy_with_triage(graph_analysis, triage)
        external_call_cycles = score_external_call_cycles(graph_analysis, value_flow)
        unprotected_fan_in = find_unprotected_fan_in_with_custody(graph_analysis, value_flow)
        taint_flows_corroborated = correlate_taint_flows_with_triage(graph_analysis, triage)
        dead_code_security_context = find_dead_code_in_security_context(graph_analysis, triage)

    # ── triage stats summary ─────────────────────────────────────────
    triage_stats = {
        "confirmedLeads": len(triage.get("confirmedLeads", [])),
        "suspicious": len(triage.get("suspicious", [])),
        "dismissed": len(triage.get("dismissed", [])),
        "extraReviewTargets": len(triage.get("extraReviewTargets", [])),
    }

    _log(
        f"synthesis complete: {triage_stats['confirmedLeads']} confirmed, "
        f"{len(review_priority_queue)} priority entries, "
        f"{len(uncovered_clusters)} blind-spot clusters"
    )

    # ── assemble output ──────────────────────────────────────────────
    result: dict = {
        "meta": {
            "date": datetime.datetime.utcnow().isoformat() + "Z",
            "triageStats": triage_stats,
        },
        # cross-referencing
        "reviewPriorityQueue": review_priority_queue,
        "auditSynopsis": audit_synopsis,
        "unvalidatedHypotheses": unvalidated_hypotheses,
        "uncoveredRiskClusters": uncovered_clusters,
        "attackTreeCoverage": attack_tree_coverage,
        "specDriftCorrelations": spec_drift_correlations,
        "custodyLeadCrossRef": custody_cross_ref,
        "threatenedInvariants": threatened_invariants,
        # known exploit + coverage
        "prioritizedExploitMatches": prioritized_exploits,
        "uncoveredCustodyContracts": uncovered_custody,
        # bytecode
        "bytecodeCrossRef": bytecode_cross_ref,
        "metamorphicCustodyRisks": metamorphic_custody_risks,
        "dangerousOpcodeInCustody": dangerous_opcode_in_custody,
        "upgradeDiffRisks": upgrade_diff_risks,
        "highEntropyContracts": high_entropy_contracts,
        "transientStorageRisks": transient_storage_risks,
        "deadCodeInCustody": dead_code_in_custody,
        "gasCliffFunctions": gas_cliff_functions,
        # graph (populated when graph_analysis provided)
        "cfgHotspotsWithTriage": cfg_hotspots,
        "hookCustodyRisks": hook_custody_risks,
        "taintedFlowsToCustody": tainted_flows_to_custody,
        "roReentrancyWithTriage": ro_reentrancy,
        "externalCallCycles": external_call_cycles,
        "unprotectedFanInCustody": unprotected_fan_in,
        "taintFlowsCorroborated": taint_flows_corroborated,
        "deadCodeSecurityContext": dead_code_security_context,
        "notes": "",
    }

    # ── persist ──────────────────────────────────────────────────────
    # The artifact Phase 4 reads is ``<p3>/phase3-synthesis.json``; the only
    # write here was ``save_raw``, which lands in ``raw/phase3-synthesis.txt``
    # — so the file 4A.6 / 4B.4 look for never existed and both silently took
    # their degraded raw-triage fallback (an absent synthesis reads as "no
    # leads", the "empty ≠ clean" trap).  Write the real artifact; ``save_raw``
    # keeps only a human digest of it. (#2596)
    if output_dir is not None:
        output_dir.mkdir(parents=True, exist_ok=True)
        write_text(output_dir / "phase3-synthesis.json", json.dumps(result, indent=2)
        )
        _log(f"phase3-synthesis.json written to {output_dir}")
    else:
        _log("no output_dir, so phase3-synthesis.json was not written")

    save_raw(output_dir, "phase3-synthesis-summary", _synthesis_digest(result))

    return result


# ── correlation verdicts drive the queue (#3315) ────────────────────────
#
# `correlate` runs a declarative Datalog ruleset over the p3 findings plus the
# p2 threat model and produces a promote / needs-review / blocked verdict per
# finding WITH why-provenance. On the Connext run it analysed 435 findings and
# nothing read the result, while `triage_workflow` computed its own verdicts by
# an imperative path over the same findings.
#
# So the pipeline had two triage engines producing different numbers, and the one
# with explainable provenance was the one thrown away. The `blocked` verdict —
# the only mechanism that can actively suppress a finding — had no effect at all.

_CORRELATION_KEYS = ("promoted", "needsReview", "blocked")


def _correlation_index(correlation: dict | None) -> dict[tuple[str, str, int], dict]:
    """``(detector, file, line)`` → the correlation verdict for that finding.

    Keyed on the locus rather than on an id, because the two engines number
    findings independently — the whole reason their counts could diverge without
    anything noticing.
    """
    index: dict[tuple[str, str, int], dict] = {}
    for key in _CORRELATION_KEYS:
        for row in _as_list((correlation or {}).get(key)):
            if not isinstance(row, dict):
                continue
            index[(
                str(row.get("detector") or ""),
                str(row.get("file") or ""),
                _as_int(row.get("line", 0)),
            )] = {
                "decision": str(row.get("decision") or key),
                "why": [str(w) for w in (row.get("why") or [])],
            }
    return index


def _as_int(value: object) -> int:
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return 0


def apply_correlation(triage: dict, correlation: dict | None) -> dict:
    """Fold the correlation verdicts into the triage payload. Pure. (#3315)

    Three effects, in the order the issue asks for them:

    1. every finding carries its verdict **and its provenance**, so a queue
       position is explainable rather than asserted;
    2. a ``blocked`` verdict **suppresses** — the finding moves to ``dismissed``
       with the ground facts as the dismissal reason, instead of being computed
       and ignored;
    3. where the imperative path and the ruleset disagree, the disagreement is
       **recorded**. The docstring already claims the two share their detector
       sets "so the two stay in lock-step"; a real run showed they do not, and
       silently preferring one would hide that again.
    """
    index = _correlation_index(correlation)
    if not index:
        return dict(triage)

    out = dict(triage)
    disagreements: list[dict] = []
    blocked_rows: list[dict] = []

    def _key(row: dict) -> tuple[str, str, int]:
        return (
            str(row.get("detector") or ""),
            str(row.get("file") or ""),
            _as_int(row.get("line", 0)),
        )

    for bucket, imperative in (("confirmedLeads", "promote"),
                               ("suspicious", "needs-review")):
        kept: list[dict] = []
        for row in _as_list(triage.get(bucket)):
            if not isinstance(row, dict):
                kept.append(row)
                continue
            verdict = index.get(_key(row))
            if verdict is None:
                kept.append(row)
                continue
            enriched = {
                **row,
                "correlationDecision": verdict["decision"],
                "correlationWhy": verdict["why"],
            }
            if verdict["decision"] == "blocked":
                blocked = {
                    "detector": row.get("detector", ""),
                    "file": row.get("file", ""),
                    "line": _as_int(row.get("line", 0)),
                    "dismissalReason": (
                        "blocked by the correlation ruleset: "
                        + ("; ".join(verdict["why"]) or "no ground facts recorded")
                    ),
                }
                # The row's typed-model provenance travels with it (row
                # 3.19); a keyless row carries neither key's value. (#3850)
                if row.get("llmReasoning"):
                    blocked["llmReasoning"] = row["llmReasoning"]
                if row.get("jev"):
                    blocked["jev"] = row["jev"]
                blocked_rows.append(blocked)
                continue
            if verdict["decision"] != imperative:
                disagreements.append({
                    "detector": row.get("detector", ""),
                    "file": row.get("file", ""),
                    "line": _as_int(row.get("line", 0)),
                    "imperative": imperative,
                    "ruleset": verdict["decision"],
                    "why": verdict["why"],
                })
            kept.append(enriched)
        out[bucket] = kept

    if blocked_rows:
        out["dismissed"] = [*_as_list(triage.get("dismissed")), *blocked_rows]

    out["correlationApplied"] = {
        "verdictsAvailable": len(index),
        "blockedSuppressed": len(blocked_rows),
        "disagreements": disagreements,
        "note": (
            f"{len(index)} correlation verdict(s) applied; "
            f"{len(blocked_rows)} finding(s) suppressed by a `blocked` verdict; "
            + (f"{len(disagreements)} disagreement(s) between the imperative "
               f"triage path and the ruleset. Recorded, not silently resolved"
               if disagreements else
               "the imperative path and the ruleset agree on every matched "
               "finding")
        ),
    }
    return out
