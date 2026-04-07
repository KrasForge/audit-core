"""
Phase 3.2.2 — Cross-Referencing

Takes an existing ``triage.json`` (from 3.2.1) and enriches it by
cross-referencing findings against the threat model, attack surface,
and optional custom rules.  Promotes suspicious items to confirmed
leads when a cross-reference matches.

→ overwrites / enriches ``triage.json``
"""

from __future__ import annotations

from dataclasses import asdict
from pathlib import Path

from audit_core.models import (
    ConfirmedLead,
    ExtraReviewTarget,
    SuspiciousItem,
    Triage,
)
from audit_core.runner import log, save_raw

PHASE = "3.2.2"


def _log(msg: str) -> None:
    log(PHASE, msg)


# ── Slither printer helpers ────────────────────────────────────────────────


def run_slither_printers(
    repo, *, output_dir=None,
):
    """Run ``slither --print human-summary,vars-and-auth`` and parse output.

    Returns a dict with:
      - ``unguarded_writes``: list of ``{"function", "file"}``
      - ``high_complexity``:  list of ``{"function", "file"}``
    """
    from pathlib import Path as _P
    from audit_core.runner import run, save_raw as _save, which

    result_data: dict = {"unguarded_writes": [], "high_complexity": []}

    if not which("slither"):
        _log("slither not found — skipping printer enrichment")
        return result_data

    import json as _json

    # ── vars-and-auth ───────────────────────────────────────────────
    cmd_va = ["slither", ".", "--print", "vars-and-auth", "--json", "-"]
    _log("slither --print vars-and-auth")
    res = run(cmd_va, cwd=repo, timeout=300)
    combined = (res.stdout or "") + "\n" + (res.stderr or "")
    _save(output_dir, "slither-vars-and-auth", combined)

    try:
        data = _json.loads(res.stdout or "{}")
    except (_json.JSONDecodeError, TypeError):
        data = {}

    printers = data.get("results", {}).get("printers", [])
    for printer in printers:
        for el in printer.get("elements", []):
            name_value = el.get("name", "")
            if "(no auth)" in name_value.lower() or "no modifier" in name_value.lower():
                result_data["unguarded_writes"].append({
                    "function": name_value,
                    "file": el.get("source_mapping", {}).get("filename_relative", ""),
                })

    # ── human-summary ───────────────────────────────────────────────
    cmd_hs = ["slither", ".", "--print", "human-summary", "--json", "-"]
    _log("slither --print human-summary")
    res2 = run(cmd_hs, cwd=repo, timeout=300)
    combined2 = (res2.stdout or "") + "\n" + (res2.stderr or "")
    _save(output_dir, "slither-human-summary", combined2)

    try:
        data2 = _json.loads(res2.stdout or "{}")
    except (_json.JSONDecodeError, TypeError):
        data2 = {}

    printers2 = data2.get("results", {}).get("printers", [])
    for printer in printers2:
        for el in printer.get("elements", []):
            # Look for high complexity markers
            name_value = el.get("name", "")
            if "complex" in name_value.lower():
                result_data["high_complexity"].append({
                    "function": name_value,
                    "file": el.get("source_mapping", {}).get("filename_relative", ""),
                })

    total = len(result_data["unguarded_writes"]) + len(result_data["high_complexity"])
    _log(f"slither printers: {total} enrichment entries")

    return result_data


# ── cross-reference helpers ────────────────────────────────────────────────

def match_risk_cluster(
    detector: str,
    file: str,
    reason: str,
    risk_clusters: list[dict],
) -> str:
    """Return the name of a matching risk cluster, or empty string."""
    if not risk_clusters:
        return ""
    combined = f"{detector} {reason} {file}".lower()
    for rc in risk_clusters:
        name = rc.get("name", "")
        keywords = rc.get("keywords", [])
        if name.lower() in combined:
            return name
        for kw in keywords:
            if kw.lower() in combined:
                return name
    return ""


def match_top_risk_contract(
    file: str,
    top_risk_contracts: list[dict],
) -> str:
    """Return the reason string if the file is in a top-risk contract."""
    if not top_risk_contracts:
        return ""
    for trc in top_risk_contracts:
        contract = trc.get("contract", "")
        if contract and (contract in file or file in contract):
            return trc.get("reason", "top-risk contract")
    return ""


def match_critical_function(
    file: str,
    review_queue: list[dict],
) -> bool:
    """Return True if the file is in the review queue."""
    for entry in review_queue:
        rq_file = entry.get("file", entry.get("contract", ""))
        if rq_file and (rq_file in file or file in rq_file):
            return True
    return False


def is_zero_coverage(
    file: str,
    zero_coverage_files: list[str],
) -> bool:
    """Return True if the file is in a zero-coverage area."""
    for zc in zero_coverage_files:
        if zc in file or file in zc:
            return True
    return False


def match_custom_rules(
    detector: str,
    file: str,
    reason: str,
    custom_rules: list[dict],
) -> str:
    """Match against user-supplied custom cross-reference rules.

    Each rule dict should have:
      - ``pattern``: substring to match against detector+reason+file
      - ``action``:  ``"promote"`` | ``"dismiss"`` | ``"flag"``
      - ``reason``:  human-readable reason

    Returns the rule reason if matched (for ``promote`` or ``flag``),
    or empty string if no match.
    """
    if not custom_rules:
        return ""
    combined = f"{detector} {reason} {file}".lower()
    for rule in custom_rules:
        pattern = rule.get("pattern", "").lower()
        if pattern and pattern in combined:
            action = rule.get("action", "flag")
            if action in ("promote", "flag"):
                return rule.get("reason", f"custom rule: {pattern}")
    return ""


def custom_rule_dismisses(
    detector: str,
    file: str,
    reason: str,
    custom_rules: list[dict],
) -> str:
    """Return dismissal reason if a custom rule says to dismiss."""
    if not custom_rules:
        return ""
    combined = f"{detector} {reason} {file}".lower()
    for rule in custom_rules:
        pattern = rule.get("pattern", "").lower()
        if pattern and pattern in combined:
            if rule.get("action", "") == "dismiss":
                return rule.get("reason", f"custom dismiss: {pattern}")
    return ""


# ── cross-reference result for a single item ──────────────────────────────

class CrossRefResult:
    """Collects all cross-reference matches for a single finding."""

    __slots__ = (
        "risk_cluster",
        "top_risk_reason",
        "is_critical",
        "in_zero_coverage",
        "custom_rule_reason",
        "custom_dismiss_reason",
    )

    def __init__(self) -> None:
        self.risk_cluster: str = ""
        self.top_risk_reason: str = ""
        self.is_critical: bool = False
        self.in_zero_coverage: bool = False
        self.custom_rule_reason: str = ""
        self.custom_dismiss_reason: str = ""

    @property
    def should_promote(self) -> bool:
        """True if any cross-reference says this should be confirmed."""
        return bool(
            self.risk_cluster
            or self.top_risk_reason
            or self.is_critical
            or self.custom_rule_reason
        )

    def promotion_reason(self) -> str:
        parts: list[str] = []
        if self.risk_cluster:
            parts.append(f"matches risk cluster '{self.risk_cluster}'")
        if self.top_risk_reason:
            parts.append(f"in top-risk contract ({self.top_risk_reason})")
        if self.is_critical:
            parts.append("affects critical function on review queue")
        if self.in_zero_coverage:
            parts.append("in zero-coverage area — can't dismiss")
        if self.custom_rule_reason:
            parts.append(f"custom rule: {self.custom_rule_reason}")
        return "; ".join(parts) if parts else ""


def cross_reference_item(
    detector: str,
    file: str,
    reason: str,
    *,
    risk_clusters: list[dict],
    top_risk_contracts: list[dict],
    review_queue: list[dict],
    zero_coverage_files: list[str],
    custom_rules: list[dict],
) -> CrossRefResult:
    """Run all cross-reference checks on a single item."""
    result = CrossRefResult()
    result.risk_cluster = match_risk_cluster(
        detector, file, reason, risk_clusters,
    )
    result.top_risk_reason = match_top_risk_contract(file, top_risk_contracts)
    result.is_critical = match_critical_function(file, review_queue)
    result.in_zero_coverage = is_zero_coverage(file, zero_coverage_files)
    result.custom_rule_reason = match_custom_rules(
        detector, file, reason, custom_rules,
    )
    result.custom_dismiss_reason = custom_rule_dismisses(
        detector, file, reason, custom_rules,
    )
    return result


# ── orchestrator ───────────────────────────────────────────────────────────

def run_cross_referencing(
    triage: dict,
    threat_model: dict,
    attack_surface: dict,
    fingerprint: dict,
    *,
    repo: Path | None = None,
    custom_rules: list[dict] | None = None,
    output_dir: Path | None = None,
    skip_tools: bool = False,
) -> Triage:
    """Phase 3.2.2 — cross-referencing.

    Takes an existing triage (from 3.2.1) and enriches it:

    1. Re-evaluates suspicious items — promotes to confirmed when
       they match a risk cluster, top-risk contract, or critical function.
    2. Annotates zero-coverage items that can't be dismissed.
    3. Applies custom cross-reference rules (promote / dismiss / flag).
    4. Adds extra review targets for top-risk contracts not already tracked.
    5. Optionally runs Slither printers for auth-guard enrichment.

    Returns a new :class:`Triage`.
    """
    _log("starting cross-referencing")

    # ── optional slither printer enrichment ──────────────────────────────
    printer_data: dict = {"unguarded_writes": [], "high_complexity": []}
    if repo is not None and not skip_tools:
        printer_data = run_slither_printers(repo, output_dir=output_dir)

    rules = custom_rules or []

    # ── gather context ──────────────────────────────────────────────────
    risk_clusters = threat_model.get("riskClusters", [])
    review_queue = threat_model.get("reviewQueue", [])
    top_risk_contracts = attack_surface.get("topRiskContracts", [])
    zero_coverage = (
        attack_surface.get("testCoverage", {}).get("zeroCoverage", [])
        or fingerprint.get("testCoverage", {}).get("zeroCoverage", [])
    )

    # ── load existing triage lists ──────────────────────────────────────
    existing_confirmed = [
        ConfirmedLead(**c) for c in triage.get("confirmedLeads", [])
    ]
    existing_suspicious = [
        SuspiciousItem(**s) for s in triage.get("suspicious", [])
    ]
    existing_dismissed = triage.get("dismissed", [])
    existing_extra = triage.get("extraReviewTargets", [])
    existing_notes = triage.get("notes", "")

    _log(
        f"input: {len(existing_confirmed)} confirmed, "
        f"{len(existing_suspicious)} suspicious, "
        f"{len(existing_dismissed)} dismissed"
    )

    # ── re-evaluate confirmed leads (enrich reasons) ────────────────────
    enriched_confirmed: list[ConfirmedLead] = []
    for c in existing_confirmed:
        xref = cross_reference_item(
            c.detector, c.file, c.reason,
            risk_clusters=risk_clusters,
            top_risk_contracts=top_risk_contracts,
            review_queue=review_queue,
            zero_coverage_files=zero_coverage,
            custom_rules=rules,
        )
        # Merge new cross-ref info into existing reason
        new_parts: list[str] = []
        if xref.top_risk_reason and "top-risk" not in c.reason:
            new_parts.append(f"in top-risk contract ({xref.top_risk_reason})")
        if xref.in_zero_coverage and "zero-coverage" not in c.reason:
            new_parts.append("in zero-coverage area")
        if xref.custom_rule_reason:
            new_parts.append(f"custom rule: {xref.custom_rule_reason}")

        reason = c.reason
        if new_parts:
            reason = reason + "; " + "; ".join(new_parts) if reason else "; ".join(new_parts)

        cluster = c.matchesRiskCluster or xref.risk_cluster
        enriched_confirmed.append(ConfirmedLead(
            detector=c.detector,
            file=c.file,
            line=c.line,
            matchesRiskCluster=cluster,
            reason=reason,
        ))

    # ── build unguarded-write file set from printers ──────────────────
    unguarded_files: set[str] = set()
    for ug in printer_data.get("unguarded_writes", []):
        f = ug.get("file", "")
        if f:
            unguarded_files.add(f)

    # ── re-evaluate suspicious items ────────────────────────────────────
    promoted: list[ConfirmedLead] = []
    remaining_suspicious: list[SuspiciousItem] = []
    promoted_count = 0

    for s in existing_suspicious:
        xref = cross_reference_item(
            s.detector, s.file, s.reason,
            risk_clusters=risk_clusters,
            top_risk_contracts=top_risk_contracts,
            review_queue=review_queue,
            zero_coverage_files=zero_coverage,
            custom_rules=rules,
        )

        # Check if finding is in an unguarded write function
        in_unguarded = any(uf in s.file or s.file in uf for uf in unguarded_files)

        if xref.should_promote or in_unguarded:
            promo_reason = xref.promotion_reason()
            if in_unguarded:
                ug_note = "in unguarded state-mutating function (slither vars-and-auth)"
                promo_reason = f"{promo_reason}; {ug_note}" if promo_reason else ug_note
            promoted.append(ConfirmedLead(
                detector=s.detector,
                file=s.file,
                line=s.line,
                matchesRiskCluster=xref.risk_cluster,
                reason=promo_reason,
            ))
            promoted_count += 1
        else:
            # Enrich reason with zero-coverage note if applicable
            reason = s.reason
            if xref.in_zero_coverage and "zero-coverage" not in reason:
                reason += " — in zero-coverage area"
            remaining_suspicious.append(SuspiciousItem(
                detector=s.detector,
                file=s.file,
                line=s.line,
                reason=reason,
            ))

    _log(f"promoted {promoted_count} suspicious → confirmed")

    # ── merge confirmed lists ───────────────────────────────────────────
    all_confirmed = enriched_confirmed + promoted

    # ── carry forward dismissed (no changes in this phase) ──────────────
    all_dismissed = [
        _reconstruct_dismissed(d) for d in existing_dismissed
    ]

    # ── extra review targets: add top-risk contracts not yet tracked ────
    tracked_files = set()
    for c in all_confirmed:
        tracked_files.add(c.file)
    for s in remaining_suspicious:
        tracked_files.add(s.file)
    for e in existing_extra:
        f = e.get("file", e if isinstance(e, str) else "")
        if f:
            tracked_files.add(f)

    extra_review: list[ExtraReviewTarget] = [
        ExtraReviewTarget(**e) for e in existing_extra
    ]
    for trc in top_risk_contracts:
        contract = trc.get("contract", "")
        trc_reason = trc.get("reason", "")
        if contract and contract not in tracked_files:
            extra_review.append(ExtraReviewTarget(
                file=contract,
                function="",
                reason=f"top-risk contract: {trc_reason}" if trc_reason else "top-risk contract",
            ))
            tracked_files.add(contract)

    # ── build result ────────────────────────────────────────────────────
    notes = existing_notes
    if promoted_count:
        addendum = f"Phase 3.2.2 promoted {promoted_count} suspicious → confirmed."
        notes = f"{notes}; {addendum}" if notes else addendum

    result = Triage(
        confirmedLeads=all_confirmed,
        suspicious=remaining_suspicious,
        dismissed=all_dismissed,
        extraReviewTargets=extra_review,
        notes=notes,
    )

    _log(
        f"result: {len(all_confirmed)} confirmed, "
        f"{len(remaining_suspicious)} suspicious, "
        f"{len(all_dismissed)} dismissed, "
        f"{len(extra_review)} extra targets"
    )

    # ── save summary ────────────────────────────────────────────────────
    summary_lines = _build_summary(
        all_confirmed, remaining_suspicious, all_dismissed,
        extra_review, promoted_count,
    )
    save_raw(output_dir, "phase-3.2.2-summary", "\n".join(summary_lines))

    return result


# ── internal helpers ───────────────────────────────────────────────────────

def _reconstruct_dismissed(d: dict):
    """Rebuild a DismissedItem from a dict (carry forward)."""
    from audit_core.models import DismissedItem

    return DismissedItem(
        detector=d.get("detector", ""),
        file=d.get("file", ""),
        line=d.get("line", 0),
        dismissalReason=d.get("dismissalReason", ""),
    )


def _build_summary(
    confirmed: list[ConfirmedLead],
    suspicious: list[SuspiciousItem],
    dismissed: list,
    extra: list[ExtraReviewTarget],
    promoted_count: int,
) -> list[str]:
    lines = [
        "=== Phase 3.2.2 — Cross-Referencing ===",
        "",
        f"Confirmed leads: {len(confirmed)}",
        f"  (promoted from suspicious: {promoted_count})",
        f"Suspicious remaining: {len(suspicious)}",
        f"Dismissed (carried forward): {len(dismissed)}",
        f"Extra review targets: {len(extra)}",
        "",
        "--- Confirmed Leads ---",
    ]
    for c in confirmed:
        lines.append(f"  [{c.detector}] {c.file}:{c.line} — {c.reason}")
    lines.append("")
    lines.append("--- Suspicious ---")
    for s in suspicious:
        lines.append(f"  [{s.detector}] {s.file}:{s.line} — {s.reason}")
    lines.append("")
    lines.append("--- Extra Review Targets ---")
    for e in extra:
        lines.append(f"  {e.file} — {e.reason}")
    lines.append("")
    return lines
