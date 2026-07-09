"""Phase 8.6 — disclosure & embargo workflow.

A finished report needs a responsible-disclosure plan: how long each finding is
held before public release, a coordinated-disclosure timeline (report → vendor
acknowledgement → fix deployed → public), the parties to notify, and a
public-release **gate** that stays closed until the embargo elapses.

The plan is derived from `triaged-findings.json` (findings + severities) and the
engagement's `engagement-terms.json` disclosure clause (policy, embargo days,
publication rights, security contact). Dates are supplied as inputs (report
date, "today") rather than read from the wall clock, so the pass is
deterministic and testable.
"""

from __future__ import annotations

from datetime import date, timedelta

from audit_core.models import (
    DisclosurePlan,
    DisclosureTimelineEntry,
    FindingEmbargo,
)

PHASE = "disclosure"

# Default embargo window (days) per severity, used when the engagement terms
# don't specify one.
_DEFAULT_EMBARGO = {
    "critical": 90, "high": 90, "medium": 60, "low": 30, "info": 0,
}
_SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def _norm_sev(sev: str) -> str:
    s = (sev or "").strip().lower()
    return s if s in _DEFAULT_EMBARGO else "medium"


def _parse_date(value: str) -> date | None:
    try:
        return date.fromisoformat(value.strip()) if value else None
    except (ValueError, AttributeError):
        return None


def _embargo_days(sev: str, terms_embargo: int) -> int:
    """Embargo window for *sev*. When the terms set a base window, scale it by
    severity; otherwise use the built-in defaults."""
    if terms_embargo > 0:
        scale = {"critical": 1.0, "high": 1.0, "medium": 2 / 3, "low": 1 / 3, "info": 0.0}
        return int(round(terms_embargo * scale.get(sev, 2 / 3)))
    return _DEFAULT_EMBARGO[sev]


def run_disclosure_embargo(
    triaged: dict | None,
    engagement_terms: dict | None = None,
    *,
    report_date: str = "",
    today: str = "",
    vendor_ack_days: int = 3,
    fix_days: int = 30,
) -> dict:
    """Build a disclosure / embargo plan with a public-release gate.

    Returns a ``DisclosurePlan`` payload. All dates are inputs; with no
    *report_date* the timeline is relative-day only and the gate stays closed.
    """
    findings = (triaged or {}).get("findings") or []
    terms = (engagement_terms or {}).get("disclosure") or {}
    policy = (terms.get("policy") or "coordinated").strip() or "coordinated"
    terms_embargo = int(terms.get("embargoDays") or 0)
    security_contact = (terms.get("securityContact") or "").strip()
    pub_rights = (terms.get("publicationRights") or "").strip()

    rd = _parse_date(report_date)

    embargoes: list[FindingEmbargo] = []
    max_embargo = 0
    for f in findings:
        if not isinstance(f, dict):
            continue
        sev = _norm_sev(f.get("severity", ""))
        days = 0 if policy == "immediate" else _embargo_days(sev, terms_embargo)
        max_embargo = max(max_embargo, days)
        public_on = (rd + timedelta(days=days)).isoformat() if rd else ""
        embargoes.append(FindingEmbargo(
            findingId=str(f.get("id", "")), severity=sev,
            embargoDays=days, publicOn=public_on,
        ))
    embargoes.sort(key=lambda e: (-_SEV_RANK.get(e.severity, 2), e.findingId))

    # Coordinated-disclosure timeline.
    def _entry(day: int, milestone: str, party: str, note: str) -> DisclosureTimelineEntry:
        return DisclosureTimelineEntry(
            day=day,
            date=(rd + timedelta(days=day)).isoformat() if rd else "",
            milestone=milestone, party=party, note=note,
        )

    contact = security_contact or "vendor security contact"
    timeline = [
        _entry(0, "report-delivered", "auditor → vendor",
               "final report delivered under embargo"),
        _entry(vendor_ack_days, "vendor-ack", contact,
               "vendor acknowledges receipt and triages"),
        _entry(fix_days, "fix-deployed", "vendor",
               "fixes deployed and verified (Phase 9)"),
        _entry(max_embargo, "public-release",
               pub_rights or "auditor",
               "embargo elapses; report may be published"),
    ]

    parties = [p for p in (contact, "auditor", pub_rights) if p]
    parties = list(dict.fromkeys(parties))

    # Public-release gate.
    td = _parse_date(today)
    if policy == "immediate":
        ready, rationale = True, "policy is immediate disclosure — no embargo"
    elif rd is None or td is None:
        ready, rationale = False, (
            "supply --report-date and --today to evaluate the public-release gate"
        )
    else:
        public_release = rd + timedelta(days=max_embargo)
        ready = td >= public_release
        rationale = (
            f"today {td.isoformat()} {'>=' if ready else '<'} public-release "
            f"{public_release.isoformat()} (max embargo {max_embargo}d)"
        )

    notes = (
        f"{len(embargoes)} finding(s), policy '{policy}', max embargo "
        f"{max_embargo}d; public release {'OPEN' if ready else 'CLOSED'}"
    )

    plan = DisclosurePlan(
        policy=policy,
        reportDate=report_date,
        parties=parties,
        timeline=timeline,
        embargoes=embargoes,
        maxEmbargoDays=max_embargo,
        readyForPublic=ready,
        gateRationale=rationale,
        notes=notes,
    )
    return plan.to_dict()
