"""Phase 8.6 — disclosure & embargo workflow.

A finished report needs a responsible-disclosure plan: how long each finding is
held before public release, a coordinated-disclosure timeline (report → vendor
acknowledgement → fix deployed → public), the parties to notify, and a
public-release **gate** that stays closed until the embargo elapses.

The plan is derived from `triaged-findings.json` (findings + severities) and the
engagement's `engagement-terms.json` disclosure clause (policy, embargo days,
publication rights, security contact) plus its `safeHarbor` clause (§6.4). Each
finding is assigned a disclosure **track** (coordinated / embargoed /
private-live) — deployed / live-funds targets default to private-first
(private-live) and cite the safe-harbor reference. Dates are supplied as inputs
(report date, "today") rather than read from the wall clock, so the pass is
deterministic and testable.
"""

from __future__ import annotations

from datetime import date, timedelta

from audit_core.exploit_chaining import severity_rank
from audit_core.models import (
    DisclosurePlan,
    DisclosureTimelineEntry,
    FindingEmbargo,
    SafeHarborTerms,
)
from audit_core.phases.p8_reporting.disclosure_policy import (
    ceiling_window,
    default_policy,
    disclosure_mode,
    embargo_window,
    escalation_chain,
    normalize_severity,
    platform,
    safe_harbor_template,
)

PHASE = "disclosure"


def _parse_date(value: str) -> date | None:
    try:
        return date.fromisoformat(value.strip()) if value else None
    except (ValueError, AttributeError):
        return None


# Per-finding disclosure tracks (doc 8.6 §6.4). "private-live" is the
# private-first posture for a finding exploitable on a deployed / value-holding
# target; "embargoed" is a coordinated hold with an agreed window; "coordinated"
# is the default responsible-disclosure track (incl. platform channels).
_TRACK_PRIVATE_LIVE = "private-live"
_TRACK_EMBARGOED = "embargoed"
_TRACK_COORDINATED = "coordinated"

# Truthy status labels that mark a finding as sitting on deployed / live code.
_DEPLOYED_STATUSES = {"deployed", "live", "production", "mainnet"}


def _is_deployed(f: dict) -> bool:
    """True when *f* is against a deployed / live target (doc 8.6 §6.4).

    A finding on already-deployed, value-holding code is the highest-stakes,
    private-first case. We accept an explicit boolean flag
    (``deployed`` / ``onDeployedTarget`` / ``live``) or a deployed-ish
    ``status`` string, since report.json findings carry that signal.
    """
    for key in ("deployed", "onDeployedTarget", "live"):
        if bool(f.get(key)):
            return True
    return str(f.get("status", "")).strip().lower() in _DEPLOYED_STATUSES


def _finding_track(f: dict, policy: str, terms_embargo: int) -> str:
    """Choose the per-finding disclosure track (doc 8.6 §6.4).

    Deployed / live targets default to private-live (private-first) regardless
    of the engagement policy; otherwise an explicit embargo (policy or window)
    yields the embargoed track, and everything else is coordinated.
    """
    if _is_deployed(f):
        return _TRACK_PRIVATE_LIVE
    if policy == _TRACK_EMBARGOED or terms_embargo > 0:
        return _TRACK_EMBARGOED
    return _TRACK_COORDINATED


def _embargo_days(policy: dict, sev: str, terms_embargo: int) -> int:
    """Embargo window (days) for *sev*, read from the disclosure *policy*.

    Per doc 8.6 §6.3 the embargo shortens with severity. When the engagement
    terms set a base window, treat it as the ceiling (the longest tier) and
    scale the per-severity schedule proportionally, so Critical stays expedited
    and no finding is held longer than the agreed window; otherwise use the
    policy's per-severity windows directly.
    """
    base = embargo_window(policy, sev)
    if terms_embargo > 0:
        ceil = ceiling_window(policy) or 1  # longest configured tier.
        return int(round(base * terms_embargo / ceil))
    return base


def run_disclosure_embargo(
    triaged: dict | None,
    engagement_terms: dict | None = None,
    *,
    report_date: str = "",
    today: str = "",
    vendor_ack_days: int = 3,
    fix_days: int = 30,
    policy: dict | None = None,
) -> dict:
    """Build a disclosure / embargo plan with a public-release gate.

    Returns a ``DisclosurePlan`` payload. All dates are inputs; with no
    *report_date* the timeline is relative-day only and the gate stays closed.

    *policy* is a resolved disclosure policy (see
    :mod:`audit_core.phases.p8_reporting.disclosure_policy`); when omitted the
    built-in default policy is used, reproducing the pre-config behaviour.
    """
    policy = policy if policy is not None else default_policy()
    findings = (triaged or {}).get("findings") or []
    terms = (engagement_terms or {}).get("disclosure") or {}
    terms_policy = (terms.get("policy") or "coordinated").strip() or "coordinated"
    terms_embargo = int(terms.get("embargoDays") or 0)
    security_contact = (terms.get("securityContact") or "").strip()
    pub_rights = (terms.get("publicationRights") or "").strip()

    # Surface the engagement's safe-harbor terms (doc 8.6 §6.4). Whitehat action
    # on a live contract should sit inside a defined safe harbor; the reference
    # is cited on each private-live finding below.
    sh = (engagement_terms or {}).get("safeHarbor") or {}
    sh_reference = (sh.get("reference") or "").strip()
    safe_harbor = SafeHarborTerms(
        exists=bool(sh.get("exists")),
        reference=sh_reference,
        scopeMatchesEngagement=bool(sh.get("scopeMatchesEngagement")),
    )

    rd = _parse_date(report_date)

    embargoes: list[FindingEmbargo] = []
    max_embargo = 0
    for f in findings:
        if not isinstance(f, dict):
            continue
        sev = normalize_severity(policy, f.get("severity", ""))
        days = (
            0 if terms_policy == "immediate"
            else _embargo_days(policy, sev, terms_embargo)
        )
        max_embargo = max(max_embargo, days)
        public_on = (rd + timedelta(days=days)).isoformat() if rd else ""
        track = _finding_track(f, terms_policy, terms_embargo)
        # Cite the safe-harbor reference only where it bites: private-live
        # (deployed / live-funds) findings under §6.4.
        finding_sh = sh_reference if track == _TRACK_PRIVATE_LIVE else ""
        embargoes.append(FindingEmbargo(
            findingId=str(f.get("id", "")), severity=sev,
            embargoDays=days, publicOn=public_on,
            track=track, safeHarbor=finding_sh,
        ))
    embargoes.sort(key=lambda e: (-severity_rank(e.severity), e.findingId))

    # Public release cannot precede the fix being deployed (except under an
    # immediate-disclosure policy). (#1212)
    public_release_day = (
        max_embargo if terms_policy == "immediate" else max(max_embargo, fix_days)
    )
    # publicationRights is an enum (auditor|client|mutual); map it to a real
    # party instead of dropping the raw token into the timeline / parties. (#1212)
    pub_party = {
        "auditor": "auditor", "client": "vendor", "mutual": "auditor & vendor",
    }.get(pub_rights, "auditor")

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
        _entry(public_release_day, "public-release", pub_party,
               "embargo elapses; report may be published"
               + (f" (publication rights: {pub_rights})" if pub_rights else "")),
    ]

    parties = [p for p in (contact, "auditor", pub_party) if p]
    parties = list(dict.fromkeys(parties))

    # Public-release gate.
    td = _parse_date(today)
    if terms_policy == "immediate":
        ready, rationale = True, "policy is immediate disclosure — no embargo"
    elif rd is None or td is None:
        ready, rationale = False, (
            "supply --report-date and --today to evaluate the public-release gate"
        )
    else:
        public_release = rd + timedelta(days=public_release_day)
        ready = td >= public_release
        rationale = (
            f"today {td.isoformat()} {'>=' if ready else '<'} public-release "
            f"{public_release.isoformat()} (release day {public_release_day}d)"
        )

    plat = platform(policy)
    mode = disclosure_mode(policy)
    escalation = escalation_chain(policy)
    # Fold the escalation chain into the notified parties (contact first).
    for party in escalation:
        if party not in parties:
            parties.append(party)

    notes = (
        f"{len(embargoes)} finding(s), policy '{terms_policy}', max embargo "
        f"{max_embargo}d; public release {'OPEN' if ready else 'CLOSED'}"
        + (f"; platform '{plat}' ({mode})" if plat else f"; {mode}")
    )

    plan = DisclosurePlan(
        policy=terms_policy,
        reportDate=report_date,
        parties=parties,
        timeline=timeline,
        embargoes=embargoes,
        maxEmbargoDays=max_embargo,
        readyForPublic=ready,
        gateRationale=rationale,
        notes=notes,
        safeHarbor=safe_harbor,
        platform=plat,
        disclosureMode=mode,
        safeHarborTemplate=safe_harbor_template(policy),
        escalation=escalation,
    )
    # NOTE (#1207): each FindingEmbargo above now carries the per-finding
    # disclosure primitives doc 8.6 mandates — chosen track, embargo window,
    # public-on date, and (for private-live) the safe-harbor reference. Merging
    # these into report.json.findings[].disclosure is a separate report-assembly
    # step; do it where report.json is written and coordinate with the 8C
    # overwrite fix (#1195) so the block is not clobbered.
    return plan.to_dict()
