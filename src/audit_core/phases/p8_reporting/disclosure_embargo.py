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
from typing import Any, cast, overload

from audit_core.exploit_chaining import severity_rank
from audit_core.models import (
    DisclosurePlan,
    DisclosureTimelineEntry,
    FindingEmbargo,
    SafeHarborTerms,
)
from audit_core.phases.p8_reporting.automated_report_prep import (
    partition_reportable,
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


def _safe_int(value: object, default: int = 0) -> int:
    """Coerce *value* to ``int``, degrading to *default* on bad input.

    Engagement terms are external JSON: a non-numeric ``embargoDays`` (e.g.
    ``"30d"``) must not crash the pass — it degrades to *default* (#1786).
    """
    try:
        return int(cast("Any", value))
    except (TypeError, ValueError):
        return default


# Per-finding disclosure tracks (doc 8.6 §6.4). "private-live" is the
# private-first posture for a finding exploitable on a deployed / value-holding
# target; "embargoed" is a coordinated hold with an agreed window; "coordinated"
# is the default responsible-disclosure track (incl. platform channels).
_TRACK_PRIVATE_LIVE = "private-live"
_TRACK_EMBARGOED = "embargoed"
_TRACK_COORDINATED = "coordinated"

# Truthy status labels that mark a finding as sitting on deployed / live code.
_DEPLOYED_STATUSES = {"deployed", "live", "production", "mainnet"}

# Address values that are recorded as a stand-in for "not known / not deployed"
# rather than as a real on-chain instance.
_ADDRESS_PLACEHOLDERS = {
    "", "n/a", "na", "none", "tbd", "unknown", "-", "?",
    "0x", "0x0", "0x" + "0" * 40,
}

# Scope keys carrying an explicit engagement-level deployed/live statement.
_DEPLOYED_FLAG_KEYS = ("deployed", "onDeployedTarget", "live")


def _is_deployed(f: dict) -> bool:
    """True when *f* is against a deployed / live target (doc 8.6 §6.4).

    A finding on already-deployed, value-holding code is the highest-stakes,
    private-first case. We accept an explicit boolean flag
    (``deployed`` / ``onDeployedTarget`` / ``live``) or a deployed-ish
    ``status`` string, since report.json findings carry that signal.
    """
    for key in _DEPLOYED_FLAG_KEYS:
        if bool(f.get(key)):
            return True
    return str(f.get("status", "")).strip().lower() in _DEPLOYED_STATUSES


def _deployment_set_deployed(deployment_set: dict | None) -> bool:
    """True when p0's ``deployment-set.json`` holds a live mainnet instance.

    The other half of the engagement-level signal (#3703). ``scope.chains[]``
    is a HAND-DECLARED intake field — the template ships it as an empty stub and
    no p0 producer fills it in; `deployment_enumeration` only *reads* it, as one
    input among several, and writes what it discovers to the sibling
    ``deployment-set.json`` instead. So on a bounty engagement discovered from
    the repo's own ``deployments/*.json`` (the client never hand-declares
    addresses, because nothing asks them to), the artifact that proves the
    target is live is populated and the one `_engagement_deployed` consulted is
    ``[]`` — and every finding on a live, fund-holding protocol came out
    ``coordinated`` with no safe-harbor citation, which is the case #3700 was
    written to fix and only half fixed.

    Narrow on purpose, in two ways, so an absent or local deployment set can
    never manufacture the live track:

    * only ``chains[]`` entries with a registry-resolved ``chainId`` count.
      `deployment_enumeration` sets ``chainId`` from the chain registry and
      leaves it ``0`` for a name it cannot resolve — ``localhost``,
      ``*_devnet``, ``*_alpha``, the synthetic ``by-factory`` group. A repo
      whose only deployment artifact is a hardhat localhost run is not a live
      target;
    * placeholder addresses are excluded with the same predicate the scope path
      uses.
    """
    if not isinstance(deployment_set, dict):
        return False
    chains = deployment_set.get("chains")
    if not isinstance(chains, list):
        return False
    for chain in chains:
        if not isinstance(chain, dict):
            continue
        if _safe_int(chain.get("chainId")) <= 0:
            continue
        instances = chain.get("instances")
        if not isinstance(instances, list):
            continue
        for inst in instances:
            if not isinstance(inst, dict):
                continue
            addr = str(inst.get("address", "")).strip().lower()
            if addr and addr not in _ADDRESS_PLACEHOLDERS:
                return True
    return False


def _engagement_deployed(
    scope: dict | None, deployment_set: dict | None = None,
) -> bool:
    """True when p0 anchored the whole ENGAGEMENT to deployed code (#3700).

    ``_is_deployed`` reads a per-finding flag that nothing in the pipeline
    writes: no producer between p0 and p7 emits ``deployed`` / ``live`` /
    ``status`` onto a finding record, so the private-live track was
    unreachable on every real run and a bug-bounty engagement against live,
    fund-holding mainnet contracts came out uniformly ``embargoed`` with no
    safe-harbor citation — the exact case §6.4 is written for.

    The signal that DOES exist is engagement-level: ``scope.chains[].addresses``
    holds the on-chain instances the engagement is anchored to (a bounty on
    deployed contracts has them; a pre-deployment source review does not), and
    a scope may state it outright with a ``deployed`` / ``live`` flag. Either
    makes every finding in the run a finding against live code.

    Placeholder addresses (``""``, ``"n/a"``, the zero address) are not
    instances, so a scope that lists a chain with nothing deployed on it yet
    stays non-deployed.

    *deployment_set* is p0's ``deployment-set.json``, the DISCOVERED half of the
    same question (#3703): this is an OR, because the two artifacts express
    "deployed" for two different engagement styles and only one of them is
    populated on any given run. An absent deployment set decides nothing, so a
    pre-deployment source review is untouched.
    """
    if _deployment_set_deployed(deployment_set):
        return True
    if not isinstance(scope, dict):
        return False
    for holder in (scope, scope.get("target"), scope.get("engagement")):
        if isinstance(holder, dict):
            for key in _DEPLOYED_FLAG_KEYS:
                if bool(holder.get(key)):
                    return True
    chains = scope.get("chains")
    if not isinstance(chains, list):
        return False
    for chain in chains:
        if not isinstance(chain, dict):
            continue
        addresses = chain.get("addresses")
        if not isinstance(addresses, dict):
            continue
        for value in addresses.values():
            # Not an EVM-address regex: the packs anchor to base58 / bech32 /
            # policy-id instances too, and those are just as deployed.
            if str(value).strip().lower() not in _ADDRESS_PLACEHOLDERS:
                return True
    return False


def _finding_track(
    f: dict, policy: str, terms_embargo: int, engagement_deployed: bool = False,
) -> str:
    """Choose the per-finding disclosure track (doc 8.6 §6.4).

    Deployed / live targets default to private-live (private-first) regardless
    of the engagement policy; otherwise an explicit embargo (policy or window)
    yields the embargoed track, and everything else is coordinated.

    *engagement_deployed* is the engagement-level fallback (#3700): when the
    whole target is deployed, a finding that carries no flag of its own is
    still a finding against live code.
    """
    if _is_deployed(f) or engagement_deployed:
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


def _policy_waives_embargo(policy: dict | None) -> bool:
    """True when the policy sets every severity's embargo to zero. (#3458)

    Stating a 0-day embargo for every tier IS the statement that there is
    nothing to embargo (a replay of a concluded public contest, a research
    archive). An empty or partial table is not that statement.
    """
    table = (policy or {}).get("embargoDays")
    if not isinstance(table, dict) or not table:
        return False
    tiers = {"critical", "high", "medium", "low", "informational"}
    if not tiers <= {str(k).strip().lower() for k in table}:
        return False  # a partial table is not a full statement
    return all(
        isinstance(v, (int, float)) and not isinstance(v, bool) and v == 0
        for v in table.values()
    )


def run_disclosure_embargo(
    triaged: dict | None,
    engagement_terms: dict | None = None,
    *,
    report_date: str = "",
    today: str = "",
    vendor_ack_days: int = 3,
    fix_days: int = 30,
    policy: dict | None = None,
    scope: dict | None = None,
    deployment_set: dict | None = None,
) -> dict:
    """Build a disclosure / embargo plan with a public-release gate.

    Returns a ``DisclosurePlan`` payload. All dates are inputs; with no
    *report_date* the timeline is relative-day only and the gate stays closed.

    *policy* is a resolved disclosure policy (see
    :mod:`audit_core.phases.p8_reporting.disclosure_policy`); when omitted the
    built-in default policy is used, reproducing the pre-config behaviour.

    *scope* is p0's ``scope.json``. It supplies the engagement-level
    deployed/live signal the private-live track needs (see
    :func:`_engagement_deployed`, #3700); omitting it falls back to the
    per-finding flag alone.

    *deployment_set* is p0's ``deployment-set.json``. It carries the same signal
    for the engagement style where nobody hand-declares addresses in scope and
    p0 discovers them from the repo's own deployment artifacts instead (#3703).
    """
    policy = policy if policy is not None else default_policy()
    # Not the raw p7 record set: `triaged-findings.json` carries the whole
    # `recordKind` family, and reading it unfiltered gave each of the 11 p5
    # property-violation rows its own embargo date, safe-harbor track and
    # public-release entry — a plan that claimed 40 findings against a true 29,
    # with the inflated number in its own headline note. A property violation
    # is a dynamic-analysis observation, not something there is anything to
    # disclose about. `partition_reportable` is the reference implementation
    # and it already returns the closures, so the suppression is recorded
    # rather than silent. (#3672)
    findings, suppressed = partition_reportable(
        list((triaged or {}).get("findings") or []))
    terms = (engagement_terms or {}).get("disclosure") or {}
    terms_policy = (terms.get("policy") or "coordinated").strip() or "coordinated"
    terms_embargo = _safe_int(terms.get("embargoDays"))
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
    engagement_deployed = _engagement_deployed(scope, deployment_set)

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
        track = _finding_track(
            f, terms_policy, terms_embargo, engagement_deployed)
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
    #
    # ...but a policy that sets EVERY embargo to 0 has stated the intent
    # explicitly, and `max(0, fix_days)` overrode it with the `--fix-days`
    # default of 30 -- so replaying a closed public contest, where there is no
    # live deployment, no custodied value and nobody to coordinate with,
    # reported the release gated shut for 30 days. The caller then had to
    # restate the same intent in two more flags whose names do not mention
    # embargo. `--fix-days` may still EXTEND the release, it just cannot
    # reinstate an embargo the policy waived. (#3458)
    # An ABSENT `disclosure.embargoDays` is not a waiver -- `_safe_int(None)` is
    # 0, so reading it as one would open the gate on every run with no
    # engagement terms at all.
    terms_waive = (
        terms.get("embargoDays") is not None and terms_embargo == 0)
    policy_waives_embargo = _policy_waives_embargo(policy) or terms_waive
    if terms_policy == "immediate" or (policy_waives_embargo and max_embargo == 0):
        public_release_day = max_embargo
    else:
        public_release_day = max(max_embargo, fix_days)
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
    plat_early = platform(policy)
    if disclosure_mode(policy) == "contest":
        # A contest has a fundamentally different disclosure model, and the
        # coordinated default is not merely a wrong shape here: following a
        # 90-day private embargo on a contest submission means missing the
        # judging deadline, which is the only deadline that exists. Findings go
        # to the platform's judging process rather than to a vendor security
        # contact; the timeline IS the judging schedule; there is no vendor
        # acknowledgement to wait on; and contest safe-harbor terms are the ones
        # that protect the auditor. (#3541)
        submit_to = f"{plat_early} judging" if plat_early else "platform judging"
        timeline = [
            _entry(0, "submitted", f"auditor to {submit_to}",
                   "findings submitted to the contest before the deadline"),
            _entry(public_release_day, "judging-complete", submit_to,
                   "judging concludes and the platform publishes; publication "
                   "follows the platform's schedule, not a negotiated embargo"),
        ]
        parties = [p for p in (submit_to, "auditor") if p]
    else:
        timeline = [
            _entry(0, "report-delivered", "auditor to vendor",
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
        ready, rationale = True, "policy is immediate disclosure, so there is no embargo"
    elif rd is None or td is None:
        # Distinguish "not supplied" from "supplied but unparseable" so a
        # malformed date isn't silently swallowed into a generic hint (#1786).
        problems: list[str] = []
        for label, raw, parsed in (
            ("report-date", report_date, rd), ("today", today, td),
        ):
            if (raw or "").strip():
                if parsed is None:
                    problems.append(
                        f"{label} {raw.strip()!r} is not a valid ISO date "
                        f"(YYYY-MM-DD)"
                    )
            else:
                problems.append(f"missing --{label}")
        ready, rationale = False, (
            "cannot evaluate the public-release gate: " + "; ".join(problems)
        )
    else:
        public_release = rd + timedelta(days=public_release_day)
        ready = td >= public_release
        rationale = (
            f"today {td.isoformat()} {'>=' if ready else '<'} public-release "
            f"{public_release.isoformat()} (release day {public_release_day}d)"
        )

    plat = plat_early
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
        + ("; engagement is anchored to deployed on-chain code, so findings "
           "default to the private-live track" if engagement_deployed else "")
        + (f"; {len(suppressed)} non-disclosable p7 record(s) suppressed"
           if suppressed else "")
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
        suppressedRecords=suppressed,
    )
    # Each FindingEmbargo above carries the per-finding disclosure primitives
    # doc 8.6 mandates — chosen track, embargo window, public-on date, and (for
    # private-live) the safe-harbor reference. ``merge_embargo_into_report``
    # below folds them into report.json.findings[].disclosure. (#1207)
    return plan.to_dict()


# Fields of the per-finding disclosure block carried into report.json. Keyed by
# the report-json key → the FindingEmbargo field it reads.
_DISCLOSURE_FIELDS: dict[str, str] = {
    "track": "track",
    "embargoDays": "embargoDays",
    "publicOn": "publicOn",
    "safeHarbor": "safeHarbor",
}

# Finding-id keys tried, in order, when matching a report finding to an embargo
# block: the report id (H-01), then the upstream candidate id, then the source
# id — the embargo's ``findingId`` is derived from the triaged finding's id,
# which report findings carry forward as ``findingId`` / ``sourceId``. (#1281)
_FINDING_ID_KEYS: tuple[str, ...] = ("id", "findingId", "sourceId")


@overload
def merge_embargo_into_report(report: dict, plan: dict | None) -> dict: ...
@overload
def merge_embargo_into_report(report: None, plan: dict | None) -> None: ...
def merge_embargo_into_report(report: dict | None, plan: dict | None) -> dict | None:
    """Fold the per-finding embargo block into ``report.json`` findings (#1207).

    Phase 8.6 computes a per-finding embargo block — ``track`` / ``embargoDays``
    / ``publicOn`` / ``safeHarbor`` — in the standalone ``DisclosurePlan``
    artifact, but the report-assembly pass never read it, so
    ``report.json.findings[].disclosure`` was never populated: a consumer
    reading only ``report.json`` saw no per-finding disclosure track. This
    overlays each finding's block onto the matching ``report["findings"]`` entry,
    keyed by finding id (report ``id`` → upstream ``findingId`` → ``sourceId``),
    and returns *report* (mutated in place, returned for convenience).

    Run it on the assembled report dict **after** ``merge_report`` (#1195) so the
    auditor's prose is untouched and the derived block is not clobbered on a
    re-run; setting the block is idempotent. Absent / malformed inputs
    (``None``, non-dict, non-list findings/embargoes) degrade to a no-op and
    never raise.
    """
    if not isinstance(report, dict) or not isinstance(plan, dict):
        return report
    embargoes = plan.get("embargoes")
    if not isinstance(embargoes, list):
        return report

    by_id: dict[str, dict] = {}
    for e in embargoes:
        if not isinstance(e, dict):
            continue
        fid = str(e.get("findingId", "")).strip()
        if fid:
            by_id.setdefault(fid, e)
    if not by_id:
        return report

    findings = report.get("findings")
    if not isinstance(findings, list):
        return report

    for f in findings:
        if not isinstance(f, dict):
            continue
        block = None
        for key in _FINDING_ID_KEYS:
            fid = str(f.get(key, "")).strip()
            if fid and fid in by_id:
                block = by_id[fid]
                break
        if block is None:
            continue
        f["disclosure"] = {
            out_key: block.get(src_key, "")
            for out_key, src_key in _DISCLOSURE_FIELDS.items()
        }
    return report
