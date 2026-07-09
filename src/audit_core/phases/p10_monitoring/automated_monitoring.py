"""
Phase 10A — Automated Monitoring Derivation.

Consumes the terminal remediation artifact plus upstream context (actors,
value-flow, invariants, report, recon) and derives an initial, auditor-owned
monitoring plan: alert monitors, an incident-response skeleton, a
continuous / re-audit loop, and a bug-bounty operating record.

(Formerly ``monitoring_setup``; that module now re-exports from here for
backward compatibility.)

Output: ``monitoring.json`` (``Monitoring`` model).
"""

from __future__ import annotations

from pathlib import Path

from audit_core.models import (
    BugBounty,
    ContinuousAudit,
    DiffTrigger,
    IncidentResponse,
    Monitor,
    Monitoring,
    MonitoringPlan,
    PayoutTiers,
    TriageSLA,
)
from audit_core.runner import log

PHASE = "10A"


def _log(msg: str) -> None:
    log(PHASE, msg)


def _derive_monitors(
    actors: dict,
    value_flow: dict,
    invariants: dict,
    remediation: dict,
) -> list[Monitor]:
    monitors: list[Monitor] = []

    def _add(**kw) -> None:
        kw["id"] = f"M{len(monitors) + 1:03d}"
        monitors.append(Monitor(**kw))

    # Privileged-action monitors from the actor / privilege model.
    for a in actors.get("actors", []):
        if not isinstance(a, dict):
            continue
        privileged = a.get("powers") or a.get("trustLevel", "").lower() in (
            "privileged", "admin", "trusted", "owner",
        )
        if privileged:
            _add(
                type="privileged-action",
                tool="OZ Defender/Sentinel",
                trigger=f"{a.get('name', 'privileged role')} executes a privileged call",
                threshold="any invocation",
                severity="high",
                owner=a.get("name", ""),
            )

    # Value-movement monitor when the protocol holds custody or extracts fees.
    vc = value_flow.get("valueCustody", {}) if isinstance(value_flow, dict) else {}
    if vc.get("direct") or value_flow.get("feeExtractionPoints"):
        _add(
            type="value-movement",
            tool="Forta",
            trigger="large custody outflow / unexpected withdrawal",
            threshold="> configured per-tx and per-day cap",
            severity="critical",
        )

    # Oracle-deviation monitor when oracle risks were flagged.
    orisks = value_flow.get("oracleRisks", {}) if isinstance(value_flow, dict) else {}
    if isinstance(orisks, dict) and any(
        orisks.get(k) for k in (
            "multiOracleNoDeviation", "twapShortWindows", "decimalMismatches",
            "roundCompletenessGaps",
        )
    ):
        _add(
            type="oracle-deviation",
            tool="Chainlink",
            trigger="oracle answer deviates beyond threshold or goes stale",
            threshold="deviation > X% or staleness > heartbeat",
            severity="high",
        )

    # Invariant monitors from the extracted invariants (cap to keep it actionable).
    inv_entries: list = []
    for bucket in ("accounting", "authorization", "lifecycle", "economic"):
        inv_entries.extend(invariants.get(bucket, []) or [])
    for inv in inv_entries[:5]:
        desc = inv.get("description", "") if isinstance(inv, dict) else str(inv)
        _add(
            type="invariant",
            tool="custom-watcher",
            trigger=f"invariant broken on-chain: {desc}"[:200],
            threshold="invariant == false",
            severity="critical",
        )

    # Seed from remediation's operational-readiness monitoring recommendations.
    op = remediation.get("operationalReadiness", {}) if isinstance(remediation, dict) else {}
    for rec in (op.get("monitoring", []) or []):
        text = rec if isinstance(rec, str) else rec.get("description", "")
        if text:
            _add(
                type="invariant",
                tool="custom-watcher",
                trigger=text[:200],
                threshold="",
                severity="medium",
            )

    return monitors


def _derive_watched_contracts(scope: dict, fingerprint: dict) -> list[str]:
    contracts: list[str] = []
    sc = scope.get("scope", scope) if isinstance(scope, dict) else {}
    for key in ("inScope", "files", "contracts"):
        vals = sc.get(key) if isinstance(sc, dict) else None
        if isinstance(vals, list):
            contracts.extend(str(v) for v in vals)
    if not contracts and isinstance(fingerprint, dict):
        fp_scope = fingerprint.get("scope", {})
        if isinstance(fp_scope, dict):
            contracts.extend(str(v) for v in fp_scope.get("inScope", []) or [])
    # Deduplicate, preserve order.
    seen: set[str] = set()
    out: list[str] = []
    for c in contracts:
        if c not in seen:
            seen.add(c)
            out.append(c)
    return out


def _default_diff_triggers() -> list[DiffTrigger]:
    return [
        DiffTrigger(trigger="upgrade", action="diff-aware-audit", reAuditPhase="1"),
        DiffTrigger(trigger="new-deployment", action="re-scope", reAuditPhase="0"),
        DiffTrigger(trigger="param-change", action="re-scope", reAuditPhase="2"),
        DiffTrigger(trigger="dependency-bump", action="diff-aware-audit", reAuditPhase="1"),
    ]


def run_monitoring_setup(
    repo: Path,
    *,
    remediation: dict | None = None,
    report: dict | None = None,
    actors: dict | None = None,
    value_flow: dict | None = None,
    invariants: dict | None = None,
    recon: dict | None = None,
    scope: dict | None = None,
    fingerprint: dict | None = None,
    output_dir: Path | None = None,
) -> Monitoring:
    """Phase 10 — derive an initial monitoring plan from the audit artifacts."""
    remediation = remediation or {}
    report = report or {}
    actors = actors or {}
    value_flow = value_flow or {}
    invariants = invariants or {}
    recon = recon or {}
    scope = scope or {}
    fingerprint = fingerprint or {}

    _log("deriving post-deployment monitoring plan")

    mon = Monitoring()

    # 10.2 — Live monitoring plan.
    mon.monitoringPlan = MonitoringPlan(
        monitors=_derive_monitors(actors, value_flow, invariants, remediation),
    )

    # 10.1 — Incident-response skeleton (seed from operational readiness).
    op = remediation.get("operationalReadiness", {}) if isinstance(remediation, dict) else {}
    mon.incidentResponse = IncidentResponse(
        onChainResponsePlaybook=op.get("emergencyProcedures", ""),
    )

    # 10.3 — Continuous / re-audit loop.
    mon.continuousAudit = ContinuousAudit(
        watchedContracts=_derive_watched_contracts(scope, fingerprint),
        diffTriggers=_default_diff_triggers(),
    )

    # 10.4 — Bug-bounty operation.
    active = bool(recon.get("activeBountyProgram")) if isinstance(recon, dict) else False
    disclosure = recon.get("disclosureHistory", {}) if isinstance(recon, dict) else {}
    platform = ""
    if isinstance(disclosure, dict):
        platform = disclosure.get("platform", "")
    if not platform and active:
        platform = "Immunefi"
    bounty_scope = _derive_watched_contracts(scope, fingerprint)
    mon.bugBounty = BugBounty(
        platform=platform,
        scope=bounty_scope,
        payoutTiers=PayoutTiers(),
        triageSLA=TriageSLA(),
    )

    _log(
        f"monitors={len(mon.monitoringPlan.monitors)} "
        f"watched={len(mon.continuousAudit.watchedContracts)} "
        f"bounty={'active' if active else 'none'}"
    )
    return mon


# Canonical 10A name; ``run_monitoring_setup`` is kept as a back-compat alias.
run_automated_monitoring = run_monitoring_setup
