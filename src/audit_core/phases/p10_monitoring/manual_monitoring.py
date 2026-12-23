"""
Phase 10C — Manual Monitoring Finalisation.

Populates the always-empty, human-owned fields of ``monitoring.json``:
  10C.1 — Ownership          (owner / on-call / runbook links per monitor)
  10C.2 — Incident response  (pause-drill date, escalation tree, war-room channel)
  10C.3 — Bug bounty         (scope + payout tiers; disclosed report.json findings
                              seeded as known-reported out-of-scope baseline)
  10C.4 — Threshold calib.   (replace generic "> X%" placeholders with values)

→ rewrites ``monitoring.json`` with manual fields + 10B scaffolds folded in.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from audit_core.models import (
    BugBounty,
    ContinuousAudit,
    DiffTrigger,
    IncidentResponse,
    InvariantCoverage,
    InvariantCoverageMatrix,
    Monitor,
    Monitoring,
    MonitoringPlan,
    MonitorScaffold,
    PayoutTiers,
    ReAuditWorkflow,
    TriageSLA,
)
from audit_core.runner import log, save_raw

PHASE = "10C"


def _log(msg: str) -> None:
    log(PHASE, msg)


def _pick(cls: type, d: dict) -> dict:
    fields = getattr(cls, "__dataclass_fields__", {})
    return {k: v for k, v in d.items() if k in fields}


# ── reconstruction ─────────────────────────────────────────────────────


def _monitoring_from_dict(d: dict) -> Monitoring:
    mon = Monitoring()
    plan = d.get("monitoringPlan") or {}
    if isinstance(plan, dict):
        mp = MonitoringPlan(**_pick(MonitoringPlan, {
            k: v for k, v in plan.items() if k != "monitors"
        }))
        mp.monitors = [
            Monitor(**_pick(Monitor, m))
            for m in (plan.get("monitors") or []) if isinstance(m, dict)
        ]
        mon.monitoringPlan = mp
    ir = d.get("incidentResponse") or {}
    if isinstance(ir, dict):
        mon.incidentResponse = IncidentResponse(**_pick(IncidentResponse, ir))
    ca = d.get("continuousAudit") or {}
    if isinstance(ca, dict):
        cont = ContinuousAudit(**_pick(ContinuousAudit, {
            k: v for k, v in ca.items()
            if k not in ("diffTriggers", "reAuditWorkflow")
        }))
        cont.diffTriggers = [
            DiffTrigger(**_pick(DiffTrigger, t))
            for t in (ca.get("diffTriggers") or []) if isinstance(t, dict)
        ]
        raw = ca.get("reAuditWorkflow") or {}
        if isinstance(raw, dict):
            cont.reAuditWorkflow = ReAuditWorkflow(**_pick(ReAuditWorkflow, raw))
        mon.continuousAudit = cont
    bb = d.get("bugBounty") or {}
    if isinstance(bb, dict):
        bounty = BugBounty(**_pick(BugBounty, {
            k: v for k, v in bb.items()
            if k not in ("payoutTiers", "triageSLA")
        }))
        if isinstance(bb.get("payoutTiers"), dict):
            bounty.payoutTiers = PayoutTiers(**_pick(PayoutTiers, bb["payoutTiers"]))
        if isinstance(bb.get("triageSLA"), dict):
            bounty.triageSLA = TriageSLA(**_pick(TriageSLA, bb["triageSLA"]))
        mon.bugBounty = bounty
    ic = d.get("invariantCoverage") or {}
    if isinstance(ic, dict):
        cov = InvariantCoverageMatrix(**_pick(InvariantCoverageMatrix, {
            k: v for k, v in ic.items() if k != "entries"
        }))
        cov.entries = [
            InvariantCoverage(**_pick(InvariantCoverage, e))
            for e in (ic.get("entries") or []) if isinstance(e, dict)
        ]
        mon.invariantCoverage = cov
    mon.scaffolds = [
        MonitorScaffold(**_pick(MonitorScaffold, s))
        for s in (d.get("scaffolds") or []) if isinstance(s, dict)
    ]
    mon.status = d.get("status", mon.status)
    return mon


# ── 10C.4  Threshold calibration ───────────────────────────────────────

_DEFAULT_THRESHOLDS: dict[str, str] = {
    "value-movement": "> 50000 USD per tx or > 250000 USD per day",
    "oracle-deviation": "deviation > 2% or staleness > heartbeat",
    "privileged-action": "any invocation",
    "invariant": "invariant == false",
    "failed-tx": "> 3 reverts per 100 blocks",
}

#: Preset threshold tiers per monitor type, lowest (tightest) first; each
#: includes the static default. The typed model picks a tier by TVL and flow
#: (10.9); the numbers are the table's, never a model output. A $200k protocol
#: and a $2B one used to get the same $50k alert line. (#3892)
_THRESHOLD_TIERS: dict[str, tuple[str, ...]] = {
    "value-movement": (
        "> 5000 USD per tx or > 25000 USD per day",
        _DEFAULT_THRESHOLDS["value-movement"],
        "> 500000 USD per tx or > 2500000 USD per day",
        "> 5000000 USD per tx or > 25000000 USD per day",
    ),
    "oracle-deviation": (
        "deviation > 0.5% or staleness > heartbeat",
        _DEFAULT_THRESHOLDS["oracle-deviation"],
        "deviation > 5% or staleness > heartbeat",
    ),
    "failed-tx": (
        "> 1 revert per 100 blocks",
        _DEFAULT_THRESHOLDS["failed-tx"],
        "> 10 reverts per 100 blocks",
    ),
}

_PLACEHOLDER_RE = re.compile(r">\s*X\s*%|deviation\s*>\s*X%|>\s*X\b", re.IGNORECASE)
# Word-placeholders 10A emits, e.g. the value-movement monitor's
# "> configured per-tx and per-day cap" (no literal "X" for _PLACEHOLDER_RE).
_VAGUE_WORDS_RE = re.compile(
    r"\b(configured|cap|tbd|placeholder|threshold)\b", re.IGNORECASE,
)
_HAS_NUMBER_RE = re.compile(r"\d")


def _is_placeholder_threshold(th: str) -> bool:
    """A threshold that hasn't been given a concrete value yet."""
    if not th:
        return True
    if _PLACEHOLDER_RE.search(th):
        return True
    # A word-placeholder ("configured", "cap") with no concrete number — the
    # calibrated defaults DO carry numbers, so they aren't re-flagged.
    return bool(_VAGUE_WORDS_RE.search(th)) and not _HAS_NUMBER_RE.search(th)


def calibrate_thresholds(monitors: list[Monitor]) -> int:
    """10C.4 — replace generic placeholders with concrete thresholds."""
    changed = 0
    for m in monitors:
        th = m.threshold or ""
        if _is_placeholder_threshold(th):
            default = _DEFAULT_THRESHOLDS.get(m.type, "")
            if default and default != th:
                m.threshold = default
                changed += 1
    return changed


# ── 10C.3  Bug-bounty known-issue baseline ─────────────────────────────


def _seed_triage_log(report: dict) -> list[str]:
    """Pre-seed the bounty triage log with the known-issue dedup baseline.

    Every finding already in ``report.json`` is a known issue the program must
    not pay out again as new (doc 10.4.4). Logging each up front as
    ``known-reported`` gives the bounty program a populated dedup ledger at
    stand-up instead of a silently-empty ``submissionsTriaged``, so the
    documented triage-log deliverable actually exists.

    Scope: this seeds the *baseline* from the audit report — the one dedup
    source threaded into 10C. Live matching of incoming submissions and the
    richer ``already-fixed`` outcome (which needs ``remediation.json``, not
    passed here) are the bounty-dedup machinery tracked in #1235. (#1252)
    """
    log: list[str] = []
    seen: set[str] = set()
    for f in report.get("findings") or []:
        if not isinstance(f, dict):
            continue
        fid = str(f.get("id") or f.get("title") or "").strip()
        if not fid or fid in seen:
            continue
        seen.add(fid)
        title = str(f.get("title") or "").strip()
        label = f"{fid}: {title}" if title and title != fid else fid
        log.append(f"{label} (known-reported: audit finding, dedup baseline)")
    return log


# ── orchestrator ───────────────────────────────────────────────────────


def run_manual_monitoring(
    repo: Path,
    monitoring: dict,
    *,
    report: dict | None = None,
    scaffolds: list | None = None,
    re_audit_workflow: dict | None = None,
    owner: str = "",
    on_call: str = "",
    war_room: str = "",
    pause_drill_date: str = "",
    escalation_tree: list[str] | None = None,
    runbook_base: str = "",
    re_audit_scope: str = "",
    last_diff_reviewed: str = "",
    output_dir: Path | None = None,
    scope: dict | None = None,
    value_flow: dict | None = None,
    submissions: list | None = None,
) -> Monitoring:
    """Phase 10C — populate human-owned monitoring fields → Monitoring.

    *scope* and *value_flow* feed the typed threshold-tier choice (10.9) and
    are unused without ``TYPESAFE_API_KEY``. *submissions* are bounty
    submissions to rank against the report's findings (10.13); without the
    key the dedup is not run and ``bugBounty.jev.submissionDedup`` says so.
    """
    _log("finalising monitoring plan")

    report = report or {}
    mon = _monitoring_from_dict(monitoring)

    # Fold in 10B scaffolds / workflow if supplied.
    if scaffolds is not None:
        mon.scaffolds = [
            s if isinstance(s, MonitorScaffold)
            else MonitorScaffold(**_pick(MonitorScaffold, s))
            for s in scaffolds
        ]
    if re_audit_workflow is not None and isinstance(re_audit_workflow, dict):
        mon.continuousAudit.reAuditWorkflow = ReAuditWorkflow(
            **_pick(ReAuditWorkflow, re_audit_workflow),
        )

    # 10C.3.5 — re-audit sign-off (doc 10.3.2): record the operator's decision on
    # which diff to re-audit and confirmation it was reviewed, then flip the
    # continuous-audit loop into its terminal `re-audit-triggered` state so the
    # loop has a state the operator can actually reach. Only transitions from the
    # benign default — an open incident / decommissioned status is preserved. (#1245)
    ca = mon.continuousAudit
    ca.reAuditScope = re_audit_scope or ca.reAuditScope
    ca.lastDiffReviewed = last_diff_reviewed or ca.lastDiffReviewed
    if ca.reAuditScope and mon.status == "monitoring-active":
        mon.status = "re-audit-triggered"

    # 10C.1 — ownership / on-call / runbook links.
    mon.monitoringPlan.owner = owner or mon.monitoringPlan.owner
    mon.monitoringPlan.onCallRotation = on_call or mon.monitoringPlan.onCallRotation
    for m in mon.monitoringPlan.monitors:
        if owner and not m.owner:
            m.owner = owner
        if not m.runbookLink:
            base = runbook_base.rstrip("/") if runbook_base else "runbooks"
            m.runbookLink = f"{base}/{(m.id or m.type or 'monitor').lower()}.md"

    # 10C.2 — incident-response playbook.
    ir = mon.incidentResponse
    ir.pauseDrillDate = pause_drill_date or ir.pauseDrillDate
    ir.warRoomChannel = war_room or ir.warRoomChannel or "#war-room"
    if escalation_tree:
        ir.escalationTree = list(escalation_tree)
    elif not ir.escalationTree:
        ir.escalationTree = ["on-call", "security-lead", "protocol-multisig"]
    if not ir.responsePlaybooks:
        playbooks = [
            s.path for s in mon.scaffolds
            if s.type == "incident-runbook" and s.path
        ]
        if playbooks:
            ir.responsePlaybooks = playbooks

    # 10C.3 — bug-bounty scope + payout tiers.
    # Don't fabricate a platform: when 10A found no active program (platform=""),
    # asserting "Immunefi" invents a bounty program the protocol doesn't run. The
    # operator sets the real platform via the manual `bugBounty` entry. (#1237)
    #
    # Do NOT drop in-scope contracts just because they appear in a finding's
    # affectedCode. Doc 10.4.4's "out of scope" is about already-*disclosed
    # findings*, not whole files; dropping a contract removes the most-scrutinised
    # code — where undiscovered variants are most likely — from the bounty,
    # undercutting it. Every in-scope contract stays in `bb.scope`; the disclosed
    # findings are instead surfaced as concrete out-of-scope (`known-reported`)
    # entries in `submissionsTriaged` below, matching the "Findings already
    # disclosed" out-of-scope prose the bounty scope markdown renders. (#1742)
    bb = mon.bugBounty
    # Seed the triaged-submission log with the known-issue dedup baseline from
    # report.json so the disclosed findings are surfaced as concrete out-of-scope
    # items (not just prose) and the documented deliverable isn't a silently-empty
    # list. An operator-supplied log (already populated) is preserved. (#1252, #1742)
    if not bb.submissionsTriaged:
        bb.submissionsTriaged = _seed_triage_log(report)
    if bb.payoutTiers == PayoutTiers():
        bb.payoutTiers = PayoutTiers(
            critical="$100k+", high="$25k-$100k",
            medium="$5k-$25k", low="$1k-$5k",
        )
    if bb.triageSLA == TriageSLA():
        bb.triageSLA = TriageSLA(
            acknowledge="24h", validate="72h", payout="30d",
        )

    # 10C.3 — bounty submission dedup (10.13): each supplied submission is
    # ranked against the report's findings for the agent to confirm. It never
    # sets a submission's status. (#3898, #1235)
    from audit_core import jev

    if submissions:
        if jev.enabled():
            from audit_core.phases.p10_monitoring import jev_p10

            sess = jev_p10.session(output_dir)
            rows = jev_p10.dedup_submissions(
                repo, list(submissions),
                [f for f in (report.get("findings") or []) if isinstance(f, dict)], sess)
            bb.jev = {**bb.jev, "submissionDedup": rows}
        else:
            bb.jev = {**bb.jev, "submissionDedup": {"skippedReason": jev.skip_reason()}}

    # 10C.4 — threshold calibration. With the typed model on, a placeholder
    # threshold first gets the preset tier a Score picks from TVL and flow
    # (10.9, #3892); whatever it leaves gets the static default as before.
    if jev.enabled():
        from audit_core.phases.p10_monitoring import jev_p10
        from audit_core.phases.p10_monitoring.automated_monitoring import _resolve_tvl

        jev_p10.pick_threshold_tiers(
            mon.monitoringPlan.monitors, _THRESHOLD_TIERS, _DEFAULT_THRESHOLDS,
            _is_placeholder_threshold, _resolve_tvl(scope or {}, report),
            value_flow or {}, jev_p10.session(output_dir))
    calibrated = calibrate_thresholds(mon.monitoringPlan.monitors)

    if output_dir:
        save_raw(
            output_dir, "monitoring-final-summary",
            json.dumps(mon.to_dict(), indent=2),
        )

    _log(
        f"finalised: {len(mon.monitoringPlan.monitors)} monitors, "
        f"{len(mon.scaffolds)} scaffolds, {calibrated} thresholds calibrated"
    )
    return mon


def _read_json(path: Path) -> object:
    try:
        return json.loads(path.read_text(errors="replace"))
    except (OSError, ValueError):
        return None


def monitor_finalize_jev_inputs(output_dir: Path, submissions: object = None) -> dict:
    """The typed-decision kwargs of :func:`run_manual_monitoring` (10.9, 10.13).

    One helper for the CLI and the MCP tool. Without ``TYPESAFE_API_KEY`` and
    without a submissions file it is empty, so the call is the one it was
    before the model existed. A submissions file is read either way: without
    the key the dedup records that it was skipped, as #3898 asks.
    """
    from audit_core import jev

    out: dict = {}
    if submissions:
        data = _read_json(Path(str(submissions)))
        if isinstance(data, dict):
            data = data.get("submissions")
        if isinstance(data, list) and data:
            out["submissions"] = data
    if jev.enabled():
        root = Path(str(output_dir))
        for key, rel in (("scope", "p0_scoping/scope.json"),
                         ("value_flow", "p1_fingerprinting/value-flow.json")):
            data = _read_json(root / rel)
            if isinstance(data, dict):
                out[key] = data
    return out
