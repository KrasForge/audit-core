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

import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from audit_core.jev import JevAnswer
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
    PayoutTiers,
    TraceLink,
    TriageSLA,
)
from audit_core.runner import log

PHASE = "10A"


def _log(msg: str) -> None:
    log(PHASE, msg)


def _attr(obj, key: str, default=""):
    """Read *key* from a dataclass instance or a plain dict."""
    if isinstance(obj, dict):
        return obj.get(key, default)
    return getattr(obj, key, default)


# Report findings worth a live-variant monitor: the exploitable severities an
# operator watches for a re-occurrence of. Lower / informational findings are not
# "attack vectors to expect a live variant of" (doc 10.1), so they are skipped.
_LIVE_VARIANT_SEVERITIES = frozenset({"critical", "high", "medium"})
# Bound the finding-derived monitors so the live plan stays actionable, mirroring
# the invariant-monitor cap above.
_FINDING_MONITOR_CAP = 10


def _derive_monitors(
    actors: dict,
    value_flow: dict,
    invariants: dict,
    remediation: dict,
    fingerprint: dict | None = None,
    report: dict | None = None,
    *,
    invariant_answers: Mapping[int, Mapping[str, JevAnswer]] | None = None,
    event_answers: Mapping[str, JevAnswer] | None = None,
    finding_answers: Mapping[str, Mapping[str, JevAnswer]] | None = None,
    dropped: dict | None = None,
) -> list[Monitor]:
    """The monitor plan. Pure.

    The ``*_answers`` are the typed model's (10.2, 10.3, 10.4), keyed by
    invariant position, event name and finding key; ``None`` (the no-key path)
    is today's selection exactly. *dropped* receives what an answer kept out of
    the plan, so the caller can record it. (#3722)
    """
    fingerprint = fingerprint or {}
    report = report or {}
    monitors: list[Monitor] = []

    def _add(**kw) -> None:
        kw["id"] = f"M{len(monitors) + 1:03d}"
        monitors.append(Monitor(**kw))

    # Privileged-action monitors from the actor / privilege model.
    for a in actors.get("actors", []):
        if not isinstance(a, dict):
            continue
        privileged = a.get("powers") or (a.get("trustLevel") or "").lower() in (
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

    # Upgrade monitor for upgradeable proxies — watches the implementation slot so
    # a code change trips the 10.3 re-audit loop (doc 10.2.2). Only emitted when the
    # fingerprint reports an upgrade model, mirroring 9B's upgradeable check; without
    # it an `upgrade` Monitor.type never reaches 10B's scaffold chain. (#1243)
    upgrade_model = str(fingerprint.get("upgradeModel", "") or "").strip().lower()
    if upgrade_model not in ("", "none"):
        _add(
            type="upgrade",
            tool="OZ Defender/Sentinel",
            trigger=f"proxy implementation changed ({upgrade_model}), trigger re-audit",
            threshold="any Upgraded(address) event",
            severity="high",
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
            "roundCompletenessGaps", "timeStalenessGaps", "unvalidatedZeroPrice",
            "l2GracePeriodMissing",
        )
    ):
        _add(
            type="oracle-deviation",
            tool="Chainlink",
            trigger="oracle answer deviates beyond threshold or goes stale",
            threshold="deviation > X% or staleness > heartbeat",
            severity="high",
        )

    # Invariant monitors — only for invariants that are monitorable on-chain
    # (skip off-chain/documentary ones), capped to keep it actionable. The
    # selection is `plan_invariant_monitors`, which build_invariant_coverage
    # also reads, so the two never disagree: they used to mirror one keyword
    # test by hand, and a second classifier (the 10.2 Choice) would have let
    # them drift. (#3884)
    entries = _iter_invariant_entries(invariants)
    inv_plan = plan_invariant_monitors(invariants, invariant_answers)
    for pos in inv_plan["chosen"]:
        desc = _invariant_text(entries[pos][1])
        _add(
            type="invariant",
            tool="custom-watcher",
            trigger=f"invariant broken on-chain: {desc}"[:200],
            threshold="invariant == false",
            severity="critical",
        )
        if inv_plan["jev"].get(pos):
            monitors[-1].jev = dict(inv_plan["jev"][pos])

    # Seed from remediation's operational-readiness monitoring recommendations.
    # These are the event names p9 collected from every `emit`; the 10.3 Noul
    # keeps an event out when it carries no security signal for this target
    # (an ENS resolver record used for display, #3461), and the drop is
    # recorded with its probability rather than lost. (#3903)
    op = remediation.get("operationalReadiness", {}) if isinstance(remediation, dict) else {}
    for rec in (op.get("monitoring", []) or []):
        text = rec if isinstance(rec, str) else rec.get("description", "")
        if text:
            ans = (event_answers or {}).get(text) if isinstance(rec, str) else None
            if ans is not None and float(ans.value) < _jev().EVENT_RELEVANCE_TAU:
                if dropped is not None:
                    dropped.setdefault("skippedEvents", []).append({
                        "event": text,
                        "reason": (
                            "the typed model judged this event not security-relevant "
                            "for this target, so it emits no monitor"
                        ),
                        "heuristicValue": "monitor every emitted event",
                        **ans.provenance(),
                    })
                continue
            _add(
                type="invariant",
                tool="custom-watcher",
                trigger=text[:200],
                threshold="",
                severity="medium",
            )
            if ans is not None:
                monitors[-1].jev = {"securityRelevant": _stamp(ans, True, applied=True)}

    # Known-finding monitors — each material audit finding is a proven attack
    # vector to watch for a live variant of on-chain. Doc 10.1 lists report.json
    # `findings[]` as the incident-response input ("known attack vectors to expect
    # a live variant of"), and the 10.1.5 worked example places findings-derived
    # monitors in `monitoringPlan.monitors[]`. Deduped by id (fallback title),
    # restricted to material severities, and capped to keep the plan actionable.
    # Absent report / findings → no monitors (clean no-op). This is the 10A-side
    # consumption of the threaded report; the 10.4 bounty dedup / triage baseline
    # is seeded separately in 10C (#1252). (#1241)
    #
    # With the typed model, the 10.4 Noul drops a finding whose live variant
    # leaves no on-chain trace and the likelihood Score orders the rest, so the
    # cap spends its ten slots on the likeliest observable variants rather than
    # on report order. The finding's own severity is never changed. (#3885)
    candidates = known_finding_candidates(report)
    ranks = {c[0]: r for r, c in enumerate(candidates)}
    ordered = candidates
    if finding_answers:
        kept: list[tuple[str, str, str, str]] = []
        for cand in candidates:
            obs = (finding_answers.get(cand[0]) or {}).get("observable")
            if obs is not None and float(obs.value) < _jev().FINDING_OBSERVABLE_TAU:
                if dropped is not None:
                    dropped.setdefault("skippedFindings", []).append({
                        "finding": cand[0],
                        "reason": (
                            "the typed model judged a live variant of this finding "
                            "not observable on-chain, so it emits no monitor"
                        ),
                        "heuristicValue": f"report order {ranks[cand[0]] + 1}",
                        **obs.provenance(),
                    })
                continue
            kept.append(cand)

        # Answered first, by likelihood; an unanswered finding keeps its report
        # position behind them. Stable, so equal scores keep report order.
        def _order(cand: tuple[str, str, str, str]) -> tuple:
            lk = (finding_answers.get(cand[0]) or {}).get("likelihood")
            if lk is not None:
                return (0, -float(lk.value), ranks[cand[0]])
            return (1, 0.0, ranks[cand[0]])

        ordered = sorted(kept, key=_order)
    for key, fid, title, sev in ordered[:_FINDING_MONITOR_CAP]:
        label = f"{fid} ({title})" if fid and title else key
        _add(
            type="known-finding",
            tool="custom-watcher",
            trigger=f"live variant of known finding: {label}"[:200],
            threshold="known attack pattern re-observed on-chain",
            severity=sev,
        )
        a = (finding_answers or {}).get(key) or {}
        rec_jev: dict = {}
        if a.get("observable") is not None:
            rec_jev["observable"] = _stamp(a["observable"], True, applied=True)
        if a.get("likelihood") is not None:
            rec_jev["liveVariantLikelihood"] = _stamp(
                a["likelihood"], f"report order {ranks[key] + 1}", applied=True,
                value=_level(a["likelihood"], _jev().LIKELIHOOD_LEVELS))
        if rec_jev:
            monitors[-1].jev = rec_jev

    return monitors


def known_finding_candidates(report: dict | None) -> list[tuple[str, str, str, str]]:
    """``(key, id, title, severity)`` of every material finding, deduped, in
    report order. Pure. The monitor loop and the 10.4 shell read one list."""
    out: list[tuple[str, str, str, str]] = []
    seen: set[str] = set()
    for f in ((report or {}).get("findings") or []):
        if not isinstance(f, dict):
            continue
        sev = str(f.get("severity", "") or "").strip().lower()
        if sev not in _LIVE_VARIANT_SEVERITIES:
            continue
        fid = str(f.get("id") or "").strip()
        title = str(f.get("title") or "").strip()
        key = fid or title
        if not key or key in seen:
            continue
        seen.add(key)
        out.append((key, fid, title, sev))
    return out


# ── Jev (typed-decision model) helpers ─────────────────────────────────

def _jev():
    # Imported lazily: every threshold the pure core applies lives in
    # `jev_signals` (provisional, docs/jev-integration.md §2.7), and the no-key
    # path never reaches a line that reads one.
    from audit_core.phases.p10_monitoring import jev_signals

    return jev_signals


def _stamp(answer: JevAnswer, heuristic: Any, *, applied: bool, value: Any = None) -> dict:
    return _jev().stamp(answer, heuristic, applied=applied, value=value)


def _level(answer: JevAnswer, levels: tuple[str, ...]) -> str:
    return _jev().level_name(answer, levels)


def apply_monitor_severity(monitors: list[Monitor],
                           answers: Mapping[int, Mapping[str, JevAnswer]] | None) -> None:
    """10.1 — a scored severity per monitor, beside the per-type literal. Pure.

    Every monitor of a type used to carry that type's literal, so a privileged
    action that can only set a fee read the same as one that can drain the
    treasury. The Score reads the actor's powers, the value flow and the TVL;
    it replaces the literal only when it clears its bench threshold, and the
    literal stays as ``heuristicValue`` either way. (#3883)
    """
    js = _jev()
    for i, m in enumerate(monitors):
        ans = ((answers or {}).get(i) or {}).get("severity")
        if ans is None:
            continue
        label = js.score_label(ans, js.MONITOR_SEVERITY_LEVELS, js.MONITOR_SEVERITY_TAU)
        heuristic = m.severity
        if label is not None:
            m.severity = label
        m.jev = {**m.jev, "severity": _stamp(
            ans, heuristic, applied=label is not None,
            value=_level(ans, js.MONITOR_SEVERITY_LEVELS))}


# ── 10.5  invariant → monitor coverage matrix ──────────────────────────

# Off-chain concerns that genuinely can't be watched on-chain. The over-broad
# tokens "process" / "audit" / "docs" were dropped — they occur inside on-chain
# invariant text ("deposits processed in order", "audited reserve must cover
# liabilities"), misclassifying real on-chain invariants as unmonitorable.
_OFFCHAIN_KEYWORDS = (
    "documentation", "social", "governance vote", "legal",
    "off-chain", "offchain", "communication", "disclosed",
)
_ONCHAIN_TOKENS = (
    "==", "!=", "<=", ">=", "<", ">", "balance", "total", "supply", "sum",
    "must", "never", "always", "invariant",
    # authorization / access-control invariants are on-chain observable too
    "only", "owner", "admin", "role", "caller", "msg.sender", "auth",
    "access", "pause", "mint", "burn", "withdraw", "deposit", "allowance",
)
_FUNC_TOKEN_RE = re.compile(r"\w+\s*\(")


def _kw_boundary_re(kw: str) -> re.Pattern[str]:
    """Word-boundary matcher so a keyword doesn't match inside another word."""
    body = re.escape(kw)
    prefix = r"(?<![\w-])" if kw[:1].isalnum() else ""
    suffix = r"(?![\w-])" if kw[-1:].isalnum() else ""
    return re.compile(prefix + body + suffix, re.IGNORECASE)


_OFFCHAIN_RES: tuple[re.Pattern[str], ...] = tuple(
    _kw_boundary_re(k) for k in _OFFCHAIN_KEYWORDS
)


def _is_unmonitorable_offchain(text: str) -> bool:
    """Conservative heuristic: default to monitorable, flag only clear off-chain."""
    low = text.lower()
    if any(rx.search(low) for rx in _OFFCHAIN_RES):
        return True
    if any(tok in low for tok in _ONCHAIN_TOKENS):
        return False
    if _FUNC_TOKEN_RE.search(text):
        return False
    # Default to monitorable — only clear off-chain signals flag as unmonitorable.
    return False


def _iter_invariant_entries(invariants: dict) -> list[tuple[str, object]]:
    """(bucket, invariant) across the four buckets, in order."""
    entries: list[tuple[str, object]] = []
    for bucket in ("accounting", "authorization", "lifecycle", "economic"):
        for inv in (invariants.get(bucket, []) or []):
            entries.append((bucket, inv))
    return entries


def _invariant_text(inv: object) -> str:
    """Invariant description. InvariantEntry has no expression/property field."""
    if isinstance(inv, dict):
        return inv.get("description", "") or ""
    return str(inv)


#: How many invariants become monitors.
_INVARIANT_MONITOR_CAP = 5


def plan_invariant_monitors(
    invariants: dict,
    answers: Mapping[int, Mapping[str, JevAnswer]] | None = None,
) -> dict:
    """Which invariants become monitors, in emission order. Pure. (#3884)

    Returns ``{"offchain": {pos: bool}, "chosen": [pos, ...], "jev": {pos:
    {...}}}``. Without *answers* (the no-key path) this is the keyword test and
    the first :data:`_INVARIANT_MONITOR_CAP` monitorable invariants in bucket
    order, exactly as before. With them, the observability Choice replaces the
    keyword test where it clears its threshold (the keyword result kept as
    ``heuristicValue``), and the importance Score orders the candidates, so an
    invariant listed sixth with a higher score displaces one listed first.
    """
    js = _jev() if answers else None
    entries = _iter_invariant_entries(invariants)
    offchain: dict[int, bool] = {}
    records: dict[int, dict] = {}
    for pos, (_b, inv) in enumerate(entries):
        heur = _is_unmonitorable_offchain(_invariant_text(inv))
        off = heur
        a = (answers or {}).get(pos) or {}
        rec: dict = {}
        obs = a.get("observability")
        if obs is not None and js is not None:
            label = js.confident_label(obs, js.INVARIANT_OBSERVABILITY_TAU)
            if label is not None:
                off = label == "off-chain"
            rec["observability"] = _stamp(
                obs, "off-chain" if heur else "monitorable (keyword test)",
                applied=label is not None, value=label or "unknown")
        imp = a.get("importance")
        if imp is not None:
            rec["importance"] = _stamp(
                imp, f"bucket order {pos + 1}", applied=True,
                value=_level(imp, js.IMPORTANCE_LEVELS) if js else imp.level())
        offchain[pos] = off
        if rec:
            records[pos] = rec

    monitorable = [pos for pos in range(len(entries)) if not offchain[pos]]

    def _order(pos: int) -> tuple:
        imp = ((answers or {}).get(pos) or {}).get("importance")
        return (0, -float(imp.value), pos) if imp is not None else (1, 0.0, pos)

    if answers:
        monitorable.sort(key=_order)
    return {"offchain": offchain, "chosen": monitorable[:_INVARIANT_MONITOR_CAP],
            "jev": records}


def build_invariant_coverage(
    invariants: dict,
    monitors: list,
    answers: Mapping[int, Mapping[str, JevAnswer]] | None = None,
) -> InvariantCoverageMatrix:
    """10.5 — map each extracted invariant to its live monitor (or lack thereof)."""
    inv_entries = _iter_invariant_entries(invariants)
    inv_monitors = [m for m in (monitors or []) if _attr(m, "type") == "invariant"]

    # Positions of the invariants that receive an on-chain monitor, in the
    # order _derive_monitors emitted them: both read `plan_invariant_monitors`
    # with the same answers. Pairing by these positions keeps monitorId
    # assignment correct even when some invariants are unmonitorable-offchain
    # (which _derive_monitors skips). (#3884)
    plan = plan_invariant_monitors(invariants, answers)
    pos_to_monitor = dict(zip(plan["chosen"], inv_monitors, strict=False))

    entries: list[InvariantCoverage] = []
    for idx, (bucket, inv) in enumerate(inv_entries):
        desc = _invariant_text(inv)
        inv_id = f"INV-{idx + 1}"
        if isinstance(inv, dict) and inv.get("id"):
            inv_id = str(inv["id"])

        cov = InvariantCoverage(invariantId=inv_id, description=desc, bucket=bucket)
        if plan["jev"].get(idx):
            cov.jev = dict(plan["jev"][idx])
        if plan["offchain"][idx]:
            cov.status = "unmonitorable-offchain"
            cov.reason = "no on-chain-evaluable signal (off-chain / documentary concern)"
        elif idx in pos_to_monitor:
            cov.status = "monitored"
            cov.monitorId = _attr(pos_to_monitor[idx], "id")
        else:
            cov.status = "unmonitored"
            cov.reason = "no monitor derived (coverage cap reached)"
        entries.append(cov)

    return InvariantCoverageMatrix(
        entries=entries,
        total=len(entries),
        monitored=sum(1 for e in entries if e.status == "monitored"),
        unmonitored=sum(1 for e in entries if e.status == "unmonitored"),
        unmonitorableOffchain=sum(
            1 for e in entries if e.status == "unmonitorable-offchain"
        ),
    )


def _norm_invariant(text: object) -> str:
    """Normalise invariant text for a stable description join (case/whitespace)."""
    return " ".join(str(text or "").split()).lower()


def close_finding_traceability(
    report: dict,
    coverage: InvariantCoverageMatrix,
) -> list[TraceLink]:
    """10.5 — close the finding→PoC→invariant→monitor loop (doc 8C.6, #1286).

    p8 writes each report finding's ``TraceLink.monitorRef`` as the violated
    invariant's *description* — a documented join key that, until now, no p9/p10
    code ever read back (the loop was write-only). Here p10 reads it: it resolves
    that key through ``invariantCoverage`` (invariant → live ``monitorId``) and
    emits a closed link whose ``monitorRef`` is the **real monitor id**, so a
    deployed monitor is tied back to the finding it guards.

    Degrades cleanly: no report / no ``traceability`` / no *monitored* matching
    invariant → that finding contributes no link (empty list in the common case),
    so no monitor id is ever fabricated for an unwatched finding.
    """
    links = (report or {}).get("traceability") or []
    if not links or not isinstance(links, list):
        return []

    # Monitored invariants only: description (and id) → live monitor id.
    by_desc: dict[str, str] = {}
    by_id: dict[str, str] = {}
    for e in coverage.entries:
        mid = _attr(e, "monitorId")
        if not mid:
            continue
        desc = _norm_invariant(_attr(e, "description"))
        if desc:
            by_desc.setdefault(desc, mid)
        inv_id = _attr(e, "invariantId")
        if inv_id:
            by_id.setdefault(str(inv_id), mid)

    closed: list[TraceLink] = []
    for link in links:
        if not isinstance(link, dict):
            continue
        # monitorRef is the documented join key (the invariant description);
        # fall back to invariantViolated when a caller left monitorRef blank.
        key = link.get("monitorRef") or link.get("invariantViolated") or ""
        mid = by_id.get(str(key)) or by_desc.get(_norm_invariant(key))
        if not mid:
            continue
        closed.append(TraceLink(
            findingId=link.get("findingId", ""),
            title=link.get("title", ""),
            sourcePhase=link.get("sourcePhase", ""),
            sourceId=link.get("sourceId", ""),
            pocFile=link.get("pocFile", ""),
            pocCommand=link.get("pocCommand", ""),
            invariantViolated=link.get("invariantViolated", ""),
            monitorRef=mid,  # resolved: real monitor id, not the invariant text
        ))
    return closed


def _backfill_monitor_finding_identity(
    monitors: list[Monitor],
    trace_links: list[TraceLink],
) -> None:
    """10.5 — stamp the canonical finding identity onto guarded monitors (#1284).

    Each closed ``TraceLink`` carries the report finding id (``findingId`` = H-01)
    and its source id (``sourceId`` = F-001), with ``monitorRef`` already resolved
    to the live monitor id. Key that back onto the matching monitor so a consumer
    reads ``Monitor.findingId`` directly. First writer wins when several findings
    map to one monitor; monitors that guard no traced finding stay blank.
    """
    by_monitor: dict[str, TraceLink] = {}
    for link in trace_links:
        if link.monitorRef and link.findingId:
            by_monitor.setdefault(link.monitorRef, link)
    for m in monitors:
        match = by_monitor.get(m.id)
        if match and not m.findingId:
            m.findingId = match.findingId
            m.sourceId = match.sourceId


# ── 10.1  incident-response runbook derivation ─────────────────────────

_PAUSE_RE = re.compile(
    r"Pausable|_pause\s*\(|\bpause\s*\(|whenNotPaused|emergencyWithdraw|circuitBreaker"
)


def pause_candidates(repo: Path) -> list[str]:
    """The in-tree contracts whose text names a pause, vendored code excluded.

    What the 10.5 shell asks the shared 9.4 question about. The regex scan in
    :func:`detect_pause_paths` has no vendored exclusion, so a ``Pausable``
    under ``contracts/node_modules/`` counted as this protocol's stop; the
    model is only ever asked about code the protocol owns. (#3886)
    """
    from audit_core.sol_scope import excluded_segment

    out: list[str] = []
    for sub in ("src", "contracts"):
        base = repo / sub
        if not base.is_dir():
            continue
        for sol in sorted(base.rglob("*.sol")):
            try:
                rel_path = sol.relative_to(repo)
                text = sol.read_text(errors="ignore")
            except (OSError, ValueError):
                continue
            if excluded_segment(rel_path) or not _PAUSE_RE.search(text):
                continue
            rel = rel_path.as_posix()
            if rel not in out:
                out.append(rel)
    return out


def detect_pause_paths(
    repo: Path,
    remediation: dict,
    answers: Mapping[str, JevAnswer | None] | None = None,
    record: dict | None = None,
) -> tuple[bool, list[str]]:
    """Scan Solidity sources (+ remediation text) for an on-chain emergency stop.

    *answers* maps each :func:`pause_candidates` contract to the shared 9.4 /
    10.5 ``emergencyStop`` Noul ("an exercisable stop that covers every
    fund-moving function"), or ``None`` for one the model did not answer.
    ``None`` as a whole (the no-key path) is the regex scan exactly. With them,
    a contract is a pause path only when its answer clears the bench
    threshold, so a ``Pausable`` import that leaves ``withdraw`` unguarded no
    longer reads as covered, and a vendored match never does. The regex result
    is kept in *record* as ``heuristicValue``. (#3886)
    """
    heuristic = _regex_pause_paths(repo, remediation)
    if answers is None:
        return bool(heuristic), heuristic
    js = _jev()
    paths: list[str] = []
    per: list[dict] = []
    for rel, ans in answers.items():
        if ans is None:
            # Unanswered: the regex matched it (it is a candidate), so the
            # heuristic stands for this contract.
            covered = True
        else:
            covered = float(ans.value) >= js.PAUSE_TAU
            per.append({"path": rel, "covers": covered, **ans.provenance()})
        if covered and rel not in paths:
            paths.append(rel)
    paths = paths[:5]
    if record is not None:
        record["pausePaths"] = {
            "answer": paths,
            "heuristicValue": heuristic,
            "applied": True,
            "perContract": per,
        }
    return bool(paths), paths


def _regex_pause_paths(repo: Path, remediation: dict) -> list[str]:
    paths: list[str] = []
    for sub in ("src", "contracts"):
        base = repo / sub
        if not base.is_dir():
            continue
        for sol in sorted(base.rglob("*.sol")):
            try:
                text = sol.read_text(errors="ignore")
            except OSError:
                continue
            if _PAUSE_RE.search(text):
                try:
                    rel = sol.relative_to(repo).as_posix()
                except ValueError:
                    rel = sol.name
                if rel not in paths:
                    paths.append(rel)
            if len(paths) >= 5:
                break
        if len(paths) >= 5:
            break

    op = remediation.get("operationalReadiness", {}) if isinstance(remediation, dict) else {}
    emerg = op.get("emergencyProcedures", "") if isinstance(op, dict) else ""
    if isinstance(emerg, str) and _PAUSE_RE.search(emerg):
        note = "remediation.operationalReadiness.emergencyProcedures"
        if note not in paths and len(paths) < 5:
            paths.append(note)

    return paths[:5]


def _escalation_rank(name: str) -> int:
    n = name.lower()
    if any(k in n for k in ("multisig", "governance", "gov", "owner", "admin", "timelock")):
        return 3
    if any(k in n for k in ("security", "guardian")):
        return 2
    return 1  # operator / keeper / relayer / other privileged roles


def privileged_actors(actors: dict) -> list[dict]:
    """The privileged actor records, deduped by name, in actor order. Pure."""
    out: list[dict] = []
    seen: set[str] = set()
    for a in (actors.get("actors", []) if isinstance(actors, dict) else []):
        if not isinstance(a, dict):
            continue
        privileged = a.get("powers") or (a.get("trustLevel") or "").lower() in (
            "privileged", "admin", "trusted", "owner",
        )
        name = (a.get("name") or "").strip()
        if not privileged or not name or name.lower() in seen:
            continue
        seen.add(name.lower())
        out.append(a)
    return out


def build_escalation_tree(
    actors: dict,
    answers: Mapping[str, JevAnswer] | None = None,
    record: dict | None = None,
) -> list[str]:
    """Derive an ordered escalation chain from privileged actors (low → high trust).

    *answers* maps a lower-cased actor name to the 10.6 escalation-class
    Choice. The rank used to be a substring of the name alone, so a
    ``guardian`` with no powers outranked an ``operator`` holding the upgrade
    key. A confident class replaces the name rank; a low-confidence one is
    recorded ``unknown`` and the name rank stands, never the more probable
    class. Every answered actor is recorded in *record* beside its name rank as
    ``heuristicValue``. (#3888)
    """
    actor_list = actors.get("actors", []) if isinstance(actors, dict) else []
    if not actor_list:
        return ["on-call", "security-lead", "protocol-multisig"]

    roles: list[tuple[int, str]] = []
    seen: set[str] = set()
    has_multisig = False
    for a in actor_list:
        if not isinstance(a, dict):
            continue
        privileged = a.get("powers") or (a.get("trustLevel") or "").lower() in (
            "privileged", "admin", "trusted", "owner",
        )
        if not privileged:
            continue
        name = (a.get("name") or "").strip()
        if not name or name.lower() in seen:
            continue
        seen.add(name.lower())
        rank = _escalation_rank(name)
        ans = (answers or {}).get(name.lower())
        if ans is not None:
            js = _jev()
            classes = list(js.ESCALATION_CLASSES)
            label = js.confident_label(ans, js.ESCALATION_TAU)
            heur = classes[rank - 1]
            if label in classes:
                rank = classes.index(label) + 1
            if record is not None:
                record.setdefault("escalationTree", []).append({
                    "actor": name,
                    **_stamp(ans, heur, applied=label in classes, value=label or "unknown"),
                })
        if rank == 3:
            has_multisig = True
        roles.append((rank, name))

    roles.sort(key=lambda r: r[0])
    chain = ["on-call", "security-lead"]
    for _, name in roles:
        if name not in chain:
            chain.append(name)
    if not has_multisig and "protocol-multisig" not in chain:
        chain.append("protocol-multisig")
    return chain


# ── 10.4  bug-bounty payout tiers ──────────────────────────────────────


def _parse_usd(val) -> float | None:
    if isinstance(val, bool):
        return None
    if isinstance(val, (int, float)):
        return float(val)
    if not isinstance(val, str):
        return None
    # Capture the numeric run plus an optional trailing magnitude suffix
    # (k/m/b/t, case-insensitive). Without this, "$10M" parsed as 10 and TVL
    # scaling collapsed to the floor. (#1743)
    # The suffix must sit at a word boundary (end/non-letter), so a numeric
    # token glued to a word — "5MATIC", "100block" — is read as the bare number
    # rather than mis-scaled by 1e6/1e9. The suffix group stays optional and
    # never forces the numeric run to backtrack. (#1743)
    m = re.search(
        r"(\d[\d,]*(?:\.\d+)?)(?:([kmbt])(?![a-z]))?", val, re.IGNORECASE,
    )
    if not m:
        return None
    try:
        num = float(m.group(1).replace(",", ""))
    except ValueError:
        return None
    multipliers = {"k": 1e3, "m": 1e6, "b": 1e9, "t": 1e12}
    return num * multipliers.get((m.group(2) or "").lower(), 1.0)


def _fmt_usd(amount: float) -> str:
    return f"${int(round(amount)):,}"


def _resolve_tvl(scope: dict, report: dict) -> float | None:
    """Resolve protocol value-at-risk (TVL) from the real artifact fields.

    ``ScopeArtefact`` has no top-level ``tvl``/``valueAtRisk`` field (``valueAtRisk``
    exists only as a bool on ``HookInventoryEntry``), so the previous flat
    ``scope.get("tvl")`` / ``scope["scope"]["tvl"]`` lookups never resolved and the
    whole scaling block was dead (#1238). The audit pipeline records value-at-risk
    where p6's economic-modeling / exploit-prep read it — ``scope.target.tvl`` (the
    ``scope.target.tvl`` family, #1159/#1165) or per-chain under
    ``scope.chains[].tvl`` — and the economics summary carries it as a
    ``tvlContext`` string (``EconomicsTemplate.tvlContext``). Read those real
    sources; the flat lookups are kept only as a last-resort alias for an explicit
    flat caller. Returns a positive USD float, or ``None`` when no TVL is available
    (payout tiers then degrade to the static defaults).
    """
    if isinstance(scope, dict):
        # 1. scope.target.tvl / totalValueLocked — the source p6 reads.
        target = scope.get("target")
        if isinstance(target, dict):
            for key in ("tvl", "totalValueLocked"):
                tvl = _parse_usd(target.get(key))
                if tvl and tvl > 0:
                    return tvl
        # 2. Sum per-chain TVL across in-scope chains.
        chains = scope.get("chains")
        if isinstance(chains, list):
            total = 0.0
            for ch in chains:
                if isinstance(ch, dict):
                    v = _parse_usd(ch.get("tvl") or ch.get("totalValueLocked"))
                    if v and v > 0:
                        total += v
            if total > 0:
                return total

    # 3. Economics-summary tvlContext (p6's downstream field name), from the
    #    report or an economics block on scope.
    for src in (report, scope):
        if not isinstance(src, dict):
            continue
        econ = src.get("economics")
        ctx = econ.get("tvlContext") if isinstance(econ, dict) else None
        for cand in (ctx, src.get("tvlContext")):
            tvl = _parse_usd(cand)
            if tvl and tvl > 0:
                return tvl

    # 4. Legacy flat aliases — kept non-regressive for an explicit flat caller.
    if isinstance(scope, dict):
        for key in ("tvl", "valueAtRisk"):
            tvl = _parse_usd(scope.get(key))
            if tvl and tvl > 0:
                return tvl
        inner = scope.get("scope")
        if isinstance(inner, dict):
            tvl = _parse_usd(inner.get("tvl"))
            if tvl and tvl > 0:
                return tvl
    return None


def derive_payout_tiers(scope: dict, report: dict) -> PayoutTiers:
    """10.4 — scale payout tiers from TVL / value-at-risk, else static defaults."""
    tvl = _resolve_tvl(scope, report)
    if not tvl or tvl <= 0:
        return PayoutTiers(
            critical="$100k+", high="$25k-$100k",
            medium="$5k-$25k", low="$1k-$5k",
        )

    low_v = max(tvl * 0.001, 1000)
    med_v = max(tvl * 0.005, low_v)
    high_v = max(tvl * 0.02, med_v)
    # Critical ceiling must open a *real* band strictly above high_v. The old
    # `max(min(tvl*0.10, 1M), high_v)` returned high_v once high_v already
    # exceeded the $1M cap (TVL ≳ $50M), collapsing critical to a degenerate
    # $X–$X point. Reconcile the cap with high_v (CAP ≥ high_v) and floor the
    # ceiling at high_v*2 so the band never degenerates. Below the breakage
    # threshold (high_v ≤ $1M) the $1M cap still binds. (#1738)
    cap = max(1_000_000, high_v)
    crit_v = max(high_v * 2, min(tvl * 0.10, cap))
    return PayoutTiers(
        critical=f"{_fmt_usd(high_v)}-{_fmt_usd(crit_v)}",
        high=f"{_fmt_usd(med_v)}-{_fmt_usd(high_v)}",
        medium=f"{_fmt_usd(low_v)}-{_fmt_usd(med_v)}",
        low=f"{_fmt_usd(1000)}-{_fmt_usd(low_v)}",
    )


def bounty_scope_markdown(bounty, scope: dict) -> str:
    """Immunefi-style scope + reward table markdown for a bug-bounty record."""
    scope_items = _attr(bounty, "scope", []) or []
    platform = _attr(bounty, "platform", "") or "Immunefi"
    tiers = _attr(bounty, "payoutTiers", None)

    def _tier(key: str) -> str:
        return _attr(tiers, key, "") if tiers is not None else ""

    lines = [
        f"# Bug Bounty: Scope & Rewards ({platform})",
        "",
        "## In-Scope Contracts",
        "",
    ]
    if scope_items:
        lines.extend(f"- `{c}`" for c in scope_items)
    else:
        lines.append("- _TBD: list deployed in-scope contracts_")
    lines.extend([
        "",
        "## Payout by Severity",
        "",
        "| Severity | Reward |",
        "| --- | --- |",
        f"| Critical | {_tier('critical')} |",
        f"| High | {_tier('high')} |",
        f"| Medium | {_tier('medium')} |",
        f"| Low | {_tier('low')} |",
        "",
        "## Out of Scope",
        "",
        "- Findings already disclosed in the audit report / remediation.",
        "- Off-chain infrastructure, third-party dependencies, social engineering.",
        "- Theoretical issues without a concrete on-chain exploit path.",
        "",
    ])
    return "\n".join(lines)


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
            # Fingerprint's Scope lists contracts under `contracts`, not inScope.
            contracts.extend(str(v) for v in fp_scope.get("contracts", []) or [])
    # Deduplicate, preserve order.
    seen: set[str] = set()
    out: list[str] = []
    for c in contracts:
        if c not in seen:
            seen.add(c)
            out.append(c)
    return out


def _default_diff_triggers() -> list[DiffTrigger]:
    # Actions follow doc 10.3.2's change-class → action table: an upgrade-model
    # change and a dependency bump both re-scope (they re-enter Phase 1), not a
    # lighter diff-aware audit. These rows are the IN-SCOPE action per trigger;
    # the per-change decision (including `no-op` for a change that touches no
    # in-scope contract) is `reaudit_delta.classify_change`, which owns the
    # table this is built from so the two cannot drift. (#3909)
    from audit_core.reaudit_delta import CHANGE_CLASS_TABLE

    return [
        DiffTrigger(trigger=kind, action=action, reAuditPhase=phase)
        for kind, (action, phase) in CHANGE_CLASS_TABLE.items()
        if kind != "code-change"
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

    # The typed model (#3722): every answer is asked here, in the shell, and
    # handed to the pure cores below. Without TYPESAFE_API_KEY nothing is
    # asked, no state is built, and every answer map is None, which is today's
    # plan exactly.
    ans = _ask_setup(repo, output_dir, actors=actors, value_flow=value_flow,
                     invariants=invariants, remediation=remediation, report=report)

    # 10.2 — Live monitoring plan.
    dropped: dict = {}
    mon.monitoringPlan = MonitoringPlan(
        monitors=_derive_monitors(
            actors, value_flow, invariants, remediation, fingerprint, report,
            invariant_answers=ans.get("invariants"),
            event_answers=ans.get("events"),
            finding_answers=ans.get("findings"),
            dropped=dropped,
        ),
    )
    mon.monitoringPlan.jev = dropped
    # 10.1 — a scored severity per monitor, asked over the final plan (ids are
    # fixed by now; only severity moves).
    if ans:
        with _jev().session(output_dir) as js:
            sev = _jev().ask_monitor_severity(
                js, mon.monitoringPlan.monitors, repo=repo, actors=actors,
                value_flow=value_flow, tvl=_resolve_tvl(scope, report))
        apply_monitor_severity(mon.monitoringPlan.monitors, sev.answers)

    # 10.5 — invariant → monitor coverage matrix.
    mon.invariantCoverage = build_invariant_coverage(
        invariants, mon.monitoringPlan.monitors, ans.get("invariants"),
    )

    # 10.5 — close the finding→PoC→invariant→monitor loop: read each report
    # TraceLink.monitorRef (the previously write-only invariant-description join
    # key) and resolve it through the coverage matrix to a live monitor id. (#1286)
    mon.findingTraceability = close_finding_traceability(report, mon.invariantCoverage)

    # 10.5 — carry the canonical finding identity onto each Monitor it guards, so
    # the monitor→finding join keys on Monitor.findingId (the report id) directly
    # instead of every consumer reverse-scanning findingTraceability. The closed
    # links already resolved monitorRef → the live monitor id; fold each link's
    # finding identity back onto that monitor. (#1284)
    _backfill_monitor_finding_identity(
        mon.monitoringPlan.monitors, mon.findingTraceability,
    )

    # 10.1 — Incident-response skeleton (seed from operational readiness).
    op = remediation.get("operationalReadiness", {}) if isinstance(remediation, dict) else {}
    ir_jev: dict = {}
    pause_exists, pause_paths = detect_pause_paths(
        repo, remediation, ans.get("pause"), ir_jev)
    mon.incidentResponse = IncidentResponse(
        onChainResponsePlaybook=op.get("emergencyProcedures", ""),
        pausePathExists=pause_exists,
        pausePaths=pause_paths,
        escalationTree=build_escalation_tree(actors, ans.get("escalation"), ir_jev),
        jev=ir_jev,
    )

    # 10.3 — Continuous / re-audit loop.
    mon.continuousAudit = ContinuousAudit(
        watchedContracts=_derive_watched_contracts(scope, fingerprint),
        diffTriggers=_default_diff_triggers(),
    )

    # 10.4 — Bug-bounty operation.
    # `recon.disclosureHistory` is not a Recon field (the only bounty signal is the
    # boolean activeBountyProgram), so the platform is a boolean-driven guess — not
    # a fabricated program name read off a nonexistent object. (#1237)
    active = bool(recon.get("activeBountyProgram")) if isinstance(recon, dict) else False
    platform = "Immunefi" if active else ""
    bounty_scope = _derive_watched_contracts(scope, fingerprint)
    mon.bugBounty = BugBounty(
        platform=platform,
        scope=bounty_scope,
        payoutTiers=derive_payout_tiers(scope, report),
        # emit the documented triage windows so the 10A artifact isn't a blank
        # shell that reads as "configured"; 10C's ==TriageSLA() guard then no-ops. (#1250)
        triageSLA=TriageSLA(acknowledge="24h", validate="72h", payout="30d"),
    )

    _log(
        f"monitors={len(mon.monitoringPlan.monitors)} "
        f"coverage={mon.invariantCoverage.monitored}/{mon.invariantCoverage.total} "
        f"watched={len(mon.continuousAudit.watchedContracts)} "
        f"bounty={'active' if active else 'none'}"
    )
    return mon


def _ask_setup(
    repo: Path,
    output_dir: Path | None,
    *,
    actors: dict,
    value_flow: dict,
    invariants: dict,
    remediation: dict,
    report: dict,
) -> dict:
    """Every 10A typed-model answer the pure cores read, or ``{}``. The shell.

    Returns ``{}`` without asking or reading a source file when the model is
    off, so the no-key artifact is byte-identical. The keys: ``invariants``
    (position → answers, 10.2), ``events`` (name → Noul, 10.3), ``findings``
    (key → answers, 10.4), ``pause`` (contract → Noul or None, 10.5, the shared
    9.4 question), ``escalation`` (name → Choice, 10.6).
    """
    js_mod = _jev()
    with js_mod.session(output_dir) as js:
        if not js.enabled:
            return {}
        index = js_mod.SourceIndex(repo)
        out: dict = {}
        inv = js_mod.ask_invariants(js, _iter_invariant_entries(invariants),
                                    index=index, value_flow=value_flow)
        out["invariants"] = inv.answers
        op = remediation.get("operationalReadiness", {}) if isinstance(remediation, dict) else {}
        names = [r for r in (op.get("monitoring", []) or []) if isinstance(r, str) and r]
        ev = js_mod.ask_event_relevance(js, names, index=index, actors=actors,
                                        value_flow=value_flow)
        out["events"] = {k: a["securityRelevant"] for k, a in ev.answers.items()
                         if "securityRelevant" in a}
        by_key = {}
        for f in (report.get("findings") or []):
            if isinstance(f, dict):
                by_key.setdefault(str(f.get("id") or "").strip()
                                  or str(f.get("title") or "").strip(), f)
        cands = [(c[0], by_key.get(c[0], {})) for c in known_finding_candidates(report)]
        out["findings"] = js_mod.ask_known_findings(
            js, cands, repo=repo, index=index).answers
        candidates = pause_candidates(repo)
        pause = js_mod.ask_pause_paths(js, repo, candidates)
        out["pause"] = {rel: pause.get(rel, "emergencyStop") for rel in candidates}
        esc = js_mod.ask_escalation(js, privileged_actors(actors), repo=repo)
        out["escalation"] = {k: a["escalationClass"] for k, a in esc.answers.items()
                             if "escalationClass" in a}
        return out


# Canonical 10A name; ``run_monitoring_setup`` is kept as a back-compat alias.
run_automated_monitoring = run_monitoring_setup
