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
    PayoutTiers,
    TraceLink,
    TriageSLA,
)
from audit_core.reaudit_delta import CHANGE_CLASS_ACTIONS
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
) -> list[Monitor]:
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
    # (skip off-chain/documentary ones), capped to keep it actionable. Mirrors
    # build_invariant_coverage so the two never disagree.
    monitorable_invs = [
        inv for (_bucket, inv) in _iter_invariant_entries(invariants)
        if not _is_unmonitorable_offchain(_invariant_text(inv))
    ]
    for inv in monitorable_invs[:5]:
        desc = _invariant_text(inv)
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

    # Known-finding monitors — each material audit finding is a proven attack
    # vector to watch for a live variant of on-chain. Doc 10.1 lists report.json
    # `findings[]` as the incident-response input ("known attack vectors to expect
    # a live variant of"), and the 10.1.5 worked example places findings-derived
    # monitors in `monitoringPlan.monitors[]`. Deduped by id (fallback title),
    # restricted to material severities, and capped to keep the plan actionable.
    # Absent report / findings → no monitors (clean no-op). This is the 10A-side
    # consumption of the threaded report; the 10.4 bounty dedup / triage baseline
    # is seeded separately in 10C (#1252). (#1241)
    seen_findings: set[str] = set()
    emitted = 0
    for f in (report.get("findings") or []):
        if emitted >= _FINDING_MONITOR_CAP:
            break
        if not isinstance(f, dict):
            continue
        sev = str(f.get("severity", "") or "").strip().lower()
        if sev not in _LIVE_VARIANT_SEVERITIES:
            continue
        fid = str(f.get("id") or "").strip()
        title = str(f.get("title") or "").strip()
        key = fid or title
        if not key or key in seen_findings:
            continue
        seen_findings.add(key)
        label = f"{fid} ({title})" if fid and title else key
        _add(
            type="known-finding",
            tool="custom-watcher",
            trigger=f"live variant of known finding: {label}"[:200],
            threshold="known attack pattern re-observed on-chain",
            severity=sev,
        )
        emitted += 1

    return monitors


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


def build_invariant_coverage(invariants: dict, monitors: list) -> InvariantCoverageMatrix:
    """10.5 — map each extracted invariant to its live monitor (or lack thereof)."""
    inv_entries = _iter_invariant_entries(invariants)
    inv_monitors = [m for m in (monitors or []) if _attr(m, "type") == "invariant"]

    # Positions of the invariants that receive an on-chain monitor, mirroring
    # _derive_monitors (monitorable-only, capped at 5). Pairing by these
    # positions keeps monitorId assignment correct even when some invariants
    # are unmonitorable-offchain (which _derive_monitors skips).
    monitorable_positions = [
        idx for idx, (_b, inv) in enumerate(inv_entries)
        if not _is_unmonitorable_offchain(_invariant_text(inv))
    ][:5]
    pos_to_monitor = dict(zip(monitorable_positions, inv_monitors, strict=False))

    entries: list[InvariantCoverage] = []
    for idx, (bucket, inv) in enumerate(inv_entries):
        desc = _invariant_text(inv)
        inv_id = f"INV-{idx + 1}"
        if isinstance(inv, dict) and inv.get("id"):
            inv_id = str(inv["id"])

        cov = InvariantCoverage(invariantId=inv_id, description=desc, bucket=bucket)
        if _is_unmonitorable_offchain(desc):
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


def detect_pause_paths(repo: Path, remediation: dict) -> tuple[bool, list[str]]:
    """Scan Solidity sources (+ remediation text) for an on-chain emergency stop."""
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

    return bool(paths), paths[:5]


def _escalation_rank(name: str) -> int:
    n = name.lower()
    if any(k in n for k in ("multisig", "governance", "gov", "owner", "admin", "timelock")):
        return 3
    if any(k in n for k in ("security", "guardian")):
        return 2
    return 1  # operator / keeper / relayer / other privileged roles


def build_escalation_tree(actors: dict) -> list[str]:
    """Derive an ordered escalation chain from privileged actors (low → high trust)."""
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
    # lighter diff-aware audit.
    #
    # This used to be a second, hand-kept table with only the four on-chain
    # classes, every row `re-scope`, while the docs described a per-change
    # classifier that did not exist. The table is now the classifier's own
    # (`reaudit_delta.CHANGE_CLASS_ACTIONS`), so the default rows and the
    # per-change decisions in `reaudit-delta.json` cannot drift. (#3909)
    return [
        DiffTrigger(trigger=kind, action=action, reAuditPhase=phase)
        for kind, (action, phase) in CHANGE_CLASS_ACTIONS.items()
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
        monitors=_derive_monitors(
            actors, value_flow, invariants, remediation, fingerprint, report,
        ),
    )

    # 10.5 — invariant → monitor coverage matrix.
    mon.invariantCoverage = build_invariant_coverage(
        invariants, mon.monitoringPlan.monitors,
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
    pause_exists, pause_paths = detect_pause_paths(repo, remediation)
    mon.incidentResponse = IncidentResponse(
        onChainResponsePlaybook=op.get("emergencyProcedures", ""),
        pausePathExists=pause_exists,
        pausePaths=pause_paths,
        escalationTree=build_escalation_tree(actors),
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


# Canonical 10A name; ``run_monitoring_setup`` is kept as a back-compat alias.
run_automated_monitoring = run_monitoring_setup
