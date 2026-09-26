"""
Phase 10B — Semi-Automated Monitoring Scaffolding.

Turns the abstract monitors derived in 10A into REAL, runnable artefacts an
operator can deploy, written under ``<output_dir>/scaffolds/``:
  10B.1 — Forta detector stubs        (value-movement / oracle-deviation)
  10B.2 — OZ Defender Sentinel        (privileged-action: config JSON + autotask)
  10B.3 — Runtime invariant watchers  (from p2 invariants; ties to p5 harness)
  10B.4 — Tenderly alert rules        (threshold / failed-tx JSON)
  10B.5 — Re-audit CI workflow        (GitHub Action running diff-aware-audit)

→ writes scaffold files + folds ``MonitorScaffold`` records into monitoring.json

Tier boundary: 10B *generates artefacts* only. Alert triage, on-call ownership
(``monitoringPlan.owner``), and the bounty submission-triage log
(``bugBounty.submissionsTriaged``) are auditor-judgment fields owned by 10C
(:mod:`manual_monitoring`), not this module — the ``10. monitoring.md`` tier
table previously mis-attributed them here. (#1252)
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from audit_core.models import MonitorScaffold, ReAuditWorkflow
from audit_core.phases.p10_monitoring.automated_monitoring import bounty_scope_markdown
from audit_core.phases.p10_monitoring.monitor_lowering import scaffold_files
from audit_core.redact import redact
from audit_core.runner import log

PHASE = "10B"

#: Backend id -> the tool name a MonitorScaffold records, matching the labels
#: the hand-written 10B.1-10B.4 scaffolds already use.
_BACKEND_TOOL = {
    "forta": "Forta", "defender": "OZ Defender", "tenderly": "Tenderly",
}


def _log(msg: str) -> None:
    log(PHASE, msg)


def _ident(text: str) -> str:
    ident = re.sub(r"\W", "_", text or "").strip("_")
    return ident or "monitor"


def _comment_safe(text: object) -> str:
    """Collapse newlines/carriage-returns so *text* stays on one ``//`` line.

    Monitor triggers/descriptions carry the p2 invariant text verbatim and are
    not single-line-guaranteed; a raw newline embedded in a ``//`` comment would
    end the comment and turn the remainder into stray code. JavaScript also
    treats U+2028 (line separator) and U+2029 (paragraph separator) as line
    terminators, so those are collapsed too. (#1739)
    """
    return re.sub(r"[\r\n\u2028\u2029]+", " ", str(text))


# Monitor severity label → Forta ``FindingSeverity`` member name. 10A stamps
# value-movement monitors ``severity="critical"``; hardcoding High understated
# that in the emitted stub. Unknown/blank labels keep the prior High default
# rather than silently dropping to a lower tier. (#1251)
_FORTA_SEVERITY = {
    "critical": "Critical",
    "high": "High",
    "medium": "Medium",
    "low": "Low",
    "info": "Info",
    "informational": "Info",
}


def _forta_severity(monitor: dict) -> str:
    label = str(monitor.get("severity", "") or "").strip().lower()
    return _FORTA_SEVERITY.get(label, "High")


# ── 10B.1  Forta detector stubs ────────────────────────────────────────


def forta_value_movement_agent(monitor: dict) -> str:
    threshold = monitor.get("threshold", "") or "configured per-tx cap"
    return (
        "const { Finding, FindingSeverity, FindingType, ethers } = "
        'require("forta-agent");\n\n'
        "// Forta detector: value movement\n"
        f"// trigger: {monitor.get('trigger', '')}\n"
        f"// threshold: {threshold}\n"
        "const THRESHOLD = ethers.BigNumber.from(process.env.VALUE_THRESHOLD || "
        '"0");\n\n'
        "async function handleTransaction(txEvent) {\n"
        "  const findings = [];\n"
        "  for (const transfer of txEvent.filterLog([])) {\n"
        "    // TODO: decode custody outflow / withdrawal amount\n"
        "    const amount = ethers.BigNumber.from(0);\n"
        "    if (amount.gt(THRESHOLD)) {\n"
        "      findings.push(Finding.fromObject({\n"
        '        name: "Large value movement",\n'
        f'        alertId: "{_ident(monitor.get("id", "VALUE"))}",\n'
        f"        severity: FindingSeverity.{_forta_severity(monitor)},\n"
        "        type: FindingType.Suspicious,\n"
        "        metadata: { amount: amount.toString() },\n"
        "      }));\n"
        "    }\n"
        "  }\n"
        "  return findings;\n"
        "}\n\n"
        "module.exports = { handleTransaction };\n"
    )


def forta_oracle_deviation_agent(monitor: dict) -> str:
    return (
        "const { Finding, FindingSeverity, FindingType } = "
        'require("forta-agent");\n\n'
        "// Forta detector: oracle deviation / staleness\n"
        f"// trigger: {monitor.get('trigger', '')}\n"
        f"// threshold: {monitor.get('threshold', 'deviation > X% or staleness > heartbeat')}\n"
        "const MAX_DEVIATION_BPS = parseInt(process.env.MAX_DEVIATION_BPS || "
        '"100", 10);\n'
        "const MAX_STALENESS = parseInt(process.env.MAX_STALENESS || "
        '"3600", 10);\n\n'
        "async function handleBlock(blockEvent) {\n"
        "  const findings = [];\n"
        "  // TODO: read oracle answer + updatedAt, compare to reference\n"
        "  return findings;\n"
        "}\n\n"
        "module.exports = { handleBlock };\n"
    )


# ── 10B.2  OZ Defender Sentinel ────────────────────────────────────────


def defender_sentinel_config(
    monitor: dict, addresses: list[str], network: str = "mainnet",
) -> dict:
    return {
        "type": "BLOCK",
        "name": f"privileged-action-{_ident(monitor.get('id', ''))}",
        "paused": False,
        "network": network or "mainnet",
        "addresses": addresses or ["0xYOUR_CONTRACT"],
        "conditions": {
            "function": {"signatures": []},
            "event": {"signatures": []},
        },
        "notes": monitor.get("trigger", ""),
        "autotaskCondition": None,
        "autotaskTrigger": "privileged-action-autotask",
        "alertThreshold": {"amount": 1, "windowSeconds": 0},
    }


def defender_autotask(monitor: dict) -> str:
    return (
        "// OZ Defender autotask: privileged action alert\n"
        f"// trigger: {monitor.get('trigger', '')}\n"
        "exports.handler = async function (event) {\n"
        "  const matches = (event.request && event.request.body &&\n"
        "    event.request.body.matchReasons) || [];\n"
        "  // TODO: enrich + route to war-room channel (Slack/PagerDuty)\n"
        "  return { matched: matches.length };\n"
        "};\n"
    )


def defender_upgrade_config(
    monitor: dict, addresses: list[str], network: str = "mainnet",
) -> dict:
    """OZ Defender Sentinel watching the EIP-1967 proxy upgrade events.

    An ``upgrade`` monitor exists to trip the 10.3 re-audit loop the moment a
    proxy's implementation changes, so the Sentinel matches the standard
    ``Upgraded(address)`` / ``AdminChanged`` events rather than an arbitrary
    privileged call. (#1243)
    """
    return {
        "type": "BLOCK",
        "name": f"upgrade-{_ident(monitor.get('id', ''))}",
        "paused": False,
        "network": network or "mainnet",
        "addresses": addresses or ["0xYOUR_PROXY"],
        "conditions": {
            "function": {"signatures": []},
            "event": {"signatures": [
                {"signature": "Upgraded(address)"},
                {"signature": "AdminChanged(address,address)"},
            ]},
        },
        "notes": monitor.get("trigger", "")
        or "proxy implementation changed, trigger re-audit",
        "autotaskCondition": None,
        "autotaskTrigger": "upgrade-reaudit-autotask",
        "alertThreshold": {"amount": 1, "windowSeconds": 0},
    }


# ── 10B.3  Runtime invariant watchers ──────────────────────────────────


def invariant_watcher(monitor: dict, expression: str) -> str:
    desc = monitor.get("trigger", "") or monitor.get("id", "")
    expr = expression or "// TODO: encode invariant as an on-chain read"
    return (
        "// Runtime invariant watcher (poll on each block)\n"
        f"// invariant: {_comment_safe(desc)}\n"
        "// Ties the p5 invariant harness to live monitoring: assert the same\n"
        "// property against live contract state.\n"
        "async function checkInvariant(provider, contract) {\n"
        f"  // {_comment_safe(expr)}\n"
        "  const holds = true; // TODO: evaluate invariant\n"
        "  if (!holds) {\n"
        # json.dumps builds a valid JS string literal — escaping quotes,
        # newlines, and backslashes — so a multi-line / backslash-bearing
        # invariant description can't emit an unterminated literal. (#1739)
        "    throw new Error("
        + json.dumps("INVARIANT BROKEN: " + str(desc))
        + ");\n"
        "  }\n"
        "  return holds;\n"
        "}\n\n"
        "module.exports = { checkInvariant };\n"
    )


# ── 10B.3b  Known-finding live-variant watchers ────────────────────────


def known_finding_watcher(monitor: dict) -> str:
    """Runtime watcher for a live variant of a known audit finding.

    Materialises a ``known-finding`` monitor — which 10A derives from
    ``report.json`` ``findings[]`` per doc 10.1's incident-response input
    ("known attack vectors to expect a live variant of") — into a runnable
    Forta stub that fires when the previously-reported attack pattern recurs
    on-chain, routing to the same 10.1 escalation. (#1241)
    """
    desc = monitor.get("trigger", "") or monitor.get("id", "")
    return (
        "const { Finding, FindingSeverity, FindingType } = "
        'require("forta-agent");\n\n'
        "// Known-finding live-variant watcher\n"
        f"// {desc}\n"
        "// Fires when a previously-reported attack pattern recurs on-chain,\n"
        "// routing to the 10.1 incident-response escalation.\n"
        "async function handleTransaction(txEvent) {\n"
        "  const findings = [];\n"
        "  // TODO: encode the known finding's attack signature and match it\n"
        "  const recurred = false;\n"
        "  if (recurred) {\n"
        "    findings.push(Finding.fromObject({\n"
        '      name: "Known-finding live variant",\n'
        f'      alertId: "{_ident(monitor.get("id", "FINDING"))}",\n'
        f"      severity: FindingSeverity.{_forta_severity(monitor)},\n"
        "      type: FindingType.Exploit,\n"
        "      metadata: {},\n"
        "    }));\n"
        "  }\n"
        "  return findings;\n"
        "}\n\n"
        "module.exports = { handleTransaction };\n"
    )


# ── 10B.4  Tenderly alert rules ────────────────────────────────────────


def tenderly_alert_rule(monitor: dict) -> dict:
    is_failed_tx = monitor.get("type") == "failed-tx"
    return {
        "name": f"tenderly-{_ident(monitor.get('id', ''))}",
        "description": monitor.get("trigger", ""),
        "enabled": True,
        "trigger": {
            "type": "failed_transaction" if is_failed_tx else "threshold",
            "threshold": monitor.get("threshold", ""),
        },
        "delivery": {"channels": ["email", "webhook"]},
        "severity": monitor.get("severity", "high"),
    }


# ── 10B.5  Re-audit CI workflow ────────────────────────────────────────


def reaudit_workflow_yaml(
    watched: list[str], diff_triggers: list[dict],
) -> str:
    paths = "\n".join(f'      - "{c}"' for c in watched) or '      - "src/**"'
    actions = ", ".join(
        f"{t.get('trigger', '')} to {t.get('action', '')}"
        for t in diff_triggers
    )
    return (
        "name: re-audit\n"
        "on:\n"
        "  push:\n"
        "    paths:\n"
        f"{paths}\n"
        "  schedule:\n"
        '    - cron: "0 6 * * 1"\n'
        "jobs:\n"
        "  diff-aware-audit:\n"
        "    runs-on: ubuntu-latest\n"
        f"    # diff triggers: {actions}\n"
        "    steps:\n"
        "      - uses: actions/checkout@v4\n"
        "        with:\n"
        "          fetch-depth: 0\n"
        "      - name: Run diff-aware audit\n"
        "        run: |\n"
        "          audit-core run . --from 0 --to 3 --skip-tools\n"
    )


# ── 10B.6  Incident-response runbook scaffolds ─────────────────────────

_INCIDENT_RUNBOOKS: dict[str, tuple[str, str]] = {
    "pause": (
        "Emergency Pause",
        "pause the protocol / affected module to stop the bleed",
    ),
    "upgrade": (
        "Emergency Upgrade / Patch",
        "ship a hot-fix implementation behind the proxy / timelock",
    ),
    "rescue": (
        "Fund Rescue / Sweep",
        "move at-risk custody to a safe multisig before an attacker can",
    ),
}


def incident_runbook_markdown(kind: str, monitoring: dict) -> str:
    title, intent = _INCIDENT_RUNBOOKS.get(kind, (kind.title(), ""))
    ir = monitoring.get("incidentResponse", {}) if isinstance(monitoring, dict) else {}
    escalation = ir.get("escalationTree", []) or ["on-call", "security-lead", "protocol-multisig"]
    war_room = ir.get("warRoomChannel", "") or "#war-room"
    pause_paths = ir.get("pausePaths", []) or []

    lines = [
        f"# On-Chain Response Runbook: {title}",
        "",
        f"> Intent: {intent}",
        "",
        "## Preconditions",
        "",
        f"- War room: `{war_room}`",
        f"- Escalation: {', then '.join(escalation)}",
    ]
    if kind == "pause" and pause_paths:
        lines.append("- Known pause paths:")
        lines.extend(f"  - `{p}`" for p in pause_paths)
    lines.extend([
        "",
        "## Response Steps",
        "",
        "1. Declare incident in the war room and page the escalation chain.",
        "2. Assemble and simulate the response transaction (fork / Tenderly):",
        "",
        "   ```pseudo-tx",
        f"   // {title.lower()}: fill in target + calldata",
        "   to:       <TARGET_CONTRACT>",
        f"   function: {_runbook_function(kind)}",
        "   args:     []",
        "   signer:   <PROTOCOL_MULTISIG>",
        "   ```",
        "",
        "3. Collect multisig signatures / queue via timelock as required.",
        "4. Broadcast, confirm on-chain effect, and announce status.",
        "5. Open a post-incident review and file follow-up remediation.",
        "",
    ])
    return "\n".join(lines)


def _runbook_function(kind: str) -> str:
    return {
        "pause": "pause()",
        "upgrade": "upgradeTo(newImplementation)",
        "rescue": "sweep(token, safe)",
    }.get(kind, "emergencyAction()")


# ── orchestrator ───────────────────────────────────────────────────────


_INV_TRIGGER_PREFIX = "invariant broken on-chain: "


def _monitor_expression(mon: dict) -> str:
    """Invariant text for a watcher comment, taken from the monitor's own
    trigger — 10A stamps the description into the invariant monitor's trigger.

    Deriving it from the monitor (rather than positionally indexing a separate,
    uncapped invariant list) avoids pairing the wrong invariant text once 10A
    emits more invariant-type monitors than the first-5 invariant group.
    """
    trigger = mon.get("trigger", "") or ""
    if trigger.startswith(_INV_TRIGGER_PREFIX):
        return trigger[len(_INV_TRIGGER_PREFIX):]
    return trigger


def _write(scaffold_dir: Path | None, rel: str, content: str) -> str:
    """Write *content* to ``scaffold_dir/rel`` (if given). Return recorded path.

    Content passes through the secrets-redaction guard first. A scaffold embeds
    finding-derived monitor text (triggers, descriptions) that can quote
    offending source — a hardcoded key, an RPC URL with an embedded API key —
    and the generated bundle is an outward-facing deliverable the operator
    commits/ships. This is the single write choke point for every 10B scaffold
    (Forta/Defender/Tenderly/invariant/runbook/CI), so redacting here applies
    the same guard the report and SARIF paths already do.
    """
    if scaffold_dir is not None:
        path = scaffold_dir / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(redact(content))
    return f"scaffolds/{rel}"


def _sentinel_targets(scope: dict, report: dict) -> tuple[list[str], str]:
    """On-chain ``0x…`` addresses + network for the Defender Sentinel config.

    Sourced from ``scope.chains[].addresses`` (and the report's deployment
    block if present) — NOT the watched-contracts list, which holds Solidity
    file paths, not addresses. Falls back to the ``0xYOUR_CONTRACT`` placeholder
    and ``mainnet`` when nothing concrete is known.

    A Sentinel config is tagged with exactly one ``network``, so the per-chain
    addresses collected here must belong to *that* network. Previously the
    network came from the first named chain while addresses were collected from
    every chain, so a multi-chain scope leaked other chains' (e.g. L2)
    addresses into a config labelled with the first chain's network. We now
    select a single chain (the first named one, else the first chain) and
    collect only its addresses. (#1744)

    The ``report.deployment.addresses`` source is chain-agnostic and continues
    to contribute regardless of the selected chain.
    """
    addresses: list[str] = []
    network = ""

    def _collect(addr: object) -> None:
        values = addr.values() if isinstance(addr, dict) else (
            addr if isinstance(addr, list) else []
        )
        for v in values:
            if isinstance(v, str) and v.startswith("0x") and v not in addresses:
                addresses.append(v)

    chains = [c for c in (scope.get("chains") or []) if isinstance(c, dict)]
    # The named chain determines the network; only its addresses may be tagged
    # with it. Fall back to the first chain so a single unnamed chain's
    # addresses are still picked up under the default network.
    selected = next((c for c in chains if c.get("name")), None) or (
        chains[0] if chains else None
    )
    if selected is not None:
        if selected.get("name"):
            network = str(selected["name"]).strip()
        _collect(selected.get("addresses"))

    deployment = report.get("deployment") if isinstance(report, dict) else None
    if isinstance(deployment, dict):
        _collect(deployment.get("addresses"))

    return addresses, (network or "mainnet")


def _runbook_support(
    repo: Path,
    monitoring: dict,
    scope: dict,
    output_dir: Path | None,
) -> dict[str, bool] | None:
    """Runbook kind → emit it?, or ``None`` when the model did not answer.

    The shell half of 10.8. The record lands in *monitoring*
    (``incidentResponse.jev.runbooks``), which the caller writes back as
    ``monitoring.json``; nothing is recorded, and ``None`` is returned, when
    the model is off, so the no-key output is byte-identical. (#3891)
    """
    from audit_core.phases.p10_monitoring import jev_signals as _js

    if not isinstance(monitoring, dict):
        return None
    with _js.session(output_dir) as js:
        asked = _js.ask_runbook_support(js, repo, monitoring=monitoring, scope=scope)
    answers = asked.of("target")
    if not answers:
        return None
    return apply_runbook_support(monitoring, answers)


def apply_runbook_support(monitoring: dict, answers: dict) -> dict[str, bool]:
    """Which runbook kinds to emit, from the per-kind Nouls. Records each. Pure."""
    from audit_core.phases.p10_monitoring import jev_signals as _js

    out: dict[str, bool] = {}
    rows: dict[str, dict] = {}
    for kind in _INCIDENT_RUNBOOKS:
        ans = answers.get(kind)
        if ans is None:
            continue
        emit = float(ans.value) >= _js.RUNBOOK_TAU
        out[kind] = emit
        row = _js.stamp(ans, "emitted", applied=True,
                        value="emitted" if emit else "not-applicable")
        if not emit:
            row["reason"] = (
                f"the typed model judged that the target does not support the "
                f"{kind} action, so no {kind} runbook was emitted"
            )
        rows[kind] = row
    ir = monitoring.get("incidentResponse")
    if not isinstance(ir, dict):
        ir = monitoring["incidentResponse"] = {}
    rec = ir.get("jev") if isinstance(ir.get("jev"), dict) else {}
    ir["jev"] = {**rec, "runbooks": rows}
    return out


def run_semi_automated_monitoring(
    repo: Path,
    monitoring: dict,
    *,
    invariants: dict | None = None,
    scope: dict | None = None,
    report: dict | None = None,
    compiled_monitors: dict | None = None,
    output_dir: Path | None = None,
) -> tuple[list[MonitorScaffold], ReAuditWorkflow]:
    """Phase 10B — emit runnable monitoring scaffolds from a 10A plan."""
    _log("generating monitoring scaffolds")

    invariants = invariants or {}
    scope = scope or {}
    report = report or {}
    scaffold_dir = (output_dir / "scaffolds") if output_dir else None

    plan = monitoring.get("monitoringPlan", {}) if isinstance(monitoring, dict) else {}
    monitors = plan.get("monitors", []) or []
    continuous = monitoring.get("continuousAudit", {}) if isinstance(monitoring, dict) else {}
    watched = continuous.get("watchedContracts", []) or []
    diff_triggers = continuous.get("diffTriggers", []) or []
    # Real on-chain addresses + network for Sentinel (watched holds file paths).
    sentinel_addresses, sentinel_network = _sentinel_targets(scope, report)

    scaffolds: list[MonitorScaffold] = []

    for mon in monitors:
        if not isinstance(mon, dict):
            continue
        mid = mon.get("id", "")
        mtype = mon.get("type", "")

        if mtype == "value-movement":
            rel = f"forta/value_movement_{_ident(mid)}.js"
            path = _write(scaffold_dir, rel, forta_value_movement_agent(mon))
            scaffolds.append(MonitorScaffold(
                id=f"S-{mid}", type="forta-detector", tool="Forta",
                path=path, description="Value-movement Forta detector",
                sourceMonitorId=mid,
            ))
        elif mtype == "oracle-deviation":
            rel = f"forta/oracle_deviation_{_ident(mid)}.js"
            path = _write(scaffold_dir, rel, forta_oracle_deviation_agent(mon))
            scaffolds.append(MonitorScaffold(
                id=f"S-{mid}", type="forta-detector", tool="Forta",
                path=path, description="Oracle-deviation Forta detector",
                sourceMonitorId=mid,
            ))
        elif mtype == "privileged-action":
            cfg_rel = f"defender/sentinel_{_ident(mid)}.json"
            cfg = defender_sentinel_config(
                mon, sentinel_addresses, sentinel_network,
            )
            cfg_path = _write(scaffold_dir, cfg_rel, json.dumps(cfg, indent=2))
            scaffolds.append(MonitorScaffold(
                id=f"S-{mid}-cfg", type="defender-sentinel", tool="OZ Defender",
                path=cfg_path, description="Sentinel config (privileged action)",
                sourceMonitorId=mid,
            ))
            at_rel = f"defender/autotask_{_ident(mid)}.js"
            at_path = _write(scaffold_dir, at_rel, defender_autotask(mon))
            scaffolds.append(MonitorScaffold(
                id=f"S-{mid}-autotask", type="defender-sentinel",
                tool="OZ Defender", path=at_path,
                description="Sentinel autotask (privileged action)",
                sourceMonitorId=mid,
            ))
        elif mtype == "upgrade":
            # Proxy implementation-change watcher → feeds the 10.3 re-audit loop.
            cfg_rel = f"defender/upgrade_{_ident(mid)}.json"
            cfg = defender_upgrade_config(
                mon, sentinel_addresses, sentinel_network,
            )
            cfg_path = _write(scaffold_dir, cfg_rel, json.dumps(cfg, indent=2))
            scaffolds.append(MonitorScaffold(
                id=f"S-{mid}", type="defender-sentinel", tool="OZ Defender",
                path=cfg_path,
                description="Sentinel config (proxy upgrade / impl change)",
                sourceMonitorId=mid,
            ))
        elif mtype == "invariant":
            expr = _monitor_expression(mon)
            rel = f"invariants/watch_{_ident(mid)}.js"
            path = _write(scaffold_dir, rel, invariant_watcher(mon, expr))
            scaffolds.append(MonitorScaffold(
                id=f"S-{mid}", type="invariant-watcher", tool="custom-watcher",
                path=path, description="Runtime invariant watcher",
                sourceMonitorId=mid,
            ))
        elif mtype == "known-finding":
            # Known audit finding (from report.json findings[], derived in 10A)
            # → runnable live-variant watcher so a re-occurrence trips 10.1. (#1241)
            rel = f"findings/known_finding_{_ident(mid)}.js"
            path = _write(scaffold_dir, rel, known_finding_watcher(mon))
            scaffolds.append(MonitorScaffold(
                id=f"S-{mid}", type="known-finding-watcher", tool="custom-watcher",
                path=path, description="Known-finding live-variant watcher",
                sourceMonitorId=mid,
            ))
        elif mtype in ("failed-tx", "threshold"):
            rel = f"tenderly/alert_{_ident(mid)}.json"
            path = _write(
                scaffold_dir, rel, json.dumps(tenderly_alert_rule(mon), indent=2),
            )
            scaffolds.append(MonitorScaffold(
                id=f"S-{mid}", type="tenderly-alert", tool="Tenderly",
                path=path, description="Tenderly alert rule",
                sourceMonitorId=mid,
            ))

    # 10B.8 — the compiled monitor-lowering configs (10.8, #3367). 10A derives
    # its monitors from the artifacts; these ARE the audit's own invariants and
    # its own proven exploits, compiled to a backend config. They are written
    # through the same redacting `_write` as every other scaffold, so a config
    # that quotes an offending RPC URL is redacted like the rest. Each carries
    # `sourceMonitorId` = the compiled id, which is what ties the deployed file
    # back to the pattern and through it to the audited property.
    for scaffold_id, backend, rel, content, compiled_id in scaffold_files(
        compiled_monitors,
    ):
        path = _write(scaffold_dir, rel, content)
        scaffolds.append(MonitorScaffold(
            id=scaffold_id,
            type=f"{backend}-derived",
            tool=_BACKEND_TOOL.get(backend, backend),
            path=path,
            description=(
                "Handler for a cross-event derived monitor"
                if rel.endswith(".js")
                else "Derived monitor compiled from an audited property"
            ),
            sourceMonitorId=compiled_id,
        ))

    # A Tenderly failed-tx rule is always useful even without an explicit monitor.
    if not any(s.type == "tenderly-alert" for s in scaffolds):
        rel = "tenderly/alert_failed_tx.json"
        failed = {"id": "failed-tx", "type": "failed-tx",
                  "trigger": "reverted transaction on watched contract",
                  "threshold": "any", "severity": "medium"}
        path = _write(scaffold_dir, rel, json.dumps(tenderly_alert_rule(failed), indent=2))
        scaffolds.append(MonitorScaffold(
            id="S-failed-tx", type="tenderly-alert", tool="Tenderly",
            path=path, description="Tenderly failed-tx alert rule",
        ))

    # 10B.6 — on-chain incident-response runbook scaffolds (pause/upgrade/rescue).
    # These used to be emitted whatever the target, so the IR package for an
    # immutable contract with no pause and no rescue told the responder to do
    # three things the contract cannot do. With the typed model, each kind is
    # emitted only when the target supports it; an omitted kind is recorded
    # with its reason in `incidentResponse.jev.runbooks`. The runbook text is
    # the same function's output either way. (#3891)
    support = _runbook_support(repo, monitoring, scope, output_dir)
    for kind in ("pause", "upgrade", "rescue"):
        if support is not None and not support.get(kind, True):
            continue
        rel = f"incident/{kind}_runbook.md"
        path = _write(scaffold_dir, rel, incident_runbook_markdown(kind, monitoring))
        scaffolds.append(MonitorScaffold(
            id=f"S-incident-{kind}", type="incident-runbook", tool="runbook",
            path=path, description=f"On-chain {kind} response runbook",
        ))

    # 10B.7 — bug-bounty scope + reward markdown (Immunefi style).
    bounty = monitoring.get("bugBounty", {}) if isinstance(monitoring, dict) else {}
    bounty_path = _write(
        scaffold_dir, "bounty/scope.md", bounty_scope_markdown(bounty, scope),
    )
    scaffolds.append(MonitorScaffold(
        id="S-bounty-scope", type="bounty-scope", tool="markdown",
        path=bounty_path, description="Bug-bounty scope + payout table",
    ))

    # 10B.5 — re-audit CI workflow wiring the DiffTrigger data.
    wf_path = _write(
        scaffold_dir, "ci/re-audit.yml",
        reaudit_workflow_yaml(watched, diff_triggers),
    )
    scaffolds.append(MonitorScaffold(
        id="S-reaudit-ci", type="reaudit-ci", tool="GitHub Actions",
        path=wf_path, description="Diff-aware re-audit CI workflow",
    ))
    workflow = ReAuditWorkflow(
        name="re-audit",
        trigger="watched-contract-change",
        action="diff-aware-audit",
        path=wf_path,
        watchedContracts=list(watched),
        schedule="0 6 * * 1",
    )

    _log(f"emitted {len(scaffolds)} scaffolds")
    return scaffolds, workflow
