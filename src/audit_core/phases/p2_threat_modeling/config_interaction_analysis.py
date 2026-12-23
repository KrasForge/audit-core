"""Phase 2.7 — Config Interaction Analysis.

Analyse configuration surfaces, default-vs-override resolution, era transitions,
and in-flight message safety under configuration changes for cross-chain messaging
protocols (Endpoint, MessageLib, DVN, Executor, Treasury).
"""
from __future__ import annotations

import json
import logging
from collections.abc import Callable
from dataclasses import asdict
from pathlib import Path

from audit_core.artifact_io import write_text
from audit_core.models import (
    ConfigEdge,
    ConfigInteractionInput,
    ConfigInteractionReport,
    ConfigNode,
    ConfigScenario,
    ConfigSurface,
    ResolutionTrace,
    SuspiciousTransition,
)

PHASE = "2.7"

_logger = logging.getLogger(__name__)


def _log(msg: str) -> None:
    _logger.info("[config-interaction] %s", msg)


# ── Precedence rules ──────────────────────────────────────────────────

# Resolution order: higher index wins.
_DEFAULT_PRECEDENCE: list[str] = [
    "protocol-default",
    "endpoint-default",
    "messagelib-default",
    "oapp-override",
    "owner-override",
    "admin-override",
]


def precedence_rank(node_type: str) -> int:
    """Return integer rank for a node type.  Higher wins."""
    try:
        return _DEFAULT_PRECEDENCE.index(node_type)
    except ValueError:
        return -1


# ── Config graph helpers ──────────────────────────────────────────────


def build_config_graph(
    inp: ConfigInteractionInput,
) -> tuple[list[ConfigNode], list[ConfigEdge]]:
    """Build the normalised config graph from surfaces, nodes, edges.

    For every surface that has *both* a default and an override value the
    helper injects synthetic nodes + a precedence edge automatically.
    User-supplied nodes/edges are preserved as-is.
    """
    nodes: list[ConfigNode] = list(inp.nodes)
    edges: list[ConfigEdge] = list(inp.edges)
    seen_ids: set[str] = {n.id for n in nodes}

    for s in inp.surfaces:
        # default node
        def_id = f"{s.name}::default"
        if def_id not in seen_ids and s.defaultValue:
            nodes.append(ConfigNode(
                id=def_id,
                label=f"{s.name} (default)",
                module=s.module,
                nodeType="endpoint-default",
                era=inp.eras[0] if inp.eras else "",
                trusted=True,
            ))
            seen_ids.add(def_id)

        # override node
        ovr_id = f"{s.name}::override"
        if ovr_id not in seen_ids and s.overrideValue:
            trusted = _setter_trusted(s.setterRole, inp.annotations)
            nodes.append(ConfigNode(
                id=ovr_id,
                label=f"{s.name} (override)",
                module=s.module,
                nodeType="oapp-override",
                era=inp.eras[-1] if inp.eras else "",
                trusted=trusted,
            ))
            seen_ids.add(ovr_id)

            # precedence edge: override beats default — only when the default
            # node actually exists (mirrors the setter-edge endpoint guard
            # below). An override-only surface has no ::default node, so an
            # unconditional edge would dangle to a non-existent source.
            if def_id in seen_ids:
                edges.append(ConfigEdge(
                    source=def_id,
                    target=ovr_id,
                    edgeType="precedence",
                    label="override beats default",
                ))

        # setter edge
        if s.setter:
            setter_id = f"setter::{s.setter}"
            if setter_id not in seen_ids:
                nodes.append(ConfigNode(
                    id=setter_id,
                    label=s.setter,
                    module=s.module,
                    nodeType=_role_to_node_type(s.setterRole),
                    trusted=_setter_trusted(s.setterRole, inp.annotations),
                ))
                seen_ids.add(setter_id)
            target_id = ovr_id if s.overrideValue else def_id
            if target_id in seen_ids:
                edges.append(ConfigEdge(
                    source=setter_id,
                    target=target_id,
                    edgeType="setter",
                    label=f"{s.setter} sets {s.name}",
                ))

    return nodes, edges


def _role_to_node_type(role: str) -> str:
    role_lower = role.lower()
    if "owner" in role_lower:
        return "owner-override"
    if "admin" in role_lower:
        return "admin-override"
    return "oapp-override"


def _setter_trusted(role: str, annotations: dict[str, str]) -> bool:
    role_lower = role.lower()
    # Check explicit annotations first
    if role in annotations:
        return annotations[role].lower() in ("trusted", "true", "yes")
    if "owner" in role_lower:
        return True
    if "admin" in role_lower:
        return True
    # Default to UNTRUSTED — an unrecognised role ("anyone", "", "relayer") is
    # a permissionless setter and must be flagged, not silently trusted.
    return False


# ── Resolution tracer ─────────────────────────────────────────────────

# Precedence tiers a trace can resolve through. `build_config_graph` stamps
# the "<surface>::default" node with eras[0] and the "<surface>::override"
# node with eras[-1], so an override node only exists in the *last* era —
# every earlier era sees the default tier alone. (#2526)
TIER_DEFAULT = "default"
TIER_OVERRIDE = "override"


def tier_for_era(era: str, eras: list[str]) -> str:
    """Return the precedence tier the config graph models for `era`.

    Mirrors the era stamping in :func:`build_config_graph`. With no era model
    (empty `eras`), or for an era the model doesn't know about, the full
    precedence chain applies — there is nothing to narrow it by.
    """
    if not eras or era not in eras:
        return TIER_OVERRIDE
    return TIER_OVERRIDE if era == eras[-1] else TIER_DEFAULT


def resolve_config(
    config_key: str,
    surfaces: list[ConfigSurface],
    era: str = "",
    message_id: str = "",
    *,
    tier: str = TIER_OVERRIDE,
) -> ResolutionTrace:
    """For a given config key, walk surfaces to find the resolved value.

    The highest-precedence surface with a non-empty value wins. `tier` caps
    that precedence: at `TIER_DEFAULT` the override values are not yet in
    effect, so resolution stops at the default tier. `era` is only the label
    stamped on the trace — it used to be *purely* decorative, letting a trace
    claim one era while reporting another era's value (#2526); callers pick
    the tier with :func:`tier_for_era` so the two agree.
    """
    chain: list[str] = []
    resolved = ""
    for s in surfaces:
        if s.name != config_key:
            continue
        if s.overrideValue and tier == TIER_OVERRIDE:
            chain.append(f"{s.name}::override={s.overrideValue}")
            resolved = s.overrideValue
        elif s.defaultValue:
            chain.append(f"{s.name}::default={s.defaultValue}")
            if not resolved:
                resolved = s.defaultValue

    # An override-only surface resolves to nothing at the default tier. Say so
    # — a bare empty value reads as "no such config", which is a different (and
    # much less interesting) fact than "unset until the override lands". (#2526)
    notes = ""
    if not resolved and tier == TIER_DEFAULT and any(
        s.name == config_key and s.overrideValue for s in surfaces
    ):
        notes = (
            f"no default value for '{config_key}': it is only set by the "
            f"override tier, which is not in effect in era '{era}'"
        )

    return ResolutionTrace(
        messageId=message_id,
        configKey=config_key,
        resolvedValue=resolved,
        chain=chain,
        era=era,
        notes=notes,
    )


def trace_message_config(
    message_id: str,
    surfaces: list[ConfigSurface],
    era: str = "",
    *,
    tier: str = TIER_OVERRIDE,
) -> list[ResolutionTrace]:
    """Trace resolution for every unique config key in the surfaces."""
    keys = sorted({s.name for s in surfaces})
    return [
        resolve_config(k, surfaces, era=era, message_id=message_id, tier=tier)
        for k in keys
    ]


def trace_message_config_across_eras(
    message_id: str,
    surfaces: list[ConfigSurface],
    eras: list[str],
) -> list[ResolutionTrace]:
    """Trace resolution once per era, each resolved at that era's tier.

    A single trace stamped `eras[0]` used to report the override value that
    `build_config_graph` places in `eras[-1]`, so every rendered trace read
    "Era: <old>" next to the *new* era's value (#2526). Emitting one trace per
    era keeps `trace.era` and the era of the node supplying `resolvedValue` in
    agreement. With no eras declared there is nothing to split by, so a single
    unlabelled trace over the full precedence chain is returned.
    """
    if not eras:
        return trace_message_config(message_id, surfaces)
    out: list[ResolutionTrace] = []
    for era in eras:
        out.extend(trace_message_config(
            message_id, surfaces, era=era, tier=tier_for_era(era, eras),
        ))
    return out


# ── Scenario generators ──────────────────────────────────────────────

_ScenarioGen = Callable[
    [list[ConfigSurface], list[ConfigNode], list[ConfigEdge], list[str], dict[str, str]],
    list[ConfigScenario],
]

_SCENARIO_GENERATORS: list[_ScenarioGen] = []


def _register_gen(fn: _ScenarioGen) -> _ScenarioGen:
    _SCENARIO_GENERATORS.append(fn)
    return fn


@_register_gen
def _gen_verify_old_commit_new(
    surfaces: list[ConfigSurface],
    nodes: list[ConfigNode],
    edges: list[ConfigEdge],
    eras: list[str],
    annotations: dict[str, str],
) -> list[ConfigScenario]:
    """Verify under old config, commit under new config."""
    if len(eras) < 2:
        return []
    return [ConfigScenario(
        id="verify-old-commit-new",
        title="Verify under old config, commit under new",
        description=(
            "A message is verified by DVN set from era "
            f"'{eras[0]}' but committed/executed under era "
            f"'{eras[-1]}' config."
        ),
        category="era-transition",
        severity="critical",
        preconditions=[f"Era transition from {eras[0]} to {eras[-1]}",
                       "In-flight message pending between eras"],
        affectedModules=["DVN", "Endpoint"],
        failureMode="Message validated by stale DVN set may bypass new security requirements",
        hypothesis="In-flight messages should be re-verified under new config or blocked",
        invariantTest=(
            "assert verify_era(msg) == commit_era(msg) "
            "|| grace_period_active(msg)"
        ),
    )]


@_register_gen
def _gen_send_default_receive_override(
    surfaces: list[ConfigSurface],
    nodes: list[ConfigNode],
    edges: list[ConfigEdge],
    eras: list[str],
    annotations: dict[str, str],
) -> list[ConfigScenario]:
    """Send under default lib, receive under OApp override."""
    has_default = any(s.defaultValue and "sendlib" in s.name.lower().replace("_", "") for s in surfaces)
    has_override = any(s.overrideValue and "receivelib" in s.name.lower().replace("_", "") for s in surfaces)
    if not (has_default and has_override):
        return []
    return [ConfigScenario(
        id="send-default-receive-override",
        title="Send under default lib, receive under override",
        description="Message sent via default send library but received via OApp-overridden receive library.",
        category="library-mismatch",
        severity="high",
        preconditions=["Default send library active", "OApp receive library override active"],
        affectedModules=["MessageLib", "Endpoint"],
        failureMode="Send/receive library version mismatch may cause decoding failure or silent data corruption",
        hypothesis="Send-side and receive-side libraries must be compatible versions",
        invariantTest="assert compatible(sendLib(msg), receiveLib(msg))",
    )]


@_register_gen
def _gen_grace_period_expiry(
    surfaces: list[ConfigSurface],
    nodes: list[ConfigNode],
    edges: list[ConfigEdge],
    eras: list[str],
    annotations: dict[str, str],
) -> list[ConfigScenario]:
    """Grace period expiry with in-flight messages."""
    grace_surfaces = [s for s in surfaces if s.gracePeriod]
    if not grace_surfaces:
        return []
    out: list[ConfigScenario] = []
    for s in grace_surfaces:
        out.append(ConfigScenario(
            id=f"grace-expiry-{s.name}",
            title=f"Grace period expiry on {s.name}",
            description=(
                f"Config surface '{s.name}' has grace period '{s.gracePeriod}'. "
                "If an in-flight message arrives after grace expiration, "
                "it may be processed under the new config without re-verification."
            ),
            category="grace-period",
            severity="high",
            preconditions=[f"Grace period '{s.gracePeriod}' on {s.name}",
                           "In-flight message pending"],
            affectedModules=[s.module] if s.module else ["Endpoint"],
            failureMode="Message processed under wrong config after grace expiry",
            hypothesis=f"Messages sent before grace expiry on {s.name} must be handled safely",
            invariantTest=f"assert msg.timestamp < grace_expiry({s.name}) => old_config_applies(msg)",
        ))
    return out


@_register_gen
def _gen_library_deregistration(
    surfaces: list[ConfigSurface],
    nodes: list[ConfigNode],
    edges: list[ConfigEdge],
    eras: list[str],
    annotations: dict[str, str],
) -> list[ConfigScenario]:
    """Library deregistration while packets are pending."""
    # Trigger if any surface references a message library (by name) — a
    # registered lib can be deregistered while packets are still in-flight,
    # regardless of whether an override is present.
    lib_surfaces = [s for s in surfaces if "lib" in s.name.lower()]
    if not lib_surfaces:
        return []
    return [ConfigScenario(
        id="library-deregistration",
        title="Library deregistration with pending packets",
        description="A message library is deregistered while packets are still in-flight.",
        category="deregistration",
        severity="critical",
        preconditions=["Library registered", "Pending packets exist", "Library deregistered"],
        affectedModules=["MessageLib", "Endpoint"],
        failureMode="In-flight packets cannot be delivered because their library no longer exists",
        hypothesis="Deregistration must be blocked while pending packets reference the library",
        invariantTest="assert pending_packets(lib) == 0 => can_deregister(lib)",
    )]


@_register_gen
def _gen_fee_lib_incompatible(
    surfaces: list[ConfigSurface],
    nodes: list[ConfigNode],
    edges: list[ConfigEdge],
    eras: list[str],
    annotations: dict[str, str],
) -> list[ConfigScenario]:
    """Fee lib replacement with incompatible return values."""
    fee_surfaces = [s for s in surfaces if "fee" in s.name.lower() and "lib" in s.name.lower()]
    if not fee_surfaces:
        return []
    return [ConfigScenario(
        id="fee-lib-incompatible",
        title="Fee library replacement with incompatible interface",
        description="Fee library is replaced with one that returns different fee structures.",
        category="fee-mismatch",
        severity="high",
        preconditions=["Active fee library", "Replacement fee library with different return schema"],
        affectedModules=["Treasury", "MessageLib"],
        failureMode="Fee calculation returns unexpected values causing overpay, underpay, or revert",
        hypothesis="Fee library interface must be forward-compatible or versioned",
        invariantTest="assert fee_schema(oldLib) == fee_schema(newLib)",
    )]


@_register_gen
def _gen_executor_mismatch(
    surfaces: list[ConfigSurface],
    nodes: list[ConfigNode],
    edges: list[ConfigEdge],
    eras: list[str],
    annotations: dict[str, str],
) -> list[ConfigScenario]:
    """Executor config mismatch."""
    exec_surfaces = [s for s in surfaces if "executor" in s.name.lower()]
    if not exec_surfaces:
        return []
    return [ConfigScenario(
        id="executor-mismatch",
        title="Executor mismatch between send and receive",
        description="Executor configured on send side differs from what receive side expects.",
        category="executor-mismatch",
        severity="high",
        preconditions=["Executor config on send side", "Different executor expectation on receive"],
        affectedModules=["Executor", "Endpoint"],
        failureMode="Messages may not be executed or executed by unauthorized executor",
        hypothesis="Send-side executor config must match receive-side executor expectations",
        invariantTest="assert executor(send_config) == expected_executor(receive_config)",
    )]


@_register_gen
def _gen_receive_library_mismatch(
    surfaces: list[ConfigSurface],
    nodes: list[ConfigNode],
    edges: list[ConfigEdge],
    eras: list[str],
    annotations: dict[str, str],
) -> list[ConfigScenario]:
    """Receive library version mismatch."""
    recv_surfaces = [s for s in surfaces if "receivelib" in s.name.lower().replace("_", "")]
    if not recv_surfaces:
        return []
    mismatched = [s for s in recv_surfaces if s.defaultValue and s.overrideValue
                  and s.defaultValue != s.overrideValue]
    if not mismatched:
        return []
    return [ConfigScenario(
        id="receive-lib-mismatch",
        title="Receive library version mismatch",
        description="Receive library override differs from the default, creating version skew.",
        category="library-mismatch",
        severity="high",
        preconditions=["Default receive library set", "OApp override to different version"],
        affectedModules=["MessageLib", "Endpoint"],
        failureMode="Incoming messages encoded for one version decoded by another",
        hypothesis="Receive library version must be compatible with the send-side encoding",
        invariantTest="assert decode_version(recvLib) >= encode_version(sendLib)",
    )]


@_register_gen
def _gen_fallback_unintended_default(
    surfaces: list[ConfigSurface],
    nodes: list[ConfigNode],
    edges: list[ConfigEdge],
    eras: list[str],
    annotations: dict[str, str],
) -> list[ConfigScenario]:
    """Fallback to unintended defaults when override is removed."""
    override_surfaces = [s for s in surfaces if s.overrideValue]
    if not override_surfaces:
        return []
    return [ConfigScenario(
        id="fallback-unintended-default",
        title="Fallback to unintended default after override removal",
        description=(
            "When an OApp override is removed (e.g. set to zero), the system "
            "falls back to the endpoint default which may be an unintended or "
            "outdated library/config."
        ),
        category="fallback",
        severity="medium",
        preconditions=["Active OApp override", "Override removed or reset"],
        affectedModules=["Endpoint"],
        failureMode="Protocol silently falls back to stale or incompatible default",
        hypothesis="Override removal must be a conscious action with awareness of fallback target",
        invariantTest="assert config_after_removal(oapp) == intended_default(oapp)",
    )]


@_register_gen
def _gen_untrusted_setter(
    surfaces: list[ConfigSurface],
    nodes: list[ConfigNode],
    edges: list[ConfigEdge],
    eras: list[str],
    annotations: dict[str, str],
) -> list[ConfigScenario]:
    """Untrusted or semi-trusted setter modifying critical config."""
    out: list[ConfigScenario] = []
    for s in surfaces:
        if not s.setter:
            continue
        if _setter_trusted(s.setterRole, annotations):
            continue
        out.append(ConfigScenario(
            id=f"untrusted-setter-{s.name}",
            title=f"Untrusted setter '{s.setter}' on {s.name}",
            description=(
                f"The setter '{s.setter}' (role: {s.setterRole or 'unknown'}) "
                f"can modify '{s.name}' but is not annotated as trusted."
            ),
            category="access-control",
            severity="critical",
            preconditions=[f"Setter '{s.setter}' has write access to '{s.name}'"],
            affectedModules=[s.module] if s.module else ["Endpoint"],
            failureMode="Untrusted entity can modify security-critical configuration",
            hypothesis=f"Setter '{s.setter}' should be restricted or trusted annotation added",
            invariantTest=f"assert is_trusted(setter_of({s.name}))",
        ))
    return out


# ── Suspicious transition detection ──────────────────────────────────


def detect_suspicious_transitions(
    surfaces: list[ConfigSurface],
    eras: list[str],
    annotations: dict[str, str],
) -> list[SuspiciousTransition]:
    """Identify era-transition pairs that may endanger in-flight messages."""
    if len(eras) < 2:
        return []
    out: list[SuspiciousTransition] = []
    for i in range(len(eras) - 1):
        from_era, to_era = eras[i], eras[i + 1]
        for s in surfaces:
            if not (s.defaultValue or s.overrideValue):
                continue
            mitigated = bool(s.gracePeriod)
            risk = "low" if mitigated else "high"
            out.append(SuspiciousTransition(
                id=f"transition-{from_era}-{to_era}-{s.name}",
                fromEra=from_era,
                toEra=to_era,
                changedSurface=s.name,
                risk=risk,
                inFlightImpact=f"Messages in-flight during {from_era} to {to_era} may see changed {s.name}",
                mitigatedByGrace=mitigated,
            ))
    return out


# ── Risk scoring ─────────────────────────────────────────────────────


def compute_risk_summary(
    scenarios: list[ConfigScenario], surfaces: list | None = None,
) -> str:
    """Return a one-line risk summary based on scenario severities.

    ``low`` is reserved for "surfaces were found and assessed as low", never for
    "nothing was found". With zero config surfaces the tool has no basis for a
    verdict, and an affirmative low-risk verdict is a CLAIM where a
    `skippedReason` is an admission: the first removes the surface from review,
    the second sends someone to look. On one target it reported
    "no dangerous config interactions detected" for a protocol with three
    admin-settable surfaces, one of them the textbook in-flight-safety violation
    this tool's own description covers — a fee that is not part of the signed
    order typehash, so an admin retroactively rewrites the economics of every
    already-signed, not-yet-filled order. Detecting 0 surfaces on a non-trivial
    protocol is itself the signal that the input was bad. (#3510)
    """
    if surfaces is not None and not surfaces:
        return (
            "unknown: no config surface was identified, so no verdict was "
            "reached. This is NOT 'no dangerous config interactions': the "
            "analysis had nothing to assess. Check that the upstream p1 "
            "control-plane / actor artefacts are populated (an empty "
            "control-plane scan is the usual cause) and re-run"
        )
    if not scenarios:
        if surfaces:
            return (
                f"low: {len(surfaces)} config surface(s) found and assessed; no "
                f"dangerous interaction among them"
            )
        return "low: no dangerous config interactions detected"
    severities = [s.severity.lower() for s in scenarios]
    if "critical" in severities:
        n = severities.count("critical")
        return f"critical: {n} critical config interaction(s) detected"
    if "high" in severities:
        n = severities.count("high")
        return f"high: {n} high-severity config interaction(s) detected"
    n = len(scenarios)
    return f"medium: {n} config interaction scenario(s) detected"


# ── Config graph export ──────────────────────────────────────────────


def export_config_graph(
    nodes: list[ConfigNode],
    edges: list[ConfigEdge],
) -> dict:
    """Export the config graph as a JSON-serialisable dict."""
    return {
        "nodes": [asdict(n) for n in nodes],
        "edges": [asdict(e) for e in edges],
    }


# ── Markdown rendering ───────────────────────────────────────────────


def _render_markdown(report: ConfigInteractionReport) -> str:
    lines: list[str] = []
    lines.append("# Config Interaction Analysis")
    lines.append("")

    # ── Config surface inventory
    lines.append("## Config Surface Inventory")
    lines.append("")
    if report.surfaces:
        lines.append("| Surface | Module | Setter | Role | Default | Override | Grace |")
        lines.append("|---------|--------|--------|------|---------|----------|-------|")
        for s in report.surfaces:
            lines.append(
                f"| {s.name} | {s.module} | {s.setter} | {s.setterRole} "
                f"| {s.defaultValue} | {s.overrideValue} | {s.gracePeriod} |"
            )
    else:
        lines.append("No config surfaces provided.")
    lines.append("")

    # ── Precedence graph summary
    lines.append("## Precedence Graph Summary")
    lines.append("")
    if report.nodes:
        lines.append(f"**Nodes:** {len(report.nodes)}  ")
        lines.append(f"**Edges:** {len(report.edges)}")
        lines.append("")
        for e in report.edges:
            if e.edgeType == "precedence":
                lines.append(f"- {e.source} to {e.target} ({e.label})")
    else:
        lines.append("No config graph nodes.")
    lines.append("")

    # ── Risky setter table
    # Only actual setter nodes belong here — synthetic override *value* nodes
    # (id "<surface>::override", e.g. nodeType "oapp-override") are also
    # untrusted but are config values, not setters, so they must be excluded.
    risky_setters = [
        n for n in report.nodes if n.id.startswith("setter::") and not n.trusted
    ]
    lines.append("## Risky Setters")
    lines.append("")
    if risky_setters:
        lines.append("| Setter | Module | Type | Trusted |")
        lines.append("|--------|--------|------|---------|")
        for n in risky_setters:
            lines.append(f"| {n.label} | {n.module} | {n.nodeType} | {n.trusted} |")
    else:
        lines.append("All setters are trusted.")
    lines.append("")

    # ── Resolution traces
    if report.resolutionTraces:
        lines.append("## Resolution Traces")
        lines.append("")
        for t in report.resolutionTraces:
            # The era belongs in the heading: there is now one trace per era
            # per key, so identical headings would be indistinguishable. (#2526)
            era_tag = f" @ {t.era}" if t.era else ""
            lines.append(
                f"### {t.configKey}{era_tag} (message: {t.messageId or 'any'})"
            )
            # "unset" ≠ "no such config" — spell the empty resolution out.
            lines.append(f"- **Resolved:** {t.resolvedValue or '(unset)'}")
            lines.append(f"- **Era:** {t.era}")
            lines.append(f"- **Chain:** {', then '.join(t.chain)}")
            if t.notes:
                lines.append(f"- **Note:** {t.notes}")
            lines.append("")

    # ── In-flight transition scenarios
    lines.append("## In-Flight Transition Scenarios")
    lines.append("")
    if report.scenarios:
        for sc in report.scenarios:
            sev_tag = f"[{sc.severity.upper()}]"
            lines.append(f"### {sev_tag} {sc.title}")
            lines.append("")
            lines.append(f"**Category:** {sc.category}  ")
            lines.append(f"**ID:** `{sc.id}`")
            lines.append("")
            lines.append(sc.description)
            lines.append("")
            if sc.preconditions:
                lines.append("**Preconditions:**")
                for p in sc.preconditions:
                    lines.append(f"- {p}")
                lines.append("")
            if sc.affectedModules:
                lines.append(f"**Affected modules:** {', '.join(sc.affectedModules)}")
                lines.append("")
            lines.append(f"**Failure mode:** {sc.failureMode}")
            lines.append("")
            lines.append(f"**Hypothesis:** {sc.hypothesis}")
            lines.append("")
            if sc.invariantTest:
                lines.append(f"**Invariant test:** `{sc.invariantTest}`")
                lines.append("")
    else:
        lines.append("No dangerous config interaction scenarios detected.")
        lines.append("")

    # ── Suspicious transitions
    if report.suspiciousTransitions:
        lines.append("## Suspicious Transitions")
        lines.append("")
        lines.append("| From Era | To Era | Surface | Risk | Mitigated | Impact |")
        lines.append("|----------|--------|---------|------|-----------|--------|")
        for st in report.suspiciousTransitions:
            lines.append(
                f"| {st.fromEra} | {st.toEra} | {st.changedSurface} "
                f"| {st.risk} | {st.mitigatedByGrace} | {st.inFlightImpact} |"
            )
        lines.append("")

    # ── Top misconfiguration hypotheses
    lines.append("## Top Misconfiguration Hypotheses")
    lines.append("")
    critical_first = sorted(
        report.scenarios,
        key=lambda s: {"critical": 0, "high": 1, "medium": 2, "low": 3}.get(s.severity.lower(), 4),
    )
    if critical_first:
        for i, sc in enumerate(critical_first[:5], 1):
            lines.append(f"{i}. **[{sc.severity.upper()}]** {sc.hypothesis}")
    else:
        lines.append("None. Configuration appears safe.")
    lines.append("")

    # ── Validation errors
    if report.validationErrors:
        lines.append("## Validation Errors")
        lines.append("")
        for err in report.validationErrors:
            lines.append(f"- {err}")
        lines.append("")

    # ── Risk summary
    lines.append("---")
    lines.append(f"**Risk summary:** {report.riskSummary}")
    lines.append("")

    return "\n".join(lines)


# ── Validation ───────────────────────────────────────────────────────


def _validate_input(inp: ConfigInteractionInput) -> list[str]:
    errors: list[str] = []
    seen_names: set[str] = set()
    for s in inp.surfaces:
        if not s.name:
            errors.append("Surface with empty name")
        elif s.name in seen_names:
            errors.append(f"Duplicate surface name: {s.name}")
        else:
            seen_names.add(s.name)
    for n in inp.nodes:
        if not n.id:
            errors.append("Node with empty id")
    for e in inp.edges:
        if not e.source or not e.target:
            errors.append(f"Edge missing source or target: {e.source} to {e.target}")
    return errors


# ── Main entry point ─────────────────────────────────────────────────


def analyze_config_interactions(
    inp: ConfigInteractionInput,
    *,
    output_dir: Path | None = None,
) -> ConfigInteractionReport:
    """Analyse configuration interactions and produce a report.

    Parameters
    ----------
    inp:
        The input surfaces, nodes, edges, eras, and annotations.
    output_dir:
        Optional directory to write artefacts to.
    """
    _log(f"Analysing config interactions (surfaces={len(inp.surfaces)}, "
         f"eras={len(inp.eras)})")

    # Validate
    errors = _validate_input(inp)

    # Build config graph
    nodes, edges = build_config_graph(inp)

    # Generate resolution traces (one per surface key *per era*) — a single
    # trace stamped inp.eras[0] resolved through the override tier that lives
    # in inp.eras[-1], mislabelling every trace on a multi-era input. (#2526)
    traces = trace_message_config_across_eras("generic", inp.surfaces, inp.eras)

    # Generate scenarios from all generators
    scenarios: list[ConfigScenario] = []
    for gen in _SCENARIO_GENERATORS:
        scenarios.extend(gen(inp.surfaces, nodes, edges, inp.eras, inp.annotations))

    # Detect suspicious transitions
    suspicious = detect_suspicious_transitions(inp.surfaces, inp.eras, inp.annotations)

    # Risk summary. Passed the surfaces, so "nothing found" cannot be reported
    # as "found nothing dangerous". (#3510)
    risk = compute_risk_summary(scenarios, inp.surfaces)

    notes = inp.notes
    if not inp.surfaces:
        empty = (
            "no config surface was supplied, so every field below is empty by "
            "construction rather than by measurement. UNKNOWN, not clean."
        )
        notes = f"{notes} {empty}".strip() if notes else empty

    report = ConfigInteractionReport(
        surfaces=inp.surfaces,
        nodes=nodes,
        edges=edges,
        resolutionTraces=traces,
        scenarios=scenarios,
        suspiciousTransitions=suspicious,
        validationErrors=errors,
        riskSummary=risk,
        notes=notes,
    )

    # Write artefacts
    if output_dir:
        output_dir.mkdir(parents=True, exist_ok=True)
        raw_path = output_dir / "config-interactions.json"
        write_text(raw_path, json.dumps(report.to_dict(), indent=2))
        _log(f"Wrote {raw_path}")

        md = _render_markdown(report)
        md_path = output_dir / "config-interactions.md"
        write_text(md_path, md)
        _log(f"Wrote {md_path}")

    return report
