"""Phase 2.8 — OApp Integration Misuse Analysis.

Detect integration misuse by OApps / application-layer consumers of a
messaging protocol.  Generate misuse hypotheses, hostile integration harness
ideas, and protocol-assumption checks for OApp-style contracts.
"""
from __future__ import annotations

import json
import logging
from collections.abc import Callable
from dataclasses import fields
from pathlib import Path

from audit_core.artifact_io import write_text
from audit_core.models import (
    HostileOAppProfile,
    IntegrationSurface,
    MisuseScenario,
    OAppIntegrationInput,
    OAppIntegrationReport,
    ProtocolAssumption,
)

PHASE = "2.8"

_logger = logging.getLogger(__name__)


def _log(msg: str) -> None:
    _logger.info("[oapp-misuse] %s", msg)


# ── Hook registry ────────────────────────────────────────────────────

_HookFactory = Callable[[str], list[IntegrationSurface]]
_HOOK_REGISTRIES: dict[str, _HookFactory] = {}


def register_hook_registry(protocol: str, factory: _HookFactory) -> None:
    """Register a protocol-specific hook factory."""
    _HOOK_REGISTRIES[protocol.lower()] = factory


def get_hook_registry(protocol: str) -> _HookFactory | None:
    return _HOOK_REGISTRIES.get(protocol.lower())


def list_hook_registries() -> list[str]:
    return sorted(_HOOK_REGISTRIES)


def _layerzero_hooks(protocol: str) -> list[IntegrationSurface]:
    return [
        IntegrationSurface(
            name="lzReceive", hookType="receive", module="Endpoint",
            description="Main receive entry point called by Endpoint",
            callerRestriction="Endpoint only", canRevert=True, mutatesState=True,
        ),
        IntegrationSurface(
            name="lzCompose", hookType="compose", module="Endpoint",
            description="Compose hook for multi-step message delivery",
            callerRestriction="Endpoint only", canRevert=True, mutatesState=True,
        ),
        # `lzReceiveAlert` was inventoried as a MessageLib-called OApp
        # "pre-hook message inspector" that can revert. Every field was wrong:
        # in LayerZero v2 it is an unrestricted `external` function on
        # EndpointV2 whose whole body emits `LzReceiveAlert`, called by the
        # Executor from a *separate* transaction to report an lzReceive that
        # already failed. The OApp does not implement it, MessageLib never
        # calls it, and it cannot inspect or reject anything. Meanwhile the
        # real inspector surface was absent, so `_gen_inspector_reject`
        # targeted a hook no inventory row described. (#2527)
        IntegrationSurface(
            name="lzReceiveAlert", hookType="event", module="Endpoint",
            description=(
                "Permissionless EndpointV2 alert emitter; the Executor "
                "reports an already-failed lzReceive out of band"
            ),
            callerRestriction="none", canRevert=False, mutatesState=False,
        ),
        IntegrationSurface(
            name="inspect", hookType="inspector", module="OApp",
            description=(
                "IOAppMsgInspector.inspect(message, options), called by the "
                "OApp on its own send path; set by setMsgInspector (onlyOwner)"
            ),
            callerRestriction="self (send path)", canRevert=True,
            mutatesState=False,
        ),
        IntegrationSurface(
            name="setPeer", hookType="config", module="OApp",
            description="Set trusted peer / remote mapping",
            callerRestriction="owner", canRevert=False, mutatesState=True,
        ),
        IntegrationSurface(
            name="setDelegate", hookType="config", module="OApp",
            description="Set delegate address for config",
            callerRestriction="owner", canRevert=False, mutatesState=True,
        ),
    ]


def _generic_hooks(protocol: str) -> list[IntegrationSurface]:
    return [
        IntegrationSurface(
            name="onReceive", hookType="receive", module="Endpoint",
            description="Generic receive hook",
            callerRestriction="Endpoint only", canRevert=True, mutatesState=True,
        ),
    ]


register_hook_registry("layerzero", _layerzero_hooks)
register_hook_registry("generic", _generic_hooks)


# ── Default surfaces ─────────────────────────────────────────────────

_DEFAULT_SURFACES: list[IntegrationSurface] = [
    IntegrationSurface(
        name="receive", hookType="receive", module="Endpoint",
        description="Primary receive callback invoked by protocol",
        callerRestriction="Endpoint only", canRevert=True, mutatesState=True,
    ),
]


#: Every ``has*`` flag on ``OAppIntegrationInput``. Read off the dataclass so a
#: new flag counts as evidence without a second edit here.
def _feature_flags(inp: OAppIntegrationInput) -> bool:
    return any(
        bool(getattr(inp, f.name, False))
        for f in fields(inp) if f.name.startswith("has")
    )


def _has_any_evidence(inp: OAppIntegrationInput) -> bool:
    """Whether the caller asserted anything at all about a cross-chain
    integration. See the gate in :func:`analyze_oapp_integration_misuse`. (#3471)
    """
    return bool(
        inp.surfaces
        or (inp.protocol or "").strip()
        or inp.annotations
        or (inp.notes or "").strip()
        or _feature_flags(inp)
    )


def _is_synthetic(surface: IntegrationSurface) -> bool:
    """True when *surface* is a `_DEFAULT_SURFACES` placeholder, not a real find.

    The fallback surface is a stand-in used so the report is never empty; it
    asserts nothing about the target. Generators whose severity depends on a
    surface actually existing must not treat it as evidence — see
    `_gen_receiver_partial_mutation`. Identity comparison is enough because
    `analyze_oapp_integration_misuse` copies the *list*, not the elements.
    (#2529)
    """
    return any(surface is default for default in _DEFAULT_SURFACES)


# ── Scenario generators ──────────────────────────────────────────────

_ScenarioGen = Callable[
    [list[IntegrationSurface], OAppIntegrationInput],
    list[MisuseScenario],
]
_SCENARIO_GENERATORS: list[_ScenarioGen] = []


def _register_gen(fn: _ScenarioGen) -> _ScenarioGen:
    _SCENARIO_GENERATORS.append(fn)
    return fn


@_register_gen
def _gen_receiver_revert(
    surfaces: list[IntegrationSurface],
    inp: OAppIntegrationInput,
) -> list[MisuseScenario]:
    """Receiver hook reverts, blocking message delivery."""
    recv = [s for s in surfaces if s.hookType == "receive"]
    out: list[MisuseScenario] = []
    for s in recv:
        safe = inp.annotations.get(f"{s.name}:revert-safe", "").lower() in (
            "true", "yes", "handled",
        )
        if safe:
            continue
        out.append(MisuseScenario(
            id=f"receiver-revert-{s.name}",
            title=f"Receiver revert in {s.name}",
            targetHook=s.name,
            violatedAssumption="Receive hook always succeeds",
            category="receiver-revert",
            severity="high",
            protocolConsequence="Message stuck in endpoint; channel may block",
            oappConsequence="Incoming message never applied; user funds may be locked",
            preconditions=["OApp receive hook reverts unconditionally or conditionally"],
            recommendedHarness=(
                f"Deploy hostile OApp that reverts in {s.name}; "
                "send message and assert protocol handles gracefully"
            ),
            mitigationNote="Protocol should offer retry / clear mechanism or non-blocking delivery",
            faultClass="dangerous-integration-assumption",
        ))
    return out


@_register_gen
def _gen_receiver_partial_mutation(
    surfaces: list[IntegrationSurface],
    inp: OAppIntegrationInput,
) -> list[MisuseScenario]:
    """Receiver commits state in one frame and fails in a later one."""
    # This used to accept the synthetic `_DEFAULT_SURFACES` receive hook, so a
    # target with zero detected OApp features still scored `critical` — the
    # generator fired on its own placeholder. It also described an outcome the
    # EVM cannot produce: the endpoint calls `lzReceive` with no try/catch, so
    # a revert unwinds `_clearPayload` too and the message is *not* marked
    # delivered, and the recommended harness ("check if storage A persists
    # despite revert") had exactly one possible answer. The real hazard is
    # partial mutation across *separate* frames. (#2529)
    recv = [
        s for s in surfaces
        if s.hookType == "receive" and s.mutatesState and not _is_synthetic(s)
    ]
    if not recv:
        return []
    return [MisuseScenario(
        id="receiver-partial-mutation",
        title="Receiver partially mutates state across separate delivery frames",
        targetHook=recv[0].name,
        violatedAssumption="All state changes for a message commit or revert together",
        category="partial-mutation",
        severity="critical",
        protocolConsequence=(
            "Revert bubbles up through the endpoint; the payload is not "
            "cleared and the message stays retryable over committed state"
        ),
        oappConsequence="Partial state leads to incorrect balances or stuck logic",
        preconditions=[
            "OApp commits state in one frame and finishes the work in another "
            "(lzCompose, a retry, or its own try/catch around an inner call)",
            "The committed frame is not re-checked when the later frame reverts",
        ],
        recommendedHarness=(
            "Deploy an OApp that writes storage A in the receive frame and "
            "defers the rest to compose (or try/catches an inner call); revert "
            "the second frame, retry the message, assert A is not re-applied"
        ),
        mitigationNote="Use checks-effects-interactions or aggregate state changes",
        faultClass="application-bug",
    )]


@_register_gen
def _gen_compose_misbehave(
    surfaces: list[IntegrationSurface],
    inp: OAppIntegrationInput,
) -> list[MisuseScenario]:
    """Compose hook misbehaves."""
    if not inp.hasComposeHook:
        return []
    return [MisuseScenario(
        id="compose-misbehave",
        title="Compose hook misbehaves or reverts",
        targetHook="lzCompose",
        violatedAssumption="Compose hook executes correctly after initial receive",
        category="compose-failure",
        severity="high",
        protocolConsequence="Composed message stuck; may require manual intervention",
        oappConsequence="Multi-step workflow halted; downstream effects lost",
        preconditions=["OApp registers compose hook",
                       "Compose callback reverts or consumes excessive gas"],
        recommendedHarness=(
            "Deploy OApp with compose that reverts / infinite-loops; "
            "verify protocol isolates failure"
        ),
        mitigationNote="Protocol should allow retry of compose step independently",
        faultClass="dangerous-integration-assumption",
    )]


@_register_gen
def _gen_inspector_reject(
    surfaces: list[IntegrationSurface],
    inp: OAppIntegrationInput,
) -> list[MisuseScenario]:
    """Configured inspector rejects the OApp's own outbound send."""
    if not inp.hasMessageInspector:
        return []
    # Modelled as inbound censorship ("valid messages censored or delayed",
    # bucketed under stuck-message), which the surface cannot produce: the OApp
    # calls `IOAppMsgInspector.inspect` itself inside `_buildMsgAndOptions`
    # *before* `_lzSend`, so a rejection reverts the sender's own transaction —
    # no packet is emitted, nothing is verified, and nothing on the receive side
    # is touched. The real risk is send-side availability plus the owner's
    # ability to swap `msgInspector` at will. (#2528)
    return [MisuseScenario(
        id="inspector-unexpected-reject",
        title="Message inspector rejects valid message",
        targetHook="inspect",
        violatedAssumption="Inspector accepts every legitimate outbound payload",
        category="inspector-reject",
        severity="high",
        protocolConsequence="No packet is emitted; the sender's transaction reverts",
        oappConsequence=(
            "All outbound sends brick while the inspector rejects; the owner "
            "can swap msgInspector at any time"
        ),
        preconditions=["OApp sets msgInspector via setMsgInspector (onlyOwner)",
                       "Inspector logic has false-positive path"],
        recommendedHarness=(
            "Set msgInspector to a reverting contract and assert send() "
            "reverts; assert setMsgInspector is onlyOwner"
        ),
        mitigationNote=(
            "Inspectors should be tested against full payload corpus; treat "
            "setMsgInspector as send-availability-critical"
        ),
        faultClass="dangerous-integration-assumption",
    )]


@_register_gen
def _gen_ordering_misuse(
    surfaces: list[IntegrationSurface],
    inp: OAppIntegrationInput,
) -> list[MisuseScenario]:
    """OApp assumes stronger ordering than protocol provides."""
    if not inp.hasOrderedNonce:
        return []
    return [MisuseScenario(
        id="ordering-assumption-misuse",
        title="OApp assumes stronger ordering than protocol provides",
        targetHook="receive",
        violatedAssumption="Messages delivered in strict nonce order",
        category="ordering-misuse",
        severity="high",
        protocolConsequence="Out-of-order delivery may violate OApp invariants",
        oappConsequence="State machine corruption, double-counting, or skipped operations",
        preconditions=["OApp sets ordered nonce flag",
                       "Protocol delivers with best-effort ordering or allows skip"],
        recommendedHarness=(
            "Send messages 1,2,3; deliver 1,3 (skip 2); "
            "verify OApp handles gap correctly"
        ),
        mitigationNote="OApp must handle gaps or protocol must guarantee strict order",
        faultClass="dangerous-integration-assumption",
    )]


@_register_gen
def _gen_identity_trust(
    surfaces: list[IntegrationSurface],
    inp: OAppIntegrationInput,
) -> list[MisuseScenario]:
    """OApp trusts sender identity incorrectly."""
    if not inp.hasTrustedPeerMapping:
        return []
    return [MisuseScenario(
        id="identity-trust-misuse",
        title="OApp trusts cross-chain identity incorrectly",
        targetHook="receive",
        violatedAssumption="msg.sender on source chain maps to trusted peer on dest",
        category="identity-trust",
        severity="critical",
        protocolConsequence="Spoofed origin can bypass OApp access control",
        oappConsequence="Unauthorized actions executed as trusted peer",
        preconditions=["OApp uses trusted peer mapping",
                       "Peer mapping not validated end-to-end"],
        recommendedHarness=(
            "Deploy OApp with peer mapping; send message from "
            "non-peer address; verify rejection"
        ),
        mitigationNote="Validate sender === trustedPeer[srcEid] in every receive path",
        faultClass="application-bug",
    )]


@_register_gen
def _gen_clear_retry_replay(
    surfaces: list[IntegrationSurface],
    inp: OAppIntegrationInput,
) -> list[MisuseScenario]:
    """OApp mishandles clear / retry / replay surfaces."""
    if not inp.hasRetryMechanism:
        return []
    return [MisuseScenario(
        id="clear-retry-replay-misuse",
        title="OApp mishandles clear / retry / replay",
        targetHook="receive",
        violatedAssumption="Clear/retry is idempotent and cannot double-apply effects",
        category="replay-misuse",
        severity="critical",
        protocolConsequence="Message replayed or re-executed",
        oappConsequence="Double-mint, double-transfer, or state corruption",
        preconditions=["Protocol exposes retry/clear API",
                       "OApp does not guard against re-execution"],
        recommendedHarness=(
            "Deliver message; call clear; re-deliver same message; "
            "assert OApp rejects or is idempotent"
        ),
        mitigationNote="OApp must track processed message GUIDs or nonces",
        faultClass="application-bug",
    )]


@_register_gen
def _gen_decimal_conversion(
    surfaces: list[IntegrationSurface],
    inp: OAppIntegrationInput,
) -> list[MisuseScenario]:
    """OApp loses value under decimal conversion."""
    if not inp.hasDecimalConversion:
        return []
    return [MisuseScenario(
        id="decimal-conversion-loss",
        title="Value loss under decimal conversion / dust removal",
        targetHook="send/receive",
        violatedAssumption="Token amount is preserved exactly across chains",
        category="decimal-conversion",
        severity="high",
        protocolConsequence="Dust amount trapped in protocol or silently dropped",
        oappConsequence="User receives less than expected; accumulated dust is unrecoverable",
        preconditions=["Source and dest tokens have different decimals",
                       "OApp performs decimal normalization"],
        recommendedHarness=(
            "Send amount with trailing precision (e.g. 1.000000001 on 18-dec chain "
            "to 6-dec chain); verify dust handling"
        ),
        mitigationNote=(
            # Was `amountSent >= amountReceived + dust`, which every
            # value-destroying bug satisfies — an OFT that mints half the sent
            # amount passes it. Quote the equality the invariant actually
            # checks. (#2530)
            "Implement explicit dust accounting; emit event for truncated amounts; "
            "consider value-conservation invariant: "
            "amountSent == amountReceived + dustAccounted"
        ),
        faultClass="dangerous-integration-assumption",
    )]


@_register_gen
def _gen_refund_handling(
    surfaces: list[IntegrationSurface],
    inp: OAppIntegrationInput,
) -> list[MisuseScenario]:
    """Refund address handling misuse."""
    if not inp.hasRefundHandling:
        return []
    return [MisuseScenario(
        id="refund-address-misuse",
        title="Refund address set to contract that cannot receive",
        targetHook="send",
        violatedAssumption="Refund address can always receive native token",
        category="refund-handling",
        severity="medium",
        protocolConsequence="Excess fees locked in protocol",
        oappConsequence="User loses refund amount",
        preconditions=["OApp sets refund address",
                       "Refund target is a contract without receive/fallback"],
        recommendedHarness=(
            "Set refund address to contract without receive(); "
            "send message with excess fee; verify refund path"
        ),
        mitigationNote="Validate refund address can receive, or use pull-based refund pattern",
        faultClass="application-bug",
    )]


@_register_gen
def _gen_delegate_config_misuse(
    surfaces: list[IntegrationSurface],
    inp: OAppIntegrationInput,
) -> list[MisuseScenario]:
    """Delegate config allows untrusted party to change critical settings."""
    if not inp.hasDelegateConfig:
        return []
    return [MisuseScenario(
        id="delegate-config-misuse",
        title="Delegate can modify critical OApp config",
        targetHook="setDelegate",
        violatedAssumption="Only owner can modify security-critical config",
        category="delegate-misuse",
        severity="high",
        protocolConsequence="DVN/executor config changed by delegate",
        oappConsequence="Security downgrade without owner awareness",
        preconditions=["OApp sets a delegate",
                       "Delegate can call setConfig-style functions"],
        recommendedHarness=(
            "Set delegate to hostile address; have delegate change DVN config; "
            "verify OApp detects or blocks"
        ),
        mitigationNote="Restrict delegate permissions to non-security-critical config",
        faultClass="dangerous-integration-assumption",
    )]


# ── Assumption extraction ────────────────────────────────────────────


def _extract_assumptions(
    scenarios: list[MisuseScenario],
    surfaces: list[IntegrationSurface],
) -> list[ProtocolAssumption]:
    """Extract protocol assumptions from generated scenarios."""
    assumptions: list[ProtocolAssumption] = []
    seen: set[str] = set()
    for sc in scenarios:
        key = sc.violatedAssumption
        if key in seen or not key:
            continue
        seen.add(key)
        check_type = "protocol-assumption-check"
        if sc.faultClass == "application-bug":
            check_type = "application-assumption-check"
        assumptions.append(ProtocolAssumption(
            id=f"assumption-{sc.id}",
            assumption=sc.violatedAssumption,
            surface=sc.targetHook,
            violationImpact=sc.protocolConsequence,
            checkType=check_type,
            invariant=sc.recommendedHarness,
        ))
    return assumptions


# ── Hostile OApp profiles ────────────────────────────────────────────


def _generate_hostile_profiles(
    scenarios: list[MisuseScenario],
) -> list[HostileOAppProfile]:
    """Generate reusable hostile mock OApp profiles from scenarios."""
    profiles: list[HostileOAppProfile] = []
    # Group by category
    categories: dict[str, list[MisuseScenario]] = {}
    for sc in scenarios:
        categories.setdefault(sc.category, []).append(sc)

    _PROFILE_TEMPLATES: dict[str, tuple[str, str, str]] = {
        "receiver-revert": (
            "RevertingReceiver",
            "OApp that always reverts in receive hook",
            "revert('hostile') in receive callback",
        ),
        "partial-mutation": (
            "PartialMutator",
            "OApp that writes state then reverts",
            "write storage slot A; revert()",
        ),
        "compose-failure": (
            "FailingComposer",
            "OApp with compose hook that fails",
            "revert or infinite loop in compose callback",
        ),
        "inspector-reject": (
            "OverzealousInspector",
            "Message inspector that rejects valid messages",
            "reject if payload.length > 0",
        ),
        "ordering-misuse": (
            "OrderDependentOApp",
            "OApp that assumes strict message ordering",
            "require(nonce == lastNonce + 1) in receive",
        ),
        "identity-trust": (
            "OpenPeerOApp",
            "OApp that accepts messages from any peer",
            "skip peer validation in receive",
        ),
        "replay-misuse": (
            "ReplayableReceiver",
            "OApp that does not guard against re-execution",
            "no GUID/nonce tracking in receive",
        ),
        "decimal-conversion": (
            "PrecisionLossOFT",
            "OFT that silently drops dust on decimal conversion",
            "truncate amount without dust accounting",
        ),
        "refund-handling": (
            "BrokenRefundOApp",
            "OApp that sets refund to non-payable contract",
            "set refund = address(this) without receive()",
        ),
        "delegate-misuse": (
            "HostileDelegate",
            "Delegate that changes security config",
            "call setConfig to downgrade DVN set",
        ),
    }

    for cat, scs in categories.items():
        tmpl = _PROFILE_TEMPLATES.get(cat)
        if not tmpl:
            continue
        name, desc, behaviour = tmpl
        profiles.append(HostileOAppProfile(
            id=f"hostile-{cat}",
            name=name,
            description=desc,
            behaviour=behaviour,
            targetHooks=[sc.targetHook for sc in scs],
        ))

    return profiles


# ── Value-conservation invariants ────────────────────────────────────


def _value_conservation_invariants(inp: OAppIntegrationInput) -> list[ProtocolAssumption]:
    """Generate value-conservation invariant suggestions for OFT-like integrations."""
    if not inp.hasDecimalConversion:
        return []
    return [
        ProtocolAssumption(
            id="value-conservation-send-receive",
            # The `assumption` text is what a Phase-5 engineer encodes, and it
            # read `amountSent >= amountReceived + dust` while the `invariant`
            # right below it stated the `==` form. The inequality holds for
            # every value-destroying bug this record claims to cover, so the
            # property passed while funds vanished. Both fields now state the
            # same relation. (#2530)
            assumption="amountSent == amountReceived + dustAccounted on every transfer",
            surface="send/receive",
            violationImpact="Value created or destroyed across chains",
            checkType="protocol-assumption-check",
            invariant="assert amountSent == amountReceived + dustAccounted",
        ),
        ProtocolAssumption(
            id="value-conservation-dust-recovery",
            assumption="Dust amount is recoverable or explicitly accounted",
            surface="send",
            violationImpact="Small amounts permanently locked in protocol",
            checkType="protocol-assumption-check",
            invariant="assert dust(amount, srcDec, dstDec) is emitted or refunded",
        ),
    ]


# ── Risk scoring ─────────────────────────────────────────────────────


def compute_risk_summary(scenarios: list[MisuseScenario]) -> str:
    """The one-line risk verdict.

    "detected" is a claim of fact, and these are template scenarios generated
    from a surface inventory -- they are hypotheses to check, which is what the
    sibling message-lifecycle summary already says of its own output. The word
    mattered: "high: 1 high-severity OApp misuse scenario(s) detected" read as a
    finding about a protocol that has no cross-chain surface. (#3471)
    """
    if not scenarios:
        return "low: no OApp integration misuse scenario applies"
    severities = [s.severity.lower() for s in scenarios]
    hypotheses = "Severities are hypotheses to check, not confirmed findings."
    if "critical" in severities:
        n = severities.count("critical")
        return (f"critical: {n} critical OApp misuse scenario(s) "
                f"hypothesised. {hypotheses}")
    if "high" in severities:
        n = severities.count("high")
        return (f"high: {n} high-severity OApp misuse scenario(s) "
                f"hypothesised. {hypotheses}")
    n = len(scenarios)
    return f"medium: {n} OApp misuse scenario(s) hypothesised. {hypotheses}"


# ── Validation ───────────────────────────────────────────────────────


def _validate_input(inp: OAppIntegrationInput) -> list[str]:
    errors: list[str] = []
    seen: set[str] = set()
    for s in inp.surfaces:
        if not s.name:
            errors.append("Surface with empty name")
        elif s.name in seen:
            errors.append(f"Duplicate surface name: {s.name}")
        else:
            seen.add(s.name)
    return errors


# ── Markdown rendering ───────────────────────────────────────────────


def _render_markdown(report: OAppIntegrationReport) -> str:
    lines: list[str] = []
    lines.append("# OApp Integration Misuse Analysis")
    lines.append("")

    # ── Hook inventory
    lines.append("## Hook Inventory")
    lines.append("")
    if report.surfaces:
        lines.append("| Hook | Type | Module | Caller | Can Revert | Mutates |")
        lines.append("|------|------|--------|--------|------------|---------|")
        for s in report.surfaces:
            lines.append(
                f"| {s.name} | {s.hookType} | {s.module} "
                f"| {s.callerRestriction} | {s.canRevert} | {s.mutatesState} |"
            )
    else:
        lines.append("No integration surfaces provided.")
    lines.append("")

    # ── Assumption matrix
    lines.append("## Integration Assumption Matrix")
    lines.append("")
    if report.assumptions:
        lines.append("| ID | Assumption | Surface | Check Type | Impact |")
        lines.append("|----|-----------|---------|------------|--------|")
        for a in report.assumptions:
            lines.append(
                f"| {a.id} | {a.assumption} | {a.surface} "
                f"| {a.checkType} | {a.violationImpact} |"
            )
    else:
        lines.append("No assumptions extracted.")
    lines.append("")

    # ── Hostile OApp scenario table
    lines.append("## Hostile OApp Scenarios")
    lines.append("")
    if report.scenarios:
        for sc in report.scenarios:
            sev_tag = f"[{sc.severity.upper()}]"
            lines.append(f"### {sev_tag} {sc.title}")
            lines.append("")
            lines.append(f"**ID:** `{sc.id}`  ")
            lines.append(f"**Target hook:** {sc.targetHook}  ")
            lines.append(f"**Category:** {sc.category}  ")
            lines.append(f"**Fault class:** {sc.faultClass}")
            lines.append("")
            lines.append(f"**Violated assumption:** {sc.violatedAssumption}")
            lines.append("")
            lines.append(f"**Protocol consequence:** {sc.protocolConsequence}  ")
            lines.append(f"**OApp consequence:** {sc.oappConsequence}")
            lines.append("")
            if sc.preconditions:
                lines.append("**Preconditions:**")
                for p in sc.preconditions:
                    lines.append(f"- {p}")
                lines.append("")
            lines.append(f"**Recommended harness:** {sc.recommendedHarness}")
            lines.append("")
            lines.append(f"**Mitigation:** {sc.mitigationNote}")
            lines.append("")
    else:
        lines.append("No hostile OApp scenarios detected.")
        lines.append("")

    # ── Outcome summary
    lines.append("## Likely Outcomes")
    lines.append("")
    # `inspector-reject` used to sit in both stuck-message and censorship. The
    # inspector runs on the OApp's own send path, so a rejection never produces
    # a message to be stuck or censored — it only bricks outbound sends. (#2528)
    outcome_cats = {
        "unauthorized-action": ["identity-trust", "delegate-misuse"],
        "state-corruption": ["partial-mutation"],
        "loss": ["decimal-conversion", "refund-handling"],
        "stuck-message": ["receiver-revert", "compose-failure"],
        "send-availability": ["inspector-reject"],
        "censorship": ["ordering-misuse"],
        "duplication": ["replay-misuse"],
    }
    for outcome, cats in outcome_cats.items():
        matching = [sc for sc in report.scenarios if sc.category in cats]
        if matching:
            lines.append(f"**{outcome.title()}:** {len(matching)} scenario(s)")
            for sc in matching:
                lines.append(f"- {sc.title} ({sc.severity})")
            lines.append("")

    # ── Best dynamic harness candidates
    lines.append("## Best Dynamic Harness Candidates")
    lines.append("")
    if report.hostileProfiles:
        for hp in report.hostileProfiles:
            lines.append(f"### {hp.name}")
            lines.append(f"- **Description:** {hp.description}")
            lines.append(f"- **Behaviour:** {hp.behaviour}")
            lines.append(f"- **Target hooks:** {', '.join(hp.targetHooks)}")
            lines.append("")
    else:
        lines.append("No hostile profiles generated.")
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


# ── Main entry point ─────────────────────────────────────────────────


def analyze_oapp_integration_misuse(
    inp: OAppIntegrationInput,
    *,
    output_dir: Path | None = None,
) -> OAppIntegrationReport:
    """Analyse OApp integration surfaces for misuse scenarios.

    Parameters
    ----------
    inp:
        Integration surfaces, feature flags, and annotations.
    output_dir:
        Optional directory to write artefacts to.
    """
    _log(f"Analysing OApp integration misuse (surfaces={len(inp.surfaces)}, "
         f"protocol={inp.protocol!r})")

    # Validate
    errors = _validate_input(inp)

    # The caller asserted NOTHING about a cross-chain integration -- no
    # surface, no protocol, no feature flag, no annotation, no note -- so there
    # is nothing here to misuse. Falling through to `_DEFAULT_SURFACES` reported
    # "high: 1 high-severity OApp misuse scenario(s) detected" -- the word
    # "detected", a claim of fact -- about a single-chain protocol with no
    # LayerZero, no messaging and no bridge. #2529 stopped ONE generator firing
    # on the placeholder; the gate belongs before any of them run.
    #
    # Deliberately "no evidence at all" rather than "no surface": a caller that
    # sets `hasDecimalConversion` HAS told us there is a cross-chain conversion
    # to reason about, and the scenario it drives is about the target. (#3471)
    if not _has_any_evidence(inp):
        reason = (
            "nothing was supplied about a cross-chain integration: no OApp "
            "surface, no protocol, no feature flag and no annotation. "
            "Scenarios generated from the default surfaces would describe the "
            "template, not this contract"
        )
        _log(f"not applicable: {reason}")
        return OAppIntegrationReport(
            status="not-applicable",
            skippedReason=reason,
            riskSummary="",
            validationErrors=errors,
            notes=inp.notes,
        )

    # Resolve surfaces: user-supplied + protocol registry + defaults
    surfaces = list(inp.surfaces)
    if inp.protocol:
        factory = get_hook_registry(inp.protocol)
        if factory:
            registry_surfaces = factory(inp.protocol)
            existing_names = {s.name for s in surfaces}
            for rs in registry_surfaces:
                if rs.name not in existing_names:
                    surfaces.append(rs)
    if not surfaces:
        surfaces = list(_DEFAULT_SURFACES)

    # Generate scenarios
    scenarios: list[MisuseScenario] = []
    for gen in _SCENARIO_GENERATORS:
        scenarios.extend(gen(surfaces, inp))

    # Extract assumptions
    assumptions = _extract_assumptions(scenarios, surfaces)
    assumptions.extend(_value_conservation_invariants(inp))

    # Generate hostile profiles
    profiles = _generate_hostile_profiles(scenarios)

    # Risk summary
    risk = compute_risk_summary(scenarios)

    report = OAppIntegrationReport(
        surfaces=surfaces,
        scenarios=scenarios,
        hostileProfiles=profiles,
        assumptions=assumptions,
        validationErrors=errors,
        riskSummary=risk,
        notes=inp.notes,
    )

    # Write artefacts. Only the JSON: both shipped callers (`cli._emit` and
    # the MCP `_write_and_return`) render `oapp-integration-misuse.md` from
    # `audit_core.render` immediately after this returns, so the module's own
    # `.md` was overwritten in every real run — a wasted write that made the
    # module look like it produced an artefact it never delivered. One
    # renderer, render.py's, matching every other Phase-2 producer.
    # `_render_markdown` stays as the reference for the richer sections
    # (preconditions / harness / mitigation / outcomes / risk summary) still
    # owed to `render._render_oapp_integration_misuse`. (#2551)
    if output_dir:
        output_dir.mkdir(parents=True, exist_ok=True)
        raw_path = output_dir / "oapp-integration-misuse.json"
        write_text(raw_path, json.dumps(report.to_dict(), indent=2))
        _log(f"Wrote {raw_path}")

    return report
