"""Phase 2.6 — Message lifecycle analysis for cross-chain messaging protocols."""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import fields as dataclass_fields
from pathlib import Path

from audit_core.exploit_chaining import severity_rank
from audit_core.models import (
    ChannelDescriptor,
    EdgeCaseScenario,
    MessageLifecycleInput,
    MessageLifecycleReport,
    MsgLifecycleState,
    MsgTransition,
    PacketField,
    ReplayClass,
)
from audit_core.runner import log, save_raw

PHASE = "2.6"

# ---------------------------------------------------------------------------
#  Replay class categories
# ---------------------------------------------------------------------------

REPLAY_CATEGORIES = [
    "auth-replay",
    "message-replay",
    "delivery-replay",
    "callback-replay",
    "config-era-replay",
]

# ---------------------------------------------------------------------------
#  Default lifecycle states & transitions (configurable registry)
# ---------------------------------------------------------------------------

_DEFAULT_STATES: list[MsgLifecycleState] = [
    MsgLifecycleState(name="created", description="Message constructed but not sent"),
    MsgLifecycleState(name="sent", description="Message submitted to source chain"),
    MsgLifecycleState(name="verified", description="Message proof verified on destination"),
    MsgLifecycleState(name="committed", description="Message committed / stored in destination state"),
    MsgLifecycleState(name="delivered", description="Message payload executed on destination"),
    MsgLifecycleState(name="cleared", description="Message marked as processed, nonce consumed"),
    MsgLifecycleState(name="retried", description="Message resubmitted after transient failure"),
    MsgLifecycleState(name="burned", description="Message permanently invalidated"),
    MsgLifecycleState(name="skipped", description="Nonce skipped without delivery"),
    MsgLifecycleState(name="nilified", description="Message nullified by governance or admin"),
    MsgLifecycleState(name="failed", description="Terminal failure state", terminal=True),
    MsgLifecycleState(name="completed", description="Terminal success state", terminal=True),
]

_DEFAULT_TRANSITIONS: list[MsgTransition] = [
    MsgTransition(fromState="created", toState="sent", action="send", guard="valid packet"),
    MsgTransition(fromState="sent", toState="verified", action="verify", guard="valid proof"),
    MsgTransition(fromState="verified", toState="committed", action="commit", guard="nonce matches"),
    MsgTransition(fromState="committed", toState="delivered", action="deliver", guard="not already delivered"),
    MsgTransition(fromState="delivered", toState="cleared", action="clear", guard="execution succeeded"),
    MsgTransition(fromState="delivered", toState="retried", action="retry", guard="execution failed, retryable"),
    MsgTransition(fromState="retried", toState="delivered", action="deliver", guard="retry attempt"),
    MsgTransition(fromState="delivered", toState="failed", action="fail", guard="max retries exceeded"),
    MsgTransition(fromState="cleared", toState="completed", action="finalise", guard="ack received"),
    MsgTransition(fromState="sent", toState="burned", action="burn", guard="timeout expired"),
    MsgTransition(fromState="committed", toState="skipped", action="skip", guard="admin override"),
    MsgTransition(fromState="committed", toState="nilified", action="nilify", guard="governance action"),
]

# ---------------------------------------------------------------------------
#  Protocol lifecycle registry
# ---------------------------------------------------------------------------

ProtocolLifecycleFactory = Callable[[], tuple[list[MsgLifecycleState], list[MsgTransition]]]

_PROTOCOL_REGISTRY: dict[str, ProtocolLifecycleFactory] = {}


def register_protocol_lifecycle(name: str, factory: ProtocolLifecycleFactory) -> None:
    """Register a protocol-specific lifecycle state/transition set."""
    _PROTOCOL_REGISTRY[name.lower()] = factory


def get_protocol_lifecycle(name: str) -> tuple[list[MsgLifecycleState], list[MsgTransition]] | None:
    """Return registered lifecycle or ``None``."""
    fn = _PROTOCOL_REGISTRY.get(name.lower())
    return fn() if fn else None


def list_protocol_lifecycles() -> list[str]:
    """Return names of all registered protocol lifecycles."""
    return sorted(_PROTOCOL_REGISTRY)


def _layerzero_lifecycle() -> tuple[list[MsgLifecycleState], list[MsgTransition]]:
    states = list(_DEFAULT_STATES)
    transitions = list(_DEFAULT_TRANSITIONS)
    transitions.append(MsgTransition(
        fromState="verified", toState="nilified", action="nilify",
        guard="admin nilifies before commit",
    ))
    return states, transitions


def _ibc_lifecycle() -> tuple[list[MsgLifecycleState], list[MsgTransition]]:
    states = list(_DEFAULT_STATES)
    states.append(MsgLifecycleState(name="acknowledged", description="Ack written on source"))
    transitions = list(_DEFAULT_TRANSITIONS)
    transitions.extend([
        MsgTransition(fromState="cleared", toState="acknowledged", action="ack",
                   guard="relayer submits ack"),
        MsgTransition(fromState="acknowledged", toState="completed", action="finalise",
                   guard="ack processed"),
        MsgTransition(fromState="sent", toState="skipped", action="timeout",
                   guard="timeout height reached"),
    ])
    return states, transitions


register_protocol_lifecycle("layerzero", _layerzero_lifecycle)
register_protocol_lifecycle("ibc", _ibc_lifecycle)


# ---------------------------------------------------------------------------
#  Helpers
# ---------------------------------------------------------------------------

def _log(msg: str) -> None:
    log(PHASE, msg)


# ---------------------------------------------------------------------------
#  Packet field validation
# ---------------------------------------------------------------------------

_VALID_FIELD_TYPES = frozenset({
    "uint8", "uint16", "uint32", "uint64", "uint128", "uint256",
    "int8", "int16", "int32", "int64", "int128", "int256",
    "bytes", "bytes32", "address", "string", "bool",
})


def validate_packet_fields(fields: list[PacketField]) -> list[str]:
    """Validate packet field definitions. Return list of error strings."""
    errors: list[str] = []
    names_seen: set[str] = set()
    for f in fields:
        if not f.name.strip():
            errors.append("Packet field has empty name")
            continue
        if f.name in names_seen:
            errors.append(f"Duplicate packet field name: {f.name}")
        names_seen.add(f.name)
        if f.type and f.type.lower() not in _VALID_FIELD_TYPES:
            errors.append(
                f"Packet field '{f.name}' has unknown type '{f.type}'; "
                f"expected one of {sorted(_VALID_FIELD_TYPES)}"
            )
    return errors


# ---------------------------------------------------------------------------
#  State machine analysis
# ---------------------------------------------------------------------------

def _build_state_index(
    states: list[MsgLifecycleState],
) -> dict[str, MsgLifecycleState]:
    return {s.name: s for s in states}


def _build_transition_map(
    transitions: list[MsgTransition],
) -> dict[str, list[MsgTransition]]:
    """Map from-state → list of transitions."""
    m: dict[str, list[MsgTransition]] = {}
    for t in transitions:
        m.setdefault(t.fromState, []).append(t)
    return m


def _detect_duplicate_transitions(
    transitions: list[MsgTransition],
) -> list[str]:
    """Find transitions with identical (from, to, action) tuples."""
    seen: dict[tuple[str, str, str], int] = {}
    dupes: list[str] = []
    for t in transitions:
        key = (t.fromState, t.toState, t.action)
        count = seen.get(key, 0) + 1
        seen[key] = count
        if count == 2:
            dupes.append(f"Duplicate transition: {t.fromState} to {t.toState} via '{t.action}'")
    return dupes


# ---------------------------------------------------------------------------
#  Edge-case generators
# ---------------------------------------------------------------------------

_EdgeCaseGen = Callable[
    [MessageLifecycleInput, list[MsgLifecycleState], list[MsgTransition],
     dict[str, MsgLifecycleState], list[str]],
    list[EdgeCaseScenario],
]

_EDGE_CASE_GENERATORS: list[_EdgeCaseGen] = []


def _register_edge_gen(fn: _EdgeCaseGen) -> _EdgeCaseGen:
    _EDGE_CASE_GENERATORS.append(fn)
    return fn


def _has_state(name: str, idx: dict[str, MsgLifecycleState]) -> bool:
    return name in idx


# ---------------------------------------------------------------------------
#  Encoding / config evidence detection
#
#  The encoding (malformed / truncated / dual-encoding) and config-era
#  hypotheses only apply when the scanned target actually exposes a wire
#  encoding to decode or a configurable/versioned validation surface. Without
#  such evidence these generators would fire on every run — even an empty
#  channel — inflating heuristic risk to >=HIGH. Only the caller-supplied
#  input is inspected here; the default lifecycle library we inject ourselves
#  (states/transitions) is deliberately excluded so it cannot leak evidence.
# ---------------------------------------------------------------------------

_ENCODING_HINTS = (
    "encode", "decode", "borsh", "xdr", "rlp",
    "scale", "serial", "codec", "marshal", "payload hash", "payloadhash",
)

_CONFIG_HINTS = (
    "config", "library", "sendlib", "receivelib",
    "dvn", "setconfig", "governance", "upgrade",
)

# Short tokens that are also substrings of common English words — "abi" ⊂
# capabilities/abilities, "era" ⊂ operate/generate/iterate, "version" ⊂
# conversion. Matched as *whole words* only, so ordinary prose ("the operator
# will generate a report", "relayer capabilities are limited") does not
# re-defeat the #991 evidence gating documented above.
_ENCODING_WORD_HINTS = ("abi",)
_CONFIG_WORD_HINTS = ("era", "version")

_ENCODING_WORD_RE = re.compile(
    r"\b(?:" + "|".join(re.escape(h) for h in _ENCODING_WORD_HINTS) + r")\b"
)
_CONFIG_WORD_RE = re.compile(
    r"\b(?:" + "|".join(re.escape(h) for h in _CONFIG_WORD_HINTS) + r")\b"
)


def _has_encoding_hint(text: str) -> bool:
    """Encoding evidence in already-lowercased ``text``.

    Long, unambiguous hints match as substrings (so inflections like
    ``encoded``/``serialised`` are caught); the short ambiguous tokens match on
    word boundaries only.
    """
    return any(h in text for h in _ENCODING_HINTS) or bool(_ENCODING_WORD_RE.search(text))


def _has_config_hint(text: str) -> bool:
    """Config evidence in already-lowercased ``text`` (see ``_has_encoding_hint``)."""
    return any(h in text for h in _CONFIG_HINTS) or bool(_CONFIG_WORD_RE.search(text))


def _has_encoding_evidence(inp: MessageLifecycleInput) -> bool:
    """True when the input exposes a concrete wire encoding worth attacking."""
    # Declared packet fields imply a serialised wire format to decode.
    if inp.packetFields:
        return True
    # Documented payload-hash / encoding semantics.
    if inp.payloadHashSemantics.strip():
        return True
    blob = f"{inp.notes} {inp.channel.notes}".lower()
    return _has_encoding_hint(blob)


def _config_surface_labels(surfaces: object) -> list[str]:
    """Normalise a scanned config-surface signal into display labels.

    Accepts the ``ConfigSurfaceHit``-shaped objects the cross-chain code scan
    produces, plain names, a single bare name, or ``None``. Anything unusable
    is dropped rather than raised on, so a malformed caller degrades instead
    of killing the phase. A hit with neither name nor setter is still evidence
    that a config setter exists, so it is kept as ``(unnamed)`` rather than
    silently lost. (#2525)
    """
    if surfaces is None or isinstance(surfaces, bytes):
        return []
    # A lone name is one surface, not a sequence of characters.
    if isinstance(surfaces, str):
        return [surfaces.strip()] if surfaces.strip() else []
    try:
        items = list(surfaces)  # type: ignore[call-overload]
    except TypeError:
        return []
    labels: list[str] = []
    for s in items:
        if isinstance(s, str):
            label = s.strip()
        else:
            name = getattr(s, "name", "") or getattr(s, "setter", "") or ""
            label = str(name).strip()
        labels.append(label or "(unnamed)")
    return labels


def _has_config_evidence(
    inp: MessageLifecycleInput,
    config_surfaces: list[str] | None = None,
) -> bool:
    """True when the input shows a versioned / configurable validation surface.

    ``config_surfaces`` carries the setters the cross-chain code scan actually
    found. It is a separate argument because ``MessageLifecycleInput`` has no
    field for them and none of the shipped entry points populate the free-text
    fields the hints below read — so before #2525 the config-era hypothesis
    could only fire from a hand-written input, never from a real run. The
    signal is passed structurally rather than smuggled through ``notes``,
    which would also leak into the encoding hints and fire those generators on
    a setter name like ``setEncodingLib``.
    """
    if config_surfaces:
        return True
    if inp.channel.version.strip():
        return True
    blob = f"{inp.notes} {inp.channel.notes}".lower()
    if _has_config_hint(blob):
        return True
    # Config-era transitions / states explicitly declared by the caller.
    for t in inp.transitions:
        if _has_config_hint(f"{t.action} {t.guard}".lower()):
            return True
    for s in inp.states:
        if _has_config_hint(f"{s.name} {s.description}".lower()):
            return True
    return False


@_register_edge_gen
def _gen_verify_twice(
    inp: MessageLifecycleInput,
    states: list[MsgLifecycleState],
    transitions: list[MsgTransition],
    idx: dict[str, MsgLifecycleState],
    config_surfaces: list[str],
) -> list[EdgeCaseScenario]:
    if not _has_state("verified", idx):
        return []
    return [EdgeCaseScenario(
        id="", title="Verify twice",
        preconditions=["Message already in 'verified' state"],
        transitionSequence=["sent to verified", "verified to verified (replay)"],
        safetyInvariant="Verification must be idempotent or rejected on second call",
        failureMode="Double-verification may reset commit-ready flag or corrupt state",
        severityHypothesis="High",
        replayClass="auth-replay",
        recommendedHarness="Submit verify proof twice for same message; assert state unchanged after second call",
    )]


@_register_edge_gen
def _gen_commit_twice(
    inp: MessageLifecycleInput,
    states: list[MsgLifecycleState],
    transitions: list[MsgTransition],
    idx: dict[str, MsgLifecycleState],
    config_surfaces: list[str],
) -> list[EdgeCaseScenario]:
    if not _has_state("committed", idx):
        return []
    return [EdgeCaseScenario(
        id="", title="Commit twice",
        preconditions=["Message already in 'committed' state"],
        transitionSequence=["verified to committed", "committed to committed (replay)"],
        safetyInvariant="Commit must be idempotent or rejected on second call",
        failureMode="Double-commit may overwrite stored payload or re-lock funds",
        severityHypothesis="Critical",
        replayClass="message-replay",
        recommendedHarness="Call commit twice for same nonce; assert second call reverts or is no-op",
    )]


@_register_edge_gen
def _gen_clear_twice(
    inp: MessageLifecycleInput,
    states: list[MsgLifecycleState],
    transitions: list[MsgTransition],
    idx: dict[str, MsgLifecycleState],
    config_surfaces: list[str],
) -> list[EdgeCaseScenario]:
    if not _has_state("cleared", idx):
        return []
    return [EdgeCaseScenario(
        id="", title="Clear twice",
        preconditions=["Message already in 'cleared' state"],
        transitionSequence=["delivered to cleared", "cleared to cleared (replay)"],
        safetyInvariant="Clear must consume nonce exactly once",
        failureMode="Double-clear may release escrow or mint tokens twice",
        severityHypothesis="Critical",
        replayClass="delivery-replay",
        recommendedHarness="Execute clear twice for same message; assert second call reverts",
    )]


@_register_edge_gen
def _gen_replay_same_nonce(
    inp: MessageLifecycleInput,
    states: list[MsgLifecycleState],
    transitions: list[MsgTransition],
    idx: dict[str, MsgLifecycleState],
    config_surfaces: list[str],
) -> list[EdgeCaseScenario]:
    if not inp.nonceSemantics:
        return []
    return [EdgeCaseScenario(
        id="", title="Replay under same nonce",
        preconditions=["Nonce N already consumed for this channel"],
        transitionSequence=["send(nonce=N)", "verify(nonce=N)", "commit(nonce=N): should fail"],
        safetyInvariant="Each nonce must be accepted at most once per channel",
        failureMode="Nonce reuse allows full message replay",
        severityHypothesis="Critical",
        replayClass="message-replay",
        recommendedHarness="Deliver message with nonce N; attempt re-delivery with same nonce; assert rejection",
    )]


@_register_edge_gen
def _gen_replay_same_guid(
    inp: MessageLifecycleInput,
    states: list[MsgLifecycleState],
    transitions: list[MsgTransition],
    idx: dict[str, MsgLifecycleState],
    config_surfaces: list[str],
) -> list[EdgeCaseScenario]:
    if not inp.guidSemantics:
        return []
    return [EdgeCaseScenario(
        id="", title="Replay under same GUID",
        preconditions=["GUID G already recorded as delivered"],
        transitionSequence=["send(guid=G)", "deliver(guid=G): should fail"],
        safetyInvariant="Each GUID must be delivered at most once",
        failureMode="GUID reuse allows message replay if nonce check is separate",
        severityHypothesis="High",
        replayClass="message-replay",
        recommendedHarness="Deliver message with GUID G; re-submit with same GUID; assert rejection",
    )]


@_register_edge_gen
def _gen_same_payload_different_guid(
    inp: MessageLifecycleInput,
    states: list[MsgLifecycleState],
    transitions: list[MsgTransition],
    idx: dict[str, MsgLifecycleState],
    config_surfaces: list[str],
) -> list[EdgeCaseScenario]:
    if not inp.guidSemantics:
        return []
    return [EdgeCaseScenario(
        id="", title="Same payload under different GUID",
        preconditions=["Payload P delivered under GUID G1"],
        transitionSequence=["send(guid=G2, payload=P)", "deliver(guid=G2): may succeed"],
        safetyInvariant="Duplicate payload should be handled by application-level idempotency",
        failureMode="Semantically duplicate execution if receiver lacks payload dedup",
        severityHypothesis="Medium",
        replayClass="delivery-replay",
        recommendedHarness="Send identical payload with two different GUIDs; verify receiver handles dedup",
    )]


@_register_edge_gen
def _gen_out_of_order_nonce(
    inp: MessageLifecycleInput,
    states: list[MsgLifecycleState],
    transitions: list[MsgTransition],
    idx: dict[str, MsgLifecycleState],
    config_surfaces: list[str],
) -> list[EdgeCaseScenario]:
    if not inp.nonceSemantics:
        return []
    return [EdgeCaseScenario(
        id="", title="Out-of-order nonce progression",
        preconditions=["Nonce N is expected next"],
        transitionSequence=["send(nonce=N+1)", "verify(nonce=N+1): nonce gap"],
        safetyInvariant="Protocol must either enforce strict ordering or handle gaps safely",
        failureMode="Skipped nonce may block channel or allow selective message censorship",
        severityHypothesis="High",
        replayClass="message-replay",
        recommendedHarness="Skip nonce N, submit N+1; verify protocol either queues, rejects, or handles gap",
    )]


@_register_edge_gen
def _gen_config_change_mid_flight(
    inp: MessageLifecycleInput,
    states: list[MsgLifecycleState],
    transitions: list[MsgTransition],
    idx: dict[str, MsgLifecycleState],
    config_surfaces: list[str],
) -> list[EdgeCaseScenario]:
    if not _has_config_evidence(inp, config_surfaces):
        return []
    preconditions = [
        "Message M sent under config-era E1",
        "Config updated to era E2 before delivery",
    ]
    if config_surfaces:
        # Name the setters the scan found so the auditor knows which surface
        # creates the era boundary, instead of a generic hypothesis. (#2525)
        shown = ", ".join(config_surfaces[:5])
        extra = len(config_surfaces) - 5
        if extra > 0:
            shown += f" (+{extra} more)"
        preconditions.append(f"Config surfaces in scope: {shown}")
    return [EdgeCaseScenario(
        id="", title="Config change mid-flight",
        preconditions=preconditions,
        transitionSequence=["send(config=E1)", "config_update(E2)", "deliver(config=E2, msg_from_E1)"],
        safetyInvariant="Messages must be validated against the config era they were created under",
        failureMode="Config-era mismatch may validate stale proofs or reject valid messages",
        severityHypothesis="High",
        replayClass="config-era-replay",
        recommendedHarness="Send message, change config, attempt delivery; verify correct era matching",
    )]


@_register_edge_gen
def _gen_malformed_encoding(
    inp: MessageLifecycleInput,
    states: list[MsgLifecycleState],
    transitions: list[MsgTransition],
    idx: dict[str, MsgLifecycleState],
    config_surfaces: list[str],
) -> list[EdgeCaseScenario]:
    if not _has_encoding_evidence(inp):
        return []
    return [EdgeCaseScenario(
        id="", title="Malformed or ambiguous encoding",
        preconditions=["Packet uses ABI/Borsh/XDR encoding"],
        transitionSequence=["send(malformed_payload)", "verify: may pass", "deliver: decode fails or truncates"],
        safetyInvariant="Decoder must reject all non-canonical encodings before state changes",
        failureMode="Partial decode may execute with truncated or misinterpreted arguments",
        severityHypothesis="High",
        replayClass="message-replay",
        recommendedHarness="Submit packets with trailing bytes, short length, wrong type tags; assert strict rejection",
    )]


@_register_edge_gen
def _gen_truncated_payload(
    inp: MessageLifecycleInput,
    states: list[MsgLifecycleState],
    transitions: list[MsgTransition],
    idx: dict[str, MsgLifecycleState],
    config_surfaces: list[str],
) -> list[EdgeCaseScenario]:
    if not _has_encoding_evidence(inp):
        return []
    return [EdgeCaseScenario(
        id="", title="Truncated payload acceptance",
        preconditions=["Payload shorter than declared length"],
        transitionSequence=["send(truncated_payload)", "verify: may pass", "deliver: silent truncation"],
        safetyInvariant="Payload length must be validated before decode",
        failureMode="Truncated payload may zero-fill missing fields or skip validation",
        severityHypothesis="High",
        replayClass="message-replay",
        recommendedHarness="Submit payload with length < declared; assert revert at verify or deliver stage",
    )]


@_register_edge_gen
def _gen_dual_valid_encoding(
    inp: MessageLifecycleInput,
    states: list[MsgLifecycleState],
    transitions: list[MsgTransition],
    idx: dict[str, MsgLifecycleState],
    config_surfaces: list[str],
) -> list[EdgeCaseScenario]:
    if not _has_encoding_evidence(inp):
        return []
    return [EdgeCaseScenario(
        id="", title="Dual-valid encodings for same logical message",
        preconditions=["Encoding format permits multiple valid serialisations of same data"],
        transitionSequence=["send(encoding_A)", "payload_hash(encoding_A) != payload_hash(encoding_B)",
                            "send(encoding_B): treated as distinct message"],
        safetyInvariant="Payload identity must be canonical; hash must be over normalised form",
        failureMode="Non-canonical encoding allows bypass of dedup / replay checks",
        severityHypothesis="Medium",
        replayClass="message-replay",
        recommendedHarness="Encode same logical message two ways; verify they hash identically or both get deduped",
    )]


@_register_edge_gen
def _gen_callback_replay(
    inp: MessageLifecycleInput,
    states: list[MsgLifecycleState],
    transitions: list[MsgTransition],
    idx: dict[str, MsgLifecycleState],
    config_surfaces: list[str],
) -> list[EdgeCaseScenario]:
    if not _has_state("retried", idx):
        return []
    return [EdgeCaseScenario(
        id="", title="Callback replay via retry path",
        preconditions=["Message delivered, callback failed, retry enabled"],
        transitionSequence=["delivered to retried",
                            "retried to delivered (callback re-executes)"],
        safetyInvariant="Callback must be idempotent or guarded against re-execution",
        failureMode="Retry path re-executes callback that already had side effects",
        severityHypothesis="Critical",
        replayClass="callback-replay",
        recommendedHarness="Fail callback intentionally, trigger retry; assert no duplicate side effects",
    )]


# ---------------------------------------------------------------------------
#  Default replay classes
# ---------------------------------------------------------------------------

_DEFAULT_REPLAY_CLASSES: list[ReplayClass] = [
    ReplayClass(
        name="auth-replay", description="Re-use of authentication proof or signature",
        category="auth-replay",
        mitigations=["Bind proof to specific nonce", "Verify signer freshness"],
    ),
    ReplayClass(
        name="message-replay", description="Re-submission of an already-processed message",
        category="message-replay",
        mitigations=["Nonce tracking", "GUID dedup mapping", "Payload hash registry"],
    ),
    ReplayClass(
        name="delivery-replay", description="Re-execution of delivery/clear after completion",
        category="delivery-replay",
        mitigations=["State flag check before execution", "Terminal state enforcement"],
    ),
    ReplayClass(
        name="callback-replay", description="Re-invocation of receiver callback",
        category="callback-replay",
        mitigations=["Idempotent callback design", "Retry guard flag"],
    ),
    ReplayClass(
        name="config-era-replay",
        description="Message from old config era replayed under new config",
        category="config-era-replay",
        mitigations=["Bind message to config version", "Reject stale-era messages"],
    ),
]


# ---------------------------------------------------------------------------
#  Risk scoring
# ---------------------------------------------------------------------------

def _compute_risk_summary(edge_cases: list[EdgeCaseScenario]) -> str:
    if not edge_cases:
        return "No edge cases detected: low messaging risk (heuristic)."
    counts: dict[str, int] = {}
    for e in edge_cases:
        sev = e.severityHypothesis or "Unknown"
        counts[sev] = counts.get(sev, 0) + 1
    # Headline level reflects the actual maximum severity present, not a floor:
    # a list of only Low/Info/Unknown hypotheses must not be inflated to MEDIUM.
    top_sev = max(counts, key=severity_rank)
    level = top_sev.upper()
    parts = [f"{v} {k}" for k, v in sorted(counts.items(), key=lambda kv: -severity_rank(kv[0]))]
    return (
        f"Heuristic risk: {level}. "
        f"{len(edge_cases)} edge case(s): {', '.join(parts)}. "
        "Severities are hypotheses, not confirmed findings."
    )


# ---------------------------------------------------------------------------
#  Fuzz seed / scenario skeleton helpers
# ---------------------------------------------------------------------------

def generate_fuzz_seeds(report: MessageLifecycleReport) -> list[dict]:
    """Generate fuzz seed skeletons from edge-case scenarios."""
    seeds: list[dict] = []
    for ec in report.edgeCases:
        seeds.append({
            "scenarioId": ec.id,
            "title": ec.title,
            "transitionSequence": ec.transitionSequence,
            "replayClass": ec.replayClass,
            "fuzzTarget": ec.recommendedHarness,
        })
    return seeds


def generate_scenario_skeletons(report: MessageLifecycleReport) -> list[dict]:
    """Generate test scenario skeletons suitable for test framework scaffolding."""
    skeletons: list[dict] = []
    for ec in report.edgeCases:
        skeletons.append({
            "testName": f"test_{ec.id.lower().replace('-', '_')}",
            "description": ec.title,
            "setup": ec.preconditions,
            "steps": ec.transitionSequence,
            "assertion": ec.safetyInvariant,
            "expectedFailure": ec.failureMode,
        })
    return skeletons


# ---------------------------------------------------------------------------
#  Markdown rendering
# ---------------------------------------------------------------------------

def _render_markdown(report: MessageLifecycleReport) -> str:
    lines: list[str] = []
    ch = report.channel

    lines.append("# Message Lifecycle Analysis Report")
    lines.append("")

    # Channel identity
    lines.append("## Channel Identity")
    lines.append("")
    if (
        ch.channelId
        or ch.protocol
        or ch.version
        or ch.sourceChain
        or ch.destChain
        or ch.identityFields
    ):
        lines.append(f"- **Channel ID:** {ch.channelId or 'none'}")
        lines.append(f"- **Protocol:** {ch.protocol or 'none'}")
        lines.append(f"- **Version:** {ch.version or 'none'}")
        lines.append(f"- **Source chain:** {ch.sourceChain or 'none'}")
        lines.append(f"- **Dest chain:** {ch.destChain or 'none'}")
        if ch.identityFields:
            lines.append(f"- **Identity fields:** {', '.join(ch.identityFields)}")
    else:
        lines.append("No channel descriptor provided.")
    lines.append("")

    # Lifecycle diagram summary
    lines.append("## Lifecycle Diagram Summary")
    lines.append("")
    lines.append("| From | Action | To | Guard |")
    lines.append("|------|--------|----|-------|")
    for t in report.transitions:
        lines.append(f"| {t.fromState} | {t.action} | {t.toState} | {t.guard or 'none'} |")
    lines.append("")

    # States
    lines.append("## States")
    lines.append("")
    for s in report.states:
        terminal = " (terminal)" if s.terminal else ""
        lines.append(f"- **{s.name}**{terminal}: {s.description}")
    lines.append("")

    # Validation errors
    if report.validationErrors:
        lines.append("## Validation Errors")
        lines.append("")
        for e in report.validationErrors:
            lines.append(f"- {e}")
        lines.append("")

    # Unreachable lifecycle states (reachability closure, #2017)
    if report.unreachableStates:
        lines.append("## Unreachable Lifecycle States")
        lines.append("")
        lines.append(
            "States a message can never enter from the entry state, a modelling / "
            "wiring bug:")
        lines.append("")
        for us in report.unreachableStates:
            lines.append(f"- `{us}`")
        lines.append("")

    # Edge-case matrix
    lines.append("## Edge-Case Matrix")
    lines.append("")
    if not report.edgeCases:
        lines.append("No edge cases detected.")
    else:
        lines.append("| ID | Title | Severity | Replay Class |")
        lines.append("|----|-------|----------|-------------|")
        for ec in report.edgeCases:
            lines.append(
                f"| {ec.id} | {ec.title} | {ec.severityHypothesis} | {ec.replayClass} |"
            )
    lines.append("")

    # Highest-priority scenarios
    priority = [ec for ec in report.edgeCases if ec.severityHypothesis in ("Critical", "High")]
    if priority:
        lines.append("## Highest-Priority Replay / Order Scenarios")
        lines.append("")
        for ec in priority:
            lines.append(f"### {ec.id}: {ec.title}")
            lines.append("")
            lines.append(f"**Severity hypothesis:** {ec.severityHypothesis}")
            lines.append("")
            lines.append(f"**Replay class:** {ec.replayClass}")
            lines.append("")
            lines.append("**Preconditions:**")
            lines.append("")
            for pre in ec.preconditions:
                lines.append(f"- {pre}")
            lines.append("")
            lines.append("**Transition sequence:**")
            lines.append("")
            for step in ec.transitionSequence:
                lines.append(f"1. {step}")
            lines.append("")
            lines.append(f"**Safety invariant:** {ec.safetyInvariant}")
            lines.append("")
            lines.append(f"**Failure mode:** {ec.failureMode}")
            lines.append("")
        lines.append("")

    # Recommended harness templates
    lines.append("## Recommended Harness Templates")
    lines.append("")
    for ec in report.edgeCases:
        if ec.recommendedHarness:
            lines.append(f"- **{ec.id}**: {ec.recommendedHarness}")
    lines.append("")

    # Risk summary
    lines.append("## Risk Summary")
    lines.append("")
    lines.append(report.riskSummary)
    lines.append("")

    return "\n".join(lines)


# ---------------------------------------------------------------------------
#  Main entry point
# ---------------------------------------------------------------------------

def _channel_is_empty(channel: ChannelDescriptor) -> bool:
    return not any(
        bool(getattr(channel, f.name, None)) for f in dataclass_fields(channel)
    )


def _has_any_evidence(
    inp: MessageLifecycleInput, config_surfaces: list[str],
) -> bool:
    """Whether anything at all asserts this target has a message protocol.

    See the gate in :func:`analyze_message_lifecycle`. (#3471)
    """
    return bool(
        inp.packetFields
        or inp.states
        or inp.transitions
        or inp.replayClasses
        or (inp.nonceSemantics or "").strip()
        or (inp.guidSemantics or "").strip()
        or (inp.payloadHashSemantics or "").strip()
        or (inp.notes or "").strip()
        or config_surfaces
        or not _channel_is_empty(inp.channel)
    )


def analyze_message_lifecycle(
    inp: MessageLifecycleInput,
    *,
    config_surfaces: object = None,
    output_dir: Path | None = None,
) -> MessageLifecycleReport:
    """Analyse a cross-chain message lifecycle and identify edge cases.

    Parameters
    ----------
    inp:
        Protocol metadata with optional code-level evidence.
    config_surfaces:
        Config surfaces the cross-chain code scan found — ``ConfigSurfaceHit``
        objects or bare names. The evidence for the config-era hypothesis,
        which ``MessageLifecycleInput`` has no field to carry. Callers that
        ran the scan should pass ``scan_report.configSurfaces``; omitting it
        keeps the config-era scenario gated off. (#2525)
    output_dir:
        Directory for raw artefacts.

    Returns
    -------
    MessageLifecycleReport
    """
    _log("starting message lifecycle analysis")

    surfaces = _config_surface_labels(config_surfaces)
    if surfaces:
        _log(f"config surfaces supplied: {len(surfaces)}")

    # Resolve states and transitions: user-provided > protocol registry > defaults
    states = list(inp.states) if inp.states else []
    transitions = list(inp.transitions) if inp.transitions else []

    # No message protocol here at all. #3313 marked template-derived edge cases
    # and warned in the log, but the artefact still carried 12 states, 7 edge
    # cases and "Heuristic risk: CRITICAL" for a single-chain target with no
    # bridge and no messaging -- while its own sibling tools said so plainly
    # ("no cross-chain message patterns found", "target spans 0 instance(s)").
    #
    # `packetFields` is the tell the issue names: a message lifecycle with no
    # packet fields describes no packet. But the gate is deliberately "the
    # caller asserted NOTHING" rather than "no packet fields": a caller that
    # sets `payloadHashSemantics`, or names a channel version, or hands over
    # scanned config surfaces, HAS told us there is a message protocol here,
    # and the scenarios that follow are about the target. (#3471)
    if not _has_any_evidence(inp, surfaces):
        reason = (
            "the target has no cross-chain message surface: no packet fields, "
            "no lifecycle states, no channel, no message semantics and no "
            "scanned config surface. A lifecycle synthesised from the default "
            "template would describe the template, not this contract"
        )
        _log(f"not applicable: {reason}")
        return MessageLifecycleReport(
            channel=inp.channel,
            status="not-applicable",
            skippedReason=reason,
            riskSummary="",
            notes=inp.notes,
        )

    # Where the lifecycle came from decides what the edge cases are evidence
    # ABOUT. Falling back to the default states silently made every edge case a
    # statement about the tool's own template rather than about this contract:
    # 11 verify/commit/clear scenarios were reported for a bridge that has no
    # such states. (#3313)
    lifecycle_source = "target" if (states and transitions) else ""
    if not states or not transitions:
        protocol = (inp.channel.protocol or "").strip().lower()
        registered = get_protocol_lifecycle(protocol) if protocol else None
        if registered is not None:
            _log(f"using registered lifecycle for protocol '{protocol}'")
            lifecycle_source = "registered-protocol"
            if not states:
                states = list(registered[0])
            if not transitions:
                transitions = list(registered[1])
        else:
            lifecycle_source = "default-template"
            if not states:
                states = list(_DEFAULT_STATES)
            if not transitions:
                transitions = list(_DEFAULT_TRANSITIONS)

    state_idx = _build_state_index(states)

    # Replay classes: user-provided or defaults
    replay_classes = list(inp.replayClasses) if inp.replayClasses else list(_DEFAULT_REPLAY_CLASSES)

    # Validate packet fields
    validation_errors: list[str] = []
    if inp.packetFields:
        validation_errors.extend(validate_packet_fields(inp.packetFields))

    # Detect duplicate transitions
    validation_errors.extend(_detect_duplicate_transitions(transitions))

    _log(f"states: {len(states)}, transitions: {len(transitions)}")

    # Generate edge cases
    edge_cases: list[EdgeCaseScenario] = []
    idx = 1
    for gen in _EDGE_CASE_GENERATORS:
        hits = gen(inp, states, transitions, state_idx, surfaces)
        for ec in hits:
            ec.id = f"MLA-{idx:03d}"
            ec.derivedFrom = (
                "target" if lifecycle_source == "target" else "template")
            edge_cases.append(ec)
            idx += 1

    if lifecycle_source != "target" and edge_cases:
        _log(
            f"WARNING: no lifecycle states were extracted from the target, so "
            f"all {len(edge_cases)} edge case(s) describe the "
            f"{lifecycle_source} lifecycle, not this contract"
        )
    _log(f"identified {len(edge_cases)} edge case(s)")

    risk_summary = _compute_risk_summary(edge_cases)

    # Reachability over the lifecycle graph (#2017): a state a message can never
    # enter (from the entry state) is a modelling / wiring bug. Reuses the graph.dl
    # reachability closure (#2016). The first state is the entry by convention.
    from audit_core.phases.p2_threat_modeling.statemachine_datalog import (
        analyze_states,
    )
    entry_state = states[0].name if states else ""
    lifecycle_edges = [(t.fromState, t.toState) for t in transitions]
    unreachable_states = analyze_states(
        [s.name for s in states], lifecycle_edges, entry_state).unreachable
    if unreachable_states:
        _log(f"unreachable lifecycle states: {unreachable_states}")

    report = MessageLifecycleReport(
        channel=inp.channel,
        packetFields=list(inp.packetFields),
        states=states,
        transitions=transitions,
        replayClasses=replay_classes,
        edgeCases=edge_cases,
        validationErrors=validation_errors,
        unreachableStates=list(unreachable_states),
        riskSummary=risk_summary,
        notes=inp.notes,
    )

    # Write raw artefacts
    md = _render_markdown(report)
    save_raw(output_dir, "message-lifecycle", md)

    _log("done")
    return report
