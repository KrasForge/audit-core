"""Phase 5 — the cross-chain bridge interface as an assume-guarantee pair (#3366).

``cross_instance_invariants``, ``two_instance_harness`` (#3321) and
``oapp_integration_misuse_analysis`` all check two instances *against each
other*: replay, ordering, double-apply. None of them states the bridge
**interface** as a contract, and that is where the expensive cross-chain bug
lives. The L1 handler guarantees the state it emits (a message's fields, their
nonce, their bounds); the L2 relayer assumes that state when it executes. When
the destination relies on a property the emitter never established, no replay or
ordering harness names the gap, because the gap is not about ordering.

The shell is thin for the same reason the interface-contract shell is: every
input already exists. ``message-lifecycle.json`` carries the packet fields with
their validation rules and the lifecycle guards, ``cross-chain-code-scan.json``
carries the receive-path checks, ``oapp-integration-misuse.json`` carries the
protocol's own assumptions. :mod:`audit_core.logic.assume_guarantee` pairs them.

Two dispositions, and the difference is the whole honesty of the tool. When the
emitting handler is in the audited tree, an uncovered field is a **finding**:
this codebase fails to validate something this codebase then trusts. When it is
not, the source guarantee is a claim about a counterparty chain the audit never
saw, so the same gap is a **residual trust assumption** that must reach the
report rather than a finding nobody can act on.
"""

from __future__ import annotations

import json
from pathlib import Path

from audit_core.artifact_io import write_text
from audit_core.logic.assume_guarantee import (
    BridgeAGPair,
    ResidualTrustAssumption,
    bridge_disposition,
    bridge_pairs,
    source_side_audited,
)
from audit_core.models import BridgeInterfaceContracts
from audit_core.runner import log

PHASE = "5-bridge-contracts"

_NOT_APPLICABLE = (
    "no cross-chain packet fields on record, so there is no bridge interface to "
    "pair. Run message-lifecycle first if the target does send messages")


def _log(msg: str) -> None:
    log(PHASE, msg)


def _dicts(payload: dict | None, key: str) -> list[dict]:
    value = (payload or {}).get(key)
    return [v for v in value if isinstance(v, dict)] if isinstance(value, list) else []


def _witness(pair: BridgeAGPair) -> str:
    """The replay/ordering scenario that would exhibit one gap.

    Written as a concrete adversary sequence rather than a restatement of the
    gap: the two-instance harness's whole value is that it can drive
    delay / reorder / drop / duplicate / replay, so a gap handed to it has to
    say which of those to drive.
    """
    return (
        f"{pair.id}: the destination executes on `{pair.field}` without "
        f"re-checking it and the emitter never validates it. Drive the relayer "
        f"to duplicate then re-deliver a message whose `{pair.field}` differs "
        f"from the one the source signed, and assert the destination rejects it")


def _finding(pair: BridgeAGPair) -> dict:
    return {
        "id": f"AGXC-{pair.id}",
        "title": (
            f"destination trusts `{pair.field}`, which the emitting handler "
            f"never validates"),
        "severity": "high",
        "component": f"bridge::{pair.field}",
        "contractId": pair.id,
        "description": (
            f"{pair.destinationAssume} The emitting handler declares no "
            f"validation rule for it, so the destination relies on a property "
            f"the source never established. {pair.evidence}"),
        "recommendation": (
            f"Validate `{pair.field}` on the emitting side, or re-check it on "
            f"the destination before it is used."),
        "source": "bridge_interface_contracts",
        "witnessScenario": _witness(pair),
    }


def _residual(pair: BridgeAGPair, index: int) -> ResidualTrustAssumption:
    return ResidualTrustAssumption(
        id=f"RTA-XC-{index:03d}",
        component=f"bridge::{pair.field}",
        assume=pair.destinationAssume,
        guarantee=(
            f"the emitting handler on the counterparty chain validates "
            f"`{pair.field}` before it signs the message"),
        reason=(
            "the emitting handler is not in the audited tree, so its validation "
            "could not be confirmed. The destination's reliance is reported as "
            "a residual cross-chain trust assumption"),
        source="bridge_interface_contracts",
        site=pair.field,
        calleeKind="external",
    )


def build_pairs(
    *,
    message_lifecycle: dict | None = None,
    cross_chain_code_scan: dict | None = None,
) -> tuple[tuple[BridgeAGPair, ...], bool]:
    """``(pairs, source_side_audited)``. Pure over its inputs."""
    patterns = _dicts(cross_chain_code_scan, "messagePatterns")
    pairs = bridge_pairs(
        _dicts(message_lifecycle, "packetFields"),
        transitions=_dicts(message_lifecycle, "transitions"),
        replay_classes=_dicts(message_lifecycle, "replayClasses"),
        message_patterns=patterns,
        nonce_semantics=str((message_lifecycle or {}).get("nonceSemantics") or ""),
        guid_semantics=str((message_lifecycle or {}).get("guidSemantics") or ""),
    )
    audited = source_side_audited(patterns)
    return bridge_disposition(pairs, source_audited=audited), audited


def run_bridge_contracts(
    *,
    message_lifecycle: dict | None = None,
    cross_chain_code_scan: dict | None = None,
    oapp_integration: dict | None = None,
    output_dir: Path | None = None,
) -> BridgeInterfaceContracts:
    """Pair the bridge interface, report the mismatches, surface the residuals.

    ``oapp_integration`` contributes the protocol's own stated assumptions about
    its counterparty. They are carried as residual trust assumptions rather than
    paired against a field: they are assumptions about *behaviour*, not about a
    packet field the emitter could validate, so there is no source guarantee to
    match them to and inventing one would fabricate coverage.
    """
    pairs, audited = build_pairs(
        message_lifecycle=message_lifecycle,
        cross_chain_code_scan=cross_chain_code_scan)

    protocol_assumptions = _dicts(oapp_integration, "assumptions")
    if not pairs and not protocol_assumptions:
        _log(_NOT_APPLICABLE)
        result = BridgeInterfaceContracts(
            status="not-applicable", skippedReason=_NOT_APPLICABLE,
            notes=_NOT_APPLICABLE)
        _write(result, output_dir)
        return result

    gaps = [p for p in pairs if not p.covered]
    findings = [_finding(p) for p in gaps if p.disposition == "finding"]
    residuals = [
        _residual(p, i + 1)
        for i, p in enumerate(p for p in gaps if p.disposition == "residual")
    ]
    counter = len(residuals)
    for entry in protocol_assumptions:
        statement = str(entry.get("assumption") or "").strip()
        if not statement:
            continue
        counter += 1
        residuals.append(ResidualTrustAssumption(
            id=f"RTA-XC-{counter:03d}",
            component=f"oapp::{entry.get('surface') or 'integration'}",
            assume=statement,
            guarantee=str(entry.get("invariant") or
                          "the counterparty behaves as the assumption states"),
            reason=(
                "an assumption about counterparty behaviour, which no packet "
                "field validation can establish. It is reported rather than "
                "paired"),
            source="oapp_integration_misuse",
            site=str(entry.get("id") or ""),
            calleeKind="external",
        ))

    witnesses = [_witness(p) for p in gaps]
    channel = (message_lifecycle or {}).get("channel")
    notes = (
        f"{len(pairs)} bridge A-G pair(s): {len(pairs) - len(gaps)} covered, "
        f"{len(gaps)} destination assumption(s) with no matching source "
        f"guarantee. {len(findings)} reported as findings and "
        f"{len(residuals)} as residual cross-chain trust assumptions"
        + ("" if audited else
           "; the emitting handler is not in the audited tree, so every source "
           "guarantee is claimed rather than confirmed"))
    _log(notes)

    result = BridgeInterfaceContracts(
        status="run",
        channel=channel if isinstance(channel, dict) else {},
        pairs=[p.to_dict() for p in pairs],
        findings=findings,
        residualTrustAssumptions=[r.to_dict() for r in residuals],
        witnessScenarios=witnesses,
        sourceSideAudited=audited,
        covered=len(pairs) - len(gaps),
        gaps=len(gaps),
        notes=notes,
    )
    _write(result, output_dir)
    return result


def _write(result: BridgeInterfaceContracts, output_dir: Path | None) -> None:
    if output_dir is None:
        return
    output_dir.mkdir(parents=True, exist_ok=True)
    write_text(output_dir / "bridge-interface-contracts.json", json.dumps(result.to_dict(), indent=2) + "\n")
