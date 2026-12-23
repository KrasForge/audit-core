"""Phase 5 — interface contracts and assumption discharge (#3364).

The imperative shell over :mod:`audit_core.logic.assume_guarantee`. It reads the
four assumption producers that already exist, hands them to the pure builders,
resolves each callee against the audited tree, discharges what a checker can
decide, and writes ``interface-contracts.json``.

Why the shell is thin on purpose: every ``assume`` in the artifact is a string
some earlier producer wrote. This module adds the callee, the guarantee, and the
verdict. It re-detects nothing, so a contract can always be traced back to the
producer named in its ``source`` field rather than to a second, differently-tuned
copy of the same detection.

The one thing an auditor can add is
``p5_dynamic_analysis/interface-contract-overrides.json``: a declared callee
guarantee (an oracle's price band, a token known to be well-behaved). audit-core
makes no generative-model calls, so the agent driving the audit is where a number
like that comes from. A declared guarantee is a trust assumption like every other one and
is labelled ``origin: declared``; it never sets ``verified``.
"""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from pathlib import Path

from audit_core.artifact_io import write_text
from audit_core.logic.assume_guarantee import (
    DISCHARGED,
    EXTERNAL,
    INTERNAL,
    RESIDUAL,
    UNKNOWN_CALLEE,
    VIOLATED,
    InterfaceContract,
    callee_guarantees,
    contract_body,
    contracts_from_assumption_ledger,
    contracts_from_boundary_assumptions,
    contracts_from_return_value_assumptions,
    contracts_from_token_compatibility,
    declared_types,
    discharge_contracts,
    function_body,
    residuals_from,
)
from audit_core.models import InterfaceContracts
from audit_core.runner import log

PHASE = "5-interface-contracts"

#: The auditor-authored declared-guarantee file. Both entrypoints spell the name
#: literally rather than importing this, because the CLI/MCP parity guard greps
#: each declared artifact filename out of the entrypoint's own source and a
#: constant hides it. Kept here as the single documented spelling.
OVERRIDES_FILE = "interface-contract-overrides.json"

_NO_ASSUMPTIONS = (
    "no assumption reached this tool. Run return-value-assumptions, "
    "assumption-liveness, boundary-analysis or token-compatibility first; an "
    "empty contract set is not a clean bill of health")


def _log(msg: str) -> None:
    log(PHASE, msg)


def _rows(payload: dict | None, *keys: str) -> list[dict]:
    """The first non-empty list of dicts under any of *keys*."""
    for key in keys:
        value = (payload or {}).get(key)
        if isinstance(value, list) and value:
            return [v for v in value if isinstance(v, dict)]
    return []


def build_contracts(
    *,
    composability: dict | None = None,
    value_flow: dict | None = None,
    token_compatibility: dict | None = None,
    assumption_liveness: dict | None = None,
    threat_model: dict | None = None,
    sources: dict[str, str] | None = None,
) -> tuple[InterfaceContract, ...]:
    """Every assumption on record, as A-G triples. Pure over its inputs.

    ``sources`` maps a repo-relative path to its text, and is what lets a call
    receiver be resolved to a declared type and that type to a contract or an
    interface in the audited tree. Without it every callee is unresolved, which
    routes to a residual trust assumption rather than to a guessed discharge.
    """
    by_file = dict(sources or {})
    all_text = "\n".join(by_file.values())
    contracts, interfaces = declared_types(all_text)

    out: list[InterfaceContract] = []
    rva = _rows(composability, "returnValueAssumptions") or _rows(
        value_flow, "returnValueAssumptions")
    out.extend(contracts_from_return_value_assumptions(
        rva, source_by_file=by_file,
        contract_types=contracts, interface_types=interfaces))

    tcm = _rows(token_compatibility, "tokenCompatibilityMatrix") or _rows(
        composability, "tokenCompatibilityMatrix") or _rows(
        value_flow, "tokenCompatibilityMatrix")
    out.extend(contracts_from_token_compatibility(tcm))

    out.extend(contracts_from_assumption_ledger(_rows(assumption_liveness, "ledger")))
    out.extend(contracts_from_boundary_assumptions(
        _rows(threat_model, "trustBoundaries")))
    return tuple(_admissible(out, by_file))


def _admissible(
    candidates: Sequence[InterfaceContract], sources: Mapping[str, str],
) -> list[InterfaceContract]:
    """Drop candidates that can never be discharged. (#3661)

    Discharge needs a callee body. A candidate whose `calleeKind` is `unknown`
    AND whose `site` resolves to no in-scope source location has neither a
    callee nor a location, so it is guaranteed to become a residual — an
    interface contract about no interface.

    On a one-file target that admitted 77 `assumption_liveness` rows whose
    `site` was the assumption id itself (`A-001`) with `component:
    "unspecified"`, producing **142 contracts, 0 discharged, 142 residual trust
    assumptions**, every one of them carried into the client report. Nothing
    was wrong; everything was undecided. The cost is that the handful of real
    dependency assumptions is buried under rows that name nothing.

    A row that names a real caller site stays admitted whatever its
    `calleeKind`: "we could not resolve this callee" is a genuine residual, and
    it is a different statement from "there is no callee here".
    """
    kept: list[InterfaceContract] = []
    for c in candidates:
        site = str(getattr(c, "site", "") or "")
        caller = str(getattr(c, "caller", "") or "")
        located = any(
            ref and (ref in sources
                     or any(ref.split("::")[0] == path for path in sources))
            for ref in (site.split("::")[0], caller.split("::")[0])
        )
        if str(getattr(c, "calleeKind", "")) == UNKNOWN_CALLEE and not located:
            continue
        kept.append(c)
    return kept


def _callee_bodies(
    contracts: tuple[InterfaceContract, ...], sources: dict[str, str],
) -> dict[str, str]:
    """``component -> callee body`` for every internal callee we can locate.

    Searched across the whole audited tree rather than the caller's file, since
    an internal callee is routinely declared elsewhere; but keyed on the full
    ``Contract.method`` and resolved *inside* that contract's own block. A
    whole-file search on the bare method name returns whichever contract comes
    first, and two contracts defining ``credit`` or ``pay`` is the normal case,
    not the exotic one.
    """
    wanted = {
        c.component for c in contracts
        if c.calleeKind == INTERNAL and "." in c.component
    }
    bodies: dict[str, str] = {}
    for component in sorted(wanted):
        contract_name, method = component.rsplit(".", 1)
        for text in sources.values():
            block = contract_body(text, contract_name)
            if not block:
                continue
            body = function_body(block, method)
            if body:
                bodies[component] = body
                break
    return bodies


def _finding(contract: InterfaceContract, reason: str) -> dict:
    """One violated contract, in the shape the finding stream reads."""
    return {
        "id": f"AGV-{contract.id}",
        "title": (
            f"{contract.component} does not establish the guarantee its caller "
            f"relies on"),
        "severity": "medium",
        "file": contract.site.split(":")[0] if contract.site else "",
        "location": contract.site,
        "component": contract.component,
        "contractId": contract.id,
        "description": (
            f"The caller assumes: {contract.assume}. That holds only if "
            f"{contract.guarantee.predicate}. {reason}"),
        "recommendation": (
            "Make the callee establish the guarantee, or make the caller check "
            "it at the call site."),
        "source": "interface_contracts",
    }


def run_interface_contracts(
    repo: Path | str | None = None,
    *,
    composability: dict | None = None,
    value_flow: dict | None = None,
    token_compatibility: dict | None = None,
    assumption_liveness: dict | None = None,
    threat_model: dict | None = None,
    overrides: dict | None = None,
    sources: dict[str, str] | None = None,
    output_dir: Path | None = None,
) -> InterfaceContracts:
    """Build the A-G triples, discharge them, and surface what stayed undecided.

    *sources* is optional; when omitted and *repo* is given, the audited tree is
    read here. That read is the only I/O in the analysis path, which keeps the
    builders and the discharge checkers pure and directly testable.
    """
    if sources is None and repo is not None:
        from audit_core.phases.p1_fingerprinting.fork_delta import gather_sources

        sources = dict(gather_sources(Path(repo)))
    sources = sources or {}

    contracts = build_contracts(
        composability=composability, value_flow=value_flow,
        token_compatibility=token_compatibility,
        assumption_liveness=assumption_liveness, threat_model=threat_model,
        sources=sources)

    declared = [
        e for e in (overrides or {}).get("calleeGuarantees") or []
        if isinstance(e, dict)
    ]
    guarantees = callee_guarantees(contracts, declared=declared)

    if not contracts and not guarantees:
        _log(_NO_ASSUMPTIONS)
        return InterfaceContracts(
            status="skipped", skippedReason=_NO_ASSUMPTIONS, notes=_NO_ASSUMPTIONS)

    discharges = discharge_contracts(
        contracts, callee_bodies=_callee_bodies(contracts, sources))
    residuals = residuals_from(contracts, discharges)

    by_id = {c.id: c for c in contracts}
    findings = [
        _finding(by_id[d.contractId], d.reason)
        for d in discharges if d.status == VIOLATED and d.contractId in by_id
    ]

    counts = {DISCHARGED: 0, VIOLATED: 0, RESIDUAL: 0}
    for d in discharges:
        counts[d.status] = counts.get(d.status, 0) + 1
    kinds = {INTERNAL: 0, EXTERNAL: 0, UNKNOWN_CALLEE: 0}
    for c in contracts:
        kinds[c.calleeKind] = kinds.get(c.calleeKind, 0) + 1

    notes = (
        f"{len(contracts)} interface contract(s): {kinds[INTERNAL]} internal "
        f"callee(s), {kinds[EXTERNAL]} external, {kinds[UNKNOWN_CALLEE]} "
        f"unresolved. {counts[DISCHARGED]} discharged, {counts[VIOLATED]} "
        f"violated (reported as findings), {counts[RESIDUAL]} undischargeable "
        f"and carried to the report as residual trust assumptions. "
        f"{len(guarantees)} callee guarantee(s) are machine-readable and serve "
        f"as the cross-call transition model.")
    _log(notes)

    result = InterfaceContracts(
        status="run",
        contracts=[c.to_dict() for c in contracts],
        discharges=[d.to_dict() for d in discharges],
        residualTrustAssumptions=[r.to_dict() for r in residuals],
        findings=findings,
        calleeGuarantees=[g.to_dict() for g in guarantees],
        internalCallees=kinds[INTERNAL],
        externalCallees=kinds[EXTERNAL],
        unresolvedCallees=kinds[UNKNOWN_CALLEE],
        discharged=counts[DISCHARGED],
        violated=counts[VIOLATED],
        residual=counts[RESIDUAL],
        notes=notes,
    )
    if output_dir is not None:
        output_dir.mkdir(parents=True, exist_ok=True)
        write_text(output_dir / "interface-contracts.json", json.dumps(result.to_dict(), indent=2) + "\n")
    return result
