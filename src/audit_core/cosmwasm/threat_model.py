"""Assemble the CosmWasm p2 threat-model artefact.

Seeds a CosmWasm-specific threat model from the fingerprint (entry-point set,
message surface, IBC flag — via :mod:`audit_core.cosmwasm.fingerprint`, which in
turn threads :mod:`audit_core.cosmwasm.schema`) plus a light source scan
(:mod:`audit_core.cosmwasm.source`), and ties each trust boundary and invariant
to the pack taxonomy category (:mod:`audit_core.cosmwasm.taxonomy`) it guards.

The output mirrors the EVM p2 threat-model shape — ``actors``,
``trustBoundaries``, ``invariants`` — and adds the environment ``assumptions``
the review should hold the contract to. Every emitted item carries a ``present``
flag reflecting whether *this* contract actually exercises the surface, so the
artefact doubles as a review checklist that is honest about what is in scope.

The CosmWasm manifestation this encodes:

- Actors: ``info.sender``, the contract admin, the migrate authority, and IBC
  counterparties.
- Trust boundaries: SubMsg / reply dispatch, cw20 vs native funds, the migrate
  entry point, the IBC packet handlers, and oracle queries.
- Invariants: funds conservation (``info.funds`` vs internal accounting),
  reply-id handling completeness, admin-gated state transitions, and no
  unbounded iteration over caller-controlled maps.
"""

from __future__ import annotations

import re
from pathlib import Path

from audit_core.cosmwasm import source, taxonomy
from audit_core.cosmwasm.detectors import SourceFile
from audit_core.cosmwasm.fingerprint import run_fingerprint

# Feature markers used to decide which boundaries/invariants a contract actually
# exercises. Kept intentionally broad — a false-positive "present" only widens
# the review checklist, it never suppresses a boundary.
_SUBMSG = re.compile(
    r"SubMsg::reply_on_\w+|SubMsg::reply_always|add_submessage|add_submessages"
)
_CW20 = re.compile(r"\bCw20\w*|\bcw20\b|Cw20ExecuteMsg|Cw20ReceiveMsg")
_NATIVE_FUNDS = re.compile(r"info\.funds|BankMsg::Send|must_pay|one_coin|\bDenom\b")
_ORACLE = re.compile(
    r"oracle|price|QueryRequest|WasmQuery|SmartQuery|query_price|TWAP|twap"
)
_ITERATION = re.compile(r"\.range\s*\(|\.keys\s*\(|\.prefix\s*\(|\bfor\s+\w+\s+in\b")
_ADMIN = re.compile(
    r"info\.sender|ensure!|ensure_eq!|assert_admin|assert_owner|only_owner|"
    r"is_admin|ADMIN\b|OWNER\b|require_admin|assert_sender|get_contract_admin"
)


def _scan(sources: list[SourceFile]) -> dict[str, bool]:
    """Detect which risk-bearing surfaces the source actually touches."""
    text = "\n".join(sf.text for sf in sources)
    return {
        "submsg": bool(_SUBMSG.search(text)),
        "cw20": bool(_CW20.search(text)),
        "nativeFunds": bool(_NATIVE_FUNDS.search(text)),
        "oracle": bool(_ORACLE.search(text)),
        "iteration": bool(_ITERATION.search(text)),
        "admin": bool(_ADMIN.search(text)),
    }


def _actors(fp: dict, scan: dict[str, bool]) -> list[dict]:
    """Seed the CosmWasm actor set from the entry-point / message surface."""
    eps = fp["entryPoints"]
    execute_msgs = list(fp["executeMsgs"])
    ibc_eps = [e for e in eps if e.startswith("ibc_")]
    has_migrate = "migrate" in eps

    return [
        {
            "name": "info.sender",
            "trustLevel": "untrusted",
            "type": "external-caller",
            "present": "execute" in eps,
            "powers": execute_msgs,
            "notes": (
                "Every execute/query is invoked by an arbitrary info.sender; "
                "authorization must be re-derived per message, never assumed."
            ),
        },
        {
            "name": "contract-admin",
            "trustLevel": "trusted",
            "type": "privileged-role",
            "present": scan["admin"] or has_migrate,
            "powers": (["migrate"] if has_migrate else [])
            + ["admin-config", "pause"],
            "notes": (
                "The chain-level contract admin (set at instantiate) can migrate "
                "code; in-contract owner/admin state gates privileged execute arms."
            ),
        },
        {
            "name": "migrate-authority",
            "trustLevel": "trusted",
            "type": "upgrade-authority",
            "present": has_migrate,
            "powers": ["migrate"] if has_migrate else [],
            "notes": (
                "Whoever holds the admin address on the code instance can swap the "
                "code id via migrate(); an unguarded migrate() is a full takeover."
            ),
        },
        {
            "name": "ibc-counterparty",
            "trustLevel": "untrusted",
            "type": "cross-chain",
            "present": bool(fp["hasIbc"]),
            "powers": ibc_eps,
            "notes": (
                "Packets, acks and timeouts arrive from a remote chain and relayers; "
                "they are replayable and adversarially ordered."
            ),
        },
    ]


def _trust_boundaries(fp: dict, scan: dict[str, bool]) -> list[dict]:
    """Seed the trust boundaries, each tied to a taxonomy category."""
    eps = fp["entryPoints"]
    has_migrate = "migrate" in eps
    has_reply = "reply" in eps

    return [
        {
            "name": "submsg-reply-dispatch",
            "category": "submsg-reply-safety",
            "crossingData": "SubMsg reply id + callee SubMsgResult",
            "validation": (
                "reply() must dispatch on msg.id and reject unknown ids; state "
                "committed before dispatch, not across the reply boundary"
            ),
            "riskLevel": "high",
            "present": scan["submsg"] or has_reply,
            "assumptions": [
                "every dispatched reply id has a handling arm in reply()",
                "no state a callee could observe is written after dispatch",
            ],
        },
        {
            "name": "cw20-vs-native-funds",
            "category": "funds-accounting",
            "crossingData": "info.funds (native coins) vs Cw20ReceiveMsg amount",
            "validation": (
                "native funds reconciled with must_pay/one_coin; cw20 receipts "
                "trusted only from the token contract's Receive hook"
            ),
            "riskLevel": "high",
            "present": scan["nativeFunds"] or scan["cw20"],
            "assumptions": [
                "attached denom and amount are validated before being credited",
                "cw20 and native accounting paths are not conflated",
            ],
        },
        {
            "name": "migrate-entrypoint",
            "category": "migrate-auth",
            "crossingData": "MigrateMsg + prior on-chain state under a new code id",
            "validation": (
                "cw2 get/set_contract_version name+version guard before any state "
                "mutation; admin-gated at the chain level"
            ),
            "riskLevel": "high",
            "present": has_migrate,
            "assumptions": [
                "migrate() runs only for the expected contract name and version",
                "set_contract_version bumps the stored version",
            ],
        },
        {
            "name": "ibc-packet-handlers",
            "category": "ibc-handling",
            "crossingData": "IBC packets, acks and timeouts from a remote chain",
            "validation": (
                "receive guarded by a processed/sequence set; timeout and ack "
                "paths both implemented so escrowed funds are never stranded"
            ),
            "riskLevel": "high",
            "present": bool(fp["hasIbc"]),
            "assumptions": [
                "packets cannot be replayed",
                "every send has a timeout and ack handler",
            ],
        },
        {
            "name": "oracle-queries",
            "category": "oracle-validation",
            "crossingData": "external price / feed read via WasmQuery or a module",
            "validation": (
                "staleness and confidence checked; more than a single spot source "
                "where value is at stake"
            ),
            "riskLevel": "high",
            "present": scan["oracle"],
            "assumptions": [
                "prices carry a checked publish time / staleness bound",
                "a single manipulable source is not trusted for valuation",
            ],
        },
    ]


def _invariants(fp: dict, scan: dict[str, bool]) -> list[dict]:
    """Seed the CosmWasm p2 invariants, each tied to taxonomy categories."""
    eps = fp["entryPoints"]
    has_migrate = "migrate" in eps
    has_reply = "reply" in eps

    return [
        {
            "id": "funds-conservation",
            "description": (
                "info.funds attached to a call reconciles with the contract's "
                "internal accounting; BankMsg payouts never exceed recorded balances."
            ),
            "category": "funds-accounting",
            "related": ["funds-accounting", "native-value-accounting"],
            "present": scan["nativeFunds"] or scan["cw20"],
        },
        {
            "id": "reply-id-handling-completeness",
            "description": (
                "Every SubMsg reply id dispatched is handled in reply(), and state "
                "assumptions are not carried unguarded across the dispatch boundary."
            ),
            "category": "submsg-reply-safety",
            "related": ["submsg-reply-safety", "reply-reentrancy"],
            "present": scan["submsg"] or has_reply,
        },
        {
            "id": "admin-gated-state-transitions",
            "description": (
                "Privileged state transitions (config changes, migrate, pause, "
                "value moves) are gated on info.sender against the admin/owner."
            ),
            "category": "missing-admin-auth",
            "related": ["missing-admin-auth", "access-control", "migrate-auth"],
            "present": scan["admin"] or has_migrate or "execute" in eps,
        },
        {
            "id": "no-unbounded-iteration",
            "description": (
                "No entry point iterates an unbounded, caller-growable map without "
                "pagination / a take bound, so no caller can grief it via gas."
            ),
            "category": "unbounded-iteration",
            "related": ["unbounded-iteration", "dos-griefing"],
            "present": scan["iteration"],
        },
    ]


def _assumptions(fp: dict, scan: dict[str, bool]) -> list[dict]:
    """Environment assumptions the review holds the contract to."""
    eps = fp["entryPoints"]
    assumptions: list[dict] = [
        {
            "assumption": (
                "The chain-assigned contract admin address is held by a trusted "
                "key (multisig / governance), not a hot key."
            ),
            "enforcedInCode": False,
            "enforcementLocation": "chain-level admin / migrate",
            "breakageConsequence": (
                "admin key compromise migrates to malicious code and drains state"
            ),
        },
        {
            "assumption": (
                "The Wasm VM commits state only at handler boundaries and dispatches "
                "SubMsgs after the handler returns."
            ),
            "enforcedInCode": True,
            "enforcementLocation": "cosmwasm-vm / actor model",
            "breakageConsequence": "reply-time reentrancy assumptions are violated",
        },
    ]
    if fp["hasIbc"]:
        assumptions.append({
            "assumption": (
                "IBC relayers are permissionless and untrusted; packet delivery "
                "order and timing are adversarial."
            ),
            "enforcedInCode": False,
            "enforcementLocation": "ibc packet handlers",
            "breakageConsequence": "replayed / reordered packets corrupt escrow state",
        })
    if scan["oracle"]:
        assumptions.append({
            "assumption": (
                "External price sources are honest and fresh within the staleness "
                "window the contract enforces."
            ),
            "enforcedInCode": scan["oracle"],
            "enforcementLocation": "oracle query path",
            "breakageConsequence": "stale / manipulated price mis-values collateral",
        })
    if "migrate" in eps:
        assumptions.append({
            "assumption": (
                "migrate() is only ever invoked with a MigrateMsg for the expected "
                "prior contract name and version."
            ),
            "enforcedInCode": False,
            "enforcementLocation": "migrate() cw2 version guard",
            "breakageConsequence": "state is reinterpreted under an incompatible schema",
        })
    return assumptions


def run_threat_model(program_dir: Path, schema_dir: Path | None = None) -> dict:
    """Build the CosmWasm p2 threat-model artefact dict for *program_dir*.

    Returns a dict with ``actors``, ``trustBoundaries``, ``invariants`` and
    ``assumptions`` keys, seeded from the fingerprint and a source scan and tied
    to the pack taxonomy. Source-only: invokes no external toolchain.
    """
    program_dir = Path(program_dir).resolve()
    fp = run_fingerprint(program_dir, schema_dir)
    sources = source.load_contract(program_dir)
    scan = _scan(sources)

    # Only reference taxonomy ids that actually exist; a typo here should fail
    # loudly rather than emit a dangling category reference.
    known = set(taxonomy.ids())
    boundaries = _trust_boundaries(fp, scan)
    invariants = _invariants(fp, scan)
    for b in boundaries:
        assert b["category"] in known, b["category"]
    for inv in invariants:
        assert inv["category"] in known, inv["category"]
        for rel in inv["related"]:
            assert rel in known, rel

    return {
        "protocol": fp["protocol"],
        "chain": "cosmos",
        "contract": fp["contract"],
        "actors": _actors(fp, scan),
        "trustBoundaries": boundaries,
        "invariants": invariants,
        "assumptions": _assumptions(fp, scan),
        "notes": fp["notes"],
    }
