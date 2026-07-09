"""Fuel Sway contract threat model (Phase 2, p2).

Produces a Sway-specific p2 threat-model artefact for a program compiled to
the FuelVM. Like the generic rust_wasm pack, there is no single canonical
interface artefact, so the model is seeded heuristically from the recovered
ABI-method model in :mod:`audit_core.sway.source` and tied to the pack's
taxonomy in :mod:`audit_core.sway.taxonomy`.

The output is a plain ``dict`` with four sections:

``actors``
    Who can act on the program: exported ABI-method callers, the contract
    owner/admin, and the upgrade/proxy authority.
``trustBoundaries``
    Where control or data crosses into attacker-influenced territory: the
    ``msg``/``tx`` host environment (``msg_sender()``/``msg_amount()``/
    ``msg_asset_id()``), cross-contract ``abi()`` calls, the manually-
    implemented upgrade/proxy path, external SRC-20 token interfaces, and the
    ``#[storage(read/write)]`` attribute surface.
``invariants``
    Properties that must hold: native-value conservation, state-mutation
    ordering vs. external calls, arithmetic bounds, bounded iteration, and
    storage-attribute/body consistency.
``assumptions``
    Environmental assumptions the program relies on, with a best-effort
    ``enforcedInCode`` flag.

Each trust boundary and invariant references a taxonomy category id so the
artefact carries the same stable category tags the detectors emit. Detection is
heuristic (regex over the recovered source); every "present"/evidence signal is
a lead, not ground truth.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from audit_core.sway import source, taxonomy
from audit_core.sway.detectors import SourceFile
from audit_core.sway.source import SwayFn

# ── signal patterns (heuristic) ──────────────────────────────────────────────

_OWNER = re.compile(r"\b(owner|admin|authority|governance|guardian)\b", re.IGNORECASE)

# Host / environment reads: msg and tx context, attacker-influenced.
_HOST_ENV = re.compile(
    r"msg_sender\(\)|msg_amount\(\)|msg_asset_id\(\)|\btx_id\(\)|\bheight\(\)",
)

# Cross-contract abi() calls into other Sway contracts.
_CROSS_CALL = re.compile(r"\babi\s*\(\s*\w+\s*,")

# External SRC-20 token / asset interfaces.
_TOKEN_IFACE = re.compile(
    r"\btransfer\s*\(|force_transfer_to_contract\s*\(|\bapprove\(|balance_of|"
    r"\bsrc20\b|\ballowance\b|\btoken\b",
    re.IGNORECASE,
)

# Iteration that may be unbounded.
_LOOP = re.compile(r"\bfor\b[^\n]*\bin\b|\bwhile\b|\.iter\(\)|\.for_each\(")

# Guarded arithmetic.
_CHECKED_ARITH = re.compile(
    r"checked_(?:add|sub|mul|div)|saturating_|overflowing_", re.IGNORECASE
)

# An authorization check: a guarding construct paired with a caller/owner term.
_AUTH_GUARD = re.compile(
    r"(?:require|assert|assert_eq|revert|only_owner|check_owner|ensure_owner|"
    r"is_authorized|authoriz)[^;\n]*"
    r"(?:owner|admin|caller|sender|authority|governance|guardian)"
    r"|msg_sender\(\)\s*(?:==|!=)\s*[\w:.()]+",
    re.IGNORECASE,
)

# A signature/owner check as used by a predicate's main().
_PREDICATE_AUTH = re.compile(
    r"\bec_recover(?:_address|_evm_address)?\s*\(|\bB512\b|\bb256\b|"
    r"\bowner\b|\bsignature\b|\bsigner\b",
    re.IGNORECASE,
)

# Storage mutation via the Sway storage API.
_STATE_WRITE = re.compile(
    r"storage\s*\.\s*\w+(?:\s*\.\s*\w+)*\s*\.\s*(?:write|insert|push)\s*\("
)


def _hay(fn: SwayFn) -> str:
    """All searchable text for one method."""
    return f"{fn.name}\n{fn.params}\n{fn.body}"


def _matching(fns: list[SwayFn], pat: re.Pattern[str]) -> list[SwayFn]:
    """Methods whose name / params / body match *pat*, in source order."""
    return [fn for fn in fns if pat.search(_hay(fn))]


def _evidence(fns: list[SwayFn], *, limit: int = 12) -> list[dict[str, Any]]:
    """Deterministic evidence rows for *fns* (enclosing fn + location)."""
    rows = [
        {"context": fn.name, "file": fn.file, "line": fn.line} for fn in fns
    ]
    rows.sort(key=lambda r: (r["file"], r["line"], r["context"]))
    return rows[:limit]


def _boundary(
    name: str,
    description: str,
    category: str,
    fns: list[SwayFn],
    *,
    present: bool | None = None,
) -> dict[str, Any]:
    """One trust boundary, tied to a taxonomy category."""
    cat = taxonomy.get(category)
    return {
        "name": name,
        "description": description,
        "category": category,
        "categoryTitle": cat.title,
        "severity": cat.default_severity,
        "present": bool(fns) if present is None else present,
        "evidence": _evidence(fns),
    }


def _invariant(inv_id: str, statement: str, category: str) -> dict[str, Any]:
    """One invariant, tied to a taxonomy category (severity/rationale reused)."""
    cat = taxonomy.get(category)
    return {
        "id": inv_id,
        "statement": statement,
        "category": category,
        "categoryTitle": cat.title,
        "severity": cat.default_severity,
        "rationale": cat.summary,
    }


def _actors(fns: list[SwayFn], text: str, upgrade_fns: list[SwayFn]) -> list[dict[str, Any]]:
    """Actors: exported callers, owner/admin, upgrade/proxy authority."""
    entrypoints = sorted({fn.name for fn in fns if not fn.impl_type.startswith("<")})
    owner_gated = sorted({fn.name for fn in fns if _AUTH_GUARD.search(fn.body)})
    upgrade_names = sorted({fn.name for fn in upgrade_fns})

    return [
        {
            "name": "exported ABI method caller",
            "description": (
                "Any account that can invoke an exported ABI method on the "
                "deployed contract. Untrusted unless an explicit caller/owner "
                "check gates the method."
            ),
            "trust": "untrusted",
            "category": "access-control",
            "powers": entrypoints,
        },
        {
            "name": "contract owner / admin",
            "description": (
                "The privileged principal gated by owner/admin/authority "
                "checks; can drive owner-only methods."
            ),
            "trust": "trusted-privileged",
            "category": "access-control",
            "present": bool(_OWNER.search(text)),
            "powers": owner_gated,
        },
        {
            "name": "upgrade / proxy authority",
            "description": (
                "The principal permitted to swap the target ContractId in a "
                "manually-implemented proxy/dispatch path (FuelVM contracts "
                "have no automatic upgradeability). Full control over which "
                "logic future calls are forwarded to."
            ),
            "trust": "trusted-privileged",
            "category": "upgrade-authority",
            "present": bool(upgrade_fns),
            "powers": upgrade_names,
        },
    ]


def _trust_boundaries(fns: list[SwayFn], storage_fields: list[str]) -> list[dict[str, Any]]:
    """Trust boundaries: host env, cross-contract calls, upgrade path, tokens,
    and the #[storage(...)] attribute surface."""
    upgrade_fns = _matching(fns, source.UPGRADE_SIGNAL_RE)
    unattributed_writes = [
        fn for fn in fns
        if not fn.storage_write and _STATE_WRITE.search(fn.body)
    ]
    return [
        _boundary(
            "msg / tx host environment",
            "Data crossing into the program from the host: msg_sender(), "
            "msg_amount(), msg_asset_id(), and tx context. Host inputs are "
            "attacker-influenced and must be validated.",
            "input-validation",
            _matching(fns, _HOST_ENV),
        ),
        _boundary(
            "cross-contract abi() calls",
            "abi(Trait, id) call-casts into other Sway contracts. The callee "
            "is untrusted and may re-enter before storage is finalized.",
            "reentrancy",
            _matching(fns, _CROSS_CALL),
        ),
        _boundary(
            "upgrade / proxy path",
            "The manually-implemented entrypoints that swap the target "
            "ContractId. Crossing this boundary without an owner/governance "
            "gate hands over the whole dispatch path.",
            "upgrade-authority",
            upgrade_fns,
        ),
        _boundary(
            "external SRC-20 token interfaces",
            "Calls into external SRC-20 token/asset contracts (transfer, "
            "balance_of, approve). Non-standard tokens may deviate from the "
            "assumed interface or decimals.",
            "token-compatibility",
            _matching(fns, _TOKEN_IFACE),
        ),
        _boundary(
            "#[storage(read/write)] attribute surface",
            "The attribute list forc requires on every function that touches "
            "storage. A function whose body writes storage but is not "
            "attributed #[storage(write)] is a correctness/tooling-trust gap "
            "an auditor without forc on PATH cannot otherwise catch.",
            "missing-storage-attr",
            unattributed_writes,
            present=bool(storage_fields) and bool(unattributed_writes),
        ),
    ]


def _invariants() -> list[dict[str, Any]]:
    """Invariants tied to taxonomy categories."""
    return [
        _invariant(
            "inv-value-conservation",
            "Total forwarded-coin value accounted by the contract equals the "
            "sum of credited positions: no path mints or burns value "
            "implicitly, and every accepted deposit (msg_amount()) has a "
            "matching withdrawal path.",
            "native-value-accounting",
        ),
        _invariant(
            "inv-state-before-external-call",
            "Contract storage is fully updated before any abi() cross-contract "
            "call (checks-effects-interactions), so a re-entrant callee always "
            "observes finalized state.",
            "reentrancy",
        ),
        _invariant(
            "inv-arithmetic-bounds",
            "All amount-like arithmetic stays within its type bounds using "
            "checked_/saturating operations; an unguarded add/sub/mul on "
            "value must not silently produce a wrong result.",
            "unchecked-arithmetic",
        ),
        _invariant(
            "inv-bounded-iteration",
            "Iteration over caller-controlled collections is length-bounded, "
            "so no caller can grief an entrypoint into exceeding the gas "
            "limit for everyone.",
            "dos-griefing",
        ),
        _invariant(
            "inv-storage-attr-consistency",
            "Every function that writes storage is attributed "
            "#[storage(write)] (and every function that reads it is "
            "attributed #[storage(read)]), so the ABI's declared storage "
            "access matches what the body actually does.",
            "missing-storage-attr",
        ),
        _invariant(
            "inv-msg-asset-validated",
            "Every function that reads msg_amount() also checks "
            "msg_asset_id() against the expected asset, so payment cannot be "
            "forwarded in an unexpected (worthless) asset.",
            "unchecked-msg-asset",
        ),
    ]


def _assumptions(fns: list[SwayFn], text: str, kind: str) -> list[dict[str, Any]]:
    """Environmental assumptions with a best-effort enforced-in-code flag."""
    assumptions = [
        {
            "assumption": (
                "Amount arithmetic must use checked_/saturating_ helpers "
                "rather than bare +/-/* on value-carrying operands."
            ),
            "rationale": (
                "A plain '+'/'-'/'*' on value gives no compile-time guarantee "
                "it cannot misbehave on a crafted amount."
            ),
            "enforcedInCode": bool(_CHECKED_ARITH.search(text)),
        },
        {
            "assumption": (
                "Host / msg inputs (caller identity, forwarded coins and "
                "asset id) are attacker-influenced and are validated before "
                "use."
            ),
            "rationale": (
                "The FuelVM host and transaction context are outside the "
                "contract's trust boundary."
            ),
            "enforcedInCode": bool(_AUTH_GUARD.search(text)),
        },
        {
            "assumption": (
                "Exported ABI methods are callable by anyone unless an "
                "explicit caller/owner authorization check gates them."
            ),
            "rationale": (
                "There is no ambient access control; a missing guard on a "
                "state-mutating method is exploitable."
            ),
            "enforcedInCode": any(
                not fn.impl_type.startswith("<") and _AUTH_GUARD.search(fn.body)
                for fn in fns
            ),
        },
    ]
    if kind == "predicate":
        assumptions.append({
            "assumption": (
                "A predicate's main() checks a signature/owner/b256 before "
                "returning true; otherwise the UTXO it guards is spendable "
                "by anyone."
            ),
            "rationale": (
                "A predicate has no implicit owner check -- returning true "
                "unconditionally makes the coins spendable by anyone."
            ),
            "enforcedInCode": any(
                fn.impl_type == "<predicate>" and _PREDICATE_AUTH.search(fn.body)
                for fn in fns
            ),
        })
    return assumptions


def run_threat_model(
    program_dir: Path,
    *,
    sources: list[SourceFile] | None = None,
) -> dict[str, Any]:
    """Build the Sway p2 threat model for the program at *program_dir*.

    Reads every ``.sw`` file under *program_dir* (or uses *sources* when
    provided, e.g. from tests) and returns a dict with ``actors``,
    ``trustBoundaries``, ``invariants``, and ``assumptions``.
    """
    program_dir = Path(program_dir)
    if sources is None:
        sources = source.load_program(program_dir)
    fns = source.exported_functions(sources)
    text = source.joined_text(sources)
    storage_fields = source.storage_field_names(sources)
    upgrade_fns = _matching(fns, source.UPGRADE_SIGNAL_RE)
    kind = source.program_kind(sources)

    return {
        "actors": _actors(fns, text, upgrade_fns),
        "trustBoundaries": _trust_boundaries(fns, storage_fields),
        "invariants": _invariants(),
        "assumptions": _assumptions(fns, text, kind),
    }
