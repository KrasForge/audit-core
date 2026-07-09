"""Arbitrum Stylus contract threat model (Phase 2, p2).

Produces a Stylus-specific p2 threat-model artefact for a Rust contract that
compiles to Wasm via ``stylus-sdk``. Like the generic rust_wasm pack, there is
no single canonical interface artefact, so the model is seeded heuristically
from the recovered ``#[public]``/``#[external]`` method model in
:mod:`audit_core.stylus.source` and tied to the pack's taxonomy in
:mod:`audit_core.stylus.taxonomy`.

The output is a plain ``dict`` with four sections:

``actors``
    Who can act on the contract: exported-method callers, the contract
    owner/admin, and the upgrade/proxy authority.
``trustBoundaries``
    Where control or data crosses into attacker-influenced territory: the
    ``msg``/``block`` host environment, raw interop calls into other (often
    Solidity) contracts, the manually-implemented upgrade/proxy path, and
    external token interfaces.
``invariants``
    Properties that must hold: native-value conservation, state-mutation
    ordering vs. external calls, arithmetic bounds, bounded iteration, and
    storage-layout stability across upgrades.
``assumptions``
    Environmental assumptions the contract relies on, with a best-effort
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

from audit_core.stylus import source, taxonomy
from audit_core.stylus.detectors import SourceFile
from audit_core.stylus.source import StylusFn

# ── signal patterns (heuristic) ──────────────────────────────────────────────

_OWNER = re.compile(r"\b(owner|admin|authority|governance|guardian)\b", re.IGNORECASE)

# Host / environment reads: msg and block context, attacker-influenced.
_HOST_ENV = re.compile(
    r"msg::sender\(\)|msg::value\(\)|block::timestamp\(\)|block::number\(\)|"
    r"\btx::",
)

# Raw interop calls into other (often Solidity) contracts.
_CROSS_CALL = re.compile(
    r"\bcall\s*\(|\bdelegate_call\s*\(|\bstatic_call\s*\(|\bRawCall\b|sol_interface!",
)

# External token / asset interfaces.
_TOKEN_IFACE = re.compile(
    r"\btransfer_from\b|\.transfer\(|\bapprove\(|balance_of|erc20|IERC20|"
    r"\ballowance\b|\btoken\b",
    re.IGNORECASE,
)

# Iteration that may be unbounded.
_LOOP = re.compile(r"\bfor\b[^\n]*\bin\b|\bwhile\b|\.iter\(\)|\.for_each\(")

# Guarded arithmetic (release builds disable overflow checks).
_CHECKED_ARITH = re.compile(
    r"checked_(?:add|sub|mul|div)|saturating_|overflowing_", re.IGNORECASE
)

# An authorization check: a guarding construct paired with a caller/owner term.
_AUTH_GUARD = re.compile(
    r"(?:require|assert|assert_eq|ensure|only_owner|check_owner|ensure_owner|"
    r"is_authorized|authoriz)[^;\n]*"
    r"(?:owner|admin|caller|sender|authority|governance|guardian)"
    r"|msg::sender\(\)\s*(?:==|!=)\s*(?:self\.)?[\w.()]+",
    re.IGNORECASE,
)

# A reentrancy / mutual-exclusion guard.
_REENTRANCY_GUARD = re.compile(
    r"non_reentrant|reentran|\block\b|\bmutex\b|\bguard\b", re.IGNORECASE
)


def _hay(fn: StylusFn) -> str:
    """All searchable text for one method."""
    return f"{fn.name}\n{fn.params}\n{fn.body}"


def _matching(fns: list[StylusFn], pat: re.Pattern[str]) -> list[StylusFn]:
    """Methods whose name / params / body match *pat*, in source order."""
    return [fn for fn in fns if pat.search(_hay(fn))]


def _evidence(fns: list[StylusFn], *, limit: int = 12) -> list[dict[str, Any]]:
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
    fns: list[StylusFn],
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


def _actors(fns: list[StylusFn], text: str, upgrade_fns: list[StylusFn]) -> list[dict[str, Any]]:
    """Actors: exported callers, owner/admin, upgrade/proxy authority."""
    entrypoints = sorted({fn.name for fn in fns if fn.is_pub})
    owner_gated = sorted({fn.name for fn in fns if _AUTH_GUARD.search(fn.body)})
    upgrade_names = sorted({fn.name for fn in upgrade_fns})

    return [
        {
            "name": "exported-method caller",
            "description": (
                "Any account that can invoke an exported (pub) #[public]/"
                "#[external] method. Untrusted unless an explicit caller/owner "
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
                "The principal permitted to swap the implementation address in "
                "a manually-implemented proxy/upgrade path (Stylus has no "
                "automatic upgradeability). Full control over future logic."
            ),
            "trust": "trusted-privileged",
            "category": "upgrade-authority",
            "present": bool(upgrade_fns),
            "powers": upgrade_names,
        },
    ]


def _trust_boundaries(fns: list[StylusFn], storage_structs: list[str]) -> list[dict[str, Any]]:
    """Trust boundaries: host env, interop calls, upgrade path, token interfaces."""
    upgrade_fns = _matching(fns, source.UPGRADE_SIGNAL_RE)
    return [
        _boundary(
            "msg / block host environment",
            "Data crossing into the contract from the host: msg::sender(), "
            "msg::value(), and block context. Host inputs are "
            "attacker-influenced and must be validated.",
            "input-validation",
            _matching(fns, _HOST_ENV),
        ),
        _boundary(
            "raw interop calls",
            "Raw call()/delegate_call()/static_call()/RawCall (or sol_interface! "
            "clients) into other, often Solidity, contracts. The callee is "
            "untrusted and may re-enter before storage is finalized.",
            "reentrancy",
            _matching(fns, _CROSS_CALL),
        ),
        _boundary(
            "upgrade / proxy path",
            "The manually-implemented entrypoints that swap the "
            "implementation address. Crossing this boundary without an "
            "owner/governance gate hands over the whole contract.",
            "upgrade-authority",
            upgrade_fns,
        ),
        _boundary(
            "external token interfaces",
            "Calls into external token/asset contracts (transfer, "
            "transfer_from, approve, balance_of). Non-standard tokens may "
            "deviate from the assumed interface or return values.",
            "token-compatibility",
            _matching(fns, _TOKEN_IFACE),
        ),
        _boundary(
            "storage layout across upgrades",
            "The #[storage]/sol_storage! struct(s) whose field order and "
            "types define the on-chain layout. A future upgrade that "
            "reorders/retypes a field collides with existing slots.",
            "storage-layout-collision",
            [],
            present=bool(storage_structs) and bool(upgrade_fns),
        ),
    ]


def _invariants() -> list[dict[str, Any]]:
    """Invariants tied to taxonomy categories."""
    return [
        _invariant(
            "inv-value-conservation",
            "Total native value accounted by the contract equals the sum of "
            "credited positions: no path mints or burns value implicitly, and "
            "every accepted native deposit has a matching withdrawal path.",
            "native-value-accounting",
        ),
        _invariant(
            "inv-state-before-external-call",
            "Contract storage is fully updated before any raw interop call "
            "(checks-effects-interactions), so a re-entrant callee always "
            "observes finalized state.",
            "reentrancy",
        ),
        _invariant(
            "inv-arithmetic-bounds",
            "All amount-like arithmetic stays within its type bounds using "
            "checked_/saturating operations; release builds disable overflow "
            "checks, so an unguarded add/sub/mul on value must not wrap.",
            "unchecked-arithmetic",
        ),
        _invariant(
            "inv-bounded-iteration",
            "Iteration over caller-controlled collections is length-bounded "
            "and recoverable errors do not panic the whole call, so no caller "
            "can grief the entrypoint into exceeding the gas limit.",
            "dos-griefing",
        ),
        _invariant(
            "inv-storage-layout-stable",
            "The #[storage]/sol_storage! struct's field order and types are "
            "preserved across upgrades of a manually-implemented proxy, so an "
            "upgrade never reinterprets an existing slot under a new type.",
            "storage-layout-collision",
        ),
    ]


def _assumptions(fns: list[StylusFn], text: str) -> list[dict[str, Any]]:
    """Environmental assumptions with a best-effort enforced-in-code flag."""
    return [
        {
            "assumption": (
                "Release builds compile with overflow checks disabled, so "
                "amount arithmetic must use checked_/saturating helpers."
            ),
            "rationale": (
                "wasm release profiles set overflow-checks=false; a plain "
                "`+`/`-`/`*` on value silently wraps."
            ),
            "enforcedInCode": bool(_CHECKED_ARITH.search(text)),
        },
        {
            "assumption": (
                "Host / msg inputs (caller identity, block data, attached "
                "value) are attacker-influenced and are validated before use."
            ),
            "rationale": (
                "The Wasm host and transaction context are outside the "
                "contract's trust boundary."
            ),
            "enforcedInCode": bool(_AUTH_GUARD.search(text)),
        },
        {
            "assumption": (
                "Exported (pub) methods are callable by anyone unless an "
                "explicit caller/owner authorization check gates them."
            ),
            "rationale": (
                "There is no ambient access control; a missing guard on a "
                "state-mutating method is exploitable."
            ),
            "enforcedInCode": any(
                fn.is_pub and _AUTH_GUARD.search(fn.body) for fn in fns
            ),
        },
        {
            "assumption": (
                "The stylus-sdk 'reentrant' feature is off by default; if a "
                "contract enables it, raw interop calls can re-enter and "
                "checks-effects-interactions ordering must hold."
            ),
            "rationale": (
                "Without the feature the SDK itself refuses reentrant host "
                "calls; enabling it removes that guardrail."
            ),
            "enforcedInCode": bool(_REENTRANCY_GUARD.search(text)),
        },
    ]


def run_threat_model(
    program_dir: Path,
    *,
    sources: list[SourceFile] | None = None,
) -> dict[str, Any]:
    """Build the Stylus p2 threat model for the contract at *program_dir*.

    Reads every ``.rs`` file under *program_dir* (or uses *sources* when
    provided, e.g. from tests) and returns a dict with ``actors``,
    ``trustBoundaries``, ``invariants``, and ``assumptions``.
    """
    program_dir = Path(program_dir)
    if sources is None:
        sources = source.load_program(program_dir)
    impls = source.parse_impls(sources)
    fns = [fn for impl in impls for fn in impl.fns]
    text = source.joined_text(sources)
    storage_structs = source.storage_struct_names(sources)
    upgrade_fns = _matching(fns, source.UPGRADE_SIGNAL_RE)

    return {
        "actors": _actors(fns, text, upgrade_fns),
        "trustBoundaries": _trust_boundaries(fns, storage_structs),
        "invariants": _invariants(),
        "assumptions": _assumptions(fns, text),
    }
