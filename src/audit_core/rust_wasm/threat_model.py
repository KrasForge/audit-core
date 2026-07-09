"""Generic Rust/Wasm smart-contract threat model (Phase 2, p2).

Produces a framework-agnostic p2 threat-model artefact for a Rust contract that
compiles to Wasm (ink!, near-sdk, Substrate pallets, raw wasm-bindgen). Unlike
the EVM phase, the pack has no single canonical interface artefact, so the model
is seeded heuristically from the recovered ``fn`` model in
:mod:`audit_core.rust_wasm.source` and tied to the pack's taxonomy in
:mod:`audit_core.rust_wasm.taxonomy`.

The output is a plain ``dict`` with four sections:

``actors``
    Who can act on the contract: exported-entrypoint callers, the contract
    owner/admin, and the code-replacement authority.
``trustBoundaries``
    Where control or data crosses into attacker-influenced territory: host
    imports / env calls, cross-contract calls, the code-replacement/upgrade
    path, and external token interfaces.
``invariants``
    Properties that must hold: balance/value conservation, state-mutation
    ordering vs. external calls, arithmetic bounds, and bounded iteration /
    recoverable panics.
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

from audit_core.rust_wasm import source, taxonomy
from audit_core.rust_wasm.detectors import SourceFile
from audit_core.rust_wasm.source import RustFn

# ── signal patterns (heuristic, framework-agnostic) ─────────────────────────

_OWNER = re.compile(r"\b(owner|admin|authority|governance|guardian)\b", re.IGNORECASE)

_UPGRADE = re.compile(
    r"\b(set_code_hash|set_code|replace_code|upgrade|migrate|update_program|"
    r"set_contract|deploy_code|delegate_call_upgrade)\b",
    re.IGNORECASE,
)

# Host imports / environment calls: the Wasm host boundary and env-provided data.
_HOST_IMPORT = re.compile(
    r'extern\s+"C"|#\[link|#\[no_mangle\]|\benv\(\)|near_sdk::env|ink::env|'
    r'\bsys::|host_|\bimport\b\s+"env"|wasm_import',
    re.IGNORECASE,
)

# Cross-contract calls / callbacks.
_CROSS_CALL = re.compile(
    r"\.call\(|\binvoke\(|cross_contract|ext_contract|\.ext\(|\.try_call\(|"
    r"call_contract|\.delegate\(|\bxcm\b",
    re.IGNORECASE,
)

# External token / asset interfaces.
_TOKEN_IFACE = re.compile(
    r"\btransfer_from\b|\.transfer\(|\bapprove\(|balance_of|ft_transfer|psp22|"
    r"erc20|cw20|\ballowance\b|\btoken\b",
    re.IGNORECASE,
)

# Contract accepts native value.
_NATIVE_VALUE = re.compile(
    r"#\[payable\]|attached_deposit|transferred_value|msg\.value|env\(\)\.value|"
    r"received_funds|\bpayable\b|deposit_value",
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
    r"(?:owner|admin|caller|sender|authority|governance|guardian|signer)",
    re.IGNORECASE,
)

# A reentrancy / mutual-exclusion guard.
_REENTRANCY_GUARD = re.compile(
    r"non_reentrant|reentran|\block\b|\bmutex\b|\bguard\b", re.IGNORECASE
)


def _hay(fn: RustFn) -> str:
    """All searchable text for one function."""
    return f"{fn.name}\n{fn.params}\n{fn.body}"


def _matching(fns: list[RustFn], pat: re.Pattern[str]) -> list[RustFn]:
    """Functions whose name / params / body match *pat*, in source order."""
    return [fn for fn in fns if pat.search(_hay(fn))]


def _evidence(fns: list[RustFn], *, limit: int = 12) -> list[dict[str, Any]]:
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
    fns: list[RustFn],
) -> dict[str, Any]:
    """One trust boundary, tied to a taxonomy category."""
    cat = taxonomy.get(category)
    return {
        "name": name,
        "description": description,
        "category": category,
        "categoryTitle": cat.title,
        "severity": cat.default_severity,
        "present": bool(fns),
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


def _actors(fns: list[RustFn], text: str) -> list[dict[str, Any]]:
    """Actors: exported callers, owner/admin, code-replacement authority."""
    entrypoints = sorted({fn.name for fn in fns if fn.is_pub})
    owner_gated = sorted({fn.name for fn in fns if _AUTH_GUARD.search(fn.body)})
    upgrade_fns = sorted({fn.name for fn in _matching(fns, _UPGRADE)})

    return [
        {
            "name": "exported-entrypoint caller",
            "description": (
                "Any account that can invoke an exported (pub) contract "
                "entrypoint. Untrusted unless an explicit caller/owner check "
                "gates the entrypoint."
            ),
            "trust": "untrusted",
            "category": "access-control",
            "powers": entrypoints,
        },
        {
            "name": "contract owner / admin",
            "description": (
                "The privileged principal gated by owner/admin/authority "
                "checks; can drive owner-only entrypoints."
            ),
            "trust": "trusted-privileged",
            "category": "access-control",
            "present": bool(_OWNER.search(text)),
            "powers": owner_gated,
        },
        {
            "name": "code-replacement authority",
            "description": (
                "The principal permitted to replace or upgrade the contract's "
                "code (set_code_hash / migrate / upgrade). Full control over "
                "future logic and state."
            ),
            "trust": "trusted-privileged",
            "category": "upgrade-authority",
            "present": bool(upgrade_fns),
            "powers": upgrade_fns,
        },
    ]


def _trust_boundaries(fns: list[RustFn]) -> list[dict[str, Any]]:
    """Trust boundaries: host imports, cross-contract calls, upgrade, tokens."""
    return [
        _boundary(
            "host imports / env calls",
            "Data and control crossing the Wasm host boundary: env-provided "
            "caller, block, and attached-value reads and imported host "
            "functions. Host inputs are attacker-influenced and must be "
            "validated.",
            "input-validation",
            _matching(fns, _HOST_IMPORT),
        ),
        _boundary(
            "cross-contract calls",
            "External calls / callbacks to other contracts. The callee is "
            "untrusted and may re-enter before state is finalized.",
            "reentrancy",
            _matching(fns, _CROSS_CALL),
        ),
        _boundary(
            "code-replacement / upgrade path",
            "The entrypoints that swap the contract's code. Crossing this "
            "boundary without an owner/governance gate hands over the whole "
            "contract.",
            "upgrade-authority",
            _matching(fns, _UPGRADE),
        ),
        _boundary(
            "external token interfaces",
            "Calls into external token/asset contracts (transfer, transfer_from, "
            "approve, balance_of). Non-standard tokens may deviate from the "
            "assumed interface or return values.",
            "token-compatibility",
            _matching(fns, _TOKEN_IFACE),
        ),
    ]


def _invariants() -> list[dict[str, Any]]:
    """Invariants tied to taxonomy categories."""
    return [
        _invariant(
            "inv-value-conservation",
            "Total balance / value accounted by the contract equals the sum of "
            "credited positions: no path mints or burns value implicitly, and "
            "every accepted native deposit has a matching withdrawal path.",
            "native-value-accounting",
        ),
        _invariant(
            "inv-state-before-external-call",
            "Contract state is fully updated before any external / "
            "cross-contract call (checks-effects-interactions), so a re-entrant "
            "callee always observes finalized state.",
            "reentrancy",
        ),
        _invariant(
            "inv-arithmetic-bounds",
            "All amount-like arithmetic stays within its type bounds using "
            "checked_/saturating operations; release builds disable overflow "
            "checks, so an unguarded add/sub/mul on value must not wrap.",
            "arithmetic-overflow",
        ),
        _invariant(
            "inv-bounded-iteration",
            "Iteration over caller-controlled collections is length-bounded and "
            "recoverable errors do not panic/trap the whole transaction, so no "
            "caller can grief the entrypoint into exceeding the gas/compute "
            "limit.",
            "dos-griefing",
        ),
    ]


def _assumptions(fns: list[RustFn], text: str) -> list[dict[str, Any]]:
    """Environmental assumptions with a best-effort enforced-in-code flag."""
    return [
        {
            "assumption": (
                "Release builds compile with overflow checks disabled, so "
                "amount arithmetic must use checked_/saturating helpers."
            ),
            "rationale": (
                "wasm/SBF release profiles set overflow-checks=false; a plain "
                "`+`/`-`/`*` on value silently wraps."
            ),
            "enforcedInCode": bool(_CHECKED_ARITH.search(text)),
        },
        {
            "assumption": (
                "Host / env inputs (caller identity, block data, attached "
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
                "Exported (pub) entrypoints are callable by anyone unless an "
                "explicit caller/owner authorization check gates them."
            ),
            "rationale": (
                "There is no ambient access control; a missing guard on a "
                "state-mutating entrypoint is exploitable."
            ),
            "enforcedInCode": any(
                fn.is_pub and _AUTH_GUARD.search(fn.body) for fn in fns
            ),
        },
        {
            "assumption": (
                "Cross-contract callbacks can re-enter, so a reentrancy guard "
                "or checks-effects-interactions ordering protects fund-moving "
                "paths."
            ),
            "rationale": (
                "The callee of an external call is untrusted and may call back "
                "before the caller's state is settled."
            ),
            "enforcedInCode": bool(_REENTRANCY_GUARD.search(text)),
        },
    ]


def run_threat_model(
    program_dir: Path,
    *,
    sources: list[SourceFile] | None = None,
) -> dict[str, Any]:
    """Build the rust_wasm p2 threat model for the contract at *program_dir*.

    Reads every ``.rs`` file under *program_dir* (or uses *sources* when
    provided, e.g. from tests) and returns a dict with ``actors``,
    ``trustBoundaries``, ``invariants``, and ``assumptions``.
    """
    program_dir = Path(program_dir)
    if sources is None:
        sources = source.load_program(program_dir)
    fns = source.parse_functions(sources)
    text = source.joined_text(sources)

    return {
        "actors": _actors(fns, text),
        "trustBoundaries": _trust_boundaries(fns),
        "invariants": _invariants(),
        "assumptions": _assumptions(fns, text),
    }
