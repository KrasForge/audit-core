"""Soroban / Stellar threat-model (p2) artefact.

Mirrors the EVM phase-2 threat-modeling outputs for the seamed Soroban pack: it
produces a ``threat-model.json`` capturing the actors, trust boundaries,
security invariants, and environment assumptions an auditor needs before triage.
The content is *seeded from the fingerprint* -- it reuses
:func:`audit_core.soroban.fingerprint.run_fingerprint` (which recovers the
``#[contractimpl]`` functions, ``require_auth`` sites, storage tiers, the upgrade
flag, and cross-contract calls via :mod:`audit_core.soroban.source`) plus a
light raw-source scan for admin / custom-account / token / oracle signals.

Every trust boundary and invariant is tied to the pack taxonomy
(:mod:`audit_core.soroban.taxonomy`) so its ``category`` and ``severity`` stay a
single source of truth with the detectors that would falsify it. Soroban's
account-abstraction authorization model makes its manifestation structurally
distinct from EVM: actors are ``require_auth`` Address callers, the contract
admin, the ``update_current_contract_wasm`` upgrade authority, and custom-account
``__check_auth`` signers; trust boundaries are cross-contract clients / invokes,
the SEP-41 token contract, the instance / persistent / temporary storage tiers
and their TTL / archival semantics, the upgrade path, and (if present) oracle
sources; invariants are token value conservation, auth-on-every-mutation,
storage-entry liveness, i128 arithmetic bounds, admin-gated config, and no
unauthorized Wasm upgrade.

Detection is heuristic (regex over the recovered source); every ``applies``
signal is a lead, not ground truth.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from audit_core.soroban import source, taxonomy
from audit_core.soroban.detectors import SourceFile
from audit_core.soroban.fingerprint import run_fingerprint

# ── heuristic source signals ────────────────────────────────────────────────

# Admin / privileged-role storage and identity checks.
_ADMIN = re.compile(r"\b(admin|owner|governance|manager|authority)\b", re.IGNORECASE)

# Custom account (account-abstraction) contract implementing __check_auth.
_CHECK_AUTH = re.compile(r"\b__check_auth\b|CustomAccountInterface")

# SEP-41 token-contract usage (generated client / interface / transfer surface).
_TOKEN = re.compile(
    r"\bTokenClient\b|\bStellarAssetClient\b|token::Client|token_interface|"
    r"TokenInterface|\bsep_?41\b|\btransfer_from\b|\bIsSep41\b",
    re.IGNORECASE,
)

# Oracle / price-feed sources (Reflector is the canonical Soroban oracle).
_ORACLE = re.compile(
    r"\boracle\b|\breflector\b|\bpyth\b|price_feed|\bPriceData\b|lastprice",
    re.IGNORECASE,
)

# i128 amount arithmetic (Soroban's native token amount type).
_I128 = re.compile(r"\bi128\b")


def _uses_admin(text: str) -> bool:
    return bool(_ADMIN.search(text))


def _uses_check_auth(text: str) -> bool:
    return bool(_CHECK_AUTH.search(text))


def _uses_token(fp: dict[str, Any], text: str) -> bool:
    if bool(_TOKEN.search(text)):
        return True
    return any("token" in c.lower() for c in fp["crates"])


def _uses_oracle(fp: dict[str, Any], text: str) -> bool:
    if bool(_ORACLE.search(text)):
        return True
    return any(
        frag in c.lower() for c in fp["crates"] for frag in ("oracle", "reflector", "pyth")
    )


# ── record builders (tie severity to the pack taxonomy) ─────────────────────


def _boundary(
    bid: str,
    name: str,
    description: str,
    category: str,
    *,
    present: bool,
    targets: list[str] | None = None,
) -> dict[str, Any]:
    """One trust boundary, tied to a taxonomy category."""
    cat = taxonomy.get(category)
    record: dict[str, Any] = {
        "id": bid,
        "name": name,
        "description": description,
        "category": category,
        "categoryTitle": cat.title,
        "severity": cat.default_severity,
        "present": present,
    }
    if targets is not None:
        record["targets"] = targets
    return record


def _invariant(
    inv_id: str, statement: str, category: str, *, applies: bool,
) -> dict[str, Any]:
    """One invariant, tied to a taxonomy category (severity reused)."""
    cat = taxonomy.get(category)
    return {
        "id": inv_id,
        "statement": statement,
        "category": category,
        "severity": cat.default_severity,
        "applies": applies,
    }


# ── section derivations ─────────────────────────────────────────────────────


def _derive_actors(fp: dict[str, Any], text: str) -> list[dict[str, Any]]:
    """Actors that hold privilege in the Soroban authorization model."""
    actors: list[dict[str, Any]] = []

    gated = sorted({f["name"] for f in fp["functions"] if f["requiresAuth"]})
    actors.append({
        "id": "authorized-caller",
        "name": "authorized Address caller",
        "kind": "require-auth-caller",
        "description": (
            "An Address whose signature is enforced by require_auth / "
            "require_auth_for_args before a function acts on its behalf."
        ),
        "powers": gated,
    })

    if _uses_admin(text):
        actors.append({
            "id": "contract-admin",
            "name": "contract admin",
            "kind": "admin",
            "description": (
                "The privileged principal stored in instance storage and "
                "compared against the caller to gate admin-only configuration."
            ),
        })

    if fp["upgradeable"]:
        actors.append({
            "id": "upgrade-authority",
            "name": "upgrade authority",
            "kind": "upgrade-authority",
            "description": (
                "The principal permitted to call "
                "update_current_contract_wasm, replacing the contract's code "
                "and thus all future logic and state interpretation."
            ),
        })

    if _uses_check_auth(text):
        actors.append({
            "id": "custom-account-signer",
            "name": "custom-account __check_auth signer",
            "kind": "custom-account-signer",
            "description": (
                "The signer(s) a custom-account contract's __check_auth "
                "verifies; their key set defines who can authorize the account."
            ),
        })

    return actors


def _derive_trust_boundaries(fp: dict[str, Any], text: str) -> list[dict[str, Any]]:
    """External-code / data trust boundaries the contract crosses."""
    boundaries: list[dict[str, Any]] = []

    boundaries.append(_boundary(
        "cross-contract",
        "cross-contract invocations",
        "Cross-contract calls made via generated clients or invoke_contract. "
        "The callee id must be pinned / validated and its return value checked "
        "rather than trusted.",
        "unsafe-cross-contract",
        present=fp["crossContractCalls"] > 0,
    ))

    boundaries.append(_boundary(
        "token-contract",
        "SEP-41 token contract",
        "The SEP-41 token contract invoked for transfers / balances. Its "
        "interface and authorization semantics live outside this contract's "
        "trust boundary and its results must be validated.",
        "unsafe-cross-contract",
        present=_uses_token(fp, text),
    ))

    tiers = fp["storageTiers"]
    boundaries.append(_boundary(
        "storage-tiers",
        "instance / persistent / temporary storage & archival",
        "The tiered ledger storage (instance, persistent, temporary). Each "
        "entry carries a TTL and can be archived; a read after expiry returns "
        "absent, so liveness spans this boundary. "
        f"(tiers touched: {', '.join(tiers) or 'none'}).",
        "storage-ttl-archival",
        present=bool(tiers),
        targets=tiers,
    ))

    boundaries.append(_boundary(
        "upgrade-path",
        "Wasm upgrade path",
        "The update_current_contract_wasm migration path. Crossing it without "
        "an authorization gate or version check hands over the whole contract.",
        "upgrade-authority",
        present=fp["upgradeable"],
    ))

    if _uses_oracle(fp, text):
        boundaries.append(_boundary(
            "oracle-source",
            "oracle price source",
            "An external oracle / price-feed contract (e.g. Reflector). Prices "
            "are attacker-influenceable across this boundary and must be "
            "staleness- and sanity-checked before they move value.",
            "unsafe-cross-contract",
            present=True,
        ))

    return boundaries


def _derive_invariants(fp: dict[str, Any], text: str) -> list[dict[str, Any]]:
    """Security invariants (tied to taxonomy), seeded from the fingerprint."""
    has_fns = bool(fp["functions"])
    tiers = fp["storageTiers"]
    return [
        _invariant(
            "inv-value-conservation",
            "XLM / token value is conserved across a call: no path mints or "
            "burns balances implicitly, and i128 amount arithmetic neither "
            "overflows nor underflows to fabricate value.",
            "unchecked-arithmetic",
            applies=_uses_token(fp, text) or bool(_I128.search(text)),
        ),
        _invariant(
            "inv-auth-on-mutation",
            "Every function that mutates state or moves value on behalf of an "
            "Address calls require_auth / require_auth_for_args on that "
            "Address, so no caller can act as another party.",
            "missing-require-auth",
            applies=has_fns,
        ),
        _invariant(
            "inv-storage-liveness",
            "Persistent / temporary storage entries have their TTL extended on "
            "access so a live entry is never archived and read back as absent, "
            "silently resetting state.",
            "storage-ttl-archival",
            applies=bool(tiers),
        ),
        _invariant(
            "inv-i128-arithmetic-bounds",
            "All i128 amount / balance arithmetic stays within type bounds via "
            "checked_/saturating operations; release builds disable overflow "
            "checks, so an unguarded add/sub/mul on value must not wrap.",
            "unchecked-arithmetic",
            applies=bool(_I128.search(text)),
        ),
        _invariant(
            "inv-admin-gated-config",
            "Admin-only configuration is mutated only after the stored admin "
            "identity is compared against the authorized caller.",
            "admin-access-control",
            applies=_uses_admin(text),
        ),
        _invariant(
            "inv-no-unauthorized-upgrade",
            "update_current_contract_wasm is reachable only behind an "
            "authorization gate, so no unauthorized party can swap the "
            "contract code.",
            "upgrade-authority",
            applies=fp["upgradeable"],
        ),
    ]


def _derive_assumptions(fp: dict[str, Any], text: str) -> list[dict[str, Any]]:
    """Environment assumptions the invariants rely on."""
    assumptions: list[dict[str, Any]] = [
        {
            "id": "a-require-auth",
            "statement": "require_auth authorizes the specific Address and "
                         "argument set of the call; a missing require_auth on a "
                         "state-mutating function is exploitable.",
            "enforcedInCode": fp["auth"]["requireAuthSites"] > 0,
        },
        {
            "id": "a-storage-ttl",
            "statement": "Persistent / temporary entries must have their TTL "
                         "bumped on use; the host archives expired entries and "
                         "reads them back as absent.",
            "enforcedInCode": bool(fp["storageTiers"]),
        },
        {
            "id": "a-overflow-checks",
            "statement": "Release (wasm) builds compile with overflow checks "
                         "disabled, so i128 amount arithmetic must use "
                         "checked_/saturating helpers.",
            "enforcedInCode": "checked_" in text or "saturating_" in text,
        },
    ]

    if fp["upgradeable"]:
        assumptions.append({
            "id": "a-upgrade-gate",
            "statement": "The Wasm upgrade entrypoint is gated by an admin / "
                         "authorization check and a migration version guard.",
            "enforcedInCode": False,
        })

    return assumptions


def run_threat_model(
    program_dir: Path,
    *,
    sources: list[SourceFile] | None = None,
) -> dict[str, Any]:
    """Build the Soroban p2 threat-model artefact dict for *program_dir*.

    Reads every ``.rs`` file under *program_dir* (or uses *sources* when
    provided, e.g. from tests), seeds from
    :func:`audit_core.soroban.fingerprint.run_fingerprint`, and returns a dict
    with ``actors``, ``trustBoundaries``, ``invariants``, and ``assumptions``
    plus fingerprint provenance (``protocol`` / ``framework`` / ``contract``).
    """
    program_dir = Path(program_dir).resolve()
    if sources is None:
        sources = source.load_contract(program_dir)
    text = source.joined_text(sources)
    fp = run_fingerprint(program_dir)

    contracts = fp["contracts"]
    return {
        "protocol": fp["protocol"],
        "framework": fp["framework"],
        "contract": contracts[0] if contracts else "",
        "actors": _derive_actors(fp, text),
        "trustBoundaries": _derive_trust_boundaries(fp, text),
        "invariants": _derive_invariants(fp, text),
        "assumptions": _derive_assumptions(fp, text),
        "notes": fp["notes"],
    }
