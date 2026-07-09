"""Soroban / Stellar vulnerability taxonomy.

The pack registers its own bug classes here rather than reusing the EVM or
Solana taxonomy: Soroban's authorization model (``require_auth``), its tiered
storage with time-to-live / archival semantics, and its contract-upgrade path
make most Soroban bugs structurally distinct. Detectors reference these
categories by id so findings carry a stable category tag, a default severity,
and a short rationale, independent of which detector produced them.

Kept as plain data (no engine imports) so the pack stays seamed from the EVM
phases. This is the starter set for the scaffold; more classes land with the
concrete detectors.
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Category:
    """One Soroban vulnerability class."""

    id: str
    title: str
    default_severity: str  # "high" | "medium" | "low" | "info"
    summary: str
    references: list[str] = field(default_factory=list)


# Ordered roughly by prevalence in real Soroban findings. Ids are stable and are
# what detectors emit; titles/severity may be tuned without breaking callers.
_CATEGORIES: tuple[Category, ...] = (
    Category(
        "missing-require-auth",
        "Missing require_auth authorization",
        "high",
        "A contract function mutates state or moves value on behalf of an "
        "address without calling require_auth / require_auth_for_args on that "
        "address, so any caller can act as it.",
    ),
    Category(
        "storage-ttl-archival",
        "Storage TTL / archival handling",
        "medium",
        "Persistent or temporary storage is written without extending its "
        "time-to-live, so an entry can expire or be archived and read back as "
        "absent, silently resetting state.",
    ),
    Category(
        "unchecked-arithmetic",
        "Unchecked integer arithmetic",
        "medium",
        "Arithmetic on token amounts or balances runs without checked / "
        "saturating handling, overflowing or underflowing on release builds.",
    ),
    Category(
        "unsafe-cross-contract",
        "Unsafe cross-contract invocation",
        "high",
        "A cross-contract call targets a contract id that is caller-controlled "
        "or otherwise unvalidated, or trusts its return value without checks.",
    ),
    Category(
        "upgrade-authority",
        "Upgrade authority & Wasm migration",
        "high",
        "update_current_contract_wasm is reachable without an authorization "
        "gate, or a migration reinterprets stored state without a version "
        "check, letting an attacker swap the contract code.",
    ),
    Category(
        "admin-access-control",
        "Admin / access control",
        "high",
        "A privileged function reads or mutates admin-only state with no admin "
        "identity check (no stored admin compared against the caller).",
    ),
    Category(
        "input-validation",
        "Input validation",
        "medium",
        "Externally supplied arguments (amounts, addresses, indices) are used "
        "without bounds, non-zero, or self-transfer validation.",
    ),
    Category(
        "unsafe-storage-key",
        "Unsafe / colliding storage key",
        "medium",
        "A storage entry is keyed by a raw attacker-influenceable value (a bare "
        "integer / Symbol argument) rather than a typed DataKey enum, so keys "
        "from different namespaces can collide and overwrite each other.",
    ),
)

CATEGORIES: dict[str, Category] = {c.id: c for c in _CATEGORIES}


def get(category_id: str) -> Category:
    """Return the category for *category_id*, raising KeyError if unknown."""
    return CATEGORIES[category_id]


def ids() -> list[str]:
    """All registered category ids, in taxonomy order."""
    return [c.id for c in _CATEGORIES]
