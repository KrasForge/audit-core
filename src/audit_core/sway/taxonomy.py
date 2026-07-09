"""Fuel Sway vulnerability taxonomy.

The pack registers its own bug classes here. The first block brings the pack
to parity with the common Rust-family detector core (shared with the
rust_wasm/Stylus/Soroban packs), tuned for Sway idioms (``abi``/``impl``,
``storage.x.read()``/``.write()``, ``msg_sender()``); the second block is
Sway-specific, covering the FuelVM surface unique to Sway: the
``#[storage(read)]``/``#[storage(write)]`` attribute contract, the forwarded-coin
model (``msg_amount()``/``msg_asset_id()``), predicate spendability, and the
``transfer``/``force_transfer_to_contract`` asset-movement primitives. Detectors
reference these categories by id so findings carry a stable category tag, a
default severity, and a short rationale, independent of which detector
produced them.

Kept as plain data (no engine imports) so the pack stays seamed from the EVM
phases.
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Category:
    """One Sway vulnerability class."""

    id: str
    title: str
    default_severity: str  # "high" | "medium" | "low" | "info"
    summary: str
    references: list[str] = field(default_factory=list)


# Ids are stable and are what detectors emit; titles/severity may be tuned
# without breaking callers.
_CATEGORIES: tuple[Category, ...] = (
    Category(
        "access-control",
        "Access control & authorization",
        "high",
        "An exported ABI method mutates contract storage with no caller/owner "
        "authorization check.",
    ),
    Category(
        "input-validation",
        "Input validation",
        "medium",
        "An amount-like exported parameter is used with no zero/range "
        "validation.",
    ),
    Category(
        "oracle-validation",
        "Oracle / price-feed validation",
        "high",
        "A price or oracle feed is read without a staleness / confidence check "
        "or relies on a single source.",
    ),
    Category(
        "signature-safety",
        "Signature safety",
        "high",
        "A signature is recovered/verified without nonce, domain, or deadline "
        "binding, allowing replay or malleability.",
    ),
    Category(
        "upgrade-authority",
        "Upgrade / proxy authority",
        "high",
        "A manually-implemented upgrade or proxy-admin entrypoint is not gated "
        "by an owner/governance check.",
    ),
    Category(
        "token-compatibility",
        "Asset / token compatibility",
        "medium",
        "Hardcoded asset decimals or scaling assumptions that break with "
        "non-standard SRC-20 tokens.",
    ),
    Category(
        "unchecked-arithmetic",
        "Unchecked integer arithmetic",
        "medium",
        "Arithmetic on amount-like values runs with no checked_/saturating "
        "handling.",
    ),
    Category(
        "dos-griefing",
        "Denial of service & griefing",
        "medium",
        "Unbounded iteration over caller-controlled input or a revert that "
        "aborts the whole call.",
    ),
    Category(
        "mev-ordering",
        "MEV / ordering / slippage & deadline",
        "medium",
        "A swap or trade lacks a minimum-output / slippage bound or a "
        "deadline.",
    ),
    Category(
        "governance-flashloan",
        "Governance / voting-power & flash-loan",
        "high",
        "Voting power is read from a spot balance rather than a snapshot or "
        "lock, enabling flash-loan governance attacks.",
    ),
    Category(
        "native-value-accounting",
        "Native-asset (forwarded coin) value accounting",
        "high",
        "The contract accepts forwarded coins via msg_amount() but exposes no "
        "withdrawal path, trapping funds.",
    ),
    Category(
        "rounding-direction",
        "Rounding / precision-direction",
        "medium",
        "A division rounds in the user's favour where it should round against "
        "them.",
    ),
    Category(
        "vault-share-accounting",
        "Vault / share-accounting",
        "high",
        "Shares are derived from a raw balance or the first-depositor / "
        "inflation case is unguarded.",
    ),
    Category(
        "emergency-pause",
        "Emergency / pause & liveness",
        "medium",
        "No pause / guardian mechanism protects fund-moving entrypoints.",
    ),
    Category(
        "reentrancy",
        "Reentrancy (cross-contract abi() call & callback)",
        "high",
        "An external abi() call is made before contract storage is updated.",
    ),
    Category(
        "missing-storage-attr",
        "Missing #[storage(write)] attribute",
        "medium",
        "A function writes contract storage (storage.x.write(...) or "
        "equivalent) but its attribute list carries no #[storage(write)].",
    ),
    Category(
        "unchecked-msg-asset",
        "Unchecked forwarded asset id",
        "high",
        "A function reads msg_amount() without asserting msg_asset_id(), so it "
        "accepts payment in any asset the caller chooses to forward.",
    ),
    Category(
        "predicate-auth",
        "Predicate spendable by anyone",
        "high",
        "A predicate main() returns spendability with no signature/owner/b256 "
        "check, so the guarded UTXO is spendable by anyone.",
    ),
    Category(
        "unchecked-transfer",
        "Unchecked transfer",
        "medium",
        "A transfer()/force_transfer_to_contract() call runs with no "
        "precondition check earlier in the function, so its amount is "
        "effectively unvalidated.",
    ),
    Category(
        "weak-randomness",
        "Weak / manipulable randomness",
        "high",
        "A randomness-driven decision (winner/shuffle/lottery pick) is seeded "
        "from a block-level value (height/timestamp) with no VRF/commit-reveal.",
    ),
    Category(
        "precision-loss",
        "Precision loss via truncating cast",
        "medium",
        "A narrowing 'as uN' cast truncates an amount-like value with no "
        "checked try_from conversion or bounds check.",
    ),
    Category(
        "storage-growth",
        "Unbounded storage growth",
        "medium",
        "An exported method grows a StorageVec by one caller-controlled "
        "element per call with no size cap.",
    ),
    Category(
        "zero-address",
        "Unvalidated identity assignment (zero-address)",
        "high",
        "A caller-supplied value is written into an owner/admin/beneficiary/"
        "recipient/treasury/guardian storage slot with no zero-identity check.",
    ),
    Category(
        "division-by-zero",
        "Division by an unguarded amount-like value",
        "medium",
        "An amount-like division runs with no non-zero guard on the "
        "denominator, so a degenerate (zero) value traps the call.",
    ),
)

CATEGORIES: dict[str, Category] = {c.id: c for c in _CATEGORIES}


def get(category_id: str) -> Category:
    """Return the category for *category_id*, raising KeyError if unknown."""
    return CATEGORIES[category_id]


def ids() -> list[str]:
    """All registered category ids, in taxonomy order."""
    return [c.id for c in _CATEGORIES]
