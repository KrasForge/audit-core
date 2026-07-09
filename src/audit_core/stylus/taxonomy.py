"""Arbitrum Stylus vulnerability taxonomy.

The pack registers its own bug classes here. The first block brings the pack to
parity with the common Rust-family detector core (shared with the
ink!/CosmWasm/rust_wasm/Soroban packs), tuned for ``stylus-sdk`` idioms; the
second block is Stylus-specific, covering the WASM/EVM-interop surface unique to
Arbitrum Stylus (the opt-in ``reentrant`` feature, raw calls into Solidity
contracts, manual storage-layout upgrades, and the ``#[payable]`` gate on
``msg::value()``). Detectors reference these categories by id so findings carry
a stable category tag, a default severity, and a short rationale, independent of
which detector produced them.

Kept as plain data (no engine imports) so the pack stays seamed from the EVM
phases.
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Category:
    """One Stylus vulnerability class."""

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
        "A state-mutating exported method has no caller/owner authorization "
        "check.",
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
        "A signature is verified without nonce, domain, or deadline binding, "
        "allowing replay or malleability.",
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
        "Hardcoded token decimals or assumptions that break with non-standard "
        "tokens.",
    ),
    Category(
        "unchecked-arithmetic",
        "Unchecked integer arithmetic",
        "medium",
        "Arithmetic on amount-like values runs without checked_/saturating_ "
        "handling (release builds disable overflow checks).",
    ),
    Category(
        "dos-griefing",
        "Denial of service & griefing",
        "medium",
        "Unbounded iteration over caller-controlled input or a panic that "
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
        "Native-asset (ETH) value accounting",
        "high",
        "The contract accepts native value but exposes no withdrawal path, "
        "trapping funds.",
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
        "Reentrancy (cross-contract call & callback)",
        "high",
        "An external call or callback is made before contract storage is "
        "updated.",
    ),
    Category(
        "reentrant-flag",
        "Reentrancy via the stylus-sdk `reentrant` feature",
        "high",
        "The stylus-sdk `reentrant` feature (off by default) is explicitly "
        "enabled and a method writes storage after an external call, so a "
        "reentrant callback observes stale state.",
    ),
    Category(
        "unchecked-interop-call",
        "Unchecked raw interop call",
        "medium",
        "A raw call()/delegate_call()/RawCall to another (often Solidity) "
        "contract has its result discarded, so a failed call is silently "
        "swallowed.",
    ),
    Category(
        "storage-layout-collision",
        "Storage layout collision risk",
        "medium",
        "A #[storage]/sol_storage! struct is combined with a manually "
        "implemented upgrade/proxy path; a reordered or retyped field collides "
        "with the prior storage layout.",
    ),
    Category(
        "msg-value-nonpayable",
        "msg::value() read in a non-payable method",
        "medium",
        "A method reads msg::value() but is not marked #[payable]; the SDK "
        "reverts any nonzero-value call before the body runs, so the value "
        "branch is dead code or a missing #[payable] bug.",
    ),
    Category(
        "weak-randomness",
        "Weak / manipulable randomness",
        "high",
        "A randomness-driven decision (winner/shuffle/lottery pick) is seeded "
        "from a manipulable block value (timestamp/number/hash) with no "
        "VRF/commit-reveal.",
    ),
    Category(
        "precision-loss",
        "Precision loss via truncating cast",
        "medium",
        "A truncating 'as uN'/'as iN' cast on an amount-like value is used "
        "instead of a checked try_from/try_into.",
    ),
    Category(
        "storage-growth",
        "Unbounded storage growth",
        "medium",
        "An exported method grows a persistent storage collection by one "
        "caller-controlled element per call with no size cap.",
    ),
    Category(
        "zero-address",
        "Unvalidated identity assignment (zero-address)",
        "high",
        "A caller-supplied value is assigned straight into an owner/admin/"
        "beneficiary/recipient/treasury/guardian storage slot with no zero/"
        "default-address check.",
    ),
    Category(
        "division-by-zero",
        "Division by an unguarded amount-like value",
        "medium",
        "An amount-like division runs with no checked_div/non-zero guard in "
        "the enclosing function.",
    ),
)

CATEGORIES: dict[str, Category] = {c.id: c for c in _CATEGORIES}


def get(category_id: str) -> Category:
    """Return the category for *category_id*, raising KeyError if unknown."""
    return CATEGORIES[category_id]


def ids() -> list[str]:
    """All registered category ids, in taxonomy order."""
    return [c.id for c in _CATEGORIES]
