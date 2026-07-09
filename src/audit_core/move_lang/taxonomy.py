"""Move (Aptos / Sui) vulnerability taxonomy.

Move's linear/resource types make several EVM bug classes (reentrancy, arbitrary
storage writes) structurally impossible, so the pack registers its own classes
centred on access control, arithmetic, generics, resource handling, and (for
Sui) object ownership. Detectors reference these by stable id.
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Category:
    id: str
    title: str
    default_severity: str
    summary: str
    chain: str = "both"  # "aptos" | "sui" | "both"
    references: list[str] = field(default_factory=list)


_CATEGORIES: tuple[Category, ...] = (
    Category(
        "capability-leak",
        "Capability / access-control leak",
        "high",
        "A capability is stored or returned where it can be obtained and misused "
        "by an unauthorized caller.",
    ),
    Category(
        "arithmetic-overflow",
        "Arithmetic overflow / precision loss",
        "medium",
        "Unchecked arithmetic or a division-before-multiplication precision loss "
        "on value-carrying integers.",
    ),
    Category(
        "generic-type-confusion",
        "Generic type confusion",
        "high",
        "A generic instantiation (phantom type / witness) allows one type to "
        "stand in for another.",
    ),
    Category(
        "resource-leak",
        "Resource leak / missing acquires",
        "medium",
        "A resource is dropped or left dangling, or a function reads global "
        "storage without the required acquires.",
        chain="aptos",
    ),
    Category(
        "public-entry-exposure",
        "public entry over-exposure",
        "high",
        "A public entry function exposes a privileged operation without an "
        "adequate authorization check.",
    ),
    Category(
        "sui-object-ownership",
        "Sui object ownership / transfer bug",
        "high",
        "Shared vs. owned object confusion, an unintended public_transfer, or a "
        "wrapped-object escape.",
        chain="sui",
    ),
    Category(
        "economic-invariant",
        "Flash-loan-style economic bug",
        "medium",
        "An economic invariant can be broken within a single transaction "
        "(hot-potato / flash-loan-style flow).",
    ),
    Category(
        "oracle-validation",
        "Oracle / price-feed validation",
        "high",
        "A price/oracle value is read without a staleness or confidence check, "
        "or from a single source (e.g. Pyth get_price_unsafe).",
    ),
    Category(
        "precision-loss",
        "Precision / scaling in mul-div",
        "medium",
        "A multiply-then-divide on native-width integers without widening to "
        "u128 risks overflow or silent precision loss.",
    ),
    Category(
        "access-control",
        "Access control & authorization",
        "high",
        "A public(friend)/package function mutates privileged state without a "
        "signer or capability check.",
    ),
    Category(
        "upgrade-authority",
        "Upgrade / publish authority",
        "high",
        "A module-publish or upgrade-policy operation is reachable without an "
        "authorization check.",
    ),
    Category(
        "reentrancy",
        "Reentrancy / effect ordering",
        "high",
        "Borrowed state is updated after an external call "
        "(effects-after-interaction), or an acquires clause is missing.",
    ),
    Category(
        "dos-griefing",
        "DoS & griefing",
        "medium",
        "An unbounded loop or vector growth over caller-supplied data can "
        "exhaust gas and brick the operation.",
    ),
    Category(
        "rounding-direction",
        "Rounding / precision direction",
        "medium",
        "A conversion divides with no explicit rounding direction and may round "
        "in the user's favour.",
    ),
    Category(
        "vault-share-accounting",
        "Vault / share accounting",
        "high",
        "A share mint lacks an empty-vault branch (first-depositor / inflation "
        "attack) or coin-vs-balance accounting is mismatched.",
    ),
    Category(
        "signature-safety",
        "Signature safety",
        "high",
        "An ed25519/multisig verification lacks a nonce or domain binding and is "
        "replayable or malleable.",
    ),
    Category(
        "token-compatibility",
        "Asset / token compatibility",
        "medium",
        "Hardcoded decimals or Coin-standard assumptions break with "
        "non-standard or differently-scaled coin types.",
    ),
    Category(
        "input-validation",
        "Input validation",
        "medium",
        "An entry parameter is used without range/zero validation.",
    ),
    Category(
        "emergency-pause",
        "Emergency / pause & liveness",
        "medium",
        "A withdrawal path is gated by a pause flag, letting a guardian freeze "
        "user funds (or no pause/guardian exists at all).",
    ),
    Category(
        "native-value-accounting",
        "Native-asset value & resource leak",
        "high",
        "A Coin/Balance moved by value is not reconciled (deposited, merged, "
        "transferred, or destroyed), leaking the asset.",
    ),
    Category(
        "mev-ordering",
        "MEV / ordering / slippage",
        "high",
        "A swap has no minimum-output (slippage) bound or deadline and is "
        "exposed to sandwich/MEV ordering.",
    ),
    Category(
        "witness-ownership",
        "One-time-witness / object escape",
        "high",
        "A public function accepts a one-time-witness type without verifying it, "
        "or a Sui object is transferred outside its intended owner.",
        chain="sui",
    ),
    Category(
        "randomness-undergasing",
        "Randomness in public entry (undergasing)",
        "high",
        "An Aptos public entry function reads aptos_framework::randomness without "
        "the #[randomness] gate, so a caller can compose the call and abort on "
        "unfavourable outcomes (test-and-abort / undergasing).",
        chain="aptos",
    ),
)

CATEGORIES: dict[str, Category] = {c.id: c for c in _CATEGORIES}


def get(category_id: str) -> Category:
    return CATEGORIES[category_id]


def ids() -> list[str]:
    return [c.id for c in _CATEGORIES]
