"""Generic Rust/Wasm smart-contract vulnerability taxonomy.

The pack registers its own bug classes here. These are framework-agnostic
manifestations of the classic smart-contract weakness families as they appear
in Rust contracts compiled to Wasm (ink!, near-sdk, Substrate pallets, raw
wasm-bindgen). Detectors reference these categories by id so findings carry a
stable category tag, a default severity, and a short rationale, independent of
which detector produced them.

Kept as plain data (no engine imports) so the pack stays seamed.
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Category:
    """One rust_wasm vulnerability class."""

    id: str
    title: str
    default_severity: str  # "high" | "medium" | "low" | "info"
    summary: str
    references: list[str] = field(default_factory=list)


# Ids are stable and are what detectors emit; titles/severity may be tuned
# without breaking callers.
_CATEGORIES: tuple[Category, ...] = (
    Category(
        "oracle-validation",
        "Oracle / price-feed validation",
        "high",
        "A price or oracle feed is read without a staleness / confidence check "
        "or relies on a single source.",
    ),
    Category(
        "arithmetic-overflow",
        "Unchecked arithmetic / precision / casting",
        "medium",
        "Arithmetic or a narrowing cast on amount-like values runs without "
        "checked_/saturating handling (release builds disable overflow checks).",
    ),
    Category(
        "access-control",
        "Access control & authorization",
        "high",
        "A state-mutating exported function has no caller / owner authorization "
        "check.",
    ),
    Category(
        "upgrade-authority",
        "Upgrade / code-replacement authority",
        "high",
        "A code-replacement or upgrade entrypoint is not gated by an owner / "
        "governance check.",
    ),
    Category(
        "reentrancy",
        "Reentrancy (cross-contract call & callback)",
        "high",
        "An external call or callback is made before contract state is updated.",
    ),
    Category(
        "dos-griefing",
        "Denial of service & griefing",
        "medium",
        "Unbounded iteration over caller-controlled input or a panic/trap that "
        "aborts the whole transaction.",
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
        "signature-safety",
        "Signature safety",
        "high",
        "A signature is verified without nonce, domain, or deadline binding, "
        "allowing replay or malleability.",
    ),
    Category(
        "token-compatibility",
        "Asset / token compatibility",
        "medium",
        "Hardcoded token decimals or assumptions that break with non-standard "
        "tokens.",
    ),
    Category(
        "input-validation",
        "Input validation",
        "medium",
        "A parameter is used or stored without a zero / range validation.",
    ),
    Category(
        "emergency-pause",
        "Emergency / pause & liveness",
        "medium",
        "No pause / guardian mechanism protects fund-moving entrypoints (or a "
        "pause can brick withdrawals).",
    ),
    Category(
        "native-value-accounting",
        "Native-asset value accounting",
        "high",
        "The contract accepts native value but exposes no withdrawal path, "
        "trapping funds.",
    ),
    Category(
        "mev-ordering",
        "MEV / ordering / slippage & deadline",
        "medium",
        "A swap or trade lacks a minimum-output / slippage bound or a deadline.",
    ),
    Category(
        "governance-flashloan",
        "Governance / voting-power & flash-loan",
        "high",
        "Voting power is read from a spot balance rather than a snapshot or "
        "lock, enabling flash-loan governance attacks.",
    ),
    Category(
        "unchecked-call-result",
        "Unchecked external-call result",
        "medium",
        "A fallible external / cross-contract call (transfer, invoke, send) has "
        "its Result discarded (let _ = ...), so a failed call is silently "
        "swallowed and the contract proceeds as if it succeeded.",
    ),
    Category(
        "weak-randomness",
        "Weak / manipulable randomness",
        "high",
        "A randomness-driven decision (winner pick, shuffle, lottery draw) is "
        "derived from a block-level value (timestamp, block number, blockhash) "
        "with no VRF or commit-reveal, letting it be observed or nudged before "
        "the transaction lands.",
    ),
    Category(
        "precision-loss",
        "Precision loss via truncating cast",
        "medium",
        "A narrowing 'as uN'/'as iN' cast on an amount-like value silently "
        "drops the high bits instead of using a checked try_from/try_into.",
    ),
    Category(
        "storage-growth",
        "Unbounded storage growth",
        "medium",
        "An exported function grows a persistent collection by one "
        "caller-controlled element per call with no size cap, bricking a later "
        "read/iteration over it once it grows large enough.",
    ),
    Category(
        "zero-address",
        "Unvalidated identity assignment",
        "high",
        "A caller-supplied value is assigned straight into an "
        "owner/admin/beneficiary/recipient/treasury/guardian slot with no "
        "zero/default check, permanently bricking access or misrouting funds.",
    ),
    Category(
        "unsafe-code",
        "Undocumented unsafe block",
        "medium",
        "An 'unsafe' block (raw pointer deref, transmute, FFI) carries no "
        "'// SAFETY:' comment documenting the invariant it relies on.",
    ),
    Category(
        "division-by-zero",
        "Division by an unguarded amount-like value",
        "medium",
        "An amount-like division has no checked_div / non-zero guard in the "
        "enclosing function, so a degenerate (zero) denominator traps the call.",
    ),
)

CATEGORIES: dict[str, Category] = {c.id: c for c in _CATEGORIES}


def get(category_id: str) -> Category:
    """Return the category for *category_id*, raising KeyError if unknown."""
    return CATEGORIES[category_id]


def ids() -> list[str]:
    """All registered category ids, in taxonomy order."""
    return [c.id for c in _CATEGORIES]
