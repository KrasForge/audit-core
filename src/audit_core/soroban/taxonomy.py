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
    Category(
        "reentrancy",
        "Cross-contract reentrancy",
        "high",
        "A contract updates its storage after invoking another contract (a token "
        "transfer or cross-contract call), so the callee can re-enter with stale "
        "state; checks-effects-interactions is violated.",
    ),
    Category(
        "oracle-validation",
        "Oracle / price-feed validation",
        "high",
        "A price or oracle read (e.g. a Reflector feed) is consumed without a "
        "staleness / timestamp / confidence check, so a stale or manipulated "
        "price can be acted on.",
    ),
    Category(
        "rounding-direction",
        "Rounding / precision direction",
        "medium",
        "Integer division on amount-like values runs with no explicit rounding "
        "direction, so truncation can favour the user and be farmed (share/asset "
        "conversions, fees).",
    ),
    Category(
        "vault-share-accounting",
        "Vault / share accounting",
        "high",
        "Share amounts are derived from a raw token balance rather than a tracked "
        "total, exposing the vault to the first-depositor / inflation attack when "
        "no minimum-liquidity or first-deposit guard is present.",
    ),
    Category(
        "token-compatibility",
        "Token compatibility",
        "medium",
        "Token decimals or scaling factors are hardcoded instead of read from the "
        "token contract, so a token with different precision is mispriced.",
    ),
    Category(
        "dos-griefing",
        "Denial of service / griefing",
        "medium",
        "An entrypoint iterates over a caller-controlled collection with no upper "
        "bound, so an attacker can grow the input until the call exceeds the "
        "resource budget and bricks the entrypoint for everyone.",
    ),
    Category(
        "emergency-pause",
        "Emergency pause / liveness",
        "medium",
        "A contract moves funds but ships no pause / guardian / circuit-breaker "
        "mechanism, so it cannot be stopped while an exploit is in progress.",
    ),
    Category(
        "signature-safety",
        "Signature safety / replay",
        "high",
        "A custom signature is verified (ed25519 / secp256k1) without binding a "
        "nonce, ledger, or expiration, so the signature can be replayed.",
    ),
    Category(
        "temporary-storage-critical",
        "Critical state in temporary storage",
        "high",
        "Balance / amount-like state is written to temporary() storage, which is "
        "evicted permanently on TTL lapse (unlike persistent state, which can be "
        "restored from archival), so accounting can silently reset.",
    ),
    Category(
        "mev-ordering",
        "MEV / ordering / slippage",
        "medium",
        "A swap or trade executes without a minimum-output / slippage bound or a "
        "deadline, so it can be sandwiched or filled at a stale price.",
    ),
    Category(
        "governance-flashloan",
        "Governance / flash-loan voting",
        "high",
        "Voting power is read from a spot token balance rather than a snapshot / "
        "lock at a past ledger, so power can be borrowed via a flash loan, used "
        "to vote, and repaid in the same transaction.",
    ),
    Category(
        "native-value-accounting",
        "Native / token value accounting",
        "high",
        "A contract takes custody of tokens through a deposit-shaped entrypoint "
        "but exposes no withdrawal path, so the funds are trapped.",
    ),
    Category(
        "weak-randomness",
        "Weak / manipulable randomness",
        "high",
        "A randomness-driven decision (winner pick, shuffle, lottery draw) is "
        "seeded from a ledger-level entropy source (timestamp or sequence "
        "number) with no VRF / commit-reveal marker, so the outcome can be "
        "predicted or nudged.",
    ),
    Category(
        "precision-loss",
        "Precision loss via truncating cast",
        "medium",
        "A narrowing 'as uN'/'as iN' cast truncates an amount-like i128 value "
        "with no checked try_from/try_into, silently dropping the high bits "
        "instead of surfacing the overflow.",
    ),
    Category(
        "storage-growth",
        "Unbounded persistent storage growth",
        "medium",
        "An exported function appends one caller-controlled element to a "
        "persistent Vec/collection per call with no size cap, so the "
        "collection grows without bound across calls until a later read "
        "exceeds the resource budget.",
    ),
    Category(
        "division-by-zero",
        "Division by an unguarded amount",
        "medium",
        "Amount-like division runs with no checked_div / non-zero guard in "
        "the enclosing function, so a degenerate (zero) denominator traps "
        "the call.",
    ),
)

CATEGORIES: dict[str, Category] = {c.id: c for c in _CATEGORIES}


def get(category_id: str) -> Category:
    """Return the category for *category_id*, raising KeyError if unknown."""
    return CATEGORIES[category_id]


def ids() -> list[str]:
    """All registered category ids, in taxonomy order."""
    return [c.id for c in _CATEGORIES]
