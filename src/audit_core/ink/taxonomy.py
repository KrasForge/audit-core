"""ink! vulnerability taxonomy."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Category:
    id: str
    title: str
    default_severity: str
    summary: str
    references: list[str] = field(default_factory=list)


_CATEGORIES: tuple[Category, ...] = (
    Category(
        "cross-contract-reentrancy",
        "Cross-contract reentrancy",
        "high",
        "State is written after an external cross-contract call without a "
        "reentrancy guard, letting the callee re-enter.",
    ),
    Category(
        "integer-overflow",
        "Integer overflow",
        "medium",
        "Unchecked arithmetic on value-carrying integers; release builds may "
        "disable overflow checks, so wrapping is silent.",
    ),
    Category(
        "missing-access-control",
        "Missing access control on #[ink(message)]",
        "high",
        "A privileged message mutates state or funds without a caller/owner "
        "check.",
    ),
    Category(
        "storage-exhaustion",
        "Storage exhaustion / trapping",
        "medium",
        "Unbounded storage growth or iteration over an unbounded collection can "
        "trap the contract (DoS).",
    ),
    Category(
        "unchecked-call-result",
        "Unchecked cross-contract call result",
        "medium",
        "The Result of a cross-contract call is ignored instead of being "
        "error-checked.",
    ),
    Category(
        "oracle-validation",
        "Oracle / price-feed validation",
        "medium",
        "An oracle/price read is used without a staleness or confidence check "
        "(single-source, possibly stale price).",
    ),
    Category(
        "arithmetic-precision",
        "Arithmetic precision / narrowing cast",
        "medium",
        "A narrowing integer cast (as u8/u16/u32/u64) may silently truncate a "
        "value-carrying amount; use checked conversion.",
    ),
    Category(
        "caller-authorization",
        "Caller authorization on value-moving messages",
        "high",
        "A mutating message moves funds or mints/burns tokens without a caller "
        "authorization check.",
    ),
    Category(
        "upgrade-authority",
        "Upgrade (set_code_hash) authority",
        "high",
        "set_code_hash is reachable from a message with no owner/admin gate, so "
        "anyone can replace the contract code.",
    ),
    Category(
        "external-call-ordering",
        "Interaction before effect on native transfer",
        "high",
        "A message sends native value with env().transfer and only afterwards "
        "updates balances (checks-effects-interactions violation).",
    ),
    Category(
        "dos-griefing",
        "DoS & griefing via loop over external effects",
        "medium",
        "A fallible external effect inside a loop lets one failure trap the whole "
        "transaction, and is unbounded over caller input.",
    ),
    Category(
        "rounding-direction",
        "Rounding / precision-direction",
        "low",
        "Integer division without a rounding-direction guard may round in the "
        "user's favor rather than the protocol's.",
    ),
    Category(
        "vault-share-accounting",
        "Vault / share-accounting",
        "high",
        "Share math derived from the raw vault balance is exposed to the "
        "first-depositor / donation inflation attack.",
    ),
    Category(
        "signature-safety",
        "Signature safety (replay / domain)",
        "high",
        "Signature verification without a nonce/domain binding is replayable and "
        "may be malleable.",
    ),
    Category(
        "token-compatibility",
        "Asset / token compatibility",
        "low",
        "Hardcoded token decimals assume 18-decimal PSP22 tokens; non-standard "
        "tokens are mis-scaled.",
    ),
    Category(
        "input-validation",
        "Input validation",
        "medium",
        "An AccountId parameter is stored without a zero-address / range "
        "validation check.",
    ),
    Category(
        "emergency-pause",
        "Emergency / pause & liveness",
        "medium",
        "A pause switch gates user withdrawals, so a pause can brick the exit "
        "path and trap funds.",
    ),
    Category(
        "native-value-accounting",
        "Native-asset value accounting",
        "medium",
        "A payable message ignores transferred_value(), so received native value "
        "is unaccounted and may be trapped.",
    ),
    Category(
        "mev-ordering",
        "MEV / ordering — slippage & deadline",
        "medium",
        "A swap message has no min-output/slippage bound or deadline and can be "
        "sandwiched.",
    ),
    Category(
        "governance-flashloan",
        "Governance / voting-power & flash-loan",
        "high",
        "Voting power read from a spot balance rather than a snapshot/lock is "
        "exploitable with a flash loan.",
    ),
    Category(
        "allow-reentry-flag",
        "CallFlags::ALLOW_REENTRY enabled",
        "high",
        "A cross-contract call sets CallFlags::ALLOW_REENTRY / "
        "set_allow_reentry(true), re-enabling reentrancy that ink! disables by "
        "default and re-opening the contract to reentrant calls.",
    ),
    Category(
        "weak-randomness",
        "Weak / manipulable randomness",
        "high",
        "A randomness-driven decision (winner pick, shuffle, lottery draw) is "
        "seeded from a manipulable block value (block_timestamp/block_number) "
        "with no VRF/commit-reveal marker.",
    ),
    Category(
        "zero-address",
        "Unvalidated identity assignment (zero-address)",
        "high",
        "A caller-supplied value is assigned straight into an owner/admin/"
        "beneficiary/recipient/treasury/guardian storage slot with no zero/"
        "default-AccountId check.",
    ),
    Category(
        "division-by-zero",
        "Division by zero",
        "medium",
        "An amount-like division has no checked_div / non-zero guard in the "
        "enclosing message; a degenerate (zero) denominator traps the call.",
    ),
)

CATEGORIES: dict[str, Category] = {c.id: c for c in _CATEGORIES}


def get(category_id: str) -> Category:
    return CATEGORIES[category_id]


def ids() -> list[str]:
    return [c.id for c in _CATEGORIES]
