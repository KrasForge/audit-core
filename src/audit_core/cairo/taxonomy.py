"""Cairo / Starknet vulnerability taxonomy.

Registered by the pack rather than reusing the EVM taxonomy: felt arithmetic,
L1<->L2 messaging, account abstraction, and class-hash upgrades are the
distinctive Starknet bug classes. Detectors reference these by stable id.
"""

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
        "felt-overflow",
        "felt252 over/underflow and unsafe casts",
        "medium",
        "felt252 arithmetic wraps modulo the field prime and casts between felt "
        "and sized ints can truncate, differing from u256 expectations.",
    ),
    Category(
        "l1l2-message-replay",
        "L1->L2 message replay / unconsumed message",
        "high",
        "An L1<->L2 message can be replayed or is never consumed, or a "
        "nonce/consumption check is missing.",
    ),
    Category(
        "l1-handler-auth",
        "l1_handler authorization",
        "high",
        "An l1_handler entry point does not verify the L1 sender that is allowed "
        "to trigger it.",
    ),
    Category(
        "account-abstraction",
        "__validate__ / __execute__ gaps",
        "high",
        "An account contract's __validate__/__execute__ has a missing signature "
        "check, a validate/execute mismatch, or a fee bypass.",
    ),
    Category(
        "storage-collision",
        "Storage-var collision",
        "medium",
        "Manual storage addressing or component/mixin overlap causes two storage "
        "variables to share an address.",
    ),
    Category(
        "reentrancy",
        "Reentrancy via call_contract",
        "high",
        "State is written after an external call_contract without a reentrancy "
        "guard.",
    ),
    Category(
        "library-call-upgrade",
        "Unchecked library_call / class-hash upgrade",
        "high",
        "library_call or replace_class uses an attacker-influenced or "
        "unvalidated class hash, allowing an upgrade hijack.",
    ),
    Category(
        "oracle-validation",
        "Oracle / price-feed validation",
        "high",
        "A Pragma/Empiric oracle price is consumed with no staleness or "
        "confidence check (or a single source), so a stale/manipulated price "
        "drives value math.",
    ),
    Category(
        "arithmetic-precision",
        "u256 division / precision",
        "medium",
        "A u256/felt252 division is performed without proving the divisor is "
        "non-zero, risking a panic or truncation.",
    ),
    Category(
        "access-control",
        "Access control & authorization",
        "high",
        "An external function mutates privileged storage without a "
        "get_caller_address ownership check.",
    ),
    Category(
        "upgrade-authority",
        "Upgrade (replace_class) authority",
        "high",
        "replace_class is callable with no owner gate, letting anyone swap the "
        "contract code and storage layout.",
    ),
    Category(
        "reentrancy-callback",
        "Reentrancy via callback / hook",
        "high",
        "State is updated after a callback into an external contract (token "
        "receiver hook / on_* callback) with no reentrancy guard.",
    ),
    Category(
        "dos-griefing",
        "DoS & griefing (unbounded loop)",
        "medium",
        "A loop iterates over an attacker-growable length and can exceed the "
        "Starknet step limit, bricking the function.",
    ),
    Category(
        "rounding-direction",
        "Rounding / precision-direction",
        "medium",
        "Share/amount mul-div math has no explicit rounding direction; the "
        "default round-down can favor the user.",
    ),
    Category(
        "vault-share-accounting",
        "Vault / share-accounting",
        "high",
        "Shares are derived from the vault's raw token balance, enabling "
        "donation manipulation and first-depositor inflation.",
    ),
    Category(
        "signature-safety",
        "Signature safety (replay / domain)",
        "high",
        "An ECDSA signature is verified with no nonce or domain/chain-id "
        "binding, so it can be replayed.",
    ),
    Category(
        "token-compatibility",
        "Asset / token compatibility",
        "medium",
        "Amount scaling hardcodes 18 decimals instead of reading the token's "
        "decimals(), breaking non-standard Starknet ERC20s.",
    ),
    Category(
        "input-validation",
        "Input validation",
        "medium",
        "An external address parameter is stored without a zero-address / "
        "range check.",
    ),
    Category(
        "emergency-pause",
        "Emergency / pause & liveness",
        "medium",
        "A withdrawal path is gated behind a pause flag, so pausing can brick "
        "user exits and trap funds.",
    ),
    Category(
        "native-value-accounting",
        "Native-asset value accounting",
        "high",
        "ETH/STRK value is pulled into the contract without internal "
        "accounting, leaving funds unreconciled or trapped.",
    ),
    Category(
        "mev-ordering",
        "MEV / ordering / slippage & deadline",
        "medium",
        "A swap enforces no min-out slippage bound or deadline, exposing it to "
        "sequencer/sandwich MEV.",
    ),
    Category(
        "governance-flashloan",
        "Governance / voting-power & flash-loan",
        "high",
        "Voting weight is taken from a spot balance rather than a "
        "snapshot/lock, so a flash loan can swing a vote.",
    ),
    Category(
        "unchecked-syscall-result",
        "Unchecked syscall result",
        "medium",
        "A low-level Starknet syscall (call_contract / library_call / deploy / "
        "send_message_to_l1) has its SyscallResult discarded (let _ = ...), so a "
        "failed syscall is silently swallowed.",
    ),
)

CATEGORIES: dict[str, Category] = {c.id: c for c in _CATEGORIES}


def get(category_id: str) -> Category:
    return CATEGORIES[category_id]


def ids() -> list[str]:
    return [c.id for c in _CATEGORIES]
