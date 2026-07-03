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
)

CATEGORIES: dict[str, Category] = {c.id: c for c in _CATEGORIES}


def get(category_id: str) -> Category:
    return CATEGORIES[category_id]


def ids() -> list[str]:
    return [c.id for c in _CATEGORIES]
