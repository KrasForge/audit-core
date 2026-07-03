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
)

CATEGORIES: dict[str, Category] = {c.id: c for c in _CATEGORIES}


def get(category_id: str) -> Category:
    return CATEGORIES[category_id]


def ids() -> list[str]:
    return [c.id for c in _CATEGORIES]
