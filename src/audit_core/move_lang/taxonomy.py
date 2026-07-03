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
)

CATEGORIES: dict[str, Category] = {c.id: c for c in _CATEGORIES}


def get(category_id: str) -> Category:
    return CATEGORIES[category_id]


def ids() -> list[str]:
    return [c.id for c in _CATEGORIES]
