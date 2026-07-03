"""CosmWasm vulnerability taxonomy."""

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
        "missing-admin-auth",
        "Missing admin / authorization on execute",
        "high",
        "An execute handler performs a privileged action without checking the "
        "sender against an admin/owner.",
    ),
    Category(
        "migrate-auth",
        "migrate() authorization / unsafe migration",
        "high",
        "A migrate entry point runs without admin authorization or migrates "
        "state unsafely.",
    ),
    Category(
        "reply-reentrancy",
        "reply / sub-message reentrancy",
        "high",
        "State assumptions across sub-message reply handling can be violated by "
        "a re-entrant or interleaved message.",
    ),
    Category(
        "unbounded-iteration",
        "Unbounded iteration / gas exhaustion",
        "medium",
        "A loop over user-growable state can exhaust gas and brick the contract.",
    ),
    Category(
        "ibc-handling",
        "IBC packet replay / timeout / ack handling",
        "high",
        "An IBC entry point has replayable packets or missing timeout / ack "
        "handling.",
    ),
    Category(
        "funds-accounting",
        "Funds / BankMsg accounting error",
        "high",
        "Attached funds (info.funds) or BankMsg amounts are mishandled "
        "(over/under-payment, missing validation).",
    ),
    Category(
        "integer-overflow",
        "Integer overflow",
        "medium",
        "Unchecked arithmetic on balances/amounts (missing checked_* / Uint128 "
        "op guards).",
    ),
)

CATEGORIES: dict[str, Category] = {c.id: c for c in _CATEGORIES}


def get(category_id: str) -> Category:
    return CATEGORIES[category_id]


def ids() -> list[str]:
    return [c.id for c in _CATEGORIES]
