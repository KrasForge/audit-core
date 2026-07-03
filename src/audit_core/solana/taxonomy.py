"""Solana / Anchor vulnerability taxonomy.

The pack registers its own bug classes here rather than reusing the EVM
taxonomy: the account model makes most Solana bugs structurally different from
their EVM cousins. Detectors reference these categories by id so findings carry
a stable category tag, a default severity, and a short rationale, independent of
which detector produced them.

Kept as plain data (no engine imports) so the pack stays seamed from the EVM
phases.
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Category:
    """One Solana/Anchor vulnerability class."""

    id: str
    title: str
    default_severity: str  # "high" | "medium" | "low" | "info"
    summary: str
    references: list[str] = field(default_factory=list)


# Ordered roughly by prevalence in real Solana findings. Ids are stable and are
# what detectors emit; titles/severity may be tuned without breaking callers.
_CATEGORIES: tuple[Category, ...] = (
    Category(
        "missing-signer-check",
        "Missing signer check",
        "high",
        "An instruction acts on an account without verifying the required "
        "party actually signed the transaction.",
    ),
    Category(
        "missing-owner-check",
        "Missing owner / is_writable check",
        "high",
        "An account is used without confirming its owning program, or a "
        "mutated account is not required to be writable.",
    ),
    Category(
        "account-type-confusion",
        "Account type confusion (cosplay)",
        "high",
        "An account is deserialized as a type without validating its "
        "discriminator, letting one account type stand in for another.",
    ),
    Category(
        "arbitrary-cpi",
        "Arbitrary CPI / unchecked target program",
        "high",
        "A cross-program invocation targets a program id that is "
        "attacker-controllable or otherwise unchecked.",
    ),
    Category(
        "pda-seed-handling",
        "PDA seed collision and bump handling",
        "medium",
        "A program-derived address uses collidable seeds or an unchecked / "
        "non-canonical bump.",
    ),
    Category(
        "rent-and-revival",
        "Missing rent-exemption / close-then-reinit",
        "medium",
        "An account is left rent-payable, or a closed account can be revived "
        "and reinitialized.",
    ),
    Category(
        "duplicate-mutable-accounts",
        "Duplicate mutable accounts",
        "medium",
        "An instruction accepts the same account in two mutable positions "
        "without a distinctness check.",
    ),
    Category(
        "sysvar-spoofing",
        "Sysvar spoofing",
        "medium",
        "A sysvar (clock, rent, instructions) is accepted without checking it "
        "is the canonical address.",
    ),
    Category(
        "unchecked-math",
        "Unchecked integer math",
        "medium",
        "Arithmetic on lamports or token amounts runs without checked / "
        "saturating handling (release builds disable overflow checks).",
    ),
    Category(
        "missing-constraint",
        "Missing has_one / constraint validation",
        "medium",
        "A relationship that should be enforced with has_one or a constraint "
        "is not validated.",
    ),
)

CATEGORIES: dict[str, Category] = {c.id: c for c in _CATEGORIES}


def get(category_id: str) -> Category:
    """Return the category for *category_id*, raising KeyError if unknown."""
    return CATEGORIES[category_id]


def ids() -> list[str]:
    """All registered category ids, in taxonomy order."""
    return [c.id for c in _CATEGORIES]
