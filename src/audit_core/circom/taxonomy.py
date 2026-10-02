"""Circom / ZK-circuit vulnerability taxonomy.

Shares no ids with the chain packs on purpose. Their categories describe a
*contract* — reentrancy, oracle validation, vault shares, MEV ordering — and a
constraint system has none of those: no calls, no state, no ordering, no
external world. What a circuit can get wrong is soundness (a witness the author
did not intend satisfies the constraints), completeness (an honest witness does
not), and the provenance of the key that verifies it.

Kept as plain data (no engine imports) so the pack stays seamed from the EVM
phases. Detectors reference these ids so a finding carries a stable category
tag independent of which detector produced it, and ``pack_bridge`` resolves the
human title from here.
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Category:
    """One Circom vulnerability class."""

    id: str
    title: str
    default_severity: str  # "high" | "medium" | "low" | "info"
    summary: str
    references: list[str] = field(default_factory=list)


_DOC = "https://github.com/trailofbits/circomspect/blob/main/doc/analysis_passes.md"

_CATEGORIES: tuple[Category, ...] = (
    Category(
        "under-constrained",
        "Under-constrained signal",
        "high",
        "A signal is assigned (`<--`) but no constraint binds it, so a prover "
        "running its own witness generator can set it freely and still satisfy "
        "the constraint system. The canonical ZK soundness bug.",
        [_DOC + "#under-constrained-signal"],
    ),
    Category(
        "assert-not-constraint",
        "assert() used as a constraint",
        "high",
        "`assert()` is evaluated during witness generation and emits no R1CS "
        "constraint. A prover that supplies its own witness ignores it "
        "entirely, so a check written only as an assert does not hold in the "
        "proof.",
    ),
    Category(
        "range-check-missing",
        "Missing range check",
        "high",
        "A signal reaches a comparator or bit decomposition with no bit-width "
        "bound, so a value at or beyond the field modulus aliases to a small "
        "one and the comparison decides the wrong way.",
        [_DOC + "#unconstrained-less-than"],
    ),
    Category(
        "unconstrained-division",
        "Unconstrained division",
        "high",
        "A signal assignment containing a division does not constrain the "
        "divisor to be non-zero, so the prover chooses the quotient.",
        [_DOC + "#unconstrained-division"],
    ),
    Category(
        "public-signal-binding",
        "Public signal not bound by the constraints",
        "high",
        "A signal declared public on `component main` is never constrained, so "
        "the verifier accepts any value for a public input the protocol treats "
        "as meaningful.",
    ),
    Category(
        "field-arithmetic",
        "Field arithmetic and comparison semantics",
        "medium",
        "Field elements wrap at the modulus and are normalised to "
        "`(-p/2, p/2]` before comparison, so ordinary arithmetic and "
        "comparison do not mean what they do over the integers.",
        [_DOC + "#field-element-arithmetic"],
    ),
    Category(
        "trusted-setup",
        "Trusted setup and verifying-key provenance",
        "high",
        "The proving system's soundness rests on the ceremony. A verifying key "
        "that does not correspond to the audited circuit, or a ceremony with no "
        "verifiable transcript, voids every proof the verifier accepts.",
    ),
    Category(
        "circuit-hygiene",
        "Unused or shadowed circuit declarations",
        "info",
        "Unused signals, unused parameters and shadowed variables. Rarely a bug "
        "by themselves, often the visible end of one.",
    ),
    Category(
        "analysis-degraded",
        "Circuit analysis degraded",
        "info",
        "Part of the circuit could not be analysed: an unresolved include, a "
        "parse failure, or a missing analyzer. Recorded so an incomplete run "
        "cannot read as a clean one.",
    ),
)

CATEGORIES: dict[str, Category] = {c.id: c for c in _CATEGORIES}

#: Pack category → the p3 ``circom_scan`` shape id it is reported under in
#: ``static-analysis.json``. The p3 ids follow the house `<domain>-<shape>`
#: convention every other ``*_scan`` detector uses; the pack ids are the
#: category names `pack_bridge` resolves titles from. One table so the shape
#: vocabulary is defined once — #3706's acceptance — and a check added to the
#: pack without a row here is not silently surfaced in p3 under an invented id.
#: (#3705)
SCAN_SHAPES: dict[str, str] = {
    "under-constrained": "circom-unconstrained-assignment",
    "assert-not-constraint": "circom-assert-not-constraint",
    "range-check-missing": "circom-missing-range-check",
    "unconstrained-division": "circom-unconstrained-division",
    "public-signal-binding": "circom-public-signal-unconstrained",
}


def ids() -> list[str]:
    """Every category id, in declaration order."""
    return [c.id for c in _CATEGORIES]


def get(category_id: str) -> Category | None:
    """The :class:`Category` for *category_id*, or None when unknown."""
    return CATEGORIES.get(category_id)


def default_severity(category_id: str) -> str:
    """Default severity for *category_id*, or ``"info"`` when unknown."""
    cat = CATEGORIES.get(category_id)
    return cat.default_severity if cat else "info"
