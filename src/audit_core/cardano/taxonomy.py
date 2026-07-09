"""Cardano (Aiken / eUTXO) vulnerability taxonomy.

The pack registers its own bug classes here rather than reusing the EVM or
account-based-chain taxonomy: a validator is a pure function of
``(datum, redeemer, script_context)`` with no implicit caller and no mutable
contract storage, so the whole bug surface is different. The first block
covers the eUTXO-specific classes that have no account-based analogue --
missing output/value checks, double satisfaction, unchecked minting policies,
unbounded datum/redeemer-driven iteration -- and the second block covers
classes that recur across chains but are re-cast for Aiken idioms (signer
checks via ``extra_signatories``, the transaction ``validity_range``, and so
on). Detectors reference these categories by id so findings carry a stable
category tag, a default severity, and a short rationale, independent of which
detector produced them.

Kept as plain data (no engine imports) so the pack stays seamed from the EVM
phases.
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Category:
    """One Cardano vulnerability class."""

    id: str
    title: str
    default_severity: str  # "high" | "medium" | "low" | "info"
    summary: str
    references: list[str] = field(default_factory=list)


# Ids are stable and are what detectors emit; titles/severity may be tuned
# without breaking callers.
_CATEGORIES: tuple[Category, ...] = (
    Category(
        "missing-value-check",
        "Missing output / continuing-value check",
        "high",
        "A spend validator never inspects the transaction outputs (or a "
        "continuing output's value), so an attacker-constructed transaction "
        "can redirect funds to an arbitrary address.",
    ),
    Category(
        "double-satisfaction",
        "Double satisfaction",
        "high",
        "A validator's logic can be satisfied once and used to authorize "
        "value movement for every script input sharing its credential in "
        "the same transaction, letting one redeemer justify multiple spends.",
    ),
    Category(
        "missing-signer-check",
        "Missing signer check",
        "high",
        "A privileged action has no must_be_signed_by / extra_signatories "
        "membership check, so any transaction (signed by anyone) can "
        "authorize it.",
    ),
    Category(
        "unbounded-datum",
        "Unbounded datum/redeemer-driven iteration",
        "medium",
        "Validator logic iterates an attacker-sized list sourced from the "
        "datum or redeemer with no length bound, risking an execution-unit "
        "budget blowout that bricks the UTXO.",
    ),
    Category(
        "unchecked-mint",
        "Unchecked minting policy",
        "high",
        "A mint handler places no constraint on the token name or quantity "
        "minted/burned under its policy id, so any asset name/amount can be "
        "forged under that policy.",
    ),
    Category(
        "arithmetic-overflow",
        "Unchecked / unbounded arithmetic",
        "medium",
        "Arithmetic on amount-like values runs with no explicit bound or "
        "sign guard; a crafted datum/redeemer value can drive a negative or "
        "out-of-range quantity into a Value or accounting field.",
    ),
    Category(
        "input-validation",
        "Input validation",
        "medium",
        "A datum/redeemer field is used with no zero/range validation "
        "before it drives value movement or state transition logic.",
    ),
    Category(
        "rounding-direction",
        "Rounding / precision-direction",
        "medium",
        "Integer division rounds in the counterparty's favour where it "
        "should round against them, and is farmable over repeated calls.",
    ),
    Category(
        "oracle-datum-staleness",
        "Oracle datum staleness",
        "high",
        "A price or timestamp carried in a reference-input datum is used "
        "with no freshness check against the transaction's validity range.",
    ),
    Category(
        "upgrade-authority",
        "Upgrade / governance authority",
        "high",
        "A manually-implemented script-hash/policy-id/admin swap is not "
        "gated by a signer or governance-token check.",
    ),
    Category(
        "unbounded-validity-range",
        "Unbounded validity range",
        "medium",
        "A datum/redeemer carries a deadline-shaped field that is never "
        "actually checked against the transaction's validity_range, leaving "
        "the time constraint unenforced.",
    ),
    Category(
        "missing-datum-check",
        "Missing continuing-output datum check",
        "high",
        "A state-machine validator checks a continuing output's value but "
        "never inspects its datum, so an attacker can rewrite the state "
        "the datum encodes on every transition.",
    ),
    Category(
        "dos-griefing",
        "Denial of service & griefing",
        "medium",
        "A handler iterates the transaction's own inputs/outputs/redeemers "
        "with no upper bound, letting an attacker grow the transaction until "
        "the validator exceeds its execution-unit budget.",
    ),
    Category(
        "division-by-zero",
        "Division by an unguarded amount-like value",
        "medium",
        "An amount-like division runs with no non-zero guard on the "
        "denominator, so a degenerate (zero) value aborts validation.",
    ),
    Category(
        "precision-loss",
        "Precision loss via divide-before-multiply",
        "medium",
        "A division on amount-like operands runs immediately before a "
        "multiplication, truncating precision that ordering the operations "
        "multiply-then-divide would have kept.",
    ),
    Category(
        "missing-value-conservation",
        "Missing value-conservation check",
        "high",
        "A spend/mint handler inspects outputs/mint structurally but never "
        "reads a specific value quantity off them, so a payout, deposit, or "
        "minted amount is not actually conserved.",
    ),
    Category(
        "reference-input-trust",
        "Unpinned reference-input trust",
        "high",
        "A handler reads a reference input's datum with no check that the "
        "reference input comes from the expected script/address, so a "
        "fabricated reference input can supply an attacker-chosen datum.",
    ),
    Category(
        "redeemer-datum-confusion",
        "Redeemer/datum type confusion via raw Data",
        "medium",
        "A handler uses a raw untyped Data parameter with no expect-cast to "
        "a concrete type before use, so a mismatched datum/redeemer shape "
        "is not caught.",
    ),
    Category(
        "mev-ordering",
        "MEV / missing slippage bound",
        "high",
        "A swap/order/trade validator settles a payout with no minimum-received "
        "/ slippage bound, so the trade can be sandwiched or reordered by a "
        "block producer to extract value from the trader.",
    ),
    Category(
        "weak-randomness",
        "Weak / manipulable randomness",
        "high",
        "A lottery/raffle/draw validator derives its outcome from a "
        "transaction-manipulable on-chain source (validity range, slot, "
        "own_ref, tx hash) with no commit-reveal or VRF, so the author can "
        "grind the result.",
    ),
    Category(
        "signature-safety",
        "Replayable signature (no freshness binding)",
        "high",
        "A raw ed25519/schnorr signature is verified with no nonce/counter/"
        "deadline/validity-range binding, so the same signature can be "
        "replayed to re-authorize the action in another transaction.",
    ),
    Category(
        "staking-control",
        "Unchecked staking / governance purpose",
        "high",
        "A non-spend purpose handler (withdraw/publish/vote) is trivially "
        "permissive, letting anyone withdraw rewards, (de)register or delegate "
        "the stake credential, or cast the script's governance vote.",
    ),
    Category(
        "output-address-check",
        "Value-checked but address-unchecked output",
        "high",
        "A spend handler constrains a continuing/payout output's value but "
        "never checks its destination address / payment credential, so the "
        "funds can be redirected to an attacker-chosen address.",
    ),
)

CATEGORIES: dict[str, Category] = {c.id: c for c in _CATEGORIES}


def get(category_id: str) -> Category:
    """Return the category for *category_id*, raising KeyError if unknown."""
    return CATEGORIES[category_id]


def ids() -> list[str]:
    """All registered category ids, in taxonomy order."""
    return [c.id for c in _CATEGORIES]
