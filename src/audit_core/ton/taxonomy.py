"""TON (The Open Network) vulnerability taxonomy.

The pack registers its own bug classes here. The first block brings the pack
to parity with the common detector core shared with the rust_wasm/Stylus/
Soroban/Sway packs, tuned for TON/TVM idioms (`recv_internal`/`receive`,
`set_data()`/`self.field = ...`, `send_raw_message()`/`self.send(...)`); the
second block is TON-specific, covering the actor/message-passing surface that
has no analogue in the synchronous-call ecosystems: bounce handling, sender
verification, outbound message mode flags, and external-message replay
protection. Detectors reference these categories by id so findings carry a
stable category tag, a default severity, and a short rationale, independent of
which detector produced them.

Kept as plain data (no engine imports) so the pack stays seamed from the EVM
phases.
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Category:
    """One TON vulnerability class."""

    id: str
    title: str
    default_severity: str  # "high" | "medium" | "low" | "info"
    summary: str
    references: list[str] = field(default_factory=list)


# Ids are stable and are what detectors emit; titles/severity may be tuned
# without breaking callers.
_CATEGORIES: tuple[Category, ...] = (
    Category(
        "access-control",
        "Access control & authorization",
        "high",
        "A message entrypoint (recv_internal / Tact receive) mutates "
        "persistent contract state with no owner/admin authorization check.",
    ),
    Category(
        "input-validation",
        "Input validation",
        "medium",
        "An amount-like parameter is used to mutate state or send value with "
        "no zero/range validation.",
    ),
    Category(
        "oracle-validation",
        "Oracle / price-feed validation",
        "high",
        "A price or oracle feed is read without a staleness / confidence "
        "check or relies on a single source.",
    ),
    Category(
        "signature-safety",
        "Signature safety",
        "high",
        "A signature is verified without nonce, domain, or deadline binding, "
        "allowing replay or malleability.",
    ),
    Category(
        "upgrade-authority",
        "Upgrade / code-replacement authority",
        "high",
        "A set_code()/setCode() upgrade entrypoint is not gated by an "
        "owner/governance check.",
    ),
    Category(
        "token-compatibility",
        "Jetton / token compatibility",
        "medium",
        "Hardcoded Jetton decimals or scaling assumptions that break with a "
        "non-standard token.",
    ),
    Category(
        "unchecked-arithmetic",
        "Unchecked integer arithmetic",
        "medium",
        "Arithmetic on amount-like values runs with no muldiv/range guard, "
        "risking a wrong logical result (fee/share math) even though the TVM "
        "traps raw word-width overflow.",
    ),
    Category(
        "dos-griefing",
        "Denial of service & griefing",
        "medium",
        "Unbounded iteration (repeat/while/foreach) over caller-controlled "
        "input can exhaust the transaction's gas limit.",
    ),
    Category(
        "mev-ordering",
        "MEV / ordering / slippage & deadline",
        "medium",
        "A swap or trade lacks a minimum-output / slippage bound or a "
        "deadline.",
    ),
    Category(
        "governance-flashloan",
        "Governance / voting-power & flash-loan",
        "high",
        "Voting power is read from a spot Jetton balance rather than a "
        "snapshot or lock, enabling flash-loan governance attacks.",
    ),
    Category(
        "native-value-accounting",
        "Native TON value accounting",
        "high",
        "The contract accepts TON via msg_value but exposes no withdrawal "
        "path, trapping funds.",
    ),
    Category(
        "rounding-direction",
        "Rounding / precision-direction",
        "medium",
        "A division rounds in the user's favour where it should round "
        "against them.",
    ),
    Category(
        "vault-share-accounting",
        "Vault / share-accounting",
        "high",
        "Shares are derived from a raw balance or the first-depositor / "
        "inflation case is unguarded.",
    ),
    Category(
        "emergency-pause",
        "Emergency / pause & liveness",
        "medium",
        "No pause / stop mechanism protects fund-moving entrypoints.",
    ),
    Category(
        "reentrancy",
        "Cross-message state-commit ordering",
        "high",
        "An outbound message is sent before persistent storage is committed "
        "(set_data()/self.field = ...); TON's actor model processes messages "
        "one transaction at a time, but a subsequent inbound message "
        "(including a bounce) can still observe stale committed state.",
    ),
    Category(
        "missing-bounce-handling",
        "Missing bounce handling",
        "high",
        "A message is sent (send_raw_message()/self.send(...)) with no "
        "bounce/bounced() receiver handling anywhere in the contract, so a "
        "failed delivery is silently unhandled and value/state can be lost.",
    ),
    Category(
        "unchecked-sender",
        "Unchecked message sender",
        "high",
        "A state change or value send inside recv_internal has no "
        "sender_address/equal_slices verification, so the message sender's "
        "identity is never checked before acting on it.",
    ),
    Category(
        "improper-message-mode",
        "Improper outbound message mode",
        "medium",
        "A send_raw_message() call uses a mode literal that does not set bit "
        "2 (ignore errors during the action phase), so a failed send can "
        "leave the contract in an unrecoverable / stuck state.",
    ),
    Category(
        "replay-seqno",
        "Missing external-message replay protection",
        "high",
        "recv_external handling calls accept_message() with no seqno/nonce "
        "check beforehand, so any external message is accepted and can be "
        "replayed or forged.",
    ),
    Category(
        "weak-randomness",
        "Weak / manipulable randomness",
        "high",
        "A randomness-driven decision (winner/lottery/prize pick) is seeded "
        "from rand()/randomize()/now()/cur_lt() with no VRF/commit-reveal; "
        "TON's PRNG seed and transaction ordering are validator-controlled.",
    ),
    Category(
        "precision-loss",
        "Precision loss via a narrow-width coin/amount store",
        "medium",
        "A coin/amount value is serialized with a narrow fixed bit width "
        "(store_uint/load_uint or Tact's 'Int as uintN') instead of the "
        "Coins wire type, capping or truncating the value it can hold.",
    ),
    Category(
        "storage-growth",
        "Unbounded storage growth",
        "medium",
        "A message handler grows a persistent dict/map collection by one "
        "caller-controlled entry per call with no size cap.",
    ),
    Category(
        "division-by-zero",
        "Division by an unguarded coin/amount value",
        "medium",
        "A coin/amount division runs with no non-zero guard on the "
        "denominator, so a degenerate (zero) value throws the transaction.",
    ),
    Category(
        "unchecked-return",
        "Unchecked dict-lookup return",
        "medium",
        "A dict-getter's (udict_get?/idict_get?) found-flag is discarded or "
        "never checked, so a failed lookup's default value can be used as "
        "if it were found.",
    ),
)

CATEGORIES: dict[str, Category] = {c.id: c for c in _CATEGORIES}


def get(category_id: str) -> Category:
    """Return the category for *category_id*, raising KeyError if unknown."""
    return CATEGORIES[category_id]


def ids() -> list[str]:
    """All registered category ids, in taxonomy order."""
    return [c.id for c in _CATEGORIES]
