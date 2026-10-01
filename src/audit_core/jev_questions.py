"""Typed-decision questions that more than one phase asks or reads. (#3710)

A question asked in one phase and read in another has to be defined once:
the decision record keys an answer on its question text, so two spellings of
"what kind of protocol is this?" would be two answers that a later phase
cannot find. Each block below names the rows of ``docs/jev-integration.md``
that share it. A block is self-contained, so a phase that adds one does not
touch another's.
"""

from __future__ import annotations

from audit_core.jev import Choice, Noul

# ── protocol type and category: rows 0.7, 1.2, 2.8 ─────────────────────────
#
# Row 0.7 (``target_profile.detect_protocol_type``) asks the Choice and row 1.2
# (``surface_scan._resolve_categories``) asks one Noul per bucket. Row 2.8
# (``threat_tooling._detect_protocol_types``) asks nothing: it reads both
# answers from ``jev-decisions.json`` by the question text below, which is why
# the text lives here rather than in either producer.
#
# The vocabularies are spelled out rather than imported: ``target_profile`` and
# ``surface_scan`` are the modules that ask these questions, so importing them
# here would make this module part of their import cycle. A test holds the two
# copies equal (tests/test_jev_p2.py).

#: ``target_profile._OBJECTIVE_MAP`` keys: the whole p0 protocol-type vocabulary.
PROTOCOL_TYPES: tuple[str, ...] = (
    "vault", "asset-management", "yield-aggregator", "yield-tokenization",
    "lending", "stablecoin", "amm", "orderbook-dex", "aggregator-router",
    "intents-solver", "perpetuals", "options-derivatives", "prediction-market",
    "staking", "liquid-staking", "restaking", "bridge", "governance",
    "dao-treasury", "wallet-multisig", "account-abstraction", "upgradeable",
    "hooks-plugins", "launchpad", "airdrop-distribution", "payments-streaming",
    "escrow", "token", "nft", "nft-marketplace", "rwa", "gaming", "oracle",
    "insurance", "zk", "new-deployment",
)

#: ``surface_scan.BUCKET_SIGNALS`` keys: the p1 protocol-category buckets.
PROTOCOL_CATEGORIES: tuple[str, ...] = (
    "vault-erc4626", "lending-cdp", "amm-dex", "staking-rewards",
    "bridge-messaging", "governance-timelock", "oracle-adapter",
    "account-abstraction", "hooks-plugins", "upgradeable-modular",
)

PROTOCOL_TYPE_NAME = "protocolType"

PROTOCOL_TYPE = Choice.of(
    "Which kind of protocol is this code? Judge from what the contracts do "
    "with value and state, not from names in comments or imports.",
    PROTOCOL_TYPES,
)

PROTOCOL_CATEGORY: dict[str, Noul] = {
    bucket: Noul(
        f"Does this code implement a {bucket} protocol surface (it holds the "
        f"state and the entry points of one), rather than merely calling or "
        f"mentioning one?")
    for bucket in PROTOCOL_CATEGORIES
}
