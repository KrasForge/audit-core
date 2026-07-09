"""Cardano (Aiken) smart-contract audit pack.

Aiken is a purpose-built language for Cardano on-chain validators, compiling
to Plutus Core / UPLC. This makes the pack a sibling of :mod:`audit_core.sway`,
:mod:`audit_core.stylus`, and :mod:`audit_core.soroban`: it is closest to those
three packs and borrows their seam almost verbatim -- its own fingerprinting,
taxonomy, detector registry, tool doctor, and artefact templates, kept seamed
from the EVM phases so it can later move behind the domain-pack interface
without a rewrite.

Unlike Stylus/Soroban (both Rust), Cardano is fundamentally not account-based:
it is an **eUTXO** chain. A validator is a pure function of
``(datum, redeemer, script_context)`` with no implicit ``msg.sender`` and no
mutable contract storage -- every fact a handler needs (who signed, what value
moves where, whether an input continues into a new UTXO) must be recovered by
hand from the transaction the validator is given. That is a fundamentally
different bug surface from an account-based ``fn transfer(&mut self, ...)``,
so this pack does **not** reuse the ``rust_wasm`` base the Rust-family packs
share: :mod:`audit_core.cardano.source` is its own from-scratch Aiken
(``.ak``) scanner, and :mod:`audit_core.cardano.integrations` wraps the
``aiken`` CLI directly through the shared, language-agnostic
:mod:`audit_core.runner` subprocess helper rather than any Cargo/rustc
tooling.

This is deliberately seamed from the EVM phases and the other packs: the whole
pack is wired in through a single ``register()`` call in ``src/audit_core/cli.py``.
"""
