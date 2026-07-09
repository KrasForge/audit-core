"""Arbitrum Stylus smart-contract audit pack.

Stylus contracts are Rust (using the ``stylus-sdk`` crate) compiled to WASM and
deployed on Arbitrum. This makes the pack a sibling of :mod:`audit_core.rust_wasm`
and :mod:`audit_core.soroban`: it is closest to those two Rust/Wasm packs and
borrows their seam almost verbatim -- its own fingerprinting, taxonomy, detector
registry, tool doctor, and artefact templates, kept seamed from the EVM phases so
it can later move behind the domain-pack interface without a rewrite. It reuses
the shared Rust-family helpers in :mod:`audit_core.rust_wasm` (``crates``,
``overflow``, ``cargo``, the ``integrations`` build/cargo-audit wrappers, and the
Kani harness generator) that the Solana / ink! / CosmWasm / Soroban packs also
build on.

This is deliberately seamed from the EVM phases and the other packs: the whole
pack is wired in through a single ``register()`` call in ``src/audit_core/cli.py``.
"""
