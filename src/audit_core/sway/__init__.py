"""Fuel Sway smart-contract audit pack.

Sway is a Rust/Solidity-inspired language compiled to the FuelVM. This makes
the pack a sibling of :mod:`audit_core.stylus` and :mod:`audit_core.soroban`:
it is closest to those two packs and borrows their seam almost verbatim -- its
own fingerprinting, taxonomy, detector registry, tool doctor, and artefact
templates, kept seamed from the EVM phases so it can later move behind the
domain-pack interface without a rewrite. Unlike Stylus/Soroban, Sway is not
Rust: its ABI (``abi Name { ... }``), storage (``storage { ... }`` +
``storage.x.read()``/``.write()``), and forwarded-coin model (``msg_amount()``/
``msg_asset_id()``) are FuelVM-native concepts with no direct Cargo/rustc
analogue, so this pack's own :mod:`audit_core.sway.source` scanner recovers
them directly rather than reusing the Rust-family parser. It does reuse the
shared Rust-family helpers in :mod:`audit_core.rust_wasm` (the generic
unchecked-arithmetic scanner and the ``integrations`` build/cargo-audit
wrappers, which drive the companion ``fuels-rs`` Rust test harness a
``forc new --with-tests`` project scaffolds) that the Stylus / Soroban packs
also build on.

This is deliberately seamed from the EVM phases and the other packs: the whole
pack is wired in through a single ``register()`` call in ``src/audit_core/cli.py``.
"""
