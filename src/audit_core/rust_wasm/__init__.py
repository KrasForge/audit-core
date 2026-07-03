"""Shared Rust -> Wasm/SBF support for the Rust-family packs.

Solana, CosmWasm, and ink! all compile Rust to Wasm or SBF, so they share real
infrastructure: cargo build orchestration, cargo-audit (RustSec) advisories,
integer-overflow / ``checked_*`` analysis, and crate-dependency fingerprinting.
Factoring it here keeps those three packs from duplicating the same helpers, per
the "Rust sub-family" note in docs/multi-ecosystem-roadmap.md.

Nothing here imports a specific pack; the packs import these helpers.
"""
