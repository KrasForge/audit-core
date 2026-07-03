"""ink! support (seamed pack).

Self-contained modules for auditing ink! contracts: Rust plus the ink! macro
framework, compiled to Wasm on Substrate's pallet-contracts. The smallest of the
supported ecosystems with the least-mature tooling, so this pack leans on
methodology and custom detectors more than on wrapping analyzers. Shares the
Rust -> Wasm sub-family (:mod:`audit_core.rust_wasm`) with Solana and CosmWasm.
"""
