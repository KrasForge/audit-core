"""CosmWasm support (seamed pack).

Self-contained modules for auditing CosmWasm contracts: Rust compiled to Wasm on
Cosmos-SDK chains, using an actor / message-passing model (instantiate / execute
/ query / migrate / sudo / reply) plus IBC. Kept separate from the EVM phases so
it can later move behind the domain-pack interface. Part of the Rust -> Wasm
sub-family (:mod:`audit_core.rust_wasm`) shared with Solana and ink!.
"""
