"""TON (The Open Network) smart-contract audit pack.

TON contracts are written in **FunC** (`.fc`/`.func`) -- a low-level,
Fift/Scheme-flavoured language compiled straight to TVM assembly -- and
**Tact** -- a higher-level, TypeScript-flavoured language that compiles down
to FunC/TVM. Both run on the actor/message-passing TVM: there is no shared
global state or synchronous cross-contract call the way EVM/Solidity has one.
Every contract is its own actor addressed by a `workchain:address` pair, and
interaction happens exclusively by asynchronous internal/external messages
(`recv_internal`/`recv_external` in FunC, `receive(...)`/`bounced(...)` in
Tact) processed one at a time, each its own transaction with its own gas
(and its own persistent-storage commit via `set_data()`/Tact's implicit
field-persistence).

This makes the pack a structural outlier among the other seamed packs: it is
**not** a Rust/Wasm dialect and does **not** build on
:mod:`audit_core.rust_wasm` (no Cargo manifests, no `cargo audit`, no shared
overflow scanner) the way Stylus/Soroban/Sway do. Its own
:mod:`audit_core.ton.source` module recovers FunC's global functions
(`recv_internal`/`recv_external`, `method_id`/`get` get-methods, and plain
`impure`/`inline` helpers) and Tact's contract members (`init(...)`,
`receive(...)`, `bounced(...)`, `get fun`) with targeted regex + balanced-brace
passes, exactly like the Sway/Soroban source scanners do for their own
languages. The `integrations/` build and dependency-audit wrappers are
TON-native best-effort drivers for `func`/`fift`/`tact` (and the
`blueprint`/`toncli` project frameworks that wrap them), not reused Rust
tooling, and degrade gracefully when the toolchain is absent.

This is deliberately seamed from the EVM phases and the other packs: its own
fingerprinting, taxonomy, detector registry, tool doctor, and artefact
templates, wired in through a single ``register()`` call in
``src/audit_core/cli.py`` (done separately from this change; see
``tests/test_ton_pack.py`` for how the pack's CLI is exercised directly).
"""
