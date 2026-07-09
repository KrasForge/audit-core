"""External-tool integrations for the Cardano pack (aiken build, aiken check).

Aiken has its own toolchain with no Cargo/rustc analogue (``aiken.toml``,
``aiken build``, ``aiken check``/``aiken test``), so unlike the Rust-family
packs (Stylus, Soroban, and the rust_wasm base they share) this subpackage
does **not** reuse any ``audit_core.rust_wasm`` build/audit wrapper. Each
wrapper here is written directly against the shared, language-agnostic
subprocess helper in :mod:`audit_core.runner` (``run``/``which``) and degrades
gracefully -- returning a structured "skipped" result rather than raising --
whenever the ``aiken`` binary or an ``aiken.toml`` manifest is absent.
"""
