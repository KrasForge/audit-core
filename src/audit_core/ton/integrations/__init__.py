"""External-tool integrations for the TON pack (build, dependency-audit).

TON is not Rust: unlike the Stylus/Soroban/Sway packs, these wrappers do not
reuse :mod:`audit_core.rust_wasm`. They are TON-native best-effort drivers for
`func`/`fift`/`tact` (and the npm dependencies a Blueprint project's
TypeScript wrapper/test harness pulls in) that degrade gracefully when the
matching toolchain is absent.
"""
