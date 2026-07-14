"""Soroban / Stellar smart-contract audit pack.

Soroban contracts are Rust compiled to Wasm, so this pack is closest to the
generic :mod:`audit_core.rust_wasm` and :mod:`audit_core.solana` packs and
borrows their seam almost verbatim: its own fingerprinting, taxonomy, detector
registry, tool doctor, and artefact templates, kept seamed from the EVM phases
so it can later move behind the domain-pack interface without a rewrite.

The pack imports, fingerprints, runs its detector pass, and validates end to
end; the detector registry ships a Soroban-specific detector set (see
:mod:`audit_core.soroban.checks`) rather than the empty scaffold it began as.
"""
