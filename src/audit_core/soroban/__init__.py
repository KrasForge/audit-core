"""Soroban / Stellar smart-contract audit pack.

Soroban contracts are Rust compiled to Wasm, so this pack is closest to the
generic :mod:`audit_core.rust_wasm` and :mod:`audit_core.solana` packs and
borrows their seam almost verbatim: its own fingerprinting, taxonomy, detector
registry, tool doctor, and artefact templates, kept seamed from the EVM phases
so it can later move behind the domain-pack interface without a rewrite.

This is the scaffold only: the detector registry starts empty (the concrete
Soroban detectors are a follow-up), but the pack imports, fingerprints, runs an
empty detect pass, and validates.
"""
