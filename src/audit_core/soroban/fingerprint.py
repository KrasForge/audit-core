"""Assemble the Soroban fingerprint artefact.

Combines a heuristic Rust source scan (:mod:`audit_core.soroban.source`) with
crate-dependency parsing (shared :mod:`audit_core.rust_wasm.crates`) to capture
what an auditor needs before triage: the contract type name(s), the exported
``#[contractimpl]`` functions and whether each is authorization-gated, the
storage tiers the contract touches, its ``require_auth`` usage, the pinned
``soroban-sdk`` version, event publication, and upgrade / cross-contract flags.

No external tools are required; the scan degrades gracefully to a partial
artefact on a non-Soroban directory.
"""

from __future__ import annotations

from pathlib import Path

from audit_core.rust_wasm.crates import fingerprint_crates
from audit_core.soroban import source


def _soroban_sdk_version(program_dir: Path) -> str:
    """Pinned ``soroban-sdk`` version from the crate fingerprint, if present."""
    for crate in fingerprint_crates(program_dir):
        if crate.name == "soroban-sdk":
            return crate.version
    return ""


def run_fingerprint(program_dir: Path) -> dict:
    """Build the fingerprint artefact dict for *program_dir*."""
    program_dir = program_dir.resolve()
    sources = source.load_contract(program_dir)
    is_soroban = source.is_soroban(sources)

    impls = source.parse_contract_impls(sources)
    exported = [fn for impl in impls for fn in impl.fns if fn.is_pub]
    tiers = source.storage_tiers_used(sources)
    auth_count = source.auth_sites(sources)
    upgradeable = source.has_upgrade(sources)

    functions = [
        {
            "name": fn.name,
            "contract": fn.impl_type,
            "hasEnv": fn.has_env,
            "requiresAuth": fn.requires_auth,
            "file": fn.file,
            "line": fn.line,
        }
        for fn in exported
    ]

    notes = ""
    if not is_soroban:
        notes = "No soroban_sdk markers found; treated as non-Soroban (partial)."

    return {
        "protocol": program_dir.name,
        "framework": "soroban" if is_soroban else "unknown",
        "isSoroban": is_soroban,
        "contracts": source.contract_names(sources),
        "functions": functions,
        "storageTiers": tiers,
        "auth": {
            "requireAuthSites": auth_count,
            "gatedFunctions": sum(1 for fn in exported if fn.requires_auth),
        },
        "events": source.has_events(sources),
        "upgradeable": upgradeable,
        "crossContractCalls": source.cross_contract_calls(sources),
        "sorobanSdkVersion": _soroban_sdk_version(program_dir),
        "crates": [c.name for c in fingerprint_crates(program_dir)],
        "notes": notes,
    }
