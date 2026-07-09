"""Assemble the rust_wasm fingerprint artefact.

The pack targets no single framework — ink!, near-sdk, CosmWasm, Substrate
pallets, Soroban, and raw wasm-bindgen contracts all compile Rust to Wasm — so
the fingerprint is deliberately framework-*detecting* rather than
framework-specific. It combines a heuristic Rust source scan
(:mod:`audit_core.rust_wasm.source`) with crate-dependency parsing (shared
:mod:`audit_core.rust_wasm.crates`) to capture what an auditor needs before
triage: which Wasm framework(s) the code uses, the exported functions and
likely entrypoints, and the dependency set.

No external tools are required; the scan degrades gracefully to a partial
artefact on an unrecognised directory.
"""

from __future__ import annotations

import re
from pathlib import Path

from audit_core.rust_wasm import source
from audit_core.rust_wasm.crates import fingerprint_crates

# Framework → (source markers, crate names). Order is the tie-break priority.
_FRAMEWORKS: list[tuple[str, re.Pattern[str], tuple[str, ...]]] = [
    ("ink", re.compile(r"#\[ink::contract\]|#\[ink\(|\bink_lang\b|\buse ink\b"),
     ("ink", "ink_lang", "ink_env")),
    ("soroban", re.compile(r"\bsoroban_sdk\b|#\[contractimpl\]|#\[contract\]"),
     ("soroban-sdk",)),
    ("cosmwasm", re.compile(r"\bcosmwasm_std\b|#\[entry_point\]|\bdeps:\s*DepsMut"),
     ("cosmwasm-std", "cosmwasm-schema")),
    ("near", re.compile(r"\bnear_sdk\b|#\[near_bindgen\]|#\[near\]"),
     ("near-sdk",)),
    ("substrate", re.compile(r"\bframe_support\b|#\[pallet::|decl_module!"),
     ("frame-support", "frame-system")),
    ("wasm-bindgen", re.compile(r"#\[wasm_bindgen\]|\bwasm_bindgen\b"),
     ("wasm-bindgen",)),
]

# Attribute-tagged entrypoints: an entrypoint attribute followed (across further
# attributes / ``pub`` but never a brace) by the ``fn`` it decorates. Captures
# the function name so it can be joined back to the exported function list.
_ENTRYPOINT_ATTR = re.compile(
    r"#\[(?:ink\(message[^\]]*\)|near_bindgen|entry_point)\][^{}]*?\bfn\s+(\w+)",
    re.DOTALL,
)
# CosmWasm-style free-function entrypoints, matched by conventional name.
_ENTRYPOINT_NAMES = frozenset({"execute", "instantiate", "query", "migrate", "reply", "sudo"})


def _entrypoint_names(sources: list[source.SourceFile]) -> set[str]:
    text = source.joined_text(sources)
    names = set(_ENTRYPOINT_ATTR.findall(text))
    names |= {n for n in _ENTRYPOINT_NAMES if re.search(rf"\bpub fn {n}\b", text)}
    return names


def detect_frameworks(sources: list[source.SourceFile], crate_names: set[str]) -> list[str]:
    """Return every Wasm framework detected, in priority order."""
    text = source.joined_text(sources)
    detected: list[str] = []
    for name, marker, crates in _FRAMEWORKS:
        if marker.search(text) or any(c in crate_names for c in crates):
            detected.append(name)
    return detected


def run_fingerprint(program_dir: Path) -> dict:
    """Build the fingerprint artefact dict for *program_dir*."""
    program_dir = program_dir.resolve()
    sources = source.load_program(program_dir)
    fns = source.parse_functions(sources)
    exported = [fn for fn in fns if fn.is_pub]

    crates = fingerprint_crates(program_dir)
    crate_names = {c.name for c in crates}
    frameworks = detect_frameworks(sources, crate_names)

    text = source.joined_text(sources)
    entry_names = _entrypoint_names(sources)
    entrypoints = [
        {"name": fn.name, "file": fn.file, "line": fn.line}
        for fn in exported
        if fn.name in entry_names
    ]

    functions = [
        {"name": fn.name, "params": fn.params.strip(), "file": fn.file,
         "line": fn.line}
        for fn in exported
    ]

    notes = ""
    if not frameworks:
        notes = ("No known Wasm-framework markers found; treated as generic "
                 "Rust/Wasm (partial fingerprint).")

    return {
        "protocol": program_dir.name,
        "frameworks": frameworks,
        "primaryFramework": frameworks[0] if frameworks else "unknown",
        "functionCount": len(fns),
        "exportedCount": len(exported),
        "functions": functions,
        "entrypoints": entrypoints,
        "usesUnsafe": "unsafe " in text or "unsafe{" in text,
        "crates": sorted(crate_names),
        "notes": notes,
    }
