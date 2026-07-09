"""Assemble the Stylus fingerprint artefact.

Combines a heuristic Rust source scan (:mod:`audit_core.stylus.source`) with
crate-dependency parsing (shared :mod:`audit_core.rust_wasm.crates`) to capture
what an auditor needs before triage: whether the crate depends on ``stylus-sdk``,
the ``#[entrypoint]`` contract struct(s), the ``#[storage]``/``sol_storage!``
storage struct(s), the exported ``#[public]``/``#[external]`` methods (with a
per-method ``isPayable`` flag and, when every parameter type maps to a known
Solidity ABI type, a best-effort 4-byte selector via the shared pure-Python
Keccak-256), whether the opt-in ``reentrant`` feature is enabled, and
upgradeability signals (a manually-implemented proxy/upgrade path -- Stylus has
no automatic upgradeability).

No external tools are required; the scan degrades gracefully to a partial
artefact on a non-Stylus directory.
"""

from __future__ import annotations

import re
from pathlib import Path

from audit_core.keccak import function_selector
from audit_core.rust_wasm.crates import fingerprint_crates
from audit_core.stylus import source

# Best-effort Rust -> Solidity ABI type mapping for selector derivation. Only
# parameters whose type is in this table let us compute a selector; anything
# else (generics, custom structs, ...) is skipped rather than guessed at.
_SOL_TYPE: dict[str, str] = {
    "Address": "address",
    "U8": "uint8", "U16": "uint16", "U32": "uint32", "U64": "uint64",
    "U128": "uint128", "U256": "uint256",
    "I8": "int8", "I16": "int16", "I32": "int32", "I64": "int64",
    "I128": "int128", "I256": "int256",
    "bool": "bool",
    "B256": "bytes32",
    "Bytes": "bytes",
    "String": "string",
}

_PARAM_RE = re.compile(r"(?P<name>\w+)\s*:\s*(?:&\s*)?(?:mut\s+)?(?P<ty>[\w:]+)")


def _selector_for(fn: source.StylusFn) -> str | None:
    """Best-effort 4-byte selector for *fn*, or None if a param type is unknown."""
    sol_types: list[str] = []
    for _, ty in _PARAM_RE.findall(fn.params):
        sol = _SOL_TYPE.get(ty)
        if sol is None:
            return None
        sol_types.append(sol)
    signature = f"{fn.name}({','.join(sol_types)})"
    return function_selector(signature)


def _stylus_sdk_version(program_dir: Path) -> str:
    """Pinned ``stylus-sdk`` version from the crate fingerprint, if present."""
    for crate in fingerprint_crates(program_dir):
        if crate.name == "stylus-sdk":
            return crate.version
    return ""


def run_fingerprint(program_dir: Path) -> dict:
    """Build the fingerprint artefact dict for *program_dir*."""
    program_dir = Path(program_dir).resolve()
    sources = source.load_program(program_dir)
    is_stylus = source.is_stylus(sources)

    entrypoints = source.entrypoint_names(sources)
    storage_structs = source.storage_struct_names(sources)
    impls = source.parse_impls(sources)
    exported = [fn for impl in impls for fn in impl.fns if fn.is_pub]
    fn_count = sum(len(impl.fns) for impl in impls)

    crates = fingerprint_crates(program_dir)
    crate_names = {c.name for c in crates}
    text = source.joined_text(sources)

    functions = []
    for fn in exported:
        entry: dict = {
            "name": fn.name,
            "contract": fn.impl_type,
            "isPayable": fn.is_payable,
            "file": fn.file,
            "line": fn.line,
        }
        selector = _selector_for(fn)
        if selector is not None:
            entry["selector"] = selector
        functions.append(entry)

    notes = ""
    if not is_stylus:
        notes = ("No stylus_sdk markers found; treated as non-Stylus (partial "
                  "fingerprint).")

    return {
        "protocol": program_dir.name,
        "framework": "stylus" if is_stylus else "unknown",
        "isStylus": is_stylus,
        "entrypoints": entrypoints,
        "storageStructs": storage_structs,
        "functionCount": fn_count,
        "exportedCount": len(exported),
        "functions": functions,
        "reentrantFeatureEnabled": source.has_reentrant_feature(program_dir, sources),
        "upgradeable": bool(source.UPGRADE_SIGNAL_RE.search(text)),
        "crossContractCalls": source.cross_contract_calls(sources),
        "stylusSdkVersion": _stylus_sdk_version(program_dir),
        "crates": sorted(crate_names),
        "notes": notes,
    }
