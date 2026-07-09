"""Assemble the Sway fingerprint artefact.

Combines a heuristic Sway source scan (:mod:`audit_core.sway.source`) with
``Forc.toml``/``Cargo.toml`` dependency parsing (reusing the shared
:mod:`audit_core.rust_wasm.crates` TOML-table parser, which works unmodified on
Forc.toml's ``[dependencies]`` table) to capture what an auditor needs before
triage: the program kind (contract/predicate/script/library), whether the
``sway-std`` library and the off-chain ``fuels-rs`` Rust SDK are present, the
declared ``abi Name { ... }`` interfaces, the ``storage``/``configurable``
field names, the exported ABI methods (with per-method payability and
``#[storage(read/write)]`` flags and, when every parameter type maps to a known
primitive, a best-effort 8-byte selector via ``sha256``), and upgrade / cross-
contract-call signals.

No external tools are required; the scan degrades gracefully to a partial
artefact on a non-Sway directory. The selector is a heuristic, stable per-run
tag -- not a claim of bit-exact parity with ``forc build``'s ABI JSON method ids.
"""

from __future__ import annotations

import hashlib
import re
from pathlib import Path

from audit_core.rust_wasm.crates import Crate, fingerprint_crates, parse_manifest
from audit_core.sway import source

# Best-effort Sway -> canonical ABI type mapping for selector derivation. Only
# parameters whose type is in this table let us compute a selector; anything
# else (generics, custom structs, Vec<T>, ...) is skipped rather than guessed at.
_SWAY_TYPE: dict[str, str] = {
    "u8": "u8", "u16": "u16", "u32": "u32", "u64": "u64", "u256": "u256",
    "b256": "b256", "bool": "bool", "Address": "Address", "ContractId": "ContractId",
    "Identity": "Identity", "AssetId": "AssetId", "String": "String",
}

_PARAM_RE = re.compile(
    r"(?P<name>\w+)\s*:\s*(?:ref\s+mut\s+|ref\s+|mut\s+)?(?P<ty>[\w:]+)"
)


def _selector_for(fn: source.SwayFn) -> str | None:
    """Best-effort 8-byte selector for *fn*, or None if a param type is unknown."""
    canon_types: list[str] = []
    for _, ty in _PARAM_RE.findall(fn.params):
        canon = _SWAY_TYPE.get(ty)
        if canon is None:
            return None
        canon_types.append(canon)
    signature = f"{fn.name}({','.join(canon_types)})"
    return hashlib.sha256(signature.encode("utf-8")).hexdigest()[:16]


def _forc_dependencies(program_dir: Path) -> list[Crate]:
    """Dependency table entries from every ``Forc.toml`` under *program_dir*."""
    deps: dict[str, Crate] = {}
    for manifest in sorted(Path(program_dir).rglob("Forc.toml")):
        if "out" in manifest.parts or ".git" in manifest.parts:
            continue
        try:
            text = manifest.read_text(errors="replace")
        except OSError:
            continue
        for crate in parse_manifest(text):
            deps.setdefault(crate.name, crate)
    return [deps[k] for k in sorted(deps)]


def _sway_std_version(deps: list[Crate]) -> str:
    """Pinned ``std`` (sway-std) version/tag from the Forc.toml dependencies."""
    for crate in deps:
        if crate.name == "std":
            return crate.version
    return ""


def _fuels_sdk_version(program_dir: Path) -> str:
    """Pinned ``fuels`` (fuels-rs) SDK version from a companion Cargo.toml, if any."""
    for crate in fingerprint_crates(program_dir):
        if crate.name == "fuels":
            return crate.version
    return ""


def run_fingerprint(program_dir: Path) -> dict:
    """Build the fingerprint artefact dict for *program_dir*."""
    program_dir = Path(program_dir).resolve()
    sources = source.load_program(program_dir)
    is_sway = source.is_sway(sources)
    kind = source.program_kind(sources)

    abis = source.abi_names(sources)
    storage_fields = source.storage_field_names(sources)
    configurable = source.configurable_names(sources)
    exported = source.exported_functions(sources)

    forc_deps = _forc_dependencies(program_dir)
    text = source.joined_text(sources)

    functions = []
    for fn in exported:
        entry: dict = {
            "name": fn.name,
            "contract": fn.impl_type,
            "isPayable": fn.is_payable,
            "storageRead": fn.storage_read,
            "storageWrite": fn.storage_write,
            "file": fn.file,
            "line": fn.line,
        }
        selector = _selector_for(fn)
        if selector is not None:
            entry["selector"] = selector
        functions.append(entry)

    notes = ""
    if not is_sway:
        notes = (
            "No Sway program markers found (contract;/predicate;/script;/"
            "library; or an abi/storage block); treated as non-Sway (partial "
            "fingerprint)."
        )

    return {
        "protocol": program_dir.name,
        "framework": "sway" if is_sway else "unknown",
        "isSway": is_sway,
        "programKind": kind,
        "abis": abis,
        "storageFields": storage_fields,
        "configurable": configurable,
        "functionCount": len(exported),
        "exportedCount": len(exported),
        "functions": functions,
        "upgradeable": bool(source.UPGRADE_SIGNAL_RE.search(text)),
        "crossContractCalls": source.cross_contract_calls(sources),
        "swayStdVersion": _sway_std_version(forc_deps),
        "fuelsSdkVersion": _fuels_sdk_version(program_dir),
        "forcDependencies": sorted(c.name for c in forc_deps),
        "notes": notes,
    }
