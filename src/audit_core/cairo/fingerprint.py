"""Assemble the Cairo fingerprint artefact.

Combines the contract ABI (when present, via :mod:`audit_core.cairo.abi`) with a
heuristic source scan (:mod:`audit_core.cairo.source`) to capture the class hash,
entry-point selectors, functions, l1_handlers, storage variables, and events for
a Starknet contract. The class hash is a Poseidon hash of the Sierra program and
cannot be computed without the toolchain, so it is read from a build artefact
when available and otherwise left blank with a note.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from audit_core.cairo import source
from audit_core.cairo.abi import Abi, parse_abi
from audit_core.cairo.keys import entry_point_selector


def find_abi(contract_dir: Path) -> Path | None:
    candidates = sorted(contract_dir.glob("target/**/*.contract_class.json"))
    candidates += sorted(contract_dir.glob("target/**/*.json"))
    candidates += sorted(contract_dir.glob("*.json"))
    for c in candidates:
        try:
            data = json.loads(c.read_text())
        except (OSError, ValueError):
            continue
        if isinstance(data, dict) and "abi" in data:
            return c
        if isinstance(data, list) and any(
            isinstance(e, dict) and e.get("type") in ("function", "interface") for e in data
        ):
            return c
    return None


def _load_abi(contract_dir: Path, abi_path: Path | None) -> Abi | None:
    path = abi_path or find_abi(contract_dir)
    if path is None or not path.exists():
        return None
    try:
        return parse_abi(json.loads(path.read_text()))
    except (OSError, ValueError):
        return None


def _find_class_hash(contract_dir: Path) -> str:
    """Read a precomputed class hash from a build/scope artefact, if present."""
    for jf in sorted(contract_dir.glob("target/**/*.json")) + sorted(contract_dir.glob("*.json")):
        try:
            data = json.loads(jf.read_text())
        except (OSError, ValueError):
            continue
        if isinstance(data, dict):
            for key in ("class_hash", "classHash"):
                val = data.get(key)
                if isinstance(val, str) and re.match(r"0x[0-9a-fA-F]+", val):
                    return val
    return ""


def run_fingerprint(contract_dir: Path, abi_path: Path | None = None) -> dict:
    """Build the Cairo fingerprint artefact dict for *contract_dir*."""
    contract_dir = Path(contract_dir).resolve()
    sources = source.load_contract(contract_dir)
    edition = source.detect_edition(sources)
    abi = _load_abi(contract_dir, abi_path)

    contracts = source.parse_contracts(sources)
    src_functions = source.parse_functions(sources)

    functions: list[dict] = []
    selectors: dict[str, str] = {}
    l1_handlers: list[str] = []
    events: list[str] = []

    if abi is not None:
        for f in abi.functions:
            functions.append({
                "name": f.name,
                "kind": f.kind,
                "selector": f.selector,
                "stateMutability": f.state_mutability,
                "inputs": [p.name for p in f.inputs],
            })
            selectors[f.name] = f.selector
        l1_handlers = [f.name for f in abi.l1_handlers]
        events = [e.name for e in abi.events]
    else:
        for fn in src_functions:
            if fn.kind == "internal":
                continue
            sel = entry_point_selector(fn.name)
            functions.append({
                "name": fn.name,
                "kind": fn.kind,
                "selector": sel,
                "contract": fn.contract,
            })
            selectors[fn.name] = sel
        l1_handlers = [fn.name for fn in src_functions if fn.kind == "l1_handler"]
        events = source.parse_events(sources)

    external_names = [
        f["name"] for f in functions if f.get("kind") in ("external", "constructor")
    ]
    class_hash = _find_class_hash(contract_dir)
    notes = "" if class_hash else "class hash requires scarb/starkli; not computed offline"

    return {
        "protocol": contract_dir.name,
        "network": "starknet",
        "edition": edition,
        "classHash": class_hash,
        "contracts": [c.name for c in contracts],
        "functions": functions,
        "externalFunctions": external_names,
        "l1Handlers": l1_handlers,
        "events": events,
        "structs": [s.name for s in (abi.structs if abi else [])],
        "storageVars": source.parse_storage_vars(sources),
        "selectors": selectors,
        "dependencies": [],
        "notes": notes,
    }
