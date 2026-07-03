"""Assemble the ink! fingerprint artefact.

Combines the ``.contract`` metadata bundle (when present, via
:mod:`audit_core.ink.metadata`) with a heuristic source scan
(:mod:`audit_core.ink.source`) to capture the code hash, message and constructor
entry points with their selectors, events, and crate dependencies.
"""

from __future__ import annotations

import json
from pathlib import Path

from audit_core.ink import source
from audit_core.ink.keys import ink_selector
from audit_core.ink.metadata import InkMetadata, parse_contract
from audit_core.rust_wasm.crates import fingerprint_crates


def find_metadata(contract_dir: Path) -> Path | None:
    candidates = sorted(contract_dir.glob("target/ink/*.contract"))
    candidates += sorted(contract_dir.glob("*.contract"))
    candidates += sorted(contract_dir.glob("target/ink/*.json"))
    for c in candidates:
        try:
            data = json.loads(c.read_text())
        except (OSError, ValueError):
            continue
        if isinstance(data, dict) and "spec" in data:
            return c
    return None


def _load_metadata(contract_dir: Path, metadata_path: Path | None) -> InkMetadata | None:
    path = metadata_path or find_metadata(contract_dir)
    if path is None or not path.exists():
        return None
    try:
        return parse_contract(json.loads(path.read_text()))
    except (OSError, ValueError):
        return None


def run_fingerprint(contract_dir: Path, metadata_path: Path | None = None) -> dict:
    """Build the ink! fingerprint artefact dict for *contract_dir*."""
    contract_dir = Path(contract_dir).resolve()
    sources = source.load_contract(contract_dir)
    md = _load_metadata(contract_dir, metadata_path)

    selectors: dict[str, str] = {}
    if md is not None:
        messages = [
            {"label": m.label, "selector": m.selector, "mutates": m.mutates,
             "payable": m.payable, "args": m.args}
            for m in md.messages
        ]
        constructors = [
            {"label": c.label, "selector": c.selector, "payable": c.payable, "args": c.args}
            for c in md.constructors
        ]
        events = [e.label for e in md.events]
        for m in md.messages:
            selectors[m.label] = m.selector
        code_hash = md.code_hash
        name = md.name or contract_dir.name
        ink_version = md.ink_version
    else:
        entries = source.parse_entry_points(sources)
        messages = [
            {"label": fn.name, "selector": ink_selector(fn.name), "mutates": fn.mutates,
             "payable": fn.payable, "args": []}
            for fn in entries if fn.kind == "message"
        ]
        constructors = [
            {"label": fn.name, "selector": ink_selector(fn.name), "payable": fn.payable,
             "args": []}
            for fn in entries if fn.kind == "constructor"
        ]
        events = source.parse_events(sources)
        for fn in entries:
            if fn.kind == "message":
                selectors[fn.name] = ink_selector(fn.name)
        code_hash = ""
        name = source.contract_name(sources) or contract_dir.name
        ink_version = ""

    notes = "" if code_hash else "code hash requires cargo-contract build; not computed offline"

    return {
        "protocol": name,
        "chain": "substrate",
        "inkVersion": ink_version,
        "codeHash": code_hash,
        "contract": name,
        "messages": messages,
        "constructors": constructors,
        "events": events,
        "types": [],
        "selectors": selectors,
        "crates": [c.name for c in fingerprint_crates(contract_dir)],
        "notes": notes,
    }
