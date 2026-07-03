"""Assemble the Move fingerprint artefact.

Built up across the fingerprint issues: this module captures module and function
signatures and struct abilities. Resource / acquires (Aptos) and Sui object
capture extend it in the following steps.
"""

from __future__ import annotations

from pathlib import Path

from audit_core.move_lang import source


def fingerprint_signatures(package_dir: Path) -> dict:
    """Capture modules, function signatures, and struct abilities."""
    package_dir = Path(package_dir)
    sources = source.load_package(package_dir)
    modules = source.parse_modules(sources)
    functions = source.parse_functions(sources)
    structs = source.parse_structs(sources)

    abilities = {s.name: s.abilities for s in structs}

    return {
        "modules": [
            {"name": m.name, "address": m.address, "file": m.file} for m in modules
        ],
        "functions": [
            {
                "name": f.name,
                "module": f.module,
                "visibility": f.visibility,
                "entry": f.is_entry,
                "params": f.params,
                "ret": f.ret,
            }
            for f in functions
        ],
        "structs": [
            {"name": s.name, "module": s.module, "abilities": s.abilities}
            for s in structs
        ],
        "abilities": abilities,
    }


def fingerprint_resources(package_dir: Path) -> dict:
    """Capture Aptos resources (key structs) and acquires relationships."""
    package_dir = Path(package_dir)
    sources = source.load_package(package_dir)
    structs = source.parse_structs(sources)
    functions = source.parse_functions(sources)

    resources = [
        {
            "name": s.name,
            "module": s.module,
            "abilities": s.abilities,
            "fields": s.fields,
        }
        for s in structs
        if s.is_resource
    ]
    acquires = [
        {"function": f.name, "module": f.module, "acquires": f.acquires}
        for f in functions
        if f.acquires
    ]
    return {"resources": resources, "acquires": acquires}


def fingerprint_sui(package_dir: Path) -> dict:
    """Capture Sui object types, their ownership, and transfer capabilities."""
    package_dir = Path(package_dir)
    sources = source.load_package(package_dir)
    structs = source.parse_structs(sources)
    transfers = source.parse_transfers(sources)

    objects = []
    for s in source.parse_sui_objects(structs):
        module_ops = sorted({t["ownership"] for t in transfers if t["module"] == s.module})
        objects.append({
            "name": s.name,
            "module": s.module,
            "abilities": s.abilities,
            "store": "store" in s.abilities,
            "ownership": module_ops,
        })
    return {"suiObjects": objects}


def run_fingerprint(package_dir: Path) -> dict:
    """Build the Move fingerprint artefact dict for *package_dir* (both chains)."""
    package_dir = Path(package_dir).resolve()
    sources = source.load_package(package_dir)
    chain = source.detect_chain(sources)
    sigs = fingerprint_signatures(package_dir)
    res = fingerprint_resources(package_dir)
    sui = fingerprint_sui(package_dir)
    return {
        "protocol": package_dir.name,
        "chain": chain,
        "framework": "move",
        "modules": sigs["modules"],
        "functions": sigs["functions"],
        "structs": sigs["structs"],
        "resources": res["resources"],
        "acquires": res["acquires"],
        "suiObjects": sui["suiObjects"],
        "abilities": sigs["abilities"],
        "dependencies": [],
        "notes": "",
    }
