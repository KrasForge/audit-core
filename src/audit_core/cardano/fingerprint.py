"""Assemble the Cardano fingerprint artefact.

Combines a heuristic Aiken source scan (:mod:`audit_core.cardano.source`) with
its own ``aiken.toml`` parser (Aiken's manifest is not a Cargo.toml: dependency
pins live in an array-of-tables ``[[dependencies]]`` block naming a GitHub
``{org}/{repo}`` and a version, so the pack does not reuse the rust_wasm/Cargo
TOML parser) to capture what an auditor needs before triage: the project name/
compiler/Plutus version, every ``validator name(<params>) { ... }`` and the
eUTXO purposes (spend/mint/withdraw/publish/vote) its handlers implement, the
best-effort Datum/Redeemer type names recovered from handler signatures, every
``type``/``pub type`` declaration, which source files are pure library modules
versus validator modules, and the ``use`` import surface.

No external tools are required; the scan degrades gracefully to a partial
artefact on a non-Aiken directory.
"""

from __future__ import annotations

import re
from pathlib import Path

from audit_core.cardano import source

_DEP_SECTION_RE = re.compile(r"^\s*\[\[dependencies\]\]\s*$")
_SECTION_RE = re.compile(r"^\s*\[(?P<name>[^\[\]]+)\]\s*$")
_KV_RE = re.compile(r'^\s*(?P<key>[\w-]+)\s*=\s*"(?P<value>[^"]*)"')

# `Option<MyDatum>` -> `MyDatum`; strips one layer of `Option<...>` wrapping,
# which is how a spend handler's first (datum) parameter is typically typed.
_OPTION_RE = re.compile(r"^Option<(?P<inner>.+)>$")


def _parse_aiken_toml(text: str) -> dict:
    """Parse an ``aiken.toml`` manifest: top-level metadata plus every
    ``[[dependencies]]`` entry. A tiny, purpose-built parser -- Aiken's
    manifest shape (an array-of-tables dependency list naming a GitHub repo)
    has no Cargo.toml analogue, so this does not reuse the rust_wasm TOML
    table parser."""
    meta: dict[str, str] = {}
    dependencies: list[dict[str, str]] = []
    in_top_level = True
    current: dict[str, str] | None = None
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if _DEP_SECTION_RE.match(line):
            if current is not None:
                dependencies.append(current)
            current = {}
            in_top_level = False
            continue
        if _SECTION_RE.match(line):
            if current is not None:
                dependencies.append(current)
                current = None
            in_top_level = False
            continue
        kv = _KV_RE.match(line)
        if not kv:
            continue
        if current is not None:
            current[kv.group("key")] = kv.group("value")
        elif in_top_level:
            meta[kv.group("key")] = kv.group("value")
    if current is not None:
        dependencies.append(current)
    return {"meta": meta, "dependencies": dependencies}


def _find_manifest(program_dir: Path) -> dict:
    manifest = program_dir / "aiken.toml"
    if not manifest.is_file():
        return {"meta": {}, "dependencies": []}
    try:
        text = manifest.read_text(errors="replace")
    except OSError:
        return {"meta": {}, "dependencies": []}
    return _parse_aiken_toml(text)


def _strip_option(ty: str) -> str:
    m = _OPTION_RE.match(ty.strip())
    return m.group("inner").strip() if m else ty.strip()


def _datum_redeemer_types(validators: list[source.AikenValidator]) -> tuple[list[str], list[str]]:
    """Best-effort Datum/Redeemer type names recovered from handler signatures.

    Per the handler contract every purpose but ``spend`` takes exactly three
    arguments (redeemer, purpose-specific, self); ``spend`` takes an extra
    leading datum argument. So the redeemer type is always the first
    parameter's type, except for ``spend`` where it is the second.
    """
    datum_types: set[str] = set()
    redeemer_types: set[str] = set()
    for v in validators:
        for fn in v.handlers:
            args = [ty for _, ty in _param_types(fn.params)]
            if fn.purpose == "spend":
                if args:
                    datum_types.add(_strip_option(args[0]))
                if len(args) > 1:
                    redeemer_types.add(args[1])
            elif args:
                redeemer_types.add(args[0])
    datum_types.discard("")
    redeemer_types.discard("")
    return sorted(datum_types), sorted(redeemer_types)


_PARAM_TYPE_RE = re.compile(r"(?P<name>\w+)\s*:\s*(?P<ty>[\w.]+(?:<[^>]*>)?)")


def _param_types(raw: str) -> list[tuple[str, str]]:
    return [(m.group("name"), m.group("ty")) for m in _PARAM_TYPE_RE.finditer(raw)]


def run_fingerprint(program_dir: Path) -> dict:
    """Build the fingerprint artefact dict for *program_dir*."""
    program_dir = Path(program_dir).resolve()
    sources = source.load_program(program_dir)
    is_aiken = source.is_aiken(sources)

    validators = source.parse_validators(sources)
    lib_fns = source.library_functions(sources)
    types = source.parse_types(sources)
    uses = source.parse_uses(sources)

    validator_files = {v.file for v in validators}
    all_files = {sf.path for sf in sources}
    library_modules = sorted(all_files - validator_files)
    validator_modules = sorted(validator_files)

    datum_types, redeemer_types = _datum_redeemer_types(validators)

    purpose_counts: dict[str, int] = dict.fromkeys(source.VALIDATOR_PURPOSES, 0)
    validator_entries = []
    handler_count = 0
    for v in validators:
        purposes = sorted({h.purpose for h in v.handlers})
        for h in v.handlers:
            purpose_counts[h.purpose] = purpose_counts.get(h.purpose, 0) + 1
            handler_count += 1
        validator_entries.append({
            "name": v.name,
            "params": v.params,
            "purposes": purposes,
            "handlerCount": len(v.handlers),
            "file": v.file,
            "line": v.line,
        })

    manifest = _find_manifest(program_dir)
    meta = manifest["meta"]

    notes = ""
    if not is_aiken:
        notes = (
            "No Aiken program markers found (no `validator name { ... }` block "
            "or `use aiken/...`/`use cardano/...` import); treated as non-Aiken "
            "(partial fingerprint)."
        )

    return {
        "protocol": meta.get("name", "") or program_dir.name,
        "framework": "aiken" if is_aiken else "unknown",
        "isAiken": is_aiken,
        "compilerVersion": meta.get("compiler", ""),
        "plutusVersion": meta.get("plutus", ""),
        "validators": validator_entries,
        "validatorCount": len(validators),
        "handlerCount": handler_count,
        "purposeCounts": purpose_counts,
        "libraryFunctionCount": len(lib_fns),
        "types": [
            {"name": t.name, "isPub": t.is_pub, "isAlias": t.is_alias,
             "file": t.file, "line": t.line}
            for t in types
        ],
        "datumTypes": datum_types,
        "redeemerTypes": redeemer_types,
        "validatorModules": validator_modules,
        "libraryModules": library_modules,
        "imports": sorted({u.path for u in uses}),
        "importCount": len(uses),
        "dependencies": manifest["dependencies"],
        "notes": notes,
    }
