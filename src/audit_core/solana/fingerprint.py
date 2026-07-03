"""Assemble the Solana fingerprint artefact.

Combines the Anchor IDL (when present, via :mod:`audit_core.solana.idl`) with a
heuristic source scan (:mod:`audit_core.solana.source`) to capture what an
auditor needs before triage: program id, instructions and their account slots,
state accounts, PDAs and their seeds, account constraints, and crate
dependencies. For non-Anchor native programs it degrades to a partial artefact
built from a best-effort layout recovery.
"""

from __future__ import annotations

import re
from pathlib import Path

from audit_core.solana import source
from audit_core.solana.idl import Idl, parse_idl
from audit_core.solana.keys import account_discriminator, instruction_discriminator


def find_idl(program_dir: Path) -> Path | None:
    """Locate an Anchor IDL JSON under the usual locations."""
    candidates = sorted(program_dir.glob("target/idl/*.json"))
    candidates += sorted(program_dir.glob("idl/*.json"))
    candidates += sorted(program_dir.glob("*.json"))
    for c in candidates:
        try:
            import json

            data = json.loads(c.read_text())
        except (OSError, ValueError):
            continue
        if isinstance(data, dict) and ("instructions" in data or "metadata" in data):
            return c
    return None


def _load_idl(program_dir: Path, idl_path: Path | None) -> Idl | None:
    import json

    path = idl_path or find_idl(program_dir)
    if path is None or not path.exists():
        return None
    try:
        return parse_idl(json.loads(path.read_text()))
    except (OSError, ValueError):
        return None


def _parse_crates(program_dir: Path) -> list[str]:
    """Crate names from every Cargo.toml's [dependencies] table."""
    crates: set[str] = set()
    dep_line = re.compile(r"^\s*([A-Za-z0-9_-]+)\s*=")
    for cargo in program_dir.rglob("Cargo.toml"):
        if "target" in cargo.parts:
            continue
        in_deps = False
        try:
            lines = cargo.read_text(errors="replace").splitlines()
        except OSError:
            continue
        for ln in lines:
            s = ln.strip()
            if s.startswith("["):
                in_deps = "dependencies" in s
                continue
            if in_deps:
                m = dep_line.match(ln)
                if m:
                    crates.add(m.group(1))
    return sorted(crates)


def _state_accounts(sources: list[source.SourceFile]) -> list[str]:
    """Names of ``#[account]`` state structs (not the Accounts-derive structs)."""
    names: list[str] = []
    rx = re.compile(r"#\[account\]\s*(?:#\[[^\]]*\]\s*)*pub\s+struct\s+(\w+)")
    for sf in sources:
        names.extend(rx.findall(sf.text))
    return names


def run_fingerprint(program_dir: Path, idl_path: Path | None = None) -> dict:
    """Build the fingerprint artefact dict for *program_dir*."""
    program_dir = program_dir.resolve()
    sources = source.load_program(program_dir)
    idl = _load_idl(program_dir, idl_path)
    anchor = source.is_anchor(sources)

    structs = source.parse_accounts_structs(sources)
    struct_by_name = {s.name: s for s in structs}
    src_instructions = source.parse_instructions(sources)
    pdas = source.parse_pdas(structs, sources)

    program_id = source.find_program_id(sources) or (idl.program_id if idl else "") or ""

    # Instructions: prefer the IDL (richer, authoritative); otherwise source.
    instructions: list[dict] = []
    disc_ix: dict[str, str] = {}
    if idl and idl.instructions:
        for ix in idl.instructions:
            instructions.append({
                "name": ix.name,
                "discriminator": ix.discriminator,
                "accounts": [a.name for a in ix.accounts],
                "args": [f.name for f in ix.args],
            })
            disc_ix[ix.name] = ix.discriminator
    else:
        for fn in src_instructions:
            st = struct_by_name.get(fn.accounts_struct)
            disc = instruction_discriminator(fn.name)
            instructions.append({
                "name": fn.name,
                "discriminator": disc,
                "accountsStruct": fn.accounts_struct,
                "accounts": [f.name for f in st.fields] if st else [],
                "args": fn.args,
            })
            disc_ix[fn.name] = disc

    # State accounts + their discriminators.
    if idl and idl.accounts:
        account_names = [a.name for a in idl.accounts]
        disc_acc = {a.name: a.discriminator for a in idl.accounts}
    else:
        account_names = _state_accounts(sources)
        disc_acc = {n: account_discriminator(n) for n in account_names}

    types = [t.name for t in idl.types] if idl else []

    # Constraints: flatten the per-field constraint hints for triage.
    constraints: list[dict] = []
    for st in structs:
        for fld in st.fields:
            entry: dict = {
                "struct": st.name,
                "account": fld.name,
                "wrapper": fld.wrapper,
                "signer": fld.is_signer,
                "mut": fld.is_mut,
                "hasOne": fld.has_one,
                "seeds": fld.seeds,
                "bump": fld.has_bump,
                "unchecked": fld.is_unchecked,
                "ownerChecked": fld.owner_checked,
            }
            constraints.append(entry)

    native_fallback = False
    if not anchor and not instructions:
        native_fallback = True
        for fn in source.find_native_handlers(sources):
            instructions.append({
                "name": fn.name,
                "discriminator": "",
                "accountsStruct": "",
                "accounts": [],
                "args": "",
            })

    notes = ""
    if native_fallback:
        notes = "Non-Anchor native program; layout recovered heuristically (partial)."
    elif not anchor:
        notes = "No Anchor markers found; treated as native with source scan."

    return {
        "protocol": (idl.name if idl and idl.name else program_dir.name),
        "framework": "anchor" if anchor else "native",
        "programId": program_id,
        "anchorVersion": (idl.version if idl else ""),
        "isAnchor": anchor,
        "instructions": instructions,
        "accounts": account_names,
        "types": types,
        "pdas": [
            {
                "account": p.account,
                "struct": p.struct,
                "seeds": p.seeds,
                "bump": p.has_bump,
                "source": p.source,
            }
            for p in pdas
        ],
        "constraints": constraints,
        "discriminators": {"instructions": disc_ix, "accounts": disc_acc},
        "crates": _parse_crates(program_dir),
        "nativeFallback": native_fallback,
        "notes": notes,
    }
