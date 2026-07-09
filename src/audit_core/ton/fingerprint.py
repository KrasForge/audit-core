"""Assemble the TON fingerprint artefact.

Combines a heuristic FunC + Tact source scan (:mod:`audit_core.ton.source`)
with lightweight project-scaffold sniffing to capture what an auditor needs
before triage: whether the program is FunC, Tact, or both, its on-chain
entrypoints (``recv_internal``/``recv_external``/Tact ``receive``/``bounced``/
``init``), its off-chain get-methods, declared message opcodes, a
code-replacement (upgrade) signal, and whether the project looks like a
Blueprint (`@ton/blueprint`, TS-based) or toncli (Python-based) scaffold.

No external tools are required; the scan degrades gracefully to a partial
artefact on a non-TON directory.
"""

from __future__ import annotations

from pathlib import Path

from audit_core.ton import source


def _fn_entry(fn: source.TonFn) -> dict:
    entry: dict = {
        "name": fn.name,
        "kind": fn.kind,
        "language": fn.language,
        "file": fn.file,
        "line": fn.line,
    }
    if fn.language == "tact":
        entry["contract"] = fn.contract
        if fn.selector:
            entry["selector"] = fn.selector
    else:
        entry["impure"] = fn.impure
        if fn.method_id:
            entry["methodId"] = fn.method_id
    return entry


def run_fingerprint(program_dir: Path) -> dict:
    """Build the fingerprint artefact dict for *program_dir*."""
    program_dir = Path(program_dir).resolve()
    sources = source.load_program(program_dir)
    is_func = source.is_func(sources)
    is_tact = source.is_tact(sources)

    all_fns = source.exported_functions(sources)
    entry_points = [fn for fn in all_fns if fn.kind in source.ENTRY_KINDS]
    get_methods = [fn for fn in all_fns if fn.kind in source.GET_KINDS]
    opcodes = source.message_opcodes(sources)
    text = source.joined_text(sources)

    notes = ""
    if not (is_func or is_tact):
        notes = (
            "No FunC (.fc/.func, recv_internal/recv_external/impure) or Tact "
            "(.tact, contract/receive/get fun) markers found; treated as "
            "non-TON (partial fingerprint)."
        )

    return {
        "protocol": program_dir.name,
        "framework": "ton" if (is_func or is_tact) else "unknown",
        "isFunc": is_func,
        "isTact": is_tact,
        "contracts": source.contract_names(sources),
        "entryPoints": [_fn_entry(fn) for fn in entry_points],
        "getMethods": [_fn_entry(fn) for fn in get_methods],
        "functionCount": len(all_fns),
        "messageOpcodes": opcodes,
        "upgradeable": bool(source.UPGRADE_SIGNAL_RE.search(text)),
        "projectMarkers": source.project_markers(program_dir),
        "notes": notes,
    }
