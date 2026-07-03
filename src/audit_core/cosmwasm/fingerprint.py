"""Assemble the CosmWasm fingerprint artefact.

Combines the message JSON schemas (via :mod:`audit_core.cosmwasm.schema`) with
the entry-point scan (:mod:`audit_core.cosmwasm.source`) to capture the
ExecuteMsg / QueryMsg variants, InstantiateMsg fields, the entry-point set (with
the risk-bearing ones and IBC flagged), and crate dependencies. The code id is a
chain-assigned identity, so it is read from a scope/build artefact when present
and otherwise left blank.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from audit_core.cosmwasm import source
from audit_core.cosmwasm.schema import parse_msg_schema
from audit_core.rust_wasm.crates import fingerprint_crates


def _find_schema(contract_dir: Path, keyword: str) -> Path | None:
    for pattern in (f"schema/raw/*{keyword}*.json", f"schema/*{keyword}*.json",
                    f"**/*{keyword}_msg.json"):
        for p in sorted(contract_dir.glob(pattern)):
            if "target" not in p.parts:
                return p
    return None


def _load_schema(contract_dir: Path, keyword: str, override: Path | None):
    path = override or _find_schema(contract_dir, keyword)
    if path is None or not path.exists():
        return None
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError):
        return None


def _find_code_id(contract_dir: Path) -> str:
    for jf in sorted(contract_dir.glob("*.json")):
        try:
            data = json.loads(jf.read_text())
        except (OSError, ValueError):
            continue
        if isinstance(data, dict):
            for key in ("code_id", "codeId"):
                val = data.get(key)
                if isinstance(val, (str, int)) and re.match(r"\d+", str(val)):
                    return str(val)
    return ""


def run_fingerprint(contract_dir: Path, schema_dir: Path | None = None) -> dict:
    """Build the CosmWasm fingerprint artefact dict for *contract_dir*."""
    contract_dir = Path(contract_dir).resolve()
    sources = source.load_contract(contract_dir)
    eps = source.entry_points(sources)

    execute = _load_schema(contract_dir, "execute", None)
    query = _load_schema(contract_dir, "query", None)
    instantiate = _load_schema(contract_dir, "instantiate", None)

    execute_msgs = [v.name for v in parse_msg_schema(execute)] if execute else []
    query_msgs = [v.name for v in parse_msg_schema(query)] if query else []
    instantiate_fields: list[str] = []
    if instantiate:
        variants = parse_msg_schema(instantiate)
        if variants:
            instantiate_fields = variants[0].fields

    code_id = _find_code_id(contract_dir)
    notes = "" if code_id else "code id is chain-assigned; not available offline"

    return {
        "protocol": contract_dir.name,
        "chain": "cosmos",
        "codeId": code_id,
        "contract": contract_dir.name,
        "executeMsgs": execute_msgs,
        "queryMsgs": query_msgs,
        "instantiateFields": instantiate_fields,
        "entryPoints": eps,
        "riskEntryPoints": source.risk_entry_points(eps),
        "hasIbc": source.has_ibc(eps),
        "crates": [c.name for c in fingerprint_crates(contract_dir)],
        "notes": notes,
    }
