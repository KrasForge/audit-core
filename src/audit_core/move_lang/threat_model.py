"""Assemble the Move (Aptos / Sui) p2 threat-model artefact.

Mirrors the EVM ``p2_threat_modeling`` outputs for the seamed Move subtree: a
single :func:`run_threat_model` turns a package's fingerprint into the four
threat-model sections auditors need — actors, trust boundaries, invariants, and
environment assumptions.

The sections are *seeded* from :mod:`audit_core.move_lang.fingerprint` /
:mod:`audit_core.move_lang.source` (modules, functions, structs, abilities,
resources / acquires edges, Sui objects and their ownership) and *tied* to
:mod:`audit_core.move_lang.taxonomy`: every trust boundary and invariant carries
a taxonomy ``category`` id and its default severity, so a reader can walk from a
boundary straight into the matching detector class.

Move's linear/resource model shapes the content: actors are the ``signer``,
capability holders, the module publisher / upgrade authority, and (on Sui)
object owners; the headline invariants are resource conservation (no implicit
copy / drop), acquires correctness, Coin/Balance value conservation, capability
non-leak, and Sui object ownership integrity.
"""

from __future__ import annotations

from pathlib import Path

from audit_core.move_lang import source, taxonomy
from audit_core.move_lang.fingerprint import run_fingerprint

# ── heuristic seeds from the parsed source ─────────────────────────────────


def _capability_structs(structs: list[dict]) -> list[str]:
    """Structs that look like capabilities (``AdminCap``, ``TreasuryCap`` …)."""
    caps: list[str] = []
    for s in structs:
        name = s.get("name", "")
        abilities = s.get("abilities", [])
        looks_like_cap = "Cap" in name or name.endswith("Capability")
        # A capability is a stored/keyed authority token, never copyable.
        if looks_like_cap and ("store" in abilities or "key" in abilities):
            caps.append(f"{s.get('module', '')}::{name}")
    return sorted(set(caps))


def _witness_structs(structs: list[dict]) -> list[str]:
    """One-time-witness candidates: drop-only, all-caps, field-free structs."""
    wits: list[str] = []
    for s in structs:
        name = s.get("name", "")
        abilities = s.get("abilities", [])
        if abilities == ["drop"] and name.isupper() and name.isidentifier():
            wits.append(f"{s.get('module', '')}::{name}")
    return sorted(set(wits))


def _signer_functions(functions: list[dict]) -> list[str]:
    """Functions that take a ``signer`` (the authenticated on-chain actor)."""
    out: list[str] = []
    for f in functions:
        if "signer" in f.get("params", ""):
            out.append(f"{f.get('module', '')}::{f.get('name', '')}")
    return sorted(set(out))


def _exposed_functions(functions: list[dict]) -> list[str]:
    """public(friend)/package or entry functions — the callable attack surface."""
    out: list[str] = []
    for f in functions:
        if f.get("entry") or f.get("visibility") in {"friend", "package", "public"}:
            vis = "entry" if f.get("entry") else f.get("visibility", "")
            out.append(f"{f.get('module', '')}::{f.get('name', '')} [{vis}]")
    return sorted(set(out))


_UPGRADE_MARKERS = (
    "UpgradeCap",
    "package::",
    "0x1::code",
    "aptos_framework::code",
    "code::publish_package_txn",
    "resource_account",
)


def _upgrade_evidence(blob: str, cap_names: list[str]) -> list[str]:
    """Markers of a module-publish / upgrade-authority surface."""
    evidence: list[str] = [c for c in cap_names if "Upgrade" in c]
    evidence.extend(m for m in _UPGRADE_MARKERS if m in blob)
    return sorted(set(evidence))


def _cat(cid: str) -> dict:
    """Resolve a taxonomy id into an ``{id, severity, title}`` reference."""
    c = taxonomy.get(cid)  # raises KeyError if the pack drifts from taxonomy
    return {"id": c.id, "severity": c.default_severity, "title": c.title}


# ── section builders ───────────────────────────────────────────────────────


def _build_actors(fp: dict, cap_names: list[str], upgrade: list[str]) -> list[dict]:
    signers = _signer_functions(fp["functions"])
    sui_objects = [f"{o['module']}::{o['name']}" for o in fp.get("suiObjects", [])]
    return [
        {
            "name": "signer",
            "kind": "authenticated-caller",
            "chain": "both",
            "powers": signers,
            "description": "The transaction signer; authority is proven by the "
            "&signer passed into entry / public functions.",
        },
        {
            "name": "capability holder",
            "kind": "capability",
            "chain": "both",
            "powers": cap_names,
            "description": "Whoever holds a capability struct (AdminCap / "
            "TreasuryCap / MintCap …) can invoke the privileged paths it gates.",
        },
        {
            "name": "module publisher / upgrade authority",
            "kind": "governance",
            "chain": "both",
            "powers": upgrade,
            "description": "Controls module publication and the upgrade policy "
            "(Aptos code::publish / Sui UpgradeCap); can change code behind users.",
        },
        {
            "name": "Sui object owner",
            "kind": "object-owner",
            "chain": "sui",
            "powers": sui_objects,
            "description": "The address that owns a Sui object may pass it into "
            "any entry function; shared objects are reachable by anyone.",
        },
    ]


def _build_trust_boundaries(
    fp: dict, witnesses: list[str], upgrade: list[str]
) -> list[dict]:
    exposed = _exposed_functions(fp["functions"])
    sui_ownership = [
        {"object": f"{o['module']}::{o['name']}", "ownership": o.get("ownership", [])}
        for o in fp.get("suiObjects", [])
    ]
    return [
        {
            "name": "public(friend) / entry exposure",
            "chain": "both",
            "category": _cat("public-entry-exposure"),
            "exposedVia": exposed,
            "description": "Every entry / public(friend) / package function is an "
            "external entry point that must justify its authorization.",
        },
        {
            "name": "Sui shared vs owned objects",
            "chain": "sui",
            "category": _cat("sui-object-ownership"),
            "exposedVia": sui_ownership,
            "description": "Shared objects are mutable by anyone via consensus; "
            "owned objects only by their owner. Confusing the two crosses a trust "
            "boundary.",
        },
        {
            "name": "one-time witnesses",
            "chain": "sui",
            "category": _cat("witness-ownership"),
            "exposedVia": witnesses,
            "description": "One-time-witness types authorize init-time singletons; "
            "accepting one without is_one_time_witness verification is a boundary "
            "violation.",
        },
        {
            "name": "module-publish / upgrade policy",
            "chain": "both",
            "category": _cat("upgrade-authority"),
            "exposedVia": upgrade,
            "description": "The publish / upgrade path can swap code under users; "
            "its policy (immutable / compatible / dep-only) is a trust boundary.",
        },
    ]


def _build_invariants(fp: dict, cap_names: list[str]) -> list[dict]:
    resources = [f"{r['module']}::{r['name']}" for r in fp.get("resources", [])]
    acquires = [
        {"function": f"{a['module']}::{a['function']}", "acquires": a.get("acquires", [])}
        for a in fp.get("acquires", [])
    ]
    coin_types = sorted(
        name
        for name in fp.get("abilities", {})
        if name in {"Coin", "Balance"} or name.endswith(("Coin", "Balance"))
    )
    sui_objects = [f"{o['module']}::{o['name']}" for o in fp.get("suiObjects", [])]
    return [
        {
            "id": "resource-conservation",
            "statement": "Resources are conserved: key / resource structs are "
            "never implicitly copied or dropped; each is moved, stored, or "
            "explicitly destroyed exactly once.",
            "chain": "both",
            "category": _cat("resource-leak"),
            "evidence": {"resources": resources},
        },
        {
            "id": "acquires-correctness",
            "statement": "Every function that reads or borrows global storage "
            "declares the matching acquires clause.",
            "chain": "aptos",
            "category": _cat("resource-leak"),
            "evidence": {"acquires": acquires},
        },
        {
            "id": "coin-balance-conservation",
            "statement": "Coin / Balance value is conserved: a value taken by "
            "value is deposited, merged, transferred, or destroyed — never leaked "
            "or double-counted across mint / burn / deposit / withdraw.",
            "chain": "both",
            "category": _cat("native-value-accounting"),
            "evidence": {"valueTypes": coin_types},
        },
        {
            "id": "capability-non-leak",
            "statement": "Capabilities are never returned to, or stored where they "
            "can be obtained by, an untrusted caller.",
            "chain": "both",
            "category": _cat("capability-leak"),
            "evidence": {"capabilities": cap_names},
        },
        {
            "id": "sui-object-ownership-integrity",
            "statement": "Sui object ownership is preserved: shared / owned / "
            "immutable transitions are intended, and objects with the store "
            "ability are not wrapped or transferred outside their policy.",
            "chain": "sui",
            "category": _cat("sui-object-ownership"),
            "evidence": {"objects": sui_objects},
        },
    ]


def _build_assumptions() -> list[dict]:
    return [
        {
            "assumption": "The module publisher / upgrade-authority key is held by "
            "a trusted party (multisig / timelock).",
            "chain": "both",
            "breakageConsequence": "Malicious upgrade swaps code behind users.",
        },
        {
            "assumption": "Aptos global-storage resources are mutated only through "
            "this module's acquires-guarded functions.",
            "chain": "aptos",
            "breakageConsequence": "Unauthorised resource mutation / theft.",
        },
        {
            "assumption": "Sui shared objects are mutated only through the module's "
            "entry functions and consensus ordering is trusted.",
            "chain": "sui",
            "breakageConsequence": "Object-ownership confusion or unintended "
            "public_transfer.",
        },
        {
            "assumption": "Capability types are never copyable and never storable "
            "by untrusted callers.",
            "chain": "both",
            "breakageConsequence": "Privilege escalation via a leaked capability.",
        },
    ]


def run_threat_model(program_dir: Path, *, chain: str | None = None) -> dict:
    """Build the Move p2 threat-model artefact dict for *program_dir*.

    Returns ``{actors, trustBoundaries, invariants, assumptions}`` (plus
    ``protocol`` / ``chain`` context), seeded from the package fingerprint and
    tied to the Move taxonomy.
    """
    program_dir = Path(program_dir).resolve()
    fp = run_fingerprint(program_dir)
    resolved_chain = chain or fp.get("chain", "generic")

    sources = source.load_package(program_dir)
    blob = "\n".join(sf.text for sf in sources)

    cap_names = _capability_structs(fp.get("structs", []))
    witnesses = _witness_structs(fp.get("structs", []))
    upgrade = _upgrade_evidence(blob, cap_names)

    return {
        "protocol": program_dir.name,
        "chain": resolved_chain,
        "framework": "move",
        "actors": _build_actors(fp, cap_names, upgrade),
        "trustBoundaries": _build_trust_boundaries(fp, witnesses, upgrade),
        "invariants": _build_invariants(fp, cap_names),
        "assumptions": _build_assumptions(),
        "notes": "",
    }
