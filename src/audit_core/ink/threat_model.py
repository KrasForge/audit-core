"""ink!-specific p2 threat model.

Produces the ``threat-model.json`` artefact: the actors, trust boundaries,
invariants, and environment assumptions for an ink! contract. Everything is
*seeded* from the pack's own analysis primitives — the fingerprint
(:mod:`audit_core.ink.fingerprint`: messages, selectors, payability), the
``.contract`` metadata model (:mod:`audit_core.ink.metadata`), and a heuristic
source scan (:mod:`audit_core.ink.source`) — and every trust boundary,
invariant, and assumption is tied to an ink! taxonomy category id
(:mod:`audit_core.ink.taxonomy`) so it names the detector class that guards it.

ink! manifestation captured here:

- Actors: ``self.env().caller()``, the contract owner, the code-upgrade
  authority.
- Trust boundaries: cross-contract calls, ``set_code_hash`` upgrades,
  ``#[ink(payable)]`` value transfer, PSP22 token contracts.
- Invariants: balance conservation, storage-key/layout integrity across
  ``set_code_hash``, reentrancy-safe state ordering, and no panic-trap of a
  whole message where the error is recoverable.
"""

from __future__ import annotations

import re
from pathlib import Path

from audit_core.ink import source, taxonomy
from audit_core.ink.checks import _common
from audit_core.ink.fingerprint import _load_metadata, run_fingerprint
from audit_core.ink.metadata import InkMetadata

# ── body feature patterns (mirror the detectors' heuristics) ────────────────

_UPGRADE = re.compile(r"set_code_hash")
_PRIVILEGED_WRITE = re.compile(
    r"self\.(?:owner|admin|governance|config|paused|whitelist|authority|"
    r"manager|root|operator)\b\s*(?:=|\.(?:insert|set|put|remove)\s*\()"
)
_OWNER_HINT = re.compile(
    r"(?i)self\.(?:owner|admin|authority|governance|manager|root|operator)\b|"
    r"\bonly_owner\b|\bonly_admin\b|\bensure_owner\b"
)
_XCALL = re.compile(
    r"\.invoke\s*\(|\.try_invoke\s*\(|build_call|\bCallBuilder\b|\b\w+Ref\b"
)
_NATIVE_XFER = re.compile(r"env\(\)\s*\.\s*transfer\s*\(")
_VALUE_READ = re.compile(r"transferred_value\s*\(\)")
_PSP22 = re.compile(r"(?i)\bPSP22\b|transfer_from\s*\(|\ballowance\s*\(")


def _message_scan(sources: list[source.SourceFile]) -> dict[str, dict]:
    """Feature-scan every ``#[ink(message)]`` body, keyed by message name."""
    out: dict[str, dict] = {}
    for sf in sources:
        text = sf.text
        for m in _common.MESSAGE_FN.finditer(text):
            name = m.group("name")
            brace = m.end() - 1
            body = text[brace + 1:_common.body_end(text, brace)]
            flags = m.group("flags") or ""
            # A *Ref-typed parameter or PSP22 arg signals a cross-contract /
            # token boundary even when the call itself is on that binding, so
            # scan the signature params alongside the body for those two.
            sig_body = (m.group("params") or "") + "\n" + body
            out[name] = {
                "file": sf.path,
                "line": text.count("\n", 0, m.start()) + 1,
                "payable": "payable" in flags,
                "upgrade": bool(_UPGRADE.search(body)),
                "privileged": bool(_PRIVILEGED_WRITE.search(body)),
                "owner_hint": bool(_OWNER_HINT.search(body)),
                "cross_contract": bool(_XCALL.search(sig_body)),
                "native_transfer": bool(_NATIVE_XFER.search(body)),
                "value_read": bool(_VALUE_READ.search(body)),
                "psp22": bool(_PSP22.search(sig_body)),
            }
    return out


# ── taxonomy-tied builders ──────────────────────────────────────────────────

def _tag(category_id: str) -> tuple[str, str]:
    """Return ``(id, default_severity)`` for a taxonomy category (validates id)."""
    cat = taxonomy.get(category_id)
    return cat.id, cat.default_severity


def _actors(fp: dict, scan: dict[str, dict]) -> list[dict]:
    messages = fp.get("messages", [])
    mutating = sorted(str(m["label"]) for m in messages if m.get("mutates"))

    actors: list[dict] = [{
        "name": "caller",
        "role": "external-caller",
        "source": "self.env().caller()",
        "trust": "untrusted",
        "description": (
            "The AccountId that invoked the current message. Every "
            "#[ink(message)] is reachable by an arbitrary caller unless it "
            "checks self.env().caller()."
        ),
        "powers": mutating,
    }]

    owner_powers = sorted(
        name for name, b in scan.items() if b["privileged"] or b["upgrade"]
    )
    if owner_powers or any(b["owner_hint"] for b in scan.values()):
        actors.append({
            "name": "owner",
            "role": "contract-owner",
            "source": "stored owner/admin AccountId",
            "trust": "trusted",
            "description": (
                "The privileged account the contract stores (owner/admin/"
                "authority). Gates configuration and privileged state writes; "
                "compromise is a full loss-of-funds path."
            ),
            "powers": owner_powers,
        })

    upgrade_powers = sorted(name for name, b in scan.items() if b["upgrade"])
    if upgrade_powers:
        actors.append({
            "name": "code-upgrade-authority",
            "role": "code-upgrade-authority",
            "source": "set_code_hash caller",
            "trust": "trusted",
            "description": (
                "The account authorized to call set_code_hash and replace the "
                "contract's executing code hash, inheriting all existing state."
            ),
            "powers": upgrade_powers,
        })
    return actors


def _boundary(
    category_id: str, boundary: str, present: bool, sites: list[str], desc: str,
) -> dict:
    cid, sev = _tag(category_id)
    return {
        "boundary": boundary,
        "category": cid,
        "severity": sev,
        "present": present,
        "sites": sites,
        "description": desc,
    }


def _trust_boundaries(fp: dict, scan: dict[str, dict], psp22_blob: bool) -> list[dict]:
    xcall = sorted(n for n, b in scan.items() if b["cross_contract"])
    upgrade = sorted(n for n, b in scan.items() if b["upgrade"])
    value = sorted(
        {n for n, b in scan.items()
         if b["payable"] or b["native_transfer"] or b["value_read"]}
        | {str(m["label"]) for m in fp.get("messages", []) if m.get("payable")}
    )
    psp22 = sorted(n for n, b in scan.items() if b["psp22"])
    return [
        _boundary(
            "cross-contract-reentrancy", "cross-contract call",
            bool(xcall), xcall,
            "invoke/try_invoke/build_call and *Ref calls hand control to "
            "another (untrusted) contract that may re-enter or revert.",
        ),
        _boundary(
            "upgrade-authority", "set_code_hash upgrade",
            bool(upgrade), upgrade,
            "set_code_hash swaps the executing code hash; the replacement must "
            "be authority-gated and preserve the storage layout of live state.",
        ),
        _boundary(
            "native-value-accounting", "#[ink(payable)] value transfer",
            bool(value), value,
            "Payable messages and env().transfer move native value across the "
            "contract boundary and must be accounted via transferred_value().",
        ),
        _boundary(
            "token-compatibility", "PSP22 token contract",
            bool(psp22 or psp22_blob), psp22,
            "PSP22 calls (transfer_from/allowance) cross into a token contract "
            "whose return semantics and decimals are not guaranteed.",
        ),
    ]


def _invariant(
    category_id: str, inv_id: str, statement: str, rationale: str, relevant: bool,
) -> dict:
    cid, sev = _tag(category_id)
    return {
        "id": inv_id,
        "invariant": statement,
        "category": cid,
        "severity": sev,
        "relevant": relevant,
        "rationale": rationale,
    }


def _invariants(fp: dict, scan: dict[str, dict]) -> list[dict]:
    has_value = (
        any(b["payable"] or b["native_transfer"] or b["value_read"]
            for b in scan.values())
        or any(m.get("payable") for m in fp.get("messages", []))
    )
    has_upgrade = any(b["upgrade"] for b in scan.values())
    has_xcall = any(b["cross_contract"] for b in scan.values())
    return [
        _invariant(
            "native-value-accounting", "balance-conservation",
            "Accounted balances sum to the native value the contract holds; "
            "every payable receipt and transfer out is booked.",
            "Payable messages and env().transfer move value; value that is not "
            "booked is either trapped or drainable.",
            has_value,
        ),
        _invariant(
            "upgrade-authority", "storage-layout-integrity",
            "Storage keys and layout are preserved across set_code_hash so the "
            "upgraded code reads back the same live state.",
            "set_code_hash keeps the raw storage cells; a layout or key change "
            "silently corrupts or orphans existing state.",
            has_upgrade,
        ),
        _invariant(
            "cross-contract-reentrancy", "reentrancy-safe-state-ordering",
            "State effects are committed before any external cross-contract "
            "call (checks-effects-interactions), or a reentrancy guard is held.",
            "A callee can re-enter before effects settle and observe or exploit "
            "stale state.",
            has_xcall,
        ),
        _invariant(
            "dos-griefing", "no-panic-trap",
            "A recoverable error returns Result::Err rather than panicking, so a "
            "single failure does not trap the whole message.",
            "A panic traps the entire message; recoverable paths that unwrap or "
            "assert can be griefed into bricking the call.",
            True,
        ),
    ]


def _assumptions(fp: dict, scan: dict[str, dict], psp22_blob: bool) -> list[dict]:
    def _entry(category_id: str, text: str) -> dict:
        cid, sev = _tag(category_id)
        return {
            "assumption": text,
            "category": cid,
            "severity": sev,
            "enforcedInCode": False,
        }

    out: list[dict] = [
        _entry(
            "integer-overflow",
            "Release builds keep overflow-checks enabled; otherwise "
            "value-carrying arithmetic wraps silently.",
        ),
    ]
    if any(b["upgrade"] for b in scan.values()):
        out.append(_entry(
            "upgrade-authority",
            "set_code_hash migrations preserve the storage key layout of the "
            "live state they inherit.",
        ))
    if any(b["cross_contract"] for b in scan.values()):
        out.append(_entry(
            "cross-contract-reentrancy",
            "Cross-contract callees are untrusted: they may re-enter, revert, "
            "or return adversarial data.",
        ))
    if psp22_blob or any(b["psp22"] for b in scan.values()):
        out.append(_entry(
            "token-compatibility",
            "PSP22 token contracts honor the standard transfer/allowance return "
            "semantics and report their own decimals.",
        ))
    if not fp.get("codeHash"):
        out.append(_entry(
            "upgrade-authority",
            "Code hash was not computed offline; run cargo-contract build to "
            "bind the audited source to a deployed code hash.",
        ))
    return out


def run_threat_model(
    contract_dir: Path, metadata_path: Path | None = None,
) -> dict:
    """Build the ink! threat-model artefact dict for *contract_dir*.

    Returns ``{actors, trustBoundaries, invariants, assumptions}`` (plus
    protocol/contract context), seeded from the fingerprint, the ``.contract``
    metadata, and a heuristic source scan.
    """
    contract_dir = Path(contract_dir).resolve()
    sources = source.load_contract(contract_dir)
    md: InkMetadata | None = _load_metadata(contract_dir, metadata_path)
    fp = run_fingerprint(contract_dir, metadata_path)

    scan = _message_scan(sources)
    blob = "\n".join(sf.text for sf in sources)
    psp22_blob = bool(_PSP22.search(blob))

    ink_version = md.ink_version if md is not None else fp.get("inkVersion", "")

    return {
        "protocol": fp.get("protocol", ""),
        "contract": fp.get("contract", ""),
        "chain": "substrate",
        "inkVersion": ink_version,
        "actors": _actors(fp, scan),
        "trustBoundaries": _trust_boundaries(fp, scan, psp22_blob),
        "invariants": _invariants(fp, scan),
        "assumptions": _assumptions(fp, scan, psp22_blob),
        "notes": (
            "ink! p2 threat model: actors, trust boundaries, invariants and "
            "assumptions seeded from the fingerprint and source scan and tied "
            "to the ink! taxonomy."
        ),
    }
