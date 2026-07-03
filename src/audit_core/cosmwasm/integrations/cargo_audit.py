"""cargo-audit (RustSec) integration for the CosmWasm pack.

Reuses the shared Rust-family cargo-audit wrapper (:mod:`audit_core.rust_wasm`)
over the contract crate and normalises each RustSec advisory into a CosmWasm
finding. No duplication of the shared helper; skips gracefully when cargo-audit
is absent.
"""

from __future__ import annotations

from pathlib import Path

from audit_core.cosmwasm.findings import Finding
from audit_core.cosmwasm.toolspec import ToolSpec, register_tool
from audit_core.rust_wasm.cargo import cargo_audit

_DETECTOR = "cosmwasm.cargo-audit"
_CATEGORY = "dependency-advisory"

register_tool(ToolSpec(
    name="cargo-audit",
    binary="cargo-audit",
    purpose="Scan the contract crate dependencies against the RustSec advisory DB",
    install_hint="cargo install cargo-audit",
))


def _advisory_to_finding(adv: dict) -> Finding:
    where = f"{adv.get('package', '')} {adv.get('version', '')}".strip()
    ident = adv.get("id", "")
    title = adv.get("title", "")
    return Finding(
        detector=_DETECTOR,
        category=_CATEGORY,
        severity="medium",
        confidence=0.9,
        message=f"{ident}: {title} ({where})".strip(": "),
        file="Cargo.lock",
    )


def run_cargo_audit(contract_dir: Path, *, skip_tools: bool = False) -> dict:
    """Run cargo-audit and return a tool result plus normalised findings."""
    contract_dir = contract_dir.resolve()
    if skip_tools:
        return {"tool": "cargo audit", "ran": False, "ok": False,
                "skippedReason": "skipped (--skip-tools)", "findings": []}
    result = cargo_audit(contract_dir)
    payload = result.to_dict()
    payload["findings"] = [_advisory_to_finding(a).to_dict() for a in result.findings]
    return payload
