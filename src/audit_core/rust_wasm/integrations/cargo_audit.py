"""cargo-audit (RustSec) integration for the rust_wasm pack.

Reuses the shared Rust-family cargo-audit wrapper
(:mod:`audit_core.rust_wasm.cargo`) over the contract crate and normalises each
RustSec advisory into a rust_wasm finding, so dependency advisories fold into
the same findings list as the static detectors. Skips gracefully when
cargo-audit is absent.
"""

from __future__ import annotations

from pathlib import Path

from audit_core.rust_wasm.cargo import cargo_audit
from audit_core.rust_wasm.findings import Finding
from audit_core.rust_wasm.toolspec import ToolSpec, register_tool

_DETECTOR = "rust_wasm.cargo-audit"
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


def run_cargo_audit(program_dir: Path, *, skip_tools: bool = False) -> dict:
    """Run cargo-audit and return a tool result plus normalised findings."""
    program_dir = program_dir.resolve()
    if skip_tools:
        return {"tool": "cargo audit", "ran": False, "ok": False,
                "skippedReason": "skipped (--skip-tools)", "findings": []}
    result = cargo_audit(program_dir)
    payload = result.to_dict()
    payload["findings"] = [_advisory_to_finding(a).to_dict() for a in result.findings]
    return payload
