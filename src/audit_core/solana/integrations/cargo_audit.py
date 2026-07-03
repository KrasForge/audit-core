"""cargo-audit (RustSec) integration for the Solana pack.

Runs the shared Rust-family cargo-audit wrapper over the program crates and
normalises each RustSec advisory into a Solana :class:`Finding`. Skips
gracefully when cargo-audit is not installed.
"""

from __future__ import annotations

from pathlib import Path

from audit_core.rust_wasm.cargo import cargo_audit
from audit_core.solana.findings import Finding
from audit_core.solana.toolspec import ToolSpec, register_tool

_DETECTOR = "solana.cargo-audit"
_CATEGORY = "dependency-advisory"

register_tool(ToolSpec(
    name="cargo-audit",
    binary="cargo-audit",
    purpose="Scan crate dependencies against the RustSec advisory database",
    install_hint="cargo install cargo-audit",
))


def _advisory_to_finding(adv: dict) -> Finding:
    pkg = adv.get("package", "")
    version = adv.get("version", "")
    ident = adv.get("id", "")
    title = adv.get("title", "")
    where = f"{pkg} {version}".strip()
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
        return {
            "tool": "cargo audit",
            "ran": False,
            "ok": False,
            "skippedReason": "skipped (--skip-tools)",
            "findings": [],
        }
    result = cargo_audit(program_dir)
    findings = [_advisory_to_finding(a).to_dict() for a in result.findings]
    payload = result.to_dict()
    payload["findings"] = findings
    return payload
