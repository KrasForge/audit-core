"""cargo-audit (RustSec) integration for the Stylus pack.

Reuses the shared rust_wasm cargo-audit wrapper
(:mod:`audit_core.rust_wasm.integrations.cargo_audit`) wholesale rather than
reimplementing the advisory-to-finding normalisation, so dependency advisories
fold into the same findings shape as the static detectors. Skips gracefully
when cargo-audit is absent.
"""

from __future__ import annotations

from pathlib import Path

from audit_core.rust_wasm.integrations.cargo_audit import run_cargo_audit as _run_cargo_audit
from audit_core.stylus.toolspec import ToolSpec, register_tool

register_tool(ToolSpec(
    name="cargo-audit",
    binary="cargo-audit",
    purpose="Scan the contract crate dependencies against the RustSec advisory DB",
    install_hint="cargo install cargo-audit",
))


def run_cargo_audit(program_dir: Path, *, skip_tools: bool = False) -> dict:
    """Run cargo-audit and normalise advisories (reuses the rust_wasm wrapper)."""
    return _run_cargo_audit(program_dir, skip_tools=skip_tools)
