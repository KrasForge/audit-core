"""cargo-audit (RustSec) integration for the Sway pack.

Scans the companion Rust test-harness crate's dependencies (the ``fuels-rs``
SDK pulled in by ``forc new --with-tests``) against the RustSec advisory DB.
Reuses the shared rust_wasm cargo-audit wrapper wholesale
(:mod:`audit_core.rust_wasm.integrations.cargo_audit`), exactly like the
Stylus pack, so advisories fold into the same findings shape as the static
detectors. Skips gracefully when cargo-audit or a Cargo.toml is absent.
"""

from __future__ import annotations

from pathlib import Path

from audit_core.rust_wasm.integrations.cargo_audit import run_cargo_audit as _run_cargo_audit
from audit_core.sway.toolspec import ToolSpec, register_tool

register_tool(ToolSpec(
    name="cargo-audit",
    binary="cargo-audit",
    purpose="Scan the companion Rust test-harness (fuels-rs) dependencies against the RustSec advisory DB",
    install_hint="cargo install cargo-audit",
))


def run_cargo_audit(program_dir: Path, *, skip_tools: bool = False) -> dict:
    """Run cargo-audit over the companion Rust harness (reuses the rust_wasm wrapper)."""
    return _run_cargo_audit(program_dir, skip_tools=skip_tools)
