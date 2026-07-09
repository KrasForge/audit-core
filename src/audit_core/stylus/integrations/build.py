"""cargo build orchestration for the Stylus pack.

Stylus contracts compile to the same ``wasm32-unknown-unknown`` target as the
generic Rust/Wasm packs, so this pack reuses the shared rust_wasm build
orchestration wholesale (:mod:`audit_core.rust_wasm.integrations.build`) rather
than reimplementing it. Skips gracefully with a reason when cargo is absent.
"""

from __future__ import annotations

from pathlib import Path

from audit_core.rust_wasm.integrations.build import run_build as _run_build
from audit_core.stylus.toolspec import ToolSpec, register_tool

register_tool(ToolSpec(
    name="cargo",
    binary="cargo",
    purpose="Build the contract Wasm (cargo build --target wasm32-unknown-unknown)",
    install_hint="https://rustup.rs && rustup target add wasm32-unknown-unknown",
))


def run_build(program_dir: Path, *, skip_tools: bool = False, timeout: int = 600) -> dict:
    """Build the contract Wasm and report artefacts (reuses the rust_wasm build)."""
    return _run_build(program_dir, skip_tools=skip_tools, timeout=timeout)
