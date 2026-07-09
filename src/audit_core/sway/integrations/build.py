"""Companion Rust test-harness build orchestration for the Sway pack.

A ``forc new --with-tests`` Sway project scaffolds a companion Rust
integration-test crate (``tests/harness.rs`` + ``Cargo.toml``) built on the
``fuels-rs`` SDK, on the same Cargo toolchain the other Rust-family packs
already drive -- the Sway program itself is not built through cargo. Rather
than reimplementing that orchestration, this reuses the shared rust_wasm build
wrapper wholesale (:mod:`audit_core.rust_wasm.integrations.build`), exactly
like the Stylus pack. Skips gracefully with a reason when cargo (or the
companion harness) is absent -- the Sway contract itself is still
fingerprinted and detected purely from its ``.sw`` source, with no ``forc``
invocation required.
"""

from __future__ import annotations

from pathlib import Path

from audit_core.rust_wasm.integrations.build import run_build as _run_build
from audit_core.sway.toolspec import ToolSpec, register_tool

register_tool(ToolSpec(
    name="cargo",
    binary="cargo",
    purpose="Build the companion Rust test-harness crate (cargo build)",
    install_hint="https://rustup.rs",
))


def run_build(program_dir: Path, *, skip_tools: bool = False, timeout: int = 600) -> dict:
    """Build the companion Rust test harness, if any (reuses the rust_wasm build)."""
    return _run_build(program_dir, skip_tools=skip_tools, timeout=timeout)
