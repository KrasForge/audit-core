"""cargo build orchestration for the rust_wasm pack.

Builds the contract to the ``wasm32-unknown-unknown`` target so downstream steps
can consume the produced Wasm. Reuses the shared Rust-family ``cargo_build``
helper and reports any produced ``.wasm`` artefacts. Skips gracefully with a
reason when cargo is absent.
"""

from __future__ import annotations

from pathlib import Path

from audit_core.rust_wasm.cargo import cargo_build
from audit_core.rust_wasm.toolspec import ToolSpec, register_tool

_WASM_TARGET = "wasm32-unknown-unknown"

register_tool(ToolSpec(
    name="cargo",
    binary="cargo",
    purpose="Build the contract Wasm (cargo build --target wasm32-unknown-unknown)",
    install_hint="https://rustup.rs",
))


def _collect_wasm(root: Path) -> list[str]:
    out: list[str] = []
    for profile in ("release", "debug"):
        d = root / "target" / _WASM_TARGET / profile
        if d.is_dir():
            out.extend(str(p.relative_to(root)) for p in d.glob("*.wasm"))
    return sorted(out)


def run_build(program_dir: Path, *, skip_tools: bool = False, timeout: int = 600) -> dict:
    """Build the contract Wasm and report artefacts."""
    program_dir = program_dir.resolve()
    if skip_tools:
        result: dict = {"tool": "cargo build", "ran": False, "ok": False,
                        "skippedReason": "skipped (--skip-tools)"}
    else:
        tr = cargo_build(program_dir, target=_WASM_TARGET, timeout=timeout)
        result = tr.to_dict()
    result["wasm"] = _collect_wasm(program_dir)
    return result
