"""cargo wasm build orchestration for the CosmWasm pack.

Builds the contract to Wasm (``cargo build --target wasm32-unknown-unknown
--release``, the ``cargo wasm`` alias) so downstream steps can consume the Wasm
artefact and schema. Skips gracefully with a reason when cargo is absent, still
reporting any pre-existing Wasm output.
"""

from __future__ import annotations

from pathlib import Path

from audit_core.cosmwasm.toolspec import ToolSpec, register_tool
from audit_core.runner import run, tool_envelope

register_tool(ToolSpec(
    name="cargo-wasm",
    binary="cargo",
    purpose="Build a CosmWasm contract to Wasm (wasm32-unknown-unknown)",
    install_hint="rustup target add wasm32-unknown-unknown",
))

_WASM_ARGV = ["build", "--target", "wasm32-unknown-unknown", "--release", "--lib"]


def _collect_artifacts(contract_dir: Path) -> dict:
    wasm = [str(p.relative_to(contract_dir))
            for p in contract_dir.glob("target/wasm32-unknown-unknown/release/*.wasm")]
    schema = [str(p.relative_to(contract_dir)) for p in contract_dir.glob("schema/**/*.json")]
    return {"wasm": sorted(wasm), "schema": sorted(schema)}


def run_build(contract_dir: Path, *, skip_tools: bool = False, timeout: int = 600) -> dict:
    """Run the cargo wasm build and report artefacts."""
    contract_dir = contract_dir.resolve()
    result, should_run = tool_envelope("cargo wasm", "cargo", skip_tools=skip_tools)

    if should_run:
        proc = run(["cargo", *_WASM_ARGV], cwd=contract_dir, timeout=timeout)
        result["ran"] = True
        result["ok"] = proc.returncode == 0

    result.update(_collect_artifacts(contract_dir))
    return result
