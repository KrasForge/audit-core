"""Soroban contract build orchestration.

Builds the contract Wasm so downstream steps (Kani, exploit PoCs) can consume
it. Prefers ``stellar contract build`` (the Stellar CLI wrapper) and falls back
to a raw ``cargo build --target wasm32-unknown-unknown --release``. Skips
gracefully with a reason when neither toolchain is present, still reporting any
pre-existing ``.wasm`` artefacts.
"""

from __future__ import annotations

from pathlib import Path

from audit_core.runner import run, which
from audit_core.soroban.toolspec import ToolSpec, register_tool

_WASM_TARGET = "wasm32-unknown-unknown"

register_tool(ToolSpec(
    name="stellar-cli",
    binary="stellar",
    purpose="Build, deploy, and inspect Soroban contracts (Stellar CLI)",
    install_hint="cargo install --locked stellar-cli",
))


def _collect_wasm(contract_dir: Path) -> list[str]:
    out = contract_dir / "target" / _WASM_TARGET / "release"
    if not out.is_dir():
        return []
    return sorted(str(p.relative_to(contract_dir)) for p in out.glob("*.wasm"))


def run_build(contract_dir: Path, *, skip_tools: bool = False, timeout: int = 600) -> dict:
    """Build the Soroban contract Wasm and report artefacts.

    Returns a structured result: which tool ran, whether it succeeded, and the
    ``.wasm`` bundles found under ``target/wasm32-unknown-unknown/release``.
    """
    contract_dir = contract_dir.resolve()
    result: dict = {"tool": "", "ran": False, "ok": False, "skippedReason": ""}

    if skip_tools:
        result["tool"] = "stellar contract build"
        result["skippedReason"] = "skipped (--skip-tools)"
    elif which("stellar"):
        result["tool"] = "stellar contract build"
        proc = run(["stellar", "contract", "build"], cwd=contract_dir, timeout=timeout)
        result["ran"] = True
        result["ok"] = proc.returncode == 0
    elif which("cargo"):
        result["tool"] = "cargo build"
        proc = run(
            ["cargo", "build", "--target", _WASM_TARGET, "--release"],
            cwd=contract_dir, timeout=timeout,
        )
        result["ran"] = True
        result["ok"] = proc.returncode == 0
    else:
        result["tool"] = "stellar contract build"
        result["skippedReason"] = "neither stellar nor cargo found on PATH"

    result["wasm"] = _collect_wasm(contract_dir)
    return result
