"""cargo-contract build orchestration for the ink! pack.

Runs ``cargo contract build`` so downstream steps can consume the produced
``.contract`` bundle and Wasm. Skips gracefully with a reason when
``cargo-contract`` is absent, still reporting any pre-existing artefacts.
"""

from __future__ import annotations

from pathlib import Path

from audit_core.ink.toolspec import ToolSpec, register_tool
from audit_core.runner import run, which

register_tool(ToolSpec(
    name="cargo-contract",
    binary="cargo-contract",
    purpose="Build ink! contracts (.contract bundle, Wasm)",
    install_hint="cargo install cargo-contract",
))


def _collect_artifacts(contract_dir: Path) -> dict:
    bundle = [str(p.relative_to(contract_dir))
              for p in contract_dir.glob("target/ink/*.contract")]
    wasm = [str(p.relative_to(contract_dir))
            for p in contract_dir.glob("target/ink/*.wasm")]
    return {"contract": sorted(bundle), "wasm": sorted(wasm)}


def run_build(contract_dir: Path, *, skip_tools: bool = False, timeout: int = 600) -> dict:
    """Run cargo contract build and report artefacts."""
    contract_dir = contract_dir.resolve()
    result: dict = {"tool": "cargo contract build", "ran": False, "ok": False,
                    "skippedReason": ""}

    if skip_tools:
        result["skippedReason"] = "skipped (--skip-tools)"
    elif not which("cargo-contract"):
        result["skippedReason"] = "cargo-contract not found on PATH"
    else:
        proc = run(["cargo", "contract", "build"], cwd=contract_dir, timeout=timeout)
        result["ran"] = True
        result["ok"] = proc.returncode == 0

    result.update(_collect_artifacts(contract_dir))
    return result
