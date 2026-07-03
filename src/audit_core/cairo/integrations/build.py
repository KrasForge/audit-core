"""scarb build orchestration for the Cairo pack.

Runs ``scarb build`` so downstream steps can consume the produced Sierra/CASM
and ABI. Skips gracefully with a reason when scarb is absent, still reporting any
pre-existing build artefacts.
"""

from __future__ import annotations

from pathlib import Path

from audit_core.cairo.toolspec import ToolSpec, register_tool
from audit_core.runner import run, which

register_tool(ToolSpec(
    name="scarb",
    binary="scarb",
    purpose="Build Cairo packages (Sierra/CASM, ABI)",
    install_hint="see https://docs.swmansion.com/scarb",
))


def _collect_artifacts(contract_dir: Path) -> dict:
    sierra = [str(p.relative_to(contract_dir))
              for p in contract_dir.glob("target/**/*.contract_class.json")]
    casm = [str(p.relative_to(contract_dir))
            for p in contract_dir.glob("target/**/*.compiled_contract_class.json")]
    return {"sierra": sorted(sierra), "casm": sorted(casm)}


def run_build(contract_dir: Path, *, skip_tools: bool = False, timeout: int = 600) -> dict:
    """Run scarb build and report artefacts."""
    contract_dir = contract_dir.resolve()
    result: dict = {"tool": "scarb build", "ran": False, "ok": False, "skippedReason": ""}

    if skip_tools:
        result["skippedReason"] = "skipped (--skip-tools)"
    elif not which("scarb"):
        result["skippedReason"] = "scarb not found on PATH"
    else:
        proc = run(["scarb", "build"], cwd=contract_dir, timeout=timeout)
        result["ran"] = True
        result["ok"] = proc.returncode == 0

    result.update(_collect_artifacts(contract_dir))
    return result
