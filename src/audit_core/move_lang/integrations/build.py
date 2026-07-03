"""Move build/test orchestration.

Runs ``aptos move compile`` / ``aptos move test`` (and, in the Sui step,
``sui move build`` / ``sui move test``) so downstream steps can rely on a
building package. Skips gracefully with a reason when the toolchain is absent.
"""

from __future__ import annotations

from pathlib import Path

from audit_core.move_lang.toolspec import ToolSpec, register_tool
from audit_core.runner import run, which

register_tool(ToolSpec(
    name="aptos",
    binary="aptos",
    purpose="Compile and test Aptos Move packages",
    install_hint="see https://aptos.dev (aptos CLI)",
))
register_tool(ToolSpec(
    name="sui",
    binary="sui",
    purpose="Build and test Sui Move packages",
    install_hint="see https://docs.sui.io (sui CLI)",
))

# chain -> (binary, compile/build argv, test argv, label)
_CHAIN_CMDS: dict[str, tuple[str, list[str], list[str], str]] = {
    "aptos": ("aptos", ["move", "compile"], ["move", "test"], "aptos move"),
    "sui": ("sui", ["move", "build"], ["move", "test"], "sui move"),
}


def run_build(
    package_dir: Path, *, chain: str = "aptos", test: bool = False,
    skip_tools: bool = False, timeout: int = 600,
) -> dict:
    """Compile (or test) a Move package for *chain*."""
    package_dir = package_dir.resolve()
    if chain not in _CHAIN_CMDS:
        return {"tool": chain, "ran": False, "ok": False,
                "skippedReason": f"unsupported chain: {chain}"}
    binary, compile_argv, test_argv, label = _CHAIN_CMDS[chain]
    argv = test_argv if test else compile_argv
    result: dict = {"tool": f"{label} {argv[-1]}", "ran": False, "ok": False,
                    "skippedReason": ""}

    if skip_tools:
        result["skippedReason"] = "skipped (--skip-tools)"
        return result
    if not which(binary):
        result["skippedReason"] = f"{binary} not found on PATH"
        return result

    proc = run([binary, *argv], cwd=package_dir, timeout=timeout)
    result["ran"] = True
    result["ok"] = proc.returncode == 0
    return result
