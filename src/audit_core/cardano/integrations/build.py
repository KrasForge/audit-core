"""``aiken build`` orchestration for the Cardano pack.

Compiles the Aiken project to its CIP-57 Plutus blueprint (``aiken build``
writes ``plutus.json`` at the project root, describing every validator's
on-chain code and its address-deriving hash). Written directly against the
shared :mod:`audit_core.runner` subprocess helper -- Aiken's toolchain has no
Cargo/rustc analogue, so this does not reuse the rust_wasm build integration
the Rust-family packs share. Skips gracefully with a reason when ``aiken`` is
absent, when no ``aiken.toml`` manifest is found, or when told to via
``skip_tools``.
"""

from __future__ import annotations

from pathlib import Path

from audit_core.cardano.toolspec import ToolSpec, register_tool
from audit_core.runner import run, which

register_tool(ToolSpec(
    name="aiken-build",
    binary="aiken",
    purpose="Compile the Aiken project to its CIP-57 Plutus blueprint (aiken build)",
    install_hint="curl -sSfL https://install.aiken-lang.org | bash && aikup",
))

_TOOL = "aiken build"


def _collect_blueprint(root: Path) -> list[str]:
    blueprint = root / "plutus.json"
    return [str(blueprint.relative_to(root))] if blueprint.is_file() else []


def _skip(reason: str, root: Path) -> dict:
    return {
        "tool": _TOOL,
        "ran": False,
        "ok": False,
        "skippedReason": reason,
        "blueprint": _collect_blueprint(root),
    }


def run_build(program_dir: Path, *, skip_tools: bool = False, timeout: int = 600) -> dict:
    """Run ``aiken build`` over *program_dir* and report the produced blueprint."""
    program_dir = Path(program_dir).resolve()
    if skip_tools:
        return _skip("skipped (--skip-tools)", program_dir)
    if not which("aiken"):
        return _skip("aiken not found on PATH", program_dir)
    if not (program_dir / "aiken.toml").is_file():
        return _skip("no aiken.toml manifest found", program_dir)

    proc = run(["aiken", "build"], cwd=program_dir, timeout=timeout)
    return {
        "tool": _TOOL,
        "ran": True,
        "ok": proc.returncode == 0,
        "skippedReason": "",
        "exitCode": proc.returncode,
        "stdout": proc.stdout[-4000:],
        "stderr": proc.stderr[-4000:],
        "blueprint": _collect_blueprint(program_dir),
    }
