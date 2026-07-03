"""Build orchestration: ``anchor build`` / ``cargo build-sbf``.

Runs the program build so downstream steps can consume the produced IDL and
``.so``. Anchor workspaces (an ``Anchor.toml`` is present) build with
``anchor``; a bare program builds with ``cargo build-sbf``. When the toolchain
is absent the build is skipped with a reason, and any pre-existing artefacts are
still reported.
"""

from __future__ import annotations

from pathlib import Path

from audit_core.runner import run, which
from audit_core.solana.toolspec import ToolSpec, register_tool

register_tool(ToolSpec(
    name="anchor",
    binary="anchor",
    purpose="Build Anchor workspaces and generate the IDL",
    install_hint="cargo install --git https://github.com/coral-xyz/anchor anchor-cli",
))
register_tool(ToolSpec(
    name="cargo-build-sbf",
    binary="cargo-build-sbf",
    purpose="Compile a Solana program to SBF bytecode",
    install_hint="install the Solana tool suite (solana-install)",
))


def _collect_artifacts(program_dir: Path) -> tuple[list[str], list[str]]:
    idl = [str(p.relative_to(program_dir)) for p in program_dir.glob("target/idl/*.json")]
    so = [str(p.relative_to(program_dir)) for p in program_dir.glob("target/**/*.so")]
    return sorted(idl), sorted(so)


def run_build(program_dir: Path, *, skip_tools: bool = False, timeout: int = 600) -> dict:
    """Orchestrate the program build and report artefacts."""
    program_dir = program_dir.resolve()
    is_anchor = (program_dir / "Anchor.toml").is_file()
    tool = "anchor build" if is_anchor else "cargo build-sbf"
    binary = "anchor" if is_anchor else "cargo-build-sbf"

    result: dict = {"tool": tool, "ran": False, "ok": False, "skippedReason": ""}

    if skip_tools:
        result["skippedReason"] = "skipped (--skip-tools)"
    elif not which(binary):
        result["skippedReason"] = f"{binary} not found on PATH"
    else:
        cmd = ["anchor", "build"] if is_anchor else ["cargo", "build-sbf"]
        proc = run(cmd, cwd=program_dir, timeout=timeout)
        result["ran"] = True
        result["ok"] = proc.returncode == 0

    idl, so = _collect_artifacts(program_dir)
    result["idl"] = idl
    result["so"] = so
    return result
