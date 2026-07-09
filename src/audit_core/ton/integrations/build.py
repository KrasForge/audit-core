"""FunC/Tact build orchestration for the TON pack.

TON has no single build tool the way Cargo is for Rust: a FunC project
compiles via the ``func`` compiler (emitting Fift assembly that ``fift`` then
assembles into a deployable BoC), and a Tact project compiles via the
``tact`` compiler (itself emitting FunC and driving ``func``/``fift``
internally). This is a TON-native best-effort wrapper around whichever
compiler applies to the program's source -- it does not reuse
:mod:`audit_core.rust_wasm` (TON is not Rust) -- and degrades gracefully
(``ran=False``, a ``skippedReason``) when the matching toolchain is absent.
"""

from __future__ import annotations

from pathlib import Path

from audit_core.runner import run, which
from audit_core.ton import source
from audit_core.ton.toolspec import ToolSpec, register_tool

register_tool(ToolSpec(
    name="func-build",
    binary="func",
    purpose="Compile .fc/.func sources to Fift assembly (func -o out.fif ...)",
    install_hint="https://docs.ton.org/develop/smart-contracts/environment/installation",
))
register_tool(ToolSpec(
    name="tact-build",
    binary="tact",
    purpose="Compile a Tact project (tact --config tact.config.json)",
    install_hint="npm install -g @tact-lang/compiler",
))


def _skipped(tool: str, reason: str) -> dict:
    return {"tool": tool, "ran": False, "ok": False, "skippedReason": reason, "artifacts": []}


def _build_tact(program_dir: Path, tact_files: list[str], timeout: int) -> dict:
    if not which("tact"):
        return _skipped("tact", "tact not found on PATH (npm install -g @tact-lang/compiler)")
    config = program_dir / "tact.config.json"
    if config.is_file():
        proc = run(["tact", "--config", str(config)], cwd=program_dir, timeout=timeout)
        artifacts = [str(config)]
    elif len(tact_files) == 1:
        proc = run(["tact", tact_files[0]], cwd=program_dir, timeout=timeout)
        artifacts = list(tact_files)
    else:
        return _skipped(
            "tact",
            "no tact.config.json and not exactly one .tact file to infer an "
            "entry point from",
        )
    return {
        "tool": "tact",
        "ran": True,
        "ok": proc.returncode == 0,
        "skippedReason": "",
        "artifacts": artifacts,
    }


def _build_func(program_dir: Path, func_files: list[str], timeout: int) -> dict:
    if not which("func"):
        return _skipped("func", "func not found on PATH")
    if not func_files:
        return _skipped("func", "no .fc/.func sources found")
    out_fif = "audit-core-build.fif"
    proc = run(["func", "-APS", "-o", out_fif, *func_files], cwd=program_dir, timeout=timeout)
    artifacts = [out_fif] if (program_dir / out_fif).is_file() else []
    return {
        "tool": "func",
        "ran": True,
        "ok": proc.returncode == 0,
        "skippedReason": "",
        "artifacts": artifacts,
    }


def run_build(program_dir: Path, *, skip_tools: bool = False, timeout: int = 600) -> dict:
    """Compile the program with whichever TON toolchain applies.

    Prefers Tact when the program has Tact sources (a Tact project's
    generated FunC would otherwise also look like a plain FunC project);
    falls back to ``func`` for a FunC-only program. Skips gracefully
    (``ran=False``) when the matching toolchain is absent, or when
    *skip_tools* is set.
    """
    program_dir = Path(program_dir).resolve()
    if skip_tools:
        return _skipped("", "tool invocation skipped (skip_tools=True)")

    sources = source.load_program(program_dir)
    tact_files = [sf.path for sf in sources if sf.path.endswith(source.TACT_EXT)]
    func_files = [sf.path for sf in sources if sf.path.endswith(source.FUNC_EXTS)]

    if tact_files:
        return _build_tact(program_dir, tact_files, timeout)
    if func_files:
        return _build_func(program_dir, func_files, timeout)
    return _skipped("", "no FunC/Tact sources found under program_dir")
