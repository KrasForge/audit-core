"""``aiken check`` orchestration for the Cardano pack.

``aiken check`` type-checks the project and runs its in-language unit/property
test suite in one pass (``aiken test`` is an alias for the same command), so
this is the pack's secondary-tool step -- the Aiken analogue of the Rust-family
packs' ``cargo-audit`` step, though semantically different (there is no
crates.io-style advisory database for Aiken's GitHub-sourced dependencies;
``aiken check`` is a correctness signal, not a supply-chain one). Written
directly against the shared :mod:`audit_core.runner` subprocess helper, not the
rust_wasm/Cargo integration layer. Skips gracefully with a reason when
``aiken`` is absent, when no ``aiken.toml`` manifest is found, or when told to
via ``skip_tools``.
"""

from __future__ import annotations

import re
from pathlib import Path

from audit_core.cardano.toolspec import ToolSpec, register_tool
from audit_core.runner import run, which

register_tool(ToolSpec(
    name="aiken-check",
    binary="aiken",
    purpose="Type-check the project and run its in-language test suite (aiken check)",
    install_hint="curl -sSfL https://install.aiken-lang.org | bash && aikup",
))

_TOOL = "aiken check"

# `aiken check` prints a final summary line resembling:
#   "... 3 tests | 2 passed | 1 failed"
_SUMMARY_RE = re.compile(r"(?P<passed>\d+)\s+passed[^\d]+(?P<failed>\d+)\s+failed")


def _parse_summary(output: str) -> tuple[int, int]:
    m = _SUMMARY_RE.search(output)
    if not m:
        return 0, 0
    return int(m.group("passed")), int(m.group("failed"))


def _skip(reason: str) -> dict:
    return {
        "tool": _TOOL,
        "ran": False,
        "ok": False,
        "skippedReason": reason,
        "testsPassed": 0,
        "testsFailed": 0,
    }


def run_check(program_dir: Path, *, skip_tools: bool = False, timeout: int = 600) -> dict:
    """Run ``aiken check`` over *program_dir* and report the test summary."""
    program_dir = Path(program_dir).resolve()
    if skip_tools:
        return _skip("skipped (--skip-tools)")
    if not which("aiken"):
        return _skip("aiken not found on PATH")
    if not (program_dir / "aiken.toml").is_file():
        return _skip("no aiken.toml manifest found")

    proc = run(["aiken", "check"], cwd=program_dir, timeout=timeout)
    passed, failed = _parse_summary(proc.stdout + "\n" + proc.stderr)
    return {
        "tool": _TOOL,
        "ran": True,
        "ok": proc.returncode == 0,
        "skippedReason": "",
        "exitCode": proc.returncode,
        "stdout": proc.stdout[-4000:],
        "stderr": proc.stderr[-4000:],
        "testsPassed": passed,
        "testsFailed": failed,
    }
