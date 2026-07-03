"""Run the drink! harness and ingest violations.

drink! tests run under ``cargo test``. This runs them, parses failing tests and
panics, and folds them into the shared findings flow. Skips gracefully when the
toolchain is absent; the parser is covered directly so a seeded violation is
caught without the toolchain present.
"""

from __future__ import annotations

import re
from pathlib import Path

from audit_core.ink.findings import Finding
from audit_core.ink.toolspec import ToolSpec, register_tool
from audit_core.runner import run, which

_DETECTOR = "ink.drink"

register_tool(ToolSpec(
    name="drink",
    binary="cargo",
    purpose="Run drink! scenario/invariant tests (cargo test)",
    install_hint="add drink as a dev-dependency; cargo is required to run the tests",
))

_FAIL = re.compile(r"test\s+(?P<name>\S+)\s+\.\.\.\s+FAILED")
_PANIC = re.compile(r"panicked at\s+'(?P<msg>[^']+)'")
_PANIC2 = re.compile(r"panicked at\s+(?P<msg>.+)")


def parse_failures(text: str) -> list[dict]:
    """Extract failing cargo/drink tests and panics as ``{kind, message}``."""
    seen: set[str] = set()
    out: list[dict] = []

    def add(kind: str, message: str) -> None:
        message = message.strip()
        if message and message not in seen:
            seen.add(message)
            out.append({"kind": kind, "message": message})

    for line in text.splitlines():
        m = _FAIL.search(line)
        if m:
            add("test-failure", m.group("name"))
        m = _PANIC.search(line) or _PANIC2.search(line)
        if m:
            add("panic", m.group("msg"))
    return out


def _to_findings(failures: list[dict]) -> list[dict]:
    return [
        Finding(
            detector=_DETECTOR,
            category="cross-contract-reentrancy",
            severity="high",
            confidence=0.7,
            message=f"{f['kind']}: {f['message']}",
        ).to_dict()
        for f in failures
    ]


def run_drink(contract_dir: Path, *, skip_tools: bool = False, timeout: int = 900) -> dict:
    """Run the drink! tests via cargo test and ingest failures."""
    contract_dir = Path(contract_dir).resolve()
    result: dict = {"tool": "cargo test (drink!)", "ran": False, "ok": False,
                    "skippedReason": "", "findings": []}
    if skip_tools:
        result["skippedReason"] = "skipped (--skip-tools)"
        return result
    if not which("cargo"):
        result["skippedReason"] = "cargo not found on PATH"
        return result

    proc = run(["cargo", "test"], cwd=contract_dir, timeout=timeout)
    failures = parse_failures((proc.stdout or "") + "\n" + (proc.stderr or ""))
    result["ran"] = True
    result["ok"] = proc.returncode == 0 and not failures
    result["findings"] = _to_findings(failures)
    return result
