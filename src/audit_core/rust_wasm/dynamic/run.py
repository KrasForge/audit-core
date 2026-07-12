"""Run dynamic analysis (``cargo test``) and ingest violations.

Runs the crate's test suite, parses its output for panics, assertion failures
and failed test cases, and folds each into a rust_wasm finding so dynamic
results share the triage flow with the static detectors. Skips gracefully when
the toolchain is absent. The output parser is exercised directly against
captured tool output, so a seeded violation is caught even without ``cargo``
present.

Mirrors the Solana pack's ``dynamic/run.py`` (the ``parse_violations`` →
``_to_findings`` pattern), adapted to ``cargo test``'s output shape.
"""

from __future__ import annotations

import re
from pathlib import Path

from audit_core.runner import run, tool_envelope
from audit_core.rust_wasm.findings import Finding
from audit_core.rust_wasm.toolspec import ToolSpec, register_tool

_DETECTOR = "rust_wasm.dynamic"

register_tool(ToolSpec(
    name="cargo-test",
    binary="cargo",
    purpose="Run the crate test suite and ingest failures as dynamic findings",
    install_hint="https://rustup.rs",
))

_PANIC = re.compile(r"panicked at\s+'([^']+)'")
_PANIC2 = re.compile(r"panicked at\s+(.+?)(?:,\s+[^,]+:\d+:\d+)?\s*$")
_TEST_FAIL = re.compile(r"^test\s+(\S.*?)\s+\.\.\.\s+FAILED\s*$")
_OVERFLOW = re.compile(r"(?i)(attempt to (?:add|subtract|multiply|divide)[^\n]*overflow[^\n]*)")


def _category(message: str) -> str:
    """Map a violation message to a rust_wasm taxonomy id (best-effort)."""
    low = message.lower()
    if "overflow" in low or "underflow" in low:
        return "arithmetic-overflow"
    if "invariant" in low:
        return "invariant-violation"
    if "unauthor" in low or "access" in low or "owner" in low:
        return "access-control"
    return "dynamic-violation"


def _classify(message: str, *, test: bool = False) -> str:
    low = message.lower()
    if test:
        return "test-failure"
    if "overflow" in low or "underflow" in low:
        return "overflow"
    if "invariant" in low:
        return "invariant"
    if "assert" in low:
        return "assertion"
    return "panic"


def parse_violations(text: str) -> list[dict]:
    """Extract violations from ``cargo test`` output as ``{kind, message}``.

    A panic wrapper usually carries the real message (an assertion or overflow
    string), so the core message is extracted first and classified by content
    rather than by which line pattern matched. Failed test-case names are also
    captured so a failure with no panic text still surfaces.
    """
    seen: set[str] = set()
    out: list[dict] = []

    def add(message: str, *, test: bool = False) -> None:
        message = message.strip().rstrip(".")
        if message and message not in seen:
            seen.add(message)
            out.append({"kind": _classify(message, test=test), "message": message})

    for line in text.splitlines():
        m = _OVERFLOW.search(line)
        if m:
            add(m.group(1))
            continue
        m = _PANIC.search(line) or _PANIC2.search(line)
        if m and "panicked at" in line:
            add(m.group(1))
            continue
        m = _TEST_FAIL.match(line)
        if m:
            add(m.group(1), test=True)
    return out


def _to_findings(violations: list[dict]) -> list[dict]:
    findings: list[dict] = []
    for v in violations:
        findings.append(Finding(
            detector=_DETECTOR,
            category=_category(v["message"]),
            severity="high",
            confidence=0.8,
            message=f"{v['kind']}: {v['message']}",
        ).to_dict())
    return findings


def run_dynamic(program_dir: Path, *, skip_tools: bool = False,
                timeout: int = 900) -> dict:
    """Run ``cargo test`` and ingest any panics / assertion / test failures."""
    program_dir = program_dir.resolve()
    result, should_run = tool_envelope("cargo-test", "cargo", skip_tools=skip_tools,
                                        install_hint="https://rustup.rs")
    result["findings"] = []
    if not should_run:
        return result

    proc = run(["cargo", "test"], cwd=program_dir, timeout=timeout)
    combined = (proc.stdout or "") + "\n" + (proc.stderr or "")
    violations = parse_violations(combined)
    result["ran"] = True
    result["ok"] = proc.returncode == 0 and not violations
    result["findings"] = _to_findings(violations)
    return result
