"""Run dynamic analysis (``forc test``) and ingest violations.

Runs the Sway in-language test suite, parses its output for failed test cases,
reverts and assertion failures, and folds each into a sway finding so dynamic
results share the triage flow with the static detectors. Skips gracefully when
the toolchain is absent. The output parser is exercised directly against
captured tool output, so a seeded violation is caught even without ``forc``
present.

Mirrors the Solana pack's ``dynamic/run.py`` (the ``parse_violations`` →
``_to_findings`` pattern), adapted to ``forc test``'s output shape.
"""

from __future__ import annotations

import re
from pathlib import Path

from audit_core.runner import run, tool_envelope
from audit_core.sway.findings import Finding
from audit_core.sway.toolspec import ToolSpec, register_tool

_DETECTOR = "sway.dynamic"

register_tool(ToolSpec(
    name="forc-test",
    binary="forc",
    purpose="Run the Sway in-language test suite and ingest failures",
    install_hint="https://install.fuel.network",
))

_TEST_FAIL = re.compile(r"^\s*test\s+(\S+)\s+\.\.\.\s+FAILED\b")
_REVERT = re.compile(r"(?i)revert(?:ed)?(?:\s+code)?:\s*(\S+)")
_ASSERT = re.compile(r"(?i)(assert(?:ion)?\b[^\n]*fail[^\n]*)")
_PANIC = re.compile(r"panicked at\s+'([^']+)'")


def _category(message: str) -> str:
    """Map a violation message to a sway taxonomy id (best-effort)."""
    low = message.lower()
    if "overflow" in low or "underflow" in low:
        return "arithmetic-overflow"
    if "revert" in low:
        return "unexpected-revert"
    if "unauthor" in low or "access" in low or "owner" in low:
        return "access-control"
    return "dynamic-violation"


def _classify(message: str, *, test: bool = False, revert: bool = False) -> str:
    low = message.lower()
    if revert:
        return "revert"
    if test:
        return "test-failure"
    if "assert" in low:
        return "assertion"
    return "panic"


def parse_violations(text: str) -> list[dict]:
    """Extract violations from ``forc test`` output as ``{kind, message}``."""
    seen: set[str] = set()
    out: list[dict] = []

    def add(message: str, *, test: bool = False, revert: bool = False) -> None:
        message = message.strip().rstrip(".")
        if message and message not in seen:
            seen.add(message)
            out.append({"kind": _classify(message, test=test, revert=revert), "message": message})

    for line in text.splitlines():
        m = _PANIC.search(line)
        if m:
            add(m.group(1))
            continue
        m = _ASSERT.search(line)
        if m:
            add(m.group(1))
            continue
        m = _TEST_FAIL.match(line)
        if m:
            name = m.group(1)
            rev = _REVERT.search(line)
            if rev:
                add(f"{name}: revert code {rev.group(1)}", revert=True)
            else:
                add(name, test=True)
            continue
        m = _REVERT.search(line)
        if m:
            add(f"revert code {m.group(1)}", revert=True)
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
    """Run ``forc test`` and ingest any failed tests / reverts / assertions."""
    program_dir = program_dir.resolve()
    result, should_run = tool_envelope("forc-test", "forc", skip_tools=skip_tools,
                                       install_hint="https://install.fuel.network")
    result["findings"] = []
    if not should_run:
        return result

    proc = run(["forc", "test"], cwd=program_dir, timeout=timeout)
    combined = (proc.stdout or "") + "\n" + (proc.stderr or "")
    violations = parse_violations(combined)
    result["ran"] = True
    result["ok"] = proc.returncode == 0 and not violations
    result["findings"] = _to_findings(violations)
    return result
