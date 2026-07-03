"""Run dynamic analysis (anchor test / Trident) and ingest violations.

Runs the requested dynamic tool, parses its output for test failures and
invariant/panic violations, and folds each into a Solana finding so dynamic
results share the triage flow with the static detectors. Skips gracefully when
the tool is absent. The output parser is exercised directly against captured
tool output, so a seeded invariant violation is caught even without the
toolchain present.
"""

from __future__ import annotations

import re
from pathlib import Path

from audit_core.runner import run, which
from audit_core.solana.findings import Finding
from audit_core.solana.integrations._external import map_category
from audit_core.solana.toolspec import ToolSpec, register_tool

_DETECTOR = "solana.dynamic"

register_tool(ToolSpec(
    name="trident",
    binary="trident",
    purpose="Coverage-guided invariant fuzzing for Anchor programs",
    install_hint="cargo install trident-cli",
))

_PANIC = re.compile(r"panicked at\s+'([^']+)'")
_PANIC2 = re.compile(r"panicked at\s+(.+)")
_INVARIANT = re.compile(r"(?i)(invariant\b[^\n]*)")
_ASSERT = re.compile(r"(?i)(assertion\b[^\n]*failed[^\n]*)")
_MOCHA_FAIL = re.compile(r"^\s*\d+\)\s+(.+)$")


def _classify(message: str, *, mocha: bool = False) -> str:
    low = message.lower()
    if mocha:
        return "test-failure"
    if "invariant" in low:
        return "invariant"
    if "assertion" in low or "assert" in low:
        return "assertion"
    return "panic"


def parse_violations(text: str) -> list[dict]:
    """Extract violations from anchor/Trident output as ``{kind, message}``.

    A panic wrapper usually carries the real message (an invariant or assertion
    string), so the core message is extracted first and then classified by its
    content rather than by which line pattern matched.
    """
    seen: set[str] = set()
    out: list[dict] = []

    def add(message: str, *, mocha: bool = False) -> None:
        message = message.strip()
        if message and message not in seen:
            seen.add(message)
            out.append({"kind": _classify(message, mocha=mocha), "message": message})

    for line in text.splitlines():
        m = _PANIC.search(line) or _PANIC2.search(line)
        if m:
            add(m.group(1))
            continue
        m = _INVARIANT.search(line)
        if m:
            add(m.group(1))
            continue
        m = _ASSERT.search(line)
        if m:
            add(m.group(1))
            continue
        m = _MOCHA_FAIL.match(line)
        if m:
            add(m.group(1), mocha=True)
    return out


def _to_findings(violations: list[dict]) -> list[dict]:
    findings: list[dict] = []
    for v in violations:
        findings.append(Finding(
            detector=_DETECTOR,
            category=map_category(v["message"]),
            severity="high",
            confidence=0.8,
            message=f"{v['kind']}: {v['message']}",
        ).to_dict())
    return findings


def run_dynamic(program_dir: Path, *, tool: str = "anchor", skip_tools: bool = False,
                timeout: int = 900) -> dict:
    """Run ``anchor test`` or ``trident fuzz`` and ingest any violations."""
    program_dir = program_dir.resolve()
    binary, argv, label = {
        "anchor": ("anchor", ["test"], "anchor test"),
        "trident": ("trident", ["fuzz"], "trident fuzz"),
    }.get(tool, ("anchor", ["test"], "anchor test"))

    result = {"tool": label, "ran": False, "ok": False, "skippedReason": "", "findings": []}
    if skip_tools:
        result["skippedReason"] = "skipped (--skip-tools)"
        return result
    if not which(binary):
        result["skippedReason"] = f"{binary} not found on PATH"
        return result

    proc = run([binary, *argv], cwd=program_dir, timeout=timeout)
    combined = (proc.stdout or "") + "\n" + (proc.stderr or "")
    violations = parse_violations(combined)
    result["ran"] = True
    result["ok"] = proc.returncode == 0 and not violations
    result["findings"] = _to_findings(violations)
    return result
