"""Run dynamic analysis (``aiken check``) and ingest per-test violations.

``aiken check`` type-checks the project and runs its in-language unit/property
test suite. The pack's ``integrations/check.py`` already reports the aggregate
pass/fail *summary*; this module complements it by parsing the **individual**
failing tests out of the same output and folding each into a cardano finding so
a specific failing property shares the triage flow with the static detectors
(the other packs' dynamic-run behaviour). Skips gracefully when ``aiken`` is
absent. The parser is exercised directly against captured output, so a seeded
failure is caught even without the toolchain present.
"""

from __future__ import annotations

import re
from pathlib import Path

from audit_core.cardano.findings import Finding
from audit_core.cardano.toolspec import ToolSpec, register_tool
from audit_core.runner import run, tool_envelope

_DETECTOR = "cardano.dynamic"

register_tool(ToolSpec(
    name="aiken-test",
    binary="aiken",
    purpose="Run the Aiken test suite and ingest individual failing tests",
    install_hint="curl -sSfL https://install.aiken-lang.org | bash && aikup",
))

# `aiken check` prints one line per test, e.g.
#   │ FAIL [mem: 1200, cpu: 300000] conserves_supply
_FAIL = re.compile(r"(?i)\bFAIL\b\s*(?:\[[^\]]*\])?\s*(\S+)")


def parse_violations(text: str) -> list[dict]:
    """Extract failing tests from ``aiken check`` output as ``{kind, message}``."""
    seen: set[str] = set()
    out: list[dict] = []
    for line in text.splitlines():
        m = _FAIL.search(line)
        if not m:
            continue
        name = m.group(1).strip().strip("│┃|").strip()
        if name and name not in seen:
            seen.add(name)
            out.append({"kind": "test-failure", "message": name})
    return out


def _to_findings(violations: list[dict]) -> list[dict]:
    findings: list[dict] = []
    for v in violations:
        findings.append(Finding(
            detector=_DETECTOR,
            category="dynamic-violation",
            severity="high",
            confidence=0.8,
            message=f"{v['kind']}: {v['message']}",
        ).to_dict())
    return findings


def run_dynamic(program_dir: Path, *, skip_tools: bool = False,
                timeout: int = 600) -> dict:
    """Run ``aiken check`` and ingest any individual failing tests."""
    program_dir = program_dir.resolve()
    result, should_run = tool_envelope("aiken-test", "aiken", skip_tools=skip_tools,
                                       install_hint="curl -sSfL https://install.aiken-lang.org | bash")
    result["findings"] = []
    if not should_run:
        return result
    if not (program_dir / "aiken.toml").is_file():
        result["skippedReason"] = "no aiken.toml manifest found"
        return result

    proc = run(["aiken", "check"], cwd=program_dir, timeout=timeout)
    combined = (proc.stdout or "") + "\n" + (proc.stderr or "")
    violations = parse_violations(combined)
    result["ran"] = True
    result["ok"] = proc.returncode == 0 and not violations
    result["findings"] = _to_findings(violations)
    return result
