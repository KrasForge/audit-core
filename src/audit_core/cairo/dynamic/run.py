"""Run snforge and fold Caracal findings and test violations.

Runs ``snforge test``, parses failing tests and panics, and combines them with
Caracal's static findings into one findings payload so dynamic and static
results share the triage flow. Skips gracefully when tooling is absent; the
snforge parser is covered directly so a seeded violation is caught without the
toolchain present.
"""

from __future__ import annotations

import re
from pathlib import Path

from audit_core.cairo.findings import Finding
from audit_core.cairo.integrations.caracal import run_caracal
from audit_core.cairo.toolspec import ToolSpec, register_tool
from audit_core.runner import run, which

_DETECTOR = "cairo.snforge"

register_tool(ToolSpec(
    name="snforge",
    binary="snforge",
    purpose="Starknet Foundry fuzz / invariant testing",
    install_hint="see https://foundry-rs.github.io/starknet-foundry",
))

_FAIL = re.compile(r"\[FAIL\]\s+(?P<name>\S+)")
_PANIC = re.compile(r"(?i)panicked with[:\s]+(?P<msg>.+)")
_FAILURE_DATA = re.compile(r"(?i)failure data:\s*(?P<msg>.+)")


def parse_failures(text: str) -> list[dict]:
    """Extract failing snforge tests / panics as ``{kind, message}``."""
    seen: set[str] = set()
    out: list[dict] = []

    def add(kind: str, message: str) -> None:
        message = message.strip().strip("\"'")
        if message and message not in seen:
            seen.add(message)
            out.append({"kind": kind, "message": message})

    for line in text.splitlines():
        m = _FAIL.search(line)
        if m:
            add("test-failure", m.group("name"))
        m = _PANIC.search(line) or _FAILURE_DATA.search(line)
        if m:
            add("panic", m.group("msg"))
    return out


def _to_findings(failures: list[dict]) -> list[dict]:
    return [
        Finding(
            detector=_DETECTOR,
            category="felt-overflow",
            severity="high",
            confidence=0.7,
            message=f"{f['kind']}: {f['message']}",
        ).to_dict()
        for f in failures
    ]


def run_snforge(contract_dir: Path, *, skip_tools: bool = False, timeout: int = 900) -> dict:
    """Run snforge test and ingest failures."""
    contract_dir = Path(contract_dir).resolve()
    result: dict = {"tool": "snforge test", "ran": False, "ok": False,
                    "skippedReason": "", "findings": []}
    if skip_tools:
        result["skippedReason"] = "skipped (--skip-tools)"
        return result
    if not which("snforge"):
        result["skippedReason"] = "snforge not found on PATH"
        return result

    proc = run(["snforge", "test"], cwd=contract_dir, timeout=timeout)
    failures = parse_failures((proc.stdout or "") + "\n" + (proc.stderr or ""))
    result["ran"] = True
    result["ok"] = proc.returncode == 0 and not failures
    result["findings"] = _to_findings(failures)
    return result


def run_dynamic(contract_dir: Path, *, skip_tools: bool = False) -> dict:
    """Run snforge and Caracal, folding both into one findings payload."""
    contract_dir = Path(contract_dir).resolve()
    snforge = run_snforge(contract_dir, skip_tools=skip_tools)
    caracal = run_caracal(contract_dir, skip_tools=skip_tools)
    findings = list(snforge["findings"]) + list(caracal["findings"])
    return {
        "snforge": {k: v for k, v in snforge.items() if k != "findings"},
        "caracal": {k: v for k, v in caracal.items() if k != "findings"},
        "findings": findings,
    }
