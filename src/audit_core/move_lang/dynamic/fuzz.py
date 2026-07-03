"""Move test / fuzzing path and violation ingest.

For properties the Move Prover cannot discharge, run the package test harness
(``aptos move test`` / ``sui move test``, which cover property and unit tests)
and fold failures and aborts into the shared findings flow. Skips gracefully
when the toolchain is absent; the parser is covered directly so a seeded
violation is caught without the toolchain present.
"""

from __future__ import annotations

import re
from pathlib import Path

from audit_core.move_lang.findings import Finding
from audit_core.runner import run, which

_DETECTOR = "move.fuzz"

_FAIL = re.compile(r"\[\s*(?:FAIL|ERROR)\s*\]\s+(?P<name>\S+)")
_ABORT = re.compile(r"(?i)aborted?\s+(?:with\s+)?(?:code|error code)[:\s]+(?P<code>\d+)")
_TEST_FAIL_LINE = re.compile(r"(?i)test result:\s*FAILED|test failure:\s*(?P<msg>.+)")

_CHAIN_BINARY = {"aptos": "aptos", "sui": "sui"}


def parse_failures(text: str) -> list[dict]:
    """Extract failing tests / aborts as ``{kind, message}``."""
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
        m = _ABORT.search(line)
        if m:
            add("abort", f"aborted with code {m.group('code')}")
        m = _TEST_FAIL_LINE.search(line)
        if m and m.groupdict().get("msg"):
            add("test-failure", m.group("msg"))
    return out


def _to_findings(failures: list[dict]) -> list[dict]:
    return [
        Finding(
            detector=_DETECTOR,
            category="economic-invariant",
            severity="high",
            confidence=0.7,
            message=f"{f['kind']}: {f['message']}",
        ).to_dict()
        for f in failures
    ]


def run_fuzz(package_dir: Path, *, chain: str = "aptos", skip_tools: bool = False,
             timeout: int = 900) -> dict:
    """Run the Move test harness for *chain* and ingest failures."""
    package_dir = Path(package_dir).resolve()
    binary = _CHAIN_BINARY.get(chain, "aptos")
    result: dict = {"tool": f"{binary} move test", "ran": False, "ok": False,
                    "skippedReason": "", "findings": []}
    if skip_tools:
        result["skippedReason"] = "skipped (--skip-tools)"
        return result
    if not which(binary):
        result["skippedReason"] = f"{binary} not found on PATH"
        return result

    proc = run([binary, "move", "test"], cwd=package_dir, timeout=timeout)
    failures = parse_failures((proc.stdout or "") + "\n" + (proc.stderr or ""))
    result["ran"] = True
    result["ok"] = proc.returncode == 0 and not failures
    result["findings"] = _to_findings(failures)
    return result
