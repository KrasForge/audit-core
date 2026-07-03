"""Shared plumbing for wrapping external Cairo analyzers (Caracal, amarna).

Probe the binary, run it, parse a JSON report, map each issue onto the Cairo
taxonomy, and degrade gracefully when the binary is absent. The report schema
differs per tool and version, so the parser is defensive.
"""

from __future__ import annotations

import json
from pathlib import Path

from audit_core.cairo.findings import Finding
from audit_core.runner import run, which

_KEYWORD_CATEGORY: tuple[tuple[str, str], ...] = (
    ("overflow", "felt-overflow"),
    ("felt", "felt-overflow"),
    ("cast", "felt-overflow"),
    ("replay", "l1l2-message-replay"),
    ("l1 handler", "l1-handler-auth"),
    ("l1_handler", "l1-handler-auth"),
    ("message", "l1l2-message-replay"),
    ("validate", "account-abstraction"),
    ("execute", "account-abstraction"),
    ("account", "account-abstraction"),
    ("storage", "storage-collision"),
    ("collision", "storage-collision"),
    ("reentran", "reentrancy"),
    ("library_call", "library-call-upgrade"),
    ("class hash", "library-call-upgrade"),
    ("replace_class", "library-call-upgrade"),
    ("upgrade", "library-call-upgrade"),
)

_SEVERITY_MAP = {
    "critical": "high", "high": "high", "error": "high",
    "medium": "medium", "moderate": "medium", "warning": "medium",
    "low": "low", "info": "info", "note": "info", "informational": "info",
}


def map_category(text: str) -> str:
    low = (text or "").lower()
    for keyword, cat in _KEYWORD_CATEGORY:
        if keyword in low:
            return cat
    return "external-finding"


def map_severity(text: str) -> str:
    return _SEVERITY_MAP.get((text or "").lower(), "medium")


def _issues_from_payload(payload: object) -> list[dict]:
    if isinstance(payload, list):
        return [i for i in payload if isinstance(i, dict)]
    if isinstance(payload, dict):
        for key in ("results", "detectors", "issues", "findings"):
            val = payload.get(key)
            if isinstance(val, list):
                return [i for i in val if isinstance(i, dict)]
    return []


def normalise(detector: str, payload: object) -> list[Finding]:
    findings: list[Finding] = []
    for issue in _issues_from_payload(payload):
        title = str(
            issue.get("message") or issue.get("title") or issue.get("description")
            or issue.get("check") or ""
        )
        category = str(issue.get("category") or issue.get("impact") or issue.get("id") or title)
        findings.append(Finding(
            detector=detector,
            category=map_category(f"{category} {title}"),
            severity=map_severity(str(issue.get("impact") or issue.get("severity") or "")),
            confidence=0.7,
            message=title or category or "external analyzer finding",
            file=str(issue.get("file") or issue.get("filename") or ""),
            line=int(issue.get("line") or 0) if str(issue.get("line") or "").isdigit() else 0,
        ))
    return findings


def run_analyzer(
    contract_dir: Path, *, tool: str, binary: str, detector: str,
    argv: list[str], skip_tools: bool = False, timeout: int = 600,
) -> dict:
    contract_dir = contract_dir.resolve()
    base = {"tool": tool, "ran": False, "ok": False, "skippedReason": "", "findings": []}
    if skip_tools:
        base["skippedReason"] = "skipped (--skip-tools)"
        return base
    if not which(binary):
        base["skippedReason"] = f"{binary} not found on PATH"
        return base

    proc = run([binary, *argv], cwd=contract_dir, timeout=timeout)
    base["ran"] = True
    base["ok"] = proc.returncode == 0
    if proc.stdout:
        try:
            payload = json.loads(proc.stdout)
            base["findings"] = [f.to_dict() for f in normalise(detector, payload)]
        except (json.JSONDecodeError, ValueError):
            base["findings"] = []
    return base
