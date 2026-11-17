"""Shared plumbing for wrapping external Move analyzers.

Probe the binary, run it, parse a JSON diagnostics report, map each entry onto
the Move taxonomy, and degrade gracefully when the binary is absent. The report
schema differs per tool and version, so the parser is defensive and accepts the
common container keys.
"""

from __future__ import annotations

import json
from pathlib import Path

from audit_core.move_lang.findings import Finding
from audit_core.runner import run, tool_envelope

_KEYWORD_CATEGORY: tuple[tuple[str, str], ...] = (
    ("capability", "capability-leak"),
    ("access control", "capability-leak"),
    ("overflow", "arithmetic-overflow"),
    ("precision", "arithmetic-overflow"),
    ("arithmetic", "arithmetic-overflow"),
    ("phantom", "generic-type-confusion"),
    ("witness", "generic-type-confusion"),
    ("generic", "generic-type-confusion"),
    ("acquires", "resource-leak"),
    ("resource", "resource-leak"),
    ("leak", "resource-leak"),
    ("entry", "public-entry-exposure"),
    ("transfer", "sui-object-ownership"),
    ("shared object", "sui-object-ownership"),
    ("ownership", "sui-object-ownership"),
    ("flash", "economic-invariant"),
    ("economic", "economic-invariant"),
    ("invariant", "economic-invariant"),
)

# "informational" is listed explicitly: an unmapped string falls back to
# "medium", so an analyzer's Informational note used to be promoted to Medium all
# the way through pack_bridge into p7 (the cairo sibling already mapped it).
_SEVERITY_MAP = {
    "critical": "high", "high": "high", "error": "high",
    "medium": "medium", "moderate": "medium", "warning": "medium",
    "low": "low", "info": "info", "note": "info", "hint": "info",
    "informational": "info",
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
        for key in ("diagnostics", "issues", "findings", "results", "messages"):
            val = payload.get(key)
            if isinstance(val, list):
                return [i for i in val if isinstance(i, dict)]
    return []


def normalise(detector: str, payload: object) -> list[Finding]:
    findings: list[Finding] = []
    for issue in _issues_from_payload(payload):
        title = str(
            issue.get("message") or issue.get("title") or issue.get("text") or ""
        )
        category = str(issue.get("category") or issue.get("code") or title)
        findings.append(Finding(
            detector=detector,
            category=map_category(f"{category} {title}"),
            severity=map_severity(str(issue.get("severity") or issue.get("level") or "")),
            confidence=0.7,
            message=title or category or "external analyzer finding",
            file=str(issue.get("file") or issue.get("path") or ""),
            line=int(issue.get("line") or 0) if str(issue.get("line") or "").isdigit() else 0,
        ))
    return findings


def run_analyzer(
    package_dir: Path, *, tool: str, binary: str, detector: str,
    argv: list[str], skip_tools: bool = False, timeout: int = 600,
) -> dict:
    package_dir = package_dir.resolve()
    base, should_run = tool_envelope(tool, binary, skip_tools=skip_tools)
    base["findings"] = []
    if not should_run:
        return base

    proc = run([binary, *argv], cwd=package_dir, timeout=timeout)
    base["ran"] = True
    base["ok"] = proc.returncode == 0
    if proc.stdout:
        try:
            payload = json.loads(proc.stdout)
            base["findings"] = [f.to_dict() for f in normalise(detector, payload)]
        except (json.JSONDecodeError, ValueError):
            base["findings"] = []
    return base
