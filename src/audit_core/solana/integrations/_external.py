"""Shared plumbing for wrapping external Solana static analyzers.

Sec3 X-ray, Soteria, and similar tools all follow the same shape from our side:
probe the binary, run it over the program, parse a JSON report, map each issue
onto the Solana taxonomy, and degrade gracefully when the binary is absent. The
exact report schema differs per tool and version, so the parser is defensive and
accepts the common container keys.
"""

from __future__ import annotations

import json
from pathlib import Path

from audit_core.runner import run, tool_envelope
from audit_core.solana.findings import Finding

# Map a free-text finding title/category onto a Solana taxonomy id.
_KEYWORD_CATEGORY: tuple[tuple[str, str], ...] = (
    ("signer", "missing-signer-check"),
    ("owner", "missing-owner-check"),
    ("discriminator", "account-type-confusion"),
    ("cosplay", "account-type-confusion"),
    ("type confusion", "account-type-confusion"),
    ("cpi", "arbitrary-cpi"),
    ("bump", "pda-seed-handling"),
    ("seed", "pda-seed-handling"),
    ("pda", "pda-seed-handling"),
    ("sysvar", "sysvar-spoofing"),
    ("duplicate", "duplicate-mutable-accounts"),
    ("overflow", "unchecked-math"),
    ("arithmetic", "unchecked-math"),
    ("rent", "rent-and-revival"),
    ("reinit", "rent-and-revival"),
    ("close", "rent-and-revival"),
    ("has_one", "missing-constraint"),
    ("constraint", "missing-constraint"),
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
    """Pull the issue list out of the common container shapes."""
    if isinstance(payload, list):
        return [i for i in payload if isinstance(i, dict)]
    if isinstance(payload, dict):
        for key in ("issues", "findings", "results", "reports", "diagnostics"):
            val = payload.get(key)
            if isinstance(val, list):
                return [i for i in val if isinstance(i, dict)]
    return []


def normalise(detector: str, payload: object) -> list[Finding]:
    """Normalise a parsed analyzer report into Solana findings."""
    findings: list[Finding] = []
    for issue in _issues_from_payload(payload):
        title = str(
            issue.get("title") or issue.get("message") or issue.get("name")
            or issue.get("check") or ""
        )
        category = str(issue.get("category") or issue.get("type") or title)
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
    program_dir: Path,
    *,
    tool: str,
    binary: str,
    detector: str,
    argv: list[str],
    skip_tools: bool = False,
    timeout: int = 600,
) -> dict:
    """Run an external analyzer and return a tool result plus findings."""
    program_dir = program_dir.resolve()
    base, should_run = tool_envelope(tool, binary, skip_tools=skip_tools)
    base["findings"] = []
    if not should_run:
        return base

    proc = run([binary, *argv], cwd=program_dir, timeout=timeout)
    base["ran"] = True
    base["ok"] = proc.returncode == 0
    if proc.stdout:
        try:
            payload = json.loads(proc.stdout)
            base["findings"] = [f.to_dict() for f in normalise(detector, payload)]
        except (json.JSONDecodeError, ValueError):
            base["findings"] = []
    return base
