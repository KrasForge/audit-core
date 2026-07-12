"""Shared CoinFabrik Scout (``cargo-scout-audit``) wrapper for the ink! and
Soroban packs.

Scout is a static analyzer that covers **both** ink! and Soroban, so a single
wrapper serves both packs — each pack's ``integrations/scout.py`` registers its
own ToolSpec and calls :func:`run_scout` with its own ``Finding`` class (the
same cross-pack-reuse pattern the Rust-family packs already use for Kani). Runs
``cargo scout-audit --output-format json``, normalises the report onto the
pack's finding shape, and degrades gracefully when the toolchain is absent. The
parser is exercised directly against captured output, so a seeded finding is
caught even without Scout installed.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Protocol

from audit_core.runner import run, tool_envelope


class _FindingLike(Protocol):
    def to_dict(self) -> dict: ...

_PLUGIN = "cargo-scout-audit"
_INSTALL = "cargo install cargo-scout-audit"

_SEVERITY_MAP = {
    "critical": "critical",
    "high": "high",
    "medium": "medium",
    "minor": "low",
    "low": "low",
    "enhancement": "info",
    "informational": "info",
    "info": "info",
}


def _severity(text: object) -> str:
    return _SEVERITY_MAP.get(str(text or "").strip().lower(), "medium")


def _issues(payload: object) -> list[dict]:
    """Pull the finding list out of Scout's report, tolerating shape drift."""
    if isinstance(payload, list):
        return [i for i in payload if isinstance(i, dict)]
    if isinstance(payload, dict):
        for key in ("findings", "vulnerabilities", "results", "issues", "reports"):
            val = payload.get(key)
            if isinstance(val, list):
                return [i for i in val if isinstance(i, dict)]
    return []


def parse_findings(raw: str, finding_cls: Callable[..., _FindingLike], detector: str) -> list[dict]:
    """Parse ``cargo scout-audit --output-format json`` output into findings."""
    try:
        payload = json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        return []
    out: list[dict] = []
    for issue in _issues(payload):
        message = str(
            issue.get("message") or issue.get("title") or issue.get("description")
            or issue.get("name") or issue.get("detector") or ""
        ).strip()
        if not message:
            continue
        category = str(
            issue.get("category") or issue.get("detector") or issue.get("rule") or "scout-finding"
        )
        raw_span = issue.get("span")
        span: dict = raw_span if isinstance(raw_span, dict) else {}
        file = str(issue.get("file") or issue.get("path") or span.get("file") or "")
        line_raw = issue.get("line") or issue.get("line_start") or span.get("line") or 0
        try:
            line = int(line_raw)
        except (TypeError, ValueError):
            line = 0
        out.append(finding_cls(
            detector=detector,
            category=category,
            severity=_severity(issue.get("severity")),
            confidence=0.7,
            message=message[:500],
            file=file,
            line=line,
        ).to_dict())
    return out


def run_scout(program_dir: Path, finding_cls: Callable[..., _FindingLike], detector: str,
              *, skip_tools: bool = False, timeout: int = 600) -> dict:
    """Run ``cargo scout-audit`` and return a tool result plus normalised findings."""
    program_dir = Path(program_dir).resolve()
    result, should_run = tool_envelope("scout", _PLUGIN, skip_tools=skip_tools,
                                       install_hint=_INSTALL)
    result["findings"] = []
    if not should_run:
        return result

    proc = run(["cargo", "scout-audit", "--output-format", "json"],
               cwd=program_dir, timeout=timeout)
    result["ran"] = True
    findings = parse_findings(proc.stdout or "", finding_cls, detector)
    result["ok"] = proc.returncode == 0 and not findings
    result["findings"] = findings
    return result
