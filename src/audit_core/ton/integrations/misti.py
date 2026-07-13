"""Misti source-level static analysis for the TON pack.

`Misti <https://github.com/nowarp/misti>`_ is the purpose-built static analyzer
for TON smart contracts (Tact, with growing Tolk/FunC support). Unlike the JS
dependency-advisory wrapper in :mod:`audit_core.ton.integrations.cargo_audit`
(which only scans a Blueprint project's ``package.json`` deps), Misti inspects
the *contract source* itself — it is TON's Slither/Caracal analogue — so it
complements the pack's hand-written detectors the way Slither complements the
EVM detector suite.

This is a best-effort wrapper around ``misti -o json <target>``. It degrades
gracefully (``ran=False`` + a ``skippedReason``) when ``misti`` is not on PATH
or there is no Tact project to analyse, matching every other pack integration.
The parser tolerates minor cross-release schema drift so a Misti upgrade does
not silently break the fold-in.
"""

from __future__ import annotations

import json
from pathlib import Path

from audit_core.runner import run, which
from audit_core.ton.findings import Finding
from audit_core.ton.toolspec import ToolSpec, register_tool

_DETECTOR_PREFIX = "ton.misti"
_CATEGORY = "static-analysis"

# Misti's Severity enum is numeric (INFO=1, LOW=2, MEDIUM=3, HIGH=4,
# CRITICAL=5); JSON serialises it as that integer. Map it onto the pack's
# high|medium|low|info vocabulary. A string severity is tolerated too, in case a
# Misti release serialises the enum by name.
_SEVERITY_NUM = {5: "high", 4: "high", 3: "medium", 2: "low", 1: "info"}
_SEVERITY_STR = {
    "critical": "high", "high": "high", "medium": "medium", "low": "low",
    "info": "info", "warning": "medium", "error": "high",
}

register_tool(ToolSpec(
    name="misti",
    binary="misti",
    purpose="Source-level static analysis for TON/Tact contracts (Misti)",
    install_hint="npm install -g @nowarp/misti",
))


def _severity_of(raw: object) -> str:
    if isinstance(raw, bool):  # bool is an int subclass — never a severity code
        return "info"
    if isinstance(raw, (int, float)):
        return _SEVERITY_NUM.get(int(raw), "info")
    return _SEVERITY_STR.get(str(raw).strip().lower(), "info")


def _location_of(warn: dict) -> tuple[str, int]:
    """Recover ``(file, line)`` from a Misti warning's ``location``."""
    loc = warn.get("location")
    if isinstance(loc, dict):
        file = str(loc.get("file") or loc.get("path") or "")
        try:
            line = int(loc.get("line") or 0)
        except (TypeError, ValueError):
            line = 0
        return file, line
    if isinstance(loc, str):
        # "path:line[:col]" — keep the path, recover a line number if present.
        parts = loc.split(":")
        if len(parts) >= 2 and parts[1].isdigit():
            return parts[0], int(parts[1])
        return loc, 0
    return "", 0


def _warning_to_finding(warn: dict) -> Finding:
    detector_id = str(warn.get("detectorId") or "").strip()
    detector = f"{_DETECTOR_PREFIX}.{detector_id}" if detector_id else _DETECTOR_PREFIX
    message = str(
        warn.get("description") or warn.get("message") or detector_id
        or "misti warning"
    ).strip()
    raw_cat = warn.get("category")
    category = raw_cat.strip() if isinstance(raw_cat, str) and raw_cat.strip() else _CATEGORY
    file, line = _location_of(warn)
    return Finding(
        detector=detector,
        category=category,
        severity=_severity_of(warn.get("severity")),
        confidence=0.6,
        message=message,
        file=file,
        line=line,
    )


def _normalise(payload: object) -> list[Finding]:
    """Warnings from a Misti JSON result → pack Findings.

    Misti emits ``{"kind": "warnings", "warnings": [...]}`` (or ``{"kind":
    "ok"}`` when clean). Suppressed warnings are dropped. A bare ``warnings``
    list is tolerated in case the envelope shape shifts across releases.
    """
    if isinstance(payload, dict):
        warnings = payload.get("warnings") or []
    elif isinstance(payload, list):
        warnings = payload
    else:
        warnings = []
    findings: list[Finding] = []
    for w in warnings:
        if not isinstance(w, dict) or w.get("suppressed") is True:
            continue
        findings.append(_warning_to_finding(w))
    return findings


def _target(program_dir: Path) -> Path | None:
    """The path to hand Misti: a Tact project config if present, else the dir.

    Misti analyses Tact projects; a Blueprint project exposes a
    ``tact.config.json``. Fall back to the program directory when a bare Tact
    source tree is present, and signal "nothing to analyse" (``None``) when
    neither is — e.g. a FunC-only project Misti cannot yet parse.
    """
    cfg = program_dir / "tact.config.json"
    if cfg.is_file():
        return cfg
    if any(program_dir.rglob("*.tact")):
        return program_dir
    return None


def run_misti(program_dir: Path, *, skip_tools: bool = False) -> dict:
    """Best-effort Misti static analysis over a TON/Tact project."""
    program_dir = Path(program_dir).resolve()
    result: dict = {"tool": "misti", "ran": False, "ok": False,
                    "skippedReason": "", "findings": []}
    if skip_tools:
        result["skippedReason"] = "skipped (--skip-tools)"
        return result
    if not which("misti"):
        result["skippedReason"] = "misti not found on PATH"
        return result
    target = _target(program_dir)
    if target is None:
        result["skippedReason"] = (
            "no Tact project found (no tact.config.json or *.tact)"
        )
        return result

    proc = run(["misti", "-o", "json", str(target)], cwd=program_dir, timeout=600)
    findings: list[dict] = []
    if proc.stdout:
        try:
            findings = [f.to_dict() for f in _normalise(json.loads(proc.stdout))]
        except (json.JSONDecodeError, ValueError):
            findings = []
    result["ran"] = True
    # Misti exits non-zero when it reports warnings; treat 0/1 as a clean run.
    result["ok"] = proc.returncode in (0, 1)
    result["findings"] = findings
    return result
