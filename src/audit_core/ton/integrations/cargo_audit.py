"""Best-effort dependency-advisory audit for the TON pack.

TON has no RustSec/``cargo-audit`` equivalent for FunC/Tact itself; the
closest analogous dependency surface is the JS tooling a Blueprint project
wraps its contracts in (``package.json``, the ``@ton/sandbox``/``@ton/core``
test harness). This is a TON-native best-effort wrapper around ``npm audit
--json`` over that ``package.json`` -- it does not reuse
:mod:`audit_core.rust_wasm` (TON is not Rust) -- and degrades gracefully
(``ran=False``, a ``skippedReason``) when there is no ``package.json`` or
``npm`` is not on PATH. Named ``run_cargo_audit`` (not ``run_npm_audit``) to
keep the same ``integrations.cargo_audit.run_cargo_audit`` seam every other
pack exposes to its CLI / ``*-run`` pipeline.
"""

from __future__ import annotations

import json
from pathlib import Path

from audit_core.runner import run, which
from audit_core.ton.findings import Finding
from audit_core.ton.toolspec import ToolSpec, register_tool

_DETECTOR = "ton.dependency-advisory"
_CATEGORY = "dependency-advisory"

register_tool(ToolSpec(
    name="npm",
    binary="npm",
    purpose="Audit a Blueprint project's package.json dependencies (npm audit)",
    install_hint="https://nodejs.org (ships npm)",
))


def _advisory_to_finding(name: str, adv: dict) -> Finding:
    raw_severity = str(adv.get("severity", "")).lower()
    severity = {"critical": "high", "high": "high", "moderate": "medium",
                "medium": "medium", "low": "low"}.get(raw_severity, "info")
    title = adv.get("title") or name
    return Finding(
        detector=_DETECTOR,
        category=_CATEGORY,
        severity=severity,
        confidence=0.7,
        message=f"{name}: {title}",
        file="package.json",
    )


def _normalise(payload: dict) -> list[Finding]:
    findings: list[Finding] = []
    vulns = payload.get("vulnerabilities")
    if isinstance(vulns, dict):
        for name, adv in vulns.items():
            if isinstance(adv, dict):
                findings.append(_advisory_to_finding(name, adv))
    return findings


def run_cargo_audit(program_dir: Path, *, skip_tools: bool = False) -> dict:
    """Best-effort ``npm audit`` over a Blueprint project's ``package.json``."""
    program_dir = Path(program_dir).resolve()
    if skip_tools:
        return {"tool": "npm audit", "ran": False, "ok": False,
                "skippedReason": "skipped (--skip-tools)", "findings": []}

    pkg = program_dir / "package.json"
    if not pkg.is_file():
        return {"tool": "npm audit", "ran": False, "ok": False,
                "skippedReason": "no package.json found (not a Blueprint-style project)",
                "findings": []}
    if not which("npm"):
        return {"tool": "npm audit", "ran": False, "ok": False,
                "skippedReason": "npm not found on PATH", "findings": []}

    proc = run(["npm", "audit", "--json"], cwd=program_dir, timeout=300)
    findings: list[dict] = []
    if proc.stdout:
        try:
            findings = [f.to_dict() for f in _normalise(json.loads(proc.stdout))]
        except (json.JSONDecodeError, ValueError):
            findings = []
    return {
        "tool": "npm audit",
        "ran": True,
        "ok": proc.returncode in (0, 1),
        "skippedReason": "",
        "findings": findings,
    }
