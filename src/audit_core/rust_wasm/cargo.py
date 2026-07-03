"""Cargo build orchestration and cargo-audit for Rust-family packs.

Thin, graceful wrappers over the cargo toolchain: each returns a structured
:class:`ToolResult` and, when the required binary is absent, a skipped result
with a reason rather than raising. Packs decide what to do with the outcome
(fold advisories into findings, capture build artefacts, or note the skip).
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

from audit_core.runner import run, which


@dataclass
class ToolResult:
    tool: str
    ran: bool = False
    ok: bool = False
    skipped_reason: str = ""
    stdout: str = ""
    stderr: str = ""
    findings: list[dict] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "tool": self.tool,
            "ran": self.ran,
            "ok": self.ok,
            "skippedReason": self.skipped_reason,
            "findings": self.findings,
        }


def _skipped(tool: str, reason: str) -> ToolResult:
    return ToolResult(tool=tool, ran=False, ok=False, skipped_reason=reason)


def cargo_build(root: Path, *, target: str | None = None, timeout: int = 600) -> ToolResult:
    """Run ``cargo build`` (optionally for *target*); skip if cargo is absent."""
    if not which("cargo"):
        return _skipped("cargo build", "cargo not found on PATH")
    cmd = ["cargo", "build"]
    if target:
        cmd += ["--target", target]
    proc = run(cmd, cwd=root, timeout=timeout)
    return ToolResult(
        tool="cargo build",
        ran=True,
        ok=proc.returncode == 0,
        stdout=proc.stdout,
        stderr=proc.stderr,
    )


def _normalise_advisories(payload: dict) -> list[dict]:
    """Flatten ``cargo audit --json`` output into simple advisory dicts."""
    out: list[dict] = []
    vulns = ((payload.get("vulnerabilities") or {}).get("list")) or []
    for v in vulns:
        adv = v.get("advisory", {}) if isinstance(v, dict) else {}
        pkg = v.get("package", {}) if isinstance(v, dict) else {}
        out.append({
            "id": adv.get("id", ""),
            "package": pkg.get("name", ""),
            "version": pkg.get("version", ""),
            "title": adv.get("title", ""),
            "url": adv.get("url", ""),
        })
    return out


def cargo_audit(root: Path, *, timeout: int = 300) -> ToolResult:
    """Run ``cargo audit`` and normalise RustSec advisories.

    Skips gracefully when the ``cargo-audit`` subcommand is not installed.
    """
    if not which("cargo"):
        return _skipped("cargo audit", "cargo not found on PATH")
    if not which("cargo-audit"):
        return _skipped("cargo audit", "cargo-audit not installed (cargo install cargo-audit)")
    proc = run(["cargo", "audit", "--json"], cwd=root, timeout=timeout)
    result = ToolResult(
        tool="cargo audit",
        ran=True,
        ok=proc.returncode == 0,
        stdout=proc.stdout,
        stderr=proc.stderr,
    )
    if proc.stdout:
        try:
            result.findings = _normalise_advisories(json.loads(proc.stdout))
        except (json.JSONDecodeError, ValueError):
            result.findings = []
    return result
