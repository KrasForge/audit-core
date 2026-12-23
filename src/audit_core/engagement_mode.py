"""Engagement modes, and what a phase does not owe under one. (AUDIT-206)

Two questions an agent used to answer by reading checklists, answered here from
data instead:

* **What does this kind of engagement not need?** A contest has no client to
  sign terms and nothing to monitor afterwards. ``bounty`` waives that ceremony.
* **What does this target have no surface for?** :func:`auto_na` reads it off
  artifacts that already exist.

Both are computed each time the ledger is read and never written to it. A stored
N/A would outlive its evidence: re-run ``skeleton`` on a wider scope that has a
Vyper file, and ``vyper_scan`` must be open again.

A rule fires only on a positive statement. A missing, degraded or limited
artifact says nothing about the target, so it leaves the tool open.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True, slots=True)
class Mode:
    """What an engagement of this kind waives, and why."""

    name: str
    reason: str = ""
    tools: frozenset[str] = frozenset()
    phases: frozenset[str] = frozenset()

    def waives(self, tool: str, phase: str) -> bool:
        return tool in self.tools or phase in self.phases


_CEREMONY = frozenset(
    {"engagement_terms", "intake", "sbom", "effort_estimate", "disclosure"})

MODES: dict[str, Mode] = {
    "formal": Mode("formal"),
    "bounty": Mode(
        "bounty", "a contest has no client terms, estimate, embargo or deployment to monitor",
        _CEREMONY, frozenset({"p10"})),
    "pr-diff": Mode(
        "pr-diff", "a diff review runs inside an engagement whose terms already exist",
        _CEREMONY | {"scope_signoff"}, frozenset({"p10"})),
}
DEFAULT_MODE = "formal"


def get_mode(name: object) -> Mode:
    """The mode called *name*. An unknown name waives nothing."""
    return MODES.get(str(name or DEFAULT_MODE), MODES[DEFAULT_MODE])


# ── N/A from evidence ────────────────────────────────────────────────────────


def _said(artifact: dict | None) -> dict | None:
    """*artifact* when it is a complete statement about the target, else None."""
    if not artifact or any(artifact.get(k) for k in (
            "degraded", "coverageLimitation", "skippedReason", "diagnostic")):
        return None
    return artifact


def _framework_is(other: str) -> Callable[[dict], str]:
    def rule(fp: dict) -> str:
        found = str(fp.get("framework") or "").strip().lower()
        return f"the project builds with {found}" if found == other else ""
    return rule


def _no_cross_chain(scan: dict) -> str:
    if not scan.get("totalFilesScanned"):
        return ""
    if any(scan.get(k) for k in (
            "messagePatterns", "configSurfaces", "oappFeatures", "bugCandidates")):
        return ""
    return f"no cross-chain surface in {scan['totalFilesScanned']} scanned file(s)"


_P1_FP = "p1_fingerprinting/fingerprint.json"
_P2_XC = "p2_threat_modeling/cross-chain-code-scan.json"

#: tool → (artifact that decides it, rule returning the reason it is N/A or "").
RULES: dict[str, tuple[str, Callable[[dict], str]]] = {
    "hardhat_coverage": (_P1_FP, _framework_is("foundry")),
    "forge_coverage": (_P1_FP, _framework_is("hardhat")),
    **dict.fromkeys(("message_catalog", "message_lifecycle_analysis", "oapp_integration_misuse_analysis", "vm_semantic_diff", "bridge_contracts"), (_P2_XC, _no_cross_chain)),
}

#: Source language → tools that read nothing else.
_LANGUAGE_TOOLS: dict[str, tuple[str, ...]] = {
    ".circom": ("circomspect_analysis", "circom_scan", "zk_provenance"),
    ".vy": ("vyper_scan",),
}


def _read(root: Path, name: str) -> dict | None:
    try:
        data = json.loads((root / name).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def _languages(root: Path) -> tuple[set[str], int]:
    """``(suffixes present, files seen)`` from the p1 skeleton's file list."""
    skeleton = _said(_read(root, "p1_fingerprinting/skeleton.json")) or {}
    paths = [str(f.get("path") or "") for f in skeleton.get("files") or []
             if isinstance(f, dict)]
    return {Path(p).suffix.lower() for p in paths}, len(paths)


def auto_na(root: Path) -> dict[str, str]:
    """``{tool: reason}`` for every tool the artifacts under *root* rule out."""
    out: dict[str, str] = {}
    cache: dict[str, dict | None] = {}
    for tool, (name, rule) in RULES.items():
        if name not in cache:
            cache[name] = _said(_read(root, name))
        reason = rule(cache[name] or {})
        if reason:
            out[tool] = f"{reason} ({name})"
    suffixes, seen = _languages(root)
    if seen:
        for suffix, tools in _LANGUAGE_TOOLS.items():
            if suffix not in suffixes:
                out.update(dict.fromkeys(tools, f"no {suffix} source among {seen} file(s) " f"(p1_fingerprinting/skeleton.json)"))
    return out
