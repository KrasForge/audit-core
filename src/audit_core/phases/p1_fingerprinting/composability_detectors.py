"""
Composability Bug Detectors — standalone entry points.

Exposes three focused composability analyses that also run as part of
the broader value-flow scan (Phase 1.2.3) and graph analysis (Phase 1.7.5).
These standalone variants produce dedicated JSON artifacts and can be
invoked independently for quick composability-focused reviews.

  1. return-value-assumptions  → composability-assumptions.json
  2. token-compatibility       → token-compatibility.json
  3. read-only-reentrancy      → read-only-reentrancy.json
"""

from __future__ import annotations

from dataclasses import asdict
from pathlib import Path

from audit_core.models import (
    ReadOnlyReentrancyEntry,
    ReturnValueAssumption,
    TokenCompatibilityEntry,
)
from audit_core.runner import log

PHASE = "1.2.6"


def _log(msg: str) -> None:
    log(PHASE, msg)


# ---------------------------------------------------------------------------
# 1. Return Value Assumption Analysis
# ---------------------------------------------------------------------------


def run_return_value_assumptions(
    repo: Path,
    scope: dict,
    *,
    output_dir: Path | None = None,
) -> dict:
    """Scan for external-call return-value handling issues.

    Returns a dict ready for JSON serialisation::

        {"returnValueAssumptions": [...], "summary": {...}}
    """
    from audit_core.phases.p1_fingerprinting.value_flow_scan import (
        _collect_source_files,
        _scan_return_value_assumptions,
    )

    _log("starting return-value assumption analysis")

    source_files = _collect_source_files(repo)
    in_scope: list[str] = scope.get("inScope", [])
    out_scope: list[str] = scope.get("outOfScope", [])

    all_findings: list[ReturnValueAssumption] = []
    for f in source_files:
        rel = str(f.relative_to(repo))
        if in_scope and not any(rel.startswith(s) for s in in_scope):
            continue
        if any(rel.startswith(s) for s in out_scope):
            continue
        try:
            text = f.read_text(errors="replace")
        except OSError:
            continue
        all_findings.extend(_scan_return_value_assumptions(text, rel))

    # Deduplicate by (file, line)
    seen: set[tuple[str, int]] = set()
    unique: list[ReturnValueAssumption] = []
    for a in all_findings:
        key = (a.file, a.line)
        if key not in seen:
            seen.add(key)
            unique.append(a)

    _log(f"found {len(unique)} return-value assumption issues")

    data = {
        "returnValueAssumptions": [asdict(a) for a in unique[:200]],
        "summary": {
            "total": len(unique),
            "high": sum(1 for a in unique if a.risk == "high"),
            "medium": sum(1 for a in unique if a.risk == "medium"),
            "low": sum(1 for a in unique if a.risk == "low"),
            "byHandling": _count_by(unique, "returnHandling"),
        },
    }
    return data


# ---------------------------------------------------------------------------
# 2. Token Integration Compatibility Matrix
# ---------------------------------------------------------------------------


def run_token_compatibility_matrix(
    repo: Path,
    scope: dict,
    *,
    output_dir: Path | None = None,
) -> dict:
    """Check each value-moving function against 7 token weird-behaviour classes.

    Returns a dict ready for JSON serialisation::

        {"tokenCompatibilityMatrix": [...], "summary": {...}}
    """
    from audit_core.phases.p1_fingerprinting.value_flow_scan import (
        _collect_source_files,
        _scan_token_compatibility,
    )

    _log("starting token compatibility matrix analysis")

    source_files = _collect_source_files(repo)
    in_scope: list[str] = scope.get("inScope", [])
    out_scope: list[str] = scope.get("outOfScope", [])

    all_entries: list[TokenCompatibilityEntry] = []
    for f in source_files:
        rel = str(f.relative_to(repo))
        if in_scope and not any(rel.startswith(s) for s in in_scope):
            continue
        if any(rel.startswith(s) for s in out_scope):
            continue
        try:
            text = f.read_text(errors="replace")
        except OSError:
            continue
        all_entries.extend(_scan_token_compatibility(text, rel))

    # Deduplicate by (file, function)
    seen: set[tuple[str, str]] = set()
    unique: list[TokenCompatibilityEntry] = []
    for e in all_entries:
        key = (e.file, e.function)
        if key not in seen:
            seen.add(key)
            unique.append(e)

    _log(f"analysed {len(unique)} value-moving functions")

    checks = [
        "feeOnTransfer", "rebasing", "erc777Callback",
        "zeroDecimals", "noReturnTransfer", "pausable", "blocklist",
    ]
    unsafe_counts: dict[str, int] = {}
    for check in checks:
        unsafe_counts[check] = sum(
            1 for e in unique if not getattr(e, check).safe
        )

    data = {
        "tokenCompatibilityMatrix": [asdict(e) for e in unique[:200]],
        "summary": {
            "functionsAnalysed": len(unique),
            "unsafeCounts": unsafe_counts,
            "fullyCompatible": sum(
                1 for e in unique
                if all(getattr(e, c).safe for c in checks)
            ),
        },
    }
    return data


# ---------------------------------------------------------------------------
# 3. Read-Only Reentrancy Surface Map
# ---------------------------------------------------------------------------


def run_read_only_reentrancy_scan(
    repo: Path,
    scope: dict,
    *,
    output_dir: Path | None = None,
) -> dict:
    """Identify view functions whose backing storage is dirty during external calls.

    Returns a dict ready for JSON serialisation::

        {"readOnlyReentrancy": [...], "summary": {...}}
    """
    from audit_core.phases.p1_fingerprinting.graph_analysis import (
        _scan_read_only_reentrancy,
    )

    _log("starting read-only reentrancy surface scan")

    findings: list[ReadOnlyReentrancyEntry] = _scan_read_only_reentrancy(repo)

    # Scope filter — only keep findings in-scope
    in_scope: list[str] = scope.get("inScope", [])
    out_scope: list[str] = scope.get("outOfScope", [])
    if in_scope or out_scope:
        filtered: list[ReadOnlyReentrancyEntry] = []
        for entry in findings:
            # viewFunction is "Contract.func" — try matching against scope paths
            # Since the scan works on contract names not file paths, keep all
            # unless explicit out-of-scope contracts match
            func = entry.viewFunction
            contract = func.split(".")[0] if "." in func else func
            if out_scope and any(contract in s for s in out_scope):
                continue
            filtered.append(entry)
        findings = filtered

    _log(f"found {len(findings)} read-only reentrancy surfaces")

    data = {
        "readOnlyReentrancy": [asdict(e) for e in findings[:200]],
        "summary": {
            "total": len(findings),
            "critical": sum(1 for e in findings if e.risk == "critical"),
            "high": sum(1 for e in findings if e.risk == "high"),
            "medium": sum(1 for e in findings if e.risk == "medium"),
            "viewFunctions": list({e.viewFunction for e in findings}),
            "mutatingFunctions": list(
                {e.dirtyDuring.mutatingFunction for e in findings}
            ),
        },
    }
    return data


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _count_by(
    items: list[ReturnValueAssumption], attr: str,
) -> dict[str, int]:
    counts: dict[str, int] = {}
    for item in items:
        val = getattr(item, attr, "")
        counts[val] = counts.get(val, 0) + 1
    return counts
