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

import re
from collections.abc import Sequence
from dataclasses import asdict
from pathlib import Path

from audit_core.models import (
    Permit2Entry,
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

    ``output_dir`` is accepted for signature parity with the CLI/MCP wrapper
    (which owns artifact writing); this in-memory scan writes nothing and so
    ignores it.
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

    ``output_dir`` is accepted for signature parity with the CLI/MCP wrapper
    (which owns artifact writing); this in-memory scan writes nothing and so
    ignores it.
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

    ``output_dir`` is accepted for signature parity with the CLI/MCP wrapper
    (which owns artifact writing); this in-memory scan writes nothing and so
    ignores it.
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
            func = entry.viewFunction
            contract = func.split(".")[0] if "." in func else func
            src = entry.sourceFile

            def _covers(s: str, src: str = src, contract: str = contract) -> bool:
                # Prefer a file-path prefix match on the source file — the same
                # test the sibling detectors use — so a directory-style scope
                # ("src/") or a same-file base contract is handled correctly. A
                # bare contract-name scope entry ("Vault") still matches by name.
                # ``src``/``contract`` are bound as defaults so the closure
                # captures each iteration's value (not the last), per flake8-B023.
                if src and src.startswith(s):
                    return True
                return contract == s or contract in s

            # Inclusion filter: with a narrowed inScope, drop findings not
            # covered by any inScope entry. Previously matched the contract NAME
            # as a substring of the scope path, so an ordinary directory scope
            # ("src/") silently zeroed the whole detector. (#944)
            if in_scope and not any(_covers(s) for s in in_scope):
                continue
            if out_scope and any(_covers(s) for s in out_scope):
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
# 4. Permit2 Approval & Signature-Transfer Exposure
# ---------------------------------------------------------------------------


def run_permit2_scan(
    repo: Path,
    scope: dict,
    *,
    output_dir: Path | None = None,
) -> dict:
    """Scan for Permit2 allowance-transfer / signature-transfer usage.

    Returns a dict ready for JSON serialisation::

        {"permit2Usage": [...], "summary": {...}}

    ``output_dir`` is accepted for signature parity with the CLI/MCP wrapper
    (which owns artifact writing); this in-memory scan writes nothing and so
    ignores it.
    """
    from audit_core.phases.p1_fingerprinting.value_flow_scan import (
        _collect_source_files,
        _scan_permit2_usage,
    )

    _log("starting Permit2 usage scan")

    source_files = _collect_source_files(repo)
    in_scope: list[str] = scope.get("inScope", [])
    out_scope: list[str] = scope.get("outOfScope", [])

    all_entries: list[Permit2Entry] = []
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
        all_entries.extend(_scan_permit2_usage(text, rel))

    seen: set[tuple[str, int, str]] = set()
    unique: list[Permit2Entry] = []
    for e in all_entries:
        key = (e.file, e.line, e.kind)
        if key not in seen:
            seen.add(key)
            unique.append(e)

    _log(f"found {len(unique)} Permit2 usage sites")

    data = {
        "permit2Usage": [asdict(e) for e in unique[:200]],
        "summary": {
            "total": len(unique),
            "high": sum(1 for e in unique if e.risk == "high"),
            "medium": sum(1 for e in unique if e.risk == "medium"),
            "low": sum(1 for e in unique if e.risk == "low"),
            "byKind": _count_by(unique, "kind"),
        },
    }
    return data


# ---------------------------------------------------------------------------
# Aggregate — run every composability detector in one shot
# ---------------------------------------------------------------------------


def run_composability_scan(
    repo: Path,
    scope: dict,
    *,
    output_dir: Path | None = None,
    fingerprint: dict | None = None,
) -> dict:
    """Run all composability detectors and return a consolidated artifact.

    Aggregates the source-level composability passes (return-value assumptions,
    token-compatibility matrix, read-only reentrancy, Permit2 usage, integration
    version packs), the ERC-compliance diff, and reentrancy-lock-scope into one
    ``composability.json``-shaped dict with a rolled-up summary.

    ``output_dir`` is accepted for signature parity with the CLI/MCP wrapper
    (which owns artifact writing) and forwarded to the sub-scans; none of them
    write here, so it is effectively unused.
    """
    from audit_core.phases.p1_fingerprinting.integration_version_packs import (
        run_integration_packs_scan,
    )
    from audit_core.phases.p1_fingerprinting.selector_fingerprint import (
        scan_erc_compliance_diff,
    )
    from audit_core.phases.p3_automated_triage.standard_static_analyzers import (
        scan_reentrancy_lock_scope,
    )

    _log("running aggregate composability scan")

    rva = run_return_value_assumptions(repo, scope, output_dir=output_dir)
    tcm = run_token_compatibility_matrix(repo, scope, output_dir=output_dir)
    ror = run_read_only_reentrancy_scan(repo, scope, output_dir=output_dir)
    permit2 = run_permit2_scan(repo, scope, output_dir=output_dir)
    integrations = run_integration_packs_scan(repo, scope, output_dir=output_dir)
    erc_diff = [asdict(d) for d in scan_erc_compliance_diff(repo, fingerprint or {})]
    lock_scope = asdict(scan_reentrancy_lock_scope(repo, scope))

    def _sev(entries: list[dict], field: str, *vals: str) -> int:
        return sum(1 for e in entries if e.get(field) in vals)

    erc_high = _sev(erc_diff, "risk", "critical", "high")
    critical = (
        ror["summary"].get("critical", 0)
        + permit2["summary"].get("high", 0)
        + integrations["summary"].get("critical", 0)
        + _sev(erc_diff, "risk", "critical")
    )

    return {
        "returnValueAssumptions": rva,
        "tokenCompatibilityMatrix": tcm,
        "readOnlyReentrancy": ror,
        "permit2Usage": permit2,
        "integrationHazards": integrations,
        "ercComplianceDiff": erc_diff,
        "reentrancyLockScope": lock_scope,
        "summary": {
            "returnValueAssumptions": rva["summary"].get("total", 0),
            # Only functions with ≥1 unsafe check are gaps; a fully
            # token-safe protocol must report zero, not every analysed
            # function. (functionsAnalysed and fullyCompatible are both
            # computed over the full, non-truncated set.) (#945)
            "tokenCompatibilityGaps": max(
                0,
                tcm["summary"].get("functionsAnalysed", 0)
                - tcm["summary"].get("fullyCompatible", 0),
            ),
            "readOnlyReentrancy": ror["summary"].get("total", 0),
            "permit2Usage": permit2["summary"].get("total", 0),
            "integrationHazards": integrations["summary"].get("total", 0),
            "ercComplianceIssues": len(erc_diff),
            "ercComplianceHighOrCritical": erc_high,
            "highestSeverityCount": critical,
        },
    }


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _count_by(
    items: Sequence[object], attr: str,
) -> dict[str, int]:
    counts: dict[str, int] = {}
    for item in items:
        val = getattr(item, attr, "")
        counts[val] = counts.get(val, 0) + 1
    return counts


# ---------------------------------------------------------------------------
# Analysis helpers — post-processing of composability/token/read-only data
# ---------------------------------------------------------------------------


def find_manipulation_sensitive_arithmetic(
    composability: dict,
    value_flow: dict,
) -> list[dict]:
    """Return return-value assumptions where arithmetic/control-flow handling
    is present in files that also hold direct custody of funds.

    Entries are sorted by risk descending (high before medium).  Each entry::

        {
            "file": str, "line": int, "externalCall": str,
            "returnHandling": str, "risk": str, "note": str,
            "custodyConfirmed": bool
        }
    """
    _SENSITIVE = {"arithmetic", "control-flow"}
    _RISKY = {"medium", "high"}
    # This helper consumes the *individual-scan* shape, where the key holds a
    # plain list of assumption dicts. If handed the aggregate shape — where
    # run_composability_scan nests {"returnValueAssumptions": [...], "summary":
    # {...}} under the same key — degrade to an empty result instead of
    # iterating dict keys and crashing on `str.get`. (#1818)
    assumptions = composability.get("returnValueAssumptions", [])
    if not isinstance(assumptions, list):
        assumptions = []
    custody_files: set[str] = set(
        value_flow.get("valueCustody", {}).get("direct", [])
    )

    filtered: list[dict] = []
    for entry in assumptions:
        if entry.get("returnHandling") in _SENSITIVE and entry.get("risk") in _RISKY:
            f = entry.get("file", "")
            in_custody = any(f.endswith(c) or c.endswith(f) for c in custody_files)
            filtered.append({
                "file": f,
                "line": entry.get("line", 0),
                "externalCall": entry.get("externalCall", ""),
                "returnHandling": entry.get("returnHandling", ""),
                "risk": entry.get("risk", ""),
                "note": entry.get("note", ""),
                "custodyConfirmed": in_custody,
            })

    _RISK_ORDER = {"high": 0, "medium": 1, "low": 2}
    filtered.sort(
        key=lambda e: (_RISK_ORDER.get(e["risk"], 9), not e["custodyConfirmed"])
    )
    return filtered


def find_token_compatibility_gaps(
    token_compat: dict,
    value_flow: dict,
) -> list[dict]:
    """Return token-compatibility matrix entries with unsafe dangerous properties.

    Dangerous properties are those with direct exploit history:
    ``feeOnTransfer``, ``rebasing``, ``erc777Callback``.

    Each entry::

        {
            "function": str, "file": str,
            "dangerousProperties": [str],
            "inCustody": bool
        }
    """
    _DANGEROUS = ("feeOnTransfer", "rebasing", "erc777Callback")
    # Individual-scan shape: the key holds a plain list. Guard against the
    # aggregate shape (a nested {"tokenCompatibilityMatrix": [...], "summary":
    # {...}} dict under the same key) so we degrade to empty rather than
    # iterating dict keys and crashing on `str.get`. (#1818)
    matrix = token_compat.get("tokenCompatibilityMatrix", [])
    if not isinstance(matrix, list):
        matrix = []
    custody_files: set[str] = set(
        value_flow.get("valueCustody", {}).get("direct", [])
    )

    results: list[dict] = []
    for entry in matrix:
        dangerous: list[str] = []
        for prop in _DANGEROUS:
            prop_data = entry.get(prop, {})
            if isinstance(prop_data, dict) and not prop_data.get("safe", True):
                dangerous.append(prop)
        if not dangerous:
            continue
        f = entry.get("file", "")
        in_custody = any(f.endswith(c) or c.endswith(f) for c in custody_files)
        results.append({
            "function": entry.get("function", ""),
            "file": f,
            "dangerousProperties": dangerous,
            "inCustody": in_custody,
        })

    return results


def score_ro_reentrancy_exposure(
    ro_reentrancy: dict,
    attack_surface: dict,
) -> list[dict]:
    """Cross-reference read-only reentrancy surfaces against risky dependencies.

    Dependencies historically vulnerable to read-only reentrancy (Curve,
    Balancer, Uniswap V3 via callbacks) elevate risk of in-scope view
    functions that read from shared storage slots.

    Each entry::

        {
            "viewFunction": str, "readsSlots": [str],
            "hasExternalDepMatch": bool,
            "matchedDeps": [str],
            "riskScore": "critical" | "high" | "medium"
        }
    """
    _RO_RE_KEYWORDS = frozenset({
        "read-only reentrancy", "virtual price", "reentrancy",
    })
    _HIGH_RISK_DEP_PREFIXES = ("curve", "balancer", "uniswap")

    def _dep_key(name: str) -> str:
        """First alphanumeric token, lowercased.

        ``uniswap-v3`` → ``uniswap``, ``@balancer-labs/v2`` → ``balancer``,
        ``Curve Finance`` → ``curve`` — so a dependency can be prefix-matched
        and correlated to a function by name.
        """
        for tok in re.split(r"[^a-z0-9]+", name.lower()):
            if tok:
                return tok
        return ""

    view_entries: list[dict] = ro_reentrancy.get("readOnlyReentrancy", [])
    deps: list[dict] = attack_surface.get("dependencies", [])

    # Find deps with read-only reentrancy / virtual price bug families, or a
    # high-risk protocol family. Prefix-match so "uniswap-v3" / "curve-fi"
    # match despite the version suffix. (#907)
    risky_dep_names: list[str] = []
    for dep in deps:
        dep_name = dep.get("name", "")
        bug_families: list[str] = [bf.lower() for bf in dep.get("bugFamilies", [])]
        has_ror = any(
            any(kw in bf for kw in _RO_RE_KEYWORDS)
            for bf in bug_families
        )
        key = _dep_key(dep_name)
        is_high_risk = any(key.startswith(p) for p in _HIGH_RISK_DEP_PREFIXES)
        if dep_name.strip() and (has_ror or is_high_risk):
            risky_dep_names.append(dep_name)

    _RISK_ORDER = {"critical": 0, "high": 1, "medium": 2}
    results: list[dict] = []
    for entry in view_entries:
        func = entry.get("viewFunction", "")
        slots = entry.get("readsSlots", [])
        note = entry.get("note", "")
        # Correlate risky deps to THIS function: match only when the dep's
        # name-key appears in the function name, its read slots, or its note.
        # An unrelated view is no longer stamped critical merely because a
        # risky dependency exists somewhere else in the project. (#907)
        haystack = " ".join([func, note, *slots]).lower()
        matched = [
            d for d in risky_dep_names
            if (dk := _dep_key(d)) and dk in haystack
        ]
        has_match = bool(matched)
        # Count distinct risk *families*, not raw dep names: `uniswap-v2` and
        # `uniswap-v3` both key to "uniswap" (one risk family), so two versions
        # of a single protocol must not escalate a view to "critical" — only
        # two genuinely different families do. (#1818)
        if len({_dep_key(d) for d in matched}) >= 2:
            risk = "critical"
        elif has_match:
            risk = "high"
        else:
            risk = "medium"

        results.append({
            "viewFunction": func,
            "readsSlots": slots,
            "hasExternalDepMatch": has_match,
            "matchedDeps": matched,
            "riskScore": risk,
        })

    results.sort(key=lambda e: _RISK_ORDER.get(e["riskScore"], 9))
    return results
