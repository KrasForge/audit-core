"""Cross-language caller-inclusive Phase 10 ``reaudit_delta`` (BASANOS-253).

Implements ADR-0015 Wave G (`BASANOS-253`):
- Generalizes :mod:`audit_core.reaudit_delta` over ``basanos.facts-v1``
  cross-language call graphs (``call_edges``, ``symbols``, ``entrypoints``),
  walking transitive callers of modified symbols across Rust, C/C++, Python,
  Java, TypeScript/JS, Solidity, and Rego.
- Emits the exact per-change ADR-0015 verdict:
  - ``"nothing to do"``
  - ``"review of the difference"``
  - ``"full audit"``
  - ``"new scoping"``
  alongside the exact prescribed ``audit-core`` command while **spawning 0
  background processes** (``spawnedProcesses == 0``, ``autoExecuted == False``).
- Sabotage gate: modifying a low-level Rust/Python helper called by 4 public
  entrypoints includes all 4 callers in ``blastRadius``, prints/returns the
  exact prescribed command, and spawns ``0`` subprocesses.
"""

from __future__ import annotations

import json
from collections import defaultdict, deque
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from audit_core import phase_closure as pc
from audit_core.artifact_io import atomic_write_text
from audit_core.facts.schema import FactBundle
from audit_core.reaudit_delta import diff_findings

VERDICT_NOTHING_TO_DO = "nothing to do"
VERDICT_REVIEW_DIFF = "review of the difference"
VERDICT_FULL_AUDIT = "full audit"
VERDICT_NEW_SCOPING = "new scoping"

_VERDICT_TO_LEGACY: dict[str, str] = {
    VERDICT_NOTHING_TO_DO: "no-op",
    VERDICT_REVIEW_DIFF: "diff-aware-audit",
    VERDICT_FULL_AUDIT: "full-reaudit",
    VERDICT_NEW_SCOPING: "re-scope",
}


def _norm_path(path: str) -> str:
    return str(path or "").replace("\\", "/").lstrip("./")


def _in_scope_match(file_path: str, in_scope: Sequence[str] | None) -> bool:
    if not in_scope:
        return True
    norm = _norm_path(file_path)
    if not norm:
        return False
    for entry in in_scope:
        e = _norm_path(entry).rstrip("/")
        if not e:
            continue
        if norm == e or norm.startswith(e + "/") or e in norm:
            return True
    return False


def compute_cross_language_blast_radius(
    fact_bundle: FactBundle,
    *,
    changed_files: Sequence[str] = (),
    changed_symbols: Sequence[str] = (),
) -> dict[str, Any]:
    """Walk transitive reverse ``call_edges`` in ``basanos.facts-v1`` across all languages."""
    symbols = fact_bundle.rows("symbols")
    edges = fact_bundle.rows("call_edges")
    entrypoints = fact_bundle.rows("entrypoints")

    sym_by_id: dict[str, dict[str, Any]] = {str(s["symbol_id"]): s for s in symbols}
    ids_by_name: dict[str, list[str]] = defaultdict(list)
    ids_by_file: dict[str, list[str]] = defaultdict(list)

    for s in symbols:
        sid = str(s["symbol_id"])
        name = str(s.get("name") or "")
        qname = str(s.get("qualified_name") or "")
        fpath = _norm_path(str(s.get("file") or ""))
        if name:
            ids_by_name[name].append(sid)
        if qname and qname != name:
            ids_by_name[qname].append(sid)
        if fpath:
            ids_by_file[fpath].append(sid)

    # Reverse adjacency: callee_symbol_id -> set of caller_symbol_id
    # Also bridge cross-language FFI/RPC calls where callee_symbol_id is empty or
    # references by callee_name (e.g. Python/TS calling Rust extern "C" helper).
    callers_of: dict[str, set[str]] = defaultdict(set)
    for edge in edges:
        caller = str(edge.get("caller_symbol_id") or "")
        callee = str(edge.get("callee_symbol_id") or "")
        callee_name = str(edge.get("callee_name") or "")
        if not caller:
            continue
        if callee and callee in sym_by_id:
            callers_of[callee].add(caller)
        if callee_name:
            for target_sid in ids_by_name.get(callee_name, ()):
                if target_sid != caller:
                    callers_of[target_sid].add(caller)

    # Seed symbols from changed_symbols + changed_files
    seed_ids: set[str] = set()
    norm_changed_files = {_norm_path(f) for f in changed_files if str(f).strip()}
    for fpath in norm_changed_files:
        for sid in ids_by_file.get(fpath, ()):
            seed_ids.add(sid)
    for cs in changed_symbols:
        cs_str = str(cs).strip()
        if not cs_str:
            continue
        if cs_str in sym_by_id:
            seed_ids.add(cs_str)
        else:
            for sid in ids_by_name.get(cs_str, ()):
                seed_ids.add(sid)

    # BFS upward through reverse call_edges
    visited: set[str] = set(seed_ids)
    queue: deque[str] = deque(sorted(seed_ids))
    direct_callers: set[str] = set()
    transitive_callers: set[str] = set()

    while queue:
        cur = queue.popleft()
        for caller in sorted(callers_of.get(cur, ())):
            if cur in seed_ids and caller not in seed_ids:
                direct_callers.add(caller)
            if caller not in visited:
                visited.add(caller)
                if caller not in seed_ids:
                    transitive_callers.add(caller)
                queue.append(caller)

    ep_by_sym: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for ep in entrypoints:
        ep_by_sym[str(ep.get("symbol_id") or "")].append(ep)

    def _sym_brief(sid: str) -> dict[str, Any]:
        s = sym_by_id.get(sid, {})
        return {
            "symbolId": sid,
            "name": str(s.get("name") or sid),
            "file": _norm_path(str(s.get("file") or "")),
            "line": int(s.get("line_start") or 0),
            "substrate": str(s.get("substrate") or ""),
            "isEntrypoint": sid in ep_by_sym,
        }

    affected_entrypoints: list[dict[str, Any]] = []
    for sid in sorted(visited):
        for ep in ep_by_sym.get(sid, ()):
            affected_entrypoints.append({
                "entrypointId": str(ep.get("entrypoint_id") or ""),
                "symbolId": sid,
                "name": str(sym_by_id.get(sid, {}).get("name") or ep.get("route_or_selector") or ""),
                "routeOrSelector": str(ep.get("route_or_selector") or ""),
                "substrate": str(ep.get("substrate") or ""),
                "file": _norm_path(str(ep.get("file") or "")),
                "line": int(ep.get("line") or 0),
            })

    affected_files = sorted(
        norm_changed_files
        | {
            _norm_path(str(sym_by_id[sid].get("file") or ""))
            for sid in visited
            if sid in sym_by_id and sym_by_id[sid].get("file")
        }
    )
    substrates_touched = sorted(
        {
            str(sym_by_id[sid].get("substrate") or "")
            for sid in visited
            if sid in sym_by_id and sym_by_id[sid].get("substrate")
        }
    )

    caller_ids = sorted(transitive_callers | direct_callers)
    return {
        "changedFiles": sorted(norm_changed_files),
        "changedSymbols": [_sym_brief(sid) for sid in sorted(seed_ids)],
        "directCallers": [_sym_brief(sid) for sid in sorted(direct_callers)],
        "callers": [_sym_brief(sid) for sid in caller_ids],
        "callerCount": len(caller_ids),
        "entrypoints": affected_entrypoints,
        "entrypointCount": len(affected_entrypoints),
        "totalEntrypointsInRepo": len(entrypoints),
        "affectedFiles": affected_files,
        "substratesTouched": substrates_touched,
    }


def _prescribe_command(
    verdict: str,
    *,
    affected_files: Sequence[str],
    repo_label: str = ".",
) -> str:
    """Return the exact ``audit-core`` CLI command to run (never executed automatically)."""
    if verdict == VERDICT_NOTHING_TO_DO:
        return ""
    if verdict == VERDICT_NEW_SCOPING:
        return f"audit-core run {repo_label} --phase p0 --mode formal"
    if verdict == VERDICT_FULL_AUDIT:
        return f"audit-core run {repo_label} --phase p1 --full-reaudit"
    # review of the difference
    targets = ",".join(affected_files[:12])
    if targets:
        return f"audit-core run {repo_label} --mode pr-diff --phase p3 --scope-files {targets}"
    return f"audit-core run {repo_label} --mode pr-diff --phase p3"


def classify_cross_language_change(
    change: Mapping[str, Any],
    *,
    fact_bundle: FactBundle,
    in_scope: Sequence[str] | None = None,
    repo_label: str = ".",
) -> dict[str, Any]:
    """Classify one change into the 4 canonical ADR-0015 verdicts + exact prescribed command."""
    kind = str(change.get("kind") or "code-change").strip().lower()
    file_path = _norm_path(str(change.get("file") or change.get("target") or ""))
    symbol = str(change.get("symbol") or "")
    label = str(change.get("change") or file_path or symbol or kind)

    if kind in ("new-deployment", "new-substrate", "upgrade", "dependency-bump", "param-change"):
        verdict = VERDICT_NEW_SCOPING
        reason = f"{kind} alters deployment, trust boundary, or scope assumptions; re-scope from p0"
        br = compute_cross_language_blast_radius(
            fact_bundle,
            changed_files=[file_path] if file_path else (),
            changed_symbols=[symbol] if symbol else (),
        )
        return {
            "change": label,
            "kind": kind,
            "verdict": verdict,
            "legacyAction": _VERDICT_TO_LEGACY[verdict],
            "reAuditPhase": "p0",
            "reason": reason,
            "blastRadius": br,
            "prescribedCommand": _prescribe_command(
                verdict, affected_files=br["affectedFiles"], repo_label=repo_label
            ),
        }

    if kind not in ("code-change", "symbol-change", "refactor"):
        verdict = VERDICT_NEW_SCOPING
        br = compute_cross_language_blast_radius(
            fact_bundle,
            changed_files=[file_path] if file_path else (),
            changed_symbols=[symbol] if symbol else (),
        )
        return {
            "change": label,
            "kind": kind,
            "verdict": verdict,
            "legacyAction": _VERDICT_TO_LEGACY[verdict],
            "reAuditPhase": "p0",
            "reason": f"unrecognized change kind {kind!r}; fail-closed to new scoping",
            "blastRadius": br,
            "prescribedCommand": _prescribe_command(
                verdict, affected_files=br["affectedFiles"], repo_label=repo_label
            ),
        }

    if in_scope and file_path and not _in_scope_match(file_path, in_scope):
        verdict = VERDICT_NOTHING_TO_DO
        br = compute_cross_language_blast_radius(fact_bundle)
        return {
            "change": label,
            "kind": kind,
            "verdict": verdict,
            "legacyAction": _VERDICT_TO_LEGACY[verdict],
            "reAuditPhase": "",
            "reason": f"{file_path} is outside the audited scope",
            "blastRadius": br,
            "prescribedCommand": "",
        }

    br = compute_cross_language_blast_radius(
        fact_bundle,
        changed_files=[file_path] if file_path else (),
        changed_symbols=[symbol] if symbol else (),
    )

    total_eps = int(br["totalEntrypointsInRepo"])
    hit_eps = int(br["entrypointCount"])

    # If the blast radius hits ALL public entrypoints (and there are >= 2), prescribe full audit.
    if total_eps >= 2 and hit_eps >= total_eps:
        verdict = VERDICT_FULL_AUDIT
        re_phase = "p1"
        reason = (
            f"change to {label} transitively reaches all {hit_eps}/{total_eps} "
            f"public entrypoints across {', '.join(br['substratesTouched']) or 'target'}"
        )
    else:
        verdict = VERDICT_REVIEW_DIFF
        re_phase = "p3"
        reason = (
            f"change to {label} affects {br['callerCount']} transitive caller(s) and "
            f"{hit_eps} public entrypoint(s); review the difference across blast radius"
        )

    return {
        "change": label,
        "kind": kind,
        "verdict": verdict,
        "legacyAction": _VERDICT_TO_LEGACY[verdict],
        "reAuditPhase": re_phase,
        "reason": reason,
        "blastRadius": br,
        "prescribedCommand": _prescribe_command(
            verdict, affected_files=br["affectedFiles"], repo_label=repo_label
        ),
    }


def run_cross_language_reaudit_delta(
    fact_bundle: FactBundle,
    *,
    changed_files: Sequence[str] = (),
    changed_symbols: Sequence[str] = (),
    changes: Sequence[Mapping[str, Any]] = (),
    in_scope: Sequence[str] | None = None,
    baseline_findings: Sequence[Mapping[str, Any]] = (),
    current_findings: Sequence[Mapping[str, Any]] = (),
    baseline_ref: str = "",
    repo_label: str = ".",
    output_dir: Path | None = None,
    record_ledger: bool = True,
    value_flow_weights: Mapping[str, float] | None = None,
    include_csr_weights: bool = False,
) -> dict[str, Any]:
    """Run cross-language caller-inclusive ``reaudit_delta`` over ``basanos.facts-v1``.

    Strictly non-executing: spawns **0** background processes
    (``spawnedProcesses == 0``, ``autoExecuted == False``) and emits the exact
    prescribed ``audit-core`` command for the operator.
    """
    blast_radius = compute_cross_language_blast_radius(
        fact_bundle,
        changed_files=changed_files,
        changed_symbols=changed_symbols,
    )

    change_items: list[dict[str, Any]] = [dict(c) for c in changes]
    for f in sorted({_norm_path(x) for x in changed_files if str(x).strip()}):
        change_items.append({"change": f, "kind": "code-change", "file": f})
    if not change_items and changed_symbols:
        for sym in sorted({str(s).strip() for s in changed_symbols if str(s).strip()}):
            change_items.append({"change": sym, "kind": "symbol-change", "symbol": sym})

    decisions = [
        classify_cross_language_change(
            item,
            fact_bundle=fact_bundle,
            in_scope=in_scope,
            repo_label=repo_label,
        )
        for item in change_items
    ]

    # Overall verdict takes highest severity prescription across all changes
    verdict_priority = {
        VERDICT_NOTHING_TO_DO: 0,
        VERDICT_REVIEW_DIFF: 1,
        VERDICT_FULL_AUDIT: 2,
        VERDICT_NEW_SCOPING: 3,
    }
    if decisions:
        overall_verdict = max(
            (d["verdict"] for d in decisions),
            key=lambda v: verdict_priority.get(v, 3),
        )
    else:
        overall_verdict = VERDICT_NOTHING_TO_DO

    prescribed_command = _prescribe_command(
        overall_verdict,
        affected_files=blast_radius["affectedFiles"],
        repo_label=repo_label,
    )

    findings_delta = diff_findings(
        [dict(f) for f in baseline_findings],
        [dict(f) for f in current_findings],
    )

    payload: dict[str, Any] = {
        "schema": "basanos.p10-reaudit-delta/v2",
        "generatedAt": datetime.now(UTC).isoformat(timespec="seconds"),
        "baselineRef": baseline_ref,
        "verdict": overall_verdict,
        "legacyAction": _VERDICT_TO_LEGACY[overall_verdict],
        "prescribedCommand": prescribed_command,
        "autoExecuted": False,
        "spawnedProcesses": 0,
        "blastRadius": blast_radius,
        "changeDecisions": decisions,
        "findingsDelta": findings_delta,
    }

    if include_csr_weights or value_flow_weights is not None:
        from audit_core.chora_v1_bridge import compute_p10_blast_radius_csr_weights

        csr_weights = compute_p10_blast_radius_csr_weights(
            fact_bundle,
            changed_files=changed_files,
            changed_symbols=changed_symbols,
            value_flow_weights=value_flow_weights,
        )
        payload["csrBlastWeights"] = {
            "csrSha256": csr_weights["csrSha256"],
            "weightedBlastScore": csr_weights["weightedBlastScore"],
            "blastRadiusWeights": csr_weights["blastRadiusWeights"],
            "rankedEntrypoints": csr_weights["rankedEntrypoints"],
        }

    if output_dir is not None:
        p10_dir = Path(output_dir) / "p10_monitoring"
        p10_dir.mkdir(parents=True, exist_ok=True)
        atomic_write_text(
            p10_dir / "reaudit-delta.json",
            json.dumps(payload, indent=2, sort_keys=True) + "\n",
        )
        if record_ledger:
            pc.record_run(Path(output_dir), "reaudit_delta", via="p10_reaudit_delta")
    return payload


__all__ = [
    "VERDICT_FULL_AUDIT",
    "VERDICT_NEW_SCOPING",
    "VERDICT_NOTHING_TO_DO",
    "VERDICT_REVIEW_DIFF",
    "classify_cross_language_change",
    "compute_cross_language_blast_radius",
    "run_cross_language_reaudit_delta",
]
