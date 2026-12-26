"""Multi-substrate Phase 10 ``monitor-compile`` & verified ``monitor-placement`` (BASANOS-252).

Implements ADR-0015 Wave G (`BASANOS-252`):
- **Multi-substrate ``monitor-compile``**:
  - ``evm_protocol`` -> on-chain event/calldata watchers (compatible with
    :mod:`audit_core.monitor_compile` Forta/Defender/Tenderly specs).
  - ``systems_native`` -> ``Oikos`` ``Phylax`` Cilium Tetragon ``TracingPolicy``
    kprobe/uprobe/syscall YAML-ready specs.
  - ``app_service`` -> ``ADR-0014`` OTLP span assertions + optional SQL/WAF rules.
  - ``infra_policy`` -> Kyverno ``ClusterPolicy`` / OPA Rego admission rules &
    Cilium ``CiliumNetworkPolicy`` alerts.
  - ``supply_chain`` -> build-hook Tetragon/egress & CI lockfile rules.
- **Fail-closed dry-run gate before ``monitor-placement``**:
  Any monitor lacking a passing :func:`monitor_dryrun_replay` receipt
  (``tpRate == 1.0`` and ``fp == 0``) is rejected fail-closed
  (:class:`UnverifiedMonitorError`).
- **Budgeted ``monitor-placement``**:
  Delegates to ``Logos`` Clingo (``logos_client.solve_opt``) when available,
  falling back to an exact deterministic branch-and-bound budgeted
  maximum-coverage solver (with greedy fallback above 22 candidates), tagging
  estimated vs. measured costs (``costMeasured``, ``costBasis``) on every row.
"""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from audit_core import logos_client
from audit_core import phase_closure as pc
from audit_core.agent_tools.monitor_dryrun import monitor_dryrun_replay
from audit_core.artifact_io import atomic_write_text

UNVERIFIED_MONITOR_REJECTED = "UNVERIFIED_MONITOR_REJECTED"

#: Default proxy costs per monitor backend/type when measured latency/CPU/gas is unavailable.
ESTIMATED_PROXY_COSTS: dict[str, int] = {
    "evm_event": 1,
    "evm_calldata": 2,
    "evm_invariant": 5,
    "tetragon_kprobe": 2,
    "tetragon_uprobe": 3,
    "otlp_span": 1,
    "kyverno_admission": 1,
    "opa_rego": 2,
    "cilium_network": 2,
    "supply_chain_hook": 2,
    "hw_sva_rtl": 2,
}

_EXACT_PLACEMENT_LIMIT = 22


class UnverifiedMonitorError(ValueError):
    """Raised when ``monitor-placement`` receives monitors that failed or skipped dry-run replay."""

    code: str = UNVERIFIED_MONITOR_REJECTED

    def __init__(self, message: str, *, rejected_ids: Sequence[str] = ()) -> None:
        super().__init__(message)
        self.rejected_ids = tuple(rejected_ids)


# ── Multi-Substrate Monitor Compilers ────────────────────────────────────────


def compile_evm_monitor(spec: Mapping[str, Any]) -> dict[str, Any]:
    """Compile an ``evm_protocol`` event/calldata watcher."""
    mid = str(spec.get("id") or spec.get("name") or "evm-monitor")
    event_sig = str(spec.get("event") or spec.get("eventSignature") or "")
    selector = str(spec.get("selector") or spec.get("calldataSelector") or "")
    predicates = list(spec.get("predicates") or ())
    matcher: dict[str, Any] = {"kind": "evm", "predicates": predicates}
    if event_sig:
        matcher["event"] = event_sig
    if selector:
        matcher["selector"] = selector

    return {
        "id": mid,
        "name": str(spec.get("name") or mid),
        "substrate": "evm_protocol",
        "backend": str(spec.get("backend") or "forta"),
        "monitorType": "evm_calldata" if selector else "evm_event",
        "severity": str(spec.get("severity") or "HIGH"),
        "covers": list(spec.get("covers") or ()),
        "measuredCost": spec.get("measuredCost"),
        "measuredCostUnit": str(spec.get("measuredCostUnit") or ""),
        "artifact": {
            "alertId": mid.upper().replace("-", "_"),
            "chainIds": list(spec.get("chainIds") or [1]),
            "eventSignature": event_sig,
            "calldataSelector": selector,
            "predicates": predicates,
        },
        "matcher": matcher,
    }


def compile_tetragon_monitor(spec: Mapping[str, Any]) -> dict[str, Any]:
    """Compile a ``systems_native`` ``Oikos`` ``Phylax`` Cilium Tetragon ``TracingPolicy``."""
    mid = str(spec.get("id") or spec.get("name") or "phylax-tetragon-monitor")
    call = str(spec.get("call") or spec.get("syscall") or spec.get("kprobe") or "sys_execve")
    action = str(spec.get("action") or "Sigkill")
    binary_prefix = str(spec.get("binaryPrefix") or "")
    predicates = list(spec.get("predicates") or ())

    match_args = [
        {
            "index": int(p.get("argIndex", 0)),
            "operator": "Prefix" if p.get("op") == "prefix" else "Equal",
            "values": [str(p.get("value", ""))],
        }
        for p in predicates
        if isinstance(p, Mapping)
    ]

    tracing_policy: dict[str, Any] = {
        "apiVersion": "cilium.io/v1alpha1",
        "kind": "TracingPolicy",
        "metadata": {
            "name": mid.lower().replace("_", "-"),
            "labels": {
                "oikos.aristoteles.io/component": "phylax",
                "basanos.aristoteles.io/substrate": "systems_native",
            },
        },
        "spec": {
            "kprobes": [
                {
                    "call": call,
                    "syscall": bool(spec.get("isSyscall", True)),
                    "selectors": [
                        {
                            "matchBinaries": (
                                [{"operator": "Prefix", "values": [binary_prefix]}]
                                if binary_prefix
                                else []
                            ),
                            "matchArgs": match_args,
                            "matchActions": [{"action": action}],
                        }
                    ],
                }
            ]
        },
    }

    matcher: dict[str, Any] = {
        "kind": "tetragon",
        "call": call,
        "predicates": predicates,
    }
    if binary_prefix:
        matcher["binaryPrefix"] = binary_prefix

    return {
        "id": mid,
        "name": str(spec.get("name") or mid),
        "substrate": str(spec.get("substrate") or "systems_native"),
        "backend": "phylax_tetragon",
        "monitorType": "tetragon_uprobe" if spec.get("uprobe") else "tetragon_kprobe",
        "severity": str(spec.get("severity") or "CRITICAL"),
        "covers": list(spec.get("covers") or ()),
        "measuredCost": spec.get("measuredCost"),
        "measuredCostUnit": str(spec.get("measuredCostUnit") or ""),
        "artifact": tracing_policy,
        "matcher": matcher,
    }


def compile_otlp_span_monitor(spec: Mapping[str, Any]) -> dict[str, Any]:
    """Compile an ``app_service`` ``ADR-0014`` zero-content OTLP span assertion monitor."""
    mid = str(spec.get("id") or spec.get("name") or "adr0014-otlp-monitor")
    span_name = str(spec.get("spanName") or spec.get("span_name") or "")
    predicates = list(spec.get("predicates") or ())
    any_of = list(spec.get("anyOf") or ())

    assertion: dict[str, Any] = {
        "schema": "adr-0014.otlp-span-monitor/v1",
        "name": mid,
        "zeroContent": True,
        "spanName": span_name,
        "predicates": predicates,
        "anyOf": any_of,
        "alertSeverity": str(spec.get("severity") or "HIGH"),
    }

    matcher: dict[str, Any] = {
        "kind": "otlp_span",
        "predicates": predicates,
    }
    if span_name:
        matcher["spanName"] = span_name
    if any_of:
        matcher["anyOf"] = any_of

    return {
        "id": mid,
        "name": str(spec.get("name") or mid),
        "substrate": "app_service",
        "backend": "adr0014_otlp",
        "monitorType": "otlp_span",
        "severity": str(spec.get("severity") or "HIGH"),
        "covers": list(spec.get("covers") or ()),
        "measuredCost": spec.get("measuredCost"),
        "measuredCostUnit": str(spec.get("measuredCostUnit") or ""),
        "artifact": assertion,
        "spanAssertion": assertion,
        "matcher": matcher,
    }


def compile_infra_policy_monitor(spec: Mapping[str, Any]) -> dict[str, Any]:
    """Compile an ``infra_policy`` Kyverno / OPA Rego / Cilium admission or runtime rule."""
    mid = str(spec.get("id") or spec.get("name") or "infra-policy-monitor")
    engine = str(spec.get("backend") or spec.get("engine") or "kyverno").lower()
    resource_kind = str(spec.get("resourceKind") or "Pod")
    predicates = list(spec.get("predicates") or ())

    if engine == "opa":
        pkg = mid.lower().replace("-", "_")
        artifact: dict[str, Any] = {
            "engine": "opa_rego",
            "package": f"basanos.monitor.{pkg}",
            "rego": (
                f"package basanos.monitor.{pkg}\n"
                f"deny[msg] {{\n"
                f"  input.kind == \"{resource_kind}\"\n"
                f"  msg := \"Basanos p10 monitor {mid} violation\"\n"
                f"}}\n"
            ),
            "resourceKind": resource_kind,
            "predicates": predicates,
        }
        mtype = "opa_rego"
    elif engine == "cilium":
        artifact = {
            "apiVersion": "cilium.io/v2",
            "kind": "CiliumNetworkPolicy",
            "metadata": {"name": mid.lower().replace("_", "-")},
            "spec": {
                "endpointSelector": dict(spec.get("endpointSelector") or {}),
                "egressDeny": list(spec.get("egressDeny") or ()),
            },
        }
        mtype = "cilium_network"
    else:
        artifact = {
            "apiVersion": "kyverno.io/v1",
            "kind": "ClusterPolicy",
            "metadata": {"name": mid.lower().replace("_", "-")},
            "spec": {
                "validationFailureAction": str(spec.get("action") or "Enforce"),
                "rules": [
                    {
                        "name": mid,
                        "match": {"any": [{"resources": {"kinds": [resource_kind]}}]},
                        "validate": {"message": f"Blocked by Basanos monitor {mid}"},
                    }
                ],
            },
        }
        mtype = "kyverno_admission"

    matcher: dict[str, Any] = {
        "kind": engine,
        "resourceKind": resource_kind,
        "predicates": predicates,
    }

    return {
        "id": mid,
        "name": str(spec.get("name") or mid),
        "substrate": "infra_policy",
        "backend": engine,
        "monitorType": mtype,
        "severity": str(spec.get("severity") or "HIGH"),
        "covers": list(spec.get("covers") or ()),
        "measuredCost": spec.get("measuredCost"),
        "measuredCostUnit": str(spec.get("measuredCostUnit") or ""),
        "artifact": artifact,
        "matcher": matcher,
    }


def compile_multi_substrate_monitors(
    specs: Sequence[Mapping[str, Any]],
    *,
    output_dir: Path | None = None,
    record_ledger: bool = True,
) -> dict[str, Any]:
    """Compile abstract monitoring specs into substrate-native sensors across all 5 substrates."""
    compiled: list[dict[str, Any]] = []
    for raw in specs:
        sub = str(raw.get("substrate") or "evm_protocol").strip().lower()
        if sub == "evm_protocol":
            compiled.append(compile_evm_monitor(raw))
        elif sub in ("systems_native", "supply_chain"):
            compiled.append(compile_tetragon_monitor(raw))
        elif sub == "app_service":
            compiled.append(compile_otlp_span_monitor(raw))
        elif sub == "infra_policy":
            compiled.append(compile_infra_policy_monitor(raw))
        elif sub == "hw_rtl":
            from audit_core.substrates.p10_hw_monitors import compile_sva_to_rtl_monitor

            compiled.append(compile_sva_to_rtl_monitor(raw))
        else:
            raise ValueError(f"unsupported monitor substrate: {sub!r}")

    payload: dict[str, Any] = {
        "schema": "basanos.p10-compiled-monitors/v2",
        "generatedAt": datetime.now(UTC).isoformat(timespec="seconds"),
        "count": len(compiled),
        "substrates": sorted({m["substrate"] for m in compiled}),
        "monitors": compiled,
    }
    if output_dir is not None:
        p10_dir = Path(output_dir) / "p10_monitoring"
        p10_dir.mkdir(parents=True, exist_ok=True)
        atomic_write_text(
            p10_dir / "compiled-monitors.json",
            json.dumps(payload, indent=2, sort_keys=True) + "\n",
        )
        if record_ledger:
            pc.record_run(Path(output_dir), "monitor_compile", via="p10_monitoring")
    return payload


# ── Exact Deterministic Budgeted Maximum-Coverage Solver ─────────────────────


def _resolve_monitor_cost(mon: Mapping[str, Any]) -> tuple[int, bool, str]:
    """Return ``(cost_int, cost_measured, cost_basis)`` transparently tagging estimated vs measured."""
    measured = mon.get("measuredCost")
    if measured is not None and not isinstance(measured, bool):
        cost_int = max(1, int(round(float(measured))))
        unit = str(mon.get("measuredCostUnit") or "measured_units")
        return cost_int, True, f"measured:{unit}"
    mtype = str(mon.get("monitorType") or mon.get("type") or "").strip().lower()
    if mtype in ESTIMATED_PROXY_COSTS:
        return ESTIMATED_PROXY_COSTS[mtype], False, f"estimated:proxy({mtype})"
    return 5, False, f"estimated:default_ceiling({mtype or 'unknown'})"


def _exact_budgeted_max_coverage(
    flows: frozenset[str],
    candidates: Sequence[tuple[str, frozenset[str], int]],
    budget: int,
) -> tuple[tuple[str, ...], int, frozenset[str]]:
    """Exact branch-and-bound budgeted maximum-coverage optimizer (deterministic tie-breaking).

    Maximizes ``len(covered)``, then minimizes ``total_cost``, then picks
    lexicographically smallest sorted tuple of monitor IDs.
    """
    affordable = [c for c in candidates if c[2] <= budget and (c[1] & flows)]
    if not affordable or not flows:
        return (), 0, frozenset()

    if len(affordable) > _EXACT_PLACEMENT_LIMIT:
        # Deterministic greedy fallback beyond exact bound
        remaining = set(flows)
        spent = 0
        chosen: list[str] = []
        while remaining:
            best: tuple[str, frozenset[str], int] | None = None
            best_score = (-1.0, "")
            for cand in affordable:
                mid, cov, cost = cand
                if mid in chosen or spent + cost > budget:
                    continue
                gain = len(cov & remaining)
                if gain == 0:
                    continue
                ratio = gain / max(cost, 1)
                if ratio > best_score[0] or (ratio == best_score[0] and (not best or mid < best[0])):
                    best = cand
                    best_score = (ratio, mid)
            if best is None:
                break
            chosen.append(best[0])
            spent += best[2]
            remaining -= best[1]
        return tuple(sorted(chosen)), spent, frozenset(flows - remaining)

    # Order by highest coverage-per-cost first for tight pruning
    ordered = sorted(
        affordable,
        key=lambda c: (-(len(c[1] & flows) / max(c[2], 1)), -len(c[1] & flows), c[2], c[0]),
    )
    n = len(ordered)
    # Suffix union of remaining coverable flows for upper-bound pruning
    suffix_union: list[frozenset[str]] = [frozenset()] * (n + 1)
    for i in range(n - 1, -1, -1):
        suffix_union[i] = suffix_union[i + 1] | (ordered[i][1] & flows)

    best_key: tuple[int, int, tuple[str, ...]] = (0, 0, ())
    best_cov: frozenset[str] = frozenset()

    def _search(idx: int, spent: int, cov: frozenset[str], picked: list[str]) -> None:
        nonlocal best_key, best_cov
        cur_cov_n = len(cov)
        cur_ids = tuple(sorted(picked))
        # Better iff more flows covered, OR same flows covered for lower cost, OR lex smaller
        if (
            cur_cov_n > best_key[0]
            or (cur_cov_n == best_key[0] and spent < best_key[1])
            or (cur_cov_n == best_key[0] and spent == best_key[1] and (not best_key[2] or cur_ids < best_key[2]))
        ):
            best_key = (cur_cov_n, spent, cur_ids)
            best_cov = cov

        if idx >= n:
            return
        max_possible = len(cov | suffix_union[idx])
        if max_possible < best_key[0]:
            return
        if max_possible == best_key[0] and spent >= best_key[1]:
            return

        mid, mcov, mcost = ordered[idx]
        # Branch 1: take ordered[idx] if affordable and adds new flow coverage
        if spent + mcost <= budget:
            new_cov = cov | (mcov & flows)
            if len(new_cov) > len(cov):
                _search(idx + 1, spent + mcost, new_cov, [*picked, mid])
        # Branch 2: skip ordered[idx]
        _search(idx + 1, spent, cov, picked)

    _search(0, 0, frozenset(), [])
    return best_key[2], best_key[1], best_cov


def place_verified_monitors(
    monitors: Sequence[Mapping[str, Any]],
    *,
    flows: Sequence[str],
    dryrun_report: Mapping[str, Any] | None,
    budget: int = 10,
    strict: bool = True,
    use_logos: bool = True,
    output_dir: Path | None = None,
    record_ledger: bool = True,
) -> dict[str, Any]:
    """Place dry-run-verified monitors under *budget* (Logos Clingo or exact deterministic solver).

    Fail-closed gate (BASANOS-252):
    - Rejects placement if ``dryrun_report`` is missing.
    - Rejects any monitor with ``verified != True`` or ``tpRate < 1.0`` or ``fp > 0``.
      When ``strict=True`` (default), raises :class:`UnverifiedMonitorError`.
    - Explicitly tags ``costMeasured`` (``True`` vs ``False``) and ``costBasis`` on
      every chosen and rejected row.
    """
    if not isinstance(dryrun_report, Mapping) or not isinstance(dryrun_report.get("results"), list):
        raise UnverifiedMonitorError(
            f"{UNVERIFIED_MONITOR_REJECTED}: monitor_dryrun_replay must run and verify "
            "all monitors (tp == 100%, fp == 0) before monitor_placement"
        )

    dry_by_id: dict[str, Mapping[str, Any]] = {
        str(r.get("monitorId") or ""): r
        for r in dryrun_report["results"]
        if isinstance(r, Mapping) and r.get("monitorId")
    }

    verified_monitors: list[Mapping[str, Any]] = []
    rejected_unverified: list[dict[str, Any]] = []

    for mon in monitors:
        mid = str(mon.get("id") or mon.get("name") or "")
        dr = dry_by_id.get(mid)
        if dr is None:
            rejected_unverified.append({
                "monitorId": mid,
                "reason": "missing_dryrun_receipt",
            })
            continue
        tp_rate = float(dr.get("tpRate", 0.0))
        fp_cnt = int(dr.get("fp", 0))
        is_verified = bool(dr.get("verified")) and tp_rate == 1.0 and fp_cnt == 0
        if not is_verified:
            rejected_unverified.append({
                "monitorId": mid,
                "tpRate": tp_rate,
                "fp": fp_cnt,
                "reason": "; ".join(dr.get("rejectionReasons") or ()) or "failed_dryrun_gate",
            })
            continue
        verified_monitors.append(mon)

    if strict and rejected_unverified:
        bad_ids = [r["monitorId"] for r in rejected_unverified]
        details = "; ".join(f"{r['monitorId']}: {r['reason']}" for r in rejected_unverified)
        raise UnverifiedMonitorError(
            f"{UNVERIFIED_MONITOR_REJECTED}: {len(bad_ids)} monitor(s) failed dry-run gate "
            f"(require tp == 100% and fp == 0): {details}",
            rejected_ids=bad_ids,
        )

    flow_set = frozenset(str(f) for f in flows if str(f).strip())
    priced_rows: dict[str, dict[str, Any]] = {}
    solver_specs: list[tuple[str, frozenset[str], int]] = []

    for mon in verified_monitors:
        mid = str(mon.get("id") or mon.get("name") or "")
        cost, cost_measured, cost_basis = _resolve_monitor_cost(mon)
        covers = sorted(f for f in (str(x) for x in (mon.get("covers") or ())) if f in flow_set)
        dr = dry_by_id[mid]
        priced_rows[mid] = {
            "id": mid,
            "substrate": str(mon.get("substrate") or ""),
            "backend": str(mon.get("backend") or ""),
            "cost": cost,
            "costMeasured": cost_measured,
            "costBasis": cost_basis,
            "covers": covers,
            "dryrunVerified": True,
            "tpRate": float(dr.get("tpRate", 1.0)),
            "fp": int(dr.get("fp", 0)),
        }
        solver_specs.append((mid, frozenset(covers), cost))

    solver_used = "exact_deterministic"
    chosen_ids: tuple[str, ...] = ()
    spent = 0
    covered: frozenset[str] = frozenset()

    if use_logos and logos_client.available() and solver_specs:
        try:
            res = logos_client.solve_opt({
                "kind": "budgeted_max_coverage",
                "budget": int(budget),
                "flows": sorted(flow_set),
                "monitors": [
                    {"id": mid, "covers": sorted(cov), "cost": cost}
                    for mid, cov, cost in solver_specs
                ],
            })
            raw_sel = res.get("chosen") or res.get("selected")
            if isinstance(raw_sel, list) and all(isinstance(x, str) and x in priced_rows for x in raw_sel):
                cand_spent = sum(int(priced_rows[x]["cost"]) for x in raw_sel)
                if cand_spent <= budget:
                    chosen_ids = tuple(sorted(set(raw_sel)))
                    spent = cand_spent
                    covered = frozenset(f for x in chosen_ids for f in priced_rows[x]["covers"])
                    solver_used = "logos.clingo"
        except logos_client.LogosUnavailable:
            chosen_ids = ()

    if not chosen_ids and solver_specs:
        chosen_ids, spent, covered = _exact_budgeted_max_coverage(flow_set, solver_specs, int(budget))
        solver_used = (
            "exact_deterministic"
            if len(solver_specs) <= _EXACT_PLACEMENT_LIMIT
            else "greedy_deterministic"
        )

    chosen_set = set(chosen_ids)
    chosen_rows = [priced_rows[mid] for mid in chosen_ids]
    rejected_budget_rows = [
        priced_rows[mid] for mid in sorted(priced_rows) if mid not in chosen_set
    ]
    uncovered = sorted(flow_set - covered)

    payload: dict[str, Any] = {
        "schema": "basanos.p10-monitor-placement/v2",
        "generatedAt": datetime.now(UTC).isoformat(timespec="seconds"),
        "status": "ok",
        "solver": solver_used,
        "budget": int(budget),
        "spent": spent,
        "withinBudget": spent <= int(budget),
        "fullCoverage": not uncovered,
        "flows": sorted(flow_set),
        "covered": sorted(covered),
        "uncovered": uncovered,
        "chosen": chosen_rows,
        "rejectedByBudget": rejected_budget_rows,
        "rejectedUnverified": rejected_unverified,
        "costSummary": {
            "measuredCount": sum(1 for r in priced_rows.values() if r["costMeasured"]),
            "estimatedCount": sum(1 for r in priced_rows.values() if not r["costMeasured"]),
        },
    }

    if output_dir is not None:
        p10_dir = Path(output_dir) / "p10_monitoring"
        p10_dir.mkdir(parents=True, exist_ok=True)
        atomic_write_text(
            p10_dir / "monitor-placement.json",
            json.dumps(payload, indent=2, sort_keys=True) + "\n",
        )
        if record_ledger:
            pc.record_run(Path(output_dir), "monitor_placement", via="p10_monitoring")
    return payload


def optimize_monitor_placement_with_logos(
    monitors: Sequence[Mapping[str, Any]],
    *,
    dryrun_report: Mapping[str, Any] | None,
    mode: str = "auto",
    cpu_budget_pct: float | None = None,
    latency_budget_us: float | None = None,
    lut_budget: int | None = None,
    ff_budget: int | None = None,
    area_budget: float | None = None,
    min_risk_coverage: float | None = None,
    required_flows: Sequence[str] = (),
    cgroup_cpu_quota: int | None = None,
    strict: bool = True,
    output_dir: Path | None = None,
) -> dict[str, Any]:
    """Optional ADR-0021 (``LOGOS-227``) HiGHS/MILP budgeted placement helper."""
    from typing import Literal, cast

    from audit_core.logos_kernel_bridge import optimize_monitor_placement_highs

    resolved_mode = cast(Literal["software", "hardware", "auto"], mode)
    return optimize_monitor_placement_highs(
        monitors,
        dryrun_report=dryrun_report,
        mode=resolved_mode,
        cpu_budget_pct=cpu_budget_pct,
        latency_budget_us=latency_budget_us,
        lut_budget=lut_budget,
        ff_budget=ff_budget,
        area_budget=area_budget,
        min_risk_coverage=min_risk_coverage,
        required_flows=required_flows,
        cgroup_cpu_quota=cgroup_cpu_quota,
        strict=strict,
        output_dir=output_dir,
    )


__all__ = [
    "ESTIMATED_PROXY_COSTS",
    "UNVERIFIED_MONITOR_REJECTED",
    "UnverifiedMonitorError",
    "compile_evm_monitor",
    "compile_infra_policy_monitor",
    "compile_multi_substrate_monitors",
    "compile_otlp_span_monitor",
    "compile_tetragon_monitor",
    "monitor_dryrun_replay",
    "optimize_monitor_placement_with_logos",
    "place_verified_monitors",
]
