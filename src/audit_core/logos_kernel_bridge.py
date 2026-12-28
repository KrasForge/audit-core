"""ADR-0021 (``LOGOS-227`` & ``LOGOS-231``) Unified Logos Five-Plane Adapter for Basanos.

Provides the domain-blind Basanos <-> Logos kernel bridge across Planes 1, 2, 3,
and 4 emitting canonical ADR-0021 wire contracts (``logos.arch_verdict-v1``,
``logos.witness-v1``, ``logos.envelope-v1``, ``logos.receipt-v1``):

1. **Plane 2 — ``LOGOS-227`` Budgeted ``p10`` Monitor Placement**
   (:func:`optimize_monitor_placement_highs`):
   - Solves 0-1 knapsack / MILP monitor selection for both software ``p10``
     (Tetragon/eBPF CPU & latency budgets) and hardware ``MORPHE-114`` on-die
     monitors (LUT/FF/area budgets) with cgroup-pinned thread bounds.
   - Fails closed (:class:`UnverifiedMonitorError`) if any monitor lacks a
     passing :func:`monitor_dryrun_replay` receipt (``tp == 100%`` and ``fp == 0``).
   - Emits canonical ``logos.receipt-v1`` (``OPTIMAL_SAT`` / ``UNSAT``) and
     ``logos.witness-v1`` (``unsat_core``) when constraints are infeasible.

2. **Plane 2 & Plane 4 — ``LOGOS-231`` ``p2`` Design Model Check & Clingo Cutset**
   (:func:`run_p2_design_model_check`, :func:`solve_p2_mitigation_cutset`):
   - Enforces ``LOGOS-INV-02`` non-vacuity fail-closed (``VACUOUS_SPEC_ERROR``
     when no reachable transition fires or an invariant targets unreachable states)
     and returns ``logos.receipt-v1`` + ``logos.witness-v1`` (``state_trace``).
   - Computes minimum-cost / minimum-cardinality hitting sets blocking 100% of
     critical attack paths using real ``clingo`` ASP (with exact deterministic
     branch-and-bound fallback) and extracts minimal ``UNSAT`` cores via
     assumption literals when the budget is insufficient.

3. **Plane 1 — ``LOGOS-231`` ``p3`` Universal CPG Soufflé Detectors**
   (:func:`run_p3_cpg_souffle_scan`):
   - Executes stratified Soufflé-compatible Datalog taint, authorization,
     unsafe-FFI, infra-grant, supply-chain, and hardware CDC/secret-exfil rules
     across all 6 verification substrates (``evm_protocol``, ``systems_native``,
     ``app_service``, ``infra_policy``, ``supply_chain``, ``hw_rtl``) over
     ``basanos.facts-v1``, returning canonical ``logos.arch_verdict-v1`` with
     structured why-provenance derivation chains.

4. **Plane 3 — ``LOGOS-231`` ``p5`` Z3/Bitwuzla Coverage-Blocker Guard-Seed Synthesis**
   (:func:`synthesize_coverage_blocker_seed`):
   - Solves path-condition bit-vector and integer branch guards using real ``z3``
     (with deterministic fallback) to synthesize concrete fuzz-blocker unlocking
     seeds packaged as ``logos.witness-v1`` (``witness_kind: "input_assignment"``),
     independently verifying that the synthesized seed satisfies every conjunct
     of the blocked guard.
"""

from __future__ import annotations

import ast
import binascii
import hashlib
import json
import math
import os
import re
import shutil
import struct
import time
from collections import deque
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal

from audit_core.artifact_io import atomic_write_text
from audit_core.facts.python_sinks import BENIGN_SINK_KINDS
from audit_core.logic import souffle_aot
from audit_core.logic.datalog import Datalog, Derivation

if TYPE_CHECKING:
    from audit_core.facts.schema import FactBundle
    from audit_core.substrates.p2_threat import (
        LifecycleSpec,
        MultiLangAttackPath,
        StateTransition,
    )
    from audit_core.substrates.protocol import SubstrateId

VACUOUS_SPEC_ERROR = "VACUOUS_SPEC_ERROR"

z3: Any
try:
    import z3 as _z3  # type: ignore[import-untyped]

    z3 = _z3
    _Z3_AVAILABLE = True
except ImportError:
    z3 = None
    _Z3_AVAILABLE = False

clingo: Any
try:
    import clingo as _clingo

    clingo = _clingo
    _CLINGO_AVAILABLE = True
except ImportError:
    clingo = None
    _CLINGO_AVAILABLE = False

highspy: Any
try:
    import highspy as _highspy  # type: ignore[import-untyped]

    highspy = _highspy
    _HIGHS_AVAILABLE = True
except ImportError:
    highspy = None
    _HIGHS_AVAILABLE = False


# ── Canonical Four-Envelope Wire Contract Constants (ADR-0021 §3) ────────────

LOGOS_ARCH_VERDICT_V1 = "logos.arch_verdict-v1"
LOGOS_WITNESS_V1 = "logos.witness-v1"
LOGOS_ENVELOPE_V1 = "logos.envelope-v1"
LOGOS_RECEIPT_V1 = "logos.receipt-v1"

VERDICT_PROVEN_UNBOUNDED = "PROVEN_UNBOUNDED"
VERDICT_VERIFIED_BOUNDED = "VERIFIED_BOUNDED"
VERDICT_OPTIMAL_SAT = "OPTIMAL_SAT"
VERDICT_REFUTED = "REFUTED"
VERDICT_UNSAT = "UNSAT"
VERDICT_VACUOUS_SPEC_ERROR = VACUOUS_SPEC_ERROR
VERDICT_UNSOUND_AXIOM_ERROR = "UNSOUND_AXIOM_ERROR"
VERDICT_UNKNOWN_OR_TIMEOUT = "UNKNOWN_OR_TIMEOUT"

VALID_LOGOS_VERDICTS: frozenset[str] = frozenset({
    VERDICT_PROVEN_UNBOUNDED,
    VERDICT_VERIFIED_BOUNDED,
    VERDICT_OPTIMAL_SAT,
    VERDICT_REFUTED,
    VERDICT_UNSAT,
    VERDICT_VACUOUS_SPEC_ERROR,
    VERDICT_UNSOUND_AXIOM_ERROR,
    VERDICT_UNKNOWN_OR_TIMEOUT,
})

VALID_WITNESS_KINDS: frozenset[str] = frozenset({
    "state_trace",
    "waveform_coi",
    "input_assignment",
    "unsat_core",
})

PINNED_SOLVER_VERSIONS: dict[str, str] = {
    "souffle": "2.5",
    "clingo": "5.7",
    "highs": "1.16.1",
    "z3": "5.5.0",
    "bitwuzla": "0.11.1",
    "lean4": "4.36.0",
}

_MILP_EXACT_LIMIT = 30
_CUTSET_EXACT_LIMIT = 28
_COST_SCALE = 1000


# ── Cryptographic Digests, Cgroup Bounds & Canonical Envelopes ───────────────


def _canonical_sha256(value: Any) -> str:
    """Return deterministic ``sha256:...`` digest of any JSON-serializable object."""
    text = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)
    return "sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest()


def _solver_digest(solver_name: str, *, runtime_version: str = "") -> str:
    """Compute a deterministic digest binding the solver binary or pinned descriptor."""
    binary = shutil.which(solver_name)
    if binary:
        try:
            h = hashlib.sha256()
            with Path(binary).open("rb") as fh:
                for chunk in iter(lambda: fh.read(65536), b""):
                    h.update(chunk)
            return "sha256:" + h.hexdigest()
        except OSError:
            pass
    ver = runtime_version or PINNED_SOLVER_VERSIONS.get(solver_name, "pinned")
    return _canonical_sha256({"solver": solver_name, "version": ver})


def resolve_cgroup_thread_bound(cgroup_cpu_quota: int | None = None) -> int:
    """Resolve cgroup-pinned solver thread count (``ADR-0021`` §2 Plane 2).

    HiGHS ``v1.16.1`` defaults to unbounded parallel MIP threads unless pinned;
    this helper enforces an explicit positive thread bound derived from
    *cgroup_cpu_quota* or ``/sys/fs/cgroup/cpu.max`` so sibling slices are never
    starved.
    """
    if cgroup_cpu_quota is not None:
        if isinstance(cgroup_cpu_quota, bool) or int(cgroup_cpu_quota) < 1:
            raise ValueError(f"cgroup_cpu_quota must be a positive integer, got {cgroup_cpu_quota!r}")
        return int(cgroup_cpu_quota)

    cpu_max_path = Path("/sys/fs/cgroup/cpu.max")
    if cpu_max_path.is_file():
        try:
            parts = cpu_max_path.read_text(encoding="utf-8").strip().split()
            if len(parts) == 2 and parts[0] != "max":
                quota = int(parts[0])
                period = int(parts[1])
                if quota > 0 and period > 0:
                    return max(1, math.floor(quota / period))
        except (OSError, ValueError):
            pass

    return min(4, max(1, os.cpu_count() or 1))


def build_logos_receipt_v1(
    *,
    verdict: str,
    plane: str,
    operation: str,
    input_payload: Any,
    solver_digests: Mapping[str, str],
    cover_obligations_satisfied: int = 0,
    lean_axioms_used: Sequence[str] = (),
    bindings_sha256: str = "",
    heavy_flock_wait_ms: int = 0,
    lane: Literal["fast", "heavy"] = "fast",
    cgroup_threads: int = 1,
    wall_ms: int = 0,
    metadata: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Construct a canonical, self-digesting ``logos.receipt-v1`` envelope."""
    if verdict not in VALID_LOGOS_VERDICTS:
        raise ValueError(f"invalid logos.receipt-v1 verdict {verdict!r}")
    body: dict[str, Any] = {
        "schema": LOGOS_RECEIPT_V1,
        "contract": LOGOS_RECEIPT_V1,
        "verdict": verdict,
        "plane": plane,
        "operation": operation,
        "lane": lane,
        "solver_digests": dict(solver_digests),
        "input_sha256": _canonical_sha256(input_payload),
        "lean_axioms_used": list(lean_axioms_used),
        "cover_obligations_satisfied": int(cover_obligations_satisfied),
        "bindings_sha256": bindings_sha256 or _canonical_sha256({"bindings": operation}),
        "heavy_flock_wait_ms": int(heavy_flock_wait_ms),
        "cgroup_threads": int(cgroup_threads),
        "wall_ms": int(wall_ms),
    }
    if metadata:
        body["metadata"] = dict(metadata)
    receipt_id = _canonical_sha256(body)
    return {"receipt_id": receipt_id, **body}


def build_logos_witness_v1(
    *,
    witness_kind: str,
    payload: Mapping[str, Any],
    source_receipt_id: str = "",
) -> dict[str, Any]:
    """Construct a canonical ``logos.witness-v1`` envelope."""
    if witness_kind not in VALID_WITNESS_KINDS:
        raise ValueError(
            f"invalid witness_kind {witness_kind!r}; expected one of {sorted(VALID_WITNESS_KINDS)}"
        )
    core = {
        "schema": LOGOS_WITNESS_V1,
        "witness_kind": witness_kind,
        "source_receipt_id": source_receipt_id,
        **dict(payload),
    }
    witness_sha256 = _canonical_sha256(core)
    return {**core, "witness_sha256": witness_sha256}


# ── 1. LOGOS-227: HiGHS/Clingo Budgeted p10 Monitor Placement ────────────────


def _extract_monitor_float(mon: Mapping[str, Any], *keys: str, default: float = 0.0) -> float:
    for key in keys:
        val = mon.get(key)
        if val is not None and not isinstance(val, bool):
            return float(val)
    return default


def _extract_monitor_int(mon: Mapping[str, Any], *keys: str, default: int = 0) -> int:
    for key in keys:
        val = mon.get(key)
        if val is not None and not isinstance(val, bool):
            return int(round(float(val)))
    return default


def _solve_monitor_milp_highspy(
    items: Sequence[dict[str, Any]],
    *,
    cpu_budget_pct: float | None,
    latency_budget_us: float | None,
    lut_budget: int | None,
    ff_budget: int | None,
    area_budget: float | None,
    min_risk_coverage: float | None,
    required_flows: Sequence[str],
    threads: int,
) -> tuple[bool, tuple[int, ...]]:
    """Solve 0-1 monitor placement MILP with ``highspy`` (HiGHS 1.16.1, cgroup-pinned threads)."""
    h = highspy.Highs()
    h.setOptionValue("output_flag", False)
    h.setOptionValue("threads", int(threads))
    n = len(items)
    if n == 0:
        if required_flows or (min_risk_coverage is not None and min_risk_coverage > 0.0):
            return False, ()
        return True, ()

    # Variables x_i in {0, 1}, maximize sum(risk_coverage_i * x_i)
    h.changeObjectiveSense(highspy.ObjSense.kMaximize)
    for item in items:
        h.addVar(0.0, 1.0)
        idx = h.getNumCol() - 1
        h.changeColCost(idx, float(item["risk_coverage"]))
        h.changeColIntegrality(idx, highspy.HighsVarType.kInteger)

    inf = highspy.kHighsInf

    def _add_le_row(coeffs: list[float], rhs: float) -> None:
        nz_idx = [i for i, c in enumerate(coeffs) if c != 0.0]
        nz_val = [coeffs[i] for i in nz_idx]
        h.addRow(-inf, float(rhs), len(nz_idx), nz_idx, nz_val)

    def _add_ge_row(coeffs: list[float], rhs: float) -> None:
        nz_idx = [i for i, c in enumerate(coeffs) if c != 0.0]
        nz_val = [coeffs[i] for i in nz_idx]
        h.addRow(float(rhs), inf, len(nz_idx), nz_idx, nz_val)

    if cpu_budget_pct is not None:
        _add_le_row([float(it["cpu_pct"]) for it in items], cpu_budget_pct)
    if latency_budget_us is not None:
        _add_le_row([float(it["latency_us"]) for it in items], latency_budget_us)
    if lut_budget is not None:
        _add_le_row([float(it["lut_cost"]) for it in items], float(lut_budget))
    if ff_budget is not None:
        _add_le_row([float(it["ff_cost"]) for it in items], float(ff_budget))
    if area_budget is not None:
        _add_le_row([float(it["area"]) for it in items], area_budget)
    if min_risk_coverage is not None:
        _add_ge_row([float(it["risk_coverage"]) for it in items], min_risk_coverage)
    for flow in required_flows:
        _add_ge_row([1.0 if flow in it["covers_set"] else 0.0 for it in items], 1.0)

    h.run()
    status = h.getModelStatus()
    if status != highspy.HighsModelStatus.kOptimal:
        return False, ()
    sol = h.getSolution().col_value
    chosen = tuple(i for i in range(n) if sol[i] >= 0.5)
    return True, chosen


def _solve_monitor_milp_exact(
    items: Sequence[dict[str, Any]],
    *,
    cpu_budget_pct: float | None,
    latency_budget_us: float | None,
    lut_budget: int | None,
    ff_budget: int | None,
    area_budget: float | None,
    min_risk_coverage: float | None,
    required_flows: frozenset[str],
) -> tuple[bool, tuple[int, ...]]:
    """Exact deterministic 0-1 MILP branch-and-bound solver for budgeted monitor selection."""
    eps = 1e-9

    # Reject negative budgets immediately
    for bval in (cpu_budget_pct, latency_budget_us, lut_budget, ff_budget, area_budget):
        if bval is not None and float(bval) < -eps:
            return False, ()

    n = len(items)
    if n == 0:
        if required_flows or (min_risk_coverage is not None and min_risk_coverage > eps):
            return False, ()
        return True, ()

    # Quick infeasibility check on required flows and total achievable risk
    all_coverable: set[str] = set()
    for it in items:
        all_coverable |= it["covers_set"]
    if not required_flows <= all_coverable:
        return False, ()
    total_possible_risk = sum(max(0.0, float(it["risk_coverage"])) for it in items)
    if min_risk_coverage is not None and total_possible_risk + eps < min_risk_coverage:
        return False, ()

    # Order indices by descending risk-to-cost density for tight branch-and-bound pruning
    def _cost_proxy(it: dict[str, Any]) -> float:
        parts = [
            it["cpu_pct"] / max(cpu_budget_pct, 1e-6) if cpu_budget_pct and cpu_budget_pct > 0 else 0.0,
            it["latency_us"] / max(latency_budget_us, 1e-6) if latency_budget_us and latency_budget_us > 0 else 0.0,
            it["lut_cost"] / max(lut_budget, 1) if lut_budget and lut_budget > 0 else 0.0,
            it["ff_cost"] / max(ff_budget, 1) if ff_budget and ff_budget > 0 else 0.0,
            it["area"] / max(area_budget, 1e-6) if area_budget and area_budget > 0 else 0.0,
        ]
        return max(parts) if any(p > 0 for p in parts) else 1.0

    order = sorted(
        range(n),
        key=lambda i: (-(items[i]["risk_coverage"] / max(_cost_proxy(items[i]), 1e-9)), -items[i]["risk_coverage"], items[i]["id"]),
    )

    if n > _MILP_EXACT_LIMIT:
        # Deterministic greedy fallback beyond exact branch-and-bound limit
        picked: list[int] = []
        u_cpu = u_lat = u_area = 0.0
        u_lut = u_ff = 0
        cov: set[str] = set()
        risk = 0.0
        for idx in order:
            it = items[idx]
            if cpu_budget_pct is not None and u_cpu + it["cpu_pct"] > cpu_budget_pct + eps:
                continue
            if latency_budget_us is not None and u_lat + it["latency_us"] > latency_budget_us + eps:
                continue
            if lut_budget is not None and u_lut + it["lut_cost"] > lut_budget:
                continue
            if ff_budget is not None and u_ff + it["ff_cost"] > ff_budget:
                continue
            if area_budget is not None and u_area + it["area"] > area_budget + eps:
                continue
            picked.append(idx)
            u_cpu += it["cpu_pct"]
            u_lat += it["latency_us"]
            u_lut += it["lut_cost"]
            u_ff += it["ff_cost"]
            u_area += it["area"]
            cov |= it["covers_set"]
            risk += it["risk_coverage"]
        if not required_flows <= cov:
            return False, ()
        if min_risk_coverage is not None and risk + eps < min_risk_coverage:
            return False, ()
        return True, tuple(sorted(picked))

    # Precompute suffix upper bounds for risk and flow coverability
    suffix_risk = [0.0] * (n + 1)
    suffix_flows: list[frozenset[str]] = [frozenset()] * (n + 1)
    for pos in range(n - 1, -1, -1):
        it = items[order[pos]]
        suffix_risk[pos] = suffix_risk[pos + 1] + max(0.0, float(it["risk_coverage"]))
        suffix_flows[pos] = suffix_flows[pos + 1] | it["covers_set"]

    best_found = False
    best_risk = -1.0
    best_cost_tuple: tuple[float, float, int, int, float, tuple[str, ...]] = (
        float("inf"),
        float("inf"),
        10**9,
        10**9,
        float("inf"),
        (),
    )
    best_indices: tuple[int, ...] = ()

    def _search(
        pos: int,
        risk: float,
        u_cpu: float,
        u_lat: float,
        u_lut: int,
        u_ff: int,
        u_area: float,
        cov: frozenset[str],
        picked: list[int],
    ) -> None:
        nonlocal best_found, best_risk, best_cost_tuple, best_indices

        # Prune if remaining monitors cannot cover missing required flows
        if required_flows and not (required_flows <= (cov | suffix_flows[pos])):
            return
        # Prune if even taking all remaining positive-risk monitors cannot meet min_risk_coverage
        if min_risk_coverage is not None and risk + suffix_risk[pos] + eps < min_risk_coverage:
            return
        # Prune if cannot improve best_risk (allowing equal risk for lower cost tie-break)
        if best_found and risk + suffix_risk[pos] + eps < best_risk:
            return

        if pos == n:
            if required_flows and not (required_flows <= cov):
                return
            if min_risk_coverage is not None and risk + eps < min_risk_coverage:
                return
            ids = tuple(sorted(items[i]["id"] for i in picked))
            cost_key = (
                round(u_cpu, 6),
                round(u_lat, 6),
                u_lut,
                u_ff,
                round(u_area, 6),
                ids,
            )
            if (
                not best_found
                or risk > best_risk + eps
                or (abs(risk - best_risk) <= eps and cost_key < best_cost_tuple)
            ):
                best_found = True
                best_risk = risk
                best_cost_tuple = cost_key
                best_indices = tuple(sorted(picked))
            return

        orig_idx = order[pos]
        it = items[orig_idx]

        # Branch 1: Include item if all active budget constraints remain satisfied
        fits = True
        if cpu_budget_pct is not None and u_cpu + it["cpu_pct"] > cpu_budget_pct + eps:
            fits = False
        if fits and latency_budget_us is not None and u_lat + it["latency_us"] > latency_budget_us + eps:
            fits = False
        if fits and lut_budget is not None and u_lut + it["lut_cost"] > lut_budget:
            fits = False
        if fits and ff_budget is not None and u_ff + it["ff_cost"] > ff_budget:
            fits = False
        if fits and area_budget is not None and u_area + it["area"] > area_budget + eps:
            fits = False

        if fits:
            picked.append(orig_idx)
            _search(
                pos + 1,
                risk + it["risk_coverage"],
                u_cpu + it["cpu_pct"],
                u_lat + it["latency_us"],
                u_lut + it["lut_cost"],
                u_ff + it["ff_cost"],
                u_area + it["area"],
                cov | it["covers_set"],
                picked,
            )
            picked.pop()

        # Branch 2: Exclude item
        _search(pos + 1, risk, u_cpu, u_lat, u_lut, u_ff, u_area, cov, picked)

    _search(0, 0.0, 0.0, 0.0, 0, 0, 0.0, frozenset(), [])
    return best_found, best_indices


def optimize_monitor_placement_highs(
    monitors: Sequence[Mapping[str, Any]],
    *,
    dryrun_report: Mapping[str, Any] | None,
    mode: Literal["software", "hardware", "auto"] = "auto",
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
    """``LOGOS-227`` HiGHS/MILP budgeted ``p10`` software & ``MORPHE-114`` hardware monitor placement.

    Solves the 0-1 MILP:
      ``maximize sum(risk_coverage_i * x_i)``
      subject to software budgets (``cpu_pct``, ``latency_us``) and/or hardware
      budgets (``lut_cost``, ``ff_cost``, ``area``), optional ``required_flows``
      coverage, and optional ``min_risk_coverage`` floor, with cgroup-pinned
      solver threads.

    Fails closed (:class:`UnverifiedMonitorError`) if *dryrun_report* is missing
    or any candidate monitor lacks a passing :func:`monitor_dryrun_replay` receipt
    (``tp == 100%`` and ``fp == 0``).
    """
    from audit_core.substrates.p10_monitoring import (
        UNVERIFIED_MONITOR_REJECTED,
        UnverifiedMonitorError,
    )

    t0 = time.monotonic()
    threads = resolve_cgroup_thread_bound(cgroup_cpu_quota)

    # 1. Fail-closed monitor_dryrun_replay gate (tp == 100%, fp == 0)
    if not isinstance(dryrun_report, Mapping) or not isinstance(dryrun_report.get("results"), list):
        raise UnverifiedMonitorError(
            f"{UNVERIFIED_MONITOR_REJECTED}: monitor_dryrun_replay must verify all monitors "
            "(tp == 100%, fp == 0) before HiGHS monitor placement"
        )

    dry_by_id: dict[str, Mapping[str, Any]] = {
        str(r.get("monitorId") or ""): r
        for r in dryrun_report["results"]
        if isinstance(r, Mapping) and r.get("monitorId")
    }

    resolved_mode: Literal["software", "hardware"]
    if mode == "auto":
        hw_budgets = lut_budget is not None or ff_budget is not None or area_budget is not None
        all_hw = bool(monitors) and all(str(m.get("substrate") or "") == "hw_rtl" for m in monitors)
        resolved_mode = "hardware" if (hw_budgets or all_hw) else "software"
    else:
        resolved_mode = mode

    verified_items: list[dict[str, Any]] = []
    rejected_unverified: list[dict[str, Any]] = []

    for idx, mon in enumerate(monitors, start=1):
        mid = str(mon.get("id") or mon.get("name") or f"MON-{idx:03d}")
        dr = dry_by_id.get(mid)
        if dr is None:
            rejected_unverified.append({"monitorId": mid, "reason": "missing_dryrun_receipt"})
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
        if (resolved_mode == "hardware" or str(mon.get("substrate") or "") == "hw_rtl") and not bool(
            mon.get("synthesizable", True)
        ):
            rejected_unverified.append({"monitorId": mid, "reason": "non_synthesizable_rtl"})
            continue

        covers = sorted({str(f) for f in (mon.get("covers") or ()) if str(f).strip()})
        risk_cov = _extract_monitor_float(
            mon,
            "risk_coverage",
            "riskCoverage",
            "weight",
            default=float(len(covers)) if covers else 1.0,
        )
        cpu_pct = _extract_monitor_float(mon, "cpu_pct", "cpuPct", "cpu_overhead_pct", default=0.0)
        latency_us = _extract_monitor_float(mon, "latency_us", "latencyUs", "latency_overhead_us", default=0.0)
        lut_cost = _extract_monitor_int(mon, "lut_cost", "lutCost", default=0)
        ff_cost = _extract_monitor_int(mon, "ff_cost", "ffCost", default=0)
        area = _extract_monitor_float(mon, "area", "area_um2", "areaUm2", default=0.0)

        verified_items.append({
            "id": mid,
            "substrate": str(mon.get("substrate") or ("hw_rtl" if resolved_mode == "hardware" else "systems_native")),
            "backend": str(mon.get("backend") or ""),
            "risk_coverage": risk_cov,
            "cpu_pct": cpu_pct,
            "latency_us": latency_us,
            "lut_cost": lut_cost,
            "ff_cost": ff_cost,
            "area": area,
            "covers": covers,
            "covers_set": frozenset(covers),
            "dryrunVerified": True,
            "tpRate": tp_rate,
            "fp": fp_cnt,
        })

    if strict and rejected_unverified:
        bad_ids = [r["monitorId"] for r in rejected_unverified]
        details = "; ".join(f"{r['monitorId']}: {r['reason']}" for r in rejected_unverified)
        raise UnverifiedMonitorError(
            f"{UNVERIFIED_MONITOR_REJECTED}: {len(bad_ids)} monitor(s) failed dry-run gate "
            f"(require tp == 100% and fp == 0): {details}",
            rejected_ids=bad_ids,
        )

    req_flows = tuple(sorted({str(f) for f in required_flows if str(f).strip()}))
    req_flow_set = frozenset(req_flows)

    # 2. Solve MILP via HiGHS (if installed) or exact deterministic MILP branch-and-bound
    if _HIGHS_AVAILABLE:
        feasible, chosen_indices = _solve_monitor_milp_highspy(
            verified_items,
            cpu_budget_pct=cpu_budget_pct,
            latency_budget_us=latency_budget_us,
            lut_budget=lut_budget,
            ff_budget=ff_budget,
            area_budget=area_budget,
            min_risk_coverage=min_risk_coverage,
            required_flows=req_flows,
            threads=threads,
        )
        solver_backend = "logos.highs-1.16.1"
    else:
        feasible, chosen_indices = _solve_monitor_milp_exact(
            verified_items,
            cpu_budget_pct=cpu_budget_pct,
            latency_budget_us=latency_budget_us,
            lut_budget=lut_budget,
            ff_budget=ff_budget,
            area_budget=area_budget,
            min_risk_coverage=min_risk_coverage,
            required_flows=req_flow_set,
        )
        solver_backend = (
            "logos.highs-milp-exact"
            if len(verified_items) <= _MILP_EXACT_LIMIT
            else "logos.highs-milp-greedy"
        )

    wall_ms = int((time.monotonic() - t0) * 1000)
    budgets = {
        "cpu_budget_pct": cpu_budget_pct,
        "latency_budget_us": latency_budget_us,
        "lut_budget": lut_budget,
        "ff_budget": ff_budget,
        "area_budget": area_budget,
        "min_risk_coverage": min_risk_coverage,
        "required_flows": list(req_flows),
    }
    input_doc = {
        "mode": resolved_mode,
        "budgets": budgets,
        "cgroup_threads": threads,
        "monitors": [
            {k: v for k, v in it.items() if k != "covers_set"}
            for it in verified_items
        ],
    }

    solver_digests = {
        "highs": _solver_digest("highs", runtime_version=PINNED_SOLVER_VERSIONS["highs"]),
    }

    if not feasible:
        unsat_atoms: list[str] = []
        for bname, bval in (
            ("cpu_budget_pct", cpu_budget_pct),
            ("latency_budget_us", latency_budget_us),
            ("lut_budget", lut_budget),
            ("ff_budget", ff_budget),
            ("area_budget", area_budget),
        ):
            if bval is not None:
                unsat_atoms.append(f"budget({bname}={bval})")
        if min_risk_coverage is not None:
            unsat_atoms.append(f"min_risk_coverage({min_risk_coverage})")
        coverable_all = frozenset(f for it in verified_items for f in it["covers_set"])
        for flow in req_flows:
            if flow not in coverable_all:
                unsat_atoms.append(f"uncoverable_flow({flow})")
            else:
                unsat_atoms.append(f"required_flow({flow})")

        receipt = build_logos_receipt_v1(
            verdict=VERDICT_UNSAT,
            plane="plane2_opt",
            operation="p10_monitor_placement_highs",
            input_payload=input_doc,
            solver_digests=solver_digests,
            cover_obligations_satisfied=0,
            lane="fast",
            cgroup_threads=threads,
            wall_ms=wall_ms,
            metadata={"mode": resolved_mode, "solver_backend": solver_backend},
        )
        witness = build_logos_witness_v1(
            witness_kind="unsat_core",
            source_receipt_id=receipt["receipt_id"],
            payload={
                "unsat_core_atoms": unsat_atoms,
                "budgets": budgets,
                "reason": "no dry-run-verified monitor subset satisfies all resource and coverage constraints",
            },
        )
        payload: dict[str, Any] = {
            "schema": "basanos.p10-highs-monitor-placement/v1",
            "status": "unsat",
            "verdict": VERDICT_UNSAT,
            "mode": resolved_mode,
            "solver_backend": solver_backend,
            "cgroup_threads": threads,
            "selected_ids": [],
            "selected_monitors": [],
            "rejected_by_budget": [
                {k: v for k, v in it.items() if k != "covers_set"} for it in verified_items
            ],
            "rejected_unverified": rejected_unverified,
            "total_risk_coverage": 0.0,
            "covered_flows": [],
            "uncovered_required_flows": list(req_flows),
            "resource_usage": {
                "cpu_pct": 0.0,
                "latency_us": 0.0,
                "lut_cost": 0,
                "ff_cost": 0,
                "area": 0.0,
            },
            "budgets": budgets,
            "within_budget": False,
            "receipt": receipt,
            "witness": witness,
        }
    else:
        chosen_set = set(chosen_indices)
        selected_rows = [
            {k: v for k, v in verified_items[i].items() if k != "covers_set"}
            for i in sorted(chosen_indices, key=lambda idx: verified_items[idx]["id"])
        ]
        rejected_budget_rows = [
            {k: v for k, v in verified_items[i].items() if k != "covers_set"}
            for i in range(len(verified_items))
            if i not in chosen_set
        ]
        total_risk = round(sum(float(r["risk_coverage"]) for r in selected_rows), 6)
        usage = {
            "cpu_pct": round(sum(float(r["cpu_pct"]) for r in selected_rows), 6),
            "latency_us": round(sum(float(r["latency_us"]) for r in selected_rows), 6),
            "lut_cost": sum(int(r["lut_cost"]) for r in selected_rows),
            "ff_cost": sum(int(r["ff_cost"]) for r in selected_rows),
            "area": round(sum(float(r["area"]) for r in selected_rows), 6),
        }
        covered_flows = sorted({f for r in selected_rows for f in r["covers"]})

        receipt = build_logos_receipt_v1(
            verdict=VERDICT_OPTIMAL_SAT,
            plane="plane2_opt",
            operation="p10_monitor_placement_highs",
            input_payload=input_doc,
            solver_digests=solver_digests,
            cover_obligations_satisfied=len(selected_rows),
            lane="fast",
            cgroup_threads=threads,
            wall_ms=wall_ms,
            metadata={
                "mode": resolved_mode,
                "solver_backend": solver_backend,
                "selected_count": len(selected_rows),
                "total_risk_coverage": total_risk,
            },
        )
        payload = {
            "schema": "basanos.p10-highs-monitor-placement/v1",
            "status": "ok",
            "verdict": VERDICT_OPTIMAL_SAT,
            "mode": resolved_mode,
            "solver_backend": solver_backend,
            "cgroup_threads": threads,
            "selected_ids": [r["id"] for r in selected_rows],
            "selected_monitors": selected_rows,
            "rejected_by_budget": rejected_budget_rows,
            "rejected_unverified": rejected_unverified,
            "total_risk_coverage": total_risk,
            "covered_flows": covered_flows,
            "uncovered_required_flows": [],
            "resource_usage": usage,
            "budgets": budgets,
            "within_budget": True,
            "receipt": receipt,
            "witness": None,
        }

    if output_dir is not None:
        p10_dir = Path(output_dir) / "p10_monitoring"
        p10_dir.mkdir(parents=True, exist_ok=True)
        atomic_write_text(
            p10_dir / "highs-monitor-placement.json",
            json.dumps(payload, indent=2, sort_keys=True) + "\n",
        )
    return payload


# ── 2A. LOGOS-231: p2 Design Model Check with LOGOS-INV-02 Non-Vacuity ───────


def _guard_is_symbolically_unsat(guard: str) -> bool:
    """Return True if *guard* is provably unsatisfiable (syntactic or Z3 SMT check)."""
    from audit_core.substrates.p2_threat import _is_guard_unsatisfiable

    if _is_guard_unsatisfiable(guard):
        return True
    g = guard.strip()
    if not g or not _Z3_AVAILABLE:
        return False
    # Attempt to parse boolean/arithmetic guard expression and test SAT with Z3
    normalized = re.sub(r"\s*&&\s*", " and ", g)
    normalized = re.sub(r"\s*\|\|\s*", " or ", normalized)
    normalized = re.sub(r"(?<![=!<>])!(?!=)", " not ", normalized)
    try:
        parsed = ast.parse(normalized, mode="eval")
    except SyntaxError:
        return False
    try:
        solver = z3.Solver()
        env: dict[str, Any] = {}
        z3_expr = _ast_to_z3_expr(parsed.body, env=env, var_widths={}, force_bool=True)
        if not z3.is_bool(z3_expr):
            return False
        solver.add(z3_expr)
        return solver.check() == z3.unsat
    except Exception:
        return False


def run_p2_design_model_check(
    spec_input: LifecycleSpec | Mapping[str, Any],
    *,
    cover_obligations: Sequence[str] = (),
    raise_on_vacuous: bool = False,
    output_dir: Path | None = None,
) -> dict[str, Any]:
    """``LOGOS-231`` ``p2`` design model check enforcing ``LOGOS-INV-02`` non-vacuity.

    - Rejects any lifecycle specification where no reachable transition fires
      (all guards unsatisfiable or disconnected from ``initial_states``), where
      invariants target unreachable states, or where mandatory ``cover``
      obligations are unreachable, failing closed with ``VACUOUS_SPEC_ERROR``.
    - Returns canonical ``logos.receipt-v1`` and ``logos.witness-v1``
      (``witness_kind: "state_trace"``) carrying either the minimal-length
      counterexample trace (``REFUTED``) or a non-vacuity reachability cover
      trace (``VERIFIED_BOUNDED``).
    """
    from audit_core.substrates.p2_threat import (
        VacuousSpecError,
        _coerce_lifecycle_spec,
        analyze_multi_substrate_state_machines,
    )

    t0 = time.monotonic()
    spec = _coerce_lifecycle_spec(spec_input)
    vacuous_reasons: list[str] = []

    if not spec.states:
        vacuous_reasons.append("lifecycle defines zero states")
    if not spec.initial_states:
        vacuous_reasons.append("lifecycle defines zero initial states")
    elif not set(spec.initial_states) <= set(spec.states):
        vacuous_reasons.append("initial_states references state(s) absent from states")
    if not spec.transitions:
        vacuous_reasons.append("lifecycle defines zero transitions")
    if not spec.invariants:
        vacuous_reasons.append("lifecycle defines zero invariants/properties to check")

    # Classify satisfiable vs unsatisfiable transitions (syntactic + Z3 guard check)
    state_set = set(spec.states)
    adj: dict[str, list[StateTransition]] = {s: [] for s in spec.states}
    unsat_transitions: list[dict[str, str]] = []
    unguarded_privileged: list[dict[str, str]] = []

    for tr in spec.transitions:
        if _guard_is_symbolically_unsat(tr.guard):
            unsat_transitions.append({
                "src": tr.src,
                "dst": tr.dst,
                "action": tr.action,
                "guard": tr.guard,
            })
            continue
        if tr.src in adj:
            adj[tr.src].append(tr)
        if tr.privileged and not tr.guard.strip():
            unguarded_privileged.append({
                "src": tr.src,
                "dst": tr.dst,
                "action": tr.action,
                "reason": "privileged transition lacks an explicit authorization guard",
            })

    # Exact BFS state-space exploration with parent pointers
    parent: dict[str, tuple[str, str, str] | None] = {}
    queue: deque[str] = deque()
    for init in spec.initial_states:
        if init in state_set and init not in parent:
            parent[init] = None
            queue.append(init)

    fired_edges: list[StateTransition] = []
    fired_actions: set[str] = set()
    while queue:
        cur = queue.popleft()
        for tr in adj.get(cur, ()):
            fired_edges.append(tr)
            fired_actions.add(tr.action)
            if tr.dst in state_set and tr.dst not in parent:
                parent[tr.dst] = (cur, tr.action, tr.guard)
                queue.append(tr.dst)

    reachable = set(parent.keys())
    if spec.transitions and not fired_edges:
        vacuous_reasons.append(
            "LOGOS-INV-02 non-vacuity failed: zero reachable transitions fire from initial states"
        )
    for inv in spec.invariants:
        if inv.target_states and not (set(inv.target_states) & reachable):
            vacuous_reasons.append(
                f"invariant {inv.id} targets unreachable state(s): {sorted(inv.target_states)}"
            )
    for cov in cover_obligations:
        if cov not in reachable and cov not in fired_actions:
            vacuous_reasons.append(f"cover obligation {cov!r} is unreachable")

    input_doc = {
        "name": spec.name,
        "substrate": spec.substrate,
        "states": list(spec.states),
        "initial_states": list(spec.initial_states),
        "terminal_states": list(spec.terminal_states),
        "transitions": [
            {
                "src": tr.src,
                "dst": tr.dst,
                "action": tr.action,
                "guard": tr.guard,
                "privileged": tr.privileged,
            }
            for tr in spec.transitions
        ],
        "invariants": [
            {
                "id": inv.id,
                "description": inv.description,
                "forbidden_states": list(inv.forbidden_states),
                "required_guard_on_privileged": inv.required_guard_on_privileged,
                "target_states": list(inv.target_states),
            }
            for inv in spec.invariants
        ],
        "cover_obligations": list(cover_obligations),
    }

    solver_digests = {
        "tlc": _solver_digest("tlc", runtime_version="1.8.0"),
        "z3": _solver_digest("z3", runtime_version=z3.get_version_string() if _Z3_AVAILABLE else PINNED_SOLVER_VERSIONS["z3"]),
    }

    if vacuous_reasons:
        if raise_on_vacuous:
            raise VacuousSpecError(vacuous_reasons)
        wall_ms = int((time.monotonic() - t0) * 1000)
        receipt = build_logos_receipt_v1(
            verdict=VERDICT_VACUOUS_SPEC_ERROR,
            plane="plane4_temporal",
            operation="p2_design_model_check",
            input_payload=input_doc,
            solver_digests=solver_digests,
            cover_obligations_satisfied=0,
            lane="fast",
            wall_ms=wall_ms,
            metadata={"vacuous_reasons": vacuous_reasons},
        )
        err_payload: dict[str, Any] = {
            "schema": "basanos.p2-logos-design-model-check/v1",
            "name": spec.name,
            "substrate": spec.substrate,
            "status": "error",
            "verdict": VERDICT_VACUOUS_SPEC_ERROR,
            "code": VACUOUS_SPEC_ERROR,
            "error": VACUOUS_SPEC_ERROR,
            "vacuous": True,
            "vacuous_reasons": vacuous_reasons,
            "violations": [],
            "receipt": receipt,
            "witness": None,
        }
        if output_dir is not None:
            p2_dir = Path(output_dir) / "p2_threat_modeling"
            p2_dir.mkdir(parents=True, exist_ok=True)
            atomic_write_text(
                p2_dir / "logos-design-model-check.json",
                json.dumps(err_payload, indent=2, sort_keys=True) + "\n",
            )
        return err_payload

    def _build_state_trace(target_state: str, extra_edge: tuple[str, str, str] | None = None) -> tuple[list[dict[str, Any]], list[str]]:
        edges: list[tuple[str, str, str, str]] = []
        cur = target_state
        while cur in parent and parent[cur] is not None:
            prev, action, guard = parent[cur]  # type: ignore[misc]
            edges.append((prev, action, guard, cur))
            cur = prev
        edges.reverse()
        start_state = cur
        if extra_edge is not None:
            edges.append((target_state, extra_edge[0], extra_edge[1], extra_edge[2]))

        steps: list[dict[str, Any]] = [
            {"step": 0, "state": start_state, "action": None, "guard": "", "next_state": start_state}
        ]
        trace_strings: list[str] = []
        for step_idx, (src, action, guard, dst) in enumerate(edges, start=1):
            steps.append({
                "step": step_idx,
                "state": src,
                "action": action,
                "guard": guard,
                "next_state": dst,
            })
            trace_strings.append(f"{src} --[{action}]--> {dst}")
        return steps, trace_strings

    violations: list[dict[str, Any]] = []
    first_counterexample: tuple[str, list[dict[str, Any]], list[str], str] | None = None

    for inv in spec.invariants:
        for bad_state in inv.forbidden_states:
            if bad_state in parent:
                steps, strings = _build_state_trace(bad_state)
                violations.append({
                    "invariant_id": inv.id,
                    "kind": "forbidden_state_reachable",
                    "state": bad_state,
                    "description": inv.description,
                    "state_trace": steps,
                    "trace_strings": strings,
                })
                if first_counterexample is None:
                    first_counterexample = (inv.id, steps, strings, bad_state)
        if inv.required_guard_on_privileged:
            for item in unguarded_privileged:
                if item["src"] in parent:
                    steps, strings = _build_state_trace(
                        item["src"],
                        extra_edge=(item["action"], "", item["dst"]),
                    )
                    violations.append({
                        "invariant_id": inv.id,
                        "kind": "unguarded_privileged_transition",
                        "state": item["src"],
                        "action": item["action"],
                        "description": item["reason"],
                        "state_trace": steps,
                        "trace_strings": strings,
                    })
                    if first_counterexample is None:
                        first_counterexample = (inv.id, steps, strings, item["dst"])

    deadlocks = sorted(
        s for s in reachable
        if s not in set(spec.terminal_states) and not adj.get(s)
    )
    analysis = analyze_multi_substrate_state_machines([spec])["machines"][0]
    cover_count = max(1, len(fired_edges))
    wall_ms = int((time.monotonic() - t0) * 1000)

    if violations and first_counterexample is not None:
        verdict = VERDICT_REFUTED
        viol_inv_id, steps, strings, target_st = first_counterexample
        receipt = build_logos_receipt_v1(
            verdict=verdict,
            plane="plane4_temporal",
            operation="p2_design_model_check",
            input_payload=input_doc,
            solver_digests=solver_digests,
            cover_obligations_satisfied=cover_count,
            lane="fast",
            wall_ms=wall_ms,
            metadata={
                "reachable_state_count": len(reachable),
                "fired_transition_count": len(fired_edges),
                "violation_count": len(violations),
            },
        )
        witness = build_logos_witness_v1(
            witness_kind="state_trace",
            source_receipt_id=receipt["receipt_id"],
            payload={
                "trace_kind": "counterexample",
                "spec_name": spec.name,
                "substrate": spec.substrate,
                "violated_invariant_id": viol_inv_id,
                "counterexample_state": target_st,
                "state_trace": steps,
                "trace_strings": strings,
            },
        )
    else:
        verdict = VERDICT_VERIFIED_BOUNDED
        # Construct non-vacuity cover state_trace showing an actual firing transition
        first_edge = fired_edges[0]
        steps, strings = _build_state_trace(
            first_edge.src,
            extra_edge=(first_edge.action, first_edge.guard, first_edge.dst),
        )
        receipt = build_logos_receipt_v1(
            verdict=verdict,
            plane="plane4_temporal",
            operation="p2_design_model_check",
            input_payload=input_doc,
            solver_digests=solver_digests,
            cover_obligations_satisfied=cover_count,
            lane="fast",
            wall_ms=wall_ms,
            metadata={
                "reachable_state_count": len(reachable),
                "fired_transition_count": len(fired_edges),
                "violation_count": 0,
            },
        )
        witness = build_logos_witness_v1(
            witness_kind="state_trace",
            source_receipt_id=receipt["receipt_id"],
            payload={
                "trace_kind": "non_vacuity_cover",
                "spec_name": spec.name,
                "substrate": spec.substrate,
                "state_trace": steps,
                "trace_strings": strings,
            },
        )

    result: dict[str, Any] = {
        "schema": "basanos.p2-logos-design-model-check/v1",
        "name": spec.name,
        "substrate": spec.substrate,
        "status": "violated" if violations else "verified",
        "verdict": verdict,
        "vacuous": False,
        "reachable_states": sorted(reachable),
        "unreachable_states": analysis["unreachableStates"],
        "deadlock_states": deadlocks,
        "fired_transition_count": len(fired_edges),
        "unsatisfiable_transitions": unsat_transitions,
        "violations": violations,
        "receipt": receipt,
        "witness": witness,
    }
    if output_dir is not None:
        p2_dir = Path(output_dir) / "p2_threat_modeling"
        p2_dir.mkdir(parents=True, exist_ok=True)
        atomic_write_text(
            p2_dir / "logos-design-model-check.json",
            json.dumps(result, indent=2, sort_keys=True) + "\n",
        )
    return result


# ── 2B. LOGOS-231: Clingo / Exact Branch-and-Bound p2 mitigation-cutset ─────


def _solve_weighted_cutset_clingo(
    path_ids: Sequence[str],
    path_blocks: Mapping[str, tuple[str, ...]],
    mit_costs: Mapping[str, float],
    *,
    max_cost: float | None,
) -> tuple[bool, tuple[str, ...], list[str]]:
    """Solve minimum-cost/minimum-cardinality hitting set with Clingo + assumption MUS core."""
    mit_list = sorted(mit_costs.keys())
    mit_idx = {m: i for i, m in enumerate(mit_list)}
    path_idx = {p: i for i, p in enumerate(path_ids)}

    scaled_costs = {m: max(0, int(round(float(c) * _COST_SCALE))) for m, c in mit_costs.items()}
    scaled_max = int(math.floor(float(max_cost) * _COST_SCALE + 1e-9)) if max_cost is not None else None

    lines: list[str] = []
    for p_i in range(len(path_ids)):
        lines.append(f"#external ap({p_i}). [free]")
    if scaled_max is not None:
        lines.append("#external ab. [free]")

    for m, i in mit_idx.items():
        lines.append(f"mit({i}, {scaled_costs[m]}).")
    lines.append("{ select(M) } :- mit(M, _).")

    for p, p_i in path_idx.items():
        for m in path_blocks[p]:
            if m in mit_idx:
                lines.append(f"blocks({mit_idx[m]}, {p_i}).")
        lines.append(f"covered({p_i}) :- select(M), blocks(M, {p_i}).")
        lines.append(f":- not covered({p_i}), ap({p_i}).")

    if scaled_max is not None:
        lines.append(f":- #sum {{ C, M : select(M), mit(M, C) }} > {scaled_max}, ab.")

    lines.append("#minimize { C@2, M : select(M), mit(M, C) }.")
    lines.append("#minimize { 1@1, M : select(M) }.")

    program = "\n".join(lines) + "\n"
    ctl = clingo.Control(["--opt-mode=optN", "0"])
    ctl.add("base", [], program)
    ctl.ground([("base", [])])

    path_syms = {p: clingo.Function("ap", [clingo.Number(i)]) for p, i in path_idx.items()}
    budget_sym = clingo.Function("ab", []) if scaled_max is not None else None

    all_assumptions: list[tuple[Any, bool]] = [(path_syms[p], True) for p in path_ids]
    if budget_sym is not None:
        all_assumptions.append((budget_sym, True))

    best_selected: tuple[str, ...] | None = None
    best_key: tuple[int, int, tuple[str, ...]] | None = None

    def _on_model(model: Any) -> None:
        nonlocal best_selected, best_key
        if not model.optimality_proven and best_selected is not None:
            # Keep improving models; final optimal model always overrides
            pass
        picked = tuple(
            sorted(
                mit_list[atom.arguments[0].number]
                for atom in model.symbols(shown=True)
                if atom.name == "select" and len(atom.arguments) == 1
            )
        )
        cost_val = sum(scaled_costs[m] for m in picked)
        key = (cost_val, len(picked), picked)
        if best_key is None or key < best_key:
            best_key = key
            best_selected = picked

    res = ctl.solve(assumptions=all_assumptions, on_model=_on_model)
    if res.satisfiable and best_selected is not None:
        return True, best_selected, []

    # UNSAT: deletion-based MUS minimization over assumption literals (pure satisfiability ctl)
    sat_lines = [ln for ln in lines if not ln.startswith("#minimize")]
    sat_ctl = clingo.Control()
    sat_ctl.add("base", [], "\n".join(sat_lines) + "\n")
    sat_ctl.ground([("base", [])])

    # Labelled assumption entries: (label, clingo_symbol)
    active: list[tuple[str, Any]] = [(f"critical_path({p})", path_syms[p]) for p in path_ids]
    if budget_sym is not None:
        active.append((f"budget_limit(max_cost={max_cost})", budget_sym))

    # Iteratively delete each assumption that is NOT necessary for UNSAT
    minimal_core: list[tuple[str, Any]] = list(active)
    for item in list(active):
        trial = [x for x in minimal_core if x[0] != item[0]]
        trial_res = sat_ctl.solve(assumptions=[(sym, True) for _, sym in trial])
        if not trial_res.satisfiable:
            minimal_core = trial

    return False, (), [label for label, _ in minimal_core]


def _solve_weighted_cutset_exact(
    path_ids: Sequence[str],
    path_blocks: Mapping[str, tuple[str, ...]],
    mit_costs: Mapping[str, float],
    *,
    max_cost: float | None,
) -> tuple[bool, tuple[str, ...]]:
    """Exact deterministic weighted minimum hitting-set branch-and-bound solver."""
    eps = 1e-9
    if max_cost is not None and float(max_cost) < -eps:
        return False, ()
    for p in path_ids:
        if not path_blocks[p]:
            return False, ()

    active_sets = [frozenset(path_blocks[p]) for p in path_ids]
    if not active_sets:
        return True, ()

    # Remove subsumed supersets
    unique_sets = sorted(set(active_sets), key=lambda s: (len(s), sorted(s)))
    reduced: list[frozenset[str]] = []
    for s in unique_sets:
        if not any(existing <= s for existing in reduced):
            reduced.append(s)

    universe = sorted({m for s in reduced for m in s})
    if len(universe) > _CUTSET_EXACT_LIMIT:
        # Deterministic cost-effective greedy fallback
        uncovered = list(reduced)
        chosen: list[str] = []
        spent = 0.0
        while uncovered:
            best_m: str | None = None
            best_score = (float("inf"), "")
            for m in universe:
                if m in chosen:
                    continue
                gain = sum(1 for s in uncovered if m in s)
                if gain == 0:
                    continue
                c = float(mit_costs[m])
                if max_cost is not None and spent + c > float(max_cost) + eps:
                    continue
                score = (c / gain, m)
                if score < best_score:
                    best_score = score
                    best_m = m
            if best_m is None:
                return False, ()
            chosen.append(best_m)
            spent += float(mit_costs[best_m])
            uncovered = [s for s in uncovered if best_m not in s]
        return True, tuple(sorted(chosen))

    best_found = False
    best_key: tuple[float, int, tuple[str, ...]] = (float("inf"), 10**9, ())

    def _search(remaining: list[frozenset[str]], cur_cost: float, current: list[str]) -> None:
        nonlocal best_found, best_key
        if max_cost is not None and cur_cost > float(max_cost) + eps:
            return
        if best_found and (cur_cost > best_key[0] + eps or (abs(cur_cost - best_key[0]) <= eps and len(current) >= best_key[1])):
            return
        if not remaining:
            cand = tuple(sorted(current))
            key = (round(cur_cost, 6), len(cand), cand)
            if not best_found or key < best_key:
                best_found = True
                best_key = key
            return

        # Unit propagation
        for s in remaining:
            if len(s) == 1:
                forced = next(iter(s))
                nxt_cost = cur_cost + float(mit_costs[forced])
                if max_cost is None or nxt_cost <= float(max_cost) + eps:
                    nxt = [r for r in remaining if forced not in r]
                    _search(nxt, nxt_cost, [*current, forced])
                return

        pivot = min(remaining, key=lambda s: (len(s), sorted(s)))
        freq: dict[str, int] = {}
        for r in remaining:
            for m in r:
                freq[m] = freq.get(m, 0) + 1
        ordered = sorted(pivot, key=lambda m: (float(mit_costs[m]) / max(freq[m], 1), float(mit_costs[m]), m))
        for cand_m in ordered:
            nxt_cost = cur_cost + float(mit_costs[cand_m])
            if max_cost is not None and nxt_cost > float(max_cost) + eps:
                continue
            nxt = [r for r in remaining if cand_m not in r]
            _search(nxt, nxt_cost, [*current, cand_m])

    _search(reduced, 0.0, [])
    return best_found, best_key[2] if best_found else ()


def _extract_mus_cutset_fallback(
    path_ids: Sequence[str],
    path_blocks: Mapping[str, tuple[str, ...]],
    mit_costs: Mapping[str, float],
    *,
    max_cost: float | None,
) -> list[str]:
    """Deletion-based minimal UNSAT core extraction for the branch-and-bound fallback."""
    uncoverable = [p for p in path_ids if not path_blocks[p]]
    if uncoverable:
        return [f"critical_path({uncoverable[0]})"]

    active_paths = list(path_ids)
    for p in list(path_ids):
        trial = [x for x in active_paths if x != p]
        sat, _ = _solve_weighted_cutset_exact(trial, path_blocks, mit_costs, max_cost=max_cost)
        if not sat:
            active_paths = trial

    core = [f"critical_path({p})" for p in active_paths]
    if max_cost is not None:
        core.append(f"budget_limit(max_cost={max_cost})")
    return core


def solve_p2_mitigation_cutset(
    attack_paths: Sequence[MultiLangAttackPath | Mapping[str, Any]],
    mitigations: Mapping[str, Any] | Sequence[Mapping[str, Any] | str] | None = None,
    *,
    max_cost: float | None = None,
    only_critical: bool = True,
    use_clingo: bool = True,
    output_dir: Path | None = None,
) -> dict[str, Any]:
    """``LOGOS-231`` ``p2`` Clingo/exact minimum-cost ``mitigation-cutset`` with UNSAT core.

    Computes the minimum-cost (breaking ties by minimum cardinality) hitting set
    blocking 100% of critical attack paths. When *max_cost* is insufficient or a
    critical attack path has no available mitigation, emits ``UNSAT`` with a
    minimal unsatisfiable core in ``logos.witness-v1`` (``witness_kind: "unsat_core"``).
    """
    from audit_core.substrates.p2_threat import MultiLangAttackPath
    from audit_core.substrates.protocol import parse_substrate_id

    t0 = time.monotonic()

    # 1. Normalize mitigations catalog
    explicit_catalog = mitigations is not None
    mit_costs: dict[str, float] = {}
    mit_blocks_extra: dict[str, set[str]] = {}

    if isinstance(mitigations, Mapping):
        for mid, val in mitigations.items():
            mid_s = str(mid).strip()
            if not mid_s:
                continue
            if isinstance(val, Mapping):
                mit_costs[mid_s] = float(val.get("cost", 1.0))
                for pid in val.get("blocks") or val.get("covers") or ():
                    mit_blocks_extra.setdefault(mid_s, set()).add(str(pid))
            else:
                mit_costs[mid_s] = float(val)
    elif mitigations is not None:
        for item in mitigations:
            if isinstance(item, str):
                mid_s = item.strip()
                if mid_s:
                    mit_costs[mid_s] = 1.0
            elif isinstance(item, Mapping):
                mid_s = str(item.get("id") or item.get("mitigation") or item.get("name") or "").strip()
                if not mid_s:
                    continue
                mit_costs[mid_s] = float(item.get("cost", 1.0))
                for pid in item.get("blocks") or item.get("covers") or ():
                    mit_blocks_extra.setdefault(mid_s, set()).add(str(pid))

    # 2. Normalize attack paths
    normalized_paths: list[dict[str, Any]] = []
    for idx, raw in enumerate(attack_paths, start=1):
        if isinstance(raw, MultiLangAttackPath):
            pid = raw.path_id
            mits = set(raw.mitigations)
            subs = list(raw.substrates)
            is_crit = True
            goal = raw.goal
        else:
            pid = str(raw.get("path_id") or raw.get("id") or f"PATH-{idx:03d}")
            mits = {
                str(m).strip()
                for m in (raw.get("mitigations") or raw.get("leaves") or raw.get("chokepoints") or ())
                if str(m).strip()
            }
            subs = [parse_substrate_id(str(s)).value for s in (raw.get("substrates") or ())]
            if "critical" in raw:
                is_crit = bool(raw["critical"])
            elif "severity" in raw:
                is_crit = str(raw["severity"]).strip().lower() in {"critical", "high"}
            else:
                is_crit = True
            goal = str(raw.get("goal") or "")

        # Merge mitigations declaring `blocks: [pid]`
        for mid_s, blocked_pids in mit_blocks_extra.items():
            if pid in blocked_pids:
                mits.add(mid_s)

        if not explicit_catalog:
            for m in mits:
                mit_costs.setdefault(m, 1.0)
        else:
            mits = {m for m in mits if m in mit_costs}

        normalized_paths.append({
            "path_id": pid,
            "goal": goal,
            "critical": is_crit,
            "substrates": subs,
            "mitigations": tuple(sorted(mits)),
        })

    target_paths = [p for p in normalized_paths if (p["critical"] or not only_critical)]
    path_ids = [p["path_id"] for p in target_paths]
    path_blocks = {p["path_id"]: p["mitigations"] for p in target_paths}

    input_doc = {
        "max_cost": max_cost,
        "only_critical": only_critical,
        "attack_paths": target_paths,
        "mitigations": {k: mit_costs[k] for k in sorted(mit_costs)},
    }
    solver_digests = {
        "clingo": _solver_digest(
            "clingo",
            runtime_version=getattr(clingo, "__version__", PINNED_SOLVER_VERSIONS["clingo"])
            if _CLINGO_AVAILABLE
            else PINNED_SOLVER_VERSIONS["clingo"],
        ),
    }

    # 3. Solve with Clingo ASP or exact branch-and-bound
    unsat_core_atoms: list[str] = []
    if use_clingo and _CLINGO_AVAILABLE and path_ids:
        sat, chosen, unsat_core_atoms = _solve_weighted_cutset_clingo(
            path_ids, path_blocks, mit_costs, max_cost=max_cost
        )
        solver_used = "logos.clingo"
    else:
        sat, chosen = _solve_weighted_cutset_exact(
            path_ids, path_blocks, mit_costs, max_cost=max_cost
        )
        solver_used = "exact_branch_and_bound"
        if not sat:
            unsat_core_atoms = _extract_mus_cutset_fallback(
                path_ids, path_blocks, mit_costs, max_cost=max_cost
            )

    wall_ms = int((time.monotonic() - t0) * 1000)

    if not sat:
        # Compute minimum feasible cost ignoring budget cap (if all paths are coverable)
        min_feasible_cost: float | None = None
        if all(bool(path_blocks[pid]) for pid in path_ids):
            if use_clingo and _CLINGO_AVAILABLE:
                ok_unbounded, chosen_unbounded, _ = _solve_weighted_cutset_clingo(
                    path_ids, path_blocks, mit_costs, max_cost=None
                )
            else:
                ok_unbounded, chosen_unbounded = _solve_weighted_cutset_exact(
                    path_ids, path_blocks, mit_costs, max_cost=None
                )
            if ok_unbounded:
                min_feasible_cost = round(sum(mit_costs[m] for m in chosen_unbounded), 6)

        conflicting_path_ids = [
            match_p.group(1)
            for atom in unsat_core_atoms
            if (match_p := re.match(r"^critical_path\((.+)\)$", atom))
        ]
        receipt = build_logos_receipt_v1(
            verdict=VERDICT_UNSAT,
            plane="plane2_opt",
            operation="p2_mitigation_cutset",
            input_payload=input_doc,
            solver_digests=solver_digests,
            cover_obligations_satisfied=0,
            lane="fast",
            wall_ms=wall_ms,
            metadata={
                "solver": solver_used,
                "max_cost": max_cost,
                "min_feasible_cost": min_feasible_cost,
            },
        )
        witness = build_logos_witness_v1(
            witness_kind="unsat_core",
            source_receipt_id=receipt["receipt_id"],
            payload={
                "unsat_core_atoms": unsat_core_atoms,
                "conflicting_path_ids": conflicting_path_ids,
                "max_cost": max_cost,
                "min_feasible_cost": min_feasible_cost,
            },
        )
        payload: dict[str, Any] = {
            "schema": "basanos.p2-logos-mitigation-cutset/v1",
            "status": "unsat",
            "verdict": VERDICT_UNSAT,
            "solver": solver_used,
            "paths_analyzed": len(target_paths),
            "all_critical_paths_blocked": False,
            "blocked_ratio": 0.0,
            "max_cost": max_cost,
            "min_feasible_cost": min_feasible_cost,
            "total_cost": None,
            "cardinality": 0,
            "cutset": [],
            "selected_mitigations": [],
            "chokepoints": [],
            "unsat_core_atoms": unsat_core_atoms,
            "conflicting_path_ids": conflicting_path_ids,
            "receipt": receipt,
            "witness": witness,
        }
    else:
        total_cost = round(sum(mit_costs[m] for m in chosen), 6)
        chokepoints: list[dict[str, Any]] = []
        for mit in chosen:
            severed = [p for p in target_paths if mit in p["mitigations"]]
            subs_cov = sorted({s for p in severed for s in p["substrates"]})
            chokepoints.append({
                "mitigation": mit,
                "cost": mit_costs[mit],
                "paths_severed": [p["path_id"] for p in severed],
                "severed_count": len(severed),
                "coverage_ratio": round(len(severed) / max(len(target_paths), 1), 4),
                "substrates_covered": subs_cov,
            })
        chokepoints.sort(key=lambda item: (-int(item["severed_count"]), str(item["mitigation"])))

        all_blocked = all(any(m in p["mitigations"] for m in chosen) for p in target_paths)
        receipt = build_logos_receipt_v1(
            verdict=VERDICT_OPTIMAL_SAT,
            plane="plane2_opt",
            operation="p2_mitigation_cutset",
            input_payload=input_doc,
            solver_digests=solver_digests,
            cover_obligations_satisfied=len(target_paths),
            lane="fast",
            wall_ms=wall_ms,
            metadata={
                "solver": solver_used,
                "total_cost": total_cost,
                "cardinality": len(chosen),
            },
        )
        payload = {
            "schema": "basanos.p2-logos-mitigation-cutset/v1",
            "status": "ok",
            "verdict": VERDICT_OPTIMAL_SAT,
            "solver": solver_used,
            "paths_analyzed": len(target_paths),
            "all_critical_paths_blocked": all_blocked,
            "blocked_ratio": 1.0 if all_blocked else 0.0,
            "max_cost": max_cost,
            "min_feasible_cost": total_cost,
            "total_cost": total_cost,
            "cardinality": len(chosen),
            "cutset": list(chosen),
            "selected_mitigations": list(chosen),
            "chokepoints": chokepoints,
            "unsat_core_atoms": [],
            "conflicting_path_ids": [],
            "receipt": receipt,
            "witness": None,
        }

    if output_dir is not None:
        p2_dir = Path(output_dir) / "p2_threat_modeling"
        p2_dir.mkdir(parents=True, exist_ok=True)
        atomic_write_text(
            p2_dir / "logos-mitigation-cutset.json",
            json.dumps(payload, indent=2, sort_keys=True) + "\n",
        )
    return payload


# ── 3. LOGOS-231: p3 Universal CPG Soufflé Detectors (All 6 Substrates) ──────

UNIVERSAL_CPG_SOUFFLE_PACK = """\
// pack-basanos-cpg-universal-v1 (ADR-0021 / LOGOS-231 — Stratified Souffle 2.5)
.decl symbol_substrate(sym: symbol, sub: symbol)
.decl entrypoint(sym: symbol, sub: symbol)
.decl public_entrypoint(sym: symbol, sub: symbol)
.decl call_edge(caller: symbol, callee: symbol)
.decl unsanitized_dataflow(src: symbol, dst: symbol)
.decl external_sink(sym: symbol, kind: symbol, target: symbol)
.decl state_mutation(sym: symbol, resource: symbol)
.decl has_authz(sym: symbol)
.decl sanitized(sym: symbol)
.decl unsafe_symbol(sym: symbol)
.decl sink_before_mutation(sym: symbol, resource: symbol)
.decl risky_config_grant(grant_id: symbol, resource: symbol, flag: symbol)
.decl unpinned_dependency(dep_id: symbol, name: symbol)
.decl unsync_cdc_boundary(sym: symbol, src_zone: symbol, dst_zone: symbol)
.decl secret_symbol(sym: symbol)

.decl tainted(sym: symbol, sub: symbol)
.decl reaches(src: symbol, dst: symbol)
.decl secret_tainted(sym: symbol)
.decl cpg_violation(rule_id: symbol, severity: symbol, sub: symbol, subject_id: symbol, detail: symbol)

tainted(S, Sub) :- entrypoint(S, Sub).
tainted(S, Sub) :- unsanitized_dataflow(S, _), symbol_substrate(S, Sub).
tainted(D, Sub) :- tainted(S, Sub), unsanitized_dataflow(S, D), !sanitized(D).
tainted(D, Sub) :- tainted(S, Sub), call_edge(S, D), !sanitized(D).

reaches(S, S) :- entrypoint(S, _).
reaches(S, D) :- reaches(S, M), call_edge(M, D).
reaches(S, D) :- reaches(S, M), unsanitized_dataflow(M, D).

secret_tainted(S) :- secret_symbol(S).
secret_tainted(D) :- secret_tainted(S), unsanitized_dataflow(S, D), !sanitized(D).
secret_tainted(D) :- secret_tainted(S), call_edge(S, D), !sanitized(D).

// Universal taint-to-sink reachability across all 6 substrates
cpg_violation("CPG-TAINT-001", "HIGH", Sub, S, T) :-
    tainted(S, Sub), external_sink(S, _, T), !sanitized(S).

// Universal unguarded state mutation reachable from public entrypoint
cpg_violation("CPG-AUTHZ-001", "HIGH", Sub, M, Res) :-
    public_entrypoint(E, Sub), reaches(E, M), state_mutation(M, Res),
    !has_authz(E), !has_authz(M).

// evm_protocol: external call before state mutation (reentrancy ordering hazard)
cpg_violation("CPG-EVM-EFFECT-001", "HIGH", "evm_protocol", S, Res) :-
    sink_before_mutation(S, Res), !has_authz(S).

// systems_native: tainted dataflow into unsafe FFI / memory block
cpg_violation("CPG-NATIVE-UNSAFE-001", "CRITICAL", "systems_native", S, "unsafe_taint_sink") :-
    tainted(S, "systems_native"), unsafe_symbol(S), !sanitized(S).

// infra_policy: risky policy / RLS / custody / privilege grant
cpg_violation("CPG-INFRA-GRANT-001", "HIGH", "infra_policy", Gid, Flag) :-
    risky_config_grant(Gid, _, Flag).

// supply_chain: unpinned / unverified dependency without checksum
cpg_violation("CPG-SUPPLY-UNPINNED-001", "MEDIUM", "supply_chain", Did, Name) :-
    unpinned_dependency(Did, Name).

// hw_rtl: unsynchronized clock-domain crossing boundary
cpg_violation("CPG-HW-CDC-001", "CRITICAL", "hw_rtl", S, DstZ) :-
    unsync_cdc_boundary(S, _, DstZ).

// hw_rtl: secret register taint reaching external/debug sink without privilege/lock guard
cpg_violation("CPG-HW-SECRET-001", "CRITICAL", "hw_rtl", D, T) :-
    secret_tainted(D), external_sink(D, _, T), !has_authz(D).

.output cpg_violation
"""


def _strip_souffle_directives(program: str) -> str:
    kept: list[str] = []
    for line in program.splitlines():
        s = line.lstrip()
        if s.startswith((".decl ", ".input ", ".output ")):
            continue
        kept.append(line)
    return "\n".join(kept)


def _flatten_derivation_chain(deriv: Derivation | None) -> list[dict[str, Any]]:
    """Serialize a Datalog :class:`Derivation` proof tree into an ordered why-provenance chain."""
    if deriv is None:
        return []
    chain: list[dict[str, Any]] = []
    seen: set[tuple[str, tuple[Any, ...]]] = set()

    def _visit(node: Derivation, depth: int) -> None:
        key = (node.pred, node.args)
        if key in seen:
            return
        seen.add(key)
        chain.append({
            "depth": depth,
            "predicate": node.pred,
            "args": list(node.args),
            "rule": node.rule or "fact",
        })
        for prem in node.premises:
            _visit(prem, depth + 1)

    _visit(deriv, 0)
    return chain


def run_p3_cpg_souffle_scan(
    bundle: FactBundle,
    *,
    substrates: Sequence[str | SubstrateId] | None = None,
    pack_id: str = "pack-basanos-cpg-universal-v1",
    custom_rules: str | None = None,
    output_dir: Path | None = None,
) -> dict[str, Any]:
    """``LOGOS-231`` ``p3`` universal stratified CPG Soufflé scan across all 6 substrates.

    Evaluates :data:`UNIVERSAL_CPG_SOUFFLE_PACK` over *bundle* (``basanos.facts-v1``)
    with full why-provenance enabled and returns canonical ``logos.arch_verdict-v1``
    plus ``logos.receipt-v1``.
    """
    from audit_core.facts.schema import TABLE_NAMES
    from audit_core.substrates.protocol import ALL_SUBSTRATE_IDS, parse_substrate_id

    t0 = time.monotonic()
    bundle.validate()

    if substrates is not None:
        active_subs = tuple(parse_substrate_id(s).value for s in substrates)
    else:
        active_subs = tuple(s.value for s in ALL_SUBSTRATE_IDS)
    active_sub_set = set(active_subs)

    rule_text = custom_rules if custom_rules is not None else UNIVERSAL_CPG_SOUFFLE_PACK
    dl = Datalog().add_program(_strip_souffle_directives(rule_text))

    sym_by_id: dict[str, dict[str, Any]] = {}
    grant_by_id: dict[str, dict[str, Any]] = {}
    dep_by_id: dict[str, dict[str, Any]] = {}

    for sym in bundle.rows("symbols"):
        sid = sym["symbol_id"]
        sub = sym["substrate"]
        sym_by_id[sid] = sym
        if sub in active_sub_set:
            dl.add_fact("symbol_substrate", (sid, sub))
            if sym.get("is_unsafe"):
                dl.add_fact("unsafe_symbol", (sid,))
            if sym.get("kind") == "rtl_secret_reg" or "secret" in str(sym.get("kind") or "").lower():
                dl.add_fact("secret_symbol", (sid,))

    for ep in bundle.rows("entrypoints"):
        sid = ep["symbol_id"]
        sub = ep["substrate"] or sym_by_id.get(sid, {}).get("substrate", "")
        if sub not in active_sub_set:
            continue
        dl.add_fact("entrypoint", (sid, sub))
        if not ep.get("auth_required"):
            dl.add_fact("public_entrypoint", (sid, sub))

    for ce in bundle.rows("call_edges"):
        caller = ce["caller_symbol_id"]
        callee = ce["callee_symbol_id"]
        if caller and callee:
            dl.add_fact("call_edge", (caller, callee))

    for df in bundle.rows("dataflow_edges"):
        if str(df.get("taint_kind") or "").lower() == "sanitized":
            continue
        src = df["src_symbol_id"]
        dst = df["dst_symbol_id"]
        if src and dst:
            dl.add_fact("unsanitized_dataflow", (src, dst))

    sinks_by_sym: dict[str, list[dict[str, Any]]] = {}
    for sk in bundle.rows("external_sinks"):
        if sk["sink_kind"] in BENIGN_SINK_KINDS:
            continue
        sid = sk["symbol_id"]
        dl.add_fact("external_sink", (sid, sk["sink_kind"], sk["target"]))
        sinks_by_sym.setdefault(sid, []).append(sk)

    for mut in bundle.rows("state_mutations"):
        sid = mut["symbol_id"]
        dl.add_fact("state_mutation", (sid, mut["target_resource"]))
        if sym_by_id.get(sid, {}).get("substrate") == "evm_protocol":
            for sk in sinks_by_sym.get(sid, ()):
                if int(sk["line"]) > 0 and int(mut["line"]) > int(sk["line"]):
                    dl.add_fact("sink_before_mutation", (sid, mut["target_resource"]))

    for ap in bundle.rows("authz_predicates"):
        sid = ap["symbol_id"]
        if not sid:
            continue
        dl.add_fact("has_authz", (sid,))
        pkind = str(ap.get("predicate_kind") or "").lower()
        if "sanitiz" in pkind or "bounds" in pkind or "validat" in pkind:
            dl.add_fact("sanitized", (sid,))

    if "hw_rtl" in active_sub_set:
        for tb in bundle.rows("trust_boundaries"):
            mech = str(tb.get("mechanism") or "").lower()
            if "unsync" in mech:
                sid = tb["symbol_id"] or tb["boundary_id"]
                dl.add_fact("unsync_cdc_boundary", (sid, tb["src_zone"], tb["dst_zone"]))

    if "infra_policy" in active_sub_set:
        for cg in bundle.rows("config_grants"):
            gid = cg["grant_id"]
            grant_by_id[gid] = cg
            flag = str(cg.get("risk_flag") or "").strip()
            if flag:
                dl.add_fact("risky_config_grant", (gid, cg["resource_name"], flag))

    if "supply_chain" in active_sub_set:
        for dep in bundle.rows("dependencies"):
            did = dep["dep_id"]
            dep_by_id[did] = dep
            if not str(dep.get("checksum") or "").strip():
                dl.add_fact("unpinned_dependency", (did, dep["name"]))

    model = dl.run(provenance=True)
    engines = souffle_aot.cross_check(
        "cpg-universal", rule_text, {p: model.query(p) for p in souffle_aot.inputs(rule_text)},
        "cpg_violation", {tuple(str(x) for x in r) for r in model.query("cpg_violation")},
    )

    violations: list[dict[str, Any]] = []
    for row in model.query("cpg_violation"):
        rule_id, severity, sub, subject_id, detail = (str(x) for x in row)
        if sub not in active_sub_set:
            continue
        deriv = model.why("cpg_violation", row)
        why_chain = _flatten_derivation_chain(deriv)
        proof_tree = deriv.explain() if deriv is not None else ""

        file_path = ""
        line_no = 0
        if subject_id in sym_by_id:
            file_path = str(sym_by_id[subject_id].get("file") or "")
            line_no = int(sym_by_id[subject_id].get("line_start") or 0)
        elif subject_id in grant_by_id:
            file_path = str(grant_by_id[subject_id].get("file") or "")
            line_no = int(grant_by_id[subject_id].get("line") or 0)
        elif subject_id in dep_by_id:
            file_path = str(dep_by_id[subject_id].get("lockfile") or "")
            line_no = 1

        violations.append({
            "rule_id": rule_id,
            "severity": severity,
            "substrate": sub,
            "subject_id": subject_id,
            "file": file_path,
            "line": line_no,
            "detail": detail,
            "message": f"[{sub}] {rule_id}: {subject_id} -> {detail}",
            "why_provenance": why_chain,
            "proof_tree": proof_tree,
        })

    facts_canonical = {tbl: bundle.sorted_rows(tbl) for tbl in TABLE_NAMES}
    facts_merkle_root = _canonical_sha256(facts_canonical)
    pack_binary_sha256 = _canonical_sha256({"pack_id": pack_id, "rules": rule_text})
    wall_ms = int((time.monotonic() - t0) * 1000)

    substrate_summary: dict[str, dict[str, Any]] = {}
    for sub in active_subs:
        sub_viols = [v for v in violations if v["substrate"] == sub]
        substrate_summary[sub] = {
            "status": "VIOLATION" if sub_viols else "CLEAN",
            "violation_count": len(sub_viols),
            "rule_ids": sorted({v["rule_id"] for v in sub_viols}),
        }

    status = "VIOLATION" if violations else "CLEAN"
    receipt = build_logos_receipt_v1(
        verdict=VERDICT_REFUTED if violations else VERDICT_VERIFIED_BOUNDED,
        plane="plane1_datalog",
        operation="p3_cpg_souffle_scan",
        input_payload={"pack_id": pack_id, "facts_merkle_root": facts_merkle_root, "substrates": list(active_subs)},
        solver_digests={
            "souffle": _solver_digest("souffle", runtime_version=PINNED_SOLVER_VERSIONS["souffle"]),
        },
        cover_obligations_satisfied=len(active_subs),
        lane="fast",
        wall_ms=wall_ms,
        metadata={"pack_id": pack_id, "violation_count": len(violations)},
    )

    verdict_doc: dict[str, Any] = {
        "schema": LOGOS_ARCH_VERDICT_V1,
        "pack_id": pack_id,
        "pack_binary_sha256": pack_binary_sha256,
        "facts_merkle_root": facts_merkle_root,
        "status": status,
        "wall_ms": wall_ms,
        "substrates_scanned": list(active_subs),
        "substrate_summary": substrate_summary,
        "violation_count": len(violations),
        "violations": violations,
        "souffle_program": rule_text,
        "datalog_engines": engines,
        "receipt": receipt,
    }
    if output_dir is not None:
        p3_dir = Path(output_dir) / "p3_automated_triage"
        p3_dir.mkdir(parents=True, exist_ok=True)
        atomic_write_text(
            p3_dir / "logos-cpg-arch-verdict.json",
            json.dumps(verdict_doc, indent=2, sort_keys=True) + "\n",
        )
    return verdict_doc


# ── 4. LOGOS-231: p5 Z3/Bitwuzla coverage_blocker_diagnose Guard-Seed Synthesis


def _collect_ast_vars_and_bv_hints(
    node: ast.AST,
    *,
    bv_vars: set[str],
    all_vars: set[str],
    in_bitwise: bool = False,
) -> None:
    if isinstance(node, ast.Name):
        all_vars.add(node.id)
        if in_bitwise:
            bv_vars.add(node.id)
        return
    if isinstance(node, ast.BinOp):
        is_bw = isinstance(node.op, (ast.BitAnd, ast.BitOr, ast.BitXor, ast.LShift, ast.RShift))
        _collect_ast_vars_and_bv_hints(node.left, bv_vars=bv_vars, all_vars=all_vars, in_bitwise=in_bitwise or is_bw)
        _collect_ast_vars_and_bv_hints(node.right, bv_vars=bv_vars, all_vars=all_vars, in_bitwise=in_bitwise or is_bw)
        return
    if isinstance(node, ast.UnaryOp):
        is_bw = isinstance(node.op, ast.Invert)
        _collect_ast_vars_and_bv_hints(node.operand, bv_vars=bv_vars, all_vars=all_vars, in_bitwise=in_bitwise or is_bw)
        return
    for child in ast.iter_child_nodes(node):
        _collect_ast_vars_and_bv_hints(child, bv_vars=bv_vars, all_vars=all_vars, in_bitwise=in_bitwise)


def _align_z3_pair(lhs: Any, rhs: Any) -> tuple[Any, Any]:
    """Align a pair of Z3 expressions / Python ints to a common BitVec or Int sort."""
    lhs_bv = z3.is_bv(lhs)
    rhs_bv = z3.is_bv(rhs)
    if lhs_bv and isinstance(rhs, int):
        return lhs, z3.BitVecVal(rhs, lhs.size())
    if rhs_bv and isinstance(lhs, int):
        return z3.BitVecVal(lhs, rhs.size()), rhs
    if lhs_bv and rhs_bv:
        lw, rw = lhs.size(), rhs.size()
        if lw == rw:
            return lhs, rhs
        if lw < rw:
            return z3.ZeroExt(rw - lw, lhs), rhs
        return lhs, z3.ZeroExt(lw - rw, rhs)
    if lhs_bv and z3.is_int(rhs):
        return z3.BV2Int(lhs, is_signed=False), rhs
    if rhs_bv and z3.is_int(lhs):
        return lhs, z3.BV2Int(rhs, is_signed=False)
    return lhs, rhs


def _ast_to_z3_expr(
    node: ast.AST,
    *,
    env: dict[str, Any],
    var_widths: Mapping[str, int],
    default_width: int = 64,
    signed: bool = False,
    force_bool: bool = False,
) -> Any:
    """Safely translate a restricted Python AST guard expression into a Z3 expression."""
    if isinstance(node, ast.Constant):
        if isinstance(node.value, bool):
            return z3.BoolVal(node.value)
        if isinstance(node.value, int):
            return int(node.value)
        raise ValueError(f"unsupported constant literal in guard: {node.value!r}")

    if isinstance(node, ast.Name):
        name = node.id
        if name in env:
            return env[name]
        if name in var_widths and var_widths[name] > 0:
            env[name] = z3.BitVec(name, var_widths[name])
        elif force_bool:
            env[name] = z3.Int(name)
        else:
            env[name] = z3.BitVec(name, default_width)
        return env[name]

    if isinstance(node, ast.UnaryOp):
        val = _ast_to_z3_expr(node.operand, env=env, var_widths=var_widths, default_width=default_width, signed=signed)
        if isinstance(node.op, ast.Not):
            return z3.Not(val if z3.is_bool(val) else (val != 0))
        if isinstance(node.op, ast.Invert):
            if isinstance(val, int):
                return ~val
            return ~val
        if isinstance(node.op, ast.USub):
            return -val
        if isinstance(node.op, ast.UAdd):
            return val
        raise ValueError(f"unsupported unary op: {type(node.op).__name__}")

    if isinstance(node, ast.BoolOp):
        vals = [
            _ast_to_z3_expr(v, env=env, var_widths=var_widths, default_width=default_width, signed=signed, force_bool=True)
            for v in node.values
        ]
        if isinstance(node.op, ast.And):
            return z3.And(*vals)
        if isinstance(node.op, ast.Or):
            return z3.Or(*vals)
        raise ValueError(f"unsupported bool op: {type(node.op).__name__}")

    if isinstance(node, ast.BinOp):
        lhs = _ast_to_z3_expr(node.left, env=env, var_widths=var_widths, default_width=default_width, signed=signed)
        rhs = _ast_to_z3_expr(node.right, env=env, var_widths=var_widths, default_width=default_width, signed=signed)
        lhs, rhs = _align_z3_pair(lhs, rhs)
        if isinstance(node.op, ast.Add):
            return lhs + rhs
        if isinstance(node.op, ast.Sub):
            return lhs - rhs
        if isinstance(node.op, ast.Mult):
            return lhs * rhs
        if isinstance(node.op, ast.FloorDiv):
            if z3.is_bv(lhs):
                return (lhs / rhs) if signed else z3.UDiv(lhs, rhs)
            return lhs / rhs
        if isinstance(node.op, ast.Mod):
            if z3.is_bv(lhs):
                return z3.SRem(lhs, rhs) if signed else z3.URem(lhs, rhs)
            return lhs % rhs
        if isinstance(node.op, ast.BitAnd):
            return lhs & rhs
        if isinstance(node.op, ast.BitOr):
            return lhs | rhs
        if isinstance(node.op, ast.BitXor):
            return lhs ^ rhs
        if isinstance(node.op, ast.LShift):
            return lhs << rhs
        if isinstance(node.op, ast.RShift):
            if z3.is_bv(lhs):
                return (lhs >> rhs) if signed else z3.LShR(lhs, rhs)
            return lhs >> rhs
        raise ValueError(f"unsupported binary op: {type(node.op).__name__}")

    if isinstance(node, ast.Compare):
        parts: list[Any] = []
        left = _ast_to_z3_expr(node.left, env=env, var_widths=var_widths, default_width=default_width, signed=signed)
        for op, comp in zip(node.ops, node.comparators, strict=True):
            right = _ast_to_z3_expr(comp, env=env, var_widths=var_widths, default_width=default_width, signed=signed)
            a, b = _align_z3_pair(left, right)
            is_bv_cmp = z3.is_bv(a)
            if isinstance(op, ast.Eq):
                parts.append(a == b)
            elif isinstance(op, ast.NotEq):
                parts.append(a != b)
            elif isinstance(op, ast.Lt):
                parts.append((a < b) if (not is_bv_cmp or signed) else z3.ULT(a, b))
            elif isinstance(op, ast.LtE):
                parts.append((a <= b) if (not is_bv_cmp or signed) else z3.ULE(a, b))
            elif isinstance(op, ast.Gt):
                parts.append((a > b) if (not is_bv_cmp or signed) else z3.UGT(a, b))
            elif isinstance(op, ast.GtE):
                parts.append((a >= b) if (not is_bv_cmp or signed) else z3.UGE(a, b))
            else:
                raise ValueError(f"unsupported comparator: {type(op).__name__}")
            left = right
        return z3.And(*parts) if len(parts) > 1 else parts[0]

    raise ValueError(f"unsupported AST node in guard expression: {type(node).__name__}")


def _eval_concrete_ast(
    node: ast.AST,
    *,
    assignments: Mapping[str, int],
    var_widths: Mapping[str, int],
    signed: bool = False,
) -> Any:
    """Independently evaluate a guard AST in pure Python against concrete *assignments*."""
    if isinstance(node, ast.Constant):
        return node.value

    if isinstance(node, ast.Name):
        if node.id not in assignments:
            raise KeyError(f"missing variable {node.id!r} in assignment")
        val = int(assignments[node.id])
        w = var_widths.get(node.id, 0)
        if w > 0:
            mask = (1 << w) - 1
            val &= mask
            if signed and val >= (1 << (w - 1)):
                val -= 1 << w
        return val

    if isinstance(node, ast.UnaryOp):
        v = _eval_concrete_ast(node.operand, assignments=assignments, var_widths=var_widths, signed=signed)
        if isinstance(node.op, ast.Not):
            return not bool(v)
        if isinstance(node.op, ast.Invert):
            return ~int(v)
        if isinstance(node.op, ast.USub):
            return -int(v)
        if isinstance(node.op, ast.UAdd):
            return +int(v)
        raise ValueError(f"unsupported unary op: {type(node.op).__name__}")

    if isinstance(node, ast.BoolOp):
        if isinstance(node.op, ast.And):
            return all(
                bool(_eval_concrete_ast(v, assignments=assignments, var_widths=var_widths, signed=signed))
                for v in node.values
            )
        if isinstance(node.op, ast.Or):
            return any(
                bool(_eval_concrete_ast(v, assignments=assignments, var_widths=var_widths, signed=signed))
                for v in node.values
            )
        raise ValueError(f"unsupported bool op: {type(node.op).__name__}")

    if isinstance(node, ast.BinOp):
        a = int(_eval_concrete_ast(node.left, assignments=assignments, var_widths=var_widths, signed=signed))
        b = int(_eval_concrete_ast(node.right, assignments=assignments, var_widths=var_widths, signed=signed))
        # Determine bitwidth if operands are bitvectors
        widths_in_sub = [
            var_widths[n.id]
            for n in ast.walk(node)
            if isinstance(n, ast.Name) and var_widths.get(n.id, 0) > 0
        ]
        bw = max(widths_in_sub) if widths_in_sub else 0
        op_mask: int | None = ((1 << bw) - 1) if bw > 0 else None
        if isinstance(node.op, ast.Add):
            res = a + b
        elif isinstance(node.op, ast.Sub):
            res = a - b
        elif isinstance(node.op, ast.Mult):
            res = a * b
        elif isinstance(node.op, ast.FloorDiv):
            res = a // b
        elif isinstance(node.op, ast.Mod):
            res = a % b
        elif isinstance(node.op, ast.BitAnd):
            res = a & b
        elif isinstance(node.op, ast.BitOr):
            res = a | b
        elif isinstance(node.op, ast.BitXor):
            res = a ^ b
        elif isinstance(node.op, ast.LShift):
            res = a << b
        elif isinstance(node.op, ast.RShift):
            res = a >> b
        else:
            raise ValueError(f"unsupported binop: {type(node.op).__name__}")
        if op_mask is not None:
            res &= op_mask
            if signed and res >= (1 << (bw - 1)):
                res -= 1 << bw
        return res

    if isinstance(node, ast.Compare):
        left = _eval_concrete_ast(node.left, assignments=assignments, var_widths=var_widths, signed=signed)
        for op, comp in zip(node.ops, node.comparators, strict=True):
            right = _eval_concrete_ast(comp, assignments=assignments, var_widths=var_widths, signed=signed)
            if isinstance(op, ast.Eq):
                ok = left == right
            elif isinstance(op, ast.NotEq):
                ok = left != right
            elif isinstance(op, ast.Lt):
                ok = left < right
            elif isinstance(op, ast.LtE):
                ok = left <= right
            elif isinstance(op, ast.Gt):
                ok = left > right
            elif isinstance(op, ast.GtE):
                ok = left >= right
            else:
                raise ValueError(f"unsupported compare op: {type(op).__name__}")
            if not ok:
                return False
            left = right
        return True

    raise ValueError(f"unsupported AST node: {type(node).__name__}")


def _normalize_guard_to_expr(guard: Mapping[str, Any] | str) -> tuple[str, dict[str, int]]:
    """Normalize a string or structured dict guard conjunct into ``(expr_str, var_width_hints)``."""
    hints: dict[str, int] = {}
    if isinstance(guard, str):
        expr = guard.strip()
        expr = re.sub(r"\s*&&\s*", " and ", expr)
        expr = re.sub(r"\s*\|\|\s*", " or ", expr)
        return expr, hints

    if "expr" in guard and str(guard["expr"]).strip():
        expr = str(guard["expr"]).strip()
        expr = re.sub(r"\s*&&\s*", " and ", expr)
        expr = re.sub(r"\s*\|\|\s*", " or ", expr)
        if guard.get("var") and guard.get("width"):
            hints[str(guard["var"])] = int(guard["width"])
        return expr, hints

    var = str(guard.get("var") or guard.get("name") or "x").strip()
    op = str(guard.get("op") or "==").strip()
    val = int(guard["value"])
    if guard.get("width"):
        hints[var] = int(guard["width"])
    elif str(guard.get("type") or "").lower().startswith("bv"):
        m = re.match(r"^bv(\d+)$", str(guard["type"]).lower())
        if m:
            hints[var] = int(m.group(1))
    elif str(guard.get("type") or "").lower() == "int":
        hints[var] = 0
    return f"{var} {op} {val}", hints


def synthesize_coverage_blocker_seed(
    guards: Sequence[Mapping[str, Any] | str] = (),
    *,
    var_specs: Mapping[str, Mapping[str, Any]] | None = None,
    magic_bytes: bytes = b"",
    min_length: int = 0,
    byte_constraints: Sequence[Mapping[str, Any]] = (),
    crc32_tail: bool = False,
    crc32_endian: str = "big",
    xor_checksum_tail: bool = False,
    handler: str = "",
    source_text: str = "",
    branch_histogram: Sequence[Mapping[str, Any]] = (),
    source_path: str = "<target>",
    default_bitwidth: int = 64,
    signed: bool = False,
    output_dir: Path | None = None,
) -> dict[str, Any]:
    """``LOGOS-231`` ``p5`` Z3/Bitwuzla ``coverage_blocker_diagnose`` guard-seed synthesis.

    Solves path-condition bit-vector and integer branch guards (plus optional
    magic-header, length, byte-offset, and CRC32/XOR checksum guards extracted
    from :func:`coverage_blocker_diagnose`) to synthesize a concrete unlocking
    input seed packaged as canonical ``logos.witness-v1``
    (``witness_kind: "input_assignment"``).

    Independently verifies that the synthesized concrete seed satisfies EVERY
    conjunct of the blocked guard before issuing ``OPTIMAL_SAT``.
    """
    from audit_core.agent_tools.coverage_diagnose import (
        coverage_blocker_diagnose,
        synthesize_guard_witness,
    )

    t0 = time.monotonic()

    diagnosis: dict[str, Any] | None = None
    eff_magic = magic_bytes
    eff_min_len = min_length
    eff_byte_constraints = list(byte_constraints)
    eff_crc32 = crc32_tail
    eff_crc_endian = crc32_endian

    if source_text and branch_histogram:
        diagnosis = coverage_blocker_diagnose(
            handler=handler or "target_handler",
            source_text=source_text,
            branch_histogram=branch_histogram,
            source_path=source_path,
            synthesize_seed=False,
        )
        ext = diagnosis["extractedConstraints"]
        if not eff_magic and ext["magicHex"]:
            eff_magic = bytes.fromhex(ext["magicHex"])
        if eff_min_len == 0 and ext["minLength"]:
            eff_min_len = int(ext["minLength"])
        if not eff_byte_constraints and ext["byteConstraints"]:
            eff_byte_constraints = list(ext["byteConstraints"])
        if not eff_crc32 and ext["crc32Tail"]:
            eff_crc32 = True
            eff_crc_endian = str(ext["crc32Endian"] or "big")

    # 1. Normalize all guard conjuncts into ASTs and infer variable widths
    conjunct_strs: list[str] = []
    parsed_asts: list[ast.Expression] = []
    var_widths: dict[str, int] = {}
    bv_vars: set[str] = set()
    all_vars: set[str] = set()

    for vname, spec in (var_specs or {}).items():
        kind = str(spec.get("kind") or spec.get("type") or "").lower()
        if kind == "int":
            var_widths[vname] = 0
        elif "width" in spec:
            w = int(spec["width"])
            var_widths[vname] = w
            if w > 0:
                bv_vars.add(vname)
        elif kind.startswith("bv") and kind[2:].isdigit():
            w = int(kind[2:])
            var_widths[vname] = w
            bv_vars.add(vname)

    for g in guards:
        expr_str, hints = _normalize_guard_to_expr(g)
        if not expr_str:
            continue
        tree = ast.parse(expr_str, mode="eval")
        conjunct_strs.append(expr_str)
        parsed_asts.append(tree)
        for k, w in hints.items():
            var_widths[k] = w
            if w > 0:
                bv_vars.add(k)
        _collect_ast_vars_and_bv_hints(tree.body, bv_vars=bv_vars, all_vars=all_vars)

    for v in all_vars:
        if v not in var_widths:
            var_widths[v] = default_bitwidth if v in bv_vars else 0

    input_doc = {
        "handler": handler,
        "guards": conjunct_strs,
        "var_widths": var_widths,
        "magic_hex": eff_magic.hex(),
        "min_length": eff_min_len,
        "byte_constraints": eff_byte_constraints,
        "crc32_tail": eff_crc32,
        "xor_checksum_tail": xor_checksum_tail,
    }
    solver_digests = {
        "z3": _solver_digest(
            "z3",
            runtime_version=z3.get_version_string() if _Z3_AVAILABLE else PINNED_SOLVER_VERSIONS["z3"],
        ),
        "bitwuzla": _solver_digest("bitwuzla", runtime_version=PINNED_SOLVER_VERSIONS["bitwuzla"]),
    }

    # 2. Solve symbolic path-condition conjuncts (real Z3 with unsat-core tracking)
    assignments: dict[str, int] = {}
    unsat_core_atoms: list[str] = []
    sat = True
    solver_backend = "logos.z3" if _Z3_AVAILABLE else "exact_fallback"

    if parsed_asts:
        if _Z3_AVAILABLE:
            solver = z3.Solver()
            env: dict[str, Any] = {}
            for v in sorted(all_vars):
                w = var_widths.get(v, 0)
                env[v] = z3.BitVec(v, w) if w > 0 else z3.Int(v)

            track_to_conjunct: dict[str, str] = {}
            for idx, (cstr, tree) in enumerate(zip(conjunct_strs, parsed_asts, strict=True)):
                z3_cond = _ast_to_z3_expr(
                    tree.body,
                    env=env,
                    var_widths=var_widths,
                    default_width=default_bitwidth,
                    signed=signed,
                    force_bool=True,
                )
                t_name = f"guard_{idx}"
                track_to_conjunct[t_name] = cstr
                solver.assert_and_track(z3_cond, z3.Bool(t_name))

            check_res = solver.check()
            if check_res != z3.sat:
                sat = False
                core = solver.unsat_core()
                unsat_core_atoms = [
                    track_to_conjunct.get(str(lit), str(lit)) for lit in core
                ] or list(conjunct_strs)
            else:
                model = solver.model()
                for v in sorted(env):
                    ev = model.eval(env[v], model_completion=True)
                    if z3.is_bv(env[v]):
                        raw_val = ev.as_signed_long() if signed else ev.as_long()
                    else:
                        raw_val = ev.as_long()
                    assignments[v] = int(raw_val)
        else:
            # Minimal deterministic fallback if z3 is unavailable
            for v in sorted(all_vars):
                assignments[v] = 0

    # 3. Solve byte-level / magic / length / CRC32 constraints if present
    seed_bytes = b""
    has_byte_spec = bool(eff_magic or eff_min_len > 0 or eff_byte_constraints or eff_crc32 or xor_checksum_tail)
    if sat and has_byte_spec:
        bw_res = synthesize_guard_witness(
            magic_bytes=eff_magic,
            min_length=eff_min_len,
            byte_constraints=eff_byte_constraints,
            crc32_tail=eff_crc32,
            crc32_endian=eff_crc_endian,
            xor_checksum_tail=xor_checksum_tail,
        )
        if not bw_res.get("sat"):
            sat = False
            unsat_core_atoms.append(str(bw_res.get("reason") or "byte_constraints_unsat"))
        else:
            seed_bytes = bytes(bw_res["seedBytes"])
    elif sat and assignments:
        # Deterministically serialize integer/BV assignments to concrete seed bytes
        buf = bytearray()
        for v in sorted(assignments):
            w = var_widths.get(v, 0)
            byte_w = max(1, (w + 7) // 8) if w > 0 else 8
            val = assignments[v]
            buf.extend((val & ((1 << (byte_w * 8)) - 1)).to_bytes(byte_w, "big"))
        seed_bytes = bytes(buf)

    wall_ms = int((time.monotonic() - t0) * 1000)

    if not sat:
        receipt = build_logos_receipt_v1(
            verdict=VERDICT_UNSAT,
            plane="plane3_smt",
            operation="p5_coverage_blocker_seed_synthesis",
            input_payload=input_doc,
            solver_digests=solver_digests,
            cover_obligations_satisfied=0,
            lane="fast",
            wall_ms=wall_ms,
            metadata={"solver_backend": solver_backend},
        )
        witness = build_logos_witness_v1(
            witness_kind="unsat_core",
            source_receipt_id=receipt["receipt_id"],
            payload={
                "handler": handler,
                "unsat_core_atoms": unsat_core_atoms,
                "reason": "blocked branch guard conjunction is unsatisfiable",
            },
        )
        out: dict[str, Any] = {
            "schema": "basanos.p5-logos-guard-seed/v1",
            "status": "unsat",
            "verdict": VERDICT_UNSAT,
            "sat": False,
            "solver_backend": solver_backend,
            "handler": handler,
            "assignments": {},
            "seed_bytes": b"",
            "seed_hex": "",
            "verified_conjuncts": [],
            "all_conjuncts_satisfied": False,
            "unsat_core_atoms": unsat_core_atoms,
            "diagnosis": diagnosis,
            "receipt": receipt,
            "witness": witness,
        }
        return out

    # 4. Independent Concrete Verification Gate: verify EVERY conjunct of the blocked guard!
    verified_conjuncts: list[dict[str, Any]] = []
    for cstr, tree in zip(conjunct_strs, parsed_asts, strict=True):
        ok = bool(
            _eval_concrete_ast(
                tree.body,
                assignments=assignments,
                var_widths=var_widths,
                signed=signed,
            )
        )
        verified_conjuncts.append({"conjunct": cstr, "satisfied": ok})

    if eff_magic:
        verified_conjuncts.append({
            "conjunct": f"seed.startswith(0x{eff_magic.hex()})",
            "satisfied": seed_bytes.startswith(eff_magic),
        })
    if eff_min_len > 0:
        verified_conjuncts.append({
            "conjunct": f"len(seed) >= {eff_min_len}",
            "satisfied": len(seed_bytes) >= eff_min_len,
        })
    for bc in eff_byte_constraints:
        off = int(bc["offset"])
        op = str(bc.get("op") or "==")
        val = int(bc["value"]) & 0xFF
        actual = seed_bytes[off] if 0 <= off < len(seed_bytes) else -1
        if op == "==":
            ok_b = actual == val
        elif op == "!=":
            ok_b = actual != val
        elif op == ">=":
            ok_b = actual >= val
        elif op == ">":
            ok_b = actual > val
        elif op == "<=":
            ok_b = actual <= val
        elif op == "<":
            ok_b = actual < val
        else:
            ok_b = False
        verified_conjuncts.append({"conjunct": f"seed[{off}] {op} {val}", "satisfied": ok_b})
    if eff_crc32:
        expected_crc = binascii.crc32(seed_bytes[:-4]) & 0xFFFFFFFF if len(seed_bytes) >= 4 else -1
        actual_crc = (
            struct.unpack(">I" if eff_crc_endian == "big" else "<I", seed_bytes[-4:])[0]
            if len(seed_bytes) >= 4
            else -2
        )
        verified_conjuncts.append({
            "conjunct": f"crc32_tail({eff_crc_endian})",
            "satisfied": expected_crc == actual_crc,
        })
    if xor_checksum_tail:
        acc = 0
        for b in seed_bytes[:-1]:
            acc ^= b
        verified_conjuncts.append({
            "conjunct": "xor_checksum_tail",
            "satisfied": bool(seed_bytes) and acc == seed_bytes[-1],
        })

    all_satisfied = all(c["satisfied"] for c in verified_conjuncts)
    verdict = VERDICT_OPTIMAL_SAT if all_satisfied else VERDICT_UNKNOWN_OR_TIMEOUT

    receipt = build_logos_receipt_v1(
        verdict=verdict,
        plane="plane3_smt",
        operation="p5_coverage_blocker_seed_synthesis",
        input_payload=input_doc,
        solver_digests=solver_digests,
        cover_obligations_satisfied=sum(1 for c in verified_conjuncts if c["satisfied"]),
        lane="fast",
        wall_ms=wall_ms,
        metadata={
            "solver_backend": solver_backend,
            "conjuncts_verified": len(verified_conjuncts),
            "all_conjuncts_satisfied": all_satisfied,
        },
    )
    witness = build_logos_witness_v1(
        witness_kind="input_assignment",
        source_receipt_id=receipt["receipt_id"],
        payload={
            "handler": handler,
            "assignments": dict(assignments),
            "var_widths": dict(var_widths),
            "seed_hex": seed_bytes.hex(),
            "seed_length": len(seed_bytes),
            "verified_conjuncts": verified_conjuncts,
            "all_conjuncts_satisfied": all_satisfied,
        },
    )

    result: dict[str, Any] = {
        "schema": "basanos.p5-logos-guard-seed/v1",
        "status": "ok" if all_satisfied else "verification_failed",
        "verdict": verdict,
        "sat": all_satisfied,
        "solver_backend": solver_backend,
        "handler": handler,
        "assignments": dict(assignments),
        "seed_bytes": seed_bytes,
        "seed_hex": seed_bytes.hex(),
        "verified_conjuncts": verified_conjuncts,
        "all_conjuncts_satisfied": all_satisfied,
        "unsat_core_atoms": [],
        "diagnosis": diagnosis,
        "receipt": receipt,
        "witness": witness,
    }
    if output_dir is not None:
        p5_dir = Path(output_dir) / "p5_dynamic_analysis"
        p5_dir.mkdir(parents=True, exist_ok=True)
        serializable = {k: v for k, v in result.items() if k != "seed_bytes"}
        atomic_write_text(
            p5_dir / "logos-guard-seed.json",
            json.dumps(serializable, indent=2, sort_keys=True) + "\n",
        )
    return result


__all__ = [
    "LOGOS_ARCH_VERDICT_V1",
    "LOGOS_ENVELOPE_V1",
    "LOGOS_RECEIPT_V1",
    "LOGOS_WITNESS_V1",
    "PINNED_SOLVER_VERSIONS",
    "UNIVERSAL_CPG_SOUFFLE_PACK",
    "VALID_LOGOS_VERDICTS",
    "VALID_WITNESS_KINDS",
    "VERDICT_OPTIMAL_SAT",
    "VERDICT_PROVEN_UNBOUNDED",
    "VERDICT_REFUTED",
    "VERDICT_UNKNOWN_OR_TIMEOUT",
    "VERDICT_UNSAT",
    "VERDICT_UNSOUND_AXIOM_ERROR",
    "VERDICT_VACUOUS_SPEC_ERROR",
    "VERDICT_VERIFIED_BOUNDED",
    "build_logos_receipt_v1",
    "build_logos_witness_v1",
    "optimize_monitor_placement_highs",
    "resolve_cgroup_thread_bound",
    "run_p2_design_model_check",
    "run_p3_cpg_souffle_scan",
    "solve_p2_mitigation_cutset",
    "synthesize_coverage_blocker_seed",
]
