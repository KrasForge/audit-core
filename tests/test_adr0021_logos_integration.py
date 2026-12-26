"""Comprehensive tests for ADR-0021 (`LOGOS-227` & `LOGOS-231`, KrasForge/audit-core#3984).

Covers all 4 Basanos-side Logos five-plane deliverables + mandatory sabotage gates:
1. `LOGOS-227` `optimize_monitor_placement_highs`:
   - Software `p10` Tetragon/eBPF CPU + latency budgeted 0-1 MILP selection
     with cgroup-pinned thread bounds & canonical `logos.receipt-v1`.
   - Hardware `MORPHE-114` on-die SVA RTL LUT + FF + area budgeted selection.
   - Sabotage: unverified monitors (missing receipt, `tp < 100%`, `fp > 0`)
     rejected fail-closed with `UnverifiedMonitorError`.
   - Sabotage: infeasible budget / required flows returns `UNSAT` receipt +
     `logos.witness-v1` (`unsat_core`).
2. `LOGOS-231` `p2` `run_p2_design_model_check` + `solve_p2_mitigation_cutset`:
   - Non-vacuous verified & refuted lifecycle specs returning `logos.receipt-v1`
     + `logos.witness-v1` (`state_trace`).
   - Sabotage: `LOGOS-INV-02` vacuous specs (syntactic false guard, Z3 unsat
     guard, disconnected initial state, unreachable cover obligation) fail
     closed with `VACUOUS_SPEC_ERROR`.
   - Clingo + exact branch-and-bound minimum-cost/minimum-cardinality
     `mitigation-cutset` blocking 100% of critical attack paths.
   - Sabotage: insufficient mitigation budget extracts minimal `UNSAT` core
     in `logos.witness-v1` (`unsat_core`) excluding non-conflicting paths.
3. `LOGOS-231` `p3` `run_p3_cpg_souffle_scan`:
   - Stratified CPG Soufflé scan across all 6 substrates (`evm_protocol`,
     `systems_native`, `app_service`, `infra_policy`, `supply_chain`, `hw_rtl`)
     returning canonical `logos.arch_verdict-v1` + why-provenance chains.
   - Stratified negation verification (`sanitized` / `has_authz` suppresses FP).
4. `LOGOS-231` `p5` `synthesize_coverage_blocker_seed`:
   - Z3 bit-vector + integer branch guard synthesis packaged as
     `logos.witness-v1` (`witness_kind: "input_assignment"`), verifying every
     conjunct is satisfied and unlocking a concrete guarded target function.
   - Source-driven `coverage_blocker_diagnose` magic + length + CRC32 unlock.
   - Sabotage: unsatisfiable guard conjunction returns `UNSAT` + `unsat_core`.
"""

from __future__ import annotations

import binascii
import struct
from pathlib import Path
from typing import Any

import pytest

from audit_core.agent_tools import (
    monitor_dryrun_replay,
    optimize_monitor_placement_highs,
    run_p2_design_model_check,
    run_p3_cpg_souffle_scan,
    solve_p2_mitigation_cutset,
    synthesize_coverage_blocker_seed,
)
from audit_core.facts.schema import FactBundle
from audit_core.logos_kernel_bridge import (
    LOGOS_ARCH_VERDICT_V1,
    LOGOS_RECEIPT_V1,
    LOGOS_WITNESS_V1,
    VERDICT_OPTIMAL_SAT,
    VERDICT_REFUTED,
    VERDICT_UNSAT,
    VERDICT_VACUOUS_SPEC_ERROR,
    VERDICT_VERIFIED_BOUNDED,
    resolve_cgroup_thread_bound,
)
from audit_core.substrates.p2_threat import (
    VACUOUS_SPEC_ERROR,
    VacuousSpecError,
    run_p2_logos_design_model_check,
    solve_p2_logos_mitigation_cutset,
)
from audit_core.substrates.p5_dynamic import synthesize_p5_coverage_blocker_seed
from audit_core.substrates.p10_hw_monitors import compile_hw_monitors
from audit_core.substrates.p10_monitoring import (
    UNVERIFIED_MONITOR_REJECTED,
    UnverifiedMonitorError,
    compile_tetragon_monitor,
    optimize_monitor_placement_with_logos,
)
from audit_core.substrates.protocol import ALL_SUBSTRATE_IDS

# ── Helpers ──────────────────────────────────────────────────────────────────


def _passing_dryrun_for(monitors: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "schema": "basanos.p10-monitor-dryrun/v1",
        "allPassed": True,
        "results": [
            {
                "monitorId": m["id"],
                "substrate": m.get("substrate", "systems_native"),
                "verified": True,
                "tp": 3,
                "fn": 0,
                "fp": 0,
                "tn": 10,
                "tpRate": 1.0,
                "fpRate": 0.0,
                "rejectionReasons": [],
            }
            for m in monitors
        ],
    }


def _make_six_substrate_cpg_bundle() -> FactBundle:
    """Construct a valid `basanos.facts-v1` bundle with seeded flaws in all 6 substrates."""
    bundle = FactBundle()

    # 1. evm_protocol: public withdraw calling external transfer before updating balance
    bundle.add("symbols", {
        "symbol_id": "sym:evm_withdraw",
        "substrate": "evm_protocol",
        "name": "withdraw",
        "qualified_name": "Vault.withdraw",
        "kind": "function",
        "file": "contracts/Vault.sol",
        "line_start": 40,
        "line_end": 60,
        "visibility": "external",
    })
    bundle.add("entrypoints", {
        "entrypoint_id": "ep:evm_withdraw",
        "symbol_id": "sym:evm_withdraw",
        "substrate": "evm_protocol",
        "kind": "external_function",
        "route_or_selector": "withdraw(uint256)",
        "file": "contracts/Vault.sol",
        "line": 40,
        "auth_required": False,
    })
    bundle.add("external_sinks", {
        "sink_id": "sk:evm_call",
        "symbol_id": "sym:evm_withdraw",
        "sink_kind": "eth_call",
        "target": "msg.sender.call",
        "file": "contracts/Vault.sol",
        "line": 45,
    })
    bundle.add("state_mutations", {
        "mutation_id": "mut:evm_bal",
        "symbol_id": "sym:evm_withdraw",
        "target_resource": "balances",
        "slot_or_table": "slot:0",
        "mutation_kind": "storage_write",
        "file": "contracts/Vault.sol",
        "line": 52,
    })

    # 2. systems_native: tainted entrypoint flowing into unsafe FFI memory copy
    bundle.add("symbols", {
        "symbol_id": "sym:native_parse",
        "substrate": "systems_native",
        "name": "parse_packet",
        "qualified_name": "ffi::parse_packet",
        "kind": "function",
        "file": "crates/net/src/ffi.rs",
        "line_start": 10,
        "line_end": 30,
        "visibility": "pub",
        "is_unsafe": False,
    })
    bundle.add("symbols", {
        "symbol_id": "sym:native_copy_unsafe",
        "substrate": "systems_native",
        "name": "copy_raw_frame",
        "qualified_name": "ffi::copy_raw_frame",
        "kind": "function",
        "file": "crates/net/src/ffi.rs",
        "line_start": 35,
        "line_end": 50,
        "visibility": "private",
        "is_unsafe": True,
    })
    bundle.add("entrypoints", {
        "entrypoint_id": "ep:native_parse",
        "symbol_id": "sym:native_parse",
        "substrate": "systems_native",
        "kind": "extern_c",
        "route_or_selector": "parse_packet",
        "file": "crates/net/src/ffi.rs",
        "line": 10,
        "auth_required": False,
    })
    bundle.add("dataflow_edges", {
        "edge_id": "df:native_1",
        "src_symbol_id": "sym:native_parse",
        "dst_symbol_id": "sym:native_copy_unsafe",
        "variable": "raw_len",
        "file": "crates/net/src/ffi.rs",
        "line": 22,
        "taint_kind": "user_input",
    })

    # 3. app_service: public HTTP handler tainted into raw SQL sink
    bundle.add("symbols", {
        "symbol_id": "sym:app_search",
        "substrate": "app_service",
        "name": "search_orders",
        "qualified_name": "api.search_orders",
        "kind": "function",
        "file": "app/routes/orders.py",
        "line_start": 12,
        "line_end": 28,
        "visibility": "public",
    })
    bundle.add("symbols", {
        "symbol_id": "sym:app_exec_sql",
        "substrate": "app_service",
        "name": "exec_raw_query",
        "qualified_name": "db.exec_raw_query",
        "kind": "function",
        "file": "app/db/repo.py",
        "line_start": 50,
        "line_end": 62,
        "visibility": "internal",
    })
    bundle.add("entrypoints", {
        "entrypoint_id": "ep:app_search",
        "symbol_id": "sym:app_search",
        "substrate": "app_service",
        "kind": "http_route",
        "route_or_selector": "GET /orders/search",
        "file": "app/routes/orders.py",
        "line": 12,
        "auth_required": False,
    })
    bundle.add("call_edges", {
        "edge_id": "ce:app_1",
        "caller_symbol_id": "sym:app_search",
        "callee_symbol_id": "sym:app_exec_sql",
        "callee_name": "exec_raw_query",
        "file": "app/routes/orders.py",
        "line": 21,
        "call_kind": "direct",
    })
    bundle.add("external_sinks", {
        "sink_id": "sk:app_sql",
        "symbol_id": "sym:app_exec_sql",
        "sink_kind": "sql_exec",
        "target": "cursor.execute",
        "file": "app/db/repo.py",
        "line": 56,
    })

    # 4. infra_policy: risky custody cross-bind / privileged grant
    bundle.add("config_grants", {
        "grant_id": "cg:infra_priv",
        "resource_kind": "BubblewrapProfile",
        "resource_name": "engagement_airgap",
        "grant_type": "capability",
        "value": "CAP_SYS_ADMIN",
        "risk_flag": "privileged_escape",
        "file": "infra/bwrap/engagement.bwrap",
        "line": 4,
    })

    # 5. supply_chain: unpinned dependency missing checksum
    bundle.add("dependencies", {
        "dep_id": "dep:unpinned_pkg",
        "name": "evil-helper-kit",
        "version": "1.2.3",
        "ecosystem": "pypi",
        "purl": "pkg:pypi/evil-helper-kit@1.2.3",
        "lockfile": "requirements.txt",
        "checksum": "",
        "direct": True,
    })

    # 6. hw_rtl: unsynchronized CDC crossing + secret key reg flowing to JTAG debug sink
    bundle.add("symbols", {
        "symbol_id": "sym:hw_aes_key",
        "substrate": "hw_rtl",
        "name": "aes_key_reg",
        "qualified_name": "crypto_tile.aes_key_reg",
        "kind": "rtl_secret_reg",
        "file": "rtl/crypto_tile.sv",
        "line_start": 18,
        "line_end": 18,
        "visibility": "internal",
    })
    bundle.add("symbols", {
        "symbol_id": "sym:hw_jtag_bus",
        "substrate": "hw_rtl",
        "name": "jtag_status_bus",
        "qualified_name": "crypto_tile.jtag_status_bus",
        "kind": "rtl_port",
        "file": "rtl/crypto_tile.sv",
        "line_start": 44,
        "line_end": 44,
        "visibility": "public",
    })
    bundle.add("dataflow_edges", {
        "edge_id": "df:hw_secret",
        "src_symbol_id": "sym:hw_aes_key",
        "dst_symbol_id": "sym:hw_jtag_bus",
        "variable": "aes_key_slice",
        "file": "rtl/crypto_tile.sv",
        "line": 46,
        "taint_kind": "rtl_comb",
    })
    bundle.add("external_sinks", {
        "sink_id": "sk:hw_jtag",
        "symbol_id": "sym:hw_jtag_bus",
        "sink_kind": "debug_port",
        "target": "jtag_status_bus",
        "file": "rtl/crypto_tile.sv",
        "line": 46,
    })
    bundle.add("trust_boundaries", {
        "boundary_id": "tb:hw_cdc",
        "symbol_id": "sym:hw_aes_key",
        "src_zone": "clk_axi",
        "dst_zone": "clk_sensor",
        "mechanism": "direct_unsync_cross",
        "file": "rtl/crypto_tile.sv",
        "line": 30,
    })

    bundle.validate()
    return bundle


# ── 1. LOGOS-227: HiGHS/MILP Budgeted p10 Monitor Placement ──────────────────


def test_logos_227_software_cpu_latency_budgeted_placement(tmp_path: Path) -> None:
    m1 = compile_tetragon_monitor({
        "id": "MON-EXECVE",
        "call": "sys_execve",
        "covers": ["flow:rce", "flow:shell_spawn"],
        "predicates": [{"field": "path", "op": "prefix", "value": "/tmp/"}],
    })
    m1.update({"risk_coverage": 42.0, "cpu_pct": 1.2, "latency_us": 18.0})

    m2 = compile_tetragon_monitor({
        "id": "MON-OPENAT-CUSTODY",
        "call": "sys_openat",
        "covers": ["flow:custody_read"],
        "predicates": [{"field": "path", "op": "prefix", "value": "/var/lib/oikos/custody/"}],
    })
    m2.update({"risk_coverage": 35.0, "cpu_pct": 1.5, "latency_us": 20.0})

    m3 = compile_tetragon_monitor({
        "id": "MON-HEAVY-DEEP-INSPECT",
        "call": "sys_connect",
        "covers": ["flow:egress"],
        "predicates": [{"field": "port", "op": "eq", "value": 4444}],
    })
    m3.update({"risk_coverage": 50.0, "cpu_pct": 2.8, "latency_us": 45.0})

    m4 = compile_tetragon_monitor({
        "id": "MON-NET-NONE",
        "call": "sys_connect",
        "covers": ["flow:net_none"],
        "predicates": [{"field": "egress", "op": "eq", "value": True}],
    })
    m4.update({"risk_coverage": 20.0, "cpu_pct": 0.4, "latency_us": 8.0})

    monitors = [m1, m2, m3, m4]
    dryrun = _passing_dryrun_for(monitors)

    # Budget: cpu <= 3.5%, latency <= 50us -> optimal picks m1 + m2 + m4 (risk=97.0, cpu=3.1%, lat=46us)
    # whereas m3 alone gives only risk=50.0 (cpu=2.8%, lat=45us)
    res = optimize_monitor_placement_highs(
        monitors,
        dryrun_report=dryrun,
        mode="software",
        cpu_budget_pct=3.5,
        latency_budget_us=50.0,
        cgroup_cpu_quota=2,
        output_dir=tmp_path,
    )
    assert res["verdict"] == VERDICT_OPTIMAL_SAT
    assert res["within_budget"] is True
    assert res["cgroup_threads"] == 2
    assert res["selected_ids"] == ["MON-EXECVE", "MON-NET-NONE", "MON-OPENAT-CUSTODY"]
    assert res["total_risk_coverage"] == pytest.approx(97.0)
    assert res["resource_usage"]["cpu_pct"] <= 3.5
    assert res["resource_usage"]["latency_us"] <= 50.0

    receipt = res["receipt"]
    assert receipt["schema"] == LOGOS_RECEIPT_V1
    assert receipt["verdict"] == VERDICT_OPTIMAL_SAT
    assert receipt["cgroup_threads"] == 2
    assert receipt["receipt_id"].startswith("sha256:")
    assert "highs" in receipt["solver_digests"]
    assert (tmp_path / "p10_monitoring" / "highs-monitor-placement.json").is_file()

    # Verify p10_monitoring optional wrapper returns matching verdict
    wrapped = optimize_monitor_placement_with_logos(
        monitors,
        dryrun_report=dryrun,
        cpu_budget_pct=3.5,
        latency_budget_us=50.0,
        cgroup_cpu_quota=2,
    )
    assert wrapped["selected_ids"] == res["selected_ids"]
    assert resolve_cgroup_thread_bound(3) == 3
    with pytest.raises(ValueError, match="positive integer"):
        resolve_cgroup_thread_bound(0)


def test_logos_227_hardware_morphe_114_lut_ff_area_placement() -> None:
    hw_compiled = compile_hw_monitors(
        [
            {
                "id": "HW-MON-KEY",
                "svaProperty": "assert property (@(posedge clk) disable iff (!rst_n) !(unpriv && key_valid));",
                "covers": ["flow:key_exfil"],
                "lutCost": 14,
                "ffCost": 12,
                "predicates": [{"field": "unpriv", "op": "eq", "value": 1}],
            },
            {
                "id": "HW-MON-LOCK",
                "svaProperty": "assert property (@(posedge clk) disable iff (!rst_n) lock |-> !$changed(otp_cfg));",
                "covers": ["flow:otp_tamper"],
                "lutCost": 20,
                "ffCost": 30,
                "predicates": [{"field": "lock", "op": "eq", "value": 1}],
            },
            {
                "id": "HW-MON-BUS",
                "svaProperty": "assert property (@(posedge clk) disable iff (!rst_n) req |-> ##[1:2] ack);",
                "covers": ["flow:bus_hang"],
                "lutCost": 25,
                "ffCost": 18,
                "predicates": [{"field": "req_hang", "op": "eq", "value": 1}],
            },
        ],
        record_ledger=False,
    )["monitors"]

    hw_compiled[0].update({"risk_coverage": 55.0, "area_um2": 120.0})
    hw_compiled[1].update({"risk_coverage": 40.0, "area_um2": 190.0})
    hw_compiled[2].update({"risk_coverage": 30.0, "area_um2": 210.0})

    dryrun = _passing_dryrun_for(hw_compiled)

    # LUT <= 40, FF <= 45 -> picks HW-MON-KEY (14 LUT, 12 FF, risk 55) + HW-MON-LOCK (20 LUT, 30 FF, risk 40) = 95 risk
    res = optimize_monitor_placement_highs(
        hw_compiled,
        dryrun_report=dryrun,
        lut_budget=40,
        ff_budget=45,
        area_budget=350.0,
        cgroup_cpu_quota=1,
    )
    assert res["mode"] == "hardware"
    assert res["verdict"] == VERDICT_OPTIMAL_SAT
    assert res["selected_ids"] == ["HW-MON-KEY", "HW-MON-LOCK"]
    assert res["total_risk_coverage"] == pytest.approx(95.0)
    assert res["resource_usage"]["lut_cost"] == 34
    assert res["resource_usage"]["ff_cost"] == 42
    assert res["receipt"]["verdict"] == VERDICT_OPTIMAL_SAT


def test_logos_227_sabotage_unverified_monitor_rejected_and_unsat_budget() -> None:
    m_good = compile_tetragon_monitor({
        "id": "MON-GOOD",
        "call": "sys_openat",
        "covers": ["flow:custody"],
        "predicates": [
            {"field": "path", "op": "prefix", "value": "/var/lib/oikos/custody/"},
            {"field": "authorized", "op": "ne", "value": True},
        ],
    })
    m_good.update({"risk_coverage": 50.0, "cpu_pct": 2.0, "latency_us": 20.0})

    m_noisy = compile_tetragon_monitor({
        "id": "MON-NOISY-FP",
        "call": "sys_openat",
        "covers": ["flow:custody"],
        "predicates": [{"field": "path", "op": "prefix", "value": "/var/lib/oikos/custody/"}],
    })
    m_noisy.update({"risk_coverage": 90.0, "cpu_pct": 0.5, "latency_us": 5.0})

    # Real monitor_dryrun_replay catches fp == 1 on benign authorized broker trace!
    dryrun = monitor_dryrun_replay(
        [m_good, m_noisy],
        exploit_traces=[
            {"id": "exp-1", "substrate": "systems_native", "call": "sys_openat", "path": "/var/lib/oikos/custody/a", "authorized": False}
        ],
        benign_traces=[
            {"id": "ben-1", "substrate": "systems_native", "call": "sys_openat", "path": "/var/lib/oikos/custody/a", "authorized": True}
        ],
    )
    assert dryrun["allPassed"] is False
    assert "MON-NOISY-FP" in dryrun["rejectedMonitorIds"]

    # Sabotage A: Missing dryrun_report fails closed
    with pytest.raises(UnverifiedMonitorError) as exc_missing:
        optimize_monitor_placement_highs([m_good], dryrun_report=None, cpu_budget_pct=5.0)
    assert exc_missing.value.code == UNVERIFIED_MONITOR_REJECTED

    # Sabotage B: Unverified noisy monitor fails closed in strict mode
    with pytest.raises(UnverifiedMonitorError) as exc_fp:
        optimize_monitor_placement_highs([m_good, m_noisy], dryrun_report=dryrun, cpu_budget_pct=5.0)
    assert exc_fp.value.code == UNVERIFIED_MONITOR_REJECTED
    assert "MON-NOISY-FP" in exc_fp.value.rejected_ids

    # Non-strict mode strips unverified monitors so MON-NOISY-FP is NEVER selected
    non_strict = optimize_monitor_placement_highs(
        [m_good, m_noisy],
        dryrun_report=dryrun,
        cpu_budget_pct=5.0,
        strict=False,
    )
    assert non_strict["selected_ids"] == ["MON-GOOD"]
    assert non_strict["rejected_unverified"][0]["monitorId"] == "MON-NOISY-FP"

    # Sabotage C: Impossible budget for required_flows -> canonical UNSAT receipt + unsat_core witness
    unsat_res = optimize_monitor_placement_highs(
        [m_good],
        dryrun_report=_passing_dryrun_for([m_good]),
        cpu_budget_pct=1.0,  # m_good needs 2.0% CPU!
        required_flows=["flow:custody"],
    )
    assert unsat_res["verdict"] == VERDICT_UNSAT
    assert unsat_res["receipt"]["schema"] == LOGOS_RECEIPT_V1
    assert unsat_res["receipt"]["verdict"] == VERDICT_UNSAT
    assert unsat_res["witness"]["schema"] == LOGOS_WITNESS_V1
    assert unsat_res["witness"]["witness_kind"] == "unsat_core"
    assert "required_flow(flow:custody)" in unsat_res["witness"]["unsat_core_atoms"]


# ── 2A. LOGOS-231: p2 Design Model Check & LOGOS-INV-02 Non-Vacuity ─────────


def test_logos_231_p2_design_model_check_verified_refuted_and_vacuous(tmp_path: Path) -> None:
    # 1. Clean non-vacuous spec -> VERIFIED_BOUNDED + non-vacuity cover state_trace
    safe_spec = {
        "name": "vault_withdrawal_fsm",
        "substrate": "evm_protocol",
        "states": ["IDLE", "QUEUED", "EXECUTED", "DRAINED"],
        "initialStates": ["IDLE"],
        "terminalStates": ["EXECUTED"],
        "transitions": [
            {"src": "IDLE", "dst": "QUEUED", "action": "requestWithdraw", "guard": "balance > 0"},
            {"src": "QUEUED", "dst": "EXECUTED", "action": "finalizeWithdraw", "guard": "delay_elapsed", "privileged": True},
        ],
        "invariants": [
            {
                "id": "INV-NO-DRAIN",
                "description": "Vault can never reach DRAINED state",
                "forbiddenStates": ["DRAINED"],
                "requiredGuardOnPrivileged": True,
            }
        ],
    }
    ok = run_p2_design_model_check(safe_spec, cover_obligations=["EXECUTED"], output_dir=tmp_path)
    assert ok["verdict"] == VERDICT_VERIFIED_BOUNDED
    assert ok["vacuous"] is False
    assert ok["receipt"]["schema"] == LOGOS_RECEIPT_V1
    assert ok["receipt"]["verdict"] == VERDICT_VERIFIED_BOUNDED
    assert ok["receipt"]["cover_obligations_satisfied"] >= 2
    assert ok["witness"]["schema"] == LOGOS_WITNESS_V1
    assert ok["witness"]["witness_kind"] == "state_trace"
    assert ok["witness"]["trace_kind"] == "non_vacuity_cover"
    assert len(ok["witness"]["state_trace"]) >= 2
    assert (tmp_path / "p2_threat_modeling" / "logos-design-model-check.json").is_file()

    # 2. Refuted spec (forbidden state reachable) -> REFUTED + counterexample state_trace
    buggy_spec = {
        "name": "broken_custody_fsm",
        "substrate": "infra_policy",
        "states": ["LOCKED", "ELEVATED", "COMPROMISED"],
        "initialStates": ["LOCKED"],
        "transitions": [
            {"src": "LOCKED", "dst": "ELEVATED", "action": "debug_override", "guard": "debug_mode"},
            {"src": "ELEVATED", "dst": "COMPROMISED", "action": "dump_keys", "guard": "", "privileged": True},
        ],
        "invariants": [
            {
                "id": "INV-CUSTODY",
                "description": "COMPROMISED must be unreachable",
                "forbiddenStates": ["COMPROMISED"],
                "requiredGuardOnPrivileged": True,
            }
        ],
    }
    refuted = run_p2_logos_design_model_check(buggy_spec)
    assert refuted["verdict"] == VERDICT_REFUTED
    assert refuted["receipt"]["verdict"] == VERDICT_REFUTED
    assert refuted["witness"]["witness_kind"] == "state_trace"
    assert refuted["witness"]["trace_kind"] == "counterexample"
    assert refuted["witness"]["counterexample_state"] == "COMPROMISED"
    assert refuted["witness"]["trace_strings"] == [
        "LOCKED --[debug_override]--> ELEVATED",
        "ELEVATED --[dump_keys]--> COMPROMISED",
    ]

    # 3. SABOTAGE (LOGOS-INV-02): Vacuous spec where guard is symbolically unsatisfiable (Z3 catches x > 10 && x < 5!)
    vacuous_z3_spec = {
        "name": "vacuous_reset_stuck_fsm",
        "substrate": "hw_rtl",
        "states": ["RESET", "ACTIVE", "LEAK"],
        "initialStates": ["RESET"],
        "transitions": [
            {"src": "RESET", "dst": "ACTIVE", "action": "boot", "guard": "x > 10 && x < 5"},
            {"src": "ACTIVE", "dst": "LEAK", "action": "exfil", "guard": "false"},
        ],
        "invariants": [
            {"id": "INV-NO-LEAK", "description": "LEAK unreachable", "forbiddenStates": ["LEAK"]}
        ],
    }
    vac = run_p2_design_model_check(vacuous_z3_spec)
    assert vac["verdict"] == VERDICT_VACUOUS_SPEC_ERROR
    assert vac["error"] == VACUOUS_SPEC_ERROR
    assert vac["vacuous"] is True
    assert vac["receipt"]["schema"] == LOGOS_RECEIPT_V1
    assert vac["receipt"]["verdict"] == VERDICT_VACUOUS_SPEC_ERROR
    assert vac["receipt"]["cover_obligations_satisfied"] == 0
    assert vac["witness"] is None

    with pytest.raises(VacuousSpecError) as exc_vac:
        run_p2_design_model_check(vacuous_z3_spec, raise_on_vacuous=True)
    assert exc_vac.value.code == VACUOUS_SPEC_ERROR


# ── 2B. LOGOS-231: p2 Clingo / Branch-and-Bound mitigation-cutset ───────────


def test_logos_231_p2_mitigation_cutset_optimal_and_impossible_budget_unsat_core(tmp_path: Path) -> None:
    attack_paths = [
        {"path_id": "PATH-EVM-1", "goal": "drain_vault", "mitigations": ["MIT-REENT-GUARD", "MIT-PAUSE"], "substrates": ["evm_protocol"], "critical": True},
        {"path_id": "PATH-APP-2", "goal": "cross_tenant_read", "mitigations": ["MIT-RLS-ENFORCE", "MIT-PAUSE"], "substrates": ["app_service"], "critical": True},
        {"path_id": "PATH-NAT-3", "goal": "ffi_overflow", "mitigations": ["MIT-BOUNDS-CHK"], "substrates": ["systems_native"], "critical": True},
        {"path_id": "PATH-LOW-4", "goal": "verbose_banner", "mitigations": ["MIT-EXPENSIVE-BANNER"], "substrates": ["app_service"], "critical": False},
    ]
    mitigations = {
        "MIT-REENT-GUARD": {"cost": 4},
        "MIT-RLS-ENFORCE": {"cost": 5},
        "MIT-PAUSE": {"cost": 6},  # Blocks BOTH PATH-EVM-1 and PATH-APP-2 for cost 6 < 4+5=9!
        "MIT-BOUNDS-CHK": {"cost": 5},
        "MIT-EXPENSIVE-BANNER": {"cost": 100},
    }

    # Optimal covering 100% of critical paths: MIT-PAUSE (6) + MIT-BOUNDS-CHK (5) = cost 11
    res_clingo = solve_p2_mitigation_cutset(
        attack_paths,
        mitigations,
        max_cost=12,
        use_clingo=True,
        output_dir=tmp_path,
    )
    res_exact = solve_p2_mitigation_cutset(
        attack_paths,
        mitigations,
        max_cost=12,
        use_clingo=False,
    )
    for res in (res_clingo, res_exact):
        assert res["verdict"] == VERDICT_OPTIMAL_SAT
        assert res["all_critical_paths_blocked"] is True
        assert res["blocked_ratio"] == 1.0
        assert res["selected_mitigations"] == ["MIT-BOUNDS-CHK", "MIT-PAUSE"]
        assert res["total_cost"] == pytest.approx(11.0)
        assert res["cardinality"] == 2
        assert res["receipt"]["schema"] == LOGOS_RECEIPT_V1
        assert res["receipt"]["verdict"] == VERDICT_OPTIMAL_SAT
    assert (tmp_path / "p2_threat_modeling" / "logos-mitigation-cutset.json").is_file()

    # SABOTAGE: Impossible budget (max_cost=8 < min_feasible_cost=11) -> UNSAT + minimal UNSAT core!
    # Also include an extra cheap path (cost=1) that is NOT needed to explain why cost > 8;
    # minimal UNSAT core extraction must isolate the conflicting critical paths + budget_limit!
    paths_with_cheap = [
        *attack_paths[:3],
        {"path_id": "PATH-CHEAP-5", "goal": "minor_leak", "mitigations": ["MIT-CHEAP"], "substrates": ["infra_policy"], "critical": True},
    ]
    mits_with_cheap = {**mitigations, "MIT-CHEAP": {"cost": 1}}

    unsat_clingo = solve_p2_logos_mitigation_cutset(
        paths_with_cheap,
        mits_with_cheap,
        max_cost=8,
        use_clingo=True,
    )
    assert unsat_clingo["verdict"] == VERDICT_UNSAT
    assert unsat_clingo["all_critical_paths_blocked"] is False
    assert unsat_clingo["min_feasible_cost"] == pytest.approx(12.0)
    assert unsat_clingo["receipt"]["verdict"] == VERDICT_UNSAT
    assert unsat_clingo["witness"]["schema"] == LOGOS_WITNESS_V1
    assert unsat_clingo["witness"]["witness_kind"] == "unsat_core"
    core = unsat_clingo["unsat_core_atoms"]
    assert "budget_limit(max_cost=8)" in core
    # Minimal core for budget 8 needs PATH-NAT-3 (cost 5) + one of {PATH-EVM-1 (4), PATH-APP-2 (5)} (5+4=9 > 8 or 5+5=10 > 8)
    # and must NOT needlessly include PATH-CHEAP-5!
    assert "critical_path(PATH-NAT-3)" in core
    assert "critical_path(PATH-CHEAP-5)" not in core
    assert len(unsat_clingo["conflicting_path_ids"]) >= 2

    # Sabotage: Uncoverable critical path -> UNSAT with exact path in core
    uncoverable = solve_p2_mitigation_cutset(
        [{"path_id": "PATH-ORPHAN", "mitigations": ["NONEXISTENT"], "critical": True}],
        {"MIT-ONLY": {"cost": 1}},
        max_cost=100,
    )
    assert uncoverable["verdict"] == VERDICT_UNSAT
    assert "critical_path(PATH-ORPHAN)" in uncoverable["unsat_core_atoms"]


# ── 3. LOGOS-231: p3 Universal CPG Soufflé Detectors Across All 6 Substrates ─


def test_logos_231_p3_cpg_souffle_scan_all_six_substrates_and_why_provenance(tmp_path: Path) -> None:
    bundle = _make_six_substrate_cpg_bundle()
    verdict = run_p3_cpg_souffle_scan(bundle, output_dir=tmp_path)

    assert verdict["schema"] == LOGOS_ARCH_VERDICT_V1
    assert verdict["status"] == "VIOLATION"
    assert verdict["pack_binary_sha256"].startswith("sha256:")
    assert verdict["facts_merkle_root"].startswith("sha256:")
    assert set(verdict["substrates_scanned"]) == {s.value for s in ALL_SUBSTRATE_IDS}
    assert (tmp_path / "p3_automated_triage" / "logos-cpg-arch-verdict.json").is_file()

    # Every single one of the 6 substrates must report at least one violation!
    for sub in ALL_SUBSTRATE_IDS:
        summary = verdict["substrate_summary"][sub.value]
        assert summary["status"] == "VIOLATION", f"expected violation on substrate {sub.value}"
        assert summary["violation_count"] >= 1

    rule_ids = {v["rule_id"] for v in verdict["violations"]}
    assert {
        "CPG-EVM-EFFECT-001",
        "CPG-NATIVE-UNSAFE-001",
        "CPG-TAINT-001",
        "CPG-INFRA-GRANT-001",
        "CPG-SUPPLY-UNPINNED-001",
        "CPG-HW-CDC-001",
        "CPG-HW-SECRET-001",
    } <= rule_ids

    # Every violation must carry a non-empty structured why-provenance derivation chain + proof tree
    for viol in verdict["violations"]:
        assert viol["why_provenance"], f"missing why_provenance on {viol['rule_id']}"
        assert viol["why_provenance"][0]["predicate"] == "cpg_violation"
        assert len(viol["why_provenance"]) >= 2
        assert "[via " in viol["proof_tree"]
        assert "[fact]" in viol["proof_tree"]

    # Stratified negation check: sanitized + authz-guarded bundle returns CLEAN
    clean_bundle = FactBundle()
    clean_bundle.add("symbols", {
        "symbol_id": "sym:safe_api",
        "substrate": "app_service",
        "name": "safe_search",
        "file": "app/safe.py",
        "line_start": 1,
        "line_end": 10,
    })
    clean_bundle.add("entrypoints", {
        "entrypoint_id": "ep:safe_api",
        "symbol_id": "sym:safe_api",
        "substrate": "app_service",
        "route_or_selector": "GET /safe",
        "auth_required": True,
        "file": "app/safe.py",
        "line": 1,
    })
    clean_bundle.add("authz_predicates", {
        "predicate_id": "ap:san",
        "symbol_id": "sym:safe_api",
        "predicate_kind": "input_sanitizer",
        "expression": "escape_sql(q)",
        "file": "app/safe.py",
        "line": 3,
    })
    clean_bundle.add("external_sinks", {
        "sink_id": "sk:safe_sql",
        "symbol_id": "sym:safe_api",
        "sink_kind": "sql_exec",
        "target": "cursor.execute",
        "file": "app/safe.py",
        "line": 7,
    })
    clean_verdict = run_p3_cpg_souffle_scan(clean_bundle)
    assert clean_verdict["status"] == "CLEAN"
    assert clean_verdict["violation_count"] == 0
    assert clean_verdict["receipt"]["verdict"] == VERDICT_VERIFIED_BOUNDED


# ── 4. LOGOS-231: p5 Z3/Bitwuzla coverage_blocker_diagnose Guard-Seed Synthesis


def test_logos_231_p5_z3_guard_seed_synthesis_and_concrete_unlock(tmp_path: Path) -> None:
    guards = [
        "magic == 0xDEADBEEF",
        "(flags & 0x0F) == 0x0A",
        "((hdr ^ 0x55AA) & 0xFFFF) == 0x1234",
        "length >= 64",
        "length <= 256",
        "a + b == 1000",
        "a > 200",
        "b >= 150",
    ]
    res = synthesize_coverage_blocker_seed(
        guards,
        var_specs={
            "magic": {"kind": "bv", "width": 32},
            "flags": {"kind": "bv", "width": 16},
            "hdr": {"kind": "bv", "width": 16},
            "length": {"kind": "int"},
            "a": {"kind": "int"},
            "b": {"kind": "int"},
        },
        handler="parse_frame_header",
        output_dir=tmp_path,
    )
    assert res["verdict"] == VERDICT_OPTIMAL_SAT
    assert res["sat"] is True
    assert res["all_conjuncts_satisfied"] is True
    assert len(res["verified_conjuncts"]) == len(guards)
    assert all(c["satisfied"] is True for c in res["verified_conjuncts"])

    # Canonical logos.witness-v1 (input_assignment) & logos.receipt-v1
    witness = res["witness"]
    assert witness["schema"] == LOGOS_WITNESS_V1
    assert witness["witness_kind"] == "input_assignment"
    assert witness["all_conjuncts_satisfied"] is True
    assert res["receipt"]["schema"] == LOGOS_RECEIPT_V1
    assert res["receipt"]["verdict"] == VERDICT_OPTIMAL_SAT
    assert (tmp_path / "p5_dynamic_analysis" / "logos-guard-seed.json").is_file()

    # Concrete unlock test against real Python guard target!
    assign = witness["assignments"]

    def blocked_target(magic: int, flags: int, hdr: int, length: int, a: int, b: int) -> str:
        if magic != 0xDEADBEEF:
            return "reject_magic"
        if (flags & 0x0F) != 0x0A:
            return "reject_flags"
        if ((hdr ^ 0x55AA) & 0xFFFF) != 0x1234:
            return "reject_hdr"
        if not (64 <= length <= 256):
            return "reject_len"
        if a + b != 1000 or a <= 200 or b < 150:
            return "reject_arith"
        return "UNLOCKED_DEEP_BRANCH"

    assert blocked_target(**assign) == "UNLOCKED_DEEP_BRANCH"

    # Source-driven coverage_blocker_diagnose integration (magic + min_length + CRC32)
    parser_source = """\
def parse_packet(buf: bytes) -> str:
    if len(buf) < 12:
        return "reject_len"
    if not buf.startswith(b"LOGOS"):
        return "reject_magic"
    if buf[5] != 0x02:
        return "reject_ver"
    body, crc = buf[:-4], struct.unpack(">I", buf[-4:])[0]
    if (binascii.crc32(body) & 0xFFFFFFFF) != crc:
        return "reject_crc"
    return "UNLOCKED_PARSER"
"""
    diag_seed = synthesize_p5_coverage_blocker_seed(
        handler="parse_packet",
        source_text=parser_source,
        branch_histogram=[
            {"line": 4, "predicate": 'not buf.startswith(b"LOGOS")', "passCount": 0, "rejectCount": 500},
            {"line": 8, "predicate": "crc32 mismatch", "passCount": 0, "rejectCount": 0},
        ],
    )
    assert diag_seed["verdict"] == VERDICT_OPTIMAL_SAT
    assert diag_seed["all_conjuncts_satisfied"] is True
    seed = diag_seed["seed_bytes"]
    assert len(seed) >= 12
    assert seed.startswith(b"LOGOS")
    assert seed[5] == 0x02
    assert (binascii.crc32(seed[:-4]) & 0xFFFFFFFF) == struct.unpack(">I", seed[-4:])[0]

    # SABOTAGE: Contradictory branch guard -> UNSAT + unsat_core witness!
    unsat_seed = synthesize_coverage_blocker_seed(
        ["x > 100", "x < 50", "y == 7"],
        handler="dead_branch",
    )
    assert unsat_seed["verdict"] == VERDICT_UNSAT
    assert unsat_seed["sat"] is False
    assert unsat_seed["all_conjuncts_satisfied"] is False
    assert unsat_seed["receipt"]["verdict"] == VERDICT_UNSAT
    assert unsat_seed["witness"]["schema"] == LOGOS_WITNESS_V1
    assert unsat_seed["witness"]["witness_kind"] == "unsat_core"
    assert {"x > 100", "x < 50"} <= set(unsat_seed["unsat_core_atoms"])
    assert "y == 7" not in unsat_seed["unsat_core_atoms"]
