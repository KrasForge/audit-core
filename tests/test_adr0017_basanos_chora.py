"""Comprehensive tests for ADR-0017 (`BASANOS-265` & `BASANOS-266`, KrasForge/audit-core#3982).

Covers:
- `BASANOS-265`:
  - All 5 templates lowered to `chora.model-v1`: `evm-lending`, `evm-amm-hooks`,
    `des-retry-storm`, `lease-lock-convoy`, `token-bucket-exhaustion`.
  - Strict zero-source firewall (`ZeroSourceChoraViolation`) blocking Solidity,
    Rust, Python, and SystemVerilog source snippets or forbidden source keys.
  - Pre-flight provenance gate (`CHORA-INV-03`): halts before trajectory 0 on
    `unbound` (`needs_parameters`) and disallowed `caller_assumed`
    (`provenance_rejected`).
  - Post-sweep witness codecs lowering `chora.witness-v1` to Foundry Solidity
    `test/` PoCs (`vm.warp` / `vm.roll`) and containerized HTTP/timing harnesses.
  - Finding-promotion invariant (`UnreproducedModelFindingError`): bars any
    un-reproduced `model_result` from `validated-findings.json` until the lowered
    witness executes and succeeds (`reproduced == True`).
  - `p1` & `p10` CPG centrality via `chora.csr-v1` (`call_edges` + `value-flow`
    weights) integrated into `p4` `lane-briefing` chokepoints and `p10`
    `reaudit-delta` blast-radius weights.
  - `p5` exact `fixed_u256` differential oracle (`wad_mul`, `wad_div`, `ray_mul`,
    `ray_div`, explicit `floor`/`ceil`/`half_up`) catching 1-wei rounding-direction
    bugs.
- `BASANOS-266`:
  - Alpha Compiler tail-risk PnL / revert-griefing sweeps wired into
    `chora.model-v1` (`fixed_u256` + `Metron` `d330` `metron_attested` gas shocks).
  - Mean-positive (`mean_pnl_wei > 0`) / 99th-percentile-negative
    (`p99_tail_pnl_wei < 0` or `cvar_99_wei < 0`) strategy fails `SimGate`
    (`status == "SIM_GATE_REJECTED"`) and blocks `alpha-bundle-v1` export
    (`AlphaSimGateError`).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from audit_core.agent_tools import fixed_u256_differential_oracle_probe
from audit_core.chora_v1_bridge import (
    ALL_CHORA_TEMPLATES,
    ALPHA_BUNDLE_V1_SCHEMA,
    CHORA_CSR_V1_SCHEMA,
    CHORA_MODEL_V1_SCHEMA,
    CHORA_WITNESS_V1_SCHEMA,
    RAY,
    SIM_GATE_PASSED,
    SIM_GATE_REJECTED,
    U256_MAX,
    WAD,
    AlphaSimGateError,
    FixedU256OverflowError,
    UnreproducedModelFindingError,
    ZeroSourceChoraViolation,
    assert_can_promote_to_validated_findings,
    assert_zero_source_chora_payload,
    build_alpha_tail_chora_model_v1,
    compute_p10_blast_radius_csr_weights,
    evaluate_alpha_tail_simgate,
    export_alpha_bundle_v1,
    lower_chora_witness,
    lower_cpg_to_chora_csr_v1,
    lower_template_to_chora_model_v1,
    lower_witness_to_foundry_poc,
    lower_witness_to_http_harness,
    rank_p4_lane_briefing_chokepoints,
    ray_div,
    ray_mul,
    run_chora_model_v1_sweep,
    solve_chora_csr_v1,
    validate_chora_model_v1,
    verify_and_promote_chora_finding,
    wad_div,
    wad_mul,
)
from audit_core.facts.schema import FactBundle
from audit_core.mev import (
    compile_alpha_spec,
    compile_and_gate_alpha_bundle_v1,
    run_mev_sim_tail_simgate,
)
from audit_core.phases.p6_exploit_development.chora_sweep import (
    lower_market_to_chora_model_v1,
)
from audit_core.substrates import (
    SubstrateId,
    build_lane_briefing,
    run_cross_language_reaudit_delta,
)

# ── Fixtures & Helpers ───────────────────────────────────────────────────────


def _template_params(template: str) -> dict[str, Any]:
    if template == "evm-lending":
        return {
            "start_price_wad": 2_000 * WAD,
            "liquidation_threshold_wad": int(0.85 * WAD),
            "collateral_wad": 100 * WAD,
            "debt_wad": 180_000 * WAD,
            "oracle_heartbeat_blocks": 30,
            "oracle_deviation_wad": int(0.10 * WAD),
            "auction_duration_blocks": 20,
            "liquidator_gas_cost_wei": 2 * WAD,
            "tolerated_bad_debt_wei": 100 * WAD,
            "horizon_blocks": 128,
        }
    if template == "evm-amm-hooks":
        return {
            "reserve0_wad": 1_000 * WAD,
            "reserve1_wad": 2_000_000 * WAD,
            "swap_fee_wad": int(0.003 * WAD),
            "hook_fee_cap_wad": int(0.10 * WAD),
            "max_price_impact_wad": int(0.05 * WAD),
            "oracle_twap_window_blocks": 12,
            "flash_loan_capacity_wad": 800 * WAD,
            "tolerated_slippage_loss_wei": 10 * WAD,
            "horizon_blocks": 64,
        }
    if template == "des-retry-storm":
        return {
            "queue_capacity": 64,
            "service_time_ms": 25.0,
            "arrival_rps": 30.0,
            "max_retries": 5,
            "backoff_base_ms": 10.0,
            "backoff_max_ms": 200.0,
            "jitter_ratio": 0.05,
            "horizon_ns": 60_000_000_000,
        }
    if template == "lease-lock-convoy":
        return {
            "max_workers": 16,
            "lock_hold_ms_p95": 450.0,
            "lease_timeout_ms": 500.0,
            "renew_interval_ms": 200.0,
            "gc_pause_ms_p99": 250.0,
            "horizon_ns": 60_000_000_000,
        }
    if template == "token-bucket-exhaustion":
        return {
            "bucket_capacity": 100,
            "refill_rate_rps": 20.0,
            "burst_arrival_rps": 40.0,
            "request_token_cost": 4.0,
            "drain_timeout_ms": 5_000.0,
            "horizon_ns": 60_000_000_000,
        }
    raise AssertionError(f"unexpected template {template}")


def _make_cpg_bundle() -> FactBundle:
    bundle = FactBundle()
    symbols = [
        ("sym:ep_deposit", "deposit", "Router.deposit", "src/Router.sol", 10, 25),
        ("sym:ep_withdraw", "withdraw", "Router.withdraw", "src/Router.sol", 27, 45),
        ("sym:ep_liquidate", "liquidate", "Router.liquidate", "src/Router.sol", 47, 70),
        ("sym:chokepoint_settle", "_settleAccounting", "Vault._settleAccounting", "src/Vault.sol", 100, 140),
        ("sym:helper_math", "mulWadDown", "Math.mulWadDown", "src/Math.sol", 10, 20),
        ("sym:leaf_view", "previewFee", "Fee.previewFee", "src/Fee.sol", 5, 12),
    ]
    for sid, name, qname, fpath, ls, le in symbols:
        bundle.add("symbols", {
            "symbol_id": sid,
            "substrate": "evm_protocol",
            "file": fpath,
            "name": name,
            "qualified_name": qname,
            "kind": "function",
            "visibility": "external" if sid.startswith("sym:ep_") else "internal",
            "line_start": ls,
            "line_end": le,
            "signature": f"function {name}()",
        })
    for sid, route, line in [
        ("sym:ep_deposit", "deposit(uint256)", 10),
        ("sym:ep_withdraw", "withdraw(uint256)", 27),
        ("sym:ep_liquidate", "liquidate(address)", 47),
    ]:
        bundle.add("entrypoints", {
            "entrypoint_id": f"ep:{sid}",
            "symbol_id": sid,
            "substrate": "evm_protocol",
            "kind": "external_function",
            "route_or_selector": route,
            "auth_required": False,
            "file": "src/Router.sol",
            "line": line,
        })
    edges = [
        ("sym:ep_deposit", "sym:chokepoint_settle", "_settleAccounting"),
        ("sym:ep_withdraw", "sym:chokepoint_settle", "_settleAccounting"),
        ("sym:ep_liquidate", "sym:chokepoint_settle", "_settleAccounting"),
        ("sym:chokepoint_settle", "sym:helper_math", "mulWadDown"),
        ("sym:ep_deposit", "sym:leaf_view", "previewFee"),
    ]
    for idx, (caller, callee, cname) in enumerate(edges):
        bundle.add("call_edges", {
            "edge_id": f"e{idx}",
            "caller_symbol_id": caller,
            "callee_symbol_id": callee,
            "callee_name": cname,
            "call_kind": "internal",
            "file": "src/Router.sol",
            "line": 15 + idx,
        })
    bundle.add("state_mutations", {
        "mutation_id": "m1",
        "symbol_id": "sym:chokepoint_settle",
        "target_resource": "balances",
        "slot_or_table": "slot:2",
        "mutation_kind": "storage_write",
        "file": "src/Vault.sol",
        "line": 120,
    })
    bundle.add("external_sinks", {
        "sink_id": "sk1",
        "symbol_id": "sym:chokepoint_settle",
        "sink_kind": "erc20_transfer",
        "target": "token.transfer",
        "file": "src/Vault.sol",
        "line": 130,
    })
    bundle.validate()
    return bundle


# ── BASANOS-265: All 5 Templates & `chora.model-v1` Lowering ─────────────────


@pytest.mark.parametrize("template", sorted(ALL_CHORA_TEMPLATES))
def test_basanos_265_all_five_templates_lower_and_sweep(template: str) -> None:
    params = _template_params(template)
    model = lower_template_to_chora_model_v1(template, params)

    assert model["schema"] == CHORA_MODEL_V1_SCHEMA
    assert model["template"] == template
    assert model["provenance_policy"] == {
        "allow_caller_assumed": False,
        "halt_on_unbound": True,
    }
    if template.startswith("evm-"):
        assert model["mode"] == "discrete_step"
        assert model["numeric_domain"] == "fixed_u256"
    else:
        assert model["mode"] == "des_calendar"
        assert model["numeric_domain"] == "f64"

    sweep = run_chora_model_v1_sweep(model)
    assert sweep["zero_source_verified"] is True
    assert sweep["status"] == "model_result"
    assert sweep["reproduced"] is False
    assert sweep["trajectories_executed"] == 4000
    assert sweep["witness"] is not None
    assert sweep["witness"]["schema"] == CHORA_WITNESS_V1_SCHEMA
    assert len(sweep["witness"]["ordered_events"]) >= 2


def test_basanos_265_legacy_chora_market_lowers_to_model_v1() -> None:
    market = {
        "schema": "chora.market-v1",
        "name": "vault-lending-v1",
        "start_price": 2000.0,
        "lending": {
            "liquidation_threshold": 0.85,
            "positions": [{"collateral": 100.0, "debt": 180000.0}],
        },
        "oracle": {"heartbeat_blocks": 30, "deviation": 0.1},
        "auction": {"duration_blocks": 20},
        "liquidator": {"gas_cost": 1.0},
        "tolerated_bad_debt": 50.0,
        "horizon_blocks": 100,
    }
    model = lower_market_to_chora_model_v1(market)
    assert model["schema"] == CHORA_MODEL_V1_SCHEMA
    assert model["provenance_policy"] == {"allow_caller_assumed": False, "halt_on_unbound": True}
    assert validate_chora_model_v1(model)["status"] == "valid"


# ── BASANOS-265: Strict Zero-Source Firewall (`:8200`) ───────────────────────


@pytest.mark.parametrize(
    ("label", "snippet"),
    [
        ("solidity", "pragma solidity ^0.8.20;\ncontract Vault { function withdraw() external {} }"),
        ("rust", "pub fn settle_lease(id: u64) -> Result<(), Error> { unsafe { *ptr = 1; } Ok(()) }"),
        ("python", "def process_retry(req):\n    return req.status"),
        ("systemverilog", "module aes_tile(input logic clk); always_ff @(posedge clk) begin end endmodule"),
    ],
)
def test_basanos_265_zero_source_firewall_blocks_all_languages(label: str, snippet: str) -> None:
    params = _template_params("des-retry-storm")
    params["leaked_note"] = {"type": "str", "value": snippet, "source_kind": "ast_extracted"}
    with pytest.raises(ZeroSourceChoraViolation):
        lower_template_to_chora_model_v1("des-retry-storm", params)

    # Also verify forbidden source keys are rejected directly
    with pytest.raises(ZeroSourceChoraViolation):
        assert_zero_source_chora_payload({"parameters": {"source_code": "123"}, "label": label})


# ── BASANOS-265: Pre-Flight Provenance Gate (`unbound` & `caller_assumed`) ───


def test_basanos_265_unbound_halts_before_trajectory_zero() -> None:
    params = _template_params("lease-lock-convoy")
    params["lease_timeout_ms"] = None  # unbound!

    model = lower_template_to_chora_model_v1("lease-lock-convoy", params)
    assert model["parameters"]["lease_timeout_ms"]["status"] == "unbound"
    assert model["parameters"]["lease_timeout_ms"]["source_kind"] == "unbound"

    invoked = {"count": 0}

    def _never_called(_m: Any) -> dict[str, Any]:
        invoked["count"] += 1
        return {"status": "verified_envelope"}

    res = run_chora_model_v1_sweep(model, chora_runner=_never_called)
    assert res["status"] == "needs_parameters"
    assert res["trajectories_executed"] == 0
    assert res["missing_parameters"] == ["lease_timeout_ms"]
    assert invoked["count"] == 0


def test_basanos_265_caller_assumed_rejected_fail_closed() -> None:
    params = _template_params("token-bucket-exhaustion")
    params["refill_rate_rps"] = {
        "type": "f64",
        "value": 20.0,
        "source_kind": "caller_assumed",
    }
    model = lower_template_to_chora_model_v1("token-bucket-exhaustion", params)
    assert model["provenance_policy"]["allow_caller_assumed"] is False

    invoked = {"count": 0}

    def _never_called(_m: Any) -> dict[str, Any]:
        invoked["count"] += 1
        return {"status": "verified_envelope"}

    res = run_chora_model_v1_sweep(model, chora_runner=_never_called)
    assert res["status"] == "provenance_rejected"
    assert res["trajectories_executed"] == 0
    assert res["rejected_parameters"] == ["refill_rate_rps"]
    assert invoked["count"] == 0


# ── BASANOS-265: Witness Codecs (Foundry & HTTP) + `validated-findings.json` Gate


def test_basanos_265_witness_codecs_and_validated_findings_gate(tmp_path: Path) -> None:
    # 1. EVM witness -> Foundry Solidity test with vm.warp / vm.roll
    evm_model = lower_template_to_chora_model_v1("evm-lending", _template_params("evm-lending"))
    evm_sweep = run_chora_model_v1_sweep(evm_model)
    assert evm_sweep["status"] == "model_result"
    assert evm_sweep["reproduced"] is False

    foundry_codec = lower_witness_to_foundry_poc(
        evm_sweep["witness"],
        target_contract="LendingPool",
        output_path=tmp_path / "test" / "LendingWitness.t.sol",
    )
    assert foundry_codec["codec"] == "foundry_solidity"
    assert foundry_codec["usesVmWarp"] is True
    assert foundry_codec["usesVmRoll"] is True
    assert "vm.warp(block.timestamp +" in foundry_codec["code"]
    assert "vm.roll(block.number +" in foundry_codec["code"]
    assert (tmp_path / "test" / "LendingWitness.t.sol").is_file()

    # Bar un-reproduced model_result from validated-findings.json!
    out_dir = tmp_path / "audit_out"
    with pytest.raises(UnreproducedModelFindingError):
        assert_can_promote_to_validated_findings(evm_sweep)
    with pytest.raises(UnreproducedModelFindingError):
        verify_and_promote_chora_finding(evm_sweep, out_dir, witness_artifact=foundry_codec)
    with pytest.raises(UnreproducedModelFindingError):
        verify_and_promote_chora_finding(
            evm_sweep,
            out_dir,
            witness_artifact=foundry_codec,
            witness_executor=lambda _art: (False, "forge test failed on real target"),
        )
    assert not (out_dir / "p6_exploit_development" / "validated-findings.json").exists()

    # Now execute and succeed -> promotion succeeds!
    promoted_evm = verify_and_promote_chora_finding(
        evm_sweep,
        out_dir,
        witness_artifact=foundry_codec,
        witness_executor=lambda _art: (True, "forge test passed and reproduced bad debt"),
    )
    assert promoted_evm["reproduced"] is True
    assert promoted_evm["witnessCodec"] == "foundry_solidity"

    # 2. Non-EVM witness -> Containerized HTTP/timing replay harness
    des_model = lower_template_to_chora_model_v1("des-retry-storm", _template_params("des-retry-storm"))
    des_sweep = run_chora_model_v1_sweep(des_model)
    http_codec = lower_chora_witness(des_sweep["witness"], output_dir=tmp_path)
    assert http_codec["codec"] == "containerized_http_timing_harness"
    assert http_codec["container"]["readOnlyRootFs"] is True
    # Must be syntactically valid Python
    compile(http_codec["code"], http_codec["scriptPath"], "exec")

    # Also test explicit lower_witness_to_http_harness
    explicit_http = lower_witness_to_http_harness(
        des_sweep["witness"],
        target_base_url="http://127.0.0.1:9000",
    )
    assert "replay_witness" in explicit_http["code"]

    # Blocked before execution succeeds
    with pytest.raises(UnreproducedModelFindingError):
        verify_and_promote_chora_finding(
            des_sweep,
            out_dir,
            witness_artifact=http_codec,
            witness_executor=lambda _art: (False, "service returned 200 OK"),
        )

    # Promoted once HTTP harness reproduces the failure
    promoted_des = verify_and_promote_chora_finding(
        des_sweep,
        out_dir,
        witness_artifact=http_codec,
        witness_executor=lambda _art: (True, "containerized HTTP harness observed 429/503 collapse"),
    )
    assert promoted_des["reproduced"] is True
    assert promoted_des["witnessCodec"] == "containerized_http_timing_harness"

    vf = json.loads((out_dir / "p6_exploit_development" / "validated-findings.json").read_text(encoding="utf-8"))
    assert vf["count"] == 2
    assert all(item["reproduced"] is True for item in vf["findings"])


# ── BASANOS-265: `p1` & `p10` CPG Centrality over `chora.csr-v1` ─────────────


def test_basanos_265_p1_p4_and_p10_cpg_csr_centrality(tmp_path: Path) -> None:
    bundle = _make_cpg_bundle()
    vf_weights = {
        "sym:chokepoint_settle": 100.0,
        "sym:ep_deposit": 40.0,
        "sym:ep_withdraw": 40.0,
        "sym:ep_liquidate": 60.0,
        "sym:leaf_view": 0.1,
    }

    csr = lower_cpg_to_chora_csr_v1(bundle, value_flow_weights=vf_weights)
    assert csr["schema"] == CHORA_CSR_V1_SCHEMA
    assert csr["node_count"] == 6
    assert csr["edge_count"] == 5
    assert len(csr["row_ptr"]) == 7
    assert csr["row_ptr"][-1] == csr["edge_count"]

    solved = solve_chora_csr_v1(csr)
    assert solved["status"] == "verified_envelope"
    assert solved["zero_source_verified"] is True

    # p4 lane-briefing chokepoint ranking: _settleAccounting must outrank leaf_view
    p4_rank = rank_p4_lane_briefing_chokepoints(bundle, value_flow_weights=vf_weights, top_k=6)
    ranks_by_sym = {r["symbolId"]: r["rank"] for r in p4_rank["chokepoints"]}
    assert ranks_by_sym["sym:chokepoint_settle"] < ranks_by_sym["sym:leaf_view"]

    briefing = build_lane_briefing(
        "accounting",
        bundle,
        substrates=[SubstrateId.EVM_PROTOCOL],
        value_flow_weights=vf_weights,
        output_dir=tmp_path,
    )
    assert "csrChokepoints" in briefing
    assert briefing["csrChokepoints"][0]["symbolId"] in {"sym:chokepoint_settle", "sym:helper_math"}

    # p10 reaudit-delta blast-radius weights: changing mulWadDown propagates to all 3 entrypoints
    p10_csr = compute_p10_blast_radius_csr_weights(
        bundle,
        changed_symbols=["sym:helper_math"],
        value_flow_weights=vf_weights,
    )
    assert p10_csr["weightedBlastScore"] > 0.0
    assert len(p10_csr["rankedEntrypoints"]) == 3
    assert p10_csr["blastRadiusWeights"]["sym:chokepoint_settle"] > p10_csr["blastRadiusWeights"]["sym:leaf_view"]

    delta = run_cross_language_reaudit_delta(
        bundle,
        changed_symbols=["sym:helper_math"],
        value_flow_weights=vf_weights,
        output_dir=tmp_path,
        record_ledger=False,
    )
    assert delta["spawnedProcesses"] == 0
    assert delta["csrBlastWeights"]["weightedBlastScore"] == p10_csr["weightedBlastScore"]


# ── BASANOS-265: `p5` Exact `fixed_u256` Differential Oracle ─────────────────


def test_basanos_265_p5_fixed_u256_differential_oracle_catches_1_wei_rounding_bug() -> None:
    # Exact WAD/RAY rounding mode identities
    assert wad_mul(WAD + 1, 1, rounding="floor") == 1
    assert wad_mul(WAD + 1, 1, rounding="ceil") == 2
    assert wad_mul(WAD + (WAD // 2), 1, rounding="half_up") == 2
    assert wad_mul(WAD + (WAD // 2) - 1, 1, rounding="half_up") == 1
    assert wad_div(1, 3, rounding="floor") == WAD // 3
    assert wad_div(1, 3, rounding="ceil") == (WAD // 3) + 1
    assert ray_mul(RAY + 1, 1, rounding="ceil") == 2
    assert ray_div(1, 3, rounding="ceil") == (RAY // 3) + 1

    # Checked overflow / div-by-zero traps
    with pytest.raises(FixedU256OverflowError):
        wad_div(10, 0)
    with pytest.raises(FixedU256OverflowError):
        wad_mul(U256_MAX, U256_MAX)
    with pytest.raises(FixedU256OverflowError):
        wad_mul(-1, WAD)

    # Seeded 1-wei rounding-direction bug: Solidity/Rust impl always truncates (floor)
    # even when vault/lending protocol spec requires rounding UP (ceil) against the user!
    def buggy_solidity_math(case: dict[str, Any]) -> int:
        op = case["op"]
        a, b = int(case["a"]), int(case["b"])
        if op == "wad_mul":
            return (a * b) // WAD
        if op == "wad_div":
            return (a * WAD) // b
        if op == "ray_mul":
            return (a * b) // RAY
        if op == "ray_div":
            return (a * RAY) // b
        raise ValueError(op)

    cases = [
        {"op": "wad_mul", "a": 2 * WAD, "b": 3 * WAD, "rounding": "floor"},  # matches
        {"op": "wad_mul", "a": WAD + 1, "b": 1, "rounding": "ceil"},  # 1-wei bug: floor=1 vs ceil=2
        {"op": "wad_div", "a": 1, "b": 3, "rounding": "ceil"},  # 1-wei bug
        {"op": "ray_div", "a": 1, "b": 3, "rounding": "ceil"},  # 1-wei bug
        {"op": "ray_mul", "a": RAY + (RAY // 2), "b": 1, "rounding": "half_up"},  # 1-wei bug
    ]
    probe = fixed_u256_differential_oracle_probe(
        target_impl=buggy_solidity_math,
        cases=cases,
        target_label="solidity_vault_math",
    )
    assert probe["status"] == "diverged"
    assert probe["numericDomain"] == "fixed_u256"
    assert probe["matchedCount"] == 1
    assert probe["divergenceCount"] == 4
    assert probe["oneWeiRoundingBugCount"] == 4
    assert all(b["deltaWei"] == -1 for b in probe["oneWeiRoundingDivergences"])
    assert all(b["direction"] == "rounded_down_instead_of_up" for b in probe["oneWeiRoundingDivergences"])


# ── BASANOS-266: Alpha Compiler Tail-Risk `SimGate` & `alpha-bundle-v1` Gate ─


def _make_alpha_spec() -> dict[str, Any]:
    bundle = _make_cpg_bundle()
    return compile_alpha_spec(
        bundle,
        spec_id="alpha-arb-longtail-01",
        source_target_id="target-vault-01",
        contract_address="0x1111111111111111111111111111111111111111",
        entry_symbol="liquidate",
        entry_signature="liquidate(address)",
        chain_id=8453,
        numeraire="0x4200000000000000000000000000000000000006",
        chora_witness_ref="sha256:abcdef0123456789",
        logos_envelope={"payoff_class": "concave_quadratic"},
        min_net_profit_wei=5_000_000_000_000_000,
    )


def _metron_d330_tail_toxic_shocks() -> list[dict[str, Any]]:
    # 98 calm blocks (profitable) + 2 extreme Metron d330 gas/adverse-selection tail shocks
    shocks: list[dict[str, Any]] = []
    for i in range(98):
        shocks.append({
            "scenario_id": f"d330_calm_{i}",
            "gas_price_wei": 10_000_000_000,  # 10 gwei
            "priority_fee_wei": 1_000_000_000,
            "adverse_selection_bps": 2,
            "revert_griefed": False,
            "source_kind": "metron_attested",
        })
    # 99th-percentile gas spike + adverse selection shock -> severe negative tail PnL
    shocks.append({
        "scenario_id": "d330_gas_spike_p99",
        "gas_price_wei": 600_000_000_000,  # 600 gwei
        "priority_fee_wei": 200_000_000_000,
        "adverse_selection_bps": 120,
        "revert_griefed": False,
        "source_kind": "metron_attested",
    })
    shocks.append({
        "scenario_id": "d330_revert_grief_p100",
        "gas_price_wei": 800_000_000_000,
        "priority_fee_wei": 250_000_000_000,
        "adverse_selection_bps": 200,
        "revert_griefed": True,
        "source_kind": "metron_attested",
    })
    return shocks


def _metron_d330_safe_shocks() -> list[dict[str, Any]]:
    return [
        {
            "scenario_id": f"d330_safe_{i}",
            "gas_price_wei": 15_000_000_000 if i < 98 else 45_000_000_000,
            "priority_fee_wei": 2_000_000_000,
            "adverse_selection_bps": 3 if i < 98 else 8,
            "revert_griefed": False,
            "source_kind": "metron_attested",
        }
        for i in range(100)
    ]


def test_basanos_266_mean_positive_tail_negative_fails_simgate_and_blocks_bundle(tmp_path: Path) -> None:
    alpha_spec = _make_alpha_spec()
    strategy_metrics = {
        "spec_id": alpha_spec["spec_id"],
        "expected_gross_profit_wei": 60_000_000_000_000_000,  # 0.06 ETH gross
        "gas_used": 250_000,
        "revert_gas_used": 180_000,
        "notional_wei": 10 * WAD,
        "bribe_ratio_bps": 1000,  # 10%
    }
    toxic_shocks = _metron_d330_tail_toxic_shocks()

    model = build_alpha_tail_chora_model_v1(strategy_metrics, toxic_shocks)
    assert model["schema"] == CHORA_MODEL_V1_SCHEMA
    assert model["numeric_domain"] == "fixed_u256"
    assert model["provenance_policy"] == {"allow_caller_assumed": False, "halt_on_unbound": True}
    assert model["parameters"]["metron_d330_p99_gas_price_wei"]["source_kind"] == "metron_attested"

    simgate = evaluate_alpha_tail_simgate(strategy_metrics, toxic_shocks)
    # Profitable in mean backtest, yet negative in 99th-percentile tail!
    assert simgate["mean_pnl_wei"] > 0
    assert simgate["p99_tail_pnl_wei"] < 0
    assert simgate["cvar_99_wei"] < 0
    assert simgate["status"] == SIM_GATE_REJECTED
    assert simgate["passed"] is False
    assert "TAIL_P99_NEGATIVE" in simgate["rejection_reasons"]
    assert "TAIL_CVAR99_NEGATIVE" in simgate["rejection_reasons"]
    assert simgate["chora_witness"] is not None

    # Also verify /mev-sim funnel wrapper returns identical rejection
    funnel_sg = run_mev_sim_tail_simgate(strategy_metrics, toxic_shocks)
    assert funnel_sg["status"] == SIM_GATE_REJECTED

    # Export of alpha-bundle-v1 MUST be blocked fail-closed!
    bundle_path = tmp_path / "alpha-bundle-v1.json"
    with pytest.raises(AlphaSimGateError) as exc_info:
        export_alpha_bundle_v1(alpha_spec, simgate, output_path=bundle_path)
    assert "TAIL_P99_NEGATIVE" in exc_info.value.reasons
    assert not bundle_path.exists()

    # End-to-end compile_and_gate_alpha_bundle_v1 must also block export
    with pytest.raises(AlphaSimGateError):
        compile_and_gate_alpha_bundle_v1(
            alpha_spec,
            toxic_shocks,
            strategy_metrics=strategy_metrics,
            output_path=bundle_path,
        )
    assert not bundle_path.exists()


def test_basanos_266_tail_safe_strategy_passes_simgate_and_exports_alpha_bundle_v1(tmp_path: Path) -> None:
    alpha_spec = _make_alpha_spec()
    strategy_metrics = {
        "spec_id": alpha_spec["spec_id"],
        "expected_gross_profit_wei": 80_000_000_000_000_000,  # 0.08 ETH gross
        "gas_used": 200_000,
        "revert_gas_used": 140_000,
        "notional_wei": 5 * WAD,
        "bribe_ratio_bps": 1000,
    }
    safe_shocks = _metron_d330_safe_shocks()

    simgate = evaluate_alpha_tail_simgate(strategy_metrics, safe_shocks)
    assert simgate["status"] == SIM_GATE_PASSED
    assert simgate["passed"] is True
    assert simgate["mean_pnl_wei"] > 0
    assert simgate["p99_tail_pnl_wei"] >= 0
    assert simgate["cvar_99_wei"] >= 0

    bundle_path = tmp_path / "alpha-bundle-v1.json"
    bundle = compile_and_gate_alpha_bundle_v1(
        alpha_spec,
        safe_shocks,
        strategy_metrics=strategy_metrics,
        output_path=bundle_path,
    )
    assert bundle["schema"] == ALPHA_BUNDLE_V1_SCHEMA
    assert bundle["simgate"]["status"] == SIM_GATE_PASSED
    assert bundle["bundle_sha256"].startswith("sha256:")
    assert bundle_path.is_file()


def test_basanos_266_rejects_unattested_gas_shocks() -> None:
    bad_shocks = [
        {
            "scenario_id": "guessed_0",
            "gas_price_wei": 10_000_000_000,
            "source_kind": "caller_assumed",
        }
    ]
    with pytest.raises(ValueError, match="metron_attested"):
        evaluate_alpha_tail_simgate({"expected_gross_profit_wei": WAD}, bad_shocks)
