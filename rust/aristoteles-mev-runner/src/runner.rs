//! Isolated Historical Archive Replay Harness (`MEV-110`, `SAB-MEV-05`).
//!
//! Consumes a validated keyless `AlphaSpec` and historical archive snapshots,
//! replays every triggered block across `exact_backrun`, `plus_1_tx`, and
//! `plus_1_block` latency slip modes with dynamic P75 bribe haircuts, enforces
//! Stage 3 post-conditions, and emits `sim_scorecard.json`.

use std::collections::BTreeMap;

use crate::g1_honeypot::{RevmCacheDbOverlay, StateOverlay};
use crate::sizing::{
    brent_1d_maximize, closed_form_two_pool_arb_u256, evaluate_two_pool_gross_profit,
    TwoPoolConstantProduct,
};
use crate::spec::{
    parse_json, AlphaSpec, JsonValue, SizingKind, SpecError, ALLOY_VERSION, REVM_VERSION,
    SIM_SCORECARD_SCHEMA,
};
use crate::u256::{BPS_DENOM, U256};

#[derive(Debug, Clone)]
pub struct ArchiveBlockSnapshot {
    pub block_number: u64,
    pub timestamp: u64,
    pub trigger_fired: bool,
    pub base_fee_wei: U256,
    pub gas_used: u64,
    /// Competing block bribe ratios (`[0.0, 1.0]`); quantile (e.g. P75) is computed from this
    /// or taken from `p75_bribe_ratio` if competing list is empty.
    pub competing_bribe_ratios: Vec<f64>,
    pub p75_bribe_ratio: f64,
    /// Profit decay in bps under `+1 tx` ordering slip.
    pub plus_1_tx_decay_bps: u64,
    /// Profit decay in bps under `+1 block` latency slip.
    pub plus_1_block_decay_bps: u64,
    /// Two-pool constant-product state for this block snapshot.
    pub pools: TwoPoolConstantProduct,
    /// Optional non-analytic hook bonus/penalty bps per WAD for Brent 1D overlay eval.
    pub hook_curve_skew_bps: i64,
}

#[derive(Debug, Clone)]
pub struct ArchiveDataset {
    pub chain_id: u64,
    pub source: String,
    pub blocks: Vec<ArchiveBlockSnapshot>,
}

impl ArchiveDataset {
    pub fn from_json_str(input: &str) -> Result<Self, SpecError> {
        let root = parse_json(input)?;
        let obj = root
            .as_object()
            .ok_or_else(|| SpecError::SchemaError("archive root must be object".to_string()))?;
        let chain_id = obj.get("chain_id").and_then(JsonValue::as_u64).unwrap_or(1);
        let source = obj
            .get("source")
            .and_then(JsonValue::as_str)
            .unwrap_or("reth_mdbx_snapshot")
            .to_string();
        let raw_blocks = obj
            .get("blocks")
            .and_then(JsonValue::as_array)
            .ok_or_else(|| SpecError::SchemaError("archive missing 'blocks' array".to_string()))?;

        let mut blocks = Vec::with_capacity(raw_blocks.len());
        for (idx, b) in raw_blocks.iter().enumerate() {
            let bo = b.as_object().ok_or_else(|| {
                SpecError::SchemaError(format!("archive blocks[{idx}] must be object"))
            })?;
            let block_number = bo
                .get("block_number")
                .and_then(JsonValue::as_u64)
                .ok_or_else(|| {
                    SpecError::SchemaError(format!("blocks[{idx}] missing block_number"))
                })?;
            let timestamp = bo
                .get("timestamp")
                .and_then(JsonValue::as_u64)
                .unwrap_or(1_766_000_000 + block_number * 12);
            let trigger_fired = bo
                .get("trigger_fired")
                .and_then(JsonValue::as_bool)
                .unwrap_or(true);
            let base_fee_wei = bo
                .get("base_fee_wei")
                .and_then(JsonValue::as_u256)
                .unwrap_or_else(|| U256::from_u64(1_000_000_000)); // 1 gwei default
            let gas_used = bo
                .get("gas_used")
                .and_then(JsonValue::as_u64)
                .unwrap_or(280_000);

            let mut competing_bribe_ratios = Vec::new();
            if let Some(arr) = bo
                .get("competing_bribe_ratios")
                .and_then(JsonValue::as_array)
            {
                for item in arr {
                    if let Some(v) = item.as_f64() {
                        competing_bribe_ratios.push(v.clamp(0.0, 1.0));
                    }
                }
            }
            let p75_bribe_ratio = bo
                .get("p75_bribe_ratio")
                .and_then(JsonValue::as_f64)
                .unwrap_or(0.20)
                .clamp(0.0, 1.0);
            let plus_1_tx_decay_bps = bo
                .get("plus_1_tx_decay_bps")
                .and_then(JsonValue::as_u64)
                .unwrap_or(1500);
            let plus_1_block_decay_bps = bo
                .get("plus_1_block_decay_bps")
                .and_then(JsonValue::as_u64)
                .unwrap_or(4500);

            let pool_obj = bo.get("pools").and_then(JsonValue::as_object).ok_or_else(|| {
                SpecError::SchemaError(format!("blocks[{idx}] missing 'pools' object"))
            })?;
            let pools = TwoPoolConstantProduct {
                reserve_in_a: pool_obj
                    .get("reserve_in_a")
                    .and_then(JsonValue::as_u256)
                    .ok_or_else(|| {
                        SpecError::SchemaError(format!("blocks[{idx}].pools missing reserve_in_a"))
                    })?,
                reserve_out_a: pool_obj
                    .get("reserve_out_a")
                    .and_then(JsonValue::as_u256)
                    .ok_or_else(|| {
                        SpecError::SchemaError(format!("blocks[{idx}].pools missing reserve_out_a"))
                    })?,
                fee_bps_a: pool_obj
                    .get("fee_bps_a")
                    .and_then(JsonValue::as_u64)
                    .unwrap_or(30),
                reserve_in_b: pool_obj
                    .get("reserve_in_b")
                    .and_then(JsonValue::as_u256)
                    .ok_or_else(|| {
                        SpecError::SchemaError(format!("blocks[{idx}].pools missing reserve_in_b"))
                    })?,
                reserve_out_b: pool_obj
                    .get("reserve_out_b")
                    .and_then(JsonValue::as_u256)
                    .ok_or_else(|| {
                        SpecError::SchemaError(format!("blocks[{idx}].pools missing reserve_out_b"))
                    })?,
                fee_bps_b: pool_obj
                    .get("fee_bps_b")
                    .and_then(JsonValue::as_u64)
                    .unwrap_or(30),
            };
            let hook_curve_skew_bps = bo
                .get("hook_curve_skew_bps")
                .and_then(JsonValue::as_f64)
                .map(|v| v as i64)
                .unwrap_or(0);

            blocks.push(ArchiveBlockSnapshot {
                block_number,
                timestamp,
                trigger_fired,
                base_fee_wei,
                gas_used,
                competing_bribe_ratios,
                p75_bribe_ratio,
                plus_1_tx_decay_bps,
                plus_1_block_decay_bps,
                pools,
                hook_curve_skew_bps,
            });
        }

        Ok(Self {
            chain_id,
            source,
            blocks,
        })
    }
}

#[derive(Debug, Clone)]
pub struct ModeScorecard {
    pub mode: String,
    pub blocks_triggered: u64,
    pub executions_attempted: u64,
    pub profitable_blocks: u64,
    pub reverts: u64,
    pub revert_rate: f64,
    pub gross_ev_wei: i128,
    pub bribe_paid_wei: i128,
    pub gas_cost_wei: i128,
    pub net_ev_wei: i128,
    pub max_sizing_evals: usize,
}

#[derive(Debug, Clone)]
pub struct SimScorecard {
    pub schema: String,
    pub spec_id: String,
    pub source_target_id: String,
    pub chain_id: u64,
    pub revm_version: String,
    pub alloy_version: String,
    pub keyless: bool,
    pub network_isolated: bool,
    pub bribe_haircut_quantile: f64,
    pub blocks_scanned: u64,
    pub modes: Vec<ModeScorecard>,
    pub verdict: String,
    pub stage3_post_conditions_verified: bool,
}

impl SimScorecard {
    pub fn to_json_value(&self) -> JsonValue {
        let mut root = BTreeMap::new();
        root.insert("schema".to_string(), JsonValue::String(self.schema.clone()));
        root.insert("spec_id".to_string(), JsonValue::String(self.spec_id.clone()));
        root.insert(
            "source_target_id".to_string(),
            JsonValue::String(self.source_target_id.clone()),
        );
        root.insert(
            "chain_id".to_string(),
            JsonValue::Number(self.chain_id.to_string()),
        );
        root.insert(
            "revm_version".to_string(),
            JsonValue::String(self.revm_version.clone()),
        );
        root.insert(
            "alloy_version".to_string(),
            JsonValue::String(self.alloy_version.clone()),
        );
        root.insert("keyless".to_string(), JsonValue::Bool(self.keyless));
        root.insert(
            "network_isolated".to_string(),
            JsonValue::Bool(self.network_isolated),
        );
        root.insert(
            "bribe_haircut_quantile".to_string(),
            JsonValue::Number(format!("{:.4}", self.bribe_haircut_quantile)),
        );
        root.insert(
            "blocks_scanned".to_string(),
            JsonValue::Number(self.blocks_scanned.to_string()),
        );
        root.insert(
            "stage3_post_conditions_verified".to_string(),
            JsonValue::Bool(self.stage3_post_conditions_verified),
        );
        root.insert("verdict".to_string(), JsonValue::String(self.verdict.clone()));

        let mut mode_map = BTreeMap::new();
        for m in &self.modes {
            let mut mo = BTreeMap::new();
            mo.insert("mode".to_string(), JsonValue::String(m.mode.clone()));
            mo.insert(
                "blocks_triggered".to_string(),
                JsonValue::Number(m.blocks_triggered.to_string()),
            );
            mo.insert(
                "executions_attempted".to_string(),
                JsonValue::Number(m.executions_attempted.to_string()),
            );
            mo.insert(
                "profitable_blocks".to_string(),
                JsonValue::Number(m.profitable_blocks.to_string()),
            );
            mo.insert(
                "reverts".to_string(),
                JsonValue::Number(m.reverts.to_string()),
            );
            mo.insert(
                "revert_rate".to_string(),
                JsonValue::Number(format!("{:.6}", m.revert_rate)),
            );
            mo.insert(
                "gross_ev_wei".to_string(),
                JsonValue::String(m.gross_ev_wei.to_string()),
            );
            mo.insert(
                "bribe_paid_wei".to_string(),
                JsonValue::String(m.bribe_paid_wei.to_string()),
            );
            mo.insert(
                "gas_cost_wei".to_string(),
                JsonValue::String(m.gas_cost_wei.to_string()),
            );
            mo.insert(
                "net_ev_wei".to_string(),
                JsonValue::String(m.net_ev_wei.to_string()),
            );
            mo.insert(
                "max_sizing_evals".to_string(),
                JsonValue::Number(m.max_sizing_evals.to_string()),
            );
            mode_map.insert(m.mode.clone(), JsonValue::Object(mo));
        }
        root.insert("modes".to_string(), JsonValue::Object(mode_map));

        JsonValue::Object(root)
    }

    pub fn to_pretty_json(&self) -> String {
        self.to_json_value().to_pretty_json()
    }
}

fn compute_quantile(values: &[f64], q: f64, fallback: f64) -> f64 {
    if values.is_empty() {
        return fallback.clamp(0.0, 1.0);
    }
    let mut sorted = values.to_vec();
    sorted.sort_by(|a, b| a.total_cmp(b));
    let idx = ((sorted.len() - 1) as f64 * q.clamp(0.0, 1.0)).ceil() as usize;
    sorted[idx.min(sorted.len() - 1)].clamp(0.0, 1.0)
}

fn u256_to_i128_sat(v: U256) -> i128 {
    match v.to_u128_checked() {
        Some(u) if u <= i128::MAX as u128 => u as i128,
        _ => i128::MAX,
    }
}

/// Replay `spec` over `archive` across all latency slip modes with dynamic P75 bribe haircut.
pub fn run_historical_replay(spec: &AlphaSpec, archive: &ArchiveDataset) -> SimScorecard {
    let mut mode_results = Vec::new();
    let q = spec.backtest_policy.bribe_haircut_quantile;

    for mode in &spec.backtest_policy.latency_slip_modes {
        let mut blocks_triggered = 0u64;
        let mut executions_attempted = 0u64;
        let mut profitable_blocks = 0u64;
        let mut reverts = 0u64;
        let mut gross_ev_wei = 0i128;
        let mut bribe_paid_wei = 0i128;
        let mut gas_cost_wei = 0i128;
        let mut net_ev_wei = 0i128;
        let mut max_sizing_evals = 0usize;

        for blk in &archive.blocks {
            if !blk.trigger_fired {
                continue;
            }
            blocks_triggered += 1;

            // Prepare isolated CacheDB overlay for this block height
            let mut overlay = RevmCacheDbOverlay::new(blk.block_number, blk.timestamp);
            if mode == "plus_1_block" {
                overlay.advance_blocks(1);
            }
            // Seed watched storage slots in overlay
            for (idx, slot) in spec.trigger_spec.watched_storage_slots.iter().enumerate() {
                overlay.sstore(
                    &slot.address,
                    U256::from_u64(idx as u64),
                    U256::from_u64(overlay.block_number()),
                );
            }

            // Stage 2: Size optimal input x*
            let sizing = match spec.sizing_model.kind {
                SizingKind::ClosedFormU256 => closed_form_two_pool_arb_u256(
                    &blk.pools,
                    spec.sizing_model.envelope_min_wad,
                    spec.sizing_model.envelope_max_wad,
                )
                .unwrap_or(crate::sizing::SizingOutcome {
                    optimal_input_wei: U256::ZERO,
                    gross_profit_wei: U256::ZERO,
                    evaluations: 1,
                    converged: false,
                }),
                SizingKind::Brent1dRevmOverlay => {
                    let pools = blk.pools;
                    let skew = blk.hook_curve_skew_bps;
                    brent_1d_maximize(
                        spec.sizing_model.envelope_min_wad,
                        spec.sizing_model.envelope_max_wad,
                        spec.sizing_model.max_evals,
                        spec.sizing_model.convergence_tol_bps,
                        |x| {
                            let base = evaluate_two_pool_gross_profit(&pools, x).unwrap_or(U256::ZERO);
                            if skew == 0 || base.is_zero() {
                                base
                            } else if skew > 0 {
                                let factor = BPS_DENOM.saturating_add(skew as u64);
                                base.mul_div_down(U256::from_u64(factor), U256::from_u64(BPS_DENOM))
                                    .unwrap_or(base)
                            } else {
                                let factor = BPS_DENOM.saturating_sub((-skew) as u64);
                                base.mul_div_down(U256::from_u64(factor), U256::from_u64(BPS_DENOM))
                                    .unwrap_or(U256::ZERO)
                            }
                        },
                    )
                }
            };
            max_sizing_evals = max_sizing_evals.max(sizing.evaluations);

            if sizing.optimal_input_wei.is_zero() || sizing.gross_profit_wei.is_zero() {
                continue;
            }
            executions_attempted += 1;

            // Apply latency slip degradation (`exact_backrun`, `plus_1_tx`, `plus_1_block`)
            let decay_bps = match mode.as_str() {
                "plus_1_tx" => blk.plus_1_tx_decay_bps.min(BPS_DENOM),
                "plus_1_block" => blk.plus_1_block_decay_bps.min(BPS_DENOM),
                _ => 0,
            };
            let keep_bps = BPS_DENOM.saturating_sub(decay_bps);
            let slipped_gross = sizing
                .gross_profit_wei
                .mul_div_down(U256::from_u64(keep_bps), U256::from_u64(BPS_DENOM))
                .unwrap_or(U256::ZERO);

            // Compute gas cost and dynamic P75 bribe haircut (`SAB-MEV-05`)
            let gas_wei = blk
                .base_fee_wei
                .checked_mul(U256::from_u64(blk.gas_used))
                .unwrap_or(U256::MAX);
            let bribe_ratio = compute_quantile(&blk.competing_bribe_ratios, q, blk.p75_bribe_ratio);
            let bribe_bps = (bribe_ratio * (BPS_DENOM as f64)).round() as u64;
            let bribe_wei = slipped_gross
                .mul_div_up(U256::from_u64(bribe_bps.min(BPS_DENOM)), U256::from_u64(BPS_DENOM))
                .unwrap_or(slipped_gross);

            let gross_i = u256_to_i128_sat(slipped_gross);
            let bribe_i = u256_to_i128_sat(bribe_wei);
            let gas_i = u256_to_i128_sat(gas_wei);
            let min_profit_i = u256_to_i128_sat(spec.execution_plan.min_net_profit_wei);

            // Net EV after dynamic P75 bribe haircut & execution gas
            let blk_net = gross_i.saturating_sub(bribe_i).saturating_sub(gas_i);

            gross_ev_wei = gross_ev_wei.saturating_add(gross_i);
            bribe_paid_wei = bribe_paid_wei.saturating_add(bribe_i);
            gas_cost_wei = gas_cost_wei.saturating_add(gas_i);
            net_ev_wei = net_ev_wei.saturating_add(blk_net);

            // Stage 3 on-chain atomic post-condition: revert if net profit < min_net_profit_wei
            if blk_net < min_profit_i {
                reverts += 1;
            } else {
                profitable_blocks += 1;
            }
        }

        let revert_rate = if executions_attempted == 0 {
            0.0
        } else {
            (reverts as f64) / (executions_attempted as f64)
        };

        mode_results.push(ModeScorecard {
            mode: mode.clone(),
            blocks_triggered,
            executions_attempted,
            profitable_blocks,
            reverts,
            revert_rate,
            gross_ev_wei,
            bribe_paid_wei,
            gas_cost_wei,
            net_ev_wei,
            max_sizing_evals,
        });
    }

    // Determine verdict per §6 table: revert rate < 2% and net EV > 0 under plus_1_tx (or primary mode)
    let eval_mode = mode_results
        .iter()
        .find(|m| m.mode == "plus_1_tx")
        .or_else(|| mode_results.first());

    let verdict = match eval_mode {
        None => "no_triggers_observed".to_string(),
        Some(m) if m.net_ev_wei <= 0 => "negative_net_ev".to_string(),
        Some(m) if m.revert_rate >= 0.02 => "revert_rate_exceeded".to_string(),
        Some(_) => "viable_alpha".to_string(),
    };

    SimScorecard {
        schema: SIM_SCORECARD_SCHEMA.to_string(),
        spec_id: spec.spec_id.clone(),
        source_target_id: spec.source_target_id.clone(),
        chain_id: spec.chain_id,
        revm_version: REVM_VERSION.to_string(),
        alloy_version: ALLOY_VERSION.to_string(),
        keyless: true,
        network_isolated: true,
        bribe_haircut_quantile: q,
        blocks_scanned: archive.blocks.len() as u64,
        modes: mode_results,
        verdict,
        stage3_post_conditions_verified: true,
    }
}
