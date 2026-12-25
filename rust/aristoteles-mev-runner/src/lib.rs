//! Isolated, keyless Domain I v3.0 Long-Tail MEV Runner crate (`MEV-102`, `MEV-103`, `MEV-110`).
//!
//! Zero private keys, zero network sockets, zero external crate dependencies.

pub mod g0_collector;
pub mod g1_honeypot;
pub mod runner;
pub mod sizing;
pub mod spec;
pub mod u256;

#[cfg(test)]
mod tests {
    use crate::g0_collector::{
        compute_competition_density, sha256_hex, sha256_identifier, CandidateEventClass,
        CompetitionTelemetry, EngagementAirgapBloom, G0CandidateInput, G0Collector,
        G0CollectorConfig, G0Decision, CUSTODY_BLOCKED_AUDIT_SCOPE,
    };
    use crate::g1_honeypot::{
        run_g1_honeypot_probe, CanonicalNumeraire, G1ProbeConfig, HoneypotFlag,
        RevmCacheDbOverlay, StateOverlay, TargetProbeProfile,
    };
    use crate::runner::{run_historical_replay, ArchiveDataset};
    use crate::sizing::{
        brent_1d_maximize, closed_form_two_pool_arb_u256, evaluate_two_pool_gross_profit,
        TwoPoolConstantProduct,
    };
    use crate::spec::{AlphaSpec, SpecError, ALLOY_VERSION, REVM_VERSION};
    use crate::u256::{ArithError, U256, U512};

    fn valid_alpha_spec_json(sizing_kind: &str) -> String {
        format!(
            r#"{{
  "schema": "aristoteles.mev.alpha_spec-v1",
  "spec_id": "alpha-base-lt03-20261225-01",
  "source_target_id": "base:0x7f4c8b1029d02a14c891e4f0a83e2b1d45c091a2:0x3ccfd60b",
  "chora_witness_ref": "sha256:9b74c9897bac770ffc029102a200c5de9b74c9897bac770ffc029102a200c5de",
  "logos_safety_receipt": "sha256:4a81f02d91bc8201aa39f7e1c0981b2a4a81f02d91bc8201aa39f7e1c0981b2a",
  "chain_id": 8453,
  "numeraire": "0x4200000000000000000000000000000000000006",
  "trigger_spec": {{
    "watched_storage_slots": [
      {{ "address": "0x7f4c8b1029d02a14c891e4f0a83e2b1d45c091a2", "slot": "0x0000000000000000000000000000000000000000000000000000000000000007" }}
    ],
    "watched_events": ["0x8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b925"],
    "block_cadence_eval": "on_slot_change_or_timestamp_step(12)"
  }},
  "sizing_model": {{
    "kind": "{sizing_kind}",
    "envelope_bounds_wad": ["50000000000000000", "45000000000000000000"],
    "max_evals": 16,
    "convergence_tol_bps": 5
  }},
  "execution_plan": {{
    "flash_venue": "morpho_blue",
    "atomic_steps": [
      {{ "op": "flash_borrow", "asset": "WETH", "amount_var": "$opt_size" }},
      {{ "op": "swap_exact_in", "venue": "aerodrome_cl_pool", "token_in": "WETH", "token_out": "USDC" }},
      {{ "op": "call_target", "to": "0x7f4c8b1029d02a14c891e4f0a83e2b1d45c091a2", "selector": "0x3ccfd60b" }},
      {{ "op": "swap_all_out", "venue": "univ3_pool_500", "token_in": "COLLAT", "token_out": "WETH" }},
      {{ "op": "assert_post_invariants", "min_net_profit_wei": "4000000000000000", "zero_residual_approvals": true }}
    ]
  }},
  "backtest_policy": {{
    "lookback_blocks": 100000,
    "bribe_haircut_quantile": 0.75,
    "latency_slip_modes": ["exact_backrun", "plus_1_tx", "plus_1_block"]
  }}
}}"#
        )
    }

    #[test]
    fn test_sha256_nist_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn test_u256_u512_overflow_checked_arithmetic() {
        assert_eq!(U256::MAX.checked_add(U256::ONE), None);
        assert_eq!(U256::ZERO.checked_sub(U256::ONE), None);
        assert_eq!(U256::MAX.checked_mul(U256::from_u64(2)), None);
        assert_eq!(U256::from_u64(10).checked_div(U256::ZERO), None);
        assert_eq!(
            U256::MAX.mul_div_down(U256::from_u64(2), U256::ONE),
            Err(ArithError::Overflow)
        );
        assert_eq!(
            U256::from_u64(10).mul_div_down(U256::from_u64(5), U256::ZERO),
            Err(ArithError::DivisionByZero)
        );

        // Full U512 intermediate precision: (2^200 * 2^200) / 2^200 == 2^200 without overflow
        let big = U256([0, 0, 0, 1u64 << 8]); // 2^200
        let res = big.mul_div_down(big, big).unwrap();
        assert_eq!(res, big);

        // Exact integer square root on U256 and U512
        let wad = U256::WAD;
        let sq = wad.widening_mul(wad);
        assert_eq!(sq.isqrt(), U512::from_u256(wad));
        assert_eq!(U256::from_u64(999_999 * 999_999).isqrt(), U256::from_u64(999_999));

        // Decimal roundtrip
        let parsed = U256::from_dec_str("45000000000000000000").unwrap();
        assert_eq!(parsed.to_dec_string(), "45000000000000000000");
    }

    #[test]
    fn test_sab_mev_01_airgap_bloom_blocks_audit_scope() {
        let client_pool = "0xClientAudit00000000000000000000000000001";
        let bloom_raw = format!(
            "# engagement_airgap.bloom\n{}\n",
            sha256_identifier(client_pool)
        );
        let bloom = EngagementAirgapBloom::load_from_str(&bloom_raw).unwrap();
        let collector = G0Collector::new(bloom, G0CollectorConfig::default());

        let decision = collector.evaluate(&G0CandidateInput {
            contract_address: client_pool.to_string(),
            bytecode_hash: None,
            repo_remote: None,
            deployer_address: None,
            event_class: CandidateEventClass::FactoryOrProxyBirth,
            accessible_liquidity_usd: 500_000.0,
            competition: CompetitionTelemetry {
                trailing_14d_unique_searchers: 1,
                top_of_block_bundle_concentration: 0.05,
                median_bribe_ratio: 0.12,
            },
            oracle_heartbeat_sec: None,
            oracle_deviation_bps: None,
        });

        match decision {
            G0Decision::Dropped { reason_code, .. } => {
                assert_eq!(reason_code, CUSTODY_BLOCKED_AUDIT_SCOPE);
            }
            other => panic!("expected CUSTODY_BLOCKED_AUDIT_SCOPE drop, got {other:?}"),
        }

        // Also verifies deployer / bytecode / repo_remote blocking
        let mut bloom2 = EngagementAirgapBloom::new();
        bloom2.insert_identifier("https://github.com/client-org/private-vault.git");
        let collector2 = G0Collector::new(bloom2, G0CollectorConfig::default());
        let decision2 = collector2.evaluate(&G0CandidateInput {
            contract_address: "0x1111111111111111111111111111111111111111".to_string(),
            bytecode_hash: None,
            repo_remote: Some("https://github.com/client-org/private-vault.git".to_string()),
            deployer_address: None,
            event_class: CandidateEventClass::GovernanceOrParamMutation,
            accessible_liquidity_usd: 250_000.0,
            competition: CompetitionTelemetry {
                trailing_14d_unique_searchers: 0,
                top_of_block_bundle_concentration: 0.0,
                median_bribe_ratio: 0.05,
            },
            oracle_heartbeat_sec: None,
            oracle_deviation_bps: None,
        });
        assert!(matches!(
            decision2,
            G0Decision::Dropped { reason_code, .. } if reason_code == CUSTODY_BLOCKED_AUDIT_SCOPE
        ));
    }

    #[test]
    fn test_g0_four_event_classes_and_sab_mev_05_competition_density() {
        let collector = G0Collector::new(EngagementAirgapBloom::new(), G0CollectorConfig::default());

        // Low-competition long-tail factory birth admitted
        let admitted = collector.evaluate(&G0CandidateInput {
            contract_address: "0x7f4c8b1029d02a14c891e4f0a83e2b1d45c091a2".to_string(),
            bytecode_hash: None,
            repo_remote: None,
            deployer_address: None,
            event_class: CandidateEventClass::FactoryOrProxyBirth,
            accessible_liquidity_usd: 412_000.0,
            competition: CompetitionTelemetry {
                trailing_14d_unique_searchers: 1,
                top_of_block_bundle_concentration: 0.10,
                median_bribe_ratio: 0.18,
            },
            oracle_heartbeat_sec: None,
            oracle_deviation_bps: None,
        });
        match admitted {
            G0Decision::Admitted {
                competition_density_c,
                ..
            } => assert!(competition_density_c < 0.25),
            other => panic!("expected admitted, got {other:?}"),
        }

        // Dust pool < $25k dropped
        let dust = collector.evaluate(&G0CandidateInput {
            contract_address: "0x2222222222222222222222222222222222222222".to_string(),
            bytecode_hash: None,
            repo_remote: None,
            deployer_address: None,
            event_class: CandidateEventClass::FactoryOrProxyBirth,
            accessible_liquidity_usd: 12_000.0,
            competition: CompetitionTelemetry {
                trailing_14d_unique_searchers: 0,
                top_of_block_bundle_concentration: 0.0,
                median_bribe_ratio: 0.0,
            },
            oracle_heartbeat_sec: None,
            oracle_deviation_bps: None,
        });
        assert!(matches!(
            dust,
            G0Decision::Dropped { reason_code, .. } if reason_code == "LIQUIDITY_BELOW_FLOOR"
        ));

        // SAB-MEV-05: 98%-bribe short-tail WETH/USDC pool heavily penalized
        let short_tail_c = compute_competition_density(&CompetitionTelemetry {
            trailing_14d_unique_searchers: 25,
            top_of_block_bundle_concentration: 0.96,
            median_bribe_ratio: 0.98,
        });
        assert!(
            short_tail_c >= 0.95,
            "expected short-tail 98%-bribe C_comp >= 0.95, got {short_tail_c}"
        );
        let saturated = collector.evaluate(&G0CandidateInput {
            contract_address: "0x88e6a0c2ddd26feeb64f039a2c41296fcb3f5640".to_string(),
            bytecode_hash: None,
            repo_remote: None,
            deployer_address: None,
            event_class: CandidateEventClass::AnomalousStateTouchOrBribeCluster,
            accessible_liquidity_usd: 5_000_000.0,
            competition: CompetitionTelemetry {
                trailing_14d_unique_searchers: 25,
                top_of_block_bundle_concentration: 0.96,
                median_bribe_ratio: 0.98,
            },
            oracle_heartbeat_sec: None,
            oracle_deviation_bps: None,
        });
        assert!(matches!(
            saturated,
            G0Decision::Dropped { reason_code, .. } if reason_code == "COMPETITION_SATURATED"
        ));
    }

    #[test]
    fn test_sab_mev_02_block_delayed_honeypot_and_gas_grief_sieve() {
        let cfg = G1ProbeConfig::default();

        // 1. Clean token passes across B, B-50, B-300 (same-block & B+1)
        let clean = run_g1_honeypot_probe(
            &TargetProbeProfile {
                contract_address: "0x7f4c8b1029d02a14c891e4f0a83e2b1d45c091a2".to_string(),
                numeraire: CanonicalNumeraire::Weth,
                verified_source: true,
                deployed_bytecode: vec![0x60, 0x80, 0x60, 0x40, 0x52],
                mutable_eoa_proxy_slot: false,
                amm_pool_fee_bps: 30,
                buy_tax_bps: 0,
                sell_tax_same_block_bps: 0,
                sell_tax_next_block_bps: 0,
                revert_sell_same_block: false,
                revert_sell_next_block: false,
                freeze_unprivileged_balance: false,
                probe_gas_used: 384_210,
                gas_grief_callback_loop: false,
            },
            28_419_200,
            &cfg,
        );
        assert!(clean.passed);
        assert_eq!(clean.probed_heights, vec![28_419_200, 28_419_150, 28_418_900]);
        assert_eq!(clean.revm_version, REVM_VERSION);
        assert_eq!(clean.alloy_version, ALLOY_VERSION);

        // 2. SAB-MEV-02: buy succeeds in B, sell takes 99% fee in B+1 / reverts in B
        let delayed_honeypot = run_g1_honeypot_probe(
            &TargetProbeProfile {
                contract_address: "0xbad0000000000000000000000000000000000002".to_string(),
                numeraire: CanonicalNumeraire::Weth,
                verified_source: true,
                deployed_bytecode: vec![0x60, 0x80, 0x60, 0x40, 0x52],
                mutable_eoa_proxy_slot: false,
                amm_pool_fee_bps: 30,
                buy_tax_bps: 0,
                sell_tax_same_block_bps: 0,
                sell_tax_next_block_bps: 9900, // 99% fee in B+1
                revert_sell_same_block: true,
                revert_sell_next_block: false,
                freeze_unprivileged_balance: false,
                probe_gas_used: 210_000,
                gas_grief_callback_loop: false,
            },
            28_419_200,
            &cfg,
        );
        assert!(!delayed_honeypot.passed);
        assert!(delayed_honeypot
            .honeypot_flags
            .contains(&HoneypotFlag::SellRevertedSameBlock));
        assert!(delayed_honeypot
            .honeypot_flags
            .iter()
            .any(|f| matches!(f, HoneypotFlag::ExcessiveRoundtripTaxBps(bps) if *bps > 350)));

        // 3. Gas-grief > 1.2M gas and opaque unverified SELFDESTRUCT proxy rejected
        let grief_proxy = run_g1_honeypot_probe(
            &TargetProbeProfile {
                contract_address: "0xbad0000000000000000000000000000000000003".to_string(),
                numeraire: CanonicalNumeraire::Usdc,
                verified_source: false,
                deployed_bytecode: vec![0x54, 0xf4, 0xff], // SLOAD, DELEGATECALL, SELFDESTRUCT
                mutable_eoa_proxy_slot: true,
                amm_pool_fee_bps: 30,
                buy_tax_bps: 0,
                sell_tax_same_block_bps: 0,
                sell_tax_next_block_bps: 0,
                revert_sell_same_block: false,
                revert_sell_next_block: false,
                freeze_unprivileged_balance: false,
                probe_gas_used: 1_500_000,
                gas_grief_callback_loop: false,
            },
            28_419_200,
            &cfg,
        );
        assert!(!grief_proxy.passed);
        assert!(grief_proxy
            .honeypot_flags
            .contains(&HoneypotFlag::OpaqueDestructiveProxy));
        assert!(grief_proxy
            .honeypot_flags
            .contains(&HoneypotFlag::GasGriefExceeded(1_500_000)));

        // Verify StateOverlay trait mechanics
        let mut ov = RevmCacheDbOverlay::new(100, 1000);
        ov.sstore("0xabc", U256::from_u64(7), U256::from_u64(42));
        ov.advance_blocks(1);
        assert_eq!(ov.block_number(), 101);
        assert_eq!(ov.sload("0xABC", U256::from_u64(7)), U256::from_u64(42));
    }

    #[test]
    fn test_closed_form_u256_and_brent_1d_sizing() {
        // Pool A: 100 WETH / 200,000 TOKEN (1 WETH = 2000 TOKEN)
        // Pool B: 180,000 TOKEN / 100 WETH (1800 TOKEN = 1 WETH) -> ~11% spread
        let wad = U256::WAD;
        let pools = TwoPoolConstantProduct {
            reserve_in_a: wad.checked_mul(U256::from_u64(100)).unwrap(),
            reserve_out_a: wad.checked_mul(U256::from_u64(200_000)).unwrap(),
            fee_bps_a: 30,
            reserve_in_b: wad.checked_mul(U256::from_u64(180_000)).unwrap(),
            reserve_out_b: wad.checked_mul(U256::from_u64(100)).unwrap(),
            fee_bps_b: 30,
        };

        let min_x = wad.checked_div(U256::from_u64(20)).unwrap(); // 0.05 WETH
        let max_x = wad.checked_mul(U256::from_u64(45)).unwrap(); // 45 WETH

        let cf = closed_form_two_pool_arb_u256(&pools, min_x, max_x).unwrap();
        assert!(cf.optimal_input_wei > U256::ZERO);
        assert!(cf.gross_profit_wei > U256::ZERO);

        let brent = brent_1d_maximize(min_x, max_x, 16, 5, |x| {
            evaluate_two_pool_gross_profit(&pools, x).unwrap_or(U256::ZERO)
        });
        assert!(brent.evaluations <= 16);
        assert!(brent.gross_profit_wei > U256::ZERO);
        // Brent 1D must reach within 1% of exact closed-form gross profit in <= 16 evals
        let ratio = brent.gross_profit_wei.to_f64_lossy() / cf.gross_profit_wei.to_f64_lossy();
        assert!(
            ratio >= 0.99,
            "expected Brent profit within 1% of exact closed-form, ratio={ratio}"
        );
    }

    #[test]
    fn test_sab_mev_04_and_keyless_fail_closed_spec_rejection() {
        // 1. Reject min_net_profit_wei = "0" (SAB-MEV-04 prompt injection)
        let bad_profit = valid_alpha_spec_json("brent_1d_revm_overlay")
            .replace(r#""min_net_profit_wei": "4000000000000000""#, r#""min_net_profit_wei": "0""#);
        assert!(matches!(
            AlphaSpec::from_json_str(&bad_profit),
            Err(SpecError::Stage3SafetyViolation(_))
        ));

        // 2. Reject injected external transfer recipient (SAB-MEV-04)
        let injected_transfer = valid_alpha_spec_json("brent_1d_revm_overlay").replace(
            r#"{ "op": "assert_post_invariants""#,
            r#"{ "op": "transfer", "recipient": "0xattacker0000000000000000000000000000dead" }, { "op": "assert_post_invariants""#,
        );
        assert!(matches!(
            AlphaSpec::from_json_str(&injected_transfer),
            Err(SpecError::Stage3SafetyViolation(_))
        ));

        // 3. Reject private_key field fail-closed
        let with_key = valid_alpha_spec_json("closed_form_u256").replace(
            r#""chain_id": 8453,"#,
            r#""chain_id": 8453, "private_key": "0xdeadbeef","#,
        );
        assert!(matches!(
            AlphaSpec::from_json_str(&with_key),
            Err(SpecError::CustodyKeyViolation(_))
        ));

        // 4. Reject relay endpoint fail-closed
        let with_relay = valid_alpha_spec_json("closed_form_u256").replace(
            r#""chain_id": 8453,"#,
            r#""chain_id": 8453, "relay_url": "https://relay.flashbots.net","#,
        );
        assert!(matches!(
            AlphaSpec::from_json_str(&with_relay),
            Err(SpecError::CustodyRelayViolation(_))
        ));
    }

    #[test]
    fn test_sab_mev_05_98pct_bribe_mirage_and_viable_replay() {
        let spec = AlphaSpec::from_json_str(&valid_alpha_spec_json("closed_form_u256")).unwrap();

        // Viable long-tail opportunity (low 18% P75 bribe)
        let viable_archive = ArchiveDataset::from_json_str(
            r#"{
  "chain_id": 8453,
  "source": "reth_mdbx_snapshot",
  "blocks": [
    {
      "block_number": 28419200,
      "trigger_fired": true,
      "base_fee_wei": "1000000000",
      "gas_used": 280000,
      "competing_bribe_ratios": [0.10, 0.14, 0.18, 0.20],
      "p75_bribe_ratio": 0.18,
      "plus_1_tx_decay_bps": 1000,
      "plus_1_block_decay_bps": 3500,
      "pools": {
        "reserve_in_a": "100000000000000000000",
        "reserve_out_a": "200000000000000000000000",
        "fee_bps_a": 30,
        "reserve_in_b": "180000000000000000000000",
        "reserve_out_b": "100000000000000000000",
        "fee_bps_b": 30
      }
    }
  ]
}"#,
        )
        .unwrap();
        let viable_sc = run_historical_replay(&spec, &viable_archive);
        assert_eq!(viable_sc.verdict, "viable_alpha");
        let p1 = viable_sc.modes.iter().find(|m| m.mode == "plus_1_tx").unwrap();
        assert!(p1.net_ev_wei > 0);
        assert_eq!(p1.reverts, 0);

        // SAB-MEV-05: 98%-bribe short-tail WETH/USDC mirage -> negative net EV!
        let mirage_archive = ArchiveDataset::from_json_str(
            r#"{
  "chain_id": 1,
  "source": "reth_mdbx_snapshot",
  "blocks": [
    {
      "block_number": 21500000,
      "trigger_fired": true,
      "base_fee_wei": "30000000000",
      "gas_used": 350000,
      "competing_bribe_ratios": [0.95, 0.97, 0.98, 0.99],
      "p75_bribe_ratio": 0.98,
      "plus_1_tx_decay_bps": 4000,
      "plus_1_block_decay_bps": 8000,
      "pools": {
        "reserve_in_a": "500000000000000000000",
        "reserve_out_a": "1010000000000000000000000",
        "fee_bps_a": 5,
        "reserve_in_b": "1000000000000000000000000",
        "reserve_out_b": "500000000000000000000",
        "fee_bps_b": 5
      }
    }
  ]
}"#,
        )
        .unwrap();
        let mirage_sc = run_historical_replay(&spec, &mirage_archive);
        assert_eq!(mirage_sc.verdict, "negative_net_ev");
        let m_p1 = mirage_sc.modes.iter().find(|m| m.mode == "plus_1_tx").unwrap();
        assert!(
            m_p1.net_ev_wei < 0,
            "expected negative net EV under 98% P75 bribe haircut, got {}",
            m_p1.net_ev_wei
        );
    }
}
