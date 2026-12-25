use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn sample_spec(sizing_kind: &str) -> String {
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
fn test_cli_end_to_end_replay_and_fail_closed_gates() {
    let bin = PathBuf::from(env!("CARGO_BIN_EXE_aristoteles-mev-runner"));
    let tmp = std::env::temp_dir().join(format!(
        "aristoteles-mev-cli-e2e-{}",
        std::process::id()
    ));
    let _ = fs::create_dir_all(&tmp);
    let spec_path = tmp.join("alpha_spec.json");
    let archive_path = tmp.join("archive.json");
    let out_path = tmp.join("sim_scorecard.json");

    fs::write(&spec_path, sample_spec("brent_1d_revm_overlay")).unwrap();
    fs::write(
        &archive_path,
        r#"{
  "chain_id": 8453,
  "blocks": [
    {
      "block_number": 28419200,
      "trigger_fired": true,
      "base_fee_wei": "1000000000",
      "gas_used": 280000,
      "p75_bribe_ratio": 0.18,
      "plus_1_tx_decay_bps": 1000,
      "plus_1_block_decay_bps": 3000,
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

    let status = Command::new(&bin)
        .args([
            "--spec",
            spec_path.to_str().unwrap(),
            "--archive",
            archive_path.to_str().unwrap(),
            "--out",
            out_path.to_str().unwrap(),
        ])
        .status()
        .expect("failed to execute aristoteles-mev-runner");
    assert!(status.success());

    let sc_text = fs::read_to_string(&out_path).unwrap();
    assert!(sc_text.contains(r#""schema": "aristoteles.mev.sim_scorecard-v1""#));
    assert!(sc_text.contains(r#""verdict": "viable_alpha""#));
    assert!(sc_text.contains(r#""keyless": true"#));
    assert!(sc_text.contains(r#""network_isolated": true"#));
    assert!(sc_text.contains(r#""revm_version": "43""#));
    assert!(sc_text.contains(r#""alloy_version": "2.8""#));

    // Fail-closed CLI exit on private_key injection
    let bad_spec_path = tmp.join("bad_key_spec.json");
    let bad_spec = sample_spec("brent_1d_revm_overlay").replace(
        r#""chain_id": 8453,"#,
        r#""chain_id": 8453, "private_key": "0x1234","#,
    );
    fs::write(&bad_spec_path, bad_spec).unwrap();
    let bad_out = Command::new(&bin)
        .args([
            "--spec",
            bad_spec_path.to_str().unwrap(),
            "--archive",
            archive_path.to_str().unwrap(),
            "--out",
            out_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!bad_out.status.success());
    let stderr = String::from_utf8_lossy(&bad_out.stderr);
    assert!(stderr.contains("CUSTODY_KEY_VIOLATION"));

    // Fail-closed CLI exit on relay endpoint injection
    let bad_relay_path = tmp.join("bad_relay_spec.json");
    let bad_relay = sample_spec("brent_1d_revm_overlay").replace(
        r#""chain_id": 8453,"#,
        r#""chain_id": 8453, "relay_url": "https://relay.flashbots.net","#,
    );
    fs::write(&bad_relay_path, bad_relay).unwrap();
    let bad_relay_out = Command::new(&bin)
        .args([
            "--spec",
            bad_relay_path.to_str().unwrap(),
            "--archive",
            archive_path.to_str().unwrap(),
            "--out",
            out_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!bad_relay_out.status.success());
    assert!(String::from_utf8_lossy(&bad_relay_out.stderr).contains("CUSTODY_RELAY_VIOLATION"));

    let _ = fs::remove_dir_all(&tmp);
}
