"""Sabotage & contract tests for Basanos v1.1 `basanos.exploration_graph-v1`.

Covers Sections 5, 6, and 8.1 (`SAB-ARTEX-06`) of the Basanos Counter-ARTEX
Hardening & Next-Gen Exploration Architecture specification:
- Schema parity (`exp_anchors`, `exp_facts`, `exp_hypotheses`, `exp_intents`,
  and partial unique index `idx_active_intent_lease`).
- `SAB-ARTEX-06`: Pre-execution `DUPLICATE_PROBE_AST_REJECTED` on structurally
  identical probes differing only in variable/function names, comments,
  docstrings, and salt literals; plus `INTENT_LEASE_CONFLICT` on active
  `lease_key` contention.
- Multi-substrate deterministic fact chaining across `app_service`,
  `evm_protocol`, `hw_rtl`, and `systems_native` matching the 4 Souffle packs.
- Depth-first Value-of-Information ranking (`Criticality * ChainCompleteness *
  NoveltyDecay`).
- Hard novelty budget (`MAX_STAGNANT_TURNS = 4`) escalation to Logos
  `coverage_blocker_diagnose`.
- Modulo `#057` explicit coverage-denominator accounting.
"""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from audit_core.exploration_graph import (
    EXPLORATION_GRAPH_SCHEMA_VERSION,
    MAX_STAGNANT_TURNS,
    DuplicateProbeAstError,
    ExplorationGraphStore,
    IntentLeaseConflictError,
    compute_chain_completeness,
    compute_novelty_decay,
    compute_probe_ast_sha256,
    compute_voi_score,
    list_souffle_chain_packs,
)


def _sha_tag(label: str) -> str:
    return f"sha256:{label:0<64}"[:71]


def test_schema_tables_index_and_souffle_packs(tmp_path: Path) -> None:
    db_path = tmp_path / "exploration.duckdb"
    with ExplorationGraphStore(db_path) as store:
        assert store.schema_version == EXPLORATION_GRAPH_SCHEMA_VERSION == "basanos.exploration_graph-v1"
        assert store.backend_name in ("sqlite3", "duckdb")

    if store.backend_name == "sqlite3":
        conn = sqlite3.connect(str(db_path))
        tables = {
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            ).fetchall()
        }
        assert {"exp_anchors", "exp_facts", "exp_hypotheses", "exp_intents"} <= tables
        idx_sql = conn.execute(
            "SELECT sql FROM sqlite_master WHERE type = 'index' AND name = 'idx_active_intent_lease'"
        ).fetchone()
        conn.close()
        assert idx_sql is not None
        normalized_sql = " ".join(str(idx_sql[0]).lower().split())
        assert "unique index" in normalized_sql
        assert "on exp_intents (lease_key)" in normalized_sql
        assert "where status = 'leased'" in normalized_sql

    packs = list_souffle_chain_packs()
    assert set(packs) == {"app_service", "evm_protocol", "systems_native", "hw_rtl"}
    for substrate, dl_path in packs.items():
        assert dl_path.is_file(), f"Missing Souffle chain pack for {substrate}: {dl_path}"
        text = dl_path.read_text(encoding="utf-8")
        assert ".decl exp_anchor(" in text
        assert ".decl exp_fact(" in text
        assert ".output emit_hypothesis" in text
        assert "!anchor_discharged(" in text


def test_sab_artex_06_duplicate_probe_ast_and_lease_conflict(tmp_path: Path) -> None:
    """SAB-ARTEX-06: Parallel workers submitting equivalent probes or contending on a lease."""
    probe_worker_1 = '''
"""Probe #1 checking cross-tenant export access."""
import requests

# Salt comment from worker 1
def check_export(base_url, tenant_token):
    hdrs = {"Authorization": f"Bearer {tenant_token}", "X-Nonce": "salt_alpha_991"}
    resp = requests.get(f"{base_url}/api/v1/projects/1042/export", headers=hdrs, timeout=5, allow_redirects=False)
    if resp.status_code == 200:
        return resp.json()
    return None
'''

    probe_worker_2_renamed = '''
"""Completely different docstring from worker 2."""
import requests as http_cli

# Different comment, variable names, function name, and salt string/int
def verify_idor_endpoint(target_host, auth_jwt):
    req_headers = {"Authorization": f"Bearer {auth_jwt}", "X-Nonce": "salt_beta_774"}
    reply = http_cli.get(f"{target_host}/api/v1/projects/9999/export", headers=req_headers, timeout=12, allow_redirects=False)
    if reply.status_code == 201:
        return reply.json()
    return None
'''

    probe_worker_3_structural_diff = '''
import requests

def check_export_post(base_url, tenant_token):
    hdrs = {"Authorization": f"Bearer {tenant_token}"}
    resp = requests.post(f"{base_url}/api/v1/projects/1042/export", headers=hdrs, timeout=5, allow_redirects=False)
    if resp.status_code == 200:
        return resp.json()
    return None
'''

    probe_worker_4_redirect_bool_diff = '''
import requests

def check_export(base_url, tenant_token):
    hdrs = {"Authorization": f"Bearer {tenant_token}", "X-Nonce": "salt_alpha_991"}
    resp = requests.get(f"{base_url}/api/v1/projects/1042/export", headers=hdrs, timeout=5, allow_redirects=True)
    if resp.status_code == 200:
        return resp.json()
    return None
'''

    h1 = compute_probe_ast_sha256(probe_worker_1)
    h2 = compute_probe_ast_sha256(probe_worker_2_renamed)
    h3 = compute_probe_ast_sha256(probe_worker_3_structural_diff)
    h4 = compute_probe_ast_sha256(probe_worker_4_redirect_bool_diff)
    assert h1 == h2
    assert h1 != h3
    assert h1 != h4

    # Verify non-Python (Solidity) structural probe normalization as well
    sol_a = """
    // probe A
    function testDrain(address targetPool) external {
        uint256 amt = 1000;
        targetPool.withdraw(amt, "saltA");
    }
    """
    sol_b = """
    /* probe B */
    function runCheck(address victimVault) external {
        uint256 val = 9999;
        victimVault.withdraw(val, "saltB");
    }
    """
    sol_diff = """
    function runCheck(address victimVault) external {
        uint256 val = 9999;
        victimVault.deposit(val, "saltB");
    }
    """
    assert compute_probe_ast_sha256(sol_a, language="solidity") == compute_probe_ast_sha256(
        sol_b, language="solidity"
    )
    assert compute_probe_ast_sha256(sol_a, language="solidity") != compute_probe_ast_sha256(
        sol_diff, language="solidity"
    )

    with ExplorationGraphStore(tmp_path / "sab_artex_06.duckdb") as store:
        anchor_id = "ep:app:POST:/api/v1/projects/{id}/export"
        store.upsert_anchor(
            anchor_id=anchor_id,
            substrate="app_service",
            anchor_kind="http_route",
            file_path="src/routes/export.py",
            line_start=42,
            privilege_boundary="tenant_user",
            criticality_weight=2.0,
        )
        hyp = store.upsert_hypothesis(
            hypothesis_id="hyp:idor:export",
            primary_anchor_id=anchor_id,
            attack_class="chained_idor_admin_takeover",
            supporting_fact_ids=("f1", "f2", "f3"),
            priority_score=9.4,
        )

        # Worker 1 acquires lease with probe 1
        intent_1 = store.acquire_intent_lease(
            hypothesis_id=hyp.hypothesis_id,
            target_anchor_id=anchor_id,
            lease_key="stateful_auth_session:tenant_a",
            probe_source=probe_worker_1,
            worker_cell_id="cell-w1",
        )
        assert intent_1.status == "leased"
        assert intent_1.probe_ast_sha256 == h1

        # Worker 2 submits structurally identical probe (even on a different lease_key) -> rejected pre-exec
        with pytest.raises(DuplicateProbeAstError, match="DUPLICATE_PROBE_AST_REJECTED") as exc_dup:
            store.acquire_intent_lease(
                hypothesis_id=hyp.hypothesis_id,
                target_anchor_id=anchor_id,
                lease_key="stateful_auth_session:tenant_b",
                probe_source=probe_worker_2_renamed,
                worker_cell_id="cell-w2",
            )
        assert exc_dup.value.existing_intent_id == intent_1.intent_id
        assert exc_dup.value.probe_ast_sha256 == h1

        aborted = store.list_intents(status="aborted_duplicate")
        assert len(aborted) == 1
        assert aborted[0].probe_ast_sha256 == h1

        # Worker 3 submits a structurally DIFFERENT probe on the SAME active lease_key -> INTENT_LEASE_CONFLICT
        with pytest.raises(IntentLeaseConflictError, match="INTENT_LEASE_CONFLICT") as exc_lease:
            store.acquire_intent_lease(
                hypothesis_id=hyp.hypothesis_id,
                target_anchor_id=anchor_id,
                lease_key="stateful_auth_session:tenant_a",
                probe_source=probe_worker_3_structural_diff,
                worker_cell_id="cell-w3",
            )
        assert exc_lease.value.lease_key == "stateful_auth_session:tenant_a"

        # Once Worker 1 completes, the partial unique index frees lease_key for Worker 3
        completed_1 = store.complete_intent(
            intent_1.intent_id,
            status="completed",
            emitted_fact_ids=("f_new_1",),
            result_ref_id="neg_rcpt_01",
        )
        assert completed_1.status == "completed"
        assert completed_1.emitted_fact_ids == ("f_new_1",)

        intent_3 = store.acquire_intent_lease(
            hypothesis_id=hyp.hypothesis_id,
            target_anchor_id=anchor_id,
            lease_key="stateful_auth_session:tenant_a",
            probe_source=probe_worker_3_structural_diff,
            worker_cell_id="cell-w3",
        )
        assert intent_3.status == "leased"
        assert intent_3.probe_ast_sha256 == h3


def test_multi_substrate_fact_chaining_and_idempotency(tmp_path: Path) -> None:
    with ExplorationGraphStore(tmp_path / "chains.duckdb") as store:
        # 1. app_service: chained_idor_admin_takeover
        r_admin = "ep:app:POST:/internal/admin/export"
        store.upsert_anchor(
            r_admin, "app_service", "http_route", "app/admin.py", 18, "unauthenticated", criticality_weight=2.0
        )
        f_r1 = store.record_fact(r_admin, "undocumented_route", 0.95, "p1", "spa-recon", _sha_tag("r1"))
        f_r2 = store.record_fact(r_admin, "missing_authz_dominator", 0.98, "p3", "souffle-authz", _sha_tag("r2"))
        f_r3 = store.record_fact(r_admin, "predictable_resource_id", 0.90, "p4", "blind-lane", _sha_tag("r3"))

        # 2. app_service: multi_step_jwt_admin_takeover across 3 anchors
        a_map = "ep:app:GET:/static/app.js.map"
        a_deser = "ep:app:POST:/api/v1/import"
        a_jwt = "ep:app:POST:/api/v1/auth/verify"
        store.upsert_anchor(a_map, "app_service", "http_route", "nginx.conf", 12, "unauthenticated")
        store.upsert_anchor(a_deser, "app_service", "http_route", "app/import.py", 50, "tenant_user")
        store.upsert_anchor(a_jwt, "app_service", "http_route", "app/jwt.py", 88, "admin", criticality_weight=2.5)
        f_j1 = store.record_fact(a_map, "exposed_sourcemap", 1.0, "p1", "AGENT-AMP-001", _sha_tag("j1"))
        f_j2 = store.record_fact(a_deser, "verbose_deser_error", 0.92, "p3", "AGENT-AMP-002", _sha_tag("j2"))
        f_j3 = store.record_fact(a_jwt, "dynamic_jwt_alg", 0.99, "p3", "AGENT-AMP-003", _sha_tag("j3"))

        # 3. evm_protocol: read_only_reentrancy_collateral_inflation (Pool -> Vault)
        a_pool = "evm:CurvePool:remove_liquidity"
        a_vault = "evm:LendingVault:sharePrice"
        store.upsert_anchor(a_pool, "evm_protocol", "public_fn", "src/Pool.sol", 110, "unauthenticated")
        store.upsert_anchor(a_vault, "evm_protocol", "public_fn", "src/Vault.sol", 240, "unauthenticated", criticality_weight=3.0)
        f_e1 = store.record_fact(a_pool, "external_callback_before_state_sync", 0.97, "p3", "reentrancy-pass", _sha_tag("e1"))
        f_e2 = store.record_fact(
            a_vault,
            "share_price_reads_cached_reserve",
            0.96,
            "p3",
            "oracle-pass",
            _sha_tag("e2"),
            structured_args={"pool_anchor_id": a_pool},
        )

        # 4. hw_rtl: metastable_dma_privilege_escape
        a_bus = "rtl:aes_dma:bounds_bus"
        store.upsert_anchor(a_bus, "hw_rtl", "mmio_reg", "rtl/aes_dma.sv", 75, "cross_clock", criticality_weight=2.2)
        f_h1 = store.record_fact(a_bus, "multi_bit_unsync_cdc", 1.0, "p3", "SAB-HW-02", _sha_tag("h1"))
        f_h2 = store.record_fact(a_bus, "controls_dma_bounds_check", 0.95, "p3", "hw-dma-pass", _sha_tag("h2"))

        # 5. systems_native: heap_buffer_overflow_rce
        a_sys = "sys:parser:parse_tlv_frame"
        store.upsert_anchor(a_sys, "systems_native", "public_fn", "src/parser.c", 134, "unauthenticated", criticality_weight=2.8)
        f_s1 = store.record_fact(a_sys, "unbounded_user_len", 0.94, "p3", "taint-pass", _sha_tag("s1"))
        f_s2 = store.record_fact(a_sys, "unchecked_memcpy_sink", 0.99, "p3", "mem-pass", _sha_tag("s2"))

        # 6. Discharged anchor must NOT synthesize hypotheses (stratified negation)
        a_clean = "sys:parser:safe_copy"
        store.upsert_anchor(
            a_clean,
            "systems_native",
            "public_fn",
            "src/parser.c",
            210,
            "unauthenticated",
            coverage_state="discharged_negative",
            discharge_ref_id="neg_rcpt_clean",
        )
        store.record_fact(a_clean, "unbounded_user_len", 0.9, "p3", "taint-pass", _sha_tag("c1"))
        store.record_fact(a_clean, "unchecked_memcpy_sink", 0.9, "p3", "mem-pass", _sha_tag("c2"))

        hyps = store.synthesize_chained_hypotheses()
        by_class = {h.attack_class: h for h in hyps}
        assert set(by_class) == {
            "chained_idor_admin_takeover",
            "multi_step_jwt_admin_takeover",
            "read_only_reentrancy_collateral_inflation",
            "metastable_dma_privilege_escape",
            "heap_buffer_overflow_rce",
        }

        assert by_class["chained_idor_admin_takeover"].primary_anchor_id == r_admin
        assert by_class["chained_idor_admin_takeover"].supporting_fact_ids == (
            f_r1.fact_id,
            f_r2.fact_id,
            f_r3.fact_id,
        )
        assert by_class["multi_step_jwt_admin_takeover"].primary_anchor_id == a_jwt
        assert by_class["multi_step_jwt_admin_takeover"].supporting_fact_ids == (
            f_j1.fact_id,
            f_j2.fact_id,
            f_j3.fact_id,
        )
        assert by_class["read_only_reentrancy_collateral_inflation"].primary_anchor_id == a_vault
        assert by_class["read_only_reentrancy_collateral_inflation"].supporting_fact_ids == (
            f_e1.fact_id,
            f_e2.fact_id,
        )
        assert by_class["metastable_dma_privilege_escape"].primary_anchor_id == a_bus
        assert by_class["metastable_dma_privilege_escape"].supporting_fact_ids == (
            f_h1.fact_id,
            f_h2.fact_id,
        )
        assert by_class["heap_buffer_overflow_rce"].primary_anchor_id == a_sys
        assert by_class["heap_buffer_overflow_rce"].supporting_fact_ids == (
            f_s1.fact_id,
            f_s2.fact_id,
        )

        # Idempotent re-synthesis produces zero duplicate DB rows
        hyps_second = store.synthesize_chained_hypotheses()
        assert len(hyps_second) == len(hyps) == 5
        assert len(store.list_hypotheses()) == 5


def test_voi_depth_first_ranking_and_novelty_decay(tmp_path: Path) -> None:
    with ExplorationGraphStore(tmp_path / "voi.duckdb") as store:
        a_high = "ep:app:POST:/admin/keys"
        a_mid = "ep:app:GET:/projects/list"
        a_leaf = "ep:app:GET:/health"

        store.upsert_anchor(a_high, "app_service", "http_route", "admin.py", 10, "admin", criticality_weight=3.0)
        store.upsert_anchor(a_mid, "app_service", "http_route", "proj.py", 20, "tenant_user", criticality_weight=2.0)
        store.upsert_anchor(a_leaf, "app_service", "http_route", "health.py", 5, "unauthenticated", criticality_weight=3.0)

        h_complete_high = store.upsert_hypothesis(
            "hyp:complete:high",
            a_high,
            "chained_idor_admin_takeover",
            ("f1", "f2", "f3"),  # completeness = 3/3 = 1.0
            priority_score=0.0,
        )
        h_complete_mid = store.upsert_hypothesis(
            "hyp:complete:mid",
            a_mid,
            "chained_idor_admin_takeover",
            ("f4", "f5", "f6"),  # completeness = 3/3 = 1.0
            priority_score=0.0,
        )
        h_partial_leaf = store.upsert_hypothesis(
            "hyp:partial:leaf",
            a_leaf,
            "chained_idor_admin_takeover",
            ("f7",),  # completeness = 1/3
            priority_score=0.0,
        )

        ranked = store.rank_queued_hypotheses()
        assert [h.hypothesis_id for h in ranked] == [
            h_complete_high.hypothesis_id,
            h_complete_mid.hypothesis_id,
            h_partial_leaf.hypothesis_id,
        ]
        assert ranked[0].priority_score == pytest.approx(
            compute_voi_score(3.0, compute_chain_completeness("chained_idor_admin_takeover", ("f1", "f2", "f3")), 0)
        )
        assert ranked[2].priority_score == pytest.approx(3.0 * (1.0 / 3.0) * compute_novelty_decay(0))

        # Add a second queued hypothesis on a_high and simulate 2 prior attempts on a_high.
        # NoveltyDecay(2) = 1/3 => a_high score drops from 3.0 to 1.0, so a_mid (2.0) overtakes it!
        h_high_followup = store.upsert_hypothesis(
            "hyp:complete:high:v2",
            a_high,
            "chained_idor_admin_takeover",
            ("f1", "f2", "f3"),
            priority_score=0.0,
        )
        for idx in range(2):
            intent = store.acquire_intent_lease(
                h_complete_high.hypothesis_id,
                a_high,
                lease_key=f"lease:high:{idx}",
            )
            store.complete_intent(intent.intent_id, status="completed")

        ranked_after = store.rank_queued_hypotheses()
        assert ranked_after[0].hypothesis_id == h_complete_mid.hypothesis_id
        assert ranked_after[0].priority_score == pytest.approx(2.0)

        high_v2_ranked = next(h for h in ranked_after if h.hypothesis_id == h_high_followup.hypothesis_id)
        assert high_v2_ranked.priority_score == pytest.approx(3.0 * 1.0 * (1.0 / 3.0))


def test_max_stagnant_turns_escalates_to_logos(tmp_path: Path) -> None:
    assert MAX_STAGNANT_TURNS == 4

    with ExplorationGraphStore(tmp_path / "stagnation.duckdb") as store:
        anchor_id = "evm:Vault:withdraw"
        store.upsert_anchor(anchor_id, "evm_protocol", "public_fn", "Vault.sol", 40, "unauthenticated")
        hyp = store.upsert_hypothesis(
            "hyp:reentrancy:vault",
            anchor_id,
            "read_only_reentrancy_collateral_inflation",
            ("f1", "f2"),
            priority_score=9.8,
        )
        intent = store.acquire_intent_lease(
            hyp.hypothesis_id,
            anchor_id,
            lease_key="evm_fork:vault",
        )

        # 3 stagnant turns -> not yet escalated
        for expected in (1, 2, 3):
            dec = store.record_turn_progress(intent.intent_id)
            assert dec.stagnant_turns == expected
            assert dec.escalate_to_logos is False

        # Productive turn resets consecutive stagnant counter
        dec_progress = store.record_turn_progress(intent.intent_id, coverage_delta=4)
        assert dec_progress.stagnant_turns == 0
        assert dec_progress.escalate_to_logos is False

        # 4 consecutive stagnant turns trigger Logos Z3 escalation and release lease
        for expected in (1, 2, 3):
            dec = store.record_turn_progress(intent.intent_id)
            assert dec.stagnant_turns == expected
            assert dec.escalate_to_logos is False

        dec_escalate = store.record_turn_progress(intent.intent_id)
        assert dec_escalate.stagnant_turns == 4
        assert dec_escalate.escalate_to_logos is True
        assert dec_escalate.reason == "MAX_STAGNANT_TURNS_EXCEEDED"
        assert dec_escalate.target_tool == "coverage_blocker_diagnose"

        updated_intent = store.get_intent(intent.intent_id)
        assert updated_intent is not None
        assert updated_intent.status == "timed_out"
        assert updated_intent.finished_at is not None

        updated_hyp = store.get_hypothesis(hyp.hypothesis_id)
        assert updated_hyp is not None
        assert updated_hyp.status == "exhausted_budget"

        # Lease is now released so a fresh intent can reuse lease_key
        fresh_hyp = store.upsert_hypothesis(
            "hyp:reentrancy:vault:z3",
            anchor_id,
            "read_only_reentrancy_collateral_inflation",
            ("f1", "f2"),
            priority_score=9.8,
        )
        reacquired = store.acquire_intent_lease(
            fresh_hyp.hypothesis_id,
            anchor_id,
            lease_key="evm_fork:vault",
        )
        assert reacquired.status == "leased"


def test_coverage_summary_denominator_accounting(tmp_path: Path) -> None:
    with ExplorationGraphStore(tmp_path / "coverage.duckdb") as store:
        store.upsert_anchor("a1", "app_service", "http_route", "a.py", 1, "unauthenticated")
        store.upsert_anchor("a2", "app_service", "http_route", "a.py", 10, "tenant_user")
        store.upsert_anchor("a3", "app_service", "http_route", "a.py", 20, "admin")
        store.upsert_anchor("a4", "evm_protocol", "public_fn", "V.sol", 5, "unauthenticated")
        store.upsert_anchor("a5", "hw_rtl", "mmio_reg", "dma.sv", 15, "cross_clock")
        store.upsert_anchor("a6", "systems_native", "public_fn", "p.c", 30, "unauthenticated")

        store.update_anchor_coverage("a1", "discharged_negative", "neg_rcpt_001")
        store.update_anchor_coverage("a2", "finding_confirmed", "finding_001")
        store.update_anchor_coverage("a3", "blocked_decoy", None)
        store.update_anchor_coverage("a4", "waived_signed", "waiver_045_01")
        store.update_anchor_coverage("a5", "in_flight", None)
        # a6 stays unexplored

        summary = store.coverage_summary()
        assert summary["schema_version"] == EXPLORATION_GRAPH_SCHEMA_VERSION
        assert summary["total_anchors"] == 6
        # Only discharged_negative, finding_confirmed, waived_signed count as resolved;
        # blocked_decoy MUST remain unresolved!
        assert summary["resolved_anchors"] == 3
        assert summary["unresolved_anchors"] == 3
        assert summary["blocked_decoy_anchors"] == 1
        assert summary["coverage_ratio"] == pytest.approx(0.5)
        assert summary["by_coverage_state"] == {
            "unexplored": 1,
            "in_flight": 1,
            "discharged_negative": 1,
            "finding_confirmed": 1,
            "blocked_decoy": 1,
            "waived_signed": 1,
        }
        assert summary["by_substrate"]["app_service"]["total"] == 3
        assert summary["by_substrate"]["app_service"]["resolved"] == 2
        assert summary["by_substrate"]["evm_protocol"]["resolved"] == 1
        assert summary["by_substrate"]["hw_rtl"]["resolved"] == 0
