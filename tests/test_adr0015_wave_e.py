"""ADR-0015 Wave E tests (`BASANOS-236`..`BASANOS-242`) + mandatory sabotage & parity gates."""

from __future__ import annotations

import base64
import binascii
import json
import math
import struct
from pathlib import Path

import pytest

from audit_core import phase_closure as pc
from audit_core.agent_tools import (
    coverage_blocker_diagnose,
    differential_oracle_probe,
    float_ulp_distance,
    grade_multi_substrate_coverage,
    parse_coverage_py_json,
    parse_jacoco_xml,
    parse_llvm_cov_json,
    synthesize_guard_witness,
)
from audit_core.basanos_mcp import PHASE_ORDER_VIOLATION, BasanosMcpServer
from audit_core.phases.p5_dynamic_analysis.handler_coverage import LOW_COVERAGE_HANDLER
from audit_core.substrates import (
    LOW_MUTATION_KILL_RATE,
    STATE_COMPILED,
    STATE_DROPPED,
    STATE_REPAIRABLE,
    STATUS_PROVED,
    STATUS_REFUTED,
    TransitionKernelSpec,
    apply_assumption_challenges,
    apply_harness_stages,
    apply_multi_substrate_invariant_repairs,
    parse_cargo_mutants_outcomes,
    parse_cbmc_json_output,
    parse_compiler_diagnostics,
    parse_kani_output,
    parse_mull_report,
    parse_mutmut_output,
    parse_pit_mutations_xml,
    prepare_assumption_challenges,
    prepare_harness_stages,
    prepare_multi_substrate_invariant_repairs,
    record_compile_round,
    record_safety_assumption,
    run_multi_substrate_invariant_discharge,
    run_python_ast_mutation_test,
    score_mutants,
    verify_bounded_transition_kernel,
)


@pytest.fixture(autouse=True)
def _gate_on(monkeypatch):
    monkeypatch.setenv("AUDIT_CORE_PHASE_GATE", "on")
    monkeypatch.delenv("AUDIT_CORE_DIAGNOSTIC", raising=False)


# ── BASANOS-236: Assumption Challenges (p4 safety-assumptions -> p5 -> p6) ───


def test_basanos_236_seeded_false_assumption_fails_p5_and_promotes_to_p6(tmp_path):
    out = tmp_path / "audit-output"

    # Seed a FALSE p4 safety assumption: reviewer assumed caller validated tenant_id != null
    sa = record_safety_assumption(
        out,
        lane="tenant-isolation-rls-reviewer",
        site="api/billing.py:42",
        assumed_predicate="caller validated tenant_id != null",
        purported_enforcer="middleware::TenantHeaderGuard",
        rationale="Assumed reverse proxy/middleware rejects null tenant_id",
    )

    # Prepare p5 falsification challenge from p4 safety-assumptions.json
    prep = prepare_assumption_challenges(out, substrate="app_service")
    assert prep["taskCount"] == 1
    task = prep["tasks"][0]
    assert task["assumptionId"] == sa["assumptionId"]
    assert task["targetParameter"] == "tenant_id"
    assert any(v.get("tenant_id") is None for v in task["negativeVectors"])

    # Live vulnerable handler that NEVER checks tenant_id != None (proving p4 assumption FALSE!)
    def vulnerable_billing_export(*, tenant_id):
        return {"exported_rows": 9999, "tenant": tenant_id}

    res = apply_assumption_challenges(
        out,
        probes={"api/billing.py:42": vulnerable_billing_export},
    )

    # SABOTAGE GATE: false assumption compiles into failing p5 test AND promotes to p6 exploit-candidates.json
    assert res["compiledCount"] == 1
    assert res["falsifiedCount"] == 1
    assert res["promotedCount"] == 1

    suite = json.loads((out / "p5_dynamic_analysis" / "invariant-suite.json").read_text(encoding="utf-8"))
    assert suite["assumptionChallenges"]["falsifiedCount"] == 1
    assert suite["assumptionChallenges"]["challenges"][0]["status"] == "failed"
    assert suite["assumptionChallenges"]["challenges"][0]["falsified"] is True

    p6_cands_path = out / "p6_exploit_development" / "exploit-candidates.json"
    assert p6_cands_path.is_file()
    p6_cands = json.loads(p6_cands_path.read_text(encoding="utf-8"))
    assert p6_cands["count"] == 1
    cand = p6_cands["candidates"][0]
    assert cand["origin"] == "p5_falsified_assumption"
    assert cand["site"] == "api/billing.py:42"
    assert cand["assumptionId"] == sa["assumptionId"]
    assert cand["failingInput"] == {"tenant_id": None}

    # Control: a properly guarded handler passes and does NOT promote a false positive
    out_safe = tmp_path / "audit-output-safe"
    record_safety_assumption(
        out_safe,
        lane="tenant-isolation-rls-reviewer",
        site="api/safe.py:10",
        assumed_predicate="tenant_id != null",
        purported_enforcer="api::require_tenant",
    )
    prepare_assumption_challenges(out_safe, substrate="app_service")

    def safe_handler(*, tenant_id):
        if not tenant_id:
            raise ValueError("tenant_id required")
        return {"ok": True}

    safe_res = apply_assumption_challenges(out_safe, probes={"api/safe.py:10": safe_handler})
    assert safe_res["falsifiedCount"] == 0
    assert safe_res["promotedCount"] == 0
    assert not (out_safe / "p6_exploit_development" / "exploit-candidates.json").exists()


# ── BASANOS-237: 3-Stage Rollback-Capable Harness Construction ───────────────


def test_basanos_237_stage3_syntax_error_rolls_back_cleanly_to_stage2_checkpoint(tmp_path):
    out = tmp_path / "audit-output"

    # Stage 1: Fixture bootstrap (Hypothesis / app_service)
    t1 = prepare_harness_stages(
        out,
        harness_id="ledger_state_machine",
        substrate="app_service",
        framework="hypothesis",
        target_symbol="LedgerService.transfer",
    )
    assert t1["stage"] == "stage1_bootstrap"
    stage1_code = (
        "def fixture_bootstrap():\n"
        "    return {'balances': {'alice': 100, 'bob': 100}}\n"
    )
    s1 = apply_harness_stages(
        out,
        harness_id="ledger_state_machine",
        stage="stage1_bootstrap",
        code=stage1_code,
        substrate="app_service",
        framework="hypothesis",
    )
    assert s1["status"] == "checkpointed"
    assert s1["rolledBack"] is False
    assert s1["activeStage"] == "stage1_bootstrap"

    # Stage 2: Reachable input generator
    t2 = prepare_harness_stages(
        out,
        harness_id="ledger_state_machine",
        substrate="app_service",
        framework="hypothesis",
        target_symbol="LedgerService.transfer",
    )
    assert t2["stage"] == "stage2_input_gen"
    stage2_code = (
        stage1_code
        + "from hypothesis import given, strategies as st\n"
        + "@given(amount=st.integers(min_value=1, max_value=100))\n"
        + "def test_gen(amount):\n"
        + "    state = fixture_bootstrap()\n"
        + "    assert state['balances']['alice'] >= 0\n"
    )
    s2 = apply_harness_stages(
        out,
        harness_id="ledger_state_machine",
        stage="stage2_input_gen",
        code=stage2_code,
        substrate="app_service",
        framework="hypothesis",
    )
    assert s2["status"] == "checkpointed"
    assert s2["activeStage"] == "stage2_input_gen"
    stage2_sha = s2["activeSha256"]

    # SABOTAGE GATE: Inject syntax error in Stage 3 -> rolls back cleanly to Stage 2!
    broken_stage3 = stage2_code + "\ndef test_oracle(:\n    assert True\n"
    s3_bad = apply_harness_stages(
        out,
        harness_id="ledger_state_machine",
        stage="stage3_oracle",
        code=broken_stage3,
        substrate="app_service",
        framework="hypothesis",
    )
    assert s3_bad["status"] == "rolled_back"
    assert s3_bad["rolledBack"] is True
    assert s3_bad["rolledBackTo"] == "stage2_input_gen"
    assert s3_bad["activeStage"] == "stage2_input_gen"
    assert s3_bad["activeCode"] == stage2_code
    assert s3_bad["activeSha256"] == stage2_sha
    assert "stage1_bootstrap" in s3_bad["checkpoints"]
    assert "stage2_input_gen" in s3_bad["checkpoints"]
    assert Path(s3_bad["activeFile"]).read_text(encoding="utf-8") == stage2_code
    assert len(s3_bad["rollbackHistory"]) == 1

    # Systems native (Rust proptest) also supports 3-stage progression + rollback
    rs_s1 = apply_harness_stages(
        out,
        harness_id="ringbuf_proptest",
        substrate="systems_native",
        framework="proptest",
        stage="stage1_bootstrap",
        code="fn fixture_init() -> Vec<u8> { Vec::new() }\n",
    )
    assert rs_s1["status"] == "checkpointed"
    rs_s2 = apply_harness_stages(
        out,
        harness_id="ringbuf_proptest",
        substrate="systems_native",
        framework="proptest",
        stage="stage2_input_gen",
        code="fn fixture_init() -> Vec<u8> { Vec::new() }\nproptest! { fn gen(x in 0u32..100) { let _ = x; } }\n",
    )
    assert rs_s2["status"] == "checkpointed"
    rs_s3_bad = apply_harness_stages(
        out,
        harness_id="ringbuf_proptest",
        substrate="systems_native",
        framework="proptest",
        stage="stage3_oracle",
        code="fn broken( { unclosed",
    )
    assert rs_s3_bad["rolledBack"] is True
    assert rs_s3_bad["rolledBackTo"] == "stage2_input_gen"


# ── BASANOS-238: Generalized Bounded 2-Try Compiler Repair Loop ──────────────


def test_basanos_238_multi_compiler_diagnostics_and_2_try_drop_preserving_3_transcripts(tmp_path):
    # Verify structured diagnostic parsing across rustc JSON, clang, pytest, javac, and solc
    rustc_json = json.dumps({
        "message": "no method named `total_suplly` found for struct `Vault`",
        "code": {"code": "E0599"},
        "level": "error",
        "spans": [{"file_name": "src/vault.rs", "line_start": 44, "column_start": 12, "is_primary": True}],
    })
    d_rs = parse_compiler_diagnostics("rustc", rustc_json)
    assert len(d_rs) == 1 and d_rs[0].code == "E0599" and d_rs[0].line == 44

    d_cl = parse_compiler_diagnostics("clang", "parser.c:18:9: error: use of undeclared identifier 'max_len'")
    assert len(d_cl) == 1 and d_cl[0].file == "parser.c" and d_cl[0].line == 18

    d_py = parse_compiler_diagnostics("pytest", "tests/test_inv.py:7: in <module>\nE   NameError: name 'bal' is not defined")
    assert len(d_py) == 1 and d_py[0].code == "NameError" and d_py[0].line == 7

    d_ja = parse_compiler_diagnostics("javac", "VaultTest.java:21: error: cannot find symbol")
    assert len(d_ja) == 1 and d_ja[0].file == "VaultTest.java" and d_ja[0].line == 21

    d_sol = parse_compiler_diagnostics("solc", "DeclarationError (7576): Undeclared identifier.\n --> test/Inv.t.sol:12:9:")
    assert len(d_sol) == 1 and d_sol[0].code == "7576" and d_sol[0].line == 12

    # SABOTAGE GATE: broken invariant gets AT MOST 2 repair attempts; 3rd failure drops cleanly
    # while preserving ALL 3 failure transcripts in invariant-suite.json!
    out = tmp_path / "audit-output"

    # Failure #1 (initial compile failure, 0 repairs used)
    r0 = record_compile_round(
        out,
        compiler="rustc",
        entries=[
            {"id": "INV-GOOD", "expression": "vault.balance() >= 0", "ok": True},
            {"id": "INV-BROKEN", "expression": "vault.bad_getter_0() == 0", "ok": False, "stderr": rustc_json},
        ],
    )
    assert r0["compileGate"]["status"] == "repair-pending"
    rec0 = {r["id"]: r for r in r0["repairRecords"]}["INV-BROKEN"]
    assert rec0["state"] == STATE_REPAIRABLE
    assert len(rec0["transcripts"]) == 1

    # Repair attempt #1
    tasks1 = prepare_multi_substrate_invariant_repairs(out, public_members=["total_supply"])
    assert tasks1["taskCount"] == 1 and tasks1["tasks"][0]["attempt"] == 1
    app1 = apply_multi_substrate_invariant_repairs(
        out, {"INV-BROKEN": {"expression": "vault.bad_getter_1() == 0", "notes": "try 1"}}
    )
    assert app1["appliedCount"] == 1

    # Failure #2 (after repair #1)
    r1 = record_compile_round(
        out,
        compiler="rustc",
        entries=[
            {"id": "INV-GOOD", "expression": "vault.balance() >= 0", "ok": True},
            {"id": "INV-BROKEN", "expression": "vault.bad_getter_1() == 0", "ok": False, "stderr": rustc_json},
        ],
    )
    rec1 = {r["id"]: r for r in r1["repairRecords"]}["INV-BROKEN"]
    assert rec1["state"] == STATE_REPAIRABLE
    assert len(rec1["transcripts"]) == 2

    # Repair attempt #2 (final allowed repair)
    tasks2 = prepare_multi_substrate_invariant_repairs(out)
    assert tasks2["taskCount"] == 1 and tasks2["tasks"][0]["attempt"] == 2
    app2 = apply_multi_substrate_invariant_repairs(
        out, {"INV-BROKEN": {"expression": "vault.bad_getter_2() == 0", "notes": "try 2"}}
    )
    assert app2["appliedCount"] == 1

    # Failure #3 (after repair #2) -> MUST drop cleanly & preserve all 3 transcripts!
    r2 = record_compile_round(
        out,
        compiler="rustc",
        entries=[
            {"id": "INV-GOOD", "expression": "vault.balance() >= 0", "ok": True},
            {"id": "INV-BROKEN", "expression": "vault.bad_getter_2() == 0", "ok": False, "stderr": rustc_json},
        ],
    )
    rec2 = {r["id"]: r for r in r2["repairRecords"]}["INV-BROKEN"]
    assert rec2["state"] == STATE_DROPPED
    assert len(rec2["transcripts"]) == 3
    assert [t["expression"] for t in rec2["transcripts"]] == [
        "vault.bad_getter_0() == 0",
        "vault.bad_getter_1() == 0",
        "vault.bad_getter_2() == 0",
    ]
    assert [c["id"] for c in r2["compiledInvariants"]] == ["INV-GOOD"]
    assert [d["id"] for d in r2["droppedInvariants"]] == ["INV-BROKEN"]

    # Attempting a 3rd repair MUST be refused!
    assert prepare_multi_substrate_invariant_repairs(out)["taskCount"] == 0
    app3 = apply_multi_substrate_invariant_repairs(
        out, {"INV-BROKEN": {"expression": "vault.bad_getter_3() == 0", "notes": "try 3"}}
    )
    assert app3["appliedCount"] == 0
    assert app3["refusedCount"] == 1

    # Verify transcripts persisted to invariant-suite.json on disk
    disk_suite = json.loads((out / "p5_dynamic_analysis" / "invariant-suite.json").read_text(encoding="utf-8"))
    disk_broken = next(r for r in disk_suite["repairRecords"] if r["id"] == "INV-BROKEN")
    assert disk_broken["state"] == STATE_DROPPED
    assert len(disk_broken["transcripts"]) == 3
    assert next(r for r in disk_suite["repairRecords"] if r["id"] == "INV-GOOD")["state"] == STATE_COMPILED


# ── BASANOS-239: Multi-Substrate Coverage + Blocker Diagnose + Z3 Seed ───────


def test_basanos_239_multi_format_coverage_and_z3_crc_magic_seed_lifts_coverage():
    # 1. Verify llvm-cov, coverage.py, and JaCoCo parsers under LOW_COVERAGE_HANDLER
    llvm_cov = parse_llvm_cov_json({
        "data": [{
            "functions": [{
                "name": "parse_packet",
                "filenames": ["src/packet.rs"],
                "regions": [[10, 1, 12, 1, 1000], *[[20 + i, 1, 20 + i, 10, 0] for i in range(25)]],
            }]
        }]
    })
    llvm_grade = grade_multi_substrate_coverage(llvm_cov)
    assert llvm_grade["status"] == "fail"
    assert llvm_grade["handlers"][0]["flag"] == LOW_COVERAGE_HANDLER

    cov_py = parse_coverage_py_json({
        "files": {
            "app/decoder.py": {
                "summary": {"num_branches": 40, "covered_branches": 1},
                "executed_lines": [1, 2],
                "missing_lines": list(range(3, 40)),
            }
        }
    })
    py_grade = grade_multi_substrate_coverage(cov_py)
    assert py_grade["status"] == "fail"
    assert py_grade["handlers"][0]["flag"] == LOW_COVERAGE_HANDLER

    jacoco_xml = (
        '<report name="svc"><package name="com/acme">'
        '<class name="com/acme/Decoder" sourcefilename="Decoder.java">'
        '<method name="decode">'
        '<counter type="BRANCH" missed="97" covered="3"/>'
        '</method></class></package></report>'
    )
    ja_grade = grade_multi_substrate_coverage(parse_jacoco_xml(jacoco_xml))
    assert ja_grade["status"] == "fail"
    assert ja_grade["handlers"][0]["flag"] == LOW_COVERAGE_HANDLER

    # 2. SABOTAGE GATE: Harness rejecting 97% of inputs on a magic-header + CRC32 guard
    # trips LOW_COVERAGE_HANDLER; coverage_blocker_diagnose isolates guard line & Z3 emits
    # a concrete seed that passes the guard and lifts coverage past the floor!
    packet_source = (
        "import binascii, struct\n"
        "def parse_packet(buf: bytes) -> bool:\n"
        "    if len(buf) < 12:\n"
        "        return False\n"
        "    if buf[:4] != b'BASN':\n"
        "        return False\n"
        "    if buf[4] != 0x02:\n"
        "        return False\n"
        "    expected_crc = binascii.crc32(buf[:-4]) & 0xFFFFFFFF\n"
        "    actual_crc = struct.unpack('>I', buf[-4:])[0]\n"
        "    if actual_crc != expected_crc:\n"
        "        return False\n"
        "    return True\n"
    )

    def parse_packet_live(buf: bytes) -> bool:
        if len(buf) < 12:
            return False
        if buf[:4] != b"BASN":
            return False
        if buf[4] != 0x02:
            return False
        expected_crc = binascii.crc32(buf[:-4]) & 0xFFFFFFFF
        actual_crc = struct.unpack(">I", buf[-4:])[0]
        return actual_crc == expected_crc

    diag = coverage_blocker_diagnose(
        handler="parse_packet",
        source_text=packet_source,
        source_path="app/decoder.py",
        total_inputs=1000,
        rejected_inputs=970,
        branch_histogram=[
            {"line": 3, "passCount": 900, "rejectCount": 100},
            {"line": 5, "passCount": 30, "rejectCount": 870},
            {"line": 11, "passCount": 0, "rejectCount": 30},
        ],
    )
    assert diag["flag"] == LOW_COVERAGE_HANDLER
    assert diag["dominantBlocker"]["line"] == 5
    assert "BASN" in diag["dominantBlocker"]["predicate"]
    assert diag["witness"]["sat"] is True
    assert "<untrusted_target_code sha256=" in diag["snippet"]

    seed = diag["seedBytes"]
    assert isinstance(seed, bytes) and len(seed) >= 12
    # Executing the synthesized seed MUST pass the magic-header + version + CRC32 guard!
    assert parse_packet_live(seed) is True

    # Direct witness synthesis check with Z3
    direct = synthesize_guard_witness(
        magic_bytes=b"MAGC",
        min_length=10,
        byte_constraints=[{"offset": 4, "op": "==", "value": 7}],
        crc32_tail=True,
    )
    assert direct["sat"] is True
    sb = direct["seedBytes"]
    assert sb[:4] == b"MAGC" and sb[4] == 7
    assert struct.unpack(">I", sb[-4:])[0] == (binascii.crc32(sb[:-4]) & 0xFFFFFFFF)


# ── BASANOS-240: differential_oracle_probe (1-ULP & JWT Claims) ──────────────


def test_basanos_240_catches_seeded_1_ulp_rounding_and_jwt_claims_discrepancy(tmp_path):
    # 1. Seeded 1-ulp rounding bug (zero crashes under sanitizers)
    def spec_price(x: float) -> float:
        return float(x)

    def buggy_1ulp_price(x: float) -> float:
        if x == 1.0:
            return math.nextafter(x, math.inf)  # exact +1 ULP drift!
        return float(x)

    assert float_ulp_distance(1.0, math.nextafter(1.0, math.inf)) == 1
    ulp_rep = differential_oracle_probe(
        target_a=buggy_1ulp_price,
        target_b=spec_price,
        inputs=[0.0, 0.5, 1.0, 2.5],
        max_ulp=0,
        output_dir=tmp_path,
        probe_name="rounding-diff",
    )
    assert ulp_rep["status"] == "diverged"
    assert ulp_rep["crashesDetected"] == 0
    assert ulp_rep["divergenceCount"] == 1
    assert ulp_rep["divergences"][0]["diffs"][0]["kind"] == "float_ulp_divergence"
    assert ulp_rep["divergences"][0]["diffs"][0]["ulpDistance"] == 1

    # 2. Seeded JWT claims-parsing discrepancy (duplicate/none-alg/role claim mismatch, zero crashes)
    def _make_jwt(header: dict, payload: dict) -> str:
        def _b64(obj: dict) -> str:
            return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()

        return f"{_b64(header)}.{_b64(payload)}.sig"

    def _decode_b64(seg: str) -> dict:
        pad = "=" * (-len(seg) % 4)
        return json.loads(base64.urlsafe_b64decode(seg + pad))

    def strict_spec_jwt_parser(token: str) -> dict:
        hdr_s, pay_s, _sig = token.split(".")
        hdr = _decode_b64(hdr_s)
        if hdr.get("alg") != "EdDSA":
            raise ValueError("unsupported alg")
        return _decode_b64(pay_s)

    def buggy_jwt_parser(token: str) -> dict:
        _hdr_s, pay_s, _sig = token.split(".")
        # Bug: accepts alg="none" and silently promotes missing role to "admin"
        claims = _decode_b64(pay_s)
        claims.setdefault("role", "admin")
        return claims

    good_tok = _make_jwt({"alg": "EdDSA"}, {"sub": "u1", "role": "viewer"})
    bad_alg_tok = _make_jwt({"alg": "none"}, {"sub": "u1", "role": "admin"})
    missing_role_tok = _make_jwt({"alg": "EdDSA"}, {"sub": "u2"})

    jwt_rep = differential_oracle_probe(
        target_a=buggy_jwt_parser,
        target_b=strict_spec_jwt_parser,
        inputs=[good_tok, bad_alg_tok, missing_role_tok],
        target_a_label="app_jwt_parser",
        target_b_label="rfc7519_spec_model",
    )
    assert jwt_rep["status"] == "diverged"
    assert jwt_rep["crashesDetected"] == 0
    assert jwt_rep["divergenceCount"] == 2
    kinds = {d["kind"] for d in jwt_rep["divergences"]}
    assert "accept_reject_divergence" in kinds
    assert "missing_in_target_b" in kinds


# ── BASANOS-241: Multi-Substrate Mutation Testing & Kill-Rate Gate ───────────


def test_basanos_241_weak_test_suite_scores_under_20pct_and_fails_p5_mutation_gate(tmp_path):
    target_src = (
        "def authorize_withdrawal(balance: int, amount: int, is_owner: bool) -> bool:\n"
        "    if not is_owner:\n"
        "        return False\n"
        "    if amount <= 0:\n"
        "        return False\n"
        "    remaining = balance - amount\n"
        "    return remaining >= 0\n"
    )

    # SABOTAGE GATE: Weak test executes every line without asserting return values!
    def weak_no_assert_suite(ns: dict) -> None:
        fn = ns["authorize_withdrawal"]
        fn(100, 50, True)
        fn(100, 50, False)
        fn(100, 0, True)

    weak_report = run_python_ast_mutation_test(
        target_src,
        weak_no_assert_suite,
        min_kill_rate=0.60,
        output_dir=tmp_path,
    )
    assert weak_report["viableMutants"] >= 5
    assert weak_report["killRate"] < 0.20
    assert weak_report["gateStatus"] == "fail"
    assert weak_report["errorCode"] == LOW_MUTATION_KILL_RATE

    # Strong assertion suite kills mutants and passes the p5 mutation gate
    def strong_suite(ns: dict) -> None:
        fn = ns["authorize_withdrawal"]
        assert fn(100, 50, True) is True
        assert fn(100, 100, True) is True
        assert fn(100, 101, True) is False
        assert fn(100, 0, True) is False
        assert fn(100, -5, True) is False
        assert fn(100, 10, False) is False

    strong_report = run_python_ast_mutation_test(target_src, strong_suite, min_kill_rate=0.60)
    assert strong_report["killRate"] >= 0.80
    assert strong_report["gateStatus"] == "pass"

    # Also verify parsers for cargo-mutants, Mull, mutmut, and PIT
    cm = parse_cargo_mutants_outcomes({
        "outcomes": [
            {"summary": "CaughtMutant", "scenario": {"Mutant": {"file": "src/lib.rs", "span": {"start": {"line": 10}}}}},
            {"summary": "MissedMutant", "scenario": {"Mutant": {"file": "src/lib.rs", "span": {"start": {"line": 20}}}}},
        ]
    })
    assert score_mutants(cm, substrate="systems_native", tool="cargo-mutants", min_kill_rate=0.60)["gateStatus"] == "fail"

    mull = parse_mull_report({"mutants": [{"status": "Killed", "file": "a.cpp", "line": 5}, {"status": "Killed", "file": "a.cpp", "line": 8}]})
    assert score_mutants(mull, substrate="systems_native", tool="mull")["gateStatus"] == "pass"

    mutmut = parse_mutmut_output("1: killed - add->sub\n2: survived - eq->neq\n")
    assert len(mutmut) == 2

    pit_xml = (
        '<mutations>'
        '<mutation status="KILLED"><sourceFile>Auth.java</sourceFile><lineNumber>12</lineNumber><mutator>NegateConditionals</mutator></mutation>'
        '<mutation status="SURVIVED"><sourceFile>Auth.java</sourceFile><lineNumber>24</lineNumber><mutator>MathMutator</mutator></mutation>'
        '</mutations>'
    )
    pit = parse_pit_mutations_xml(pit_xml)
    assert len(pit) == 2 and pit[0].status == "killed" and pit[1].status == "survived"


# ── BASANOS-242: Non-EVM Bounded Formal Discharge (Kani / CBMC / Logos Z3) ───


def test_basanos_242_proves_overflow_freedom_and_refutes_off_by_one_with_witness(tmp_path):
    # 1. Proves bounded integer-overflow freedom on a Rust transition kernel
    safe_kernel = TransitionKernelSpec(
        name="rust_ledger_checked_credit",
        substrate="systems_native",
        engine="kani",
        bit_width=32,
        var_bounds={"balance": (0, 1_000_000), "delta": (0, 500_000)},
        property_kind="overflow_free_add",
        params={"lhs": "balance", "rhs": "delta"},
    )

    # 2. Refutes a seeded off-by-one array index (`idx <= array_len` instead of `idx < array_len`)
    buggy_oob_kernel = TransitionKernelSpec(
        name="c_ringbuf_off_by_one_index",
        substrate="systems_native",
        engine="cbmc",
        bit_width=16,
        var_bounds={"idx": (0, 100)},
        property_kind="array_index_bounds",
        params={"index_var": "idx", "array_len": 16, "guard_op": "<="},
    )

    # 3. Logos Z3 policy invariant discharge for infra_policy
    policy_ok = TransitionKernelSpec(
        name="cilium_tenant_deny_invariant",
        substrate="infra_policy",
        engine="logos-z3",
        property_kind="policy_deny_invariant",
        params={"require_tenant_match": True, "allow_wildcard": False},
    )

    report = run_multi_substrate_invariant_discharge(
        tmp_path,
        specs=[safe_kernel, buggy_oob_kernel, policy_ok],
    )
    by_name = {r["property"]: r for r in report["results"]}

    # SABOTAGE GATE 1: Proved overflow-free
    assert by_name["rust_ledger_checked_credit"]["status"] == STATUS_PROVED
    assert by_name["rust_ledger_checked_credit"]["discharged"] is True

    # SABOTAGE GATE 2: Refuted off-by-one array index with exact concrete witness idx == 16!
    oob = by_name["c_ringbuf_off_by_one_index"]
    assert oob["status"] == STATUS_REFUTED
    assert oob["discharged"] is False
    assert oob["witness"]["idx"] == 16
    assert oob["witness"]["accessed_index"] == 16
    assert oob["witness"]["array_len"] == 16

    # Policy proved
    assert by_name["cilium_tenant_deny_invariant"]["status"] == STATUS_PROVED

    # Fixed guard (`idx < 16`) is proved safe
    fixed_oob = verify_bounded_transition_kernel(
        TransitionKernelSpec(
            name="c_ringbuf_fixed_index",
            substrate="systems_native",
            engine="cbmc",
            bit_width=16,
            var_bounds={"idx": (0, 100)},
            property_kind="array_index_bounds",
            params={"index_var": "idx", "array_len": 16, "guard_op": "<"},
        )
    )
    assert fixed_oob.status == STATUS_PROVED

    # Also verify Kani & CBMC native output parsers
    kani_res = parse_kani_output("Check 1: kernel::no_overflow\n - Status: SUCCESS\nVERIFICATION:- SUCCESSFUL\n")
    assert len(kani_res) == 1 and kani_res[0].discharged is True
    cbmc_res = parse_cbmc_json_output([
        {"result": [{"property": "array_bounds.1", "status": "FAILURE", "trace": [{"stepType": "assignment", "lhs": "idx", "value": {"data": "16"}}]}]}
    ])
    assert len(cbmc_res) == 1 and cbmc_res[0].status == STATUS_REFUTED and cbmc_res[0].witness["idx"] == "16"


# ── MCP Wiring Check for run_dynamic_and_oracles (p5) ────────────────────────


def test_basanos_mcp_run_dynamic_and_oracles_enforces_phase_gate_and_dispatches(tmp_path):
    out = tmp_path / "audit-output"
    srv = BasanosMcpServer(workspace=tmp_path)

    # Blocked when earlier phases are open
    blocked = srv.call_tool(
        "run_dynamic_and_oracles",
        {"action": "prepare_assumption_challenges", "output_dir": str(out)},
    )
    assert blocked["ok"] is False
    assert blocked["code"] == PHASE_ORDER_VIOLATION

    # Waive p0..p4 and verify p5 dispatch works cleanly
    for rep in pc.open_before(out, "p5"):
        pc.record_waiver(out, rep.phase, rep.open_tools, "wave-e test setup")

    w_res = srv.call_tool(
        "run_dynamic_and_oracles",
        {
            "action": "synthesize_guard_witness",
            "output_dir": str(out),
            "magic_hex": "4241534e",
            "min_length": 12,
            "crc32_tail": True,
        },
    )
    assert w_res["ok"] is True
    assert w_res["sat"] is True
    assert w_res["seedHex"].startswith("4241534e")
