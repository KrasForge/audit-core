"""ADR-0015 Wave C tests (`BASANOS-224`..`BASANOS-229`) + mandatory sabotage & parity gates."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from audit_core import phase_closure as pc
from audit_core.agent_tools import (
    crosswalk_for_spec_reconstruction,
    safe_eval_numeric_expr,
    spec_claim_crosswalk,
)
from audit_core.basanos_mcp import PHASE_ORDER_VIOLATION, BasanosMcpServer
from audit_core.facts.schema import FactBundle
from audit_core.phases.p2_threat_modeling.spec_reconstruction import run_spec_reconstruction
from audit_core.substrates import (
    ANALYZER_SPECS,
    STATUS_REACHABLE_LEAD,
    STATUS_UNREACHABLE_DEP,
    VACUOUS_SPEC_ERROR,
    SubstrateId,
    VacuousSpecError,
    analyze_multi_substrate_state_machines,
    apply_multi_substrate_invariant_expressions,
    compute_multi_substrate_mitigation_cutset,
    default_registry,
    init_engagement_airgap_kb,
    merge_and_deduplicate_findings,
    normalize_bandit_json,
    normalize_clang_tidy_output,
    normalize_clippy_json,
    normalize_sarif_210,
    prepare_multi_substrate_invariant_expressions,
    run_all_universal_detectors,
    run_call_reachable_cve_triage,
    run_multi_substrate_design_model_check,
    run_multi_substrate_sbom,
    run_multi_substrate_static_analyzers,
    run_tenant_rls_scan,
    run_unattended_p0_to_p3,
    run_unsafe_ffi_scan,
    wrap_bubblewrap_cmd,
)


@pytest.fixture(autouse=True)
def _gate_on(monkeypatch):
    monkeypatch.setenv("AUDIT_CORE_PHASE_GATE", "on")
    monkeypatch.delenv("AUDIT_CORE_DIAGNOSTIC", raising=False)


def _write(root: Path, rel: str, content: str) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


# ── BASANOS-224: spec_claim_crosswalk ─────────────────────────────────────────


def test_basanos_224_sabotage_72h_spec_vs_7d_code_and_mcp_wiring(tmp_path):
    repo = tmp_path / "auth-svc"
    out = tmp_path / "audit-output"

    rfc_text = (
        "# RFC-042 Session Token Lifetime\n\n"
        "Security Requirement: Session tokens expire after 72h and MUST be rejected thereafter.\n\n"
        "Refresh tokens MUST be rotated on use.\n"
    )
    _write(repo, "docs/rfc-042.md", rfc_text)
    _write(
        repo,
        "src/tokens.py",
        "TOKEN_EXPIRY_SECONDS = 86400 * 7\n"
        "ALIGNED_TOKEN_TTL = 72 * 3600\n"
        "def issue_token(user_id: str) -> int:\n"
        "    return TOKEN_EXPIRY_SECONDS\n",
    )

    assert safe_eval_numeric_expr("86400 * 7")[0] == 604800
    assert safe_eval_numeric_expr("7 days") == (604800, "seconds")
    assert safe_eval_numeric_expr("86_400u64 * 7")[0] == 604800

    kb, _ = init_engagement_airgap_kb("eng_224", repo, out)
    bundle = default_registry().extract_all_facts(repo)

    xw = spec_claim_crosswalk(bundle, kb, repo=repo)
    assert xw["mismatchCount"] >= 1

    mis = next(m for m in xw["mismatches"] if m["symbolName"] == "TOKEN_EXPIRY_SECONDS")
    assert mis["status"] == "quantitative_mismatch"
    assert mis["mismatch"] is True
    assert mis["specValue"] == 259200
    assert mis["codeValue"] == 604800
    assert mis["unit"] == "seconds"
    assert mis["delta"] == 345600
    assert mis["docPath"] == "docs/rfc-042.md"
    assert mis["spanVerified"] is True
    assert rfc_text[mis["charStart"] : mis["charEnd"]].find("72h") >= 0
    assert "<untrusted_target_code sha256=" in mis["snippet"]

    # Aligned constant does NOT flag mismatch
    aligned = next(link for link in xw["links"] if link["symbolName"] == "ALIGNED_TOKEN_TTL")
    assert aligned["status"] == "aligned"
    assert aligned["mismatch"] is False

    # Spec reconstruction integration produces SpecDriftFinding automatically
    hook_res = crosswalk_for_spec_reconstruction(repo, out, bundle=bundle, kb=kb)
    assert hook_res["specDriftFindings"]
    assert hook_res["specDriftFindings"][0]["specValue"] == 259200
    assert hook_res["specDriftFindings"][0]["codeValue"] == 604800

    tm, _invs = run_spec_reconstruction(
        repo=repo,
        output_dir=out,
        fingerprint={},
        attack_surface={},
        value_flow={},
        actors={},
        existing_tm={},
        skip_tools=True,
    )
    assert any("259200" in sd.expected and "604800" in sd.actual for sd in tm.specDriftFindings)

    # Wire into basanos-mcp inspect_code_and_spec (allowed in p2/p4/p6; blocked in p1)
    server = BasanosMcpServer(workspace=tmp_path)
    bad_phase = server.call_tool(
        "inspect_code_and_spec",
        {"repo": str(repo), "output_dir": str(out), "action": "spec_claim_crosswalk", "phase": "p1"},
    )
    assert bad_phase["ok"] is False
    assert bad_phase["code"] == PHASE_ORDER_VIOLATION

    # Close p0 & p1 so p2 phase gate passes cleanly
    for ph in ("p0", "p1"):
        pc.record_waiver(out, ph, ("*",), f"test close {ph}")
    ok_mcp = server.call_tool(
        "inspect_code_and_spec",
        {"repo": str(repo), "output_dir": str(out), "action": "spec_claim_crosswalk", "phase": "p2"},
    )
    assert ok_mcp.get("ok") is True or ok_mcp.get("spilled") is True

    # Tampering the source doc on disk invalidates INV-01 SHA-256 verification
    _write(repo, "docs/rfc-042.md", rfc_text.replace("72h", "24h"))
    tampered = spec_claim_crosswalk(bundle, kb, repo=repo)
    assert any(link["spanVerified"] is False for link in tampered["links"])


# ── BASANOS-225: Multi-substrate p2 Threat Modeling ───────────────────────────


def test_basanos_225_invariants_vacuous_spec_error_and_exact_mitigation_cutset(tmp_path):
    out = tmp_path / "audit-output"
    all_five = [s.value for s in SubstrateId]
    prep = prepare_multi_substrate_invariant_expressions(
        [
            {"id": "INV-EVM", "substrate": "evm_protocol", "property": "totalAssets >= totalSupply"},
            {"id": "INV-RS-PROP", "substrate": "systems_native", "dialect": "rust_proptest", "property": "len <= cap"},
            {"id": "INV-RS-KANI", "substrate": "systems_native", "dialect": "rust_kani", "property": "no oob"},
            {"id": "INV-PY", "substrate": "app_service", "property": "tenant_id == ctx.tenant_id"},
            {"id": "INV-INFRA", "substrate": "infra_policy", "dialect": "logos_z3", "property": "no privileged pod"},
            {"id": "INV-SC", "substrate": "supply_chain", "dialect": "logos_souffle", "property": "no build egress"},
        ],
        all_five,
        output_dir=out,
    )
    assert prep["proposalCount"] == 6
    applied = apply_multi_substrate_invariant_expressions(prep["proposals"], output_dir=out)
    assert applied["appliedCount"] == 6
    assert (out / "p2_threat_modeling" / "invariants.json").is_file()

    # Fail closed on trivial tautology or prose
    with pytest.raises(ValueError, match="tautology"):
        apply_multi_substrate_invariant_expressions(
            [{"id": "BAD-1", "substrate": "app_service", "dialect": "python_hypothesis", "expression": "assert true"}]
        )
    with pytest.raises(ValueError, match="assertion syntax"):
        apply_multi_substrate_invariant_expressions(
            [{"id": "BAD-2", "substrate": "systems_native", "dialect": "rust_kani", "expression": "just english prose"}]
        )

    # SABOTAGE GATE: Vacuous lifecycle spec MUST fail with VACUOUS_SPEC_ERROR
    vacuous_spec = {
        "name": "vacuous-lease",
        "substrate": "systems_native",
        "states": ["IDLE", "ACTIVE"],
        "initialStates": ["IDLE"],
        "transitions": [
            {"src": "IDLE", "dst": "ACTIVE", "action": "acquire", "guard": "false"},
        ],
        "invariants": [
            {"id": "V-1", "description": "never active", "forbiddenStates": ["ACTIVE"]},
        ],
    }
    res_vac = run_multi_substrate_design_model_check(vacuous_spec, output_dir=out, use_logos=False)
    assert res_vac["status"] == "error"
    assert res_vac["error"] == VACUOUS_SPEC_ERROR
    assert res_vac["code"] == VACUOUS_SPEC_ERROR
    assert res_vac["vacuous"] is True

    with pytest.raises(VacuousSpecError) as exc_info:
        run_multi_substrate_design_model_check(vacuous_spec, raise_on_vacuous=True, use_logos=False)
    assert exc_info.value.code == VACUOUS_SPEC_ERROR

    # Non-vacuous lifecycle detecting unguarded privileged transition & forbidden state
    vuln_sm = {
        "name": "session-lifecycle",
        "substrate": "app_service",
        "states": ["ANON", "AUTH", "ADMIN_TAKEOVER"],
        "initialStates": ["ANON"],
        "terminalStates": ["ADMIN_TAKEOVER"],
        "transitions": [
            {"src": "ANON", "dst": "AUTH", "action": "login", "guard": "valid_jwt"},
            {"src": "AUTH", "dst": "ADMIN_TAKEOVER", "action": "escalate", "guard": "", "privileged": True},
        ],
        "invariants": [
            {"id": "S-1", "description": "no unguarded escalation", "forbiddenStates": ["ADMIN_TAKEOVER"], "requiredGuardOnPrivileged": True},
        ],
    }
    sm_analysis = analyze_multi_substrate_state_machines([vuln_sm], output_dir=out)
    assert sm_analysis["machines"][0]["unguardedPrivilegedTransitions"]
    mc_res = run_multi_substrate_design_model_check(vuln_sm, output_dir=out, use_logos=False)
    assert mc_res["status"] == "violated"
    assert len(mc_res["violations"]) == 2

    # EXACT MITIGATION CUTSET GATE across multi-language attack graph:
    # A greedy frequency heuristic picking `m_decoy` (hits 3 paths) would still need 3 more picks (=4 total),
    # whereas the true exact minimum hitting set is {m_a, m_b, m_c} (=3 total)!
    attack_paths = [
        {"id": "P1", "substrates": ["app_service", "infra_policy"], "mitigations": ["m_decoy", "m_a"]},
        {"id": "P2", "substrates": ["systems_native", "supply_chain"], "mitigations": ["m_decoy", "m_b"]},
        {"id": "P3", "substrates": ["evm_protocol", "app_service"], "mitigations": ["m_decoy", "m_c"]},
        {"id": "P4", "substrates": ["app_service"], "mitigations": ["m_a", "m_x1"]},
        {"id": "P5", "substrates": ["systems_native"], "mitigations": ["m_b", "m_x2"]},
        {"id": "P6", "substrates": ["infra_policy"], "mitigations": ["m_c", "m_x3"]},
    ]
    cut = compute_multi_substrate_mitigation_cutset(attack_paths, output_dir=out, use_logos=False)
    assert cut["status"] == "ok"
    assert cut["allPathsSevered"] is True
    assert cut["cutsetSize"] == 3
    assert set(cut["cutset"]) == {"m_a", "m_b", "m_c"}
    assert set(cut["substratesSpanned"]) == {"app_service", "evm_protocol", "infra_policy", "supply_chain", "systems_native"}


# ── BASANOS-226: Multi-substrate p3 Static Analyzers & SARIF Normalizer ──────


def test_basanos_226_missing_binaries_honest_ledger_and_sarif_cwe_dedup(tmp_path):
    repo = tmp_path / "svc"
    out_all_missing = tmp_path / "out-missing"
    out_partial = tmp_path / "out-partial"
    _write(repo, "api/users.py", "def get_user(q):\n    return q\n")

    assert {"clippy", "clang-tidy", "semgrep", "joern", "bandit", "spotbugs", "trivy", "slither", "aderyn"} <= set(ANALYZER_SPECS)

    # Bubblewrap command wrapping when bwrap is installed
    wrapped, airgapped = wrap_bubblewrap_cmd(["bandit", "-r", "."], repo, which_fn=lambda b: "/usr/bin/bwrap" if b == "bwrap" else None)
    assert airgapped is True
    assert wrapped[:2] == ["bwrap", "--unshare-net"]

    # SABOTAGE GATE 1A: All optional binaries missing -> ledger records `skipped`, NEVER `ran`!
    res_missing = run_multi_substrate_static_analyzers(
        repo,
        out_all_missing,
        substrates=["app_service"],
        which_fn=lambda _bin: None,
    )
    assert res_missing["ledgerStatus"] == pc.SKIPPED
    ledger_missing = pc.load_ledger(out_all_missing)
    assert ledger_missing["runs"]["standard_static_analyzers"]["status"] == pc.SKIPPED
    assert all(r["status"] == "skipped" for r in res_missing["runs"])

    # SABOTAGE GATE 1B & 2: Semgrep + Bandit installed, Joern + SpotBugs missing -> ledger `degraded`
    # AND duplicate CWE-89 finding at (api/users.py, 42) across Semgrep + Bandit collapses into 1!
    semgrep_sarif = json.dumps({
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "Semgrep",
                    "rules": [{"id": "python.sqlalchemy.sqli", "properties": {"tags": ["CWE-89"]}}],
                }
            },
            "results": [{
                "ruleId": "python.sqlalchemy.sqli",
                "level": "error",
                "message": {"text": "SQL injection via formatted query"},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": "./api/users.py"}, "region": {"startLine": 42}}}],
            }],
        }],
    })
    bandit_json = json.dumps({
        "results": [{
            "test_id": "B608",
            "issue_severity": "MEDIUM",
            "issue_text": "Possible SQL injection vector through string-based query construction.",
            "filename": "api/users.py",
            "line_number": 42,
            "issue_cwe": {"id": 89},
        }]
    })

    def _fake_which(binary: str) -> str | None:
        return f"/usr/bin/{binary}" if binary in ("semgrep", "bandit") else None

    def _fake_runner(cmd: list[str], cwd: Path, timeout: int) -> tuple[int, str, str]:
        del cwd, timeout
        if cmd[0] == "semgrep":
            return 1, semgrep_sarif, ""
        if cmd[0] == "bandit":
            return 1, bandit_json, ""
        return 127, "", "missing"

    res_partial = run_multi_substrate_static_analyzers(
        repo,
        out_partial,
        substrates=["app_service"],
        airgap=False,
        which_fn=_fake_which,
        runner_fn=_fake_runner,
    )
    assert res_partial["ledgerStatus"] == pc.DEGRADED
    ledger_partial = pc.load_ledger(out_partial)
    assert ledger_partial["runs"]["standard_static_analyzers"]["status"] == pc.DEGRADED
    assert res_partial["rawFindingsCount"] == 2
    assert res_partial["deduplicatedFindingsCount"] == 1
    assert res_partial["collapsedDuplicates"] == 1

    f0 = res_partial["findings"][0]
    assert (f0["file"], f0["line"], f0["cwe"]) == ("api/users.py", 42, "CWE-89")
    assert f0["tools"] == ["bandit", "semgrep"]
    assert f0["severity"] == "high"  # highest severity preserved
    assert res_partial["sarif"]["version"] == "2.1.0"
    assert len(res_partial["sarif"]["runs"][0]["results"]) == 1

    # Verify Clippy JSON + Clang-Tidy normalizers + direct SARIF dedup
    clippy_raw = json.dumps({
        "reason": "compiler-message",
        "message": {
            "level": "warning",
            "code": {"code": "clippy::unwrap_used"},
            "message": "used unwrap() on Option",
            "spans": [{"file_name": "src/lib.rs", "line_start": 10, "is_primary": True}],
        },
    })
    clang_raw = "native/buf.cpp:20:5: warning: dereference of null pointer [clang-analyzer-core.NullDereference]\n"
    c_findings = normalize_clippy_json(clippy_raw)
    ct_findings = normalize_clang_tidy_output(clang_raw)
    assert c_findings[0].cwe == "CWE-755"
    assert ct_findings[0].cwe == "CWE-476"
    assert len(merge_and_deduplicate_findings([*normalize_sarif_210(json.loads(semgrep_sarif)), *normalize_bandit_json(bandit_json)])) == 1


# ── BASANOS-227: Universal Standalone Detectors & Unattended p0->p3 Closure ──


def test_basanos_227_unattended_p0_to_p3_closes_pure_rust_and_pure_python_without_evm_waivers(tmp_path):
    # 1. Pure Rust repo
    rust_repo = tmp_path / "pure-rust"
    rust_out = tmp_path / "rust-out"
    _write(rust_repo, "Cargo.toml", '[package]\nname = "kernel"\nversion = "0.1.0"\n')
    _write(rust_repo, "Cargo.lock", '[[package]]\nname = "serde"\nversion = "1.0.200"\n')
    _write(
        rust_repo,
        "src/lib.rs",
        "pub fn compute(x: u64) -> u32 {\n"
        "    x as u32\n"
        "}\n",
    )

    rust_res = run_unattended_p0_to_p3(
        rust_repo,
        rust_out,
        which_fn=lambda _b: None,
    )
    assert rust_res["ok"] is True
    assert "systems_native" in rust_res["substrates"]
    assert "evm_protocol" not in rust_res["substrates"]
    for phase in ("p0", "p1", "p2", "p3"):
        assert rust_res["phaseClosure"][phase]["closed"] is True
        assert rust_res["phaseClosure"][phase]["waivedCount"] == 0
    # Verify actual phase_closure agrees with ZERO manual waivers
    rust_closures = {c.phase: c for c in pc.closure(rust_out)}
    for phase in ("p0", "p1", "p2", "p3"):
        assert rust_closures[phase].closed() is True
        assert rust_closures[phase].waived == ()
    assert "vyper_scan" in rust_closures["p3"].auto_na
    assert "bytecode_evm_analysis" in rust_closures["p3"].auto_na

    # 2. Pure Python repo
    py_repo = tmp_path / "pure-python"
    py_out = tmp_path / "py-out"
    _write(py_repo, "uv.lock", '[[package]]\nname = "fastapi"\nversion = "0.115.0"\n')
    _write(
        py_repo,
        "app/service.py",
        "import hashlib\n"
        "from fastapi import FastAPI\n"
        "app = FastAPI()\n\n"
        "@app.get('/health')\n"
        "def health():\n"
        "    # TODO: check auth before prod\n"
        "    return hashlib.md5(b'ok').hexdigest()\n",
    )
    py_res = run_unattended_p0_to_p3(
        py_repo,
        py_out,
        which_fn=lambda _b: None,
    )
    assert py_res["ok"] is True
    assert "app_service" in py_res["substrates"]
    assert "evm_protocol" not in py_res["substrates"]
    for phase in ("p0", "p1", "p2", "p3"):
        assert py_res["phaseClosure"][phase]["closed"] is True
        assert py_res["phaseClosure"][phase]["waivedCount"] == 0
    assert py_res["detectors"]["totalFindings"] >= 2  # weak-crypto-hash + todo-security-marker

    # Also test universal detectors directly over FactBundle (taint + effect)
    bundle = FactBundle()
    bundle.add("symbols", {
        "symbol_id": "sym:ep",
        "substrate": "app_service",
        "name": "handle",
        "qualified_name": "app::handle",
        "kind": "function",
        "file": "app.py",
        "line_start": 1,
        "line_end": 20,
    })
    bundle.add("entrypoints", {
        "entrypoint_id": "ep:1",
        "symbol_id": "sym:ep",
        "substrate": "app_service",
        "kind": "http_route",
        "protocol": "http",
        "route_or_selector": "POST /pay",
        "file": "app.py",
        "line": 1,
        "visibility": "public",
        "auth_required": False,
    })
    bundle.add("external_sinks", {
        "sink_id": "sink:1",
        "symbol_id": "sym:ep",
        "sink_kind": "http_request",
        "target": "requests.post",
        "file": "app.py",
        "line": 5,
    })
    bundle.add("state_mutations", {
        "mutation_id": "mut:1",
        "symbol_id": "sym:ep",
        "target_resource": "balances",
        "slot_or_table": "balances",
        "mutation_kind": "sql_update",
        "file": "app.py",
        "line": 12,
    })
    det = run_all_universal_detectors(bundle, repo=py_repo, substrates=["app_service"])
    assert det["results"]["taint_scan"]["findingsCount"] == 1
    assert det["results"]["effect_scan"]["findingsCount"] == 1
    assert det["results"]["spec_conformance_scan"]["findingsCount"] == 1


# ── BASANOS-228: unsafe_ffi_scan & tenant_rls_scan ───────────────────────────


def test_basanos_228_unsafe_ffi_scan_and_tenant_rls_1_of_12_sabotage(tmp_path):
    # 1. systems_native: unsafe_ffi_scan
    native_repo = tmp_path / "ffi-crate"
    _write(
        native_repo,
        "src/ffi.rs",
        '#[no_mangle]\n'
        'pub unsafe extern "C" fn ingest_packet(ptr: *mut u8, len: usize) -> i32 {\n'
        '    let slice = std::slice::from_raw_parts_mut(ptr, len);\n'
        '    let first = slice.first().unwrap();\n'
        '    *first as i32\n'
        '}\n',
    )
    ffi_res = run_unsafe_ffi_scan(FactBundle(), repo=native_repo)
    rules_hit = {f["ruleId"] for f in ffi_res["findings"]}
    assert "ffi-panic-unwind" in rules_hit
    assert "ffi-unchecked-length" in rules_hit
    assert "raw-pointer-aliasing" in rules_hit

    # 2. app_service SABOTAGE GATE: 11 of 12 repository queries enforce `WHERE owner_id = :ctx`,
    #    1 query (`get_invoice_leaked`) omits `WHERE owner_id = :ctx` -> caught deterministically!
    app_repo = tmp_path / "tenant-app"
    query_defs = []
    for i in range(1, 12):
        query_defs.append(
            f"def query_invoice_{i}(db, inv_id, ctx):\n"
            f'    return db.execute("SELECT id, total FROM invoices WHERE id = :id AND owner_id = :ctx", {{"id": inv_id, "ctx": ctx}})\n'
        )
    # 12th query omits owner_id!
    query_defs.append(
        "def get_invoice_leaked(db, inv_id):\n"
        '    return db.execute("SELECT id, total FROM invoices WHERE id = :id", {"id": inv_id})\n'
    )
    _write(app_repo, "src/repositories/invoices.py", "\n".join(query_defs))

    rls_res = run_tenant_rls_scan(FactBundle(), repo=app_repo)
    assert rls_res["totalQueriesChecked"] == 12
    assert rls_res["verifiedTenantScopedQueries"] == 11
    assert rls_res["findingsCount"] == 1
    leak = rls_res["findings"][0]
    assert leak["ruleId"] == "missing-tenant-rls-filter"
    assert leak["function"] == "get_invoice_leaked"
    assert leak["table"] == "invoices"
    assert leak["expectedColumns"] == ["owner_id"]


# ── BASANOS-229: Call-Reachable CVE Triage ───────────────────────────────────


def test_basanos_229_call_reachable_cve_promotes_and_dead_crate_downgrades(tmp_path):
    repo = tmp_path / "rust-svc"
    out = tmp_path / "audit-output"
    _write(
        repo,
        "Cargo.lock",
        '[[package]]\nname = "dead-xml"\nversion = "0.4.1"\nchecksum = "aaa"\n\n'
        '[[package]]\nname = "vuln-jwt"\nversion = "1.2.0"\nchecksum = "bbb"\n',
    )
    sbom = run_multi_substrate_sbom(repo, output_dir=out)

    bundle = FactBundle()
    bundle.add("symbols", {
        "symbol_id": "sym:login",
        "substrate": "systems_native",
        "name": "login_handler",
        "qualified_name": "api::login_handler",
        "kind": "function",
        "file": "src/api.rs",
        "line_start": 10,
        "line_end": 25,
        "visibility": "public",
    })
    bundle.add("symbols", {
        "symbol_id": "sym:verify",
        "substrate": "systems_native",
        "name": "verify_token",
        "qualified_name": "auth::verify_token",
        "kind": "function",
        "file": "src/auth.rs",
        "line_start": 5,
        "line_end": 18,
        "visibility": "private",
    })
    bundle.add("entrypoints", {
        "entrypoint_id": "ep:login",
        "symbol_id": "sym:login",
        "substrate": "systems_native",
        "kind": "http_route",
        "protocol": "http",
        "route_or_selector": "POST /login",
        "file": "src/api.rs",
        "line": 10,
        "visibility": "public",
        "auth_required": False,
    })
    bundle.add("call_edges", {
        "edge_id": "ce:1",
        "caller_symbol_id": "sym:login",
        "callee_symbol_id": "sym:verify",
        "callee_name": "verify_token",
        "file": "src/api.rs",
        "line": 15,
        "call_kind": "internal_call",
    })
    bundle.add("call_edges", {
        "edge_id": "ce:2",
        "caller_symbol_id": "sym:verify",
        "callee_symbol_id": "",
        "callee_name": "vuln_jwt::decode_unchecked",
        "file": "src/auth.rs",
        "line": 12,
        "call_kind": "external_crate_call",
    })

    facts_dir = out / "p1_fingerprinting" / "facts"
    bundle.export_parquet(facts_dir)

    advisories = [
        {
            "advisoryId": "RUSTSEC-2026-0001",
            "cve": "CVE-2026-11111",
            "package": "dead-xml",
            "ecosystem": "cargo",
            "affectedRange": "<0.5.0",
            "vulnerableSymbols": ["parse_untrusted_xml"],
            "severity": "critical",
            "summary": "Unreachable XML parser DoS",
        },
        {
            "advisoryId": "RUSTSEC-2026-0002",
            "cve": "CVE-2026-22222",
            "package": "vuln-jwt",
            "ecosystem": "cargo",
            "affectedRange": ">=1.0.0, <1.3.0",
            "vulnerableSymbols": ["decode_unchecked"],
            "severity": "high",
            "kev": True,
            "summary": "JWT alg=none signature bypass",
        },
    ]

    triage = run_call_reachable_cve_triage(
        bundle,
        advisories,
        output_dir=out,
        dependencies_parquet=Path(sbom["parquetPath"]),
        call_edges_parquet=facts_dir / "call_edges.parquet",
    )
    assert triage["matchedCount"] == 2
    assert triage["reachableLeadCount"] == 1
    assert triage["unreachableDepCount"] == 1

    downgraded = triage["downgradedDeps"][0]
    assert downgraded["package"] == "dead-xml"
    assert downgraded["status"] == STATUS_UNREACHABLE_DEP
    assert downgraded["promotedToP4"] is False
    assert downgraded["effectiveSeverity"] == "informational"

    lead = triage["p4BriefingLeads"][0]
    assert lead["package"] == "vuln-jwt"
    assert lead["status"] == STATUS_REACHABLE_LEAD
    assert lead["promotedToP4"] is True
    assert lead["effectiveSeverity"] == "critical"
    assert lead["callPath"] == ["api::login_handler", "auth::verify_token", "vuln_jwt::decode_unchecked"]
    assert (out / "p3_automated_triage" / "known-exploits.json").is_file()
