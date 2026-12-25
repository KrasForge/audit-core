"""ADR-0015 Wave A tests (`BASANOS-210`..`BASANOS-215`) + mandatory sabotage & parity gates."""

from __future__ import annotations

import hashlib
import json
import stat
from pathlib import Path

import pytest
from starlette.testclient import TestClient

from audit_core import engagement_mode as em
from audit_core import phase_closure as pc
from audit_core.basanos_mcp import (
    NAMESPACES,
    PHASE_ORDER_VIOLATION,
    PORT,
    SPILL_THRESHOLD_BYTES,
    BasanosMcpServer,
    create_basanos_mcp_app,
)
from audit_core.facts.parquet_io import PARQUET_MAGIC, read_parquet
from audit_core.substrates import (
    CUSTODY_ENGAGEMENT_AIRGAP,
    PROVENANCE_DRIFT,
    SUBSTRATE_PROTOCOL_VERSION,
    CustodyLatticeViolation,
    SubstrateId,
    UnknownSubstrateError,
    default_registry,
    init_engagement_airgap_kb,
    normalize_target_profile,
    run_multi_substrate_sbom,
    run_multi_substrate_scope_recon,
    verify_multi_substrate_provenance,
)


@pytest.fixture(autouse=True)
def _gate_on(monkeypatch):
    monkeypatch.setenv("AUDIT_CORE_PHASE_GATE", "on")
    monkeypatch.delenv("AUDIT_CORE_DIAGNOSTIC", raising=False)


def _write(root: Path, rel: str, content: str | bytes) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(content, bytes):
        path.write_bytes(content)
    else:
        path.write_text(content, encoding="utf-8")
    return path


def _write_json(root: Path, rel: str, data: dict) -> Path:
    return _write(root, rel, json.dumps(data, indent=2))


# ── BASANOS-210: Substrate protocol, registry & target-profile compatibility ──


def test_basanos_210_registry_and_legacy_evm_profile_zero_migration():
    reg = default_registry()
    assert set(reg.registered_ids()) == set(SubstrateId)
    for sid in SubstrateId:
        adapter = reg.get(sid)
        assert adapter.protocol_version == SUBSTRATE_PROTOCOL_VERSION

    # Legacy single-substrate EVM target-profile.json validates with ZERO migration
    legacy_evm = {
        "protocolType": "vault",
        "priorityObjectives": ["1", "2", "5"],
        "selection": {"zkOrMathHeavy": False, "prizePool": 100000},
        "competitiveEdge": ["ERC-4626 inflation analysis"],
        "coverageLimitation": "",
        "notes": "legacy EVM golden fixture",
    }
    norm = normalize_target_profile(legacy_evm)
    assert norm.substrates == (SubstrateId.EVM_PROTOCOL,)
    assert norm.multi_substrate_declared is False
    assert norm.protocol_type == "vault"
    # Round-trip preserves legacy shape without injecting v2 keys
    rt = norm.to_dict()
    assert "substrates" not in rt
    assert rt["protocolType"] == "vault"
    assert rt["priorityObjectives"] == ["1", "2", "5"]

    # Polyglot multi-substrate target-profile.json
    poly = normalize_target_profile({
        "schemaVersion": "basanos.target-profile-v2",
        "substrates": ["systems_native", "app_service", "infra_policy"],
        "signals": {
            "hasLedgerStateMachine": False,
            "unsafeBlockCount": 7,
            "multiPrincipalStorageCount": 3,
            "coupledFeedbackDynamics": True,
            "oracleOrCurvePresent": False,
        },
    })
    assert poly.multi_substrate_declared is True
    assert poly.substrates == (
        SubstrateId.SYSTEMS_NATIVE,
        SubstrateId.APP_SERVICE,
        SubstrateId.INFRA_POLICY,
    )
    assert poly.signals.unsafe_block_count == 7
    assert poly.signals.coupled_feedback_dynamics is True


def test_basanos_210_unknown_substrate_fails_closed():
    reg = default_registry()
    with pytest.raises(UnknownSubstrateError):
        reg.get("quantum_blockchain")
    with pytest.raises(UnknownSubstrateError):
        reg.validate_ids(["evm_protocol", "unknown_substrate_xyz"])
    with pytest.raises(UnknownSubstrateError):
        normalize_target_profile({"substrates": ["evm_protocol", "bogus_vm"]})


# ── BASANOS-211: internal_dogfood mode & dynamic computed closure ─────────────


def test_basanos_211_internal_dogfood_mode_waives_ceremony_keeps_p9_p10(tmp_path):
    res = pc.set_engagement_mode(tmp_path, "internal_dogfood")
    waived = set(res["waived"])
    assert waived == {
        "engagement_terms",
        "scope_signoff",
        "intake",
        "effort_estimate",
        "disclosure",
    }
    # sbom stays required in internal_dogfood, and p9 & p10 stay required
    assert "sbom" not in waived
    p9 = next(c for c in pc.closure(tmp_path) if c.phase == "p9")
    p10 = next(c for c in pc.closure(tmp_path) if c.phase == "p10")
    assert not p9.closed()
    assert not p10.closed()
    assert "remediation_check" in p9.open_tools
    assert "monitor_placement" in p10.open_tools


def test_basanos_211_golden_evm_ledger_byte_for_byte_preserved(tmp_path):
    # Legacy EVM target-profile without `substrates` must NOT trigger multi-substrate rule-outs
    _write_json(tmp_path, "p0_scoping/target-profile.json", {
        "protocolType": "lending",
        "priorityObjectives": ["1", "2"],
    })
    _write_json(tmp_path, "p1_fingerprinting/skeleton.json", {
        "files": [{"path": "src/Vault.sol"}],
    })
    na = em.auto_na(tmp_path)
    assert set(na.keys()) == {"vyper_scan", "zk_provenance"}
    assert "conservation_scan" not in na
    assert "pause_coverage_scan" not in na
    assert "chora_sweep" not in na
    assert "unsafe_ffi_scan" not in na
    assert not pc.ledger_path(tmp_path).exists()


def test_basanos_211_dynamic_ruleouts_and_rs_scope_expansion_reopens_without_ledger_write(tmp_path):
    # Start as pure app_service with zero multi-principal storage, zero ledger, zero feedback
    _write_json(tmp_path, "p0_scoping/target-profile.json", {
        "schemaVersion": "basanos.target-profile-v2",
        "substrates": ["app_service"],
        "signals": {
            "hasLedgerStateMachine": False,
            "multiPrincipalStorageCount": 0,
            "coupledFeedbackDynamics": False,
            "oracleOrCurvePresent": False,
        },
    })
    _write_json(tmp_path, "p0_scoping/scope.json", {
        "inScope": ["src/api/server.py"],
    })
    _write_json(tmp_path, "p4_manual_review/safety-assumptions.json", {
        "assumptions": [],
    })

    # Seed an existing phase-ledger.json and capture its exact bytes
    pc.record_run(tmp_path, "scope_recon")
    ledger_file = pc.ledger_path(tmp_path)
    ledger_bytes_before = ledger_file.read_bytes()

    closures = {c.phase: c for c in pc.closure(tmp_path)}
    assert "unsafe_ffi_scan" in closures["p3"].auto_na
    assert "tenant_rls_scan" in closures["p3"].auto_na
    assert "conservation_scan" in closures["p3"].auto_na
    assert "pause_coverage_scan" in closures["p3"].auto_na
    assert "prepare_assumption_challenges" in closures["p5"].auto_na
    assert "apply_assumption_challenges" in closures["p5"].auto_na
    assert "laplace_trace_inspect" in closures["p6"].auto_na
    assert "fault_schedule_probe" in closures["p6"].auto_na
    assert "chora_sweep" in closures["p6"].auto_na

    # SABOTAGE/PARITY GATE: ledger bytes MUST NOT have been mutated by computed rule-outs
    assert ledger_file.read_bytes() == ledger_bytes_before

    # Now expand scope.json to add a Rust crate (.rs) AND add a safety assumption -> MUST dynamically reopen!
    _write_json(tmp_path, "p0_scoping/scope.json", {
        "inScope": ["src/api/server.py", "crates/engine/src/lib.rs"],
    })
    _write_json(tmp_path, "p4_manual_review/safety-assumptions.json", {
        "assumptions": [{"site": "src/api/server.py:12", "assumed_predicate": "tenant_id != None"}],
    })

    reopened = {c.phase: c for c in pc.closure(tmp_path)}
    assert "unsafe_ffi_scan" in reopened["p3"].open_tools
    assert "unsafe_ffi_scan" not in reopened["p3"].auto_na
    assert "laplace_trace_inspect" in reopened["p6"].open_tools
    assert "fault_schedule_probe" in reopened["p6"].open_tools
    assert "prepare_assumption_challenges" in reopened["p5"].open_tools
    assert "apply_assumption_challenges" in reopened["p5"].open_tools
    # Stored ledger STILL unchanged byte-for-byte!
    assert ledger_file.read_bytes() == ledger_bytes_before


# ── BASANOS-212: Multi-substrate p0 scope-recon & sbom ────────────────────────


def test_basanos_212_multi_substrate_scope_and_sbom_exclusions_and_parquet(tmp_path):
    repo = tmp_path / "polyglot-repo"
    out = tmp_path / "audit-output"

    # First-party files across substrates
    _write(repo, "crates/core/src/lib.rs", "pub fn run() -> u32 { 42 }\n")
    _write(repo, "services/api/app.py", "def handler(): return 1\n")
    _write(repo, "native/calc.cpp", "int add(int a, int b) { return a + b; }\n")
    _write(repo, "web/index.ts", "export const ok = true;\n")
    _write(repo, "java/App.java", "public class App {}\n")
    _write(repo, "deploy/app.yaml", "apiVersion: apps/v1\nkind: Deployment\nspec:\n  template:\n    spec:\n      containers:\n      - name: api\n        image: ghcr.io/org/api:1.2.3\n")
    _write(repo, "infra/main.tf", 'module "vpc" {\n  source = "terraform-aws-modules/vpc/aws"\n  version = "5.1.0"\n}\n')

    # Real lockfiles (6 distinct ecosystems)
    _write(repo, "Cargo.lock", '[[package]]\nname = "serde"\nversion = "1.0.200"\nchecksum = "abcd"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n\n[[package]]\nname = "tokio"\nversion = "1.37.0"\nchecksum = "ef01"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n')
    _write(repo, "uv.lock", '[[package]]\nname = "fastapi"\nversion = "0.115.0"\n[package.sdist]\nhash = "sha256:112233"\n')
    _write(repo, "package-lock.json", json.dumps({
        "lockfileVersion": 3,
        "packages": {
            "": {"dependencies": {"express": "^4.19.0"}},
            "node_modules/express": {"version": "4.19.2", "integrity": "sha512-xyz"},
        },
    }))
    _write(repo, "compile_commands.json", json.dumps([
        {"directory": "/src", "command": "clang++ -O2 calc.cpp -lssl -lcrypto", "file": "native/calc.cpp"}
    ]))
    _write(repo, "CMakeLists.txt", "find_package(OpenSSL 3.0 REQUIRED)\n")
    _write(repo, "pom.xml", """<project><dependencies>
        <dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web</artifactId><version>3.3.0</version></dependency>
    </dependencies></project>""")

    # Excluded vendored/test/bench/generated files & lockfiles (MUST be ignored!)
    _write(repo, "third_party/zlib/zlib.c", "int z() { return 0; }\n")
    _write(repo, "vendor/foo/Cargo.lock", '[[package]]\nname = "evil-vendored"\nversion = "9.9.9"\n')
    _write(repo, "node_modules/leftpad/index.js", "module.exports = 1;\n")
    _write(repo, "lib/forge-std/Test.sol", "contract Test {}\n")
    _write(repo, "tests/test_app.py", "def test_x(): pass\n")
    _write(repo, "benches/perf_bench.rs", "fn bench() {}\n")
    _write(repo, "generated/proto_pb2.py", "X = 1\n")

    scope = run_multi_substrate_scope_recon(repo)
    assert "crates/core/src/lib.rs" in scope.in_scope
    assert "services/api/app.py" in scope.in_scope
    for bad in (
        "third_party/zlib/zlib.c",
        "vendor/foo/Cargo.lock",
        "node_modules/leftpad/index.js",
        "lib/forge-std/Test.sol",
        "tests/test_app.py",
        "benches/perf_bench.rs",
        "generated/proto_pb2.py",
    ):
        assert bad not in scope.in_scope

    sbom = run_multi_substrate_sbom(repo, output_dir=out)
    dep_names = {d["name"] for d in sbom["dependencies"]}
    assert {"serde", "tokio", "fastapi", "express", "ssl", "crypto", "OpenSSL", "org.springframework.boot:spring-boot-starter-web"} <= dep_names
    assert "evil-vendored" not in dep_names

    # CycloneDX + Parquet row count ground truth parity
    cdx_components = sbom["cyclonedx"]["components"]
    assert sbom["cyclonedx"]["bomFormat"] == "CycloneDX"
    assert len(cdx_components) == sbom["totalDependencies"]

    pq_path = Path(sbom["parquetPath"])
    assert pq_path.is_file()
    raw_pq = pq_path.read_bytes()
    assert raw_pq[:4] == PARQUET_MAGIC and raw_pq[-4:] == PARQUET_MAGIC
    cols, pq_rows = read_parquet(pq_path)
    assert len(pq_rows) == len(cdx_components) == sbom["totalDependencies"]
    assert {c.name for c in cols} == {"dep_id", "name", "version", "ecosystem", "purl", "lockfile", "checksum", "direct"}


# ── BASANOS-213: Generalized provenance-check (OCI / SLSA / ELF / Wasm) ───────


def test_basanos_213_oci_slsa_and_elf_wasm_tamper_flags_provenance_drift(tmp_path):
    commit = "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678"

    # Build a valid OCI image layout
    img_dir = tmp_path / "oci"
    layer_bytes = b"layer-filesystem-tar-payload-v1"
    config_bytes = b'{"architecture":"amd64","os":"linux"}'
    layer_sha = hashlib.sha256(layer_bytes).hexdigest()
    config_sha = hashlib.sha256(config_bytes).hexdigest()
    _write(img_dir, f"blobs/sha256/{layer_sha}", layer_bytes)
    _write(img_dir, f"blobs/sha256/{config_sha}", config_bytes)
    manifest = {
        "schemaVersion": 2,
        "config": {"digest": f"sha256:{config_sha}", "size": len(config_bytes)},
        "layers": [{"digest": f"sha256:{layer_sha}", "size": len(layer_bytes)}],
    }
    manifest_path = _write_json(img_dir, "manifest.json", manifest)
    manifest_sha = hashlib.sha256(manifest_path.read_bytes()).hexdigest()

    slsa = {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"name": "ghcr.io/krasforge/worker", "digest": {"sha256": manifest_sha}}],
        "predicate": {
            "buildDefinition": {
                "resolvedDependencies": [{"uri": "git+https://example/repo", "digest": {"gitCommit": commit}}]
            }
        },
    }

    # Build valid ELF and Wasm binaries
    elf_path = _write(tmp_path, "bin/daemon", b"\x7fELF\x02\x01\x01\x00" + b"clean-elf-payload")
    wasm_path = _write(tmp_path, "bin/kernel.wasm", b"\x00asm\x01\x00\x00\x00" + b"clean-wasm")
    elf_sha = hashlib.sha256(elf_path.read_bytes()).hexdigest()
    wasm_sha = hashlib.sha256(wasm_path.read_bytes()).hexdigest()

    prov_out = tmp_path / "p0_scoping" / "provenance.json"
    clean = verify_multi_substrate_provenance(
        expected_commit=commit,
        oci_images=[(img_dir, slsa)],
        binaries=[
            {"path": str(elf_path), "expectedSha256": elf_sha, "gitCommit": commit},
            {"path": str(wasm_path), "expectedSha256": wasm_sha, "gitCommit": commit},
        ],
        output_path=prov_out,
    )
    assert clean["status"] == "verified"
    assert clean["driftDetected"] is False
    assert clean["flags"] == []

    # SABOTAGE 1: Tamper 1 byte in the container layer
    tampered_layer = bytearray(layer_bytes)
    tampered_layer[-1] ^= 0x01
    (img_dir / "blobs" / "sha256" / layer_sha).write_bytes(bytes(tampered_layer))
    drift_oci = verify_multi_substrate_provenance(
        expected_commit=commit,
        oci_images=[(img_dir, slsa)],
        output_path=prov_out,
    )
    assert drift_oci["status"] == PROVENANCE_DRIFT
    assert drift_oci["driftDetected"] is True
    assert PROVENANCE_DRIFT in drift_oci["flags"]
    persisted = json.loads(prov_out.read_text(encoding="utf-8"))
    assert PROVENANCE_DRIFT in persisted["flags"]

    # SABOTAGE 2: Tamper 1 byte in the ELF binary
    tampered_elf = bytearray(elf_path.read_bytes())
    tampered_elf[-1] ^= 0x01
    elf_path.write_bytes(bytes(tampered_elf))
    drift_elf = verify_multi_substrate_provenance(
        expected_commit=commit,
        binaries=[{"path": str(elf_path), "expectedSha256": elf_sha, "gitCommit": commit}],
        output_path=prov_out,
    )
    assert drift_elf["status"] == PROVENANCE_DRIFT
    assert drift_elf["driftDetected"] is True
    assert PROVENANCE_DRIFT in drift_elf["flags"]


# ── BASANOS-214: Automated p0 engagement_airgap Noesis KB init ────────────────


def test_basanos_214_airgap_kb_inv01_spans_and_custody_lattice_fail_closed(tmp_path):
    repo = tmp_path / "target"
    out = tmp_path / "audit-output"
    rfc_text = "# RFC-001 Session Expiry\n\nAll session tokens MUST expire after 72 hours.\n\nRevoked tokens MUST be rejected immediately.\n"
    openapi_text = "openapi: 3.1.0\ninfo:\n  title: Vault API\n  version: 1.0.0\npaths:\n  /v1/withdraw:\n    post:\n      summary: Withdraw funds\n"
    _write(repo, "docs/rfc-001.md", rfc_text)
    _write(repo, "docs/adr-0001.md", "# ADR-0001\n\nUse PostgreSQL RLS for every tenant table.\n")
    _write(repo, "api/openapi.yaml", openapi_text)

    kb, summary = init_engagement_airgap_kb("eng_2026_01", repo, out)
    assert kb.kb_name == "kb_audit_eng_2026_01"
    assert kb.custody_class == CUSTODY_ENGAGEMENT_AIRGAP
    assert kb.live_network is False
    assert summary["totalSpans"] >= 4
    assert Path(summary["dbPath"]).is_file()

    # Verify INV-01 exact UTF-8 character span SHA-256 integrity
    hits = kb.query_claims("72 hours")
    assert hits
    assert kb.verify_span(hits[0], rfc_text) is True

    # SABOTAGE GATES: live egress and Public garden export MUST fail closed
    with pytest.raises(CustodyLatticeViolation, match="custody_lattice_violation"):
        kb.request_live_egress("https://api.example.com/osv")

    with pytest.raises(CustodyLatticeViolation, match="custody_lattice_violation"):
        kb.export_to("Public garden", dest=tmp_path / "leaked.json")

    with pytest.raises(CustodyLatticeViolation, match="custody_lattice_violation"):
        kb.export_to("public", dest=tmp_path / "leaked2.json")

    # Export within engagement_airgap is allowed
    airgap_export = kb.export_to("engagement_airgap", dest=tmp_path / "ok.json")
    assert airgap_export.is_file()


# ── BASANOS-215: Compact 8-namespace basanos-mcp (:8600) ──────────────────────


def test_basanos_215_eight_namespaces_phase_gate_spill_and_w3c_traceparent(tmp_path):
    assert PORT == 8600
    assert len(NAMESPACES) == 8
    expected_ns = {
        "phase_status_and_waive",
        "run_unattended_prefix",
        "inspect_code_and_spec",
        "manage_review_lanes",
        "run_dynamic_and_oracles",
        "run_exploit_and_replay",
        "triage_severity_and_report",
        "verify_remediation_and_monitor",
    }
    assert {n.name for n in NAMESPACES} == expected_ns

    repo = tmp_path / "repo"
    out = tmp_path / "audit-output"
    _write(repo, "src/app.py", "def ok():\n    return 1\n")

    # Close p0, p1, p3, leave p2 open (1 required tool open in p2)
    for phase in ("p0", "p1", "p3"):
        pc.record_waiver(out, phase, ("*",), f"closed {phase} for test")
    # Waive all of p2 except trust_boundaries so p2 remains open
    p2_open = sorted(next(c for c in pc.closure(out) if c.phase == "p2").open_tools)
    pc.record_waiver(out, "p2", tuple(t for t in p2_open if t != "trust_boundaries"), "all except trust_boundaries")

    ledger_file = pc.ledger_path(out)
    ledger_bytes_before = ledger_file.read_bytes()

    server = BasanosMcpServer(workspace=tmp_path)
    app = create_basanos_mcp_app(server)
    client = TestClient(app)

    assert client.get("/health").json()["port"] == 8600
    tools_resp = client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).json()
    assert len(tools_resp["result"]["tools"]) == 8

    # SABOTAGE GATE 1: Calling p4 or p5 while required p2 tool is open -> PHASE_ORDER_VIOLATION, ledger unchanged!
    traceparent = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
    tracestate = "aristoteles=basanos"
    for tool_name in ("manage_review_lanes", "run_dynamic_and_oracles"):
        resp = client.post(
            "/mcp",
            json={
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": tool_name,
                    "arguments": {"output_dir": str(out), "action": "start"},
                    "_meta": {"traceparent": traceparent, "tracestate": tracestate},
                },
            },
        ).json()
        sc = resp["result"]["structuredContent"]
        assert sc["code"] == PHASE_ORDER_VIOLATION
        assert sc["error"] == PHASE_ORDER_VIOLATION
        assert any(b["phase"] == "p2" for b in sc["blockedBy"])
        assert ledger_file.read_bytes() == ledger_bytes_before

    # SABOTAGE GATE 2: > 2,048 byte payload spills 100% deterministically to .praxis/artifacts/<sha256>
    big_secret = "SECRET_TARGET_TOKEN_LINE_" * 200  # > 5 KiB
    r1 = server.call_tool(
        "inspect_code_and_spec",
        {"repo": str(repo), "output_dir": str(out), "action": "raw_payload", "text": big_secret},
        meta={"traceparent": traceparent, "tracestate": tracestate},
    )
    r2 = server.call_tool(
        "inspect_code_and_spec",
        {"repo": str(repo), "output_dir": str(out), "action": "raw_payload", "text": big_secret},
        meta={"traceparent": traceparent, "tracestate": tracestate},
    )
    assert r1["spilled"] is True
    assert r1["spill_bytes"] > SPILL_THRESHOLD_BYTES
    assert len(json.dumps(r1).encode("utf-8")) <= SPILL_THRESHOLD_BYTES
    assert r1["sha256"] == r2["sha256"]
    assert r1["artifact_path"] == r2["artifact_path"]
    artifact = Path(r1["artifact_path"])
    assert artifact.is_file()
    assert ".praxis/artifacts/" in artifact.as_posix()
    assert hashlib.sha256(artifact.read_bytes()).hexdigest() == r1["sha256"]

    # ADR-0014 ZERO-CONTENT TRACE GATE: traces.parquet has 0600 mode, W3C trace_id, and ZERO target content
    traces_file = server.recorder.traces_path
    assert traces_file.is_file()
    assert (stat.S_IMODE(traces_file.stat().st_mode) & 0o077) == 0
    _, trace_rows = read_parquet(traces_file)
    assert len(trace_rows) >= 3
    last = trace_rows[-1]
    assert last["trace_id"] == "4bf92f3577b34da6a3ce929d0e0e4736"
    assert last["parent_span_id"] == "00f067aa0ba902b7"
    assert last["tracestate"] == tracestate
    assert last["aristoteles.basanos.tool"] == "inspect_code_and_spec"
    assert last["aristoteles.techne.spill_bytes"] == r1["spill_bytes"]
    # Zero target source code leaked into traces.parquet
    assert b"SECRET_TARGET_TOKEN_LINE_" not in traces_file.read_bytes()
