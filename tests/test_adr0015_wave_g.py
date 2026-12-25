"""ADR-0015 Wave G & H tests (`BASANOS-249`..`BASANOS-253` + `BASANOS-257`) + sabotage & parity gates."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from starlette.testclient import TestClient

from audit_core import phase_closure as pc
from audit_core.agent_tools import monitor_dryrun_replay
from audit_core.basanos_mcp import (
    PHASE_ORDER_VIOLATION,
    BasanosMcpServer,
    create_basanos_mcp_app,
)
from audit_core.facts.schema import FactBundle
from audit_core.reviewer_cards import digest as finding_digest
from audit_core.substrates import (
    ARTIFACT_DRIFT_CODE,
    FIX_COMPENSATING_CONTROL,
    FIX_ROOT_CAUSE,
    MODULO_APPROVAL_FORMAT,
    MODULO_SIGNOFF_FORMAT,
    SEVERITY_ORDER_VIOLATION,
    TLP_CEILING_VIOLATION,
    UNVERIFIED_MONITOR_REJECTED,
    VERDICT_FULL_AUDIT,
    VERDICT_NEW_SCOPING,
    VERDICT_NOTHING_TO_DO,
    VERDICT_REVIEW_DIFF,
    ArtifactDriftError,
    SeverityOrderViolation,
    TlpCeilingViolation,
    UnverifiedMonitorError,
    apply_multi_substrate_rootcause_verdicts,
    apply_multi_substrate_severity_decisions,
    build_multi_substrate_autofix_patch,
    build_sarif_210_bundle,
    build_stix_21_bundle,
    build_tlp_disclosure_capsule,
    compile_multi_substrate_monitors,
    compile_multi_substrate_report,
    compute_cvss4_score,
    finalize_multi_substrate_remediation,
    merge_modulo_decision_receipts,
    place_verified_monitors,
    prepare_multi_substrate_rootcause_verdicts,
    prepare_multi_substrate_severity_decisions,
    run_cross_language_reaudit_delta,
    run_dogfood_reaudit_delta,
    run_internal_dogfood_audit,
    run_multi_substrate_remediation_check,
    run_multi_substrate_remediation_review,
    run_multi_substrate_severity_triage,
    score_multi_substrate_finding,
    sign_modulo_decision_receipt,
    verify_modulo_decision_receipt,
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


def _close_phases(out_dir: Path, phases: tuple[str, ...]) -> None:
    """Close specified phases in phase-ledger.json cleanly for downstream MCP tests."""
    for phase in phases:
        rep = next(c for c in pc.closure(out_dir) if c.phase == phase)
        if rep.open_tools:
            pc.record_waiver(
                out_dir,
                phase,
                rep.open_tools,
                reason="test fixture closure",
                via="pytest",
            )


# ── BASANOS-249: CVSS 4.0, Oikos Custody Rubrics, #1959 Ordering & Modulo Ed25519


def test_basanos_249_cvss4_oikos_custody_and_platform_rubrics():
    # Maximal CVSS 4.0 vector -> 10.0 Critical
    crit = compute_cvss4_score(
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H"
    )
    assert crit.score == 10.0
    assert crit.severity == "Critical"
    assert crit.macro_vector == "000100"

    # Zero-impact vector -> 0.0 Informational
    zero = compute_cvss4_score(
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N"
    )
    assert zero.score == 0.0
    assert zero.severity == "Informational"

    # Low/Medium local vector
    low_med = compute_cvss4_score(
        "CVSS:4.0/AV:L/AC:H/AT:P/PR:H/UI:A/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N"
    )
    assert 0.1 <= low_med.score < 4.0
    assert low_med.severity == "Low"

    # Invalid vector rejected
    with pytest.raises(ValueError, match="CVSS 4.0"):
        compute_cvss4_score("CVSS:3.1/AV:N/AC:L")

    # Oikos custody-breach escalation: low CVSS bug breaching engagement_airgap -> Critical!
    airgap_scored = score_multi_substrate_finding(
        {
            "id": "F-AIRGAP",
            "substrate": "app_service",
            "cvss4Vector": "CVSS:4.0/AV:L/AC:H/AT:P/PR:H/UI:A/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N",
            "custodyBreach": "engagement_airgap",
        },
        engagement_mode="internal_dogfood",
    )
    assert airgap_scored["baseSeverity"] == "Low"
    assert airgap_scored["finalProposedSeverity"] == "Critical"
    assert airgap_scored["escalatedByCustodyRubric"] is True
    assert airgap_scored["effectiveCvssScore"] >= 9.3

    # owner_private breach -> Critical
    owner_scored = score_multi_substrate_finding(
        {
            "id": "F-OWNER",
            "substrate": "app_service",
            "impact": "low",
            "likelihood": "low",
            "custodyBreach": "owner_private",
        }
    )
    assert owner_scored["finalProposedSeverity"] == "Critical"
    assert owner_scored["escalatedByCustodyRubric"] is True

    # tlp_restricted breach -> High (and Critical on external exfiltration)
    tlp_internal = score_multi_substrate_finding(
        {
            "id": "F-TLP-1",
            "substrate": "app_service",
            "impact": "low",
            "likelihood": "low",
            "custodyBreach": "tlp_restricted",
        }
    )
    assert tlp_internal["finalProposedSeverity"] == "High"
    tlp_exfil = score_multi_substrate_finding(
        {
            "id": "F-TLP-2",
            "substrate": "app_service",
            "impact": "low",
            "likelihood": "low",
            "custodyBreach": "tlp_restricted",
            "externalExfiltration": True,
        }
    )
    assert tlp_exfil["finalProposedSeverity"] == "Critical"

    # Parity with Immunefi / Cantina matrices for EVM DeFi
    evm_immunefi = score_multi_substrate_finding(
        {"id": "F-EVM", "substrate": "evm_protocol", "impact": "high", "likelihood": "high"},
        platform="immunefi",
    )
    assert evm_immunefi["finalProposedSeverity"] == "Critical"
    assert evm_immunefi["rubric"] == "platform:immunefi"


def test_basanos_249_enforces_1959_ordering_and_modulo_ed25519_artifact_drift(tmp_path: Path):
    out_dir = tmp_path / "audit-out"

    # SABOTAGE GATE 1 (#1959): prepare or apply BEFORE severity_triage MUST fail closed
    with pytest.raises(SeverityOrderViolation, match="#1959") as exc_prep:
        prepare_multi_substrate_severity_decisions(out_dir)
    assert exc_prep.value.code == SEVERITY_ORDER_VIOLATION

    with pytest.raises(SeverityOrderViolation, match="#1959") as exc_apply:
        apply_multi_substrate_severity_decisions(
            out_dir, {"F-001": {"finalSeverity": "High", "justification": "premature"}}
        )
    assert exc_apply.value.code == SEVERITY_ORDER_VIOLATION

    # Now run severity_triage first -> creates canonical triaged-findings.json
    triaged = run_multi_substrate_severity_triage(
        out_dir,
        [
            {
                "id": "F-001",
                "title": "Tenant RLS bypass in repository query",
                "substrate": "app_service",
                "cvss4Vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N",
            }
        ],
        engagement_mode="formal",
    )
    assert triaged["severityTriageCompleted"] is True

    # Prepare succeeds now that severity_triage has run
    prep = prepare_multi_substrate_severity_decisions(out_dir)
    assert prep["taskCount"] == 1

    # Ed25519-signed Modulo modulo.approval.decision.v1 receipt
    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key()
    finding_row = json.loads(
        (out_dir / "p7_severity_triage" / "triaged-findings.json").read_text(encoding="utf-8")
    )["findings"][0]
    true_digest = finding_digest(finding_row, None)

    # SABOTAGE GATE 2: tampered artifact_sha256 MUST fail with 409 ArtifactDrift!
    tampered_receipt = sign_modulo_decision_receipt(
        priv,
        decision_id="dec-tampered",
        finding_id="F-001",
        artifact_sha256="sha256:" + ("0" * 64),
        outcome="APPROVED",
        actor="alice@aristoteles",
        comment="stale digest",
        engagement="modulo-audit",
        format_name=MODULO_APPROVAL_FORMAT,
    )
    with pytest.raises(ArtifactDriftError, match="409 ArtifactDrift") as exc_drift:
        merge_modulo_decision_receipts(
            out_dir,
            tampered_receipt,
            trusted_public_key=pub,
            engagement="modulo-audit",
        )
    assert exc_drift.value.status_code == 409
    assert exc_drift.value.code == ARTIFACT_DRIFT_CODE

    # Tampered signature / untrusted key fails closed
    wrong_priv = Ed25519PrivateKey.generate()
    wrong_key_receipt = sign_modulo_decision_receipt(
        wrong_priv,
        decision_id="dec-wrong-key",
        finding_id="F-001",
        artifact_sha256=true_digest,
        outcome="APPROVED",
        engagement="modulo-audit",
    )
    with pytest.raises(ValueError, match="trusted key"):
        verify_modulo_decision_receipt(wrong_key_receipt, pub)

    # Valid Ed25519 modulo.approval.decision.v1 receipt merges cleanly!
    valid_receipt = sign_modulo_decision_receipt(
        priv,
        decision_id="dec-001",
        finding_id="F-001",
        artifact_sha256=true_digest,
        outcome="APPROVED",
        actor="lead-reviewer",
        comment="Verified PoC and CVSS 4.0 score",
        engagement="modulo-audit",
        format_name=MODULO_APPROVAL_FORMAT,
    )
    merged = merge_modulo_decision_receipts(
        out_dir,
        valid_receipt,
        trusted_public_key=pub,
        engagement="modulo-audit",
    )
    assert merged["appliedCount"] == 1
    assert merged["applied"][0]["findingId"] == "F-001"
    updated = json.loads(
        (out_dir / "p7_severity_triage" / "triaged-findings.json").read_text(encoding="utf-8")
    )
    assert updated["findings"][0]["finalSeverity"] == updated["findings"][0]["severity"]

    # Also verify modulo.signoff-v1 format verifies cleanly
    signoff_env = sign_modulo_decision_receipt(
        priv,
        decision_id="dec-signoff",
        finding_id="F-001",
        artifact_sha256=true_digest,
        outcome="WAIVED",
        engagement="modulo-audit",
        format_name=MODULO_SIGNOFF_FORMAT,
    )
    verified_fields = verify_modulo_decision_receipt(signoff_env, pub)
    assert verified_fields["format"] == MODULO_SIGNOFF_FORMAT
    assert verified_fields["outcome"] == "WAIVED"


# ── BASANOS-250: p8 Reporting, Open p0 Client Gates, SARIF 2.1.0, STIX 2.1 & TLP


def test_basanos_250_open_client_gates_sarif_stix_dossier_and_tlp_ceiling(tmp_path: Path):
    out_dir = tmp_path / "audit-p8"
    p0_dir = out_dir / "p0_scoping"
    p0_dir.mkdir(parents=True, exist_ok=True)
    # Formal engagement with failed intake gate and unsigned scope-signoff
    (p0_dir / "intake.json").write_text(
        json.dumps({"readinessGate": "FAIL - missing architecture diagram"}), encoding="utf-8"
    )
    (p0_dir / "scope-signoff.json").write_text(
        json.dumps({"signed": False, "agreedInScope": ["src/api/auth.py"]}), encoding="utf-8"
    )

    red_finding = {
        "id": "F-RED-01",
        "title": "Zero-day authz bypass on admin endpoint",
        "severity": "critical",
        "substrate": "app_service",
        "file": "src/api/auth.py",
        "line": 42,
        "cwe": "CWE-862",
        "tlp": "TLP:RED",
        "description": "Unauthenticated caller can invoke admin delete.",
    }
    green_finding = {
        "id": "F-GRN-01",
        "title": "Verbose error trace on health endpoint",
        "severity": "low",
        "substrate": "app_service",
        "file": "src/api/health.py",
        "line": 12,
        "tlp": "TLP:GREEN",
        "description": "Stack trace exposed in debug mode.",
    }

    # SABOTAGE GATE: Exporting TLP:RED finding into TLP:GREEN or TLP:CLEAR feed MUST fail closed!
    with pytest.raises(TlpCeilingViolation, match="TLP:RED") as exc_green:
        build_tlp_disclosure_capsule([red_finding], feed_tlp_ceiling="TLP:GREEN")
    assert exc_green.value.code == TLP_CEILING_VIOLATION

    with pytest.raises(TlpCeilingViolation, match="TLP:CLEAR"):
        build_sarif_210_bundle([red_finding], feed_tlp_ceiling="TLP:CLEAR")

    with pytest.raises(TlpCeilingViolation, match="TLP:GREEN"):
        build_stix_21_bundle([red_finding], feed_tlp_ceiling="TLP:GREEN")

    with pytest.raises(TlpCeilingViolation):
        compile_multi_substrate_report(
            out_dir, [red_finding], engagement="client-x", feed_tlp_ceiling="TLP:GREEN"
        )

    # Valid export under TLP:RED succeeds non-blockingly while exposing open p0 client gates
    poc = {"id": "F-RED-01", "command": "pytest tests/test_poc_auth.py", "passed": True}
    compiled = compile_multi_substrate_report(
        out_dir,
        [red_finding, green_finding],
        engagement="client-x",
        validated_findings=[poc],
        feed_tlp_ceiling="TLP:RED",
        age_recipients=["age1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq000000"],
    )

    report = compiled["report"]
    assert report["nonBlocking"] is True
    gate_names = {g["gate"] for g in report["metadata"]["openClientGates"]}
    assert {"intake", "scope_signoff", "engagement_terms"} <= gate_names
    assert report["openClientGates"] == report["metadata"]["openClientGates"]

    # Verified PoC receipt digest present
    poc_by_id = {r["findingId"]: r for r in report["pocReceiptDigests"]}
    assert poc_by_id["F-RED-01"]["hasPoc"] is True
    assert poc_by_id["F-RED-01"]["verified"] is True
    assert poc_by_id["F-RED-01"]["sha256"].startswith("sha256:")

    # techne.compose dossier files exist
    assert Path(report["exports"]["dossierMarkdownPath"]).is_file()
    assert Path(report["exports"]["dossierHtmlPath"]).is_file()
    assert (out_dir / "p8_reporting" / "techne-compose-manifest.json").is_file()

    # Valid SARIF 2.1.0
    sarif = compiled["sarif"]
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == 2
    assert sarif["runs"][0]["results"][0]["properties"]["substrate"] == "app_service"

    # Valid STIX 2.1 bundle
    stix = compiled["stix"]
    assert stix["type"] == "bundle"
    assert stix["spec_version"] == "2.1"
    stix_types = {obj["type"] for obj in stix["objects"]}
    assert {"identity", "marking-definition", "vulnerability", "attack-pattern", "relationship"} <= stix_types

    # age-compatible disclosure capsule persisted
    disc = compiled["disclosure"]
    assert disc["encryption"]["format"] == "age-encryption.org/v1"
    assert "-----BEGIN AGE ENCRYPTED FILE-----" in disc["encryption"]["armoredCapsule"]
    assert (out_dir / "p8_reporting" / "disclosure.json").is_file()


# ── BASANOS-251: Multi-Substrate p9 Remediation, Sibling Sweep & Compensating Controls


def test_basanos_251_rejects_compensating_control_and_names_unpatched_sibling(tmp_path: Path):
    repo = tmp_path / "service-repo"
    out_dir = tmp_path / "audit-p9"

    # 4 sibling FastAPI endpoints: 3 guarded with @require_auth, 1 sibling (delete_audit_log) unpatched!
    _write(
        repo,
        "app/routes.py",
        """from fastapi import FastAPI
app = FastAPI()

@app.post("/v1/users/delete")
@require_auth("admin")
def delete_user(uid: str):
    return {"deleted": uid}

@app.post("/v1/keys/revoke")
@require_auth("admin")
def revoke_key(kid: str):
    return {"revoked": kid}

@app.post("/v1/tenants/suspend")
@require_auth("admin")
def suspend_tenant(tid: str):
    return {"suspended": tid}

@app.post("/v1/audit/delete")
def delete_audit_log(aid: str):
    return {"deleted": aid}
""",
    )

    # SABOTAGE GATE: Developer patches a symptom (adds @rate_limit instead of fixing authz bypass)
    # while leaving sibling delete_audit_log (app/routes.py:19) vulnerable!
    symptom_patch = """--- a/app/routes.py
+++ b/app/routes.py
@@ -19,3 +19,4 @@
 @app.post("/v1/audit/delete")
+@rate_limit("5/minute")
 def delete_audit_log(aid: str):
     return {"deleted": aid}
"""
    finding = {
        "id": "F-AUTH-01",
        "title": "Missing authz guard on admin delete endpoint",
        "rootCause": "Authz bypass: missing @require_auth decorator on admin handler",
        "substrate": "app_service",
        "file": "app/routes.py",
        "line": 19,
        "symbol": "delete_audit_log",
    }

    bad_check = run_multi_substrate_remediation_check(
        out_dir,
        finding=finding,
        patch_diff=symptom_patch,
        fact_bundle=FactBundle(),
        repo=repo,
        p6_pocs=[{"id": "poc-auth-01", "exploitReproduced": False}],
        laplace_transcripts=[{"id": "lap-1", "epochs_diverged": 0, "crashReproduced": False}],
        p5_invariants=[{"id": "inv-auth", "holds": True}],
    )
    assert bad_check["passed"] is False
    assert bad_check["status"] == "fail"
    assert bad_check["classification"] == FIX_COMPENSATING_CONTROL
    assert bad_check["compensatingControlDetected"] is True
    assert bad_check["unpatchedSiblingCount"] == 1
    assert "app/routes.py:19" in bad_check["unpatchedSiblingLocations"]

    # Now apply a TRUE root-cause fix adding @require_auth("admin") to the unpatched sibling
    _write(
        repo,
        "app/routes.py",
        """from fastapi import FastAPI
app = FastAPI()

@app.post("/v1/users/delete")
@require_auth("admin")
def delete_user(uid: str):
    return {"deleted": uid}

@app.post("/v1/keys/revoke")
@require_auth("admin")
def revoke_key(kid: str):
    return {"revoked": kid}

@app.post("/v1/tenants/suspend")
@require_auth("admin")
def suspend_tenant(tid: str):
    return {"suspended": tid}

@app.post("/v1/audit/delete")
@require_auth("admin")
def delete_audit_log(aid: str):
    return {"deleted": aid}
""",
    )
    root_patch = """--- a/app/routes.py
+++ b/app/routes.py
@@ -19,3 +19,4 @@
 @app.post("/v1/audit/delete")
+@require_auth("admin")
 def delete_audit_log(aid: str):
     return {"deleted": aid}
"""
    good_review = run_multi_substrate_remediation_review(
        out_dir,
        findings=[finding],
        patches={"F-AUTH-01": root_patch},
        fact_bundle=FactBundle(),
        repo=repo,
        p6_pocs_by_finding={"F-AUTH-01": [{"id": "poc-auth-01", "exploitReproduced": False}]},
        laplace_by_finding={"F-AUTH-01": [{"id": "lap-1", "epochs_diverged": 0, "crashReproduced": False}]},
        invariants_by_finding={"F-AUTH-01": [{"id": "inv-auth", "holds": True}]},
    )
    assert good_review["passedCount"] == 1
    assert good_review["reviews"][0]["classification"] == FIX_ROOT_CAUSE
    assert good_review["reviews"][0]["unpatchedSiblingCount"] == 0

    finalized = finalize_multi_substrate_remediation(out_dir, good_review)
    assert finalized["summary"]["verifiedFixed"] == 1
    assert finalized["fixes"][0]["disposition"] == "verified_fixed"

    # Root-cause verdicts handshake & multi-substrate autofix
    verdict_tasks = prepare_multi_substrate_rootcause_verdicts(
        out_dir,
        remediation={"fixes": [{"findingId": "F-AUTH-01", "status": "fix-identified", "commitHash": "abc123"}]},
        triaged_findings={"findings": [finding]},
        repo=repo,
    )
    assert verdict_tasks["taskCount"] == 1
    applied_v = apply_multi_substrate_rootcause_verdicts(
        out_dir,
        {"F-AUTH-01": {"rootCauseVerdict": "fixed-root-cause", "rootCauseRationale": "All siblings guarded"}},
    )
    assert applied_v["appliedCount"] == 1

    autofix = build_multi_substrate_autofix_patch(
        [
            {"id": "F-K8S", "file": "deploy.yaml", "title": "privileged container", "substrate": "infra_policy"},
        ],
        [("deploy.yaml", "securityContext:\n  privileged: true\n")],
        output_dir=out_dir,
    )
    assert autofix["filesPatched"] == 1
    assert "-  privileged: true" in autofix["patches"][0]["diff"]
    assert "+  privileged: false" in autofix["patches"][0]["diff"]
    assert autofix["appliedToDisk"] is False


# ── BASANOS-252: Multi-Substrate monitor-compile, monitor_dryrun_replay & monitor-placement


def test_basanos_252_compile_dryrun_sabotage_and_budgeted_placement(tmp_path: Path):
    out_dir = tmp_path / "audit-p10"

    compiled = compile_multi_substrate_monitors(
        [
            {
                "id": "mon-evm-drain",
                "substrate": "evm_protocol",
                "event": "Withdraw(address,uint256)",
                "predicates": [{"field": "amount", "op": "gt", "value": 1000000}],
                "covers": ["vault_balance"],
            },
            {
                "id": "mon-tetragon-tmpexec",
                "substrate": "systems_native",
                "call": "sys_execve",
                "action": "Sigkill",
                "predicates": [{"field": "arg0", "op": "prefix", "value": "/tmp/"}],
                "covers": ["worker_exec_integrity"],
                "measuredCost": 2,
                "measuredCostUnit": "cpu_pct_x10",
            },
            {
                "id": "mon-otlp-rls-miss",
                "substrate": "app_service",
                "spanName": "db.query",
                "predicates": [{"field": "tenant_filter_present", "op": "eq", "value": False}],
                "covers": ["tenant_isolation"],
            },
            {
                "id": "mon-kyverno-priv",
                "substrate": "infra_policy",
                "backend": "kyverno",
                "resourceKind": "Pod",
                "predicates": [{"field": "privileged", "op": "eq", "value": True}],
                "covers": ["pod_security"],
            },
        ],
        output_dir=out_dir,
    )
    monitors = compiled["monitors"]
    assert len(monitors) == 4
    # Verify Phylax Tetragon TracingPolicy & ADR-0014 OTLP & Kyverno artifact shapes
    by_id = {m["id"]: m for m in monitors}
    assert by_id["mon-tetragon-tmpexec"]["artifact"]["kind"] == "TracingPolicy"
    assert by_id["mon-otlp-rls-miss"]["artifact"]["schema"] == "adr-0014.otlp-span-monitor/v1"
    assert by_id["mon-kyverno-priv"]["artifact"]["kind"] == "ClusterPolicy"

    # SABOTAGE GATE 1: Tetragon monitor misses a p6 exploit trace (tp < 100%) -> REJECTED!
    bad_tp_dryrun = monitor_dryrun_replay(
        [by_id["mon-tetragon-tmpexec"]],
        exploit_traces=[
            {"id": "exp-1", "substrate": "systems_native", "call": "sys_execve", "arg0": "/tmp/dropper"},
            {"id": "exp-2", "substrate": "systems_native", "call": "sys_execve", "arg0": "/dev/shm/dropper"},
        ],
        benign_traces=[
            {"id": "ben-1", "substrate": "systems_native", "call": "sys_execve", "arg0": "/usr/bin/python3"},
        ],
    )
    assert bad_tp_dryrun["allPassed"] is False
    assert bad_tp_dryrun["results"][0]["verified"] is False
    assert bad_tp_dryrun["results"][0]["tpRate"] == 0.5

    with pytest.raises(UnverifiedMonitorError) as exc_tp:
        place_verified_monitors(
            [by_id["mon-tetragon-tmpexec"]],
            flows=["worker_exec_integrity"],
            dryrun_report=bad_tp_dryrun,
            budget=10,
            use_logos=False,
        )
    assert exc_tp.value.code == UNVERIFIED_MONITOR_REJECTED
    assert "mon-tetragon-tmpexec" in exc_tp.value.rejected_ids

    # SABOTAGE GATE 2: OTLP monitor fires on a benign p5 trace (fp > 0) -> REJECTED!
    noisy_otlp = {
        **by_id["mon-otlp-rls-miss"],
        "id": "mon-otlp-noisy",
        "matcher": {"kind": "otlp_span", "spanName": "db.query"},
    }
    bad_fp_dryrun = monitor_dryrun_replay(
        [noisy_otlp],
        exploit_traces=[
            {"id": "exp-rls", "substrate": "app_service", "spanName": "db.query", "tenant_filter_present": False},
        ],
        benign_traces=[
            {"id": "ben-rls", "substrate": "app_service", "spanName": "db.query", "tenant_filter_present": True},
        ],
    )
    assert bad_fp_dryrun["allPassed"] is False
    assert bad_fp_dryrun["results"][0]["fp"] == 1
    with pytest.raises(UnverifiedMonitorError):
        place_verified_monitors(
            [noisy_otlp],
            flows=["tenant_isolation"],
            dryrun_report=bad_fp_dryrun,
            budget=10,
            use_logos=False,
        )

    # SABOTAGE GATE 3: Calling monitor_placement without dryrun_report fails closed!
    with pytest.raises(UnverifiedMonitorError):
        place_verified_monitors(monitors, flows=["vault_balance"], dryrun_report=None, use_logos=False)

    # Now replay clean traces where ALL 4 monitors achieve tp == 100% and fp == 0
    clean_dryrun = monitor_dryrun_replay(
        monitors,
        exploit_traces=[
            {"id": "exp-evm", "substrate": "evm_protocol", "event": "Withdraw(address,uint256)", "amount": 5000000},
            {"id": "exp-sys", "substrate": "systems_native", "call": "sys_execve", "arg0": "/tmp/evil"},
            {"id": "exp-app", "substrate": "app_service", "spanName": "db.query", "tenant_filter_present": False},
            {"id": "exp-inf", "substrate": "infra_policy", "kind": "Pod", "privileged": True},
        ],
        benign_traces=[
            {"id": "ben-evm", "substrate": "evm_protocol", "event": "Withdraw(address,uint256)", "amount": 10},
            {"id": "ben-sys", "substrate": "systems_native", "call": "sys_execve", "arg0": "/usr/bin/ls"},
            {"id": "ben-app", "substrate": "app_service", "spanName": "db.query", "tenant_filter_present": True},
            {"id": "ben-inf", "substrate": "infra_policy", "kind": "Pod", "privileged": False},
        ],
        output_dir=out_dir,
    )
    assert clean_dryrun["allPassed"] is True
    assert clean_dryrun["verifiedCount"] == 4

    placement = place_verified_monitors(
        monitors,
        flows=["vault_balance", "worker_exec_integrity", "tenant_isolation", "pod_security"],
        dryrun_report=clean_dryrun,
        budget=5,
        use_logos=False,
        output_dir=out_dir,
    )
    assert placement["fullCoverage"] is True
    assert placement["withinBudget"] is True
    assert placement["spent"] == 5
    # Verify measured vs estimated cost tagging on every row
    chosen_by_id = {r["id"]: r for r in placement["chosen"]}
    assert chosen_by_id["mon-tetragon-tmpexec"]["costMeasured"] is True
    assert chosen_by_id["mon-tetragon-tmpexec"]["costBasis"] == "measured:cpu_pct_x10"
    assert chosen_by_id["mon-otlp-rls-miss"]["costMeasured"] is False
    assert chosen_by_id["mon-otlp-rls-miss"]["costBasis"].startswith("estimated:")


# ── BASANOS-253: Cross-Language Caller-Inclusive reaudit_delta (0 Subprocesses)


def test_basanos_253_cross_language_caller_blast_radius_and_zero_subprocesses(
    monkeypatch, tmp_path: Path
):
    # SABOTAGE GUARD: Fail test immediately if ANY subprocess is spawned!
    def _forbid_spawn(*_args, **_kwargs):
        raise AssertionError("reaudit_delta MUST spawn 0 background processes!")

    monkeypatch.setattr(subprocess, "Popen", _forbid_spawn)
    monkeypatch.setattr(subprocess, "run", _forbid_spawn)

    # Build cross-language basanos.facts-v1 graph:
    # Rust low-level helper `decode_header` -> called by mid-layer Python `parse_packet`
    # -> called by 4 public entrypoints across Python, TypeScript, Rust, and Solidity/RPC!
    bundle = FactBundle()
    symbols = [
        ("rs:core/codec.rs:decode_header", "systems_native", "decode_header", "core/codec.rs", 10),
        ("py:svc/parser.py:parse_packet", "app_service", "parse_packet", "svc/parser.py", 20),
        ("py:api/ingest.py:post_ingest", "app_service", "post_ingest", "api/ingest.py", 30),
        ("py:api/replay.py:post_replay", "app_service", "post_replay", "api/replay.py", 40),
        ("ts:web/gateway.ts:handleUpload", "app_service", "handleUpload", "web/gateway.ts", 50),
        ("rs:bin/rpc.rs:rpc_submit", "systems_native", "rpc_submit", "bin/rpc.rs", 60),
        ("py:api/health.py:get_health", "app_service", "get_health", "api/health.py", 10),
    ]
    for sid, sub, name, fpath, ln in symbols:
        bundle.add(
            "symbols",
            {
                "symbol_id": sid,
                "substrate": sub,
                "name": name,
                "qualified_name": name,
                "kind": "function",
                "file": fpath,
                "line_start": ln,
                "line_end": ln + 5,
                "signature": f"fn {name}()",
                "visibility": "public",
                "is_unsafe": False,
            },
        )

    # 5 public entrypoints (4 reach decode_header, 1 health endpoint does not)
    for idx, (sid, sub, route, fpath, ln) in enumerate(
        [
            ("py:api/ingest.py:post_ingest", "app_service", "POST /ingest", "api/ingest.py", 30),
            ("py:api/replay.py:post_replay", "app_service", "POST /replay", "api/replay.py", 40),
            ("ts:web/gateway.ts:handleUpload", "app_service", "POST /upload", "web/gateway.ts", 50),
            ("rs:bin/rpc.rs:rpc_submit", "systems_native", "rpc.submit", "bin/rpc.rs", 60),
            ("py:api/health.py:get_health", "app_service", "GET /health", "api/health.py", 10),
        ],
        start=1,
    ):
        bundle.add(
            "entrypoints",
            {
                "entrypoint_id": f"ep-{idx}",
                "symbol_id": sid,
                "substrate": sub,
                "kind": "http_rest",
                "protocol": "http",
                "route_or_selector": route,
                "file": fpath,
                "line": ln,
                "visibility": "public",
                "auth_required": True,
            },
        )

    # Cross-language call edges: 4 public entrypoints -> parse_packet / decode_header
    edges = [
        ("e1", "py:svc/parser.py:parse_packet", "rs:core/codec.rs:decode_header", "decode_header", "svc/parser.py", 22),
        ("e2", "py:api/ingest.py:post_ingest", "py:svc/parser.py:parse_packet", "parse_packet", "api/ingest.py", 32),
        ("e3", "py:api/replay.py:post_replay", "py:svc/parser.py:parse_packet", "parse_packet", "api/replay.py", 42),
        ("e4", "ts:web/gateway.ts:handleUpload", "", "parse_packet", "web/gateway.ts", 52),
        ("e5", "rs:bin/rpc.rs:rpc_submit", "rs:core/codec.rs:decode_header", "decode_header", "bin/rpc.rs", 62),
    ]
    for eid, caller, callee, cname, fpath, ln in edges:
        bundle.add(
            "call_edges",
            {
                "edge_id": eid,
                "caller_symbol_id": caller,
                "callee_symbol_id": callee,
                "callee_name": cname,
                "file": fpath,
                "line": ln,
                "call_kind": "direct",
            },
        )
    bundle.validate()

    # SABOTAGE GATE: Modifying low-level Rust helper includes ALL 4 public callers in blastRadius,
    # prints exact prescribed audit-core command, and spawns 0 processes!
    delta = run_cross_language_reaudit_delta(
        bundle,
        changed_files=["core/codec.rs"],
        in_scope=["core/", "svc/", "api/", "web/", "bin/"],
        repo_label="aristoteles-core",
        output_dir=tmp_path / "audit-p10",
    )
    assert delta["spawnedProcesses"] == 0
    assert delta["autoExecuted"] is False
    assert delta["verdict"] == VERDICT_REVIEW_DIFF
    assert "audit-core run" in delta["prescribedCommand"]
    assert delta["blastRadius"]["entrypointCount"] == 4
    ep_names = {ep["name"] for ep in delta["blastRadius"]["entrypoints"]}
    assert ep_names == {"post_ingest", "post_replay", "handleUpload", "rpc_submit"}
    assert delta["blastRadius"]["callerCount"] == 5  # parse_packet + 4 entrypoints

    # Verify all 4 canonical verdicts
    noop = run_cross_language_reaudit_delta(
        bundle, changed_files=["docs/README.md"], in_scope=["core/", "svc/"]
    )
    assert noop["verdict"] == VERDICT_NOTHING_TO_DO
    assert noop["prescribedCommand"] == ""

    rescope = run_cross_language_reaudit_delta(
        bundle, changes=[{"change": "new-k8s-cluster", "kind": "new-deployment"}]
    )
    assert rescope["verdict"] == VERDICT_NEW_SCOPING
    assert "--phase p0" in rescope["prescribedCommand"]

    # Full audit when blast radius hits ALL entrypoints
    bundle_all = FactBundle()
    for s in bundle.rows("symbols"):
        if s["symbol_id"] != "py:api/health.py:get_health":
            bundle_all.add("symbols", s)
    for ep in bundle.rows("entrypoints"):
        if ep["symbol_id"] != "py:api/health.py:get_health":
            bundle_all.add("entrypoints", ep)
    for ce in bundle.rows("call_edges"):
        bundle_all.add("call_edges", ce)
    full = run_cross_language_reaudit_delta(bundle_all, changed_files=["core/codec.rs"])
    assert full["verdict"] == VERDICT_FULL_AUDIT
    assert "--full-reaudit" in full["prescribedCommand"]


# ── All 8 basanos-mcp Namespaces Wired End-to-End (p7/p8 & p9/p10) ───────────


def test_basanos_mcp_triage_severity_report_and_remediation_monitor_end_to_end(tmp_path: Path):
    out_dir = tmp_path / "mcp-out"
    server = BasanosMcpServer(workspace=tmp_path)
    app = create_basanos_mcp_app(server)
    client = TestClient(app)

    # 1. Phase gate blocks p7/p8 when p0..p6 are open
    blocked = server.call_tool(
        "triage_severity_and_report",
        {"action": "severity_triage", "output_dir": str(out_dir)},
    )
    assert blocked["ok"] is False
    assert blocked["code"] == PHASE_ORDER_VIOLATION

    # Close p0..p6 to enter p7
    _close_phases(out_dir, ("p0", "p1", "p2", "p3", "p4", "p5", "p6"))

    # 2. #1959 enforced over MCP when prepare runs before severity_triage
    premature = server.call_tool(
        "triage_severity_and_report",
        {"action": "prepare_severity_decisions", "output_dir": str(out_dir)},
    )
    assert premature["ok"] is False
    assert premature["code"] == SEVERITY_ORDER_VIOLATION

    # 3. Run severity_triage via MCP, then test HTTP 409 on ArtifactDrift
    tri = server.call_tool(
        "triage_severity_and_report",
        {
            "action": "severity_triage",
            "output_dir": str(out_dir),
            "findings": [{"id": "F-MCP-1", "title": "Auth bypass", "substrate": "app_service", "impact": "high", "likelihood": "high"}],
        },
    )
    assert tri["ok"] is True

    priv = Ed25519PrivateKey.generate()
    pub_der_hex = (
        __import__("hashlib")
        .sha256(
            priv.public_key().public_bytes(
                __import__("cryptography.hazmat.primitives.serialization", fromlist=["Encoding"]).Encoding.DER,
                __import__("cryptography.hazmat.primitives.serialization", fromlist=["PublicFormat"]).PublicFormat.SubjectPublicKeyInfo,
            )
        )
        .hexdigest()
    )
    drifted = sign_modulo_decision_receipt(
        priv,
        decision_id="d-drift",
        finding_id="F-MCP-1",
        artifact_sha256="sha256:" + ("f" * 64),
        engagement="mcp-eng",
    )
    resp_409 = client.post(
        "/v1/tools/triage_severity_and_report",
        json={
            "action": "merge_modulo_receipts",
            "output_dir": str(out_dir),
            "receipts": [drifted],
            "trusted_public_key": pub_der_hex,
            "engagement": "mcp-eng",
        },
    )
    assert resp_409.status_code == 409
    assert resp_409.json()["code"] == ARTIFACT_DRIFT_CODE

    # 4. Close p7 -> test p8 TLP ceiling rejection over MCP
    _close_phases(out_dir, ("p7",))
    tlp_err = server.call_tool(
        "triage_severity_and_report",
        {
            "action": "export_disclosure",
            "output_dir": str(out_dir),
            "feed_tlp_ceiling": "TLP:GREEN",
            "findings": [{"id": "F-RED", "title": "Secret leak", "tlp": "TLP:RED"}],
        },
    )
    assert tlp_err["ok"] is False
    assert tlp_err["code"] == TLP_CEILING_VIOLATION

    # 5. Close p8 -> test p9 remediation_check & p10 monitor_dryrun_replay/placement/reaudit_delta via MCP
    _close_phases(out_dir, ("p8",))
    rem = server.call_tool(
        "verify_remediation_and_monitor",
        {
            "action": "remediation_check",
            "output_dir": str(out_dir),
            "finding": {"id": "F-MCP-1", "rootCause": "authz bypass", "substrate": "app_service"},
            "patch_diff": "+@rate_limit('10/m')\n",
        },
    )
    assert rem["ok"] is False
    assert rem["classification"] == FIX_COMPENSATING_CONTROL

    _close_phases(out_dir, ("p9",))
    mon_comp = server.call_tool(
        "verify_remediation_and_monitor",
        {
            "action": "monitor_compile",
            "output_dir": str(out_dir),
            "specs": [
                {
                    "id": "m1",
                    "substrate": "app_service",
                    "spanName": "auth.check",
                    "predicates": [{"field": "bypassed", "op": "eq", "value": True}],
                    "covers": ["auth_flow"],
                }
            ],
        },
    )
    assert mon_comp["ok"] is True
    dry = server.call_tool(
        "verify_remediation_and_monitor",
        {
            "action": "monitor_dryrun_replay",
            "output_dir": str(out_dir),
            "monitors": mon_comp["monitors"],
            "exploit_traces": [{"id": "e1", "substrate": "app_service", "spanName": "auth.check", "bypassed": True}],
            "benign_traces": [{"id": "b1", "substrate": "app_service", "spanName": "auth.check", "bypassed": False}],
        },
    )
    assert dry["ok"] is True
    placed = server.call_tool(
        "verify_remediation_and_monitor",
        {
            "action": "monitor_placement",
            "output_dir": str(out_dir),
            "monitors": mon_comp["monitors"],
            "flows": ["auth_flow"],
            "dryrun_report": dry,
            "budget": 5,
        },
    )
    assert placed["ok"] is True
    assert placed["fullCoverage"] is True

    rd = server.call_tool(
        "verify_remediation_and_monitor",
        {
            "action": "reaudit_delta",
            "output_dir": str(out_dir),
            "changed_files": ["README.md"],
            "in_scope": ["src/"],
        },
    )
    assert rd["ok"] is True
    assert rd["spawnedProcesses"] == 0
    assert rd["verdict"] == VERDICT_NOTHING_TO_DO


# ── BASANOS-257: Reusable internal_dogfood Audit & Reaudit-Delta Runner ──────


def test_basanos_257_internal_dogfood_audit_and_reaudit_delta_offline(tmp_path: Path):
    # Realistic polyglot Aristoteles-style fixture (Python + Rust + K8s YAML + Cargo.lock)
    repo = tmp_path / "aristoteles-service"
    out_dir = tmp_path / "dogfood-out"

    _write(
        repo,
        "Cargo.toml",
        '[package]\nname = "kernel-core"\nversion = "0.1.0"\nedition = "2021"\n',
    )
    _write(
        repo,
        "Cargo.lock",
        '[[package]]\nname = "kernel-core"\nversion = "0.1.0"\n',
    )
    _write(
        repo,
        "src/lib.rs",
        "pub fn verify_digest(input: &[u8]) -> bool {\n    !input.is_empty()\n}\n",
    )
    _write(
        repo,
        "service/app.py",
        """from fastapi import FastAPI

app = FastAPI()

def helper_check(x: str) -> bool:
    return bool(x)

@app.get("/health")
def health():
    return {"ok": helper_check("ok")}
""",
    )
    _write(
        repo,
        "deploy/pod.yaml",
        """apiVersion: v1
kind: Pod
metadata:
  name: worker
spec:
  containers:
    - name: worker
      image: ghcr.io/aristoteles/worker@sha256:1234567890abcdef
      securityContext:
        privileged: false
        readOnlyRootFilesystem: true
""",
    )

    summary = run_internal_dogfood_audit(repo, out_dir)
    assert summary["ok"] is True
    assert summary["mode"] == "internal_dogfood"
    assert summary["offline"] is True
    assert summary["p0ToP3Closed"] is True
    assert set(summary["substrates"]) >= {"systems_native", "app_service", "infra_policy", "supply_chain"}
    assert (out_dir / "dogfood-summary.json").is_file()
    assert (out_dir / "p3_automated_triage" / "triage.json").is_file()
    assert (out_dir / "p1_fingerprinting" / "facts" / "symbols.parquet").is_file()
    assert (out_dir / "phase-ledger.json").is_file()

    # Run p10 dogfood reaudit-delta on modified Python file -> includes caller entrypoint, 0 subprocesses
    delta = run_dogfood_reaudit_delta(repo, ["service/app.py"], out_dir=out_dir)
    assert delta["spawnedProcesses"] == 0
    assert delta["autoExecuted"] is False
    assert delta["verdict"] in (VERDICT_REVIEW_DIFF, VERDICT_FULL_AUDIT)
    assert "audit-core run" in delta["prescribedCommand"]


def test_dogfood_regression_unbalanced_paren_where_and_multi_substrate_ledger(tmp_path: Path) -> None:
    """Regression: SQL WHERE clauses starting with '(' and ending with ')' without matching
    outer parens must not recurse infinitely, and MULTI_SUBSTRATE_TOOLS (e.g. tenant_rls_scan)
    must record cleanly in phase-ledger.json to close p3."""
    from audit_core import phase_closure as pc
    from audit_core.substrates.p3_detectors import _extract_conjunctive_tenant_columns

    # Non-matching outer parens (e.g. tuple IN subquery) must terminate cleanly
    cols = _extract_conjunctive_tenant_columns("(a, b) IN (SELECT x, y FROM t)")
    assert cols == set()
    cols2 = _extract_conjunctive_tenant_columns("(tenant_id = :ctx) AND (status IN ('a', 'b'))")
    assert "tenant_id" in cols2

    # Multi-substrate tool recording & waiving must persist in phase-ledger.json
    out_dir = tmp_path / "out"
    p0 = out_dir / "p0_scoping"
    p0.mkdir(parents=True, exist_ok=True)
    (p0 / "target-profile.json").write_text(
        json.dumps({"substrates": ["app_service"], "signals": {"hasMultiPrincipalStorage": True}}),
        encoding="utf-8",
    )
    pc.record_run(out_dir, "tenant_rls_scan", via="test")
    ledger = pc.load_ledger(out_dir)
    assert ledger["runs"]["tenant_rls_scan"]["phase"] == "p3"
    assert ledger["runs"]["tenant_rls_scan"]["status"] == "ran"

    waived = pc.record_waiver(out_dir, "p3", ("unsafe_ffi_scan",), reason="test multi-substrate waiver")
    assert waived["waived"] == ["unsafe_ffi_scan"]

