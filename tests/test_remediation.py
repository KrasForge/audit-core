"""Tests for Phase 9A — Automated Remediation Verification."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

from audit_core.models import (
    DeploymentVerification,
    FixVerification,
    KnowledgeCaptured,
    OperationalReadiness,
    Remediation,
    ScannerHealth,
)
from audit_core.phases.p9_remediation.automated_remediation import (
    _collect_fix_commits,
    _verify_single_fix,
    assess_operational_readiness,
    capture_knowledge,
    compute_scanner_health,
    merge_remediation,
    resolve_fix_set,
    run_automated_remediation,
    verify_deployment,
    verify_fixes,
)


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content)


# ── model tests ────────────────────────────────────────────────────────────


def test_fix_verification_defaults() -> None:
    f = FixVerification()
    assert f.findingId == ""
    assert f.commitHash == ""
    assert f.status == ""
    assert f.rootCauseAddressed is False
    # NOT ASSESSED, not safe: nothing measured the layout here. (#3681)
    assert f.storageLayoutSafe is None
    assert f.notes == ""


def test_deployment_verification_defaults() -> None:
    d = DeploymentVerification()
    # NOT CHECKED, not "does not match": these defaulted to False and rendered
    # as four failed deployment checks on a target with no deployment. (#3720)
    assert d.bytecodeMatch is None
    assert d.commitMatch is None
    assert d.proxyWiring == ""
    assert d.status == "notApplicable"
    assert d.verificationLinks == []


def test_operational_readiness_defaults() -> None:
    o = OperationalReadiness()
    assert o.keyManagement == ""
    assert o.monitoring == []
    assert o.notes == ""


def test_knowledge_captured_defaults() -> None:
    k = KnowledgeCaptured()
    assert k.bugPatterns == []
    assert k.scannerRules == []
    assert k.invariantTemplates == []
    assert k.postEngagementReview == ""


def test_scanner_health_defaults() -> None:
    s = ScannerHealth()
    assert s.totalRules == 0
    assert s.newRulesAdded == 0
    assert s.hitRate == ""


def test_remediation_defaults() -> None:
    r = Remediation()
    assert r.fixes == []
    assert isinstance(r.deployment, DeploymentVerification)
    assert isinstance(r.operationalReadiness, OperationalReadiness)
    assert isinstance(r.knowledgeCaptured, KnowledgeCaptured)
    assert isinstance(r.scannerHealth, ScannerHealth)


def test_remediation_to_dict() -> None:
    r = Remediation(
        fixes=[FixVerification(findingId="H-01", status="fix-identified")],
    )
    d = r.to_dict()
    assert d["fixes"][0]["findingId"] == "H-01"
    assert isinstance(d["deployment"], dict)
    assert isinstance(d["scannerHealth"], dict)


def test_remediation_roundtrip() -> None:
    r = Remediation()
    d = r.to_dict()
    text = json.dumps(d, indent=2)
    parsed = json.loads(text)
    assert "fixes" in parsed
    assert "deployment" in parsed
    assert "knowledgeCaptured" in parsed


# ── 9A.1 fix verification ────────────────────────────────────────────────


def test_verify_fixes_empty_findings() -> None:
    fixes = verify_fixes(Path("/tmp"), {}, skip_tools=True)
    assert fixes == []


def test_verify_fixes_no_findings_key() -> None:
    fixes = verify_fixes(Path("/tmp"), {"other": "data"}, skip_tools=True)
    assert fixes == []


def test_collect_fix_commits_no_git(tmp_path: Path) -> None:
    commits = _collect_fix_commits(tmp_path, "", "")
    assert commits == []


def test_verify_single_fix_no_match() -> None:
    v = _verify_single_fix(
        Path("/tmp"), "H-01", {"title": "bug"},
        [], skip_tools=True,
    )
    assert v.findingId == "H-01"
    assert v.status == "no-fix-found"


def test_verify_single_fix_with_match() -> None:
    commits = [
        {"hash": "abc123", "message": "fix: resolve H-01 reentrancy"},
        {"hash": "def456", "message": "chore: cleanup"},
    ]
    v = _verify_single_fix(
        Path("/tmp"), "H-01", {"title": "reentrancy", "file": "src/V.sol"},
        commits, skip_tools=True,
    )
    assert v.findingId == "H-01"
    # The commit references H-01 but there is no verifiable substantive code
    # change at the finding locus (fake hash, no diff), so per the #1221
    # evidence gate this is "fix-referenced", not "fix-identified".
    assert v.status == "fix-referenced"
    assert v.commitHash == "abc123"


def test_verify_single_fix_case_insensitive() -> None:
    commits = [{"hash": "aaa", "message": "fix h-01"}]
    v = _verify_single_fix(
        Path("/tmp"), "H-01", {}, commits, skip_tools=True,
    )
    # Case-insensitive id match still references the commit; without a
    # verifiable code change it resolves to "fix-referenced" (#1221).
    assert v.status == "fix-referenced"


def test_verify_fixes_multiple(tmp_path: Path) -> None:
    findings = {
        "findings": [
            {"id": "H-01", "title": "bug1"},
            {"id": "M-01", "title": "bug2"},
        ],
    }
    with patch(
        "audit_core.phases.p9_remediation.automated_remediation._collect_fix_commits",
        return_value=[
            {"hash": "abc", "message": "fix H-01"},
        ],
    ):
        fixes = verify_fixes(tmp_path, findings, skip_tools=True)
    assert len(fixes) == 2
    statuses = {f.findingId: f.status for f in fixes}
    # Commit references H-01 but carries no verifiable code change (#1221).
    assert statuses["H-01"] == "fix-referenced"
    assert statuses["M-01"] == "no-fix-found"


# ── 9A.2 deployment verification ─────────────────────────────────────────


def test_verify_deployment_empty() -> None:
    dv = verify_deployment(Path("/tmp"), {}, skip_tools=True)
    assert isinstance(dv, DeploymentVerification)
    # Nothing was checked, so nothing may read as a failed check. (#3720)
    assert dv.bytecodeMatch is None
    assert dv.commitMatch is None
    assert dv.status == "notApplicable"


def test_verify_deployment_does_not_echo_operator_flags() -> None:
    """Operator-supplied deployment flags are recorded as asserted, not verified.

    Previously these were copied verbatim into the verified-result fields, so a
    config writing ``initializerCalled: true`` read as an on-chain-checked green
    result (#1223). They must now surface only under ``operatorAsserted``.
    """
    info = {
        "proxyWiring": "transparent",
        "initializerCalled": True,
        "parametersCorrect": True,
        "verificationLinks": ["https://etherscan.io/address/0x123"],
    }
    dv = verify_deployment(Path("/tmp"), info, skip_tools=True)
    # Verified-result fields stay at their unverified defaults (never True on
    # operator input, #1223; None rather than False since nothing measured
    # them, #3720).
    assert dv.proxyWiring == ""
    assert dv.initializerCalled is None
    assert dv.parametersCorrect is None
    # The operator's raw claims are preserved but clearly labelled unverified.
    assert dv.operatorAsserted == {
        "proxyWiring": "transparent",
        "initializerCalled": True,
        "parametersCorrect": True,
    }
    # Verification links (evidence, not a self-asserted boolean) pass through.
    assert len(dv.verificationLinks) == 1


def test_verify_deployment_commit_match(tmp_path: Path) -> None:
    _write(tmp_path / ".git" / "HEAD", "ref: refs/heads/main")
    info = {"commitHash": "abc123"}
    mock_result = type("R", (), {"returncode": 0, "stdout": "abc123def456"})()
    with patch(
        "audit_core.phases.p9_remediation.automated_remediation.run",
        return_value=mock_result,
    ):
        dv = verify_deployment(tmp_path, info, skip_tools=True)
    assert dv.commitMatch is True


def test_verify_deployment_commit_mismatch(tmp_path: Path) -> None:
    _write(tmp_path / ".git" / "HEAD", "ref: refs/heads/main")
    info = {"commitHash": "abc123"}
    mock_result = type("R", (), {"returncode": 0, "stdout": "fff000"})()
    with patch(
        "audit_core.phases.p9_remediation.automated_remediation.run",
        return_value=mock_result,
    ):
        dv = verify_deployment(tmp_path, info, skip_tools=True)
    assert dv.commitMatch is False


# ── 9A.3 operational readiness ───────────────────────────────────────────


def test_operational_readiness_empty(tmp_path: Path) -> None:
    op = assess_operational_readiness(tmp_path)
    assert isinstance(op, OperationalReadiness)
    assert op.keyManagement == ""
    assert op.monitoring == []


def test_operational_readiness_finds_patterns(tmp_path: Path) -> None:
    _write(tmp_path / "src" / "Gov.sol", """
pragma solidity ^0.8.0;
import "@openzeppelin/contracts/access/Ownable.sol";
contract Gov is Ownable, Pausable {
    event FeeUpdated(uint newFee);
    function setFee(uint f) external onlyOwner {
        fee = f;
        emit FeeUpdated(f);
    }
    function emergencyWithdraw() external onlyOwner {
        _withdraw();
    }
}
""")
    op = assess_operational_readiness(tmp_path)
    assert "Ownable" in op.keyManagement or "access control" in op.keyManagement.lower()
    assert "emergency" in op.emergencyProcedures.lower() or len(op.emergencyProcedures) > 0
    assert "FeeUpdated" in op.monitoring


def test_operational_readiness_multiple_events(tmp_path: Path) -> None:
    _write(tmp_path / "contracts" / "E.sol", """
contract E {
    event A(uint);
    event B(uint);
    function f() external {
        emit A(1);
        emit B(2);
    }
}
""")
    op = assess_operational_readiness(tmp_path)
    assert "A" in op.monitoring
    assert "B" in op.monitoring


# ── 9A.4 knowledge capture ──────────────────────────────────────────────


def test_capture_knowledge_empty() -> None:
    kc = capture_knowledge({}, {})
    assert kc.bugPatterns == []
    assert kc.invariantTemplates == []


def test_capture_knowledge_from_findings() -> None:
    findings = {
        "findings": [
            {"title": "Reentrancy in withdraw", "severity": "High"},
            {"title": "Missing access control", "severity": "Medium"},
        ],
    }
    kc = capture_knowledge(findings, {})
    assert len(kc.bugPatterns) == 2
    assert "[High]" in kc.bugPatterns[0]
    assert "Reentrancy" in kc.bugPatterns[0]


def test_capture_knowledge_invariant_templates() -> None:
    test_results = {
        "provenProperties": [
            {"description": "total supply invariant"},
            {"description": "balance consistency"},
        ],
    }
    kc = capture_knowledge({}, test_results)
    assert len(kc.invariantTemplates) == 2
    assert "total supply" in kc.invariantTemplates[0]


def test_capture_knowledge_string_properties() -> None:
    test_results = {
        "provenProperties": ["prop1", "prop2"],
    }
    kc = capture_knowledge({}, test_results)
    assert kc.invariantTemplates == ["prop1", "prop2"]


# ── 9A.5 scanner health ─────────────────────────────────────────────────


def test_scanner_health_empty() -> None:
    sh = compute_scanner_health({})
    assert sh.totalRules == 0
    assert sh.hitRate == ""


def test_scanner_health_computes_rates() -> None:
    # Hits are validated findings; false positives are discarded candidates.
    validated = {
        "findings": [{"id": "1"}, {"id": "2"}],
        "discarded": [{"id": "3"}, {"id": "4"}],
    }
    sh = compute_scanner_health({}, validated)
    assert sh.totalRules == 4
    assert "2/4" in sh.hitRate
    assert "50%" in sh.hitRate
    assert "2/4" in sh.falsePositiveRate


def test_scanner_health_no_rejections_is_unmeasured_not_perfect() -> None:
    # An empty `discarded` is an ABSENT measurement, not a measured zero. This
    # shape -- p6 recorded confirmations and recorded no rejections -- printed
    # "100% hit / 0% FP" over a run whose triage lanes had discarded thousands
    # of raw hits, which is the most misleading output the function can
    # produce, emitted by default. (#3462)
    validated = {
        "findings": [{"id": "1"}, {"id": "2"}, {"id": "3"}],
        "discarded": [],
    }
    sh = compute_scanner_health({}, validated)
    assert sh.hitRate == ""
    assert sh.falsePositiveRate == ""
    assert "no rejections at all" in sh.skippedReason
    assert sh.totalRules == 3


def test_scanner_health_prefers_the_p3_detector_rate() -> None:
    # `falsePositiveRate` names the DETECTOR precision figure, and p3 already
    # computes it; deriving it from the p6 exploit-validation partition was
    # measuring a different quantity under that name. (#3462)
    sh = compute_scanner_health(
        {"totalFindings": 3762, "confirmedLeads": 101, "dismissed": 3661,
         "falsePositiveRate": 97.3},
        {"findings": [{"id": "1"}], "discarded": []},
    )
    assert sh.source == "p3 triage"
    assert sh.falsePositiveRate == "97.3%"
    assert "101/3762" in sh.hitRate


# ── orchestrator ─────────────────────────────────────────────────────────


def test_run_remediation_minimal(tmp_path: Path) -> None:
    result = run_automated_remediation(
        tmp_path, {}, skip_tools=True,
    )
    assert isinstance(result, Remediation)
    assert result.fixes == []
    assert isinstance(result.deployment, DeploymentVerification)


def test_run_remediation_with_findings(tmp_path: Path) -> None:
    findings = {
        "findings": [
            {"id": "H-01", "title": "reentrancy"},
        ],
    }
    with patch(
        "audit_core.phases.p9_remediation.automated_remediation._collect_fix_commits",
        return_value=[],
    ):
        result = run_automated_remediation(
            tmp_path, findings, skip_tools=True,
        )
    assert len(result.fixes) == 1
    assert result.fixes[0].status == "no-fix-found"


def test_run_remediation_with_test_results(tmp_path: Path) -> None:
    findings = {"findings": [{"id": "H-01", "title": "bug"}]}
    test_results = {
        "provenProperties": [{"description": "invariant-1"}],
    }
    with patch(
        "audit_core.phases.p9_remediation.automated_remediation._collect_fix_commits",
        return_value=[],
    ):
        result = run_automated_remediation(
            tmp_path, findings,
            test_results=test_results,
            skip_tools=True,
        )
    assert len(result.knowledgeCaptured.invariantTemplates) == 1


def test_run_remediation_with_triage(tmp_path: Path) -> None:
    triage = {
        "findings": [
            {"id": "1", "status": "confirmed"},
            {"id": "2", "status": "false-positive"},
        ],
    }
    result = run_automated_remediation(
        tmp_path, {}, triage_results=triage, skip_tools=True,
    )
    assert result.scannerHealth.totalRules == 2


def test_run_remediation_writes_raw(tmp_path: Path) -> None:
    findings = {
        "findings": [
            {"id": "H-01", "title": "bug"},
        ],
    }
    out = tmp_path / "out"
    with patch(
        "audit_core.phases.p9_remediation.automated_remediation._collect_fix_commits",
        return_value=[{"hash": "abc", "message": "fix H-01"}],
    ):
        run_automated_remediation(
            tmp_path, findings, output_dir=out, skip_tools=True,
        )
    raw = out / "raw"
    if raw.exists():
        names = {f.name for f in raw.glob("*")}
        assert "fix-verification.txt" in names


def test_run_remediation_json_serializable(tmp_path: Path) -> None:
    result = run_automated_remediation(
        tmp_path, {}, skip_tools=True,
    )
    text = json.dumps(result.to_dict(), indent=2)
    parsed = json.loads(text)
    assert "fixes" in parsed
    assert "deployment" in parsed
    assert "scannerHealth" in parsed


def test_run_remediation_full_pipeline(tmp_path: Path) -> None:
    """Full pipeline: findings + triage + test results."""
    _write(tmp_path / "src" / "Gov.sol", """
import "@openzeppelin/contracts/access/Ownable.sol";
contract Gov is Ownable {
    event Updated(uint);
    function emergencyWithdraw() external onlyOwner {
        emit Updated(1);
    }
}
""")
    findings = {
        "findings": [
            {"id": "H-01", "title": "reentrancy", "severity": "High"},
        ],
    }
    triage = {
        "findings": [
            {"id": "1", "status": "confirmed"},
        ],
    }
    test_results = {
        "provenProperties": ["balance >= 0"],
    }
    with patch(
        "audit_core.phases.p9_remediation.automated_remediation._collect_fix_commits",
        return_value=[],
    ):
        result = run_automated_remediation(
            tmp_path,
            findings,
            triage_results=triage,
            test_results=test_results,
            skip_tools=True,
        )
    assert len(result.fixes) == 1
    assert result.scannerHealth.totalRules == 1
    assert len(result.knowledgeCaptured.bugPatterns) == 1
    assert len(result.knowledgeCaptured.invariantTemplates) == 1
    assert "Gov.sol" in result.operationalReadiness.keyManagement
    assert "Updated" in result.operationalReadiness.monitoring


# ── merge_remediation: re-running 9A preserves 9B/9C fields (#1219) ─────────


class TestMergeRemediation:
    def test_no_existing_returns_rebuilt(self):
        rebuilt = {"fixes": [{"findingId": "H-01", "status": "fix-identified"}]}
        assert merge_remediation(None, rebuilt) == rebuilt

    def test_preserves_9b_9c_fields_and_refreshes_fixes(self):
        existing = {
            "fixes": [{"findingId": "H-01", "status": "stale"}],
            "review": {"reviews": [{"findingId": "H-01"}]},
            "statuses": [{"findingId": "H-01", "status": "fixed", "verdict": "accept"}],
            "residualRisks": [{"id": "R-1"}],
            "signoff": {"auditor": "alice", "signed": True},
        }
        rebuilt = {"fixes": [{"findingId": "H-01", "status": "fix-identified"}]}
        merged = merge_remediation(existing, rebuilt)
        assert merged["fixes"] == rebuilt["fixes"]              # 9A refreshes fixes
        assert merged["signoff"] == {"auditor": "alice", "signed": True}
        assert merged["statuses"][0]["status"] == "fixed"
        assert merged["review"]["reviews"][0]["findingId"] == "H-01"
        assert merged["residualRisks"] == [{"id": "R-1"}]

    def test_idempotent_without_upstream_change(self):
        rebuilt = {"fixes": [{"findingId": "H-01"}], "signoff": {"signed": False}}
        once = merge_remediation(None, rebuilt)
        assert merge_remediation(once, rebuilt) == once


# ── #1231: verify over the delivered report.json set; set storageLayoutSafe ──


class TestResolveFixSet:
    def test_uses_report_set_and_backfills_locus(self):
        """Delivered report drives the set; triaged-out findings are excluded and
        report findings inherit their upstream file/line locus."""
        report = {"findings": [{"id": "H-01", "title": "reentrancy", "severity": "High"}]}
        findings = {
            "findings": [
                {"id": "H-01", "file": "src/Vault.sol", "line": 42},
                {"id": "L-09", "file": "src/Other.sol", "line": 7},  # dropped in triage
            ],
        }
        fix_set = resolve_fix_set(report, findings, {})
        assert [f["id"] for f in fix_set["findings"]] == ["H-01"]
        assert fix_set["findings"][0]["file"] == "src/Vault.sol"
        assert fix_set["findings"][0]["line"] == 42

    def test_bridges_reassigned_ids_via_traceability(self):
        report = {
            "findings": [{"id": "H-01", "title": "x"}],
            "traceability": [{"findingId": "H-01", "sourceId": "F-042"}],
        }
        findings = {"findings": [{"id": "F-042", "file": "src/A.sol", "line": 10}]}
        fix_set = resolve_fix_set(report, findings, {})
        assert fix_set["findings"][0]["file"] == "src/A.sol"
        assert fix_set["findings"][0]["line"] == 10

    def test_falls_back_to_upstream_without_report(self):
        findings = {"findings": [{"id": "H-01", "file": "a.sol", "line": 1}]}
        assert resolve_fix_set({}, findings, {}) == findings
        assert resolve_fix_set(None, findings, {}) == findings


def test_run_remediation_verifies_delivered_report_set(tmp_path: Path) -> None:
    """9A verifies exactly the delivered report findings, not the p4 pre-triage
    set — a finding dropped during triage is no longer 'verified'. (#1231)"""
    report = {"findings": [{"id": "H-01", "title": "reentrancy", "severity": "High"}]}
    findings = {
        "findings": [
            {"id": "H-01", "file": "src/Vault.sol", "line": 42},
            {"id": "L-09", "file": "src/Other.sol", "line": 7},
        ],
    }
    with patch(
        "audit_core.phases.p9_remediation.automated_remediation._collect_fix_commits",
        return_value=[],
    ):
        result = run_automated_remediation(
            tmp_path, findings, report=report, skip_tools=True,
        )
    assert [f.findingId for f in result.fixes] == ["H-01"]


def test_run_remediation_sets_storage_layout_safe_from_review(tmp_path: Path) -> None:
    """storageLayoutSafe is populated from the 9B review rather than left at the
    permanent default True. (#1231)"""
    report = {"findings": [{"id": "H-01", "title": "t", "severity": "High"}]}
    prior_review = {"reviews": [{"findingId": "H-01", "storageLayoutSafe": False}]}
    with patch(
        "audit_core.phases.p9_remediation.automated_remediation._collect_fix_commits",
        return_value=[],
    ):
        result = run_automated_remediation(
            tmp_path, {}, report=report, prior_review=prior_review, skip_tools=True,
        )
    assert result.fixes[0].storageLayoutSafe is False


# ── the fix set is chosen by content, identically at both entrypoints ─────────


def _seed_fix_set(out: Path, p4: dict | None, p7: dict | None) -> None:
    if p4 is not None:
        (out / "p4_manual_review").mkdir(parents=True, exist_ok=True)
        (out / "p4_manual_review" / "findings.json").write_text(json.dumps(p4))
    if p7 is not None:
        (out / "p7_severity_triage").mkdir(parents=True, exist_ok=True)
        (out / "p7_severity_triage" / "triaged-findings.json").write_text(json.dumps(p7))


def test_select_fix_set_falls_back_on_emptiness_not_absence() -> None:
    """A findings.json that exists but holds nothing is an *empty* fix set, not
    the fix set — `apply_finding_proposals([])` writes exactly that shape, so a
    first-existing-path rule would verify a fix branch against zero findings
    while the triaged set sat right next to it. (#2437)"""
    from audit_core.phases.p9_remediation.fix_set import select_fix_set

    triaged = {"findings": [{"id": "H-01"}]}
    assert select_fix_set({"findings": []}, triaged) == triaged
    assert select_fix_set({}, triaged) == triaged
    assert select_fix_set({"findings": [{"id": "M-02"}]}, triaged)["findings"][0]["id"] == "M-02"


def test_cli_and_mcp_agree_on_the_fix_set(tmp_path: Path) -> None:
    """Same audit-output, same fix set — whichever entrypoint drives Phase 9.

    The CLI used `_load_json`'s first-existing-path fallback while the MCP tools
    fell back on emptiness, so an empty-but-present p4 findings.json made the
    two produce different remediation verdicts from identical inputs. (#2437)
    """
    from audit_core.cli import _load_fix_set
    from audit_core.mcp_server import _load_findings_with_fallback

    triaged = {"findings": [{"id": "H-01", "title": "t", "severity": "High"}]}
    for p4 in ({"findings": []}, None, {"findings": [{"id": "M-02"}]}):
        out = tmp_path / f"out{abs(hash(json.dumps(p4)))}"
        _seed_fix_set(out, p4, triaged)
        cli_set = _load_fix_set(None, out / "p4_manual_review", out / "p7_severity_triage")
        assert cli_set == _load_findings_with_fallback(out), p4


def test_cli_fix_set_honours_an_explicit_findings_path(tmp_path: Path) -> None:
    """Naming a file is naming the fix set — no content fallback past it. (#2437)"""
    from audit_core.cli import _load_fix_set

    out = tmp_path / "out"
    _seed_fix_set(out, {"findings": [{"id": "M-02"}]}, {"findings": [{"id": "H-01"}]})
    explicit = tmp_path / "chosen.json"
    explicit.write_text(json.dumps({"findings": []}))
    assert _load_fix_set(explicit, out / "p4_manual_review", out / "p7_severity_triage") == {
        "findings": []
    }


# ── #3459-#3465: a p9 that decides nothing must not report success ────────


class TestOperationalReadinessReadsOnlyTheTarget:
    """#3461 — `rglob("*.sol")` with no vendored-tree exclusion reported
    "emergency patterns found" for a protocol whose audit reports a Medium
    saying it has no pause anywhere. The hits were OpenZeppelin's Pausable and
    ENS's resolver, under `contracts/node_modules/`."""

    def _repo(self, tmp_path: Path) -> Path:
        src = tmp_path / "contracts"
        (src / "node_modules" / "@openzeppelin" / "security").mkdir(parents=True)
        (src / "node_modules" / "@openzeppelin" / "security" / "Pausable.sol"
         ).write_text(
            "contract Pausable is Ownable { "
            "function pause() public { emit Paused(msg.sender); } }")
        (src / "lib" / "forge-std" / "src").mkdir(parents=True)
        (src / "lib" / "forge-std" / "src" / "StdChains.sol").write_text(
            "contract StdChains is AccessControl { function f() public {} }")
        (src / "Basket.sol").write_text(
            "contract Basket is Ownable { "
            "function bond() public { emit Bonded(msg.sender); } }")
        return tmp_path

    def test_a_vendored_pause_is_not_this_protocols_pause(self, tmp_path) -> None:
        op = assess_operational_readiness(self._repo(tmp_path))
        assert "node_modules" not in op.emergencyProcedures
        assert "no pause" in op.emergencyProcedures.lower()

    def test_forge_std_is_not_this_protocols_access_control(self, tmp_path) -> None:
        op = assess_operational_readiness(self._repo(tmp_path))
        assert "forge-std" not in op.keyManagement
        assert "Basket.sol" in op.keyManagement

    def test_the_monitor_set_holds_only_the_targets_events(self, tmp_path) -> None:
        # p10 scaffolds its monitors from this list, so an ENS event here
        # displaces a real one under the cap.
        op = assess_operational_readiness(self._repo(tmp_path))
        assert "Bonded" in op.monitoring
        assert "Paused" not in op.monitoring


class TestTheLogDoesNotOverstateWhatRan:
    """#3465 — terse mode is on by default, so for an agent-driven run the log
    line IS the result. "verified 46 fixes" + "deployment verification
    complete" is the shape of a successful p9; underneath, all 46 were
    `no-fix-found` and every deployment field was the negative default."""

    def test_the_fix_line_reports_the_partition(self, tmp_path, capsys) -> None:
        run_automated_remediation(
            tmp_path,
            {"findings": [{"id": "C-01", "title": "reentrancy"},
                          {"id": "C-02", "title": "rounding"}]},
            skip_tools=True,
        )
        err = capsys.readouterr().err
        assert "verified 0/2 fixes" in err
        assert "no-fix-found" in err

    def test_an_unverified_deployment_is_not_reported_complete(
            self, tmp_path, capsys) -> None:
        run_automated_remediation(tmp_path, {}, skip_tools=True)
        err = capsys.readouterr().err
        assert "deployment verification complete" not in err
        assert "SKIPPED" in err

    def test_a_verbatim_title_copy_is_not_a_captured_pattern(
            self, tmp_path, capsys) -> None:
        run_automated_remediation(
            tmp_path, {"findings": [{"id": "C-01", "title": "reentrancy"}]},
            skip_tools=True)
        err = capsys.readouterr().err
        assert "captured 1 bug pattern" not in err
        assert "from finding titles" in err
