"""Tests for rounding-scan static-analysis output (#237)."""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.rounding_scan import (
    fold_into_static_analysis,
    scan_findings,
    scan_repo,
)

CALLER_FAVOURABLE = """
contract Vault {
    function redeem(uint shares) public returns (uint) {
        return shares.mulDivUp(totalAssets, totalSupply);
    }
    function price(uint a, uint b, uint c) public returns (uint) {
        return a / b * c;
    }
}
"""


def test_findings_have_confidence_and_dasp():
    findings = scan_findings([("src/Vault.sol", CALLER_FAVOURABLE)])
    assert findings
    for f in findings:
        assert f.confidence in {"high", "medium", "low"}
        assert "DASP-3" in f.description
        assert f.file == "src/Vault.sol"
        assert f.line > 0


def test_div_before_mul_uses_high_signal_detector():
    findings = scan_findings([("src/Vault.sol", CALLER_FAVOURABLE)])
    detectors = {f.detector for f in findings}
    # divide-before-multiply is a promotion-eligible high-signal detector name
    assert "divide-before-multiply" in detectors
    assert "rounding-direction" in detectors


def test_fold_appends_a_run():
    findings = scan_findings([("src/Vault.sol", CALLER_FAVOURABLE)])
    data = fold_into_static_analysis(None, findings)
    assert data["runs"]
    run = data["runs"][-1]
    assert run["tool"] == "rounding-scan"
    assert run["findings"]
    assert run["findings"][0]["confidence"] != ""


def test_fold_preserves_existing_runs():
    existing = {"runs": [{"tool": "slither", "command": "", "pathFilters": [], "findings": []}]}
    data = fold_into_static_analysis(existing, scan_findings([("v.sol", CALLER_FAVOURABLE)]))
    assert len(data["runs"]) == 2
    assert data["runs"][0]["tool"] == "slither"


def test_scan_repo_reads_sources(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "Vault.sol").write_text(CALLER_FAVOURABLE)
    findings = scan_repo(tmp_path)
    assert findings
    assert any(f.detector == "rounding-direction" for f in findings)
