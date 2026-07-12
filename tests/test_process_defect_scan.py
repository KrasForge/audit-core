"""Tests for the class-36 ``process-defect`` emitter (process-defect-scan)."""

from __future__ import annotations

import json
import sys
from pathlib import Path

from audit_core.cli import main
from audit_core.models import DocumentationReadiness, ReadinessItem
from audit_core.phases.p0_scoping.intake_readiness import compute_readiness
from audit_core.phases.p3_automated_triage.process_defect_scan import (
    BUG_CLASS,
    conformance_findings,
    construct_findings,
    natspec_findings,
    readiness_findings,
    scan_findings,
)

# ── source fixtures ─────────────────────────────────────────────────────────

# An undocumented public function and an undocumented event → both 36.6.
UNDOCUMENTED = """
pragma solidity 0.8.20;
contract A {
    event Transfer(address from, address to, uint256 amount);
    function deposit(uint256 amount) external {
        balances[msg.sender] += amount;
    }
}
"""

# A fully NatSpec'd public function and event → 36.6 stays quiet.
DOCUMENTED = """
pragma solidity 0.8.20;
contract B {
    /// @notice Emitted on every deposit.
    event Transfer(address from, address to, uint256 amount);

    /// @notice Deposit `amount` tokens.
    /// @param amount the amount deposited
    function deposit(uint256 amount) external {
        balances[msg.sender] += amount;
    }
}
"""

# An internal function is not a public interface → no 36.6.
INTERNAL_ONLY = """
pragma solidity 0.8.20;
contract C {
    function _credit(uint256 amount) internal {
        balances[msg.sender] += amount;
    }
}
"""

# Undocumented assembly use → 36.5.
DANGEROUS_UNDOC = """
pragma solidity 0.8.20;
contract D {
    /// @notice public entry
    function ptr() external returns (uint256 x) {
        assembly { x := mload(0x40) }
    }
}
"""

# Documented dangerous construct → 36.5 quiet.
DANGEROUS_DOC = """
pragma solidity 0.8.20;
contract E {
    /// @notice public entry
    /// @dev uses inline assembly to read the free-memory pointer, bounded and safe
    function ptr() external returns (uint256 x) {
        assembly { x := mload(0x40) }
    }
}
"""


def _detectors(findings) -> set[str]:
    return {f.detector for f in findings}


# ── 36.6 NatSpec coverage ───────────────────────────────────────────────────

def test_natspec_flags_undocumented_public_function_and_event():
    dets = _detectors(natspec_findings([("A.sol", UNDOCUMENTED)]))
    assert dets == {f"{BUG_CLASS}-36.6"}
    findings = natspec_findings([("A.sol", UNDOCUMENTED)])
    # both the function and the event are flagged
    assert len(findings) == 2


def test_natspec_quiet_on_fully_documented():
    assert natspec_findings([("B.sol", DOCUMENTED)]) == []


def test_natspec_ignores_internal_functions():
    assert natspec_findings([("C.sol", INTERNAL_ONLY)]) == []


# ── 36.5 undocumented dangerous constructs ──────────────────────────────────

def test_construct_flags_undocumented_assembly():
    findings = construct_findings([("D.sol", DANGEROUS_UNDOC)])
    assert _detectors(findings) == {f"{BUG_CLASS}-36.5"}
    assert findings[0].severity == "low"


def test_construct_quiet_when_documented():
    assert construct_findings([("E.sol", DANGEROUS_DOC)]) == []


# ── 36.1 / 36.2 / 36.3 intake gate ──────────────────────────────────────────

def test_readiness_findings_emit_missing_artifacts():
    readiness = DocumentationReadiness(items=[
        ReadinessItem(item="spec/whitepaper", passed=False),
        ReadinessItem(item="architecture diagram", passed=False),
        ReadinessItem(item="threat model", passed=False),
        ReadinessItem(item="runnable tests", passed=True),
    ])
    dets = _detectors(readiness_findings(readiness))
    assert dets == {
        f"{BUG_CLASS}-36.1", f"{BUG_CLASS}-36.2", f"{BUG_CLASS}-36.3",
    }
    # every emitted finding is certification/informational severity
    assert all(f.severity == "informational"
               for f in readiness_findings(readiness))


def test_readiness_findings_quiet_when_present():
    readiness = DocumentationReadiness(items=[
        ReadinessItem(item="spec/whitepaper", passed=True),
        ReadinessItem(item="architecture diagram", passed=True),
        ReadinessItem(item="threat model", passed=True),
    ])
    assert readiness_findings(readiness) == []


def test_readiness_findings_accept_dict_form():
    readiness = {"items": [{"item": "threat model", "passed": False}]}
    assert _detectors(readiness_findings(readiness)) == {f"{BUG_CLASS}-36.3"}


def test_intake_gate_emits_missing_threat_model(tmp_path: Path):
    # A bare repo has no threat-model doc; the process-defect emitter turns the
    # gate's missing-artifact flag into an explicit 36.3 finding.
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "A.sol").write_text("contract A {}")
    scope = {"target": {"commit": "a" * 40}, "inScope": ["src/A.sol"]}
    dr = compute_readiness(tmp_path, scope, terms=None)
    assert f"{BUG_CLASS}-36.3" in _detectors(readiness_findings(dr))


def test_intake_gate_detects_present_threat_model(tmp_path: Path):
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs" / "threat-model.md").write_text("# Threat Model\nSTRIDE")
    scope = {"target": {"commit": "a" * 40}, "inScope": []}
    dr = compute_readiness(tmp_path, scope, terms=None)
    tm = next(i for i in dr.items if i.item == "threat model")
    assert tm.passed is True


# ── 36.4 spec-conformance drift ─────────────────────────────────────────────

def test_conformance_maps_drift_to_36_4():
    blr = {"items": [
        {"category": "spec-drift", "status": "drift",
         "spec": "Only the admin can upgrade"},
        {"category": "flow-conformance", "status": "enforced", "spec": "deposit"},
    ]}
    findings = conformance_findings(blr)
    assert _detectors(findings) == {f"{BUG_CLASS}-36.4"}
    assert findings[0].severity == "low"


def test_conformance_quiet_without_drift():
    blr = {"items": [
        {"category": "flow-conformance", "status": "enforced", "spec": "deposit"},
    ]}
    assert conformance_findings(blr) == []


# ── aggregation + CLI wiring ────────────────────────────────────────────────

def test_scan_findings_aggregates_source_rows():
    dets = _detectors(scan_findings([("A.sol", UNDOCUMENTED),
                                     ("D.sol", DANGEROUS_UNDOC)]))
    assert dets == {f"{BUG_CLASS}-36.6", f"{BUG_CLASS}-36.5"}


def test_cli_writes_static_analysis(tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "A.sol").write_text(UNDOCUMENTED)
    out = tmp_path / "out"
    # Seed a Phase 0 intake artifact so 36.1–36.3 also emit through the CLI.
    (out / "p0_scoping").mkdir(parents=True)
    (out / "p0_scoping" / "intake.json").write_text(json.dumps({
        "documentationReadiness": {
            "items": [{"item": "threat model", "passed": False}],
        },
    }))
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "process-defect-scan", str(repo),
         "--output-dir", str(out)])
    main()
    sa = json.loads(
        (out / "p3_automated_triage" / "static-analysis.json").read_text())
    run = next(r for r in sa["runs"] if r["tool"] == "process-defect-scan")
    dets = {f["detector"] for f in run["findings"]}
    assert f"{BUG_CLASS}-36.6" in dets
    assert f"{BUG_CLASS}-36.3" in dets
