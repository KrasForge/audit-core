"""Tests for Phase 3.2.2 — Cross-Referencing."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from audit_core.models import (
    ConfirmedLead,
    DismissedItem,
    ExtraReviewTarget,
    SuspiciousItem,
    Triage,
)
from audit_core.phases.p3_automated_triage.cross_referencing import (
    CrossRefResult,
    cross_reference_item,
    custom_rule_dismisses,
    is_zero_coverage,
    match_critical_function,
    match_custom_rules,
    match_risk_cluster,
    match_top_risk_contract,
    run_cross_referencing,
)


# ── helpers ────────────────────────────────────────────────────────────────

def _triage_dict(
    confirmed=None,
    suspicious=None,
    dismissed=None,
    extra=None,
    notes="",
):
    return {
        "confirmedLeads": confirmed or [],
        "suspicious": suspicious or [],
        "dismissed": dismissed or [],
        "extraReviewTargets": extra or [],
        "notes": notes,
    }


def _confirmed(detector="det", file="src/V.sol", line=10, cluster="", reason="r"):
    return {"detector": detector, "file": file, "line": line,
            "matchesRiskCluster": cluster, "reason": reason}


def _suspicious(detector="det", file="src/V.sol", line=10, reason="sus"):
    return {"detector": detector, "file": file, "line": line, "reason": reason}


def _dismissed(detector="det", file="src/V.sol", line=10, reason="fp"):
    return {"detector": detector, "file": file, "line": line,
            "dismissalReason": reason}


# ── match_risk_cluster ─────────────────────────────────────────────────────


class TestMatchRiskCluster:
    def test_empty(self):
        assert match_risk_cluster("det", "f.sol", "r", []) == ""

    def test_name_match(self):
        clusters = [{"name": "reentrancy", "keywords": []}]
        assert match_risk_cluster("reentrancy-eth", "f.sol", "", clusters) == "reentrancy"

    def test_keyword_match(self):
        clusters = [{"name": "Access Control", "keywords": ["unauthorized"]}]
        assert match_risk_cluster("missing-auth", "f.sol", "unauthorized", clusters) == "Access Control"

    def test_no_match(self):
        clusters = [{"name": "reentrancy", "keywords": ["reentrant"]}]
        assert match_risk_cluster("overflow", "f.sol", "overflow", clusters) == ""


# ── match_top_risk_contract ────────────────────────────────────────────────


class TestMatchTopRiskContract:
    def test_empty(self):
        assert match_top_risk_contract("f.sol", []) == ""

    def test_match(self):
        trc = [{"contract": "Vault.sol", "reason": "holds all funds"}]
        assert match_top_risk_contract("src/Vault.sol", trc) == "holds all funds"

    def test_no_match(self):
        trc = [{"contract": "Vault.sol", "reason": "funds"}]
        assert match_top_risk_contract("src/Other.sol", trc) == ""

    def test_no_reason(self):
        trc = [{"contract": "Vault.sol"}]
        result = match_top_risk_contract("src/Vault.sol", trc)
        assert result == "top-risk contract"


# ── match_critical_function ────────────────────────────────────────────────


class TestMatchCriticalFunction:
    def test_empty(self):
        assert match_critical_function("f.sol", []) is False

    def test_match_file_key(self):
        rq = [{"file": "src/Vault.sol", "function": "withdraw"}]
        assert match_critical_function("src/Vault.sol", rq) is True

    def test_match_contract_key(self):
        rq = [{"contract": "Vault.sol"}]
        assert match_critical_function("src/Vault.sol", rq) is True

    def test_no_match(self):
        rq = [{"file": "src/Other.sol"}]
        assert match_critical_function("src/Vault.sol", rq) is False


# ── is_zero_coverage ──────────────────────────────────────────────────────


class TestIsZeroCoverage:
    def test_empty(self):
        assert is_zero_coverage("f.sol", []) is False

    def test_match(self):
        assert is_zero_coverage("src/Vault.sol", ["src/Vault.sol"]) is True

    def test_partial_match(self):
        assert is_zero_coverage("src/Vault.sol", ["Vault.sol"]) is True

    def test_no_match(self):
        assert is_zero_coverage("src/Vault.sol", ["src/Other.sol"]) is False


# ── match_custom_rules ─────────────────────────────────────────────────────


class TestMatchCustomRules:
    def test_empty(self):
        assert match_custom_rules("det", "f.sol", "r", []) == ""

    def test_promote_match(self):
        rules = [{"pattern": "reentrancy", "action": "promote", "reason": "confirmed re-entrancy"}]
        result = match_custom_rules("reentrancy-eth", "f.sol", "", rules)
        assert result == "confirmed re-entrancy"

    def test_flag_match(self):
        rules = [{"pattern": "overflow", "action": "flag", "reason": "needs review"}]
        result = match_custom_rules("integer-overflow", "f.sol", "", rules)
        assert result == "needs review"

    def test_dismiss_not_returned(self):
        rules = [{"pattern": "naming", "action": "dismiss", "reason": "style only"}]
        result = match_custom_rules("naming-convention", "f.sol", "", rules)
        assert result == ""

    def test_no_match(self):
        rules = [{"pattern": "reentrancy", "action": "promote", "reason": "x"}]
        result = match_custom_rules("overflow", "f.sol", "", rules)
        assert result == ""


# ── custom_rule_dismisses ──────────────────────────────────────────────────


class TestCustomRuleDismisses:
    def test_empty(self):
        assert custom_rule_dismisses("det", "f.sol", "r", []) == ""

    def test_dismiss_match(self):
        rules = [{"pattern": "naming", "action": "dismiss", "reason": "style only"}]
        result = custom_rule_dismisses("naming-convention", "f.sol", "", rules)
        assert result == "style only"

    def test_promote_not_returned(self):
        rules = [{"pattern": "reentrancy", "action": "promote", "reason": "x"}]
        result = custom_rule_dismisses("reentrancy-eth", "f.sol", "", rules)
        assert result == ""


# ── CrossRefResult ─────────────────────────────────────────────────────────


class TestCrossRefResult:
    def test_defaults(self):
        r = CrossRefResult()
        assert r.risk_cluster == ""
        assert r.top_risk_reason == ""
        assert r.is_critical is False
        assert r.in_zero_coverage is False
        assert r.custom_rule_reason == ""
        assert r.custom_dismiss_reason == ""
        assert r.should_promote is False
        assert r.promotion_reason() == ""

    def test_risk_cluster_promotes(self):
        r = CrossRefResult()
        r.risk_cluster = "reentrancy"
        assert r.should_promote is True
        assert "reentrancy" in r.promotion_reason()

    def test_top_risk_promotes(self):
        r = CrossRefResult()
        r.top_risk_reason = "holds all funds"
        assert r.should_promote is True
        assert "top-risk" in r.promotion_reason()

    def test_critical_promotes(self):
        r = CrossRefResult()
        r.is_critical = True
        assert r.should_promote is True
        assert "critical function" in r.promotion_reason()

    def test_custom_rule_promotes(self):
        r = CrossRefResult()
        r.custom_rule_reason = "hot path"
        assert r.should_promote is True
        assert "hot path" in r.promotion_reason()

    def test_zero_coverage_alone_no_promote(self):
        r = CrossRefResult()
        r.in_zero_coverage = True
        assert r.should_promote is False

    def test_combined_reason(self):
        r = CrossRefResult()
        r.risk_cluster = "reentrancy"
        r.in_zero_coverage = True
        reason = r.promotion_reason()
        assert "reentrancy" in reason
        assert "zero-coverage" in reason


# ── cross_reference_item ───────────────────────────────────────────────────


class TestCrossReferenceItem:
    def test_no_context(self):
        r = cross_reference_item(
            "det", "f.sol", "r",
            risk_clusters=[], top_risk_contracts=[], review_queue=[],
            zero_coverage_files=[], custom_rules=[],
        )
        assert r.should_promote is False

    def test_full_match(self):
        r = cross_reference_item(
            "reentrancy-eth", "src/Vault.sol", "reentrancy in withdraw",
            risk_clusters=[{"name": "reentrancy", "keywords": []}],
            top_risk_contracts=[{"contract": "Vault.sol", "reason": "holds funds"}],
            review_queue=[{"file": "src/Vault.sol"}],
            zero_coverage_files=["src/Vault.sol"],
            custom_rules=[],
        )
        assert r.should_promote is True
        assert r.risk_cluster == "reentrancy"
        assert r.top_risk_reason == "holds funds"
        assert r.is_critical is True
        assert r.in_zero_coverage is True

    def test_custom_dismiss(self):
        r = cross_reference_item(
            "naming-convention", "f.sol", "style",
            risk_clusters=[], top_risk_contracts=[], review_queue=[],
            zero_coverage_files=[],
            custom_rules=[{"pattern": "naming", "action": "dismiss", "reason": "ignore"}],
        )
        assert r.custom_dismiss_reason == "ignore"
        assert r.should_promote is False


# ── run_cross_referencing (orchestrator) ───────────────────────────────────


class TestRunCrossReferencing:
    def test_empty_inputs(self, tmp_path):
        result = run_cross_referencing(
            _triage_dict(), {}, {}, {}, output_dir=tmp_path,
        )
        assert isinstance(result, Triage)
        assert result.confirmedLeads == []
        assert result.suspicious == []
        assert result.dismissed == []

    def test_passthrough_no_context(self, tmp_path):
        """With no threat model, triage should pass through unchanged."""
        triage = _triage_dict(
            confirmed=[_confirmed(detector="a")],
            suspicious=[_suspicious(detector="b")],
            dismissed=[_dismissed(detector="c")],
        )
        result = run_cross_referencing(triage, {}, {}, {}, output_dir=tmp_path)
        assert len(result.confirmedLeads) == 1
        assert result.confirmedLeads[0].detector == "a"
        assert len(result.suspicious) == 1
        assert result.suspicious[0].detector == "b"
        assert len(result.dismissed) == 1
        assert result.dismissed[0].detector == "c"

    def test_promote_suspicious_risk_cluster(self, tmp_path):
        triage = _triage_dict(
            suspicious=[_suspicious(detector="reentrancy-eth", file="src/V.sol", reason="sus")],
        )
        tm = {"riskClusters": [{"name": "reentrancy", "keywords": []}]}
        result = run_cross_referencing(triage, tm, {}, {}, output_dir=tmp_path)
        assert len(result.confirmedLeads) == 1
        assert result.confirmedLeads[0].matchesRiskCluster == "reentrancy"
        assert len(result.suspicious) == 0

    def test_promote_suspicious_top_risk(self, tmp_path):
        triage = _triage_dict(
            suspicious=[_suspicious(detector="x", file="src/Vault.sol")],
        )
        as_data = {"topRiskContracts": [{"contract": "Vault.sol", "reason": "holds funds"}]}
        result = run_cross_referencing(triage, {}, as_data, {}, output_dir=tmp_path)
        assert len(result.confirmedLeads) == 1
        assert "top-risk" in result.confirmedLeads[0].reason
        assert len(result.suspicious) == 0

    def test_promote_suspicious_critical_function(self, tmp_path):
        triage = _triage_dict(
            suspicious=[_suspicious(detector="x", file="src/Vault.sol")],
        )
        tm = {"reviewQueue": [{"file": "src/Vault.sol"}]}
        result = run_cross_referencing(triage, tm, {}, {}, output_dir=tmp_path)
        assert len(result.confirmedLeads) == 1
        assert "critical function" in result.confirmedLeads[0].reason

    def test_promote_suspicious_custom_rule(self, tmp_path):
        triage = _triage_dict(
            suspicious=[_suspicious(detector="delegate-call", file="src/Proxy.sol")],
        )
        rules = [{"pattern": "delegate-call", "action": "promote", "reason": "always verify delegatecall"}]
        result = run_cross_referencing(
            triage, {}, {}, {}, custom_rules=rules, output_dir=tmp_path,
        )
        assert len(result.confirmedLeads) == 1
        assert "always verify delegatecall" in result.confirmedLeads[0].reason

    def test_no_promote_zero_coverage_alone(self, tmp_path):
        triage = _triage_dict(
            suspicious=[_suspicious(detector="x", file="src/A.sol", reason="low sev")],
        )
        as_data = {"testCoverage": {"zeroCoverage": ["src/A.sol"]}}
        result = run_cross_referencing(triage, {}, as_data, {}, output_dir=tmp_path)
        # zero-coverage alone doesn't promote, but enriches reason
        assert len(result.suspicious) == 1
        assert "zero-coverage" in result.suspicious[0].reason
        assert len(result.confirmedLeads) == 0

    def test_enrich_confirmed_top_risk(self, tmp_path):
        triage = _triage_dict(
            confirmed=[_confirmed(detector="reentrancy-eth", file="src/Vault.sol",
                                  cluster="reentrancy", reason="matches risk cluster 'reentrancy'")],
        )
        as_data = {"topRiskContracts": [{"contract": "Vault.sol", "reason": "holds funds"}]}
        result = run_cross_referencing(triage, {}, as_data, {}, output_dir=tmp_path)
        assert len(result.confirmedLeads) == 1
        assert "top-risk" in result.confirmedLeads[0].reason

    def test_enrich_confirmed_zero_coverage(self, tmp_path):
        triage = _triage_dict(
            confirmed=[_confirmed(detector="x", file="src/V.sol", reason="matches risk")],
        )
        as_data = {"testCoverage": {"zeroCoverage": ["src/V.sol"]}}
        result = run_cross_referencing(triage, {}, as_data, {}, output_dir=tmp_path)
        assert "zero-coverage" in result.confirmedLeads[0].reason

    def test_dismissed_carried_forward(self, tmp_path):
        triage = _triage_dict(
            dismissed=[_dismissed(detector="solc-version", reason="pragma")],
        )
        result = run_cross_referencing(triage, {}, {}, {}, output_dir=tmp_path)
        assert len(result.dismissed) == 1
        assert result.dismissed[0].dismissalReason == "pragma"

    def test_extra_review_top_risk_added(self, tmp_path):
        triage = _triage_dict()
        as_data = {"topRiskContracts": [{"contract": "NewContract.sol", "reason": "untested"}]}
        result = run_cross_referencing(triage, {}, as_data, {}, output_dir=tmp_path)
        assert len(result.extraReviewTargets) >= 1
        files = [e.file for e in result.extraReviewTargets]
        assert "NewContract.sol" in files

    def test_extra_review_no_dupe(self, tmp_path):
        """Don't add top-risk contract if already tracked."""
        triage = _triage_dict(
            confirmed=[_confirmed(file="src/Vault.sol")],
        )
        as_data = {"topRiskContracts": [{"contract": "src/Vault.sol", "reason": "x"}]}
        result = run_cross_referencing(triage, {}, as_data, {}, output_dir=tmp_path)
        extra_files = [e.file for e in result.extraReviewTargets]
        assert "src/Vault.sol" not in extra_files

    def test_existing_extra_carried_forward(self, tmp_path):
        triage = _triage_dict(
            extra=[{"file": "src/Old.sol", "function": "foo", "reason": "existing"}],
        )
        result = run_cross_referencing(triage, {}, {}, {}, output_dir=tmp_path)
        assert len(result.extraReviewTargets) == 1
        assert result.extraReviewTargets[0].file == "src/Old.sol"

    def test_notes_updated_on_promotion(self, tmp_path):
        triage = _triage_dict(
            suspicious=[_suspicious(detector="reentrancy-eth")],
            notes="initial triage",
        )
        tm = {"riskClusters": [{"name": "reentrancy", "keywords": []}]}
        result = run_cross_referencing(triage, tm, {}, {}, output_dir=tmp_path)
        assert "promoted" in result.notes
        assert "initial triage" in result.notes

    def test_notes_not_changed_no_promotion(self, tmp_path):
        triage = _triage_dict(
            suspicious=[_suspicious(detector="x")],
            notes="initial",
        )
        result = run_cross_referencing(triage, {}, {}, {}, output_dir=tmp_path)
        assert result.notes == "initial"

    def test_summary_file_written(self, tmp_path):
        triage = _triage_dict(
            suspicious=[_suspicious(detector="x")],
        )
        run_cross_referencing(triage, {}, {}, {}, output_dir=tmp_path)
        raw_dir = tmp_path / "raw"
        assert raw_dir.exists()
        summary_files = list(raw_dir.glob("phase-3.2.2-summary*"))
        assert len(summary_files) >= 1

    def test_to_dict_json_serializable(self, tmp_path):
        triage = _triage_dict(
            confirmed=[_confirmed()],
            suspicious=[_suspicious()],
            dismissed=[_dismissed()],
            extra=[{"file": "x.sol", "function": "", "reason": "y"}],
        )
        result = run_cross_referencing(triage, {}, {}, {}, output_dir=tmp_path)
        raw = json.dumps(result.to_dict())
        loaded = json.loads(raw)
        assert "confirmedLeads" in loaded
        assert "suspicious" in loaded

    def test_zero_coverage_from_fingerprint(self, tmp_path):
        triage = _triage_dict(
            suspicious=[_suspicious(detector="x", file="src/A.sol", reason="sus")],
        )
        fp = {"testCoverage": {"zeroCoverage": ["src/A.sol"]}}
        result = run_cross_referencing(triage, {}, {}, fp, output_dir=tmp_path)
        assert "zero-coverage" in result.suspicious[0].reason

    def test_mixed_scenario(self, tmp_path):
        """Multiple suspicious items — some promoted, some not."""
        triage = _triage_dict(
            confirmed=[_confirmed(detector="initial-conf", file="src/C.sol",
                                  cluster="reentrancy", reason="matches risk")],
            suspicious=[
                _suspicious(detector="reentrancy-eth", file="src/V.sol", reason="high finding"),
                _suspicious(detector="arbitrary-send", file="src/Other.sol", reason="high finding"),
                _suspicious(detector="low-issue", file="src/Low.sol", reason="low sev"),
            ],
            dismissed=[_dismissed(detector="naming", reason="style")],
        )
        tm = {
            "riskClusters": [{"name": "reentrancy", "keywords": []}],
            "reviewQueue": [{"file": "src/V.sol"}],
        }
        as_data = {"topRiskContracts": [{"contract": "V.sol", "reason": "holds funds"}]}
        result = run_cross_referencing(triage, tm, as_data, {}, output_dir=tmp_path)

        # reentrancy-eth → promoted (risk cluster + critical function + top-risk)
        confirmed_dets = [c.detector for c in result.confirmedLeads]
        assert "reentrancy-eth" in confirmed_dets

        # initial-conf carried forward
        assert "initial-conf" in confirmed_dets

        # arbitrary-send and low-issue stay suspicious (no cross-ref match)
        suspicious_dets = [s.detector for s in result.suspicious]
        assert "arbitrary-send" in suspicious_dets
        assert "low-issue" in suspicious_dets

        # dismissed carried forward
        assert len(result.dismissed) == 1

        # notes updated
        assert "promoted" in result.notes


# ── CLI parser ─────────────────────────────────────────────────────────────


class TestCrossReferencingCLI:
    def test_parser_has_cross_referencing(self):
        import sys
        with pytest.raises(SystemExit):
            sys.argv = ["audit-core", "cross-referencing", "--help"]
            from audit_core.cli import main
            main()

    def test_parser_alias(self):
        import sys
        with pytest.raises(SystemExit):
            sys.argv = ["audit-core", "xref", "--help"]
            from audit_core.cli import main
            main()
