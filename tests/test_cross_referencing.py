"""Tests for Phase 3.2.2 — Cross-Referencing."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from audit_core.models import (
    Triage,
)
from audit_core.phases.p3_automated_triage.cross_referencing import (
    _PRIORITY_CEILING,
    CrossRefResult,
    _basename_stem,
    build_audit_synopsis,
    cross_reference_item,
    custom_rule_dismisses,
    find_invariants_threatened_by_triage,
    is_zero_coverage,
    match_attack_tree,
    match_critical_function,
    match_custom_rules,
    match_hypothesis,
    match_invariant,
    match_privilege_matrix,
    match_recon_exploit,
    match_risk_cluster,
    match_top_risk_contract,
    run_cross_referencing,
    run_slither_printers,
    score_attack_tree_leaf_coverage,
    synthesize_review_priority_queue,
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
        clusters = [{"name": "reentrancy", "risks": []}]
        assert match_risk_cluster("reentrancy-eth", "f.sol", "", clusters) == "reentrancy"

    def test_keyword_match(self):
        clusters = [{"name": "Access Control", "risks": ["unauthorized"]}]
        assert match_risk_cluster("missing-auth", "f.sol", "unauthorized", clusters) == "Access Control"

    def test_no_match(self):
        clusters = [{"name": "reentrancy", "risks": ["reentrant"]}]
        assert match_risk_cluster("overflow", "f.sol", "overflow", clusters) == ""

    def test_matches_without_keywords_field(self):
        """RiskCluster has no `keywords` field; matching derives terms from the
        real description / risks / relatedBoundaries fields (#1047)."""
        clusters = [{
            "name": "Oracle Manipulation",
            "description": "Spot price oracle can be manipulated via flashloan",
            "risks": ["flashloan"],
            "relatedBoundaries": [],
        }]
        # No cluster-name substring in the finding, but a description/risk term is.
        assert match_risk_cluster(
            "arbitrary-send", "src/Feed.sol", "flashloan drains pool", clusters,
        ) == "Oracle Manipulation"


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

    def test_substring_over_match_rejected(self):
        """"Token.sol" must not match "MyToken.sol" (#1048)."""
        trc = [{"target": "Token.sol", "rationale": "core token"}]
        assert match_top_risk_contract("src/MyToken.sol", trc) == ""

    def test_bare_contract_name_still_matches_file(self):
        """A bare contract name still resolves to its file (#1048)."""
        trc = [{"target": "Vault", "rationale": "holds funds"}]
        assert match_top_risk_contract("src/Vault.sol", trc) == "holds funds"


# ── match_critical_function ────────────────────────────────────────────────


class TestMatchCriticalFunction:
    def test_empty(self):
        assert match_critical_function("f.sol", []) is False

    def test_match_file_key(self):
        rq = [{"entryPoint": "src/Vault.sol"}]
        assert match_critical_function("src/Vault.sol", rq) is True

    def test_match_contract_key(self):
        rq = [{"entryPoint": "Vault.sol"}]
        assert match_critical_function("src/Vault.sol", rq) is True

    def test_no_match(self):
        rq = [{"entryPoint": "src/Other.sol"}]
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
            risk_clusters=[{"name": "reentrancy", "risks": []}],
            top_risk_contracts=[{"contract": "Vault.sol", "reason": "holds funds"}],
            review_queue=[{"entryPoint": "src/Vault.sol"}],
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
        tm = {"riskClusters": [{"name": "reentrancy", "risks": []}]}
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
        tm = {"reviewQueue": [{"entryPoint": "src/Vault.sol"}]}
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

    def test_custom_dismiss_rule_dismisses_suspicious(self, tmp_path):
        """A custom "dismiss" rule actually moves an item to dismissed (#1046).

        Previously "dismiss" only subtracted confidence, so the item stayed
        suspicious (or was promoted if it also matched a cluster).  It must now
        land in ``dismissed`` and never appear in confirmed/suspicious — even
        when a risk cluster would otherwise promote it.
        """
        # reentrancy-eth is a high-signal detector that also matches the
        # reentrancy risk cluster — it would definitely promote absent the
        # dismiss rule, so this proves dismiss wins outright.
        triage = _triage_dict(
            suspicious=[_suspicious(detector="reentrancy-eth",
                                    file="src/Mock.sol",
                                    reason="reentrancy in test mock")],
        )
        tm = {"riskClusters": [{"name": "reentrancy", "components": ["src/Mock.sol"]}]}
        rules = [{"pattern": "mock", "action": "dismiss",
                  "reason": "test mock — out of scope"}]
        result = run_cross_referencing(
            triage, tm, {}, {}, custom_rules=rules, output_dir=tmp_path,
        )
        assert len(result.confirmedLeads) == 0
        assert len(result.suspicious) == 0
        assert len(result.dismissed) == 1
        assert result.dismissed[0].dismissalReason == "test mock — out of scope"
        assert result.dismissed[0].file == "src/Mock.sol"

    def test_custom_dismiss_carried_with_existing(self, tmp_path):
        """Newly dismissed items are merged with carried-forward dismissed."""
        triage = _triage_dict(
            suspicious=[_suspicious(detector="x", file="src/Mock.sol", reason="r")],
            dismissed=[_dismissed(detector="solc-version", reason="pragma")],
        )
        rules = [{"pattern": "mock", "action": "dismiss", "reason": "mock file"}]
        result = run_cross_referencing(
            triage, {}, {}, {}, custom_rules=rules, output_dir=tmp_path,
        )
        reasons = {d.dismissalReason for d in result.dismissed}
        assert reasons == {"pragma", "mock file"}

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

    def test_extra_review_distinct_paths_same_basename(self, tmp_path):
        """Two distinct top-risk source units that merely share a basename stem
        must BOTH become extra review targets — dedup among newly-added
        top-risk targets is by full path, not stem. (#1039 regression)"""
        triage = _triage_dict()
        as_data = {"attackSurface": [
            {"target": "core/Vault.sol", "rationale": "core vault"},
            {"target": "periphery/Vault.sol", "rationale": "periphery vault"},
        ]}
        result = run_cross_referencing(triage, {}, as_data, {}, output_dir=tmp_path)
        files = [e.file for e in result.extraReviewTargets]
        assert "core/Vault.sol" in files
        assert "periphery/Vault.sol" in files
        assert len(result.extraReviewTargets) == 2

    def test_extra_review_exact_path_repeat_deduped(self, tmp_path):
        """An identical top-risk path listed twice collapses to one target."""
        triage = _triage_dict()
        as_data = {"attackSurface": [
            {"target": "core/Vault.sol", "rationale": "a"},
            {"target": "core/Vault.sol", "rationale": "b"},
        ]}
        result = run_cross_referencing(triage, {}, as_data, {}, output_dir=tmp_path)
        files = [e.file for e in result.extraReviewTargets]
        assert files.count("core/Vault.sol") == 1

    def test_extra_review_bare_name_deduped_against_confirmed(self, tmp_path):
        """Original #1039 fix preserved: a bare-name top-risk contract still
        dedups against a confirmed lead's full path by basename stem."""
        triage = _triage_dict(
            confirmed=[_confirmed(file="src/Vault.sol")],
        )
        as_data = {"topRiskContracts": [{"contract": "Vault", "reason": "holds funds"}]}
        result = run_cross_referencing(triage, {}, as_data, {}, output_dir=tmp_path)
        extra_files = [e.file for e in result.extraReviewTargets]
        assert "Vault" not in extra_files
        assert result.extraReviewTargets == []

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
        tm = {"riskClusters": [{"name": "reentrancy", "risks": []}]}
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
            "riskClusters": [{"name": "reentrancy", "risks": []}],
            "reviewQueue": [{"entryPoint": "src/V.sol"}],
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


# ── match_attack_tree ──────────────────────────────────────────────────────

def _leaf(goal, desc=""):
    return {"goal": goal, "type": "LEAF", "description": desc, "children": []}


def _tree(tree_id, leaves):
    """Build a minimal attack tree dict with given leaves under an OR root."""
    return {
        "id": tree_id,
        "protocolType": "vault",
        "root": {
            "goal": "top",
            "type": "OR",
            "children": leaves,
        },
    }


class TestMatchAttackTree:
    def test_empty(self):
        assert match_attack_tree("det", "f.sol", "r", []) == ""

    def test_leaf_goal_match(self):
        trees = [_tree("t1", [_leaf("Steal funds through reentrancy exploit")])]
        result = match_attack_tree(
            "reentrancy-eth", "Vault.sol", "steal funds via reentrancy", trees,
        )
        assert "reentrancy" in result.lower()
        assert "t1" in result

    def test_leaf_description_match(self):
        trees = [_tree("t2", [
            _leaf("drain", desc="Flash loan price manipulation on oracle"),
        ])]
        result = match_attack_tree(
            "oracle-dep", "PriceFeed.sol", "price manipulation", trees,
        )
        assert "drain" in result
        assert "t2" in result

    def test_no_match(self):
        trees = [_tree("t1", [_leaf("governance takeover via flash loan")])]
        assert match_attack_tree("overflow", "Math.sol", "integer overflow", trees) == ""

    def test_nested_leaves(self):
        """Leaves inside AND nodes are still collected."""
        trees = [{
            "id": "t3",
            "protocolType": "bridge",
            "root": {
                "goal": "top",
                "type": "OR",
                "children": [{
                    "goal": "mid",
                    "type": "AND",
                    "children": [
                        _leaf("Manipulate oracle price through flash loan"),
                    ],
                }],
            },
        }]
        result = match_attack_tree(
            "oracle", "Price.sol", "flash loan oracle manipulation", trees,
        )
        assert "oracle" in result.lower()

    def test_default_typed_childless_leaf_matched(self):
        """A childless node keeping the default type ("OR") is still a leaf.

        Regression for #1045: ``_collect_leaves`` keyed on ``type == "LEAF"``,
        so trees whose leaves never set that type produced zero matches while
        coverage scoring (which treats any childless node as a leaf) counted
        them — a silent, inconsistent dead spot.
        """
        trees = [{
            "id": "t4",
            "protocolType": "vault",
            "root": {
                "goal": "top",
                "type": "OR",
                "children": [
                    # Default type, no explicit "LEAF" marker, no children.
                    {"goal": "First depositor share inflation attack",
                     "type": "OR"},
                ],
            },
        }]
        result = match_attack_tree(
            "rounding", "Vault.sol",
            "first depositor inflation via share rounding", trees,
        )
        assert "inflation" in result.lower()
        assert "t4" in result


# ── score_attack_tree_leaf_coverage ────────────────────────────────────────


class TestScoreAttackTreeLeafCoverage:
    def _two_trees(self):
        return [
            {"id": "vault-exploit", "protocolType": "vault", "root": {
                "goal": "Exploit vault", "type": "OR", "children": [
                    {"goal": "First depositor inflation attack", "type": "LEAF",
                     "children": []},
                    {"goal": "Donate to manipulate share price", "type": "LEAF",
                     "children": []},
                ]}},
            {"id": "bridge-exploit", "protocolType": "bridge", "root": {
                "goal": "Exploit bridge", "type": "OR", "children": [
                    {"goal": "Replay message on destination", "type": "LEAF",
                     "children": []},
                ]}},
        ]

    def test_distinct_trees_keyed_by_id_not_positional(self):
        # Regression: previously keyed on a non-existent "name" field, so rows
        # came out as opaque tree-0 / tree-1 labels.
        triage = {"confirmedLeads": []}
        cov = score_attack_tree_leaf_coverage(
            {"attackTrees": self._two_trees()}, triage,
        )
        assert set(cov) == {"vault-exploit", "bridge-exploit"}
        assert "tree-0" not in cov
        assert cov["vault-exploit"]["totalLeaves"] == 2
        assert cov["bridge-exploit"]["totalLeaves"] == 1

    def test_covered_leaf_counted(self):
        triage = {"confirmedLeads": [
            {"reason": "first depositor inflation lets attacker steal funds",
             "detector": "depositor-inflation"},
        ]}
        cov = score_attack_tree_leaf_coverage(
            {"attackTrees": self._two_trees()}, triage,
        )
        assert cov["vault-exploit"]["covered"] == 1
        assert cov["bridge-exploit"]["covered"] == 0

    def test_nested_and_leaves_are_walked(self):
        tree = {"id": "t", "protocolType": "p", "root": {
            "goal": "root", "type": "OR", "children": [
                {"goal": "multi-step goal", "type": "AND", "children": [
                    {"goal": "step one alpha", "type": "LEAF", "children": []},
                    {"goal": "step two bravo", "type": "LEAF", "children": []},
                ]},
            ]}}
        cov = score_attack_tree_leaf_coverage(
            {"attackTrees": [tree]}, {"confirmedLeads": []},
        )
        # the AND node is not a leaf; its two children are
        assert cov["t"]["totalLeaves"] == 2


# ── match_privilege_matrix ─────────────────────────────────────────────────


class TestMatchPrivilegeMatrix:
    def test_empty(self):
        assert match_privilege_matrix("det", "f.sol", "r", []) == ""

    def test_function_match_with_impact(self):
        matrix = [
            {"actor": "owner", "function": "withdraw", "canSteal": True,
             "canFreeze": False, "canBrick": False},
        ]
        result = match_privilege_matrix(
            "missing-auth", "Vault.sol", "withdraw unprotected", matrix,
        )
        assert "withdraw" in result
        assert "canSteal" in result

    def test_function_match_no_impact(self):
        matrix = [
            {"actor": "admin", "function": "setFee", "canSteal": False,
             "canFreeze": False, "canBrick": False},
        ]
        result = match_privilege_matrix(
            "centralization", "Config.sol", "setFee can be changed by admin", matrix,
        )
        assert "setFee" in result
        assert "privileged" in result

    def test_no_match(self):
        matrix = [
            {"actor": "owner", "function": "withdraw", "canSteal": True,
             "canFreeze": False, "canBrick": False},
        ]
        assert match_privilege_matrix("overflow", "Math.sol", "integer overflow", matrix) == ""

    def test_multiple_impacts(self):
        matrix = [
            {"actor": "admin", "function": "pause", "canSteal": False,
             "canFreeze": True, "canBrick": True},
        ]
        result = match_privilege_matrix(
            "centralization", "Vault.sol", "pause can freeze contract", matrix,
        )
        assert "canFreeze" in result
        assert "canBrick" in result


# ── match_recon_exploit ────────────────────────────────────────────────────


class TestMatchReconExploit:
    def test_empty(self):
        assert match_recon_exploit("det", "f.sol", "r", []) == ""

    def test_category_match(self):
        exploits = [
            {"protocol": "Euler", "category": "reentrancy", "relevance": "same pattern",
             "date": "2023-03-13", "url": ""},
        ]
        result = match_recon_exploit(
            "reentrancy-eth", "Vault.sol", "reentrancy on withdraw", exploits,
        )
        assert "Euler" in result
        assert "reentrancy" in result

    def test_relevance_match(self):
        exploits = [
            {"protocol": "Mango Markets", "category": "oracle manipulation",
             "relevance": "similar oracle price manipulation pattern",
             "date": "2022-10-11", "url": ""},
        ]
        result = match_recon_exploit(
            "oracle-dep", "Oracle.sol", "oracle manipulation risk", exploits,
        )
        assert "Mango" in result

    def test_no_match(self):
        exploits = [
            {"protocol": "Euler", "category": "reentrancy", "relevance": "",
             "date": "", "url": ""},
        ]
        assert match_recon_exploit("overflow", "Math.sol", "overflow", exploits) == ""

    def test_single_token_of_multiword_category_not_confirmed(self):
        """One token out of a multi-word category is too weak to confirm (#1049).

        "oracle" alone (from "oracle manipulation") must not auto-match a
        finding that merely mentions oracles but has nothing to do with the
        historical manipulation exploit.
        """
        exploits = [
            {"protocol": "Mango Markets", "category": "oracle manipulation",
             "relevance": "", "date": "", "url": ""},
        ]
        # Finding mentions "oracle" but not "manipulation" → only 1/2 tokens.
        assert match_recon_exploit(
            "unused-oracle-return", "Feed.sol", "oracle return value unused",
            exploits,
        ) == ""

    def test_single_word_category_still_matches(self):
        """A single-word category is a full-category match on one token (#1049)."""
        exploits = [
            {"protocol": "Euler", "category": "reentrancy", "relevance": "",
             "date": "", "url": ""},
        ]
        result = match_recon_exploit(
            "reentrancy-eth", "Vault.sol", "reentrancy on withdraw", exploits,
        )
        assert "Euler" in result


# ── CrossRefResult with new fields ─────────────────────────────────────────


class TestCrossRefResultNewFields:
    def test_new_slots_default_empty(self):
        r = CrossRefResult()
        assert r.attack_tree_match == ""
        assert r.privilege_matrix_match == ""
        assert r.recon_exploit_match == ""

    def test_should_promote_attack_tree(self):
        r = CrossRefResult()
        r.attack_tree_match = "steal funds"
        assert r.should_promote is True

    def test_should_promote_privilege_matrix(self):
        r = CrossRefResult()
        r.privilege_matrix_match = "affects withdraw"
        assert r.should_promote is True

    def test_should_promote_recon_exploit(self):
        r = CrossRefResult()
        r.recon_exploit_match = "matches Euler hack"
        assert r.should_promote is True

    def test_promotion_reason_includes_all_new(self):
        r = CrossRefResult()
        r.attack_tree_match = "steal via reentrancy"
        r.privilege_matrix_match = "affects withdraw (canSteal)"
        r.recon_exploit_match = "matches Euler reentrancy"
        reason = r.promotion_reason()
        assert "attack tree" in reason
        assert "withdraw" in reason
        assert "Euler" in reason


# ── cross_reference_item with new params ───────────────────────────────────


class TestCrossReferenceItemNewParams:
    def test_attack_tree_passed(self):
        trees = [_tree("t1", [_leaf("Steal funds through reentrancy exploit")])]
        result = cross_reference_item(
            "reentrancy-eth", "Vault.sol", "steal funds via reentrancy",
            risk_clusters=[], top_risk_contracts=[], review_queue=[],
            zero_coverage_files=[], custom_rules=[],
            attack_trees=trees,
        )
        assert result.attack_tree_match != ""

    def test_privilege_matrix_passed(self):
        matrix = [{"actor": "owner", "function": "withdraw", "canSteal": True,
                    "canFreeze": False, "canBrick": False}]
        result = cross_reference_item(
            "missing-auth", "Vault.sol", "withdraw unprotected",
            risk_clusters=[], top_risk_contracts=[], review_queue=[],
            zero_coverage_files=[], custom_rules=[],
            privilege_matrix=matrix,
        )
        assert result.privilege_matrix_match != ""

    def test_recon_exploit_passed(self):
        exploits = [{"protocol": "Euler", "category": "reentrancy",
                      "relevance": "", "date": "", "url": ""}]
        result = cross_reference_item(
            "reentrancy-eth", "Vault.sol", "reentrancy on withdraw",
            risk_clusters=[], top_risk_contracts=[], review_queue=[],
            zero_coverage_files=[], custom_rules=[],
            related_exploits=exploits,
        )
        assert result.recon_exploit_match != ""


# ── run_cross_referencing with recon ───────────────────────────────────────


class TestRunCrossReferencingRecon:
    def test_recon_promotes_suspicious(self, tmp_path):
        triage = _triage_dict(suspicious=[
            _suspicious(
                detector="reentrancy-eth", file="src/Vault.sol",
                reason="reentrancy on withdraw",
            ),
        ])
        tm = {
            "riskClusters": [],
            "reviewQueue": [],
            "hypotheses": [],
            "attackTrees": [
                _tree("t1", [_leaf("Steal funds through reentrancy exploit")]),
            ],
            "privilegeMatrix": [
                {"actor": "owner", "function": "withdraw", "canSteal": True,
                 "canFreeze": False, "canBrick": False},
            ],
        }
        atk = {"topRiskContracts": []}
        fp = {}
        recon = {
            "relatedExploits": [
                {"protocol": "Euler", "category": "reentrancy",
                 "relevance": "", "date": "", "url": ""},
            ],
        }

        result = run_cross_referencing(
            triage, tm, atk, fp,
            recon=recon, output_dir=tmp_path, skip_tools=True,
        )
        # Should be promoted to confirmed
        assert len(result.confirmedLeads) == 1
        reason = result.confirmedLeads[0].reason
        assert "attack tree" in reason or "exploit" in reason or "privileged" in reason

    def test_recon_none_safe(self, tmp_path):
        """recon=None doesn't break anything."""
        triage = _triage_dict(suspicious=[
            _suspicious(detector="det", reason="r"),
        ])
        tm = {"riskClusters": [], "reviewQueue": [], "hypotheses": []}
        result = run_cross_referencing(
            triage, tm, {}, {},
            recon=None, output_dir=tmp_path, skip_tools=True,
        )
        # Should just pass through without error
        assert len(result.suspicious) == 1

    def test_enriches_confirmed_with_new_fields(self, tmp_path):
        triage = _triage_dict(confirmed=[
            _confirmed(
                detector="reentrancy-eth", file="src/Vault.sol",
                reason="matches risk cluster 'reentrancy'",
                cluster="reentrancy",
            ),
        ])
        tm = {
            "riskClusters": [{"name": "reentrancy", "risks": []}],
            "reviewQueue": [],
            "hypotheses": [],
            "attackTrees": [
                _tree("t1", [_leaf("Steal funds through reentrancy exploit")]),
            ],
            "privilegeMatrix": [],
        }
        recon = {
            "relatedExploits": [
                {"protocol": "Euler", "category": "reentrancy",
                 "relevance": "", "date": "", "url": ""},
            ],
        }

        result = run_cross_referencing(
            triage, tm, {}, {},
            recon=recon, output_dir=tmp_path, skip_tools=True,
        )
        assert len(result.confirmedLeads) == 1
        reason = result.confirmedLeads[0].reason
        # Should have enriched with attack tree or exploit info
        assert "attack tree" in reason or "exploit" in reason


# ── confidence scoring tests ─────────────────────────────────────────────


class TestConfidenceScore:
    """Tests for CrossRefResult.confidence_score() — weighted model."""

    def test_empty_result_zero(self):
        xref = CrossRefResult()
        assert xref.confidence_score() == 0.0

    def test_single_strong_signal(self):
        xref = CrossRefResult()
        xref.attack_tree_match = "drain via reentrancy"
        assert xref.confidence_score() == 0.25

    def test_single_weak_signal(self):
        xref = CrossRefResult()
        xref.in_zero_coverage = True
        assert xref.confidence_score() == 0.03

    def test_risk_cluster_weight(self):
        xref = CrossRefResult()
        xref.risk_cluster = "reentrancy"
        assert xref.confidence_score() == 0.10

    def test_two_strong_signals_add(self):
        xref = CrossRefResult()
        xref.attack_tree_match = "leaf"
        xref.hypothesis_match = "hypothesis"
        assert xref.confidence_score() == 0.45

    def test_dismiss_reason_reduces_score(self):
        xref = CrossRefResult()
        xref.risk_cluster = "reentrancy"      # +0.10
        xref.custom_dismiss_reason = "benign"  # -0.15
        assert xref.confidence_score() == 0.0  # clamped to 0

    def test_dismiss_reason_only_gives_zero(self):
        xref = CrossRefResult()
        xref.custom_dismiss_reason = "known safe"
        assert xref.confidence_score() == 0.0

    def test_all_positive_slots_capped_at_one(self):
        xref = CrossRefResult()
        xref.risk_cluster = "rc"
        xref.top_risk_reason = "tr"
        xref.is_critical = True
        xref.in_zero_coverage = True
        xref.custom_rule_reason = "cr"
        xref.hypothesis_match = "hm"
        xref.invariant_match = "im"
        xref.attack_tree_match = "at"
        xref.privilege_matrix_match = "pm"
        xref.recon_exploit_match = "re"
        # sum = 1.23, capped to 1.0
        assert xref.confidence_score() == 1.0

    def test_all_slots_filled_including_dismiss(self):
        xref = CrossRefResult()
        xref.risk_cluster = "rc"
        xref.top_risk_reason = "tr"
        xref.is_critical = True
        xref.in_zero_coverage = True
        xref.custom_rule_reason = "cr"
        xref.custom_dismiss_reason = "cd"  # -0.15
        xref.hypothesis_match = "hm"
        xref.invariant_match = "im"
        xref.attack_tree_match = "at"
        xref.privilege_matrix_match = "pm"
        xref.recon_exploit_match = "re"
        # 1.23 - 0.15 = 1.08, capped to 1.0
        assert xref.confidence_score() == 1.0

    def test_high_value_combination(self):
        """attack_tree + hypothesis + invariant = 0.65 — strong signal."""
        xref = CrossRefResult()
        xref.hypothesis_match = "something"
        xref.attack_tree_match = "leaf"
        xref.recon_exploit_match = "exploit"
        score = xref.confidence_score()
        assert score == 0.60
        assert 0.0 < score < 1.0

    def test_confidence_preserved_in_enrichment(self, tmp_path):
        """A high upstream confidence must survive enrichment (#1042).

        Cross-ref evidence can only *raise* confidence — an enriched confirmed
        lead whose weak cross-ref score is below the upstream confidence must
        keep the upstream value, not be overwritten downward.
        """
        triage = _triage_dict(
            confirmed=[{
                "detector": "reentrancy-eth",
                "file": "src/V.sol",
                "line": 10,
                "matchesRiskCluster": "",
                "reason": "high/medium finding",
                "category": "DASP-1: Reentrancy",
                "correlationGroup": "",
                "confidence": 0.9,
            }],
        )
        tm = {
            "riskClusters": [{"name": "reentrancy", "components": ["src/V.sol"]}],
            "topRiskContracts": [{"contract": "V.sol", "reason": "high value"}],
            "reviewQueue": [],
        }
        result = run_cross_referencing(
            triage, tm, {}, {},
            output_dir=tmp_path, skip_tools=True,
        )
        assert result.confirmedLeads
        c = result.confirmedLeads[0]
        # Upstream 0.9 must be preserved (weak cross-ref score < 0.9).
        assert c.confidence >= 0.9
        # Category should be preserved
        assert c.category == "DASP-1: Reentrancy"

    def test_confidence_on_promoted_suspicious(self, tmp_path):
        """A promoted suspicious item keeps its upstream confidence (#1042)."""
        triage = _triage_dict(
            suspicious=[{
                "detector": "reentrancy-eth",
                "file": "src/V.sol",
                "line": 10,
                "reason": "high/medium finding",
                "category": "DASP-1: Reentrancy",
                "correlationGroup": "src/V.sol:DASP-1: Reentrancy",
                "confidence": 0.9,
            }],
        )
        tm = {
            "riskClusters": [{"name": "reentrancy", "components": ["src/V.sol"]}],
            "reviewQueue": [{"file": "src/V.sol", "function": "withdraw"}],
        }
        result = run_cross_referencing(
            triage, tm, {}, {},
            output_dir=tmp_path, skip_tools=True,
        )
        # The suspicious item is promoted to confirmed and must not have its
        # 0.9 confidence overwritten by the (weaker) cross-ref score.
        assert result.confirmedLeads
        c = result.confirmedLeads[0]
        assert c.confidence >= 0.9
        assert c.correlationGroup == "src/V.sol:DASP-1: Reentrancy"

    def test_unpromoted_suspicious_confidence_not_dropped(self, tmp_path):
        """A suspicious item matching no cross-ref keeps its confidence (#1042).

        Regression: the remaining-suspicious path overwrote confidence with the
        cross-ref score, silently dropping a 0.6 item to 0.0 when nothing matched.
        """
        triage = _triage_dict(
            suspicious=[{
                "detector": "timestamp",
                "file": "src/Unrelated.sol",
                "line": 3,
                "reason": "block.timestamp used",
                "category": "DASP-8: Time manipulation",
                "correlationGroup": "",
                "confidence": 0.6,
            }],
        )
        # No threat-model context → nothing to promote or match against.
        result = run_cross_referencing(
            triage, {}, {}, {},
            output_dir=tmp_path, skip_tools=True,
        )
        assert not result.confirmedLeads
        assert len(result.suspicious) == 1
        assert result.suspicious[0].confidence == 0.6


# ── match_invariant ────────────────────────────────────────────────────────


class TestMatchInvariant:
    def test_no_invariants(self):
        assert match_invariant("x", "f.sol", "reason", {}) == ""

    def test_match_accounting(self):
        inv = {
            "accounting": [
                {"description": "total supply equals sum of balances", "related": ["balance"]},
            ],
        }
        result = match_invariant("x", "f.sol", "balance supply mismatch", inv)
        assert result == "total supply equals sum of balances"

    def test_no_match(self):
        inv = {
            "accounting": [
                {"description": "total supply equals sum of balances", "related": []},
            ],
        }
        assert match_invariant("x", "f.sol", "unrelated topic", inv) == ""


# ── match_hypothesis ───────────────────────────────────────────────────────


class TestMatchHypothesis:
    def test_no_hypotheses(self):
        assert match_hypothesis("x", "f.sol", "reason", []) == ""

    def test_match(self):
        hyps = [{"description": "reentrancy in withdraw", "status": "open"}]
        result = match_hypothesis("reentrancy", "f.sol", "reentrancy in withdraw", hyps)
        assert result != ""

    def test_no_match(self):
        hyps = [{"description": "oracle manipulation", "status": "open"}]
        assert match_hypothesis("x", "f.sol", "unrelated", hyps) == ""

    def test_match_via_risk_cluster_keyword(self):
        # #1282: keywords are derived from the riskCluster label (Hypothesis has
        # no `keywords` field).
        hyps = [{"hypothesis": "some vulnerability", "riskCluster": "reentrancy",
                 "testStrategy": ""}]
        result = match_hypothesis(
            "balance-check", "src/V.sol", "reentrancy guard missing", hyps)
        assert result == "some vulnerability"


# ── run_cross_referencing with invariants ──────────────────────────────────


class TestRunCrossReferencingInvariants:
    def test_invariants_passed_through(self, tmp_path):
        """When invariants kwarg is provided, invariant matching should work."""
        triage = _triage_dict(
            confirmed=[_confirmed(
                detector="balance-check",
                file="src/Vault.sol",
                reason="balance mismatch",
            )],
        )
        inv = {
            "accounting": [
                {"description": "total supply equals sum of balances", "related": []},
            ],
        }
        result = run_cross_referencing(
            triage, {}, {}, {},
            invariants=inv,
            output_dir=tmp_path,
            skip_tools=True,
        )
        # The confirmed lead reason should be enriched with invariant info
        assert len(result.confirmedLeads) == 1
        # Invariant data was provided; enrichment depends on keyword overlap
        # At minimum, the function should not error


# ── find_invariants_threatened_by_triage ───────────────────────────────────


class TestFindInvariantsThreatened:
    def test_non_accounting_category_checked(self):
        """Every invariant category is checked, not just accounting (#1044)."""
        invariants = {
            "authorization": [
                {"id": "AUTH-1", "description": "only owner can pause",
                 "category": "authorization", "related": ["pause"]},
            ],
            "lifecycle": [
                {"id": "LIFE-1", "description": "no re-init after deploy",
                 "category": "lifecycle", "related": ["initialize"]},
            ],
        }
        triage = {
            "confirmedLeads": [
                {"detector": "missing-auth", "file": "src/Pausable.sol",
                 "line": 20, "reason": "pause lacks onlyOwner",
                 "matchesRiskCluster": ""},
                {"detector": "reinit", "file": "src/Proxy.sol", "line": 5,
                 "reason": "initialize can be called twice",
                 "matchesRiskCluster": ""},
            ],
        }
        results = find_invariants_threatened_by_triage(invariants, triage)
        ids = {r["invariantId"] for r in results}
        assert ids == {"AUTH-1", "LIFE-1"}

    def test_related_function_word_boundary(self):
        """Related fn "mint" must not match "mintable"/"Minting.sol" (#1048)."""
        invariants = {
            "accounting": [
                {"id": "ACC-1", "description": "supply only grows on mint",
                 "category": "accounting", "related": ["mint"]},
            ],
        }
        # Reason mentions "mintable" and file is "Minting.sol" — neither is a
        # whole-word "mint" match.
        triage = {
            "confirmedLeads": [
                {"detector": "x", "file": "src/Minting.sol", "line": 1,
                 "reason": "token is mintable by anyone", "matchesRiskCluster": ""},
            ],
        }
        assert find_invariants_threatened_by_triage(invariants, triage) == []

        # A genuine whole-word "mint" reference is still matched.
        triage2 = {
            "confirmedLeads": [
                {"detector": "x", "file": "src/Token.sol", "line": 1,
                 "reason": "mint() has no cap", "matchesRiskCluster": ""},
            ],
        }
        got = find_invariants_threatened_by_triage(invariants, triage2)
        assert len(got) == 1 and got[0]["invariantId"] == "ACC-1"


# ── synthesize_review_priority_queue ────────────────────────────────────────


class TestSynthesizeReviewPriorityQueue:
    def test_contract_dot_function_entrypoint_resolves_to_file(self):
        """entryPoint "Vault.withdraw" must find leads in "src/Vault.sol" (#1043).

        The old stem derivation produced "withdraw" (from Contract.func) and
        "sol" (from a path), so the +2 confirmed-lead boost never fired.
        """
        tm = {"reviewQueue": [
            {"entryPoint": "Vault.withdraw", "priority": 5, "accessControl": ""},
        ]}
        triage = {"confirmedLeads": [
            {"detector": "reentrancy-eth", "file": "src/Vault.sol", "line": 12,
             "reason": "reentrancy", "matchesRiskCluster": ""},
        ]}
        out = synthesize_review_priority_queue(tm, triage, {}, {})
        assert len(out) == 1
        entry = out[0]
        # finalPriority inverts the base scale then adds the +2 lead boost. (#1847)
        assert entry["finalPriority"] == _PRIORITY_CEILING - 5 + 2
        assert entry["basePriority"] == 5
        assert any("confirmed lead" in b for b in entry["boostReasons"])

    def test_path_entrypoint_zero_coverage_boost(self):
        """A path entryPoint gets the zero-coverage boost via its stem (#1043)."""
        tm = {"reviewQueue": [
            {"entryPoint": "src/Vault.sol", "priority": 3, "accessControl": ""},
        ]}
        coverage = {"zeroCoverage": ["contracts/Vault.sol"]}
        out = synthesize_review_priority_queue(tm, triage={}, coverage=coverage, kex={})
        # inverted base (100-3) + 2 zero-coverage boost. (#1847)
        assert out[0]["finalPriority"] == _PRIORITY_CEILING - 3 + 2
        assert any("zero-coverage" in b for b in out[0]["boostReasons"])

    def test_unrelated_entrypoint_not_boosted(self):
        """An entryPoint with no matching file gets no confirmed-lead boost."""
        tm = {"reviewQueue": [
            {"entryPoint": "Other.foo", "priority": 1, "accessControl": ""},
        ]}
        triage = {"confirmedLeads": [
            {"detector": "x", "file": "src/Vault.sol", "line": 1, "reason": "r",
             "matchesRiskCluster": ""},
        ]}
        out = synthesize_review_priority_queue(tm, triage, {}, {})
        # No boost → just the inverted base. (#1847)
        assert out[0]["finalPriority"] == _PRIORITY_CEILING - 1


# ── Soroban / Rust helpers ─────────────────────────────────────────────────

from unittest.mock import patch

from audit_core.phases.p3_automated_triage.cross_referencing import (
    _in_scope_rs_files,
    scan_soroban_unguarded_writes,
)


def _write_rs(base, rel, content):
    """Write a .rs file at *base / rel*."""
    p = Path(base) / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content)


_RS_GUARDED = """\
pub fn deposit(env: Env, user: Address, amount: i128) {
    user.require_auth();
    env.storage().persistent().set(&user, &amount);
}
"""

_RS_UNGUARDED = """\
pub fn set_admin(env: Env, new_admin: Address) {
    env.storage().persistent().set(&ADMIN_KEY, &new_admin);
}
"""

_RS_NO_STORAGE = """\
pub fn get_balance(env: Env, user: Address) -> i128 {
    env.storage().persistent().get(&user).unwrap_or(0)
}
"""


class TestInScopeRsFilesCrossRef:
    def test_basic(self, tmp_path):
        _write_rs(tmp_path, "contracts/token/src/lib.rs", "// ok")
        result = _in_scope_rs_files(tmp_path, {})
        assert "contracts/token/src/lib.rs" in result

    def test_excludes_target(self, tmp_path):
        _write_rs(tmp_path, "target/debug/build/lib.rs", "// build")
        _write_rs(tmp_path, "contracts/src/lib.rs", "// real")
        result = _in_scope_rs_files(tmp_path, {})
        assert len(result) == 1
        assert "contracts/src/lib.rs" in result

    def test_excludes_tests_dir(self, tmp_path):
        _write_rs(tmp_path, "tests/integration.rs", "// test")
        _write_rs(tmp_path, "src/lib.rs", "// real")
        result = _in_scope_rs_files(tmp_path, {})
        assert all("tests/" not in r for r in result)

    def test_out_of_scope(self, tmp_path):
        _write_rs(tmp_path, "contracts/token/src/lib.rs", "// ok")
        _write_rs(tmp_path, "contracts/oracle/src/lib.rs", "// out")
        result = _in_scope_rs_files(tmp_path, {"outOfScope": ["oracle"]})
        assert len(result) == 1
        assert "token" in result[0]

    def test_in_scope(self, tmp_path):
        _write_rs(tmp_path, "contracts/token/src/lib.rs", "// incl")
        _write_rs(tmp_path, "contracts/oracle/src/lib.rs", "// excl")
        result = _in_scope_rs_files(tmp_path, {"inScope": ["token"]})
        assert len(result) == 1
        assert "token" in result[0]

    def test_empty_repo(self, tmp_path):
        result = _in_scope_rs_files(tmp_path, {})
        assert result == []


class TestScanSorobanUnguardedWrites:
    def test_detects_unguarded_write(self, tmp_path):
        repo = tmp_path / "repo"
        _write_rs(repo, "contracts/src/lib.rs", _RS_UNGUARDED)
        data = scan_soroban_unguarded_writes(repo, {})
        assert len(data["unguarded_writes"]) == 1
        assert data["unguarded_writes"][0]["function"] == "set_admin"
        assert data["high_complexity"] == []

    def test_guarded_function_excluded(self, tmp_path):
        repo = tmp_path / "repo"
        _write_rs(repo, "contracts/src/lib.rs", _RS_GUARDED)
        data = scan_soroban_unguarded_writes(repo, {})
        assert data["unguarded_writes"] == []

    def test_no_storage_excluded(self, tmp_path):
        repo = tmp_path / "repo"
        _write_rs(repo, "contracts/src/lib.rs", _RS_NO_STORAGE)
        data = scan_soroban_unguarded_writes(repo, {})
        assert data["unguarded_writes"] == []

    def test_mixed_functions(self, tmp_path):
        repo = tmp_path / "repo"
        src = _RS_GUARDED + "\n" + _RS_UNGUARDED + "\n" + _RS_NO_STORAGE
        _write_rs(repo, "contracts/src/lib.rs", src)
        data = scan_soroban_unguarded_writes(repo, {})
        assert len(data["unguarded_writes"]) == 1
        assert data["unguarded_writes"][0]["function"] == "set_admin"

    def test_strips_test_modules(self, tmp_path):
        repo = tmp_path / "repo"
        src = _RS_GUARDED + "\n#[cfg(test)]\nmod tests {\n" + _RS_UNGUARDED + "\n}\n"
        _write_rs(repo, "contracts/src/lib.rs", src)
        data = scan_soroban_unguarded_writes(repo, {})
        # Unguarded write is inside #[cfg(test)] — should be stripped
        assert data["unguarded_writes"] == []

    def test_empty_repo(self, tmp_path):
        data = scan_soroban_unguarded_writes(tmp_path, {})
        assert data == {"unguarded_writes": [], "high_complexity": []}

    def test_saves_raw_output(self, tmp_path):
        repo = tmp_path / "repo"
        out = tmp_path / "out"
        _write_rs(repo, "contracts/src/lib.rs", _RS_UNGUARDED)
        scan_soroban_unguarded_writes(repo, {}, output_dir=out)
        raw_files = list(out.rglob("*soroban*"))
        assert len(raw_files) >= 1


class TestRunCrossReferencingSoroban:
    """Orchestrator dispatches Soroban enrichment when framework=soroban."""

    def test_skip_tools_no_enrichment(self, tmp_path):
        """With skip_tools=True, no enrichment runs regardless of framework."""
        triage = _triage_dict(suspicious=[
            _suspicious(file="contracts/src/lib.rs", reason="unchecked"),
        ])
        fp = {"framework": "soroban"}
        result = run_cross_referencing(
            triage, {}, {}, fp,
            output_dir=tmp_path, skip_tools=True,
        )
        # Suspicious is not promoted (no enrichment data)
        assert len(result.suspicious) == 1
        assert len(result.confirmedLeads) == 0

    @patch("audit_core.phases.p3_automated_triage.cross_referencing.scan_soroban_unguarded_writes")
    def test_soroban_calls_scan(self, mock_scan, tmp_path):
        """With framework=soroban, orchestrator calls scan_soroban_unguarded_writes."""
        mock_scan.return_value = {
            "unguarded_writes": [{"function": "set_admin", "file": "contracts/src/lib.rs"}],
            "high_complexity": [],
        }
        triage = _triage_dict(suspicious=[
            _suspicious(file="contracts/src/lib.rs", reason="unchecked"),
        ])
        fp = {"framework": "soroban"}
        result = run_cross_referencing(
            triage, {}, {}, fp,
            repo=tmp_path, output_dir=tmp_path, skip_tools=False,
        )
        mock_scan.assert_called_once()
        # Suspicious item in unguarded file → promoted
        assert len(result.confirmedLeads) == 1
        assert "soroban" in result.confirmedLeads[0].reason.lower()

    @patch("audit_core.phases.p3_automated_triage.cross_referencing.scan_soroban_unguarded_writes")
    def test_soroban_no_unguarded_no_promotion(self, mock_scan, tmp_path):
        """No unguarded writes → no promotion from enrichment alone."""
        mock_scan.return_value = {"unguarded_writes": [], "high_complexity": []}
        triage = _triage_dict(suspicious=[
            _suspicious(file="contracts/src/lib.rs", reason="unchecked"),
        ])
        fp = {"framework": "soroban"}
        result = run_cross_referencing(
            triage, {}, {}, fp,
            repo=tmp_path, output_dir=tmp_path, skip_tools=False,
        )
        assert len(result.suspicious) == 1
        assert len(result.confirmedLeads) == 0

    @patch("audit_core.phases.p3_automated_triage.cross_referencing.run_slither_printers")
    def test_solidity_still_calls_slither(self, mock_slither, tmp_path):
        """With framework != soroban, Slither path is still used."""
        mock_slither.return_value = {"unguarded_writes": [], "high_complexity": []}
        triage = _triage_dict(suspicious=[
            _suspicious(file="src/Vault.sol", reason="unchecked"),
        ])
        fp = {"framework": "solidity"}
        run_cross_referencing(
            triage, {}, {}, fp,
            repo=tmp_path, output_dir=tmp_path, skip_tools=False,
        )
        mock_slither.assert_called_once()

    @patch("audit_core.phases.p3_automated_triage.cross_referencing.run_slither_printers")
    def test_no_framework_defaults_to_slither(self, mock_slither, tmp_path):
        """When no framework is set, defaults to Slither."""
        mock_slither.return_value = {"unguarded_writes": [], "high_complexity": []}
        triage = _triage_dict()
        run_cross_referencing(
            triage, {}, {}, {},
            repo=tmp_path, output_dir=tmp_path, skip_tools=False,
        )
        mock_slither.assert_called_once()


# ── Issue #1847 regression tests ────────────────────────────────────────────
#
# Covers: review-priority scale inversion (High), match_critical_function
# over/under-match (Medium), attack-tree leaf coverage ≥2-hit + duplicate-id
# (Medium), lead_bonus cap (Medium), null-defeats-.get crash guards (Medium),
# extra-review stem dedup (Low), dropped human-summary Slither run (Low), and
# whole-word matching in match_risk_cluster / match_privilege_matrix (Low).


class TestPriorityQueueScaleInversion:
    """High · finalPriority must not invert the threat-model priority scale."""

    def test_critical_no_evidence_outranks_medium_no_evidence(self):
        """Critical (priority=1) outranks medium (priority=3) with no evidence.

        Threat-model priority is "lower = higher priority"; before the fix the
        raw base fed a reverse=True sort so the medium entry surfaced on top.
        """
        tm = {"reviewQueue": [
            {"entryPoint": "Medium.foo", "priority": 3, "accessControl": ""},
            {"entryPoint": "Critical.bar", "priority": 1, "accessControl": ""},
        ]}
        out = synthesize_review_priority_queue(tm, {"confirmedLeads": []}, {}, {})
        assert out[0]["entryPoint"] == "Critical.bar"
        assert out[0]["finalPriority"] > out[1]["finalPriority"]
        # basePriority stays the raw threat-model value.
        assert out[0]["basePriority"] == 1
        assert out[1]["basePriority"] == 3

    def test_boost_still_raises_final_priority(self):
        """A confirmed-lead boost raises finalPriority by +2 over the same
        entry with no evidence, and basePriority is untouched."""
        tm = {"reviewQueue": [
            {"entryPoint": "Vault.withdraw", "priority": 2, "accessControl": ""},
        ]}
        triage = {"confirmedLeads": [
            {"detector": "reentrancy-eth", "file": "src/Vault.sol", "line": 1,
             "reason": "r", "matchesRiskCluster": ""},
        ]}
        boosted = synthesize_review_priority_queue(tm, triage, {}, {})[0]
        plain = synthesize_review_priority_queue(tm, {"confirmedLeads": []}, {}, {})[0]
        assert boosted["finalPriority"] == plain["finalPriority"] + 2
        assert boosted["basePriority"] == 2
        assert any("confirmed lead" in b for b in boosted["boostReasons"])

    def test_lead_bonus_capped_at_three(self):
        """+1 per additional confirmed lead, capped at +3 (docstring) — not +1."""
        leads = [
            {"detector": f"d{i}", "file": "src/Vault.sol", "line": i,
             "reason": "r", "matchesRiskCluster": ""}
            for i in range(5)  # 5 leads → +2 base + min(4, 3) = +3 additional
        ]
        tm = {"reviewQueue": [
            {"entryPoint": "Vault.withdraw", "priority": 2, "accessControl": ""},
        ]}
        out = synthesize_review_priority_queue(tm, {"confirmedLeads": leads}, {}, {})[0]
        plain = synthesize_review_priority_queue(tm, {"confirmedLeads": []}, {}, {})[0]
        # +2 (has lead) + 3 (capped additional) = +5 total
        assert out["finalPriority"] == plain["finalPriority"] + 5
        assert any("+3 additional" in b for b in out["boostReasons"])

    def test_mock_lead_does_not_inflate_production_boost(self):
        """A lead under a mock/ dir must not boost a production entry point that
        merely shares its basename stem (mock/Token.sol vs core/Token.sol)."""
        tm = {"reviewQueue": [
            {"entryPoint": "core/Token.sol", "priority": 2, "accessControl": ""},
        ]}
        triage = {"confirmedLeads": [
            {"detector": "x", "file": "src/mock/Token.sol", "line": 1,
             "reason": "r", "matchesRiskCluster": ""},
        ]}
        out = synthesize_review_priority_queue(tm, triage, {}, {})[0]
        # No production lead → no confirmed-lead boost.
        assert out["boostReasons"] == []
        assert out["finalPriority"] == _PRIORITY_CEILING - 2


class TestMatchCriticalFunctionStemEquality:
    """Medium · match_critical_function must use case-insensitive stem equality."""

    def test_no_substring_overmatch(self):
        """entryPoint "Token.sol" must not match "src/MyToken.sol" (#1048)."""
        rq = [{"entryPoint": "Token.sol"}]
        assert match_critical_function("src/MyToken.sol", rq) is False
        assert match_critical_function("src/Token.sol", rq) is True

    def test_lowercase_entrypoint_matches(self):
        """A lowercase entryPoint still matches its file (#1043)."""
        rq = [{"entryPoint": "vault"}]
        assert match_critical_function("src/Vault.sol", rq) is True

    def test_contract_dot_function_matches_file(self):
        """A Contract.func entryPoint resolves to the contract file stem."""
        rq = [{"entryPoint": "Vault.withdraw"}]
        assert match_critical_function("src/Vault.sol", rq) is True
        assert match_critical_function("src/Other.sol", rq) is False


class TestLeafCoverageMath:
    """Medium · coverage requires ≥2 hits and disambiguates duplicate ids."""

    def test_single_word_hit_not_covered(self):
        """One shared significant word is too weak to mark a leaf covered."""
        tm = {"attackTrees": [
            {"id": "t", "protocolType": "vault", "root": {
                "goal": "root", "type": "OR", "children": [
                    {"goal": "Manipulate oracle price feed", "type": "LEAF",
                     "children": []},
                ]}},
        ]}
        # Confirmed text shares only "price" with the leaf.
        triage = {"confirmedLeads": [
            {"reason": "price rounding error", "detector": "rounding",
             "file": "src/Math.sol", "matchesRiskCluster": ""},
        ]}
        cov = score_attack_tree_leaf_coverage(tm, triage)
        assert cov["t"]["covered"] == 0
        assert "Manipulate oracle price feed" in cov["t"]["uncoveredLeaves"]

    def test_two_word_hit_still_covered(self):
        """Two shared significant words → covered (parity with match_attack_tree)."""
        tm = {"attackTrees": [
            {"id": "t", "protocolType": "vault", "root": {
                "goal": "root", "type": "OR", "children": [
                    {"goal": "Manipulate oracle price feed", "type": "LEAF",
                     "children": []},
                ]}},
        ]}
        triage = {"confirmedLeads": [
            {"reason": "oracle price manipulation", "detector": "oracle",
             "file": "src/Feed.sol", "matchesRiskCluster": ""},
        ]}
        cov = score_attack_tree_leaf_coverage(tm, triage)
        assert cov["t"]["covered"] == 1

    def test_duplicate_tree_ids_disambiguated(self):
        """Two trees sharing an id must both survive, not overwrite each other."""
        tm = {"attackTrees": [
            {"id": "dup", "root": {"goal": "r", "type": "OR", "children": [
                {"goal": "alpha alpha", "type": "LEAF", "children": []}]}},
            {"id": "dup", "root": {"goal": "r", "type": "OR", "children": [
                {"goal": "beta beta", "type": "LEAF", "children": []},
                {"goal": "gamma gamma", "type": "LEAF", "children": []}]}},
        ]}
        cov = score_attack_tree_leaf_coverage(tm, {"confirmedLeads": []})
        assert len(cov) == 2
        total = sum(v["totalLeaves"] for v in cov.values())
        assert total == 3


class TestNullShapeCrashGuards:
    """Medium · JSON null values must not crash the cross-reference."""

    def test_null_test_coverage_does_not_crash(self, tmp_path):
        triage = _triage_dict(suspicious=[_suspicious(file="src/A.sol")])
        result = run_cross_referencing(
            triage, {}, {"testCoverage": None}, {"testCoverage": None},
            output_dir=tmp_path, skip_tools=True,
        )
        assert isinstance(result, Triage)
        assert len(result.suspicious) == 1

    def test_match_invariant_null_related_no_crash(self):
        inv = {"accounting": [
            {"description": "total supply equals sum of balances", "related": None},
        ]}
        # Related is null → description-token path still matches, no crash.
        result = match_invariant("x", "f.sol", "total supply mismatch balances", inv)
        assert result == "total supply equals sum of balances"

    def test_match_invariant_null_category_no_crash(self):
        assert match_invariant("x", "f.sol", "r", {"accounting": None}) == ""

    def test_find_invariants_null_lead_fields_no_crash(self):
        invariants = {"accounting": [
            {"id": "ACC-1", "description": "d", "category": "accounting",
             "related": ["mint"]},
        ]}
        triage = {"confirmedLeads": [
            {"detector": "x", "file": None, "line": 1, "reason": None,
             "matchesRiskCluster": None},
        ]}
        assert find_invariants_threatened_by_triage(invariants, triage) == []

    def test_build_synopsis_null_dismissed_no_crash(self):
        triage = {"confirmedLeads": [], "suspicious": [],
                  "dismissed": None, "dismissedItems": None}
        syn = build_audit_synopsis({}, {}, triage, {}, {})
        assert syn["dismissedCount"] == 0


class TestExtraReviewStemDedup:
    """Low · dedup extra-review targets by basename stem, not exact string."""

    def test_dedup_by_stem(self, tmp_path):
        """A top-risk contract already tracked by full path is not re-added."""
        triage = _triage_dict(confirmed=[_confirmed(file="src/Vault.sol")])
        as_data = {"topRiskContracts": [{"contract": "Vault.sol", "reason": "x"}]}
        result = run_cross_referencing(triage, {}, as_data, {}, output_dir=tmp_path)
        extra_files = [e.file for e in result.extraReviewTargets]
        assert "Vault.sol" not in extra_files

    def test_untracked_still_added(self, tmp_path):
        triage = _triage_dict()
        as_data = {"topRiskContracts": [{"contract": "Vault.sol", "reason": "x"}]}
        result = run_cross_referencing(triage, {}, as_data, {}, output_dir=tmp_path)
        assert _basename_stem("Vault.sol") in {
            _basename_stem(e.file) for e in result.extraReviewTargets
        }


class TestSlitherPrintersSingleInvocation:
    """Low · the never-consumed human-summary Slither run is gone."""

    @patch("audit_core.slither_multiroot.slither_compile_flags", return_value=[])
    @patch("audit_core.runner.save_raw")
    @patch("audit_core.runner.run")
    @patch("audit_core.slither_multiroot.which", return_value=True)
    @patch("audit_core.runner.which")
    def test_only_vars_and_auth_invoked(
        self, mock_which, mock_sweep_which, mock_run, mock_save, mock_flags,
        tmp_path,
    ):
        import types
        mock_which.return_value = "/usr/bin/slither"
        mock_run.return_value = types.SimpleNamespace(
            stdout="{}", stderr="", returncode=0)
        data = run_slither_printers(tmp_path)
        # One invocation, because a repo with one project root is one root.
        # The point of this test is still that human-summary is NOT run. (#3774)
        assert mock_run.call_count == 1
        called_cmd = mock_run.call_args_list[0].args[0]
        assert "vars-and-auth" in called_cmd
        assert "human-summary" not in called_cmd
        assert data["unguarded_writes"] == []
        assert data["high_complexity"] == []


class TestWholeWordMatching:
    """Low · match_risk_cluster / match_privilege_matrix match whole words."""

    def test_risk_cluster_whole_word(self):
        clusters = [{"name": "Supply", "description": "mint controls supply",
                     "risks": [], "relatedBoundaries": []}]
        # "minting" is not a whole-word "mint" (and "supply" isn't present).
        assert match_risk_cluster(
            "x", "src/Minting.sol", "minting schedule", clusters) == ""
        # A whole-word "mint" still matches.
        assert match_risk_cluster(
            "x", "src/Token.sol", "mint has no cap", clusters) == "Supply"

    def test_privilege_matrix_whole_word(self):
        matrix = [{"actor": "owner", "function": "mint", "canSteal": True,
                   "canFreeze": False, "canBrick": False}]
        assert match_privilege_matrix(
            "x", "src/T.sol", "minting is unrestricted", matrix) == ""
        result = match_privilege_matrix(
            "x", "src/T.sol", "mint lacks access control", matrix)
        assert "mint" in result


# ── review-defect regressions (#2607, #2608, #2705, #2755, #2756, #2758, #2763) ──


class TestZeroCoverageDictEntries:
    """Medium · `is_zero_coverage` raised TypeError on a dict-shaped entry.

    `zeroCoverage` entries may be plain paths or `{"file": ...}` dicts. The raw
    `in` membership test raised TypeError on the dict shape and aborted the whole
    3.2.2 pass, while the sibling `triage_workflow._is_zero_coverage` — hardened
    for exactly this in #1846 — survived the identical input. (#2607)
    """

    def test_dict_shaped_entry_does_not_raise(self):
        assert is_zero_coverage("src/Vault.sol", [{"file": "src/Vault.sol"}]) is True

    def test_dict_shaped_entry_no_match(self):
        assert is_zero_coverage("src/Other.sol", [{"file": "src/Vault.sol"}]) is False

    def test_unusable_entries_are_skipped_not_fatal(self):
        # None / int / a dict with no "file" key must be skipped, not raise.
        assert is_zero_coverage(
            "src/Vault.sol", [None, 7, {}, {"path": "x"}, "src/Vault.sol"],
        ) is True

    def test_mixed_shapes_in_full_pass(self):
        """The whole 3.2.2 pass survives a dict-shaped zeroCoverage list."""
        triage = _triage_dict(suspicious=[_suspicious(file="src/Vault.sol")])
        result = run_cross_referencing(
            triage,
            {"riskClusters": []},
            {"testCoverage": {"zeroCoverage": [{"file": "src/Vault.sol"}, "src/B.sol"]}},
            {},
            skip_tools=True,
        )
        assert isinstance(result, Triage)

    def test_synthesize_queue_survives_dict_zero_coverage(self):
        """`zero_cov_stems` took `_basename_stem` of the raw entry. (#2607)"""
        queue = synthesize_review_priority_queue(
            threat_model={
                "riskClusters": [],
                "reviewQueue": [{"entryPoint": "Vault.withdraw", "priority": 1}],
            },
            triage=_triage_dict(confirmed=[_confirmed(file="src/Vault.sol")]),
            coverage={"zeroCoverage": [{"file": "src/Vault.sol"}]},
            kex={"matches": []},
        )
        assert [e["entryPoint"] for e in queue] == ["Vault.withdraw"]


class TestMatchInvariantWholeWord:
    """Medium · `match_invariant` matched `related[]` by raw substring.

    A short `related` entry substring-matched every finding and auto-promoted it;
    the sibling reading the same field uses whole-word matching for exactly this
    reason. (#1048, #2608)
    """

    def test_related_substring_no_longer_matches(self):
        invariants = {"accounting": [
            {"description": "total supply is conserved", "related": ["mint"]},
        ]}
        # "minting" is not a whole-word "mint".
        assert match_invariant(
            "det", "src/Token.sol", "minting schedule is linear", invariants) == ""

    def test_related_whole_word_still_matches(self):
        invariants = {"accounting": [
            {"description": "total supply is conserved", "related": ["mint"]},
        ]}
        assert match_invariant(
            "det", "src/Token.sol", "mint has no cap", invariants,
        ) == "total supply is conserved"

    def test_single_character_related_does_not_match_everything(self):
        invariants = {"authorization": [
            {"description": "only owner may pause", "related": ["a"]},
        ]}
        assert match_invariant(
            "reentrancy-eth", "src/Vault.sol", "state written after call", invariants,
        ) == ""


class TestMatchReconExploitThreshold:
    """Low · the 2-of-N floor contradicted the comment above it.

    The comment says every token of a multi-word category must hit; the code
    accepted any 2, so a 3-token category auto-confirmed on 2 hits. (#2763)
    """

    def test_three_token_category_needs_all_three(self):
        exploits = [{"category": "oracle price manipulation", "protocol": "P"}]
        # Two of three tokens present — must NOT match.
        assert match_recon_exploit(
            "det", "src/Feed.sol", "oracle price feed is stale", exploits) == ""

    def test_three_token_category_matches_on_all_three(self):
        exploits = [{"category": "oracle price manipulation", "protocol": "P"}]
        result = match_recon_exploit(
            "det", "src/Feed.sol", "oracle price manipulation via flashloan",
            exploits)
        assert "P" in result

    def test_single_word_category_still_matches(self):
        exploits = [{"category": "reentrancy", "protocol": "P"}]
        assert "P" in match_recon_exploit(
            "det", "src/V.sol", "reentrancy in withdraw", exploits)


class TestItemFieldsSurviveRebuild:
    """Low · the field-by-field rebuilds dropped `tool` and `llmReasoning`.

    Both fields are written by 3.2.1 and read by 3.2.3's
    independent-corroboration check; rebuilding ConfirmedLead / SuspiciousItem /
    DismissedItem field by field silently wiped them. (#1051, #2755)
    """

    def test_confirmed_lead_keeps_tool_and_reasoning(self):
        lead = _confirmed(file="src/V.sol")
        lead["tool"] = "slither"
        lead["llmReasoning"] = "reads storage after the external call"
        result = run_cross_referencing(
            _triage_dict(confirmed=[lead]),
            {"riskClusters": []}, {}, {}, skip_tools=True,
        )
        assert result.confirmedLeads[0].tool == "slither"
        assert result.confirmedLeads[0].llmReasoning.startswith("reads storage")

    def test_unpromoted_suspicious_keeps_tool_and_reasoning(self):
        item = _suspicious(file="src/V.sol")
        item["tool"] = "aderyn"
        item["llmReasoning"] = "probably a false positive"
        result = run_cross_referencing(
            _triage_dict(suspicious=[item]),
            {"riskClusters": []}, {}, {}, skip_tools=True,
        )
        assert result.suspicious, "item should not have been promoted"
        assert result.suspicious[0].tool == "aderyn"
        assert result.suspicious[0].llmReasoning == "probably a false positive"

    def test_promoted_suspicious_keeps_tool_and_reasoning(self):
        item = _suspicious(detector="arbitrary-send", file="src/Vault.sol",
                           reason="unrestricted transfer")
        item["tool"] = "slither"
        item["llmReasoning"] = "no access check on the sink"
        result = run_cross_referencing(
            _triage_dict(suspicious=[item]),
            {"riskClusters": [{"name": "Fund Drain",
                               "description": "unrestricted transfer of funds",
                               "risks": ["unrestricted"], "relatedBoundaries": []}]},
            {}, {}, skip_tools=True,
        )
        assert result.confirmedLeads, "item should have been promoted"
        assert result.confirmedLeads[0].tool == "slither"
        assert result.confirmedLeads[0].llmReasoning == "no access check on the sink"

    def test_carried_dismissed_keeps_reasoning(self):
        item = _dismissed()
        item["llmReasoning"] = "guarded by nonReentrant"
        result = run_cross_referencing(
            _triage_dict(dismissed=[item]),
            {"riskClusters": []}, {}, {}, skip_tools=True,
        )
        assert result.dismissed[0].llmReasoning == "guarded by nonReentrant"

    def test_custom_rule_dismissal_keeps_reasoning(self):
        item = _suspicious(detector="noisy-det", file="src/V.sol")
        item["llmReasoning"] = "matches the vendored library pattern"
        result = run_cross_referencing(
            _triage_dict(suspicious=[item]),
            {"riskClusters": []}, {}, {},
            custom_rules=[{"pattern": "noisy-det", "action": "dismiss",
                           "reason": "known noise"}],
            skip_tools=True,
        )
        assert result.dismissed
        assert result.dismissed[0].llmReasoning == "matches the vendored library pattern"


class TestExtraReviewTargetShapes:
    """Low · the `e if isinstance(e, str) else ""` default was unreachable.

    Python evaluates `e.get` before the default expression matters, so a bare
    string entry raised AttributeError instead of taking the isinstance branch.
    (#2756)
    """

    def test_bare_string_entry_does_not_raise(self):
        result = run_cross_referencing(
            _triage_dict(extra=["src/Legacy.sol"]),
            {"riskClusters": []}, {}, {}, skip_tools=True,
        )
        assert [t.file for t in result.extraReviewTargets] == ["src/Legacy.sol"]

    def test_dict_entry_still_round_trips(self):
        result = run_cross_referencing(
            _triage_dict(extra=[{"file": "src/V.sol", "function": "withdraw",
                                 "reason": "holds value"}]),
            {"riskClusters": []}, {}, {}, skip_tools=True,
        )
        target = result.extraReviewTargets[0]
        assert (target.file, target.function, target.reason) == (
            "src/V.sol", "withdraw", "holds value")

    def test_unknown_key_is_dropped_not_fatal(self):
        """`ExtraReviewTarget(**e)` raised TypeError on an unknown key. (#2756)"""
        result = run_cross_referencing(
            _triage_dict(extra=[{"file": "src/V.sol", "priority": "high"}]),
            {"riskClusters": []}, {}, {}, skip_tools=True,
        )
        assert result.extraReviewTargets[0].file == "src/V.sol"

    def test_string_entry_still_dedups_a_top_risk_target(self):
        """A string entry must reach `tracked_files`, or the same source unit is
        re-added as a duplicate top-risk target."""
        result = run_cross_referencing(
            _triage_dict(extra=["src/Vault.sol"]),
            {"riskClusters": []},
            {"topRiskContracts": [{"contract": "Vault", "reason": "holds funds"}]},
            {}, skip_tools=True,
        )
        assert [t.file for t in result.extraReviewTargets] == ["src/Vault.sol"]


class TestNullRiskCluster:
    """Low · a JSON-null `riskCluster` crashed the unvalidated-hypothesis pass.

    The #1847 coercion covered `confirmedLeads` / `dismissed` but stopped one
    line short of `riskCluster` itself. (#2758)
    """

    def test_find_unvalidated_hypotheses_survives_null_cluster(self):
        from audit_core.phases.p3_automated_triage.cross_referencing import (
            find_unvalidated_hypotheses,
        )
        out = find_unvalidated_hypotheses(
            {"hypotheses": [{"hypothesis": "h", "riskCluster": None,
                             "testStrategy": "fuzz"}]},
            {"confirmedLeads": [], "dismissed": []},
        )
        assert isinstance(out, list)

    def test_build_audit_synopsis_survives_null_matches_risk_cluster(self):
        synopsis = build_audit_synopsis(
            {"riskClusters": [{"name": "Fund Drain"}]},
            {},
            {"confirmedLeads": [{"detector": "d", "file": "src/V.sol",
                                 "matchesRiskCluster": None, "reason": "r"}],
             "suspicious": [], "dismissed": []},
            {},
            {},
        )
        assert isinstance(synopsis, dict)


class TestCrossRefCustody:
    """Medium · `cross_ref_custody_with_triage` was executed by no test.

    All 16 body statements were missed by the full suite, so its null- and
    dict-shape handling was entirely unverified. (#2705)
    """

    def test_string_custody_entries_intersect_confirmed_leads(self):
        from audit_core.phases.p3_automated_triage.cross_referencing import (
            cross_ref_custody_with_triage,
        )
        out = cross_ref_custody_with_triage(
            {"valueCustody": {"direct": ["src/Vault.sol"]}},
            {"confirmedLeads": [
                {"detector": "reentrancy-eth", "file": "src/Vault.sol",
                 "line": 42, "reason": "state after call"},
                {"detector": "other", "file": "src/Router.sol", "line": 7,
                 "reason": "unrelated"},
            ]},
        )
        assert len(out) == 1
        assert out[0]["file"] == "src/Vault.sol"
        assert out[0]["custodyType"] == "direct"
        assert [f["detector"] for f in out[0]["findings"]] == ["reentrancy-eth"]
        assert out[0]["findings"][0]["line"] == 42

    def test_dict_shaped_custody_entries(self):
        from audit_core.phases.p3_automated_triage.cross_referencing import (
            cross_ref_custody_with_triage,
        )
        out = cross_ref_custody_with_triage(
            {"valueCustody": {"direct": [{"file": "src/Vault.sol"}]}},
            {"confirmedLeads": [{"detector": "d", "file": "src/Vault.sol",
                                 "line": 1, "reason": "r"}]},
        )
        assert [e["file"] for e in out] == ["src/Vault.sol"]

    def test_null_and_absent_value_custody_return_empty(self):
        from audit_core.phases.p3_automated_triage.cross_referencing import (
            cross_ref_custody_with_triage,
        )
        leads = {"confirmedLeads": [{"detector": "d", "file": "src/Vault.sol",
                                     "line": 1, "reason": "r"}]}
        assert cross_ref_custody_with_triage({"valueCustody": None}, leads) == []
        assert cross_ref_custody_with_triage({}, leads) == []
        assert cross_ref_custody_with_triage(
            {"valueCustody": {"direct": None}}, leads) == []
        assert cross_ref_custody_with_triage(
            {"valueCustody": {"direct": ["src/Vault.sol"]}},
            {"confirmedLeads": None}) == []

    def test_custody_file_without_findings_is_omitted(self):
        from audit_core.phases.p3_automated_triage.cross_referencing import (
            cross_ref_custody_with_triage,
        )
        assert cross_ref_custody_with_triage(
            {"valueCustody": {"direct": ["src/Empty.sol"]}},
            {"confirmedLeads": [{"detector": "d", "file": "src/Vault.sol",
                                 "line": 1, "reason": "r"}]},
        ) == []

    def test_custody_path_missing_repo_prefix_still_matches(self):
        from audit_core.phases.p3_automated_triage.cross_referencing import (
            cross_ref_custody_with_triage,
        )
        out = cross_ref_custody_with_triage(
            {"valueCustody": {"direct": ["Vault.sol"]}},
            {"confirmedLeads": [{"detector": "d", "file": "contracts/src/Vault.sol",
                                 "line": 3, "reason": "r"}]},
        )
        assert len(out) == 1 and out[0]["findings"][0]["line"] == 3


# ── run_slither_printers: vars-and-auth parsing ────────────────────────────


class _FakeRes:
    def __init__(self, stdout):
        self.stdout = stdout
        self.stderr = ""
        self.returncode = 0


def _printer_writing(payload):
    """A ``run`` stand-in that writes the printer report to its ``--json`` target.

    slither's report goes to a file now, not stdout: ``--json -`` made it fold
    its own diagnostics into the JSON payload, so a crash before that payload
    existed left both streams empty. (#3311)
    """
    def _run(cmd, cwd=None, timeout=600, **kwargs):
        if "--json" in cmd:
            Path(cmd[cmd.index("--json") + 1]).write_text(payload)
        # The printer runs once per Solidity project root now, and the sweep
        # reads slither's own `analyzed (N contracts)` line to tell a root that
        # compiled from one that did not. A stand-in that omits it is a root
        # that compiled nothing, and the sweep correctly discards its output.
        # (#3774)
        return _FakeRes(". analyzed (1 contracts)")
    return _run


def _printer_payload(elements):
    return json.dumps({"results": {"printers": [{"elements": elements}]}})


def _pretty_table(contract, rows):
    """Element in the shape current Slither emits for ``vars-and-auth``."""
    return {
        "type": "pretty_table",
        "name": {
            "name": contract,
            "content": {
                "fields_names": [
                    "Function",
                    "State variables written",
                    "Conditions on msg.sender",
                ],
                "rows": rows,
            },
        },
    }


class TestRunSlitherPrinters:
    """Regression cover for the ``vars-and-auth`` format (#crash: dict.name)."""

    def _run(self, monkeypatch, payload, tmp_path):
        import audit_core.runner as _runner
        import audit_core.slither_multiroot as _sweep
        monkeypatch.setattr(_runner, "which", lambda _n: "/usr/bin/slither")
        monkeypatch.setattr(_runner, "run", _printer_writing(payload))
        monkeypatch.setattr(_runner, "save_raw", lambda *a, **k: None)
        # `which` / `slither_compile_flags` were bound into the sweep module at
        # import, so patching them on `runner` alone leaves the sweep unpatched.
        monkeypatch.setattr(_sweep, "which", lambda _n: True)
        monkeypatch.setattr(_sweep, "slither_compile_flags", lambda _r: [])
        return run_slither_printers(tmp_path, output_dir=tmp_path)

    def test_pretty_table_dict_name_does_not_crash(self, monkeypatch, tmp_path):
        """A dict ``name`` used to raise AttributeError: 'dict' has no 'lower'."""
        payload = _printer_payload([
            _pretty_table("Caliber", [["setX", "['x']", "[]"]]),
        ])
        out = self._run(monkeypatch, payload, tmp_path)
        assert out["unguarded_writes"] == [{
            "function": "Caliber.setX",
            "file": "",
            "stateVariablesWritten": "['x']",
        }]

    def test_row_with_msg_sender_condition_is_guarded(self, monkeypatch, tmp_path):
        payload = _printer_payload([
            _pretty_table("Caliber", [["setX", "['x']", "['msg.sender == owner']"]]),
        ])
        assert self._run(monkeypatch, payload, tmp_path)["unguarded_writes"] == []

    def test_row_writing_nothing_is_ignored(self, monkeypatch, tmp_path):
        payload = _printer_payload([
            _pretty_table("Caliber", [["getX", "[]", "[]"]]),
        ])
        assert self._run(monkeypatch, payload, tmp_path)["unguarded_writes"] == []

    def test_synthetic_slither_constructor_is_filtered(self, monkeypatch, tmp_path):
        """Constant/immutable init is a declaration, not an unguarded write."""
        payload = _printer_payload([
            _pretty_table("Caliber",
                          [["slitherConstructorConstantVariables", "['C']", "[]"]]),
        ])
        assert self._run(monkeypatch, payload, tmp_path)["unguarded_writes"] == []

    def test_legacy_string_name_still_parsed(self, monkeypatch, tmp_path):
        """Older Slither emitted a plain string name; keep supporting it."""
        payload = _printer_payload([
            {"name": "Vault.setX (no auth)",
             "source_mapping": {"filename_relative": "src/Vault.sol"}},
        ])
        assert self._run(monkeypatch, payload, tmp_path)["unguarded_writes"] == [
            {"function": "Vault.setX (no auth)", "file": "src/Vault.sol"},
        ]

    def test_unknown_table_shape_is_skipped(self, monkeypatch, tmp_path):
        payload = _printer_payload([
            {"type": "pretty_table",
             "name": {"name": "X", "content": {"fields_names": ["A"], "rows": [["a"]]}}},
        ])
        assert self._run(monkeypatch, payload, tmp_path)["unguarded_writes"] == []
