"""Tests for Phase 3.2.2 — Cross-Referencing."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from audit_core.models import (
    Triage,
)
from audit_core.phases.p3_automated_triage.cross_referencing import (
    CrossRefResult,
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
        assert entry["finalPriority"] == 7  # base 5 + 2 confirmed-lead boost
        assert any("confirmed lead" in b for b in entry["boostReasons"])

    def test_path_entrypoint_zero_coverage_boost(self):
        """A path entryPoint gets the zero-coverage boost via its stem (#1043)."""
        tm = {"reviewQueue": [
            {"entryPoint": "src/Vault.sol", "priority": 3, "accessControl": ""},
        ]}
        coverage = {"zeroCoverage": ["contracts/Vault.sol"]}
        out = synthesize_review_priority_queue(tm, triage={}, coverage=coverage, kex={})
        assert out[0]["finalPriority"] == 5  # base 3 + 2 zero-coverage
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
        assert out[0]["finalPriority"] == 1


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
