"""Tests for Phase 7B — Semi-Automated Calibration."""

from __future__ import annotations

import json
from pathlib import Path

from audit_core.models import (
    ChainDetection,
    ConditionAnnotation,
    DesignVsImpl,
    SeverityCalibration,
    SeverityCalibrationFinding,
)
from audit_core.phases.p7_severity_triage.semi_automated_calibration import (
    _clamp_severity,
    _collect_sources,
    _extract_code_tokens,
    _finding_funds_at_risk_usd,
    _scope_tvl_usd,
    annotate_conditions,
    annotate_immunefi_payout,
    check_calibration_mistakes,
    compute_immunefi_payout_band,
    detect_chains,
    flag_design_vs_impl,
    generate_severity_calibration_llm,
    run_semi_automated_calibration,
    suggest_severity,
)

# ── Sample data ──────────────────────────────────────────────────────────

SAMPLE_PREP_FINDINGS = [
    {
        "findingId": "H-01",
        "title": "Attacker can drain vault via share inflation",
        "impactCategory": "User fund theft (permissionless)",
        "typicalSeverity": "Critical",
        "accessLevel": "permissionless",
        "scope": "protocol-wide",
        "triagePreFill": {
            "permissionless": True, "realistic": True, "protocolWide": True,
            "permanent": False, "directTheft": True, "violatesAssumptions": False,
            "chainable": True,
        },
        "confidenceScore": {
            "hasPoc": True, "rootCauseVerified": True,
            "impactQuantified": True, "autoConfidence": "high",
        },
        "platformRubric": {
            "platform": "code4rena",
            "suggestedSeverity": "Critical",
            "rubricNotes": "Code4rena: ...",
        },
    },
    {
        "findingId": "H-02",
        "title": "Admin can freeze all user funds permanently",
        "impactCategory": "Permanent fund freeze",
        "typicalSeverity": "High",
        "accessLevel": "privileged",
        "scope": "protocol-wide",
        "triagePreFill": {
            "permissionless": False, "realistic": False, "protocolWide": True,
            "permanent": True, "directTheft": False, "violatesAssumptions": False,
            "chainable": False,
        },
        "confidenceScore": {
            "hasPoc": False, "rootCauseVerified": True,
            "impactQuantified": False, "autoConfidence": "low",
        },
        "platformRubric": {
            "platform": "code4rena",
            "suggestedSeverity": "Medium",
            "rubricNotes": "Code4rena: ...",
        },
    },
    {
        "findingId": "M-01",
        "title": "Oracle price can be stale for 24h",
        "impactCategory": "Oracle abuse",
        "typicalSeverity": "Medium",
        "accessLevel": "permissionless",
        "scope": "multi-user",
        "triagePreFill": {
            "permissionless": True, "realistic": True, "protocolWide": False,
            "permanent": False, "directTheft": False, "violatesAssumptions": False,
            "chainable": False,
        },
        "confidenceScore": {
            "hasPoc": True, "rootCauseVerified": False,
            "impactQuantified": False, "autoConfidence": "low",
        },
        "platformRubric": {
            "platform": "code4rena",
            "suggestedSeverity": "Medium",
            "rubricNotes": "Code4rena: ...",
        },
    },
    {
        "findingId": "L-01",
        "title": "Missing zero-address check in constructor",
        "impactCategory": "Misconfiguration risk",
        "typicalSeverity": "Low",
        "accessLevel": "privileged",
        "scope": "multi-user",
        "triagePreFill": {
            "permissionless": False, "realistic": False, "protocolWide": False,
            "permanent": False, "directTheft": False, "violatesAssumptions": False,
            "chainable": False,
        },
        "confidenceScore": {
            "hasPoc": False, "rootCauseVerified": False,
            "impactQuantified": False, "autoConfidence": "low",
        },
        "platformRubric": {
            "platform": "code4rena",
            "suggestedSeverity": "Low",
            "rubricNotes": "Code4rena: ...",
        },
    },
]

SAMPLE_VALIDATED_FINDINGS = {
    "findings": [
        {
            "id": "H-01",
            "title": "Attacker can drain vault via share inflation",
            "classification": "theft",
            "impact": "Attacker profits up to 100% of TVL ($5M)",
            "poc": "function test_exploit() { ... }",
            "rootCause": "totalAssets uses balanceOf instead of internal tracking",
            "affectedCode": "src/Vault.sol:deposit()",
        },
        {
            "id": "H-02",
            "title": "Admin can freeze all user funds permanently",
            "classification": "permanent-freeze",
            "impact": "All user funds permanently locked",
            "poc": "",
            "rootCause": "setPaused has no timelock and no unpause path",
            "affectedCode": "src/Vault.sol:setPaused()",
        },
        {
            "id": "M-01",
            "title": "Oracle price can be stale for 24h",
            "classification": "oracle-abuse",
            "impact": "Price deviates, users liquidated unfairly",
            "poc": "function test_stale_oracle() { ... }",
            "rootCause": "",
            "affectedCode": "src/PriceOracle.sol:getPrice()",
        },
        {
            "id": "L-01",
            "title": "Missing zero-address check in constructor",
            "classification": "misconfiguration",
            "impact": "Constructor can be bricked if zero address passed",
            "poc": "",
            "rootCause": "",
            "affectedCode": "",
        },
    ],
}

SAMPLE_THREAT_MODEL = {
    "trustBoundaries": [{"name": "admin"}],
    "assumptions": ["Admin is trusted to not act maliciously"],
}

SAMPLE_SCOPE = {
    "platform": "code4rena",
    "target": {"tvl": "$50M"},
}


# ── 7B.1  Severity Suggestion ───────────────────────────────────────────

class TestSuggestSeverity:
    def test_uses_platform_rubric_suggestion(self):
        pf = [{"findingId": "F-1", "title": "T", "platformRubric": {"suggestedSeverity": "High"}, "typicalSeverity": "Critical"}]
        result = suggest_severity(pf)
        assert len(result) == 1
        assert result[0].severitySuggestion == "High"

    def test_falls_back_to_typical_severity(self):
        pf = [{"findingId": "F-1", "title": "T", "platformRubric": {}, "typicalSeverity": "Critical"}]
        result = suggest_severity(pf)
        assert result[0].severitySuggestion == "Critical"

    def test_defaults_to_medium(self):
        pf = [{"findingId": "F-1", "title": "T"}]
        result = suggest_severity(pf)
        assert result[0].severitySuggestion == "Medium"

    def test_preserves_id_and_title(self):
        pf = [{"findingId": "MY-ID", "title": "My Title", "platformRubric": {"suggestedSeverity": "Low"}}]
        result = suggest_severity(pf)
        assert result[0].findingId == "MY-ID"
        assert result[0].title == "My Title"

    def test_empty_list(self):
        assert suggest_severity([]) == []

    def test_multiple_findings(self):
        pf = [
            {"findingId": "F-1", "title": "A", "platformRubric": {"suggestedSeverity": "Critical"}},
            {"findingId": "F-2", "title": "B", "platformRubric": {"suggestedSeverity": "Low"}},
        ]
        result = suggest_severity(pf)
        assert len(result) == 2
        assert result[0].severitySuggestion == "Critical"
        assert result[1].severitySuggestion == "Low"


class TestClampSeverity:
    def test_clamp_within_bounds(self):
        assert _clamp_severity("High") == "High"

    def test_clamp_to_ceiling(self):
        assert _clamp_severity("Critical", ceiling=3) == "High"

    def test_clamp_to_floor(self):
        assert _clamp_severity("Low", floor=2) == "Medium"

    def test_unknown_defaults_medium(self):
        assert _clamp_severity("Unknown") == "Medium"


class TestSeverityLadderIsCanonical:
    """#1174: 7B must not keep a private severity ladder that can drift from the
    canonical one phase 6.7 uses. Its title-case rank maps are now derived from
    ``exploit_chaining.severity_rank``; these lock that delegation in, so a
    re-hardcoded, divergent copy would fail here."""

    def test_ranks_delegate_to_canonical_severity_rank(self):
        # Every 7B severity resolves to the exact rank the canonical function
        # assigns (case-insensitively) — the ladder is not a private copy.
        from audit_core.exploit_chaining import severity_rank
        from audit_core.phases.p7_severity_triage.semi_automated_calibration import (
            _SEVERITY_RANK,
        )
        assert _SEVERITY_RANK  # non-empty
        for label, rank in _SEVERITY_RANK.items():
            assert rank == severity_rank(label)

    def test_ranks_match_canonical_table(self):
        # 7B's title-case keys map to the same ranks the canonical lowercase
        # ladder assigns: one source of truth, two casings.
        from audit_core.exploit_chaining import SEVERITY_RANK as CANON
        from audit_core.phases.p7_severity_triage.semi_automated_calibration import (
            _SEVERITY_RANK,
        )
        for label, rank in _SEVERITY_RANK.items():
            assert CANON[label.lower()] == rank

    def test_rank_to_severity_round_trips(self):
        from audit_core.phases.p7_severity_triage.semi_automated_calibration import (
            _RANK_TO_SEVERITY,
            _SEVERITY_RANK,
        )
        for label, rank in _SEVERITY_RANK.items():
            assert _RANK_TO_SEVERITY[rank] == label


# ── 7B.2  Chain Detection ───────────────────────────────────────────────

class TestExtractCodeTokens:
    def test_extracts_meaningful_tokens(self):
        tokens = _extract_code_tokens({"affectedCode": "src/Vault.sol:deposit()"})
        assert "vault" in tokens
        assert "deposit" in tokens

    def test_ignores_short_tokens(self):
        tokens = _extract_code_tokens({"affectedCode": "src/A.sol"})
        assert "src" not in tokens  # 3 chars — not > 3
        assert "sol" not in tokens

    def test_extracts_from_multiple_fields(self):
        tokens = _extract_code_tokens({
            "affectedCode": "src/Vault.sol",
            "rootCause": "balanceOf returns wrong value",
        })
        assert "vault" in tokens
        assert "balanceof" in tokens
        assert "returns" in tokens
        assert "wrong" in tokens
        # "value" is a shared STOPWORD — stripped so it can't cause a spurious
        # chain (delegates to exploit_chaining.rich_tokens).
        assert "value" not in tokens

    def test_empty_finding(self):
        assert _extract_code_tokens({}) == set()

    def test_stopwords_stripped(self):
        # #1182: shared STOPWORDS must not survive as chain tokens (delegates to
        # the p6.7 rich_tokens filter), or 7B chains what p6 treats as unrelated.
        tokens = _extract_code_tokens(
            {"rootCause": "transfer balance owner deposit"})
        assert "transfer" not in tokens
        assert "balance" not in tokens
        assert "owner" not in tokens
        assert "deposit" in tokens


class TestDetectChains:
    def test_shared_root_function(self):
        cfs = [
            SeverityCalibrationFinding(findingId="F-1", severitySuggestion="High"),
            SeverityCalibrationFinding(findingId="F-2", severitySuggestion="Medium"),
        ]
        findings = [
            {"id": "F-1", "affectedCode": "src/Vault.sol:deposit()"},
            {"id": "F-2", "affectedCode": "src/Vault.sol:withdraw()"},
        ]
        detect_chains(cfs, findings, [])
        assert cfs[0].chainDetection.isChained is True
        assert "F-2" in cfs[0].chainDetection.chainedWith
        assert cfs[1].chainDetection.isChained is True
        assert "F-1" in cfs[1].chainDetection.chainedWith

    def test_complementary_classifications(self):
        cfs = [
            SeverityCalibrationFinding(findingId="F-1", severitySuggestion="Low"),
            SeverityCalibrationFinding(findingId="F-2", severitySuggestion="Medium"),
        ]
        findings = [
            {"id": "F-1", "classification": "misconfiguration"},
            {"id": "F-2", "classification": "theft"},
        ]
        detect_chains(cfs, findings, [])
        assert cfs[0].chainDetection.isChained is True
        assert cfs[1].chainDetection.isChained is True

    def test_chained_severity_escalates(self):
        cfs = [
            SeverityCalibrationFinding(findingId="F-1", severitySuggestion="Medium"),
            SeverityCalibrationFinding(findingId="F-2", severitySuggestion="Medium"),
        ]
        findings = [
            {"id": "F-1", "classification": "misconfiguration", "affectedCode": "src/Vault.sol"},
            {"id": "F-2", "classification": "theft", "affectedCode": "src/Vault.sol"},
        ]
        detect_chains(cfs, findings, [])
        # Both Medium → chained severity should be High (one rank up from max)
        assert cfs[0].chainDetection.chainedSeverity == "High"

    def test_fund_word_in_text_does_not_escalate_without_fund_classification(self):
        # #1184: a fund-word substring in title/impact must not drive escalation;
        # only a fund/state classification does. Both members are non-fund classes.
        cfs = [
            SeverityCalibrationFinding(findingId="F-1", severitySuggestion="Medium"),
            SeverityCalibrationFinding(findingId="F-2", severitySuggestion="Medium"),
        ]
        findings = [
            {"id": "F-1", "classification": "misconfiguration",
             "title": "share balance asset drift", "affectedCode": "src/Vault.sol"},
            {"id": "F-2", "classification": "dos",
             "title": "fund collateral handling", "affectedCode": "src/Vault.sol"},
        ]
        detect_chains(cfs, findings, [])
        assert cfs[0].chainDetection.chainedSeverity == "Medium"  # held, not High

    def test_chained_severity_caps_at_critical(self):
        cfs = [
            SeverityCalibrationFinding(findingId="F-1", severitySuggestion="Critical"),
            SeverityCalibrationFinding(findingId="F-2", severitySuggestion="High"),
        ]
        findings = [
            {"id": "F-1", "classification": "misconfiguration", "affectedCode": "src/Vault.sol"},
            {"id": "F-2", "classification": "theft", "affectedCode": "src/Vault.sol"},
        ]
        detect_chains(cfs, findings, [])
        assert cfs[0].chainDetection.chainedSeverity == "Critical"

    def test_no_chain_when_no_shared_roots(self):
        cfs = [
            SeverityCalibrationFinding(findingId="F-1", severitySuggestion="High"),
            SeverityCalibrationFinding(findingId="F-2", severitySuggestion="High"),
        ]
        findings = [
            {"id": "F-1", "classification": "dos", "affectedCode": "src/Token.sol:transfer()"},
            {"id": "F-2", "classification": "dos", "affectedCode": "src/Oracle.sol:getPrice()"},
        ]
        detect_chains(cfs, findings, [])
        assert cfs[0].chainDetection.isChained is False
        assert cfs[1].chainDetection.isChained is False

    def test_single_finding_not_chained(self):
        cfs = [SeverityCalibrationFinding(findingId="F-1", severitySuggestion="High")]
        findings = [{"id": "F-1", "affectedCode": "src/Vault.sol:deposit()"}]
        detect_chains(cfs, findings, [])
        assert cfs[0].chainDetection.isChained is False

    def test_privileged_theft_chain_not_permissionless_critical(self):
        # #1183: access is joined from prep — two privileged theft findings must
        # NOT escalate to Critical via the permissionless-loss rule.
        cfs = [
            SeverityCalibrationFinding(findingId="F-1", severitySuggestion="Medium"),
            SeverityCalibrationFinding(findingId="F-2", severitySuggestion="Medium"),
        ]
        findings = [
            {"id": "F-1", "classification": "theft", "affectedCode": "src/Vault.sol"},
            {"id": "F-2", "classification": "theft", "affectedCode": "src/Vault.sol"},
        ]
        prep = [
            {"findingId": "F-1", "accessLevel": "privileged"},
            {"findingId": "F-2", "accessLevel": "privileged"},
        ]
        detect_chains(cfs, findings, prep)
        assert cfs[0].chainDetection.chainedSeverity != "Critical"

    def test_empty_findings(self):
        detect_chains([], [], [])  # should not crash

    def test_oracle_theft_complementary(self):
        cfs = [
            SeverityCalibrationFinding(findingId="F-1", severitySuggestion="Medium"),
            SeverityCalibrationFinding(findingId="F-2", severitySuggestion="High"),
        ]
        findings = [
            {"id": "F-1", "classification": "oracle-abuse"},
            {"id": "F-2", "classification": "theft"},
        ]
        detect_chains(cfs, findings, [])
        assert cfs[0].chainDetection.isChained is True
        assert cfs[1].chainDetection.isChained is True

    def test_shared_pair_table_extends_detection(self):
        """access-control → theft is in the canonical pair table (shared with
        phase 6.7) but was absent from phase 7's old local list. With distinct
        files (no shared token), only the complementary-pair signal can link
        these — so this asserts the unified table is in effect."""
        cfs = [
            SeverityCalibrationFinding(findingId="F-1", severitySuggestion="Medium"),
            SeverityCalibrationFinding(findingId="F-2", severitySuggestion="High"),
        ]
        findings = [
            {"id": "F-1", "classification": "access-control",
             "affectedCode": "src/Admin.sol:setOwner()"},
            {"id": "F-2", "classification": "theft",
             "affectedCode": "src/Vault.sol:withdraw()"},
        ]
        detect_chains(cfs, findings, [])
        assert cfs[0].chainDetection.isChained is True
        assert cfs[1].chainDetection.isChained is True


# ── 7B.3  Condition Annotation ───────────────────────────────────────────

class TestAnnotateConditions:
    def test_no_conditions(self):
        cfs = [SeverityCalibrationFinding(findingId="F-1")]
        findings = [{"id": "F-1"}]
        annotate_conditions(cfs, findings)
        assert cfs[0].conditionAnnotation.hasConditions is False
        assert cfs[0].conditionAnnotation.conditionRealism == "likely"

    def test_conditions_from_string_field(self):
        cfs = [SeverityCalibrationFinding(findingId="F-1")]
        findings = [{"id": "F-1", "conditions": "requires specific market state"}]
        annotate_conditions(cfs, findings)
        assert cfs[0].conditionAnnotation.hasConditions is True
        assert len(cfs[0].conditionAnnotation.conditions) == 1
        assert cfs[0].conditionAnnotation.conditionRealism == "likely"

    def test_conditions_from_list_field(self):
        cfs = [SeverityCalibrationFinding(findingId="F-1")]
        findings = [{"id": "F-1", "preconditions": ["need 100% utilization", "oracle stale"]}]
        annotate_conditions(cfs, findings)
        assert cfs[0].conditionAnnotation.hasConditions is True
        assert len(cfs[0].conditionAnnotation.conditions) == 2

    def test_unlikely_realism(self):
        cfs = [SeverityCalibrationFinding(findingId="F-1")]
        findings = [{"id": "F-1", "conditions": "requires extremely rare market event"}]
        annotate_conditions(cfs, findings)
        assert cfs[0].conditionAnnotation.conditionRealism == "unlikely"

    def test_edge_case_realism(self):
        cfs = [SeverityCalibrationFinding(findingId="F-1")]
        findings = [{"id": "F-1", "conditions": "theoretical edge case with near-impossible timing"}]
        annotate_conditions(cfs, findings)
        assert cfs[0].conditionAnnotation.conditionRealism == "edge-case"

    def test_poc_assumptions_extracted(self):
        cfs = [SeverityCalibrationFinding(findingId="F-1")]
        findings = [{"id": "F-1", "poc": "// setup: deploy with 0 balance\nfunction test() {}"}]
        annotate_conditions(cfs, findings)
        assert cfs[0].conditionAnnotation.hasConditions is True

    def test_poc_dict_shape_does_not_crash(self):
        # Canonical schema: ValidatedFinding.poc is a PoCInfo dict, not a
        # string. Regression: (orig.get("poc") or "").strip() raised
        # AttributeError on the dict, aborting all of phase 7B.
        cfs = [SeverityCalibrationFinding(findingId="F-1")]
        findings = [{"id": "F-1", "poc": {
            "file": "test/Exploit.t.sol",
            "command": "forge test",
            "expectedOutput": "setup: deal attacker 1 ether\nassume oracle stale",
        }}]
        annotate_conditions(cfs, findings)  # must not raise on a dict poc
        assert cfs[0].conditionAnnotation is not None

    def test_poc_empty_dict_no_crash(self):
        cfs = [SeverityCalibrationFinding(findingId="F-1")]
        findings = [{"id": "F-1", "poc": {"file": "", "command": "", "expectedOutput": ""}}]
        annotate_conditions(cfs, findings)  # must not raise
        assert cfs[0].conditionAnnotation.hasConditions is False

    def test_assumptions_field(self):
        cfs = [SeverityCalibrationFinding(findingId="F-1")]
        findings = [{"id": "F-1", "assumptions": "Admin does not act maliciously"}]
        annotate_conditions(cfs, findings)
        assert cfs[0].conditionAnnotation.hasConditions is True

    def test_assumptions_list(self):
        cfs = [SeverityCalibrationFinding(findingId="F-1")]
        findings = [{"id": "F-1", "assumptions": ["Cond A", "Cond B"]}]
        annotate_conditions(cfs, findings)
        assert len(cfs[0].conditionAnnotation.conditions) == 2

    def test_empty_list(self):
        annotate_conditions([], [])  # should not crash

    def test_unmatched_finding(self):
        cfs = [SeverityCalibrationFinding(findingId="MISSING")]
        annotate_conditions(cfs, [{"id": "OTHER"}])
        assert cfs[0].conditionAnnotation.hasConditions is False


# ── 7B.4  Design vs Implementation ──────────────────────────────────────

class TestFlagDesignVsImpl:
    def test_by_design_keyword(self):
        cfs = [SeverityCalibrationFinding(findingId="F-1")]
        findings = [{"id": "F-1", "description": "This is intended behavior"}]
        flag_design_vs_impl(cfs, findings)
        assert cfs[0].designVsImpl.isDesignIssue is True

    def test_documented_behavior(self):
        cfs = [SeverityCalibrationFinding(findingId="F-1")]
        findings = [{"id": "F-1", "rootCause": "documented in NatSpec as specification"}]
        flag_design_vs_impl(cfs, findings)
        assert cfs[0].designVsImpl.isDesignIssue is True
        assert cfs[0].designVsImpl.documentedBehavior is True

    def test_users_warned(self):
        cfs = [SeverityCalibrationFinding(findingId="F-1")]
        findings = [{"id": "F-1", "description": "users are warned via disclaimer"}]
        flag_design_vs_impl(cfs, findings)
        assert cfs[0].designVsImpl.usersWarned is True

    def test_not_design_issue(self):
        cfs = [SeverityCalibrationFinding(findingId="F-1")]
        findings = [{"id": "F-1", "description": "Implementation bug in transfer logic"}]
        flag_design_vs_impl(cfs, findings)
        assert cfs[0].designVsImpl.isDesignIssue is False
        assert cfs[0].designVsImpl.documentedBehavior is False
        assert cfs[0].designVsImpl.usersWarned is False

    def test_working_as_intended(self):
        cfs = [SeverityCalibrationFinding(findingId="F-1")]
        findings = [{"id": "F-1", "notes": "working as intended per team"}]
        flag_design_vs_impl(cfs, findings)
        assert cfs[0].designVsImpl.isDesignIssue is True

    def test_known_limitation(self):
        cfs = [SeverityCalibrationFinding(findingId="F-1")]
        findings = [{"id": "F-1", "description": "This is a known limitation of the protocol"}]
        flag_design_vs_impl(cfs, findings)
        assert cfs[0].designVsImpl.isDesignIssue is True

    def test_empty_list(self):
        flag_design_vs_impl([], [])  # should not crash

    def test_missing_finding_no_flag(self):
        cfs = [SeverityCalibrationFinding(findingId="MISSING")]
        flag_design_vs_impl(cfs, [])
        assert cfs[0].designVsImpl.isDesignIssue is False


# ── 7B.5  Calibration Mistake Check ─────────────────────────────────────

class TestCheckCalibrationMistakes:
    def test_privileged_actor_critical(self):
        cfs = [SeverityCalibrationFinding(findingId="F-1", severitySuggestion="Critical")]
        findings = [{"id": "F-1"}]
        prep = [{"findingId": "F-1", "accessLevel": "privileged", "confidenceScore": {"autoConfidence": "high"}, "platformRubric": {"platform": "code4rena"}}]
        check_calibration_mistakes(cfs, findings, prep)
        assert any("trusted in threat model" in w for w in cfs[0].calibrationWarnings)

    def test_rounding_high(self):
        cfs = [SeverityCalibrationFinding(findingId="F-1", title="Rounding error in shares", severitySuggestion="High")]
        findings = [{"id": "F-1", "title": "Rounding error in shares"}]
        prep = [{"findingId": "F-1", "accessLevel": "permissionless", "confidenceScore": {"autoConfidence": "high"}, "platformRubric": {"platform": "code4rena"}}]
        check_calibration_mistakes(cfs, findings, prep)
        assert any("rounding" in w.lower() for w in cfs[0].calibrationWarnings)

    def test_dos_critical(self):
        cfs = [SeverityCalibrationFinding(findingId="F-1", severitySuggestion="Critical")]
        findings = [{"id": "F-1", "classification": "dos"}]
        prep = [{"findingId": "F-1", "accessLevel": "permissionless", "confidenceScore": {"autoConfidence": "high"}, "platformRubric": {"platform": "code4rena"}}]
        check_calibration_mistakes(cfs, findings, prep)
        assert any("recovery path" in w for w in cfs[0].calibrationWarnings)

    def test_reentrancy_without_quantified_impact(self):
        cfs = [SeverityCalibrationFinding(findingId="F-1", title="Reentrancy in withdraw", severitySuggestion="High")]
        findings = [{"id": "F-1", "title": "Reentrancy in withdraw", "impact": "reentrancy possible"}]
        prep = [{"findingId": "F-1", "accessLevel": "permissionless", "confidenceScore": {"autoConfidence": "high"}, "platformRubric": {"platform": "code4rena"}}]
        check_calibration_mistakes(cfs, findings, prep)
        assert any("reentrancy" in w.lower() for w in cfs[0].calibrationWarnings)

    def test_reentrancy_with_quantified_impact_no_warning(self):
        cfs = [SeverityCalibrationFinding(findingId="F-1", title="Reentrancy in withdraw", severitySuggestion="High")]
        findings = [{"id": "F-1", "title": "Reentrancy in withdraw", "impact": "steals 50% of vault ($2.5M)"}]
        prep = [{"findingId": "F-1", "accessLevel": "permissionless", "confidenceScore": {"autoConfidence": "high"}, "platformRubric": {"platform": "code4rena"}}]
        check_calibration_mistakes(cfs, findings, prep)
        assert not any("reentrancy" in w.lower() for w in cfs[0].calibrationWarnings)

    def test_low_confidence_high_sev(self):
        cfs = [SeverityCalibrationFinding(findingId="F-1", severitySuggestion="High")]
        findings = [{"id": "F-1"}]
        prep = [{"findingId": "F-1", "accessLevel": "permissionless", "confidenceScore": {"autoConfidence": "low"}, "platformRubric": {"platform": "code4rena"}}]
        check_calibration_mistakes(cfs, findings, prep)
        assert any("capping at Medium" in w for w in cfs[0].calibrationWarnings)

    def test_no_platform_calibration(self):
        cfs = [SeverityCalibrationFinding(findingId="F-1", severitySuggestion="Medium")]
        findings = [{"id": "F-1"}]
        prep = [{"findingId": "F-1", "accessLevel": "permissionless", "confidenceScore": {"autoConfidence": "high"}, "platformRubric": {}}]
        check_calibration_mistakes(cfs, findings, prep)
        assert any("platform-specific" in w for w in cfs[0].calibrationWarnings)

    def test_edge_case_high_severity(self):
        cfs = [SeverityCalibrationFinding(
            findingId="F-1", severitySuggestion="Critical",
            conditionAnnotation=ConditionAnnotation(hasConditions=True, conditionRealism="edge-case"),
        )]
        findings = [{"id": "F-1"}]
        prep = [{"findingId": "F-1", "accessLevel": "permissionless", "confidenceScore": {"autoConfidence": "high"}, "platformRubric": {"platform": "code4rena"}}]
        check_calibration_mistakes(cfs, findings, prep)
        assert any("edge-case" in w.lower() for w in cfs[0].calibrationWarnings)

    def test_design_issue_high_severity(self):
        cfs = [SeverityCalibrationFinding(
            findingId="F-1", severitySuggestion="High",
            designVsImpl=DesignVsImpl(isDesignIssue=True),
        )]
        findings = [{"id": "F-1"}]
        prep = [{"findingId": "F-1", "accessLevel": "permissionless", "confidenceScore": {"autoConfidence": "high"}, "platformRubric": {"platform": "code4rena"}}]
        check_calibration_mistakes(cfs, findings, prep)
        assert any("design issue" in w.lower() for w in cfs[0].calibrationWarnings)

    def test_no_warnings_clean_finding(self):
        cfs = [SeverityCalibrationFinding(findingId="F-1", severitySuggestion="Medium")]
        findings = [{"id": "F-1", "classification": "theft"}]
        prep = [{"findingId": "F-1", "accessLevel": "permissionless", "confidenceScore": {"autoConfidence": "high"}, "platformRubric": {"platform": "code4rena"}}]
        check_calibration_mistakes(cfs, findings, prep)
        assert cfs[0].calibrationWarnings == []

    def test_empty_list(self):
        check_calibration_mistakes([], [], [])  # should not crash


# ── #1273  threat model informs calibration ──────────────────────────────

class TestThreatModelInformsCalibration:
    """calibration must READ the threaded p2 threat model, not just load it
    (#1273). A finding that crosses a high-risk trust boundary or violates an
    unenforced environment assumption gets a calibration warning naming it;
    without the threat model no such warning is emitted."""

    THREAT_MODEL = {
        "environmentAssumptions": [
            {
                "assumption": "Oracle price freshness is validated before use",
                "enforcedInCode": False,
                "breakageConsequence": "Stale oracle price enables unfair liquidation",
            },
        ],
        "trustBoundaries": [
            {
                "name": "Protocol ↔ oracle",
                "crossingData": "Oracle provides external price data",
                "riskLevel": "high",
            },
        ],
    }

    ORACLE_FINDING = {
        "id": "F-1",
        "classification": "oracle-abuse",
        "title": "Stale oracle price used in liquidation",
        "rootCause": "getPrice lacks a staleness check",
        "impact": "users liquidated unfairly",
    }

    def _prep(self, fid="F-1"):
        return [{"findingId": fid, "accessLevel": "permissionless",
                 "confidenceScore": {"autoConfidence": "high"},
                 "platformRubric": {"platform": "code4rena"}}]

    def test_boundary_crossing_adds_warning(self):
        cf = SeverityCalibrationFinding(findingId="F-1", severitySuggestion="Medium")
        check_calibration_mistakes(
            [cf], [self.ORACLE_FINDING], self._prep(), self.THREAT_MODEL,
        )
        threat_warnings = [w for w in cf.calibrationWarnings if w.startswith("Threat model:")]
        assert threat_warnings
        assert "trust boundary" in threat_warnings[0]
        assert "assumption" in threat_warnings[0]

    def test_no_warning_without_threat_model(self):
        cf = SeverityCalibrationFinding(findingId="F-1", severitySuggestion="Medium")
        check_calibration_mistakes([cf], [self.ORACLE_FINDING], self._prep(), {})
        assert not any(w.startswith("Threat model:") for w in cf.calibrationWarnings)

    def test_unrelated_finding_no_warning(self):
        unrelated = {
            "id": "F-2", "classification": "misconfiguration",
            "title": "Missing zero-address check", "rootCause": "no validation",
            "impact": "constructor bricked",
        }
        cf = SeverityCalibrationFinding(findingId="F-2", severitySuggestion="Medium")
        check_calibration_mistakes([cf], [unrelated], self._prep("F-2"), self.THREAT_MODEL)
        assert not any(w.startswith("Threat model:") for w in cf.calibrationWarnings)

    def test_orchestrator_threads_threat_model(self, tmp_path: Path):
        # End-to-end: the loaded-but-unused threat_model is now actually read.
        prep = {"findings": [{
            "findingId": "F-1",
            "title": "Stale oracle price used in liquidation",
            "accessLevel": "permissionless",
            "platformRubric": {"suggestedSeverity": "Medium", "platform": "code4rena"},
            "confidenceScore": {"autoConfidence": "high"},
        }]}
        validated = {"findings": [self.ORACLE_FINDING]}
        with_tm = run_semi_automated_calibration(
            tmp_path, prep, validated, self.THREAT_MODEL, {"platform": "code4rena"},
        )
        without_tm = run_semi_automated_calibration(
            tmp_path, prep, validated, {}, {"platform": "code4rena"},
        )
        assert any(w.startswith("Threat model:")
                   for w in with_tm.findings[0].calibrationWarnings)
        assert not any(w.startswith("Threat model:")
                       for w in without_tm.findings[0].calibrationWarnings)


# ── Orchestrator ─────────────────────────────────────────────────────────

class TestRunSemiAutomatedCalibration:
    def test_full_pipeline(self, tmp_path: Path):
        severity_prep = {"findings": SAMPLE_PREP_FINDINGS}
        result = run_semi_automated_calibration(
            tmp_path, severity_prep, SAMPLE_VALIDATED_FINDINGS,
            SAMPLE_THREAT_MODEL, SAMPLE_SCOPE, output_dir=tmp_path,
        )
        assert isinstance(result, SeverityCalibration)
        assert len(result.findings) == 4

        # H-01: Critical theft, permissionless, high confidence
        h01 = result.findings[0]
        assert h01.findingId == "H-01"
        assert h01.severitySuggestion == "Critical"

        # H-02: privileged actor → should have warning
        h02 = result.findings[1]
        assert h02.findingId == "H-02"

        # L-01: Low severity, no warnings expected for low sev
        l01 = result.findings[3]
        assert l01.findingId == "L-01"
        assert l01.severitySuggestion == "Low"

    def test_chain_detection_in_pipeline(self, tmp_path: Path):
        """H-01 and H-02 share Vault.sol → should be chained."""
        severity_prep = {"findings": SAMPLE_PREP_FINDINGS}
        result = run_semi_automated_calibration(
            tmp_path, severity_prep, SAMPLE_VALIDATED_FINDINGS,
            SAMPLE_THREAT_MODEL, SAMPLE_SCOPE,
        )
        h01 = result.findings[0]
        h02 = result.findings[1]
        assert h01.chainDetection.isChained is True
        assert "H-02" in h01.chainDetection.chainedWith
        assert h02.chainDetection.isChained is True
        assert "H-01" in h02.chainDetection.chainedWith

    def test_empty_findings(self, tmp_path: Path):
        result = run_semi_automated_calibration(
            tmp_path, {"findings": []}, {"findings": []}, {}, {},
        )
        assert len(result.findings) == 0

    def test_candidates_fallback(self, tmp_path: Path):
        prep = {"findings": [
            {"findingId": "C-1", "title": "Test", "platformRubric": {"suggestedSeverity": "Medium"}},
        ]}
        validated = {"candidates": [
            {"id": "C-1", "title": "Test", "classification": "theft"},
        ]}
        result = run_semi_automated_calibration(
            tmp_path, prep, validated, {}, {},
        )
        assert len(result.findings) == 1

    def test_saves_raw_summary(self, tmp_path: Path):
        severity_prep = {"findings": SAMPLE_PREP_FINDINGS}
        run_semi_automated_calibration(
            tmp_path, severity_prep, SAMPLE_VALIDATED_FINDINGS,
            SAMPLE_THREAT_MODEL, SAMPLE_SCOPE, output_dir=tmp_path,
        )
        raw_files = list(tmp_path.glob("raw/severity-calibration-summary*"))
        assert len(raw_files) == 1

    def test_serialization_roundtrip(self, tmp_path: Path):
        severity_prep = {"findings": SAMPLE_PREP_FINDINGS}
        result = run_semi_automated_calibration(
            tmp_path, severity_prep, SAMPLE_VALIDATED_FINDINGS,
            SAMPLE_THREAT_MODEL, SAMPLE_SCOPE,
        )
        d = result.to_dict()
        j = json.dumps(d, indent=2)
        loaded = json.loads(j)
        assert len(loaded["findings"]) == 4
        assert loaded["findings"][0]["findingId"] == "H-01"
        assert "chainDetection" in loaded["findings"][0]
        assert "conditionAnnotation" in loaded["findings"][0]
        assert "designVsImpl" in loaded["findings"][0]
        assert "calibrationWarnings" in loaded["findings"][0]

    def test_no_output_dir(self, tmp_path: Path):
        severity_prep = {"findings": SAMPLE_PREP_FINDINGS}
        result = run_semi_automated_calibration(
            tmp_path, severity_prep, SAMPLE_VALIDATED_FINDINGS,
            SAMPLE_THREAT_MODEL, SAMPLE_SCOPE,
        )
        assert len(result.findings) == 4

    def test_h02_privileged_warning(self, tmp_path: Path):
        """H-02 (privileged, Medium suggested) should get privileged warning if prep says so."""
        severity_prep = {"findings": SAMPLE_PREP_FINDINGS}
        result = run_semi_automated_calibration(
            tmp_path, severity_prep, SAMPLE_VALIDATED_FINDINGS,
            SAMPLE_THREAT_MODEL, SAMPLE_SCOPE,
        )
        h02 = result.findings[1]
        # H-02 suggested severity is Medium (from platform rubric) - privileged warning
        # only fires for Critical/High suggested, so this should NOT have the privileged warning
        # but it should have "low confidence + High" if the suggestion were high
        # In this case suggestedSeverity = "Medium" so no privileged warning
        assert h02.severitySuggestion == "Medium"

    def test_no_duplicates_from_findings_and_candidates(self, tmp_path: Path):
        prep = {"findings": [
            {"findingId": "F-1", "title": "T", "platformRubric": {"suggestedSeverity": "High"}},
        ]}
        validated = {
            "findings": [{"id": "F-1", "title": "T", "classification": "theft"}],
            "candidates": [{"id": "F-1", "title": "T dup", "classification": "theft"}],
        }
        result = run_semi_automated_calibration(
            tmp_path, prep, validated, {}, {},
        )
        assert len(result.findings) == 1


# ── CLI integration ──────────────────────────────────────────────────────

class TestCLIIntegration:
    def test_cmd_severity_calibration(self, tmp_path: Path):
        import argparse

        from audit_core.cli import _cmd_severity_calibration

        out = tmp_path / "audit-output"
        p0 = out / "p0_scoping"
        p2 = out / "p2_threat_modeling"
        p6 = out / "p6_exploit_development"
        p7 = out / "p7_severity_triage"
        for d in (p0, p2, p6, p7):
            d.mkdir(parents=True)

        (p0 / "scope.json").write_text(json.dumps(SAMPLE_SCOPE))
        (p2 / "threat-model.json").write_text(json.dumps(SAMPLE_THREAT_MODEL))
        (p6 / "validated-findings.json").write_text(json.dumps(SAMPLE_VALIDATED_FINDINGS))
        (p7 / "severity-prep.json").write_text(
            json.dumps({"findings": SAMPLE_PREP_FINDINGS})
        )

        args = argparse.Namespace(
            repo=tmp_path,
            severity_prep=None,
            validated_findings=None,
            scope=None,
            threat_model=None,
            output_dir=out,
        )
        _cmd_severity_calibration(args)

        result_path = p7 / "severity-calibration.json"
        assert result_path.exists()
        data = json.loads(result_path.read_text())
        assert len(data["findings"]) == 4
        assert data["findings"][0]["findingId"] == "H-01"
        assert "chainDetection" in data["findings"][0]


# ── LLM helpers ──────────────────────────────────────────────────────────

LLM = "audit_core.llm"
MOD = "audit_core.phases.p7_severity_triage.semi_automated_calibration"


class TestCollectSourcesSeverity:
    def test_collects_sol_files(self, tmp_path: Path):
        src = tmp_path / "src"
        src.mkdir()
        (src / "Vault.sol").write_text("// SPDX\ncontract Vault {}")
        result = _collect_sources(tmp_path)
        assert "Vault.sol" in result
        assert "contract Vault" in result

    def test_skips_dependencies(self, tmp_path: Path):
        src = tmp_path / "src"
        src.mkdir()
        (src / "Vault.sol").write_text("contract Vault {}")
        lib = src / "node_modules"
        lib.mkdir()
        (lib / "Dep.sol").write_text("contract Dep {}")
        result = _collect_sources(tmp_path)
        assert "Vault" in result
        assert "Dep" not in result

    def test_returns_empty_when_no_sol(self, tmp_path: Path):
        result = _collect_sources(tmp_path)
        assert result == ""


class TestGenerateSeverityCalibrationLLM:
    def _make_findings(self) -> list[SeverityCalibrationFinding]:
        return [
            SeverityCalibrationFinding(
                findingId="H-01",
                title="Attacker can drain vault via share inflation",
                severitySuggestion="Critical",
                chainDetection=ChainDetection(isChained=True, chainedWith=["M-01"], chainedSeverity="Critical"),
                conditionAnnotation=ConditionAnnotation(hasConditions=False, conditions=[], conditionRealism=""),
                designVsImpl=DesignVsImpl(isDesignIssue=False, documentedBehavior=""),
                calibrationWarnings=[],
            ),
            SeverityCalibrationFinding(
                findingId="M-01",
                title="Oracle price can be stale for 24h",
                severitySuggestion="Medium",
                chainDetection=ChainDetection(),
                conditionAnnotation=ConditionAnnotation(hasConditions=True, conditions=["stale oracle"], conditionRealism="realistic"),
                designVsImpl=DesignVsImpl(isDesignIssue=False, documentedBehavior=""),
                calibrationWarnings=["low confidence"],
            ),
        ]

    def test_enriches_findings(self, tmp_path: Path):
        from unittest.mock import patch
        src = tmp_path / "src"
        src.mkdir()
        (src / "Vault.sol").write_text("contract Vault { function deposit() {} }")
        findings = self._make_findings()
        llm_response = {
            "findings": [
                {"index": 0, "llmSeverity": "Critical", "severityReasoning": "Direct fund drain, no preconditions needed."},
                {"index": 1, "llmSeverity": "High", "severityReasoning": "Stale oracle enables liquidation attacks."},
            ]
        }
        with patch(f"{LLM}.available", return_value=True), \
             patch(f"{LLM}.complete_json", return_value=llm_response):
            count = generate_severity_calibration_llm(tmp_path, findings, SAMPLE_SCOPE)
        assert count == 2
        assert findings[0].llmSeverity == "Critical"
        assert findings[0].severityReasoning == "Direct fund drain, no preconditions needed."
        assert findings[1].llmSeverity == "High"

    def test_skips_when_llm_unavailable(self, tmp_path: Path):
        from unittest.mock import patch
        findings = self._make_findings()
        with patch(f"{LLM}.available", return_value=False):
            count = generate_severity_calibration_llm(tmp_path, findings, SAMPLE_SCOPE)
        assert count == 0
        assert findings[0].llmSeverity == ""

    def test_skips_empty_findings(self, tmp_path: Path):
        from unittest.mock import patch
        with patch(f"{LLM}.available", return_value=True):
            count = generate_severity_calibration_llm(tmp_path, [], SAMPLE_SCOPE)
        assert count == 0

    def test_skips_when_no_sources(self, tmp_path: Path):
        from unittest.mock import patch
        findings = self._make_findings()
        with patch(f"{LLM}.available", return_value=True):
            count = generate_severity_calibration_llm(tmp_path, findings, SAMPLE_SCOPE)
        assert count == 0

    def test_ignores_invalid_index(self, tmp_path: Path):
        from unittest.mock import patch
        src = tmp_path / "src"
        src.mkdir()
        (src / "V.sol").write_text("contract V {}")
        findings = self._make_findings()
        llm_response = {
            "findings": [
                {"index": 99, "llmSeverity": "High", "severityReasoning": "Bad idx."},
                {"index": 0, "llmSeverity": "High", "severityReasoning": "Valid."},
            ]
        }
        with patch(f"{LLM}.available", return_value=True), \
             patch(f"{LLM}.complete_json", return_value=llm_response):
            count = generate_severity_calibration_llm(tmp_path, findings, SAMPLE_SCOPE)
        assert count == 1
        assert findings[0].llmSeverity == "High"
        assert findings[1].llmSeverity == ""

    def test_ignores_invalid_severity(self, tmp_path: Path):
        from unittest.mock import patch
        src = tmp_path / "src"
        src.mkdir()
        (src / "V.sol").write_text("contract V {}")
        findings = self._make_findings()
        llm_response = {
            "findings": [
                {"index": 0, "llmSeverity": "MEGA", "severityReasoning": "Bad sev."},
            ]
        }
        with patch(f"{LLM}.available", return_value=True), \
             patch(f"{LLM}.complete_json", return_value=llm_response):
            count = generate_severity_calibration_llm(tmp_path, findings, SAMPLE_SCOPE)
        assert count == 0
        assert findings[0].llmSeverity == ""

    def test_ignores_empty_reasoning(self, tmp_path: Path):
        from unittest.mock import patch
        src = tmp_path / "src"
        src.mkdir()
        (src / "V.sol").write_text("contract V {}")
        findings = self._make_findings()
        llm_response = {
            "findings": [
                {"index": 0, "llmSeverity": "High", "severityReasoning": ""},
            ]
        }
        with patch(f"{LLM}.available", return_value=True), \
             patch(f"{LLM}.complete_json", return_value=llm_response):
            count = generate_severity_calibration_llm(tmp_path, findings, SAMPLE_SCOPE)
        assert count == 0

    def test_handles_llm_exception(self, tmp_path: Path):
        from unittest.mock import patch
        src = tmp_path / "src"
        src.mkdir()
        (src / "V.sol").write_text("contract V {}")
        findings = self._make_findings()
        with patch(f"{LLM}.available", return_value=True), \
             patch(f"{LLM}.complete_json", side_effect=RuntimeError("boom")):
            count = generate_severity_calibration_llm(tmp_path, findings, SAMPLE_SCOPE)
        assert count == 0
        assert findings[0].llmSeverity == ""

    def test_saves_raw_output(self, tmp_path: Path):
        from unittest.mock import patch
        src = tmp_path / "src"
        src.mkdir()
        (src / "V.sol").write_text("contract V {}")
        out = tmp_path / "out"
        out.mkdir()
        findings = self._make_findings()
        llm_response = {
            "findings": [
                {"index": 0, "llmSeverity": "Critical", "severityReasoning": "Direct fund drain."},
            ]
        }
        with patch(f"{LLM}.available", return_value=True), \
             patch(f"{LLM}.complete_json", return_value=llm_response):
            generate_severity_calibration_llm(tmp_path, findings, SAMPLE_SCOPE, output_dir=out)
        saved = list(out.rglob("*llm-severity-calibration*"))
        assert len(saved) == 1

    def test_handles_empty_llm_response(self, tmp_path: Path):
        from unittest.mock import patch
        src = tmp_path / "src"
        src.mkdir()
        (src / "V.sol").write_text("contract V {}")
        findings = self._make_findings()
        with patch(f"{LLM}.available", return_value=True), \
             patch(f"{LLM}.complete_json", return_value={}):
            count = generate_severity_calibration_llm(tmp_path, findings, SAMPLE_SCOPE)
        assert count == 0


class TestRunCalibrationLLM:
    def test_orchestrator_calls_llm_when_enabled(self, tmp_path: Path):
        from unittest.mock import patch
        src = tmp_path / "src"
        src.mkdir()
        (src / "V.sol").write_text("contract V {}")
        llm_response = {
            "findings": [
                {"index": 0, "llmSeverity": "Critical", "severityReasoning": "Fund drain."},
                {"index": 1, "llmSeverity": "High", "severityReasoning": "Oracle abuse."},
                {"index": 2, "llmSeverity": "Medium", "severityReasoning": "Stale data."},
                {"index": 3, "llmSeverity": "Low", "severityReasoning": "Minor."},
            ]
        }
        with patch(f"{LLM}.available", return_value=True), \
             patch(f"{LLM}.complete_json", return_value=llm_response):
            result = run_semi_automated_calibration(
                tmp_path,
                {"findings": SAMPLE_PREP_FINDINGS},
                SAMPLE_VALIDATED_FINDINGS,
                SAMPLE_THREAT_MODEL,
                SAMPLE_SCOPE,
                llm=True,
            )
        assert result.findings[0].llmSeverity == "Critical"
        assert result.findings[0].severityReasoning == "Fund drain."

    def test_orchestrator_skips_llm_when_disabled(self, tmp_path: Path):
        result = run_semi_automated_calibration(
            tmp_path,
            {"findings": SAMPLE_PREP_FINDINGS},
            SAMPLE_VALIDATED_FINDINGS,
            SAMPLE_THREAT_MODEL,
            SAMPLE_SCOPE,
            llm=False,
        )
        assert result.findings[0].llmSeverity == ""

    def test_orchestrator_default_no_llm(self, tmp_path: Path):
        result = run_semi_automated_calibration(
            tmp_path,
            {"findings": SAMPLE_PREP_FINDINGS},
            SAMPLE_VALIDATED_FINDINGS,
            SAMPLE_THREAT_MODEL,
            SAMPLE_SCOPE,
        )
        assert result.findings[0].llmSeverity == ""


# ── 7B.7  Immunefi TVL → payout bands (#1189) ────────────────────────────

IMMUNEFI_SCOPE_SMALL = {"platform": "immunefi", "target": {"tvl": "$500K"}}
IMMUNEFI_SCOPE_MID = {"platform": "immunefi", "target": {"tvl": "$50M"}}
IMMUNEFI_SCOPE_BIG = {"platform": "immunefi", "target": {"tvl": "$500M"}}


class TestImmunefiPayoutBands:
    def test_band_scales_across_tvl_tiers(self):
        """A Critical band's cap/estimate differs across the documented TVL
        tiers — the payout scales with funds-at-risk / TVL. (#1189)"""
        small = compute_immunefi_payout_band("critical", 0.0, 500_000)
        mid = compute_immunefi_payout_band("critical", 0.0, 50_000_000)
        big = compute_immunefi_payout_band("critical", 0.0, 500_000_000)
        assert small.known and mid.known and big.known
        assert small.tvlTier != mid.tvlTier != big.tvlTier
        # Estimates strictly grow with the TVL tier.
        est = [
            _scope_tvl_usd({"target": {"tvl": b.estimateUsd}})
            for b in (small, mid, big)
        ]
        assert est[0] < est[1] < est[2]

    def test_explicit_funds_at_risk_drives_estimate(self):
        """When the finding states funds-at-risk, the estimate scales off it
        (Critical ≈ 10%), independent of the impact-first TVL fallback."""
        band = compute_immunefi_payout_band("critical", 2_000_000, 50_000_000)
        assert band.fundsAtRiskUsd == "$2M"
        assert band.estimateUsd == "$200K"  # 10% of $2M, under the tier cap

    def test_unknown_magnitude_degrades_gracefully(self):
        """No funds-at-risk and no TVL (and sub-High severity) → no band."""
        band = compute_immunefi_payout_band("medium", 0.0, 0.0)
        assert band.known is False
        assert band.estimateUsd == ""

    def test_params_override_payout_pct(self):
        """The documented default % is tunable via params."""
        default = compute_immunefi_payout_band("critical", 1_000_000, 50_000_000)
        tuned = compute_immunefi_payout_band(
            "critical", 1_000_000, 50_000_000,
            params={"immunefi": {"payoutPct": {"critical": 0.05}}},
        )
        assert default.estimateUsd != tuned.estimateUsd

    def test_annotate_only_for_immunefi_platform(self):
        """The 7B.7 step attaches bands for an Immunefi scope; findings carry a
        known band when a magnitude is reachable (TVL for Critical)."""
        cals = suggest_severity(SAMPLE_PREP_FINDINGS)
        annotate_immunefi_payout(
            cals,
            SAMPLE_VALIDATED_FINDINGS["findings"],
            IMMUNEFI_SCOPE_MID,
        )
        h01 = next(c for c in cals if c.findingId == "H-01")
        # H-01 is Critical and its impact prose states "$5M" → banded.
        assert h01.immunefiPayout.known is True
        assert h01.immunefiPayout.severity == "critical"

    def test_finding_funds_at_risk_parsed_from_impact(self):
        f = {"impact": "Attacker profits up to 100% of TVL ($5M)"}
        assert _finding_funds_at_risk_usd(f) == 5_000_000

    def test_orchestrator_bands_immunefi_scope(self, tmp_path: Path):
        result = run_semi_automated_calibration(
            tmp_path,
            {"findings": SAMPLE_PREP_FINDINGS},
            SAMPLE_VALIDATED_FINDINGS,
            SAMPLE_THREAT_MODEL,
            IMMUNEFI_SCOPE_MID,
        )
        h01 = next(c for c in result.findings if c.findingId == "H-01")
        assert h01.immunefiPayout.known is True

    def test_orchestrator_no_bands_for_non_immunefi(self, tmp_path: Path):
        result = run_semi_automated_calibration(
            tmp_path,
            {"findings": SAMPLE_PREP_FINDINGS},
            SAMPLE_VALIDATED_FINDINGS,
            SAMPLE_THREAT_MODEL,
            SAMPLE_SCOPE,  # code4rena
        )
        h01 = next(c for c in result.findings if c.findingId == "H-01")
        assert h01.immunefiPayout.known is False
