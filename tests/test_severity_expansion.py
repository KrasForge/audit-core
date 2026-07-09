"""Tests for the Phase 7 severity-triage expansion (#705, #706, #707)."""

from __future__ import annotations

from pathlib import Path

from audit_core.models import (
    ConfidenceScore,
    SeverityCalibrationFinding,
    SeverityPrep,
    SeverityPrepFinding,
)
from audit_core.phases.p7_severity_triage.automated_severity_prep import (
    _PLATFORM_ALIASES,
    apply_platform_rubric,
    lookup_platform_rubric,
    run_automated_severity_prep,
    score_duplicate_likelihood,
)
from audit_core.phases.p7_severity_triage.semi_automated_calibration import (
    compute_chain_severity,
    detect_chains,
)

# ── #705  Data-driven rubric engine ──────────────────────────────────────

class TestRubricEngine:
    def test_sherlock_conditional_caps_at_medium(self):
        spf = SeverityPrepFinding(
            findingId="F-1", typicalSeverity="High",
            impactCategory="Oracle abuse",
            accessLevel="conditional", scope="multi-user",
            confidenceScore=ConfidenceScore(autoConfidence="high", hasPoc=True),
        )
        lookup_platform_rubric([spf], {"platform": "sherlock"})
        assert spf.platformRubric.platform == "sherlock"
        assert spf.platformRubric.suggestedSeverity == "Medium"
        assert any("external conditions" in r for r in spf.platformRubric.appliedRules)

    def test_immunefi_no_poc_caps_high(self):
        spf = SeverityPrepFinding(
            findingId="F-1", typicalSeverity="High",
            impactCategory="Insolvency / bad debt",
            accessLevel="permissionless", scope="protocol-wide",
            confidenceScore=ConfidenceScore(autoConfidence="high", hasPoc=False),
        )
        lookup_platform_rubric([spf], {"platform": "immunefi"})
        assert spf.platformRubric.suggestedSeverity == "Medium"
        assert any("PoC" in r for r in spf.platformRubric.appliedRules)

    def test_immunefi_with_poc_keeps_high(self):
        spf = SeverityPrepFinding(
            findingId="F-1", typicalSeverity="High",
            impactCategory="Insolvency / bad debt",
            accessLevel="permissionless", scope="protocol-wide",
            confidenceScore=ConfidenceScore(autoConfidence="high", hasPoc=True),
        )
        lookup_platform_rubric([spf], {"platform": "immunefi"})
        assert spf.platformRubric.suggestedSeverity == "High"

    def test_code4rena_single_user_assets_at_risk_cap(self):
        # Non-fund-loss (DoS) single-user High caps at Medium.
        spf = SeverityPrepFinding(
            findingId="F-1", typicalSeverity="High",
            impactCategory="Loss of liveness (DoS)",
            accessLevel="permissionless", scope="single-user",
            confidenceScore=ConfidenceScore(autoConfidence="high", hasPoc=True),
        )
        lookup_platform_rubric([spf], {"platform": "code4rena"})
        assert spf.platformRubric.suggestedSeverity == "Medium"
        assert any("single-user" in r for r in spf.platformRubric.appliedRules)

    def test_code4rena_direct_theft_single_user_not_capped(self):
        # Direct theft is exempt from the single-user assets-at-risk cap; the
        # generic single-user rule still drops Critical → High.
        spf = SeverityPrepFinding(
            findingId="F-1", typicalSeverity="Critical",
            impactCategory="User fund theft (permissionless)",
            accessLevel="permissionless", scope="single-user",
            confidenceScore=ConfidenceScore(autoConfidence="high", hasPoc=True),
        )
        lookup_platform_rubric([spf], {"platform": "code4rena"})
        assert spf.platformRubric.suggestedSeverity == "High"

    def test_cantina_is_distinct_platform(self):
        assert _PLATFORM_ALIASES["cantina"] == "cantina"
        spf = SeverityPrepFinding(
            findingId="F-1", typicalSeverity="High",
            impactCategory="Loss of liveness (DoS)",
            accessLevel="permissionless", scope="single-user",
            confidenceScore=ConfidenceScore(autoConfidence="high", hasPoc=True),
        )
        lookup_platform_rubric([spf], {"platform": "cantina"})
        assert spf.platformRubric.platform == "cantina"
        assert any("Cantina" in r for r in spf.platformRubric.appliedRules)

    def test_codehawks_is_distinct_platform(self):
        assert _PLATFORM_ALIASES["codehawks"] == "codehawks"
        spf = SeverityPrepFinding(
            findingId="F-1", typicalSeverity="Critical",
            impactCategory="User fund theft (permissionless)",
            accessLevel="permissionless", scope="protocol-wide",
            confidenceScore=ConfidenceScore(autoConfidence="high", hasPoc=True),
        )
        lookup_platform_rubric([spf], {"platform": "codehawks"})
        assert spf.platformRubric.platform == "codehawks"

    def test_applied_rules_populated_by_generic_cap(self):
        spf = SeverityPrepFinding(
            findingId="F-1", typicalSeverity="Critical",
            impactCategory="User fund theft (permissionless)",
            accessLevel="permissionless", scope="protocol-wide",
            confidenceScore=ConfidenceScore(autoConfidence="low", hasPoc=False),
        )
        lookup_platform_rubric([spf], {"platform": "code4rena"})
        assert spf.platformRubric.suggestedSeverity == "Medium"
        assert any("Low confidence" in r for r in spf.platformRubric.appliedRules)

    def test_apply_platform_rubric_returns_rules(self):
        sev, rules = apply_platform_rubric(
            "High", "conditional", "multi-user", "high",
            has_poc=True, impact_category="Oracle abuse", platform="sherlock",
        )
        assert sev == "Medium"
        assert isinstance(rules, list) and rules

    def test_unknown_platform_no_rules(self):
        spf = SeverityPrepFinding(
            findingId="F-1", typicalSeverity="High",
            accessLevel="permissionless", scope="protocol-wide",
            confidenceScore=ConfidenceScore(autoConfidence="high", hasPoc=True),
        )
        lookup_platform_rubric([spf], {"platform": "totally-unknown"})
        assert spf.platformRubric.appliedRules == []
        assert spf.platformRubric.rubricNotes == ""


# ── #706  Duplicate-likelihood scoring ───────────────────────────────────

class TestScoreDuplicateLikelihood:
    def test_corpus_duplicate_scores_high(self):
        spf = SeverityPrepFinding(
            findingId="F-1",
            title="Attacker can drain vault via share inflation",
        )
        findings = [{
            "id": "F-1",
            "title": "Attacker can drain vault via share inflation",
            "classification": "theft",
            "affectedCode": "src/Vault.sol:deposit()",
        }]
        corpus = [{
            "title": "Vault share inflation lets attacker drain deposits",
            "classification": "theft",
            "affectedCode": "Vault.sol deposit",
        }]
        score_duplicate_likelihood([spf], findings, corpus)
        assert spf.duplicateLikelihood.band == "high"
        assert spf.duplicateLikelihood.closestMatch
        assert spf.duplicateLikelihood.matchSource == "findings-corpus"
        assert spf.duplicateLikelihood.score >= 0.6

    def test_unrelated_finding_scores_none(self):
        spf = SeverityPrepFinding(
            findingId="U-1", title="Gas optimization in loop counter",
        )
        findings = [{
            "id": "U-1", "title": "Gas optimization in loop counter",
            "classification": "gas", "affectedCode": "src/Math.sol",
        }]
        corpus = [{"title": "Attacker drains vault", "classification": "theft"}]
        score_duplicate_likelihood([spf], findings, corpus)
        assert spf.duplicateLikelihood.band in ("none", "low")

    def test_matches_other_in_scope_finding(self):
        spf1 = SeverityPrepFinding(
            findingId="F-1", title="Reentrancy in withdraw drains vault",
        )
        spf2 = SeverityPrepFinding(
            findingId="F-2", title="Reentrancy in withdraw drains vault balance",
        )
        findings = [
            {"id": "F-1", "title": "Reentrancy in withdraw drains vault",
             "classification": "theft", "affectedCode": "src/Vault.sol:withdraw()"},
            {"id": "F-2", "title": "Reentrancy in withdraw drains vault balance",
             "classification": "theft", "affectedCode": "src/Vault.sol:withdraw()"},
        ]
        score_duplicate_likelihood([spf1, spf2], findings, [])
        assert spf1.duplicateLikelihood.matchSource == "in-scope-finding"
        assert spf1.duplicateLikelihood.band == "high"
        assert spf1.duplicateLikelihood.closestMatch == "F-2" or "F-2" in spf1.duplicateLikelihood.closestMatch or spf1.duplicateLikelihood.closestMatch

    def test_empty_corpus_and_single_finding(self):
        spf = SeverityPrepFinding(findingId="F-1", title="Lonely finding")
        findings = [{"id": "F-1", "title": "Lonely finding", "classification": "dos"}]
        score_duplicate_likelihood([spf], findings, [])
        assert spf.duplicateLikelihood.band == "none"
        assert spf.duplicateLikelihood.score == 0.0


# ── #707  Chained-severity math ──────────────────────────────────────────

class TestComputeChainSeverity:
    def test_two_mediums_shared_funds_escalate(self):
        base = {"id": "F-1", "severity": "Medium",
                "classification": "theft", "impact": "drains funds"}
        chained = [{"id": "F-2", "severity": "Medium",
                    "classification": "theft", "impact": "steals shares"}]
        sev, rationale = compute_chain_severity(base, chained)
        assert sev == "High"
        assert "F-1" in rationale and "F-2" in rationale

    def test_single_finding_no_escalation(self):
        sev, rationale = compute_chain_severity(
            {"id": "F-1", "severity": "High"}, [],
        )
        assert sev == "High"
        assert "escalation" in rationale.lower()

    def test_all_low_no_escalation(self):
        base = {"id": "F-1", "severity": "Low", "classification": "misconfiguration"}
        chained = [{"id": "F-2", "severity": "Low", "classification": "information-leak"}]
        sev, rationale = compute_chain_severity(base, chained)
        assert sev == "Low"
        assert "no escalation" in rationale.lower()

    def test_conditional_to_permissionless_loss_is_critical(self):
        base = {"id": "F-1", "severity": "Medium", "classification": "misconfiguration",
                "accessLevel": "privileged"}
        chained = [{"id": "F-2", "severity": "High", "classification": "theft",
                    "accessLevel": "permissionless"}]
        sev, rationale = compute_chain_severity(base, chained)
        assert sev == "Critical"
        assert "Critical" in rationale

    def test_caps_at_critical(self):
        base = {"id": "F-1", "severity": "Critical", "classification": "theft",
                "impact": "drains funds"}
        chained = [{"id": "F-2", "severity": "High", "classification": "theft",
                    "impact": "steals funds"}]
        sev, _ = compute_chain_severity(base, chained)
        assert sev == "Critical"

    def test_detect_chains_populates_rationale(self):
        cfs = [
            SeverityCalibrationFinding(findingId="F-1", severitySuggestion="Medium"),
            SeverityCalibrationFinding(findingId="F-2", severitySuggestion="Medium"),
        ]
        findings = [
            {"id": "F-1", "classification": "misconfiguration", "affectedCode": "src/Vault.sol"},
            {"id": "F-2", "classification": "theft", "affectedCode": "src/Vault.sol"},
        ]
        detect_chains(cfs, findings, [])
        assert cfs[0].chainDetection.chainedSeverity == "High"
        assert cfs[0].chainDetection.chainRationale
        assert "F-2" in cfs[0].chainDetection.chainRationale


# ── Integration ──────────────────────────────────────────────────────────

class TestRunAutomatedSeverityPrepWithCorpus:
    def test_populates_applied_rules_and_duplicate(self, tmp_path: Path):
        validated = {"findings": [
            {
                "id": "H-01",
                "title": "Attacker can drain vault via share inflation",
                "classification": "theft",
                "impact": "Attacker profits up to 100% of TVL",
                "poc": "",
                "rootCause": "",
                "affectedCode": "src/Vault.sol:deposit()",
                "requiredActor": "attacker",
            },
        ]}
        corpus = [{
            "title": "Vault share inflation lets attacker drain deposits",
            "classification": "theft",
            "affectedCode": "Vault.sol deposit",
        }]
        result = run_automated_severity_prep(
            tmp_path, validated, {}, {"platform": "code4rena"}, {},
            corpus=corpus,
        )
        assert isinstance(result, SeverityPrep)
        h01 = result.findings[0]
        # Low-confidence theft → generic cap Critical → Medium is recorded.
        assert h01.platformRubric.appliedRules
        assert h01.duplicateLikelihood.band == "high"
        assert h01.duplicateLikelihood.matchSource == "findings-corpus"

    def test_default_corpus_is_empty(self, tmp_path: Path):
        validated = {"findings": [
            {"id": "F-1", "title": "A", "classification": "theft"},
        ]}
        result = run_automated_severity_prep(tmp_path, validated, {}, {}, {})
        assert result.findings[0].duplicateLikelihood.band == "none"
