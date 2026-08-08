"""Tests for Phase 7A — Automated Severity Prep."""

from __future__ import annotations

import json
from pathlib import Path

from audit_core.models import (
    ConfidenceScore,
    SeverityPrep,
    SeverityPrepFinding,
)
from audit_core.phases.p7_severity_triage.automated_severity_prep import (
    _CANTINA_LI_GRID,
    PLATFORM_RULES,
    _corroborate_economic_paths,
    _detect_chainable,
    _finding_dup_signals,
    _infer_access_level,
    _infer_scope,
    _map_platform_severity,
    apply_platform_rubric,
    categorise_impact,
    is_gradeable,
    lookup_platform_rubric,
    prefill_triage,
    resolve_confidence,
    run_automated_severity_prep,
    score_confidence,
    score_duplicate_likelihood,
)

# ── Sample data ──────────────────────────────────────────────────────────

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
            # "anyone", not "attacker": this finding IS permissionless, and
            # `_extract_actor` defaults to "attacker", so that word carries no
            # information about whether privilege is required.
            "requiredActor": "anyone",
        },
        {
            "id": "H-02",
            "title": "Admin can freeze all user funds permanently",
            "classification": "permanent-freeze",
            "impact": "All user funds permanently locked",
            "poc": "",
            "rootCause": "setPaused has no timelock and no unpause path",
            "affectedCode": "src/Vault.sol:setPaused()",
            "requiredActor": "admin",
            "actorTrustLevel": "trusted",
            "privilegeFlag": "trusted",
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
        {
            "id": "M-02",
            "title": "Trust model violated by unrestricted setFee",
            "classification": "trust-violation",
            "impact": "Users not warned about fee changes",
            "poc": "",
            "rootCause": "No access control on setFee",
            "affectedCode": "",
        },
    ]
}

SAMPLE_TEST_RESULTS = {
    "violations": [
        {
            "property": "invariant_no_drain",
            "findingId": "V-001",
        },
    ]
}

SAMPLE_SCOPE = {
    "platform": "code4rena",
    "target": {
        "tvl": "$50M",
    },
    "chains": [
        {"name": "ethereum", "gasPrice": "30 gwei"},
    ],
}

SAMPLE_THREAT_MODEL = {
    "trustBoundaries": [
        {"name": "admin"},
    ],
    "assumptions": [
        "Admin is trusted to not act maliciously",
    ],
}


# ── 7A.1  Impact Categorisation ─────────────────────────────────────────

class TestCategoriseImpact:
    def test_theft_mapping(self):
        findings = [{"id": "F-1", "title": "Drain vault", "classification": "theft"}]
        result = categorise_impact(findings)
        assert len(result) == 1
        assert result[0].impactCategory == "User fund theft (permissionless)"
        assert result[0].typicalSeverity == "Critical"

    def test_privileged_theft_downgrade(self):
        findings = [{
            "id": "F-1", "title": "Admin steals", "classification": "theft",
            "privilegeFlag": "trusted", "actorTrustLevel": "trusted",
        }]
        result = categorise_impact(findings)
        assert result[0].impactCategory == "User fund theft (privileged)"
        assert result[0].typicalSeverity == "Medium"

    def test_insolvency_mapping(self):
        findings = [{"id": "F-1", "title": "Bad debt", "classification": "insolvency"}]
        result = categorise_impact(findings)
        assert result[0].impactCategory == "Insolvency / bad debt"
        assert result[0].typicalSeverity == "High"

    def test_permanent_freeze_mapping(self):
        findings = [{"id": "F-1", "title": "Funds locked", "classification": "permanent-freeze"}]
        result = categorise_impact(findings)
        assert result[0].impactCategory == "Permanent fund freeze"
        assert result[0].typicalSeverity == "High"

    def test_temporary_freeze_mapping(self):
        findings = [{"id": "F-1", "title": "Pause", "classification": "temporary-freeze"}]
        result = categorise_impact(findings)
        assert result[0].impactCategory == "Temporary fund freeze"
        assert result[0].typicalSeverity == "Medium"

    def test_dilution_mapping(self):
        findings = [{"id": "F-1", "title": "Shares diluted", "classification": "dilution"}]
        result = categorise_impact(findings)
        assert result[0].impactCategory == "Dilution / unfair redemption"
        assert result[0].typicalSeverity == "Medium"

    def test_oracle_abuse_mapping(self):
        findings = [{"id": "F-1", "title": "Stale oracle", "classification": "oracle-abuse"}]
        result = categorise_impact(findings)
        assert result[0].impactCategory == "Oracle abuse"
        assert result[0].typicalSeverity == "Medium"

    def test_dos_mapping(self):
        findings = [{"id": "F-1", "title": "DoS", "classification": "dos"}]
        result = categorise_impact(findings)
        assert result[0].impactCategory == "Loss of liveness (DoS)"
        assert result[0].typicalSeverity == "Medium"

    def test_governance_capture_mapping(self):
        findings = [{"id": "F-1", "title": "Vote manipulation", "classification": "governance-capture"}]
        result = categorise_impact(findings)
        assert result[0].impactCategory == "Governance capture"
        assert result[0].typicalSeverity == "High"

    def test_replay_mapping(self):
        findings = [{"id": "F-1", "title": "Double spend", "classification": "replay"}]
        result = categorise_impact(findings)
        assert result[0].impactCategory == "Replay / double-spend"
        assert result[0].typicalSeverity == "High"

    def test_misconfiguration_mapping(self):
        findings = [{"id": "F-1", "title": "Bad param", "classification": "misconfiguration"}]
        result = categorise_impact(findings)
        assert result[0].impactCategory == "Misconfiguration risk"
        assert result[0].typicalSeverity == "Low"

    def test_trust_violation_mapping(self):
        findings = [{"id": "F-1", "title": "Trust broken", "classification": "trust-violation"}]
        result = categorise_impact(findings)
        assert result[0].impactCategory == "Trust model violation"
        assert result[0].typicalSeverity == "Medium"

    def test_information_leak_mapping(self):
        findings = [{"id": "F-1", "title": "Data exposed", "classification": "information-leak"}]
        result = categorise_impact(findings)
        assert result[0].impactCategory == "Information leakage"
        assert result[0].typicalSeverity == "Low"

    def test_unknown_classification(self):
        findings = [{"id": "F-1", "title": "Something", "classification": "unknown-thing"}]
        result = categorise_impact(findings)
        assert result[0].impactCategory == ""
        assert result[0].typicalSeverity == ""

    def test_empty_classification(self):
        findings = [{"id": "F-1", "title": "No class", "classification": ""}]
        result = categorise_impact(findings)
        assert result[0].impactCategory == ""

    def test_suggested_classification_fallback(self):
        findings = [{"id": "F-1", "title": "Drain", "suggestedClassification": "theft"}]
        result = categorise_impact(findings)
        assert result[0].impactCategory == "User fund theft (permissionless)"

    def test_empty_findings_list(self):
        result = categorise_impact([])
        assert result == []

    def test_preserves_finding_id_and_title(self):
        findings = [{"id": "MY-ID", "title": "My Title", "classification": "theft"}]
        result = categorise_impact(findings)
        assert result[0].findingId == "MY-ID"
        assert result[0].title == "My Title"

    def test_candidate_id_fallback(self):
        findings = [{"candidateId": "CAND-001", "title": "Test", "classification": "dos"}]
        result = categorise_impact(findings)
        assert result[0].findingId == "CAND-001"


class TestThreatModelImpactFloor:
    # #1964: impact is calibrated up to the value/actor at risk under the threat
    # model, not anchored to whether a PoC was authored.
    THREAT_MODEL = {
        "environmentAssumptions": [{
            "assumption": "MagicSpend paymaster balance accounting is correct",
            "breakageConsequence": "attacker can drain the paymaster deposit",
            "enforcedInCode": False,
        }],
    }

    def test_floor_raises_typical_severity(self):
        # A "dos"-classified finding (typical Medium) that violates a fund-loss
        # assumption is floored to High.
        findings = [{"id": "F-1", "title": "MagicSpend balance underflow",
                     "classification": "dos",
                     "impact": "paymaster deposit drained"}]
        result = categorise_impact(findings, self.THREAT_MODEL)
        assert result[0].impactFloor == "High"
        assert result[0].typicalSeverity == "High"     # raised from Medium

    def test_no_floor_without_threat_model(self):
        findings = [{"id": "F-1", "title": "x", "classification": "dos",
                     "impact": "paymaster deposit drained"}]
        result = categorise_impact(findings)          # no threat model
        assert result[0].impactFloor == ""
        assert result[0].typicalSeverity == "Medium"

    def test_floor_never_lowers(self):
        # A theft finding (Critical) is not lowered by a mere High floor.
        findings = [{"id": "F-1", "title": "drain", "classification": "theft",
                     "impact": "attacker drains everything"}]
        result = categorise_impact(findings, self.THREAT_MODEL)
        assert result[0].typicalSeverity == "Critical"

    def test_floor_suppresses_low_confidence_cap(self):
        # #1964: the low-confidence (no-PoC) cap must NOT drop a threat-floored
        # High to Medium.
        capped, rules = apply_platform_rubric(
            "High", "permissionless", "protocol-wide", "low",
            has_poc=False, impact_category="dos", platform="code4rena",
            impact_floor="High",
        )
        assert capped == "High"
        assert not any("Low confidence caps" in r for r in rules)

    def test_no_floor_still_caps_low_confidence(self):
        # Regression guard: without a floor the low-confidence cap still fires, so
        # the grade drops below High (code4rena then further collapses to QA).
        capped, rules = apply_platform_rubric(
            "High", "permissionless", "protocol-wide", "low",
            has_poc=False, impact_category="dos", platform="code4rena",
        )
        assert capped != "High"
        assert any("Low confidence caps" in r for r in rules)

    def test_floor_suppresses_immunefi_no_poc_cap(self):
        capped, _ = apply_platform_rubric(
            "High", "permissionless", "protocol-wide", "high",
            has_poc=False, impact_category="dos", platform="immunefi",
            impact_floor="High",
        )
        assert capped == "High"

    def test_multiple_findings(self):
        findings = [
            {"id": "F-1", "title": "A", "classification": "theft"},
            {"id": "F-2", "title": "B", "classification": "dos"},
            {"id": "F-3", "title": "C", "classification": "misconfiguration"},
        ]
        result = categorise_impact(findings)
        assert len(result) == 3
        assert result[0].typicalSeverity == "Critical"
        assert result[1].typicalSeverity == "Medium"
        assert result[2].typicalSeverity == "Low"


# ── Access level inference ───────────────────────────────────────────────

class TestInferAccessLevel:
    def test_privileged_flag(self):
        assert _infer_access_level({"privilegeFlag": "trusted"}) == "privileged"

    def test_untrusted_flag(self):
        assert _infer_access_level({"privilegeFlag": "untrusted"}) == "permissionless"

    def test_trusted_actor_level(self):
        assert _infer_access_level({"actorTrustLevel": "trusted"}) == "privileged"

    def test_restricted_trusted(self):
        assert _infer_access_level({"actorTrustLevel": "restricted-trusted"}) == "privileged"

    def test_admin_actor(self):
        assert _infer_access_level({"requiredActor": "admin"}) == "privileged"

    def test_attacker_actor_is_not_evidence_of_permissionlessness(self):
        """"attacker" is the generic word for whoever mounts the attack, and
        p6's `_extract_actor` DEFAULTS to it — so treating it as permissionless
        mislabelled every finding with no identified actor."""
        assert _infer_access_level({"requiredActor": "attacker"}) == "unknown"

    def test_conditional_preconditions(self):
        assert _infer_access_level({"conditions": "requires specific market state"}) == "conditional"

    def test_conditional_list(self):
        assert _infer_access_level({"preconditions": ["requires oracle failure"]}) == "conditional"

    def test_empty_defaults_to_unknown_not_permissionless(self):
        """`permissionless` was the fallback for a finding with NO access signal
        — the severity-INFLATING direction. An unknown actor was reported as
        "anyone can do this", which defeated every rubric that caps role-gated
        findings. Absence of evidence is not evidence of permissionlessness."""
        assert _infer_access_level({}) == "unknown"


# ── Scope inference ──────────────────────────────────────────────────────

class TestInferScope:
    def test_theft_protocol_wide(self):
        assert _infer_scope("theft", {}) == "protocol-wide"

    def test_insolvency_protocol_wide(self):
        assert _infer_scope("insolvency", {}) == "protocol-wide"

    def test_dos_multi_user(self):
        assert _infer_scope("dos", {}) == "multi-user"

    def test_impact_single_user(self):
        assert _infer_scope("dos", {"impact": "single user affected"}) == "single-user"

    def test_impact_protocol_wide_keyword(self):
        assert _infer_scope("dos", {"impact": "all users lose funds"}) == "protocol-wide"

    def test_misconfiguration_multi_user(self):
        assert _infer_scope("misconfiguration", {}) == "multi-user"


# ── 7A.2  Triage Pre-Fill ───────────────────────────────────────────────

class TestPrefillTriage:
    def _make_spf(self, finding_id="F-1", access="permissionless", scope="protocol-wide"):
        return SeverityPrepFinding(
            findingId=finding_id, accessLevel=access, scope=scope,
        )

    def test_permissionless(self):
        spf = self._make_spf(access="permissionless")
        prefill_triage([spf], [{"id": "F-1", "classification": "theft"}])
        assert spf.triagePreFill.permissionless is True

    def test_privileged_not_permissionless(self):
        spf = self._make_spf(access="privileged")
        prefill_triage([spf], [{"id": "F-1", "classification": "theft"}])
        assert spf.triagePreFill.permissionless is False

    def test_realistic_with_poc(self):
        spf = self._make_spf()
        prefill_triage([spf], [{"id": "F-1", "classification": "theft", "poc": "test code"}])
        assert spf.triagePreFill.realistic is True

    def test_not_realistic_without_poc(self):
        spf = self._make_spf()
        prefill_triage([spf], [{"id": "F-1", "classification": "theft", "poc": ""}])
        assert spf.triagePreFill.realistic is False

    def test_protocol_wide_theft(self):
        spf = self._make_spf()
        prefill_triage([spf], [{"id": "F-1", "classification": "theft"}])
        assert spf.triagePreFill.protocolWide is True

    def test_not_protocol_wide_dos(self):
        spf = self._make_spf(scope="multi-user")
        prefill_triage([spf], [{"id": "F-1", "classification": "dos"}])
        assert spf.triagePreFill.protocolWide is False

    def test_permanent_freeze(self):
        spf = self._make_spf()
        prefill_triage([spf], [{"id": "F-1", "classification": "permanent-freeze"}])
        assert spf.triagePreFill.permanent is True

    def test_not_permanent_dos(self):
        spf = self._make_spf()
        prefill_triage([spf], [{"id": "F-1", "classification": "dos"}])
        assert spf.triagePreFill.permanent is False

    def test_direct_theft(self):
        spf = self._make_spf()
        prefill_triage([spf], [{"id": "F-1", "classification": "theft"}])
        assert spf.triagePreFill.directTheft is True

    def test_not_direct_theft_dos(self):
        spf = self._make_spf()
        prefill_triage([spf], [{"id": "F-1", "classification": "dos"}])
        assert spf.triagePreFill.directTheft is False

    def test_violates_assumptions(self):
        spf = self._make_spf()
        prefill_triage([spf], [{"id": "F-1", "classification": "trust-violation"}])
        assert spf.triagePreFill.violatesAssumptions is True

    def test_not_violates_assumptions_theft(self):
        spf = self._make_spf()
        prefill_triage([spf], [{"id": "F-1", "classification": "theft"}])
        assert spf.triagePreFill.violatesAssumptions is False

    def test_empty_findings(self):
        prefill_triage([], [])  # should not crash

    def test_unmatched_id_defaults(self):
        spf = self._make_spf(finding_id="MISSING")
        prefill_triage([spf], [{"id": "OTHER", "classification": "theft"}])
        assert spf.triagePreFill.permissionless is True  # from access level
        assert spf.triagePreFill.realistic is False  # no orig data


# ── Chainable detection ──────────────────────────────────────────────────

class TestDetectChainable:
    def test_shared_code_refs(self):
        spf1 = SeverityPrepFinding(findingId="F-1")
        spf2 = SeverityPrepFinding(findingId="F-2")
        findings = [
            {"id": "F-1", "affectedCode": "src/Vault.sol:deposit()"},
            {"id": "F-2", "affectedCode": "src/Vault.sol:withdraw()"},
        ]
        _detect_chainable([spf1, spf2], findings)
        assert spf1.triagePreFill.chainable is True
        assert spf2.triagePreFill.chainable is True

    def test_no_shared_refs(self):
        spf1 = SeverityPrepFinding(findingId="F-1")
        spf2 = SeverityPrepFinding(findingId="F-2")
        findings = [
            {"id": "F-1", "affectedCode": "src/Vault.sol:deposit()"},
            {"id": "F-2", "affectedCode": "src/Token.sol:transfer()"},
        ]
        _detect_chainable([spf1, spf2], findings)
        assert spf1.triagePreFill.chainable is False
        assert spf2.triagePreFill.chainable is False

    def test_no_affected_code(self):
        spf1 = SeverityPrepFinding(findingId="F-1")
        findings = [{"id": "F-1"}]
        _detect_chainable([spf1], findings)
        assert spf1.triagePreFill.chainable is False

    def test_chainable_from_shared_call_sequence(self):
        # chainability draws on rich_tokens (callSequence/rootCause/…), not the
        # nonexistent affectedCode field, so findings sharing only a call site
        # still chain. (#1181)
        spf1 = SeverityPrepFinding(findingId="F-1")
        spf2 = SeverityPrepFinding(findingId="F-2")
        findings = [
            {"id": "F-1", "title": "reentrancy", "callSequence": ["VaultManager.withdraw"]},
            {"id": "F-2", "title": "overflow", "callSequence": ["VaultManager.withdraw"]},
        ]
        _detect_chainable([spf1, spf2], findings)
        assert spf1.triagePreFill.chainable is True
        assert spf2.triagePreFill.chainable is True

    def test_economic_path_corroborates_chainable(self):
        # A finding a *profitable* economic path (6.8) rests on is marked
        # chainable so the p7B escalation treats it as chain-corroborated.
        spf1 = SeverityPrepFinding(findingId="F-1")
        spf2 = SeverityPrepFinding(findingId="F-2")
        economic_paths = {"paths": [
            {"profitable": True, "crossRefs": ["F-1"]},
            {"profitable": False, "crossRefs": ["F-2"]},
        ]}
        _corroborate_economic_paths([spf1, spf2], economic_paths)
        assert spf1.triagePreFill.chainable is True
        # F-2 is only referenced by a non-profitable path → not corroborated.
        assert spf2.triagePreFill.chainable is False

    def test_economic_path_corroboration_is_additive_only(self):
        # No profitable path referencing this finding → chainable untouched.
        spf1 = SeverityPrepFinding(findingId="F-1")
        _corroborate_economic_paths([spf1], {"paths": []})
        assert spf1.triagePreFill.chainable is False

    def test_prefill_triage_preserves_preset_chainable(self):
        # #1751 — prefill_triage must not clobber a chainable already set True by
        # an earlier pass (e.g. _corroborate_economic_paths). The old
        # `chainable = False` reset erased it before serialization; with the reset
        # gone the pre-set True survives (and _detect_chainable is additive-only).
        spf = SeverityPrepFinding(findingId="F-1", accessLevel="permissionless")
        spf.triagePreFill.chainable = True
        prefill_triage([spf], [{"id": "F-1", "classification": "theft"}])
        assert spf.triagePreFill.chainable is True

    def test_single_finding_not_chainable(self):
        spf1 = SeverityPrepFinding(findingId="F-1")
        findings = [{"id": "F-1", "affectedCode": "src/Vault.sol:deposit()"}]
        _detect_chainable([spf1], findings)
        assert spf1.triagePreFill.chainable is False

    def test_short_tokens_ignored(self):
        """Tokens of 3 chars or less should not trigger chainability."""
        spf1 = SeverityPrepFinding(findingId="F-1")
        spf2 = SeverityPrepFinding(findingId="F-2")
        findings = [
            {"id": "F-1", "affectedCode": "src/A.sol"},
            {"id": "F-2", "affectedCode": "lib/A.sol"},
        ]
        _detect_chainable([spf1, spf2], findings)
        # "src" and "sol" are 3 chars → ignored, "A" is 1 char → ignored
        assert spf1.triagePreFill.chainable is False


# ── 7A.3  Confidence Auto-Score ─────────────────────────────────────────

class TestScoreConfidence:
    def test_all_signals_high(self):
        spf = SeverityPrepFinding(findingId="F-1")
        findings = [{
            "id": "F-1", "poc": "code", "rootCause": "bug", "impact": "steals 100%",
        }]
        score_confidence([spf], findings)
        assert spf.confidenceScore.hasPoc is True
        assert spf.confidenceScore.rootCauseVerified is True
        assert spf.confidenceScore.impactQuantified is True
        assert spf.confidenceScore.autoConfidence == "high"

    def test_two_signals_medium(self):
        spf = SeverityPrepFinding(findingId="F-1")
        findings = [{
            "id": "F-1", "poc": "code", "rootCause": "bug", "impact": "some impact",
        }]
        score_confidence([spf], findings)
        assert spf.confidenceScore.hasPoc is True
        assert spf.confidenceScore.rootCauseVerified is True
        assert spf.confidenceScore.impactQuantified is False
        assert spf.confidenceScore.autoConfidence == "medium"

    def test_one_signal_low(self):
        spf = SeverityPrepFinding(findingId="F-1")
        findings = [{
            "id": "F-1", "poc": "", "rootCause": "bug", "impact": "unclear",
        }]
        score_confidence([spf], findings)
        assert spf.confidenceScore.autoConfidence == "low"

    def test_zero_signals_low(self):
        spf = SeverityPrepFinding(findingId="F-1")
        findings = [{"id": "F-1", "poc": "", "rootCause": "", "impact": ""}]
        score_confidence([spf], findings)
        assert spf.confidenceScore.autoConfidence == "low"

    def test_impact_with_percent(self):
        spf = SeverityPrepFinding(findingId="F-1")
        findings = [{"id": "F-1", "poc": "", "rootCause": "", "impact": "50% of funds"}]
        score_confidence([spf], findings)
        assert spf.confidenceScore.impactQuantified is True

    def test_structural_numbers_are_not_quantified(self):
        # bare digits in ERC/EIP names, line refs, step counts are not loss
        # magnitudes and must not set impactQuantified. (#1190)
        for txt in ("reentrancy in ERC4626 vault at L42", "2-step init flaw",
                    "missing check per EIP-1967"):
            spf = SeverityPrepFinding(findingId="F-1")
            score_confidence([spf], [{"id": "F-1", "impact": txt}])
            assert spf.confidenceScore.impactQuantified is False, txt

    def test_currency_and_unit_magnitudes_are_quantified(self):
        for txt in ("attacker drains $5,000,000", "loses 1000 USDC", "up to 30% of TVL"):
            spf = SeverityPrepFinding(findingId="F-1")
            score_confidence([spf], [{"id": "F-1", "impact": txt}])
            assert spf.confidenceScore.impactQuantified is True, txt

    def test_impact_with_number(self):
        spf = SeverityPrepFinding(findingId="F-1")
        findings = [{"id": "F-1", "poc": "", "rootCause": "", "impact": "steals 1000 tokens"}]
        score_confidence([spf], findings)
        assert spf.confidenceScore.impactQuantified is True

    def test_missing_finding_defaults_low(self):
        spf = SeverityPrepFinding(findingId="MISSING")
        score_confidence([spf], [])
        assert spf.confidenceScore.autoConfidence == "low"

    def test_empty_list(self):
        score_confidence([], [])  # should not crash

    def test_attaches_calibrated_confidence(self):
        # #1301 — 7A.3 attaches a calibrated, propagating confidence alongside
        # the coarse signal-count auto-score. A finding p5 reproduced AND p6
        # found profitable outranks a lone detector hit; low-confidence findings
        # are flagged for review.
        strong = SeverityPrepFinding(findingId="F-strong")
        weak = SeverityPrepFinding(findingId="F-weak")
        findings = [
            {
                "id": "F-strong", "sourcePhase": "p3_automated_triage",
                "economics": {"profitable": True, "notes": "flash-loan drain"},
            },
            {"id": "F-weak", "sourcePhase": "p3_automated_triage"},
        ]
        test_results = {
            "violations": [{"property": "inv_solvent", "findingId": "F-strong"}],
        }
        score_confidence([strong, weak], findings, test_results)

        assert strong.confidence.band == "high"
        assert strong.confidence.value > weak.confidence.value
        assert strong.confidence.detection > 0
        assert strong.confidence.validation == 1.0
        assert strong.confidence.economic > 0
        assert weak.confidence.band == "low"
        assert weak.confidence.flaggedForReview is True

    def test_calibrated_override_on_finding_wins(self):
        spf = SeverityPrepFinding(findingId="F-1")
        score_confidence(
            [spf], [{"id": "F-1", "confidenceOverride": 0.9}],
        )
        assert spf.confidence.overridden is True
        assert spf.confidence.band == "high"


# ── #1263  p5 reproduction corroborates hasPoc / realistic ───────────────

class TestP5Corroboration:
    """severity-prep must read test-results.json, not just load it. A p5
    reproduction (violation tagged with the finding id) corroborates
    hasPoc/realistic; absent one, they are not fabricated; and when p5 did not
    run at all the phase degrades to the intrinsic PoC signal."""

    def test_reproduced_sets_realistic_without_intrinsic_poc(self):
        # No intrinsic PoC prose, but p5 reproduced the exploit → realistic.
        spf = SeverityPrepFinding(findingId="F-1", accessLevel="permissionless")
        findings = [{"id": "F-1", "classification": "theft", "poc": ""}]
        test_results = {"violations": [{"property": "inv_no_drain", "findingId": "F-1"}]}
        prefill_triage([spf], findings, test_results)
        assert spf.triagePreFill.realistic is True

    def test_reproduced_sets_haspoc_in_confidence(self):
        # hasPoc is set from the p5 reproduction even with empty PoC prose.
        spf = SeverityPrepFinding(findingId="F-1")
        findings = [{"id": "F-1", "poc": "", "rootCause": "", "impact": ""}]
        test_results = {"violations": [{"findingId": "F-1"}]}
        score_confidence([spf], findings, test_results)
        assert spf.confidenceScore.hasPoc is True

    def test_haspoc_not_fabricated_without_corroboration(self):
        # p5 ran, but its violation belongs to a different finding → this
        # finding, with no intrinsic PoC, is not asserted PoC-backed/realistic.
        findings = [{"id": "F-1", "poc": "", "rootCause": "", "impact": ""}]
        test_results = {"violations": [{"findingId": "OTHER"}]}

        spf = SeverityPrepFinding(findingId="F-1")
        score_confidence([spf], findings, test_results)
        assert spf.confidenceScore.hasPoc is False

        spf2 = SeverityPrepFinding(findingId="F-1", accessLevel="permissionless")
        prefill_triage([spf2], findings, test_results)
        assert spf2.triagePreFill.realistic is False

    def test_empty_test_results_degrades_to_intrinsic_poc(self):
        # p5 did not run: a finding with a real PoC stays realistic, not
        # downgraded. Both {} and None must degrade gracefully.
        findings = [{
            "id": "F-1", "classification": "theft",
            "poc": {"file": "test/Exploit.t.sol", "command": "forge test"},
        }]
        for tr in ({}, None):
            spf = SeverityPrepFinding(findingId="F-1", accessLevel="permissionless")
            prefill_triage([spf], findings, tr)
            assert spf.triagePreFill.realistic is True, tr

    def test_failing_testrun_corroborates(self):
        # Producers that record the reproduction on a failing testRun (rather
        # than a violation entry) also corroborate.
        spf = SeverityPrepFinding(findingId="F-7")
        findings = [{"id": "F-7", "poc": "", "rootCause": "", "impact": ""}]
        test_results = {"testRuns": [{"findingId": "F-7", "result": "fail"}]}
        score_confidence([spf], findings, test_results)
        assert spf.confidenceScore.hasPoc is True

    def test_orchestrator_threads_test_results(self, tmp_path: Path):
        # End-to-end: a finding with no intrinsic PoC gets hasPoc/realistic from
        # a p5 reproduction routed through the orchestrator (the loaded-but-
        # unused test_results is now actually read).
        data = {"findings": [{
            "id": "F-9", "title": "Drain", "classification": "theft",
            "impact": "steals $5,000,000", "rootCause": "bad accounting", "poc": "",
        }]}
        test_results = {"violations": [{"property": "inv", "findingId": "F-9"}]}
        result = run_automated_severity_prep(
            tmp_path, data, test_results, {"platform": "code4rena"}, {},
        )
        f9 = result.findings[0]
        assert f9.confidenceScore.hasPoc is True
        assert f9.triagePreFill.realistic is True


# ── #1273  threat model informs severity/confidence ─────────────────────

class TestThreatModelInformsSeverity:
    """severity-prep must READ the threaded p2 threat model, not just load it
    (#1273). A finding that crosses a high-risk trust boundary or violates an
    unenforced environment assumption has its confidence corroborated and answers
    the 'violates assumptions?' triage question yes; without the threat model it
    degrades unchanged."""

    # realistic p2-shaped threat-model.json (cf. p2 environment_audit /
    # trust_boundaries emitters): an unenforced assumption + a high-risk boundary
    # on the oracle locus.
    THREAT_MODEL = {
        "environmentAssumptions": [
            {
                "assumption": "Oracle price freshness is validated before use",
                "enforcedInCode": False,
                "enforcementLocation": "",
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
        "topBugClasses": [
            {"bugClass": "oracle manipulation", "rationale": "single price source"},
        ],
    }

    # a finding on the oracle locus with exactly two intrinsic confidence signals
    # (PoC + rootCause; impact is NOT numerically quantified).
    ORACLE_FINDING = {
        "id": "F-1",
        "classification": "oracle-abuse",
        "title": "Stale oracle price used in liquidation",
        "rootCause": "getPrice lacks a staleness check",
        "impact": "users liquidated unfairly",
        "poc": "function test_stale() {}",
    }

    def test_confidence_lifted_by_threat_model(self):
        # Two intrinsic signals → medium; threat corroboration adds one → high.
        spf = SeverityPrepFinding(findingId="F-1")
        score_confidence([spf], [self.ORACLE_FINDING], None, self.THREAT_MODEL)
        assert spf.confidenceScore.autoConfidence == "high"

    def test_confidence_unchanged_without_threat_model(self):
        # No threat model → the finding stays at its intrinsic two-signal band.
        spf = SeverityPrepFinding(findingId="F-1")
        score_confidence([spf], [self.ORACLE_FINDING], None, {})
        assert spf.confidenceScore.autoConfidence == "medium"

    def test_violates_assumptions_set_by_threat_model(self):
        # oracle-abuse is not a trust-violation classification, so the flag is set
        # only because the finding maps to the unenforced assumption / boundary.
        spf = SeverityPrepFinding(findingId="F-1", accessLevel="permissionless")
        prefill_triage([spf], [self.ORACLE_FINDING], None, self.THREAT_MODEL)
        assert spf.triagePreFill.violatesAssumptions is True

    def test_violates_assumptions_unset_without_threat_model(self):
        spf = SeverityPrepFinding(findingId="F-1", accessLevel="permissionless")
        prefill_triage([spf], [self.ORACLE_FINDING], None, {})
        assert spf.triagePreFill.violatesAssumptions is False

    def test_unrelated_finding_not_matched(self):
        # A finding on a different locus must not be swept up by the threat model.
        unrelated = {
            "id": "F-2", "classification": "misconfiguration",
            "title": "Missing zero-address check in constructor",
            "rootCause": "no validation", "impact": "constructor bricked", "poc": "",
        }
        spf = SeverityPrepFinding(findingId="F-2", accessLevel="permissionless")
        prefill_triage([spf], [unrelated], None, self.THREAT_MODEL)
        assert spf.triagePreFill.violatesAssumptions is False

    def test_orchestrator_threads_threat_model(self, tmp_path: Path):
        # End-to-end: the loaded-but-unused threat_model is now actually read, so
        # the oracle finding's confidence is lifted through the orchestrator and
        # degrades to the intrinsic band when the threat model is empty.
        data = {"findings": [self.ORACLE_FINDING]}
        with_tm = run_automated_severity_prep(
            tmp_path, data, {}, {"platform": "code4rena"}, self.THREAT_MODEL,
        )
        without_tm = run_automated_severity_prep(
            tmp_path, data, {}, {"platform": "code4rena"}, {},
        )
        assert with_tm.findings[0].confidenceScore.autoConfidence == "high"
        assert without_tm.findings[0].confidenceScore.autoConfidence == "medium"
        assert with_tm.findings[0].triagePreFill.violatesAssumptions is True
        assert without_tm.findings[0].triagePreFill.violatesAssumptions is False


# ── 7A.4  Platform Rubric Lookup ────────────────────────────────────────

class TestLookupPlatformRubric:
    def test_code4rena_platform(self):
        spf = SeverityPrepFinding(
            findingId="F-1", typicalSeverity="Critical",
            accessLevel="permissionless", scope="protocol-wide",
            confidenceScore=ConfidenceScore(autoConfidence="high"),
        )
        lookup_platform_rubric([spf], {"platform": "code4rena"})
        assert spf.platformRubric.platform == "code4rena"
        # Code4rena has no Critical tier — the top bucket is High (#1188).
        assert spf.platformRubric.suggestedSeverity == "High"
        assert "Code4rena" in spf.platformRubric.rubricNotes

    def test_sherlock_platform(self):
        spf = SeverityPrepFinding(
            findingId="F-1", typicalSeverity="Critical",
            accessLevel="permissionless", scope="protocol-wide",
            confidenceScore=ConfidenceScore(autoConfidence="high"),
        )
        lookup_platform_rubric([spf], {"platform": "sherlock"})
        assert spf.platformRubric.platform == "sherlock"
        assert "Sherlock" in spf.platformRubric.rubricNotes

    def test_immunefi_platform(self):
        spf = SeverityPrepFinding(
            findingId="F-1", typicalSeverity="High",
            accessLevel="permissionless", scope="multi-user",
            confidenceScore=ConfidenceScore(autoConfidence="high"),
        )
        lookup_platform_rubric([spf], {"platform": "immunefi"})
        assert spf.platformRubric.platform == "immunefi"
        assert "Immunefi" in spf.platformRubric.rubricNotes

    def test_private_platform(self):
        spf = SeverityPrepFinding(
            findingId="F-1", typicalSeverity="Medium",
            accessLevel="permissionless", scope="multi-user",
            confidenceScore=ConfidenceScore(autoConfidence="high"),
        )
        lookup_platform_rubric([spf], {"platform": "private"})
        assert spf.platformRubric.platform == "private"

    def test_c4_alias(self):
        spf = SeverityPrepFinding(
            findingId="F-1", typicalSeverity="High",
            accessLevel="permissionless", scope="protocol-wide",
            confidenceScore=ConfidenceScore(autoConfidence="high"),
        )
        lookup_platform_rubric([spf], {"platform": "c4"})
        assert spf.platformRubric.platform == "code4rena"

    def test_cantina_distinct_platform(self):
        # Cantina is its own platform now (no longer aliased to code4rena).
        spf = SeverityPrepFinding(
            findingId="F-1", typicalSeverity="High",
            accessLevel="permissionless", scope="protocol-wide",
            confidenceScore=ConfidenceScore(autoConfidence="high"),
        )
        lookup_platform_rubric([spf], {"platform": "cantina"})
        assert spf.platformRubric.platform == "cantina"

    def test_unknown_platform(self):
        spf = SeverityPrepFinding(
            findingId="F-1", typicalSeverity="High",
            accessLevel="permissionless", scope="protocol-wide",
            confidenceScore=ConfidenceScore(autoConfidence="high"),
        )
        lookup_platform_rubric([spf], {"platform": "unknown-platform"})
        assert spf.platformRubric.platform == "unknown-platform"
        assert spf.platformRubric.rubricNotes == ""

    def test_empty_platform(self):
        spf = SeverityPrepFinding(
            findingId="F-1", typicalSeverity="High",
            accessLevel="permissionless", scope="protocol-wide",
            confidenceScore=ConfidenceScore(autoConfidence="high"),
        )
        lookup_platform_rubric([spf], {})
        assert spf.platformRubric.platform == ""

    def test_empty_findings(self):
        lookup_platform_rubric([], {"platform": "code4rena"})  # should not crash


# ── Platform severity mapping ────────────────────────────────────────────

class TestMapPlatformSeverity:
    def test_low_confidence_caps_at_medium(self):
        assert _map_platform_severity("Critical", "permissionless", "protocol-wide", "low", "code4rena") == "Medium"

    def test_low_confidence_caps_high_too(self):
        assert _map_platform_severity("High", "permissionless", "protocol-wide", "low", "code4rena") == "Medium"

    def test_privileged_access_downgrades(self):
        assert _map_platform_severity("Critical", "privileged", "protocol-wide", "high", "code4rena") == "Medium"

    def test_single_user_downgrades_critical(self):
        assert _map_platform_severity("Critical", "permissionless", "single-user", "high", "code4rena") == "High"

    def test_sherlock_low_confidence_medium_goes_invalid(self):
        # Sherlock has no Low bucket — a sub-threshold Medium is "invalid" (#1188).
        assert _map_platform_severity("Medium", "permissionless", "multi-user", "low", "sherlock") == "invalid"

    def test_no_downgrade_high_confidence(self):
        # Cantina retains a Critical tier; a high-confidence finding is not capped.
        assert _map_platform_severity("Critical", "permissionless", "protocol-wide", "high", "cantina") == "Critical"

    def test_medium_stays_medium(self):
        assert _map_platform_severity("Medium", "permissionless", "multi-user", "high", "code4rena") == "Medium"

    def test_code4rena_low_becomes_qa(self):
        # Code4rena has no Low tier — sub-Medium collapses to QA (#1188).
        assert _map_platform_severity("Low", "permissionless", "multi-user", "high", "code4rena") == "QA"


# ── #1188  Per-platform label validity ──────────────────────────────────

class TestPlatformLabelValidity:
    """The rubric must only emit labels that exist on the target platform:
    Code4rena/CodeHawks have no Critical (top tier is High) and no Low
    (sub-Medium is QA); Sherlock has no Low (sub-Medium is invalid). (#1188)"""

    _INPUTS = ["Critical", "High", "Medium", "Low"]
    _ACCESS = ["permissionless", "privileged", "conditional"]
    _SCOPE = ["protocol-wide", "multi-user", "single-user"]
    _CONF = ["high", "medium", "low"]
    _IMPACTS = ["User fund theft (permissionless)", "Oracle abuse",
                "Misconfiguration risk", ""]

    def _emitted(self, platform: str) -> set[str]:
        out: set[str] = set()
        for sev in self._INPUTS:
            for access in self._ACCESS:
                for scope in self._SCOPE:
                    for conf in self._CONF:
                        for imp in self._IMPACTS:
                            for poc in (True, False):
                                label, _ = apply_platform_rubric(
                                    sev, access, scope, conf, poc, imp, platform,
                                )
                                out.add(label)
        return out

    def test_code4rena_never_critical_or_low(self):
        emitted = self._emitted("code4rena")
        assert "Critical" not in emitted
        assert "Low" not in emitted
        assert emitted <= {"High", "Medium", "QA"}

    def test_codehawks_never_critical_or_low(self):
        emitted = self._emitted("codehawks")
        assert "Critical" not in emitted
        assert "Low" not in emitted
        assert emitted <= {"High", "Medium", "QA"}

    def test_sherlock_never_low(self):
        emitted = self._emitted("sherlock")
        assert "Low" not in emitted
        assert emitted <= {"Critical", "High", "Medium", "invalid"}

    def test_code4rena_sub_medium_maps_to_qa(self):
        # A sub-Medium finding on Code4rena is QA, not Low.
        spf = SeverityPrepFinding(
            findingId="F-1", typicalSeverity="Low",
            impactCategory="Misconfiguration risk",
            accessLevel="permissionless", scope="multi-user",
            confidenceScore=ConfidenceScore(autoConfidence="low"),
        )
        lookup_platform_rubric([spf], {"platform": "code4rena"})
        assert spf.platformRubric.suggestedSeverity == "QA"

    def test_code4rena_top_tier_capped_at_high(self):
        # A protocol-wide, high-confidence Critical is emitted as High, not Critical.
        spf = SeverityPrepFinding(
            findingId="F-1", typicalSeverity="Critical",
            impactCategory="User fund theft (permissionless)",
            accessLevel="permissionless", scope="protocol-wide",
            confidenceScore=ConfidenceScore(autoConfidence="high"),
        )
        lookup_platform_rubric([spf], {"platform": "code4rena"})
        assert spf.platformRubric.suggestedSeverity == "High"

    def test_sherlock_sub_medium_maps_to_invalid(self):
        # A sub-threshold finding on Sherlock is "invalid", not Low.
        spf = SeverityPrepFinding(
            findingId="F-1", typicalSeverity="Low",
            impactCategory="Misconfiguration risk",
            accessLevel="permissionless", scope="multi-user",
            confidenceScore=ConfidenceScore(autoConfidence="low"),
        )
        lookup_platform_rubric([spf], {"platform": "sherlock"})
        assert spf.platformRubric.suggestedSeverity == "invalid"


# ── #1189  Cantina Likelihood × Impact grid ─────────────────────────────

class TestCantinaLIGrid:
    """Cantina grades severity off an explicit Likelihood × Impact grid (7.3.4),
    not Code4rena's assets-at-risk tier collapse. (#1189)"""

    def _grade(self, sev, access, scope, conf, impact="theft", poc=True):
        label, _rules = apply_platform_rubric(
            sev, access, scope, conf, poc, impact, "cantina",
        )
        return label

    def test_grid_matches_published_table(self):
        # The full 3×3 grid exactly as published in 7.3.4 / 7.1.3.
        from audit_core.phases.p7_severity_triage.automated_severity_prep import (
            _CANTINA_LI_GRID,
        )
        assert _CANTINA_LI_GRID == {
            ("high", "high"): "Critical",
            ("high", "medium"): "High",
            ("high", "low"): "Medium",
            ("medium", "high"): "High",
            ("medium", "medium"): "Medium",
            ("medium", "low"): "Low",
            ("low", "high"): "Medium",
            ("low", "medium"): "Low",
            ("low", "low"): "Informational",
        }

    def test_permissionless_drain_is_critical(self):
        # Worked example: High impact × High likelihood → Critical.
        assert self._grade(
            "Critical", "permissionless", "protocol-wide", "high",
        ) == "Critical"

    def test_trusted_actor_high_impact_is_medium(self):
        # Doc rule: a trusted-actor precondition pushes Likelihood to Low;
        # High impact × Low likelihood → Medium (not High).
        assert self._grade(
            "High", "privileged", "protocol-wide", "high", impact="permanent-freeze",
        ) == "Medium"

    def test_low_impact_low_likelihood_is_informational(self):
        # Sub-Medium impact + trusted actor → Informational cell.
        assert self._grade(
            "Low", "privileged", "single-user", "high", impact="misconfiguration",
        ) == "Informational"

    def test_single_user_demotes_impact(self):
        # A single-user (bounded) scope demotes High impact to the Medium band:
        # Medium impact × High likelihood → High.
        assert self._grade(
            "Critical", "permissionless", "single-user", "high",
        ) == "High"

    def test_cantina_skips_generic_caps(self):
        # Cantina grades purely via the grid — the C4-style low-confidence
        # generic cap must not fire; a high-impact, permissionless, low-confidence
        # finding reads Impact High × Likelihood Medium → High (not capped away).
        assert self._grade(
            "Critical", "permissionless", "protocol-wide", "low",
        ) == "High"


# ── Orchestrator ─────────────────────────────────────────────────────────

class TestRunAutomatedSeverityPrep:
    def test_full_pipeline(self, tmp_path: Path):
        result = run_automated_severity_prep(
            tmp_path,
            SAMPLE_VALIDATED_FINDINGS,
            SAMPLE_TEST_RESULTS,
            SAMPLE_SCOPE,
            SAMPLE_THREAT_MODEL,
            output_dir=tmp_path,
        )
        assert isinstance(result, SeverityPrep)
        assert len(result.findings) == 5

        # Check H-01 (theft, permissionless, high confidence)
        h01 = result.findings[0]
        assert h01.findingId == "H-01"
        assert h01.impactCategory == "User fund theft (permissionless)"
        assert h01.typicalSeverity == "Critical"
        assert h01.accessLevel == "permissionless"
        assert h01.triagePreFill.directTheft is True
        assert h01.triagePreFill.permissionless is True
        assert h01.triagePreFill.realistic is True
        assert h01.confidenceScore.autoConfidence == "high"
        assert h01.platformRubric.platform == "code4rena"
        # Code4rena caps its top tier at High — no Critical label (#1188).
        assert h01.platformRubric.suggestedSeverity == "High"

        # Check H-02 (permanent-freeze, privileged)
        h02 = result.findings[1]
        assert h02.findingId == "H-02"
        assert h02.accessLevel == "privileged"
        assert h02.triagePreFill.permanent is True
        assert h02.triagePreFill.permissionless is False

        # Check M-01 (oracle-abuse)
        m01 = result.findings[2]
        assert m01.findingId == "M-01"
        assert m01.impactCategory == "Oracle abuse"

        # Check L-01 (misconfiguration, low confidence)
        l01 = result.findings[3]
        assert l01.findingId == "L-01"
        assert l01.typicalSeverity == "Low"
        assert l01.confidenceScore.autoConfidence == "low"

    def test_empty_findings(self, tmp_path: Path):
        result = run_automated_severity_prep(
            tmp_path, {"findings": []}, {}, {}, {},
        )
        assert len(result.findings) == 0

    def test_candidates_fallback(self, tmp_path: Path):
        """Findings under 'candidates' key should also be processed."""
        data = {
            "candidates": [
                {
                    "id": "CAND-001",
                    "title": "Test candidate",
                    "classification": "theft",
                    "poc": "test",
                    "rootCause": "bug",
                    "impact": "steals 100%",
                },
            ]
        }
        result = run_automated_severity_prep(
            tmp_path, data, {}, {"platform": "sherlock"}, {},
        )
        assert len(result.findings) == 1
        assert result.findings[0].findingId == "CAND-001"

    def test_no_duplicate_from_candidates_and_findings(self, tmp_path: Path):
        """Same ID in both findings and candidates should not duplicate."""
        data = {
            "findings": [
                {"id": "F-1", "title": "A", "classification": "theft"},
            ],
            "candidates": [
                {"id": "F-1", "title": "A duplicate", "classification": "theft"},
            ],
        }
        result = run_automated_severity_prep(
            tmp_path, data, {}, {}, {},
        )
        assert len(result.findings) == 1

    def test_saves_raw_summary(self, tmp_path: Path):
        run_automated_severity_prep(
            tmp_path,
            SAMPLE_VALIDATED_FINDINGS,
            SAMPLE_TEST_RESULTS,
            SAMPLE_SCOPE,
            SAMPLE_THREAT_MODEL,
            output_dir=tmp_path,
        )
        raw_files = list(tmp_path.glob("raw/severity-prep-summary*"))
        assert len(raw_files) == 1

    def test_serialization_roundtrip(self, tmp_path: Path):
        result = run_automated_severity_prep(
            tmp_path,
            SAMPLE_VALIDATED_FINDINGS,
            SAMPLE_TEST_RESULTS,
            SAMPLE_SCOPE,
            SAMPLE_THREAT_MODEL,
        )
        d = result.to_dict()
        j = json.dumps(d, indent=2)
        loaded = json.loads(j)
        assert len(loaded["findings"]) == 5
        assert loaded["findings"][0]["findingId"] == "H-01"
        assert loaded["findings"][0]["triagePreFill"]["directTheft"] is True
        assert loaded["findings"][0]["confidenceScore"]["autoConfidence"] == "high"
        assert loaded["findings"][0]["platformRubric"]["platform"] == "code4rena"

    def test_no_output_dir(self, tmp_path: Path):
        """Should work without output_dir (no raw save)."""
        result = run_automated_severity_prep(
            tmp_path,
            SAMPLE_VALIDATED_FINDINGS,
            SAMPLE_TEST_RESULTS,
            SAMPLE_SCOPE,
            SAMPLE_THREAT_MODEL,
        )
        assert len(result.findings) == 5

    def test_non_dict_findings_skipped(self, tmp_path: Path):
        data = {"findings": ["not a dict", 42, None, {"id": "F-1", "title": "ok", "classification": "theft"}]}
        result = run_automated_severity_prep(tmp_path, data, {}, {}, {})
        assert len(result.findings) == 1

    def test_chainable_detection_in_pipeline(self, tmp_path: Path):
        """Two findings sharing Vault.sol should be flagged as chainable."""
        data = {
            "findings": [
                {"id": "F-1", "title": "A", "classification": "theft", "affectedCode": "src/Vault.sol:deposit()"},
                {"id": "F-2", "title": "B", "classification": "dos", "affectedCode": "src/Vault.sol:withdraw()"},
            ],
        }
        result = run_automated_severity_prep(tmp_path, data, {}, {}, {})
        assert result.findings[0].triagePreFill.chainable is True
        assert result.findings[1].triagePreFill.chainable is True

    def test_economic_path_chainable_survives_orchestrator(self, tmp_path: Path):
        # #1751 — the 7A.1b economic-path corroboration (#1176) runs before
        # prefill_triage; with the reset removed it must survive to the artifact.
        # F-eco shares no code tokens with F-other, so _detect_chainable alone
        # would leave it False — only the profitable-path corroboration can set
        # it, and it must not be erased by prefill_triage's second pass.
        data = {"findings": [
            {"id": "F-eco",
             "title": "Flashloan-funded oracle skew drains vault",
             "classification": "oracle-abuse", "rootCause": "spot price read",
             "impact": "attacker profits $2,000,000"},
            {"id": "F-other",
             "title": "Unrelated missing zero-address check",
             "classification": "misconfiguration", "rootCause": "no validation",
             "impact": "constructor bricked"},
        ]}
        economic_paths = {"paths": [
            {"profitable": True, "crossRefs": ["F-eco"]},
        ]}
        result = run_automated_severity_prep(
            tmp_path, data, {}, {"platform": "code4rena"}, {},
            economic_paths=economic_paths,
        )
        by_id = {f.findingId: f for f in result.findings}
        assert by_id["F-eco"].triagePreFill.chainable is True
        # F-other shares no tokens with F-eco and no profitable path → not set.
        assert by_id["F-other"].triagePreFill.chainable is False


# ── #1756  Duplicate-likelihood comparison-side symmetry ─────────────────

class TestDuplicateLikelihoodSymmetry:
    """#1756 — both comparison sides must tokenise from the same rich substrate
    the #1181-enriched primary uses (rootCause / invariantViolated /
    callSequence), not the pre-#1181 title + tags sparse set."""

    def test_finding_dup_signals_uses_rich_fields(self):
        cls, tokens = _finding_dup_signals({
            "classification": "reentrancy",
            "title": "bug",
            "rootCause": "missing nonReentrant on withdrawCollateral",
            "invariantViolated": "solvencyInvariant",
            "callSequence": ["LendingPool.withdrawCollateral"],
        })
        assert cls == "reentrancy"
        # Identifiers must come from rootCause / invariantViolated / callSequence,
        # not just the title.
        assert "withdrawcollateral" in tokens
        assert "solvencyinvariant" in tokens
        assert "lendingpool" in tokens

    def test_finding_dup_signals_non_dict_degrades(self):
        # Graceful degradation: a malformed comparison entry must not crash.
        assert _finding_dup_signals(None) == ("", set())
        assert _finding_dup_signals("not a dict") == ("", set())

    def test_in_scope_duplicate_scored_on_rich_fields(self):
        # Two findings with different titles but the same rootCause + call site
        # must score as likely duplicates — impossible when the comparison side
        # only read title + tags. (#1756)
        prep = [SeverityPrepFinding(findingId="F-1", title="Reentrancy in withdraw")]
        findings = [
            {"id": "F-1", "title": "Reentrancy in withdraw",
             "classification": "reentrancy",
             "rootCause": "missing nonReentrant guard on withdrawCollateral",
             "callSequence": ["LendingPool.withdrawCollateral"]},
            {"id": "F-2", "title": "Cross-function state corruption",
             "classification": "reentrancy",
             "rootCause": "missing nonReentrant guard on withdrawCollateral",
             "callSequence": ["LendingPool.withdrawCollateral"]},
        ]
        score_duplicate_likelihood(prep, findings, corpus=[])
        dl = prep[0].duplicateLikelihood
        assert dl.matchSource == "in-scope-finding"
        assert dl.closestMatch == "Cross-function state corruption"
        assert dl.score > 0.35
        assert dl.band in ("high", "medium")

    def test_corpus_duplicate_scored_on_rich_fields(self):
        # The corpus branch must read the same rich fields: a corpus entry whose
        # code loci match the primary's rootCause / call site scores as a
        # duplicate even though the titles differ. (#1756)
        prep = [SeverityPrepFinding(findingId="F-1", title="Vault reentrancy")]
        findings = [
            {"id": "F-1", "title": "Vault reentrancy",
             "classification": "reentrancy",
             "rootCause": "missing nonReentrant guard on withdrawCollateral",
             "callSequence": ["LendingPool.withdrawCollateral"]},
        ]
        corpus = [
            {"id": "C-1", "title": "Historical read-only reentrancy",
             "classification": "reentrancy",
             "rootCause": "missing nonReentrant guard on withdrawCollateral",
             "callSequence": ["LendingPool.withdrawCollateral"]},
        ]
        score_duplicate_likelihood(prep, findings, corpus=corpus)
        dl = prep[0].duplicateLikelihood
        assert dl.matchSource == "findings-corpus"
        assert dl.closestMatch == "Historical read-only reentrancy"
        assert dl.score > 0.35


# ── CLI integration ──────────────────────────────────────────────────────

class TestCLIIntegration:
    def test_cmd_severity_prep(self, tmp_path: Path):
        import argparse

        from audit_core.cli import _cmd_severity_prep

        out = tmp_path / "audit-output"
        p0 = out / "p0_scoping"
        p2 = out / "p2_threat_modeling"
        p5 = out / "p5_dynamic_analysis"
        p6 = out / "p6_exploit_development"
        p7 = out / "p7_severity_triage"
        for d in (p0, p2, p5, p6, p7):
            d.mkdir(parents=True)

        (p0 / "scope.json").write_text(json.dumps(SAMPLE_SCOPE))
        (p2 / "threat-model.json").write_text(json.dumps(SAMPLE_THREAT_MODEL))
        (p5 / "test-results.json").write_text(json.dumps(SAMPLE_TEST_RESULTS))
        (p6 / "validated-findings.json").write_text(json.dumps(SAMPLE_VALIDATED_FINDINGS))

        args = argparse.Namespace(
            repo=tmp_path,
            validated_findings=None,
            test_results=None,
            scope=None,
            threat_model=None,
            output_dir=out,
        )
        _cmd_severity_prep(args)

        result_path = p7 / "severity-prep.json"
        assert result_path.exists()
        data = json.loads(result_path.read_text())
        assert len(data["findings"]) == 5
        assert data["findings"][0]["findingId"] == "H-01"


# ── #2214 — 7A.4 grades on the calibrated band, not the coarse score ─────


class TestRubricUsesCalibratedConfidence:
    """7A.4 was the one *grading* site in p7 still reading the coarse 7A.3
    signal-count confidence, while 7B.5 and 7C both prefer the calibrated band
    (#1301). When they disagreed the rubric declined a cap that 7B.5 then
    immediately recommended — and it erred toward over-grading. (#2214)"""

    @staticmethod
    def _finding(band: str, coarse: str) -> SeverityPrepFinding:
        from audit_core.models import CalibratedConfidence
        return SeverityPrepFinding(
            findingId="F-1",
            title="drains the vault",
            impactCategory="User fund theft (permissionless)",
            typicalSeverity="Critical",
            accessLevel="permissionless",
            scope="protocol-wide",
            confidenceScore=ConfidenceScore(autoConfidence=coarse, hasPoc=False),
            confidence=CalibratedConfidence(band=band, value=0.28),
        )

    def test_resolve_confidence_prefers_the_calibrated_band(self):
        assert resolve_confidence(self._finding("low", "medium")) == "low"
        # …and falls back to the coarse score only when the band is absent.
        assert resolve_confidence(self._finding("", "medium")) == "medium"

    def test_resolve_confidence_accepts_the_serialised_dict_form(self):
        # 7B.5 and 7C read the prep finding as a dict; one helper serves all
        # three sites so a fourth precedence rule cannot appear.
        assert resolve_confidence({
            "confidence": {"band": "low"},
            "confidenceScore": {"autoConfidence": "medium"},
        }) == "low"
        assert resolve_confidence({"confidenceScore": {"autoConfidence": "high"}}) == "high"
        assert resolve_confidence({}) == ""

    def test_low_calibrated_band_caps_a_coarse_medium_grade(self):
        spf = self._finding("low", "medium")
        lookup_platform_rubric([spf], {"engagement": {"platform": "cantina"}})
        graded = spf.platformRubric.suggestedSeverity

        coarse_only = self._finding("", "medium")
        lookup_platform_rubric([coarse_only], {"engagement": {"platform": "cantina"}})

        # The calibrated band is worse than the coarse score, so the grade must
        # not exceed what the coarse score alone would have produced.
        assert graded != "Critical"
        assert _SEVERITY_ORDER.index(graded) <= _SEVERITY_ORDER.index(
            coarse_only.platformRubric.suggestedSeverity
        )


_SEVERITY_ORDER = ["Informational", "Low", "Medium", "High", "Critical"]


# ── #2225 — a profitable p6 economic path raises the impact floor ────────


class TestEconomicImpactFloor:
    """`EconomicAttackPaths.maxSeverity` was documented "for the p7 severity
    pass" but p7 read neither it nor the per-path severity: the p6 economic
    verdict reached the grade only as an inert `chainable` hint. The lowering
    direction ("not profitable" lowers severity) had a mechanism; the raising
    direction had none. (#2225)"""

    @staticmethod
    def _prep() -> SeverityPrepFinding:
        return SeverityPrepFinding(
            findingId="F-1", title="oracle spot price", typicalSeverity="Medium",
        )

    def test_profitable_critical_path_raises_the_floor(self):
        spf = self._prep()
        _corroborate_economic_paths([spf], {"paths": [
            {"profitable": True, "severity": "Critical", "crossRefs": ["F-1"],
             "netProfitUsd": 250_000.0},
        ]})
        assert spf.impactFloor == "Critical"
        assert spf.typicalSeverity == "Critical"
        assert spf.triagePreFill.chainable is True

    def test_unprofitable_path_does_not_raise(self):
        spf = self._prep()
        _corroborate_economic_paths([spf], {"paths": [
            {"profitable": False, "severity": "Critical", "crossRefs": ["F-1"]},
        ]})
        assert spf.impactFloor == ""
        assert spf.typicalSeverity == "Medium"

    def test_default_info_severity_is_not_a_floor(self):
        # EconomicAttackPath.severity defaults to "info" — it corroborates
        # nothing and must not become a floor.
        spf = self._prep()
        _corroborate_economic_paths([spf], {"paths": [
            {"profitable": True, "severity": "info", "crossRefs": ["F-1"]},
        ]})
        assert spf.impactFloor == ""
        assert spf.triagePreFill.chainable is True

    def test_floor_only_ever_raises(self):
        spf = self._prep()
        spf.impactFloor = "Critical"
        spf.typicalSeverity = "Critical"
        _corroborate_economic_paths([spf], {"paths": [
            {"profitable": True, "severity": "Medium", "crossRefs": ["F-1"]},
        ]})
        assert spf.impactFloor == "Critical"
        assert spf.typicalSeverity == "Critical"

    def test_highest_of_several_paths_wins(self):
        spf = self._prep()
        _corroborate_economic_paths([spf], {"paths": [
            {"profitable": True, "severity": "Medium", "crossRefs": ["F-1"]},
            {"profitable": True, "severity": "High", "crossRefs": ["F-1"]},
        ]})
        assert spf.impactFloor == "High"

    def test_unreferenced_finding_is_untouched(self):
        spf = self._prep()
        _corroborate_economic_paths([spf], {"paths": [
            {"profitable": True, "severity": "Critical", "crossRefs": ["OTHER"]},
        ]})
        assert spf.impactFloor == ""
        assert spf.triagePreFill.chainable is False


# ── #2221 — the rubric data and the code grid are one source of truth ────


class TestSeverityRubricsWiring:
    def test_cantina_grid_is_derived_from_the_shipped_data(self):
        from audit_core import severity_rubrics
        for (likelihood, impact), cell in _CANTINA_LI_GRID.items():
            assert cell == severity_rubrics.severity(
                impact, likelihood, platform="cantina",
            ), f"code/data disagree at impact={impact} likelihood={likelihood}"

    def test_low_impact_low_likelihood_is_informational(self):
        # The cell the two encodings had already drifted apart on: the data said
        # Low, the code said Informational. The code is what docs/severity-model
        # documents, so the data was corrected to match.
        assert _CANTINA_LI_GRID[("low", "low")] == "Informational"

    def test_every_platform_the_engine_handles_has_a_rubric(self):
        from audit_core import severity_rubrics
        missing = set(PLATFORM_RULES) - set(severity_rubrics.platforms())
        assert not missing, f"platforms with no encoded rubric: {sorted(missing)}"

    def test_no_matrix_emits_a_tier_its_platform_does_not_have(self):
        from audit_core import severity_rubrics
        # Code4rena / CodeHawks collapse sub-Medium to QA and have no Critical;
        # Sherlock has no Low bucket (sub-Medium is invalid) and no Critical.
        forbidden = {
            "code4rena": {"Critical", "Low", "Informational"},
            "codehawks": {"Critical", "Low", "Informational"},
            "sherlock": {"Critical", "Low", "Informational"},
        }
        for platform, banned in forbidden.items():
            tiers = {c["severity"] for c in severity_rubrics.as_grid(platform)}
            assert not (tiers & banned), (
                f"{platform} rubric emits tiers it does not have: {sorted(tiers & banned)}"
            )


class TestTheUpstreamGradeIsRead:
    """#3442 — 7A re-derived severity from `classification` alone and never read
    the `severity` it was handed, so a hand-corrected p6 grade was discarded and
    30 of 101 findings arrived blank."""

    def test_the_upstream_grade_seeds_the_typical_severity(self):
        [r] = categorise_impact([{"id": "F-1", "severity": "Informational"}])
        assert r.upstreamSeverity == "Informational"
        assert r.typicalSeverity == "Informational"

    def test_it_wins_over_the_classification_prior(self):
        # The classification table is a good prior, not a good sole source: a
        # deliberate Informational must not be lifted back to the enum default.
        [r] = categorise_impact([
            {"id": "F-1", "classification": "theft", "severity": "Informational"}])
        assert r.typicalSeverity == "Informational"

    def test_the_classification_still_fills_in_when_nothing_arrived(self):
        [r] = categorise_impact([{"id": "F-1", "classification": "theft"}])
        assert r.typicalSeverity == "Critical"
        assert r.upstreamSeverity == ""

    def test_an_unmapped_classification_is_recorded(self):
        limits: list[str] = []
        categorise_impact(
            [{"id": "F-1", "classification": "state-corruption"}], None, limits)
        assert any("outside the impact table" in n for n in limits)
        assert any("state-corruption" in n for n in limits)

    def test_a_blank_grade_is_recorded_as_a_default_medium_downstream(self):
        limits: list[str] = []
        categorise_impact([{"id": "F-1"}], None, limits)
        assert any("Mediums by default rather than by judgement" in n
                   for n in limits)


class TestLeadsAreCarriedNotGraded:
    """#3448 — 18 of 101 graded records were p4 suspicious sites and bare p5
    invariant names, a 22% inflation of the headline finding count."""

    LEAD_5X = {"id": "CAND-083", "sourcePhase": "5.x", "sourceId": "",
               "title": "ibRatioNeverZero", "classification": "", "rootCause": "",
               "impact": ""}
    LEAD_4S = {"id": "CAND-087", "sourcePhase": "4S",
               "sourceId": "contracts/Basket.sol",
               "title": "a very long prose blob", "classification": "",
               "rootCause": "", "impact": ""}
    REAL = {"id": "F-001", "classification": "theft", "rootCause": "no check"}

    def test_a_bare_invariant_name_is_not_graded(self):
        assert is_gradeable(self.LEAD_5X) is False

    def test_a_suspicious_site_with_no_substance_is_not_graded(self):
        assert is_gradeable(self.LEAD_4S) is False

    def test_a_hand_authored_p5_finding_still_is(self):
        # CAND-077-NEW1's shape: same lead-ish source, real content.
        assert is_gradeable({**self.LEAD_5X, "rootCause": "handleFees floors it"})

    def test_an_ordinary_finding_is_unaffected(self):
        assert is_gradeable(self.REAL) is True

    def test_the_split_is_counted_and_reported(self):
        limits: list[str] = []
        got = categorise_impact(
            [self.LEAD_5X, self.LEAD_4S, self.REAL], None, limits)
        assert [r.findingId for r in got] == ["F-001"]
        assert any("carried as LEADS and not graded" in n for n in limits)
        assert any("CAND-083" in n for n in limits)


class TestAnUnknownPlatformIsALimitation:
    """#3441 — 7A logged `platform ''` at INFO and graded 101 findings anyway."""

    def test_a_blank_platform_is_recorded(self):
        limits: list[str] = []
        prep = categorise_impact([{"id": "F-1", "classification": "theft"}])
        lookup_platform_rubric(prep, {}, limits)
        assert any("platform is unknown" in n for n in limits)
        assert any("engagement-source --platform" in n for n in limits)

    def test_a_known_platform_records_nothing(self):
        limits: list[str] = []
        prep = categorise_impact([{"id": "F-1", "classification": "theft"}])
        lookup_platform_rubric(prep, {"engagement": {"platform": "code4rena"}},
                               limits)
        assert limits == []


# ── #3668: 7A graded only the subset p6 built exploits for ──────────────────


def test_a_p4_finding_p6_never_promoted_still_gets_a_prep_row(tmp_path):
    """7A and 7B read `validated-findings.json` only; 7C additionally reads p4
    `findings.json` (#3290). So a confirmed p4 finding p6 never promoted to a
    CAND-* reached the graded ledger with no impact category, no access level,
    no platform rubric, no confidence score and no calibration row at all --
    and #3444's decision task then asked an agent to weigh thirteen nulls.

    The findings this hits are not a random sample: they are the trusted-admin,
    centralization, upgrade-safety and dead-state class, which correctly ship
    without a runnable exploit and whose grade therefore rests entirely on a
    written rationale. p6 PoC promotion was an implicit precondition for being
    calibrated at all. (#3668)"""
    from audit_core.phases.p7_severity_triage.automated_severity_prep import (
        run_automated_severity_prep,
    )

    prep = run_automated_severity_prep(
        tmp_path,
        {"findings": [{"id": "CAND-001", "sourceId": "F-007",
                       "title": "share inflation drain"}]},
        {}, {}, {},
        manual_findings={"findings": [
            # Promoted: must NOT be duplicated.
            {"id": "F-007", "severity": "critical", "title": "share inflation"},
            # Never promoted: the class this issue is about.
            {"id": "F-020", "severity": "low",
             "title": "owner can redirect 99.9999% of emissions"},
        ]},
    )
    ids = {f.findingId for f in prep.findings}
    assert ids == {"CAND-001", "F-020"}


def test_no_manual_findings_is_unchanged(tmp_path):
    from audit_core.phases.p7_severity_triage.automated_severity_prep import (
        run_automated_severity_prep,
    )

    prep = run_automated_severity_prep(
        tmp_path, {"findings": [{"id": "CAND-001", "title": "t"}]}, {}, {}, {})
    assert {f.findingId for f in prep.findings} == {"CAND-001"}
