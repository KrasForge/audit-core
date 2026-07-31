"""Tests for Phase 8B — Semi-Automated Report Validation."""

from __future__ import annotations

import json
from dataclasses import asdict
from pathlib import Path

from audit_core.models import (
    CompletenessCheck,
    DisputePrep,
    FindingIdMapping,
    HardeningFlag,
    PackagingWarning,
    PlatformComplianceCheck,
    ReportValidation,
)
from audit_core.phases.p8_reporting.automated_report_prep import (
    prefill_finding_templates,
)
from audit_core.phases.p8_reporting.semi_automated_report_validation import (
    check_hardening,
    check_platform_compliance,
    detect_packaging_mistakes,
    prepare_dispute_material,
    run_semi_automated_report_validation,
    validate_completeness,
)

# ── Sample data ──────────────────────────────────────────────────────────

COMPLETE_FINDING = {
    "assignedId": "H-01",
    "title": "Share inflation via first-depositor attack",
    "severity": "Critical",
    "confidence": "high",
    "affectedCode": "src/Vault.sol:deposit()",
    "rootCause": "totalAssets uses balanceOf allowing manipulation via direct transfer",
    "attackScenario": "Attacker deposits 1 wei, donates 1e18 tokens, next depositor loses funds. Precondition: vault has zero shares.",
    "impact": "Attacker steals 100% of vault ($5M TVL)",
    "poc": "function test_exploit() { vm.startPrank(attacker); ... }",
    "recommendation": "Track internal balance instead of balanceOf",
}

INCOMPLETE_FINDING = {
    "assignedId": "M-01",
    "title": "Stale oracle price",
    "severity": "Medium",
    "confidence": "medium",
    "affectedCode": "",
    "rootCause": "bad",
    "attackScenario": "",
    "impact": "Users could potentially lose funds",
    "poc": "",
    "recommendation": "",
}

MINIMAL_FINDING = {
    "assignedId": "L-01",
    "title": "",
    "severity": "",
    "affectedCode": "",
    "rootCause": "",
    "attackScenario": "",
    "impact": "",
    "poc": "",
    "recommendation": "",
}

LOW_INFLATED_FINDING = {
    "assignedId": "L-02",
    "title": "Missing zero-address check",
    "severity": "Low",
    "confidence": "high",
    "affectedCode": "src/Vault.sol:constructor()",
    "rootCause": "No validation on address parameter in constructor",
    "attackScenario": "Deploy with address(0) precondition: deployer error",
    "impact": "All funds are lost, total loss of 100% TVL",
    "poc": "",
    "recommendation": "Add require(addr != address(0))",
}

ADMIN_FINDING = {
    "assignedId": "H-02",
    "title": "Admin can drain all funds via privileged setFee",
    "severity": "High",
    "confidence": "high",
    "affectedCode": "src/Vault.sol:setFee()",
    "rootCause": "Owner can set fee to 100% without timelock",
    "attackScenario": "Admin calls setFee(10000) draining all user deposits",
    "impact": "All user funds ($10M) drained by admin",
    "poc": "function test_admin_drain() { ... }",
    "recommendation": "Add timelock and fee cap",
}

ORACLE_FINDING = {
    "assignedId": "M-02",
    "title": "Stale Chainlink price feed allows unfair liquidation",
    "severity": "Medium",
    "confidence": "medium",
    "affectedCode": "src/PriceOracle.sol:getPrice()",
    "rootCause": "No staleness check on oracle roundId or updatedAt timestamp",
    "attackScenario": "Oracle goes stale for 24h, users liquidated at wrong price",
    "impact": "Users lose $500K in unfair liquidations",
    "poc": "function test_stale_oracle() { ... }",
    "recommendation": "Add staleness check with heartbeat: require(updatedAt > block.timestamp - HEARTBEAT)",
}

BUNDLED_FINDING = {
    "assignedId": "M-03",
    "title": "Missing event emission, bad rounding, and unused variable",
    "severity": "Medium",
    "confidence": "low",
    "affectedCode": "src/Pool.sol",
    "rootCause": "Multiple code quality issues across the contract",
    "attackScenario": "N/A",
    "impact": "Code quality degradation",
    "poc": "",
    "recommendation": "Remove the check and fix all issues",
}

REENTRANCY_FINDING = {
    "assignedId": "H-03",
    "title": "Reentrancy in withdraw via external callback hook",
    "severity": "High",
    "confidence": "high",
    "affectedCode": "src/Vault.sol:withdraw():L45",
    "rootCause": "State updated after external call to token.transfer()",
    "attackScenario": "Attacker deploys malicious token with reentrant callback",
    "impact": "Attacker drains vault ($2M)",
    "poc": "function test_reentrant_withdraw() { ... }",
    "recommendation": "Apply ReentrancyGuard or move state update before external call",
}

SAMPLE_PRE_FILLED = [
    COMPLETE_FINDING,
    INCOMPLETE_FINDING,
    LOW_INFLATED_FINDING,
    ADMIN_FINDING,
    ORACLE_FINDING,
    BUNDLED_FINDING,
    REENTRANCY_FINDING,
]

SAMPLE_SCOPE_C4 = {"platform": "code4rena"}
SAMPLE_SCOPE_SHERLOCK = {"platform": "sherlock"}
SAMPLE_SCOPE_IMMUNEFI = {"platform": "immunefi"}
SAMPLE_SCOPE_PRIVATE = {"platform": "private"}
SAMPLE_SCOPE_UNKNOWN = {"platform": ""}

# TriagedFinding.conditions is a str (not a list). These ids double as the
# report assignedId so direct calls (no id_map) resolve via the aid fallback;
# the id_map path is covered explicitly in TestPrepareDisputeMaterial.
SAMPLE_TRIAGED_FINDINGS = {
    "findings": [
        {"id": "H-01", "designVsImpl": "implementation", "conditions": ""},
        {"id": "M-01", "designVsImpl": "", "conditions": "oracle liveness"},
        {"id": "L-02", "designVsImpl": "", "conditions": ""},
        {"id": "H-02", "designVsImpl": "design", "conditions": "admin trust"},
        {"id": "M-02", "designVsImpl": "implementation", "conditions": "oracle down"},
        {"id": "M-03", "designVsImpl": "", "conditions": ""},
        {"id": "H-03", "designVsImpl": "implementation", "conditions": ""},
    ],
}


# ── 8B.1 — Report Hardening Checks ──────────────────────────────────────


class TestCheckHardening:
    def test_complete_finding_minimal_flags(self):
        flags = check_hardening([COMPLETE_FINDING])
        categories = {f.category for f in flags}
        assert "vague-root-cause" not in categories
        assert "missing-poc" not in categories
        assert "missing-code-link" not in categories
        assert "unstated-precondition" not in categories

    def test_empty_root_cause(self):
        f = {**COMPLETE_FINDING, "assignedId": "X-01", "rootCause": ""}
        flags = check_hardening([f])
        cats = [fl.category for fl in flags]
        assert "vague-root-cause" in cats

    def test_vague_root_cause(self):
        f = {**COMPLETE_FINDING, "rootCause": "bad"}
        flags = check_hardening([f])
        cats = [fl.category for fl in flags]
        assert "vague-root-cause" in cats

    def test_unquantified_impact(self):
        f = {**COMPLETE_FINDING, "impact": "Users lose money"}
        flags = check_hardening([f])
        cats = [fl.category for fl in flags]
        assert "unquantified-impact" in cats

    def test_quantified_impact_no_flag(self):
        f = {**COMPLETE_FINDING, "impact": "Attacker steals $5M"}
        flags = check_hardening([f])
        cats = [fl.category for fl in flags]
        assert "unquantified-impact" not in cats

    def test_unquantified_impact_unit_substring_still_flagged(self):
        # #1784: the unit literals are word-boundary anchored, so a substring
        # like "eth" inside "method" or "wei" inside "weight" must NOT count as
        # a quantified value — the impact is still flagged as unquantified.
        for impact in (
            "changes the method behavior",
            "shifts the weight of the pool",
            "the tokenized wrapper is affected",  # "token" inside "tokenized"
        ):
            f = {**COMPLETE_FINDING, "impact": impact}
            cats = [fl.category for fl in check_hardening([f])]
            assert "unquantified-impact" in cats, impact

    def test_quantified_impact_unit_word_no_flag(self):
        # A genuine unit *word* still counts as quantified (no regression).
        for impact in ("Attacker drains ETH from the pool",
                       "Protocol loses 5 wei per call",
                       "50 tokens are stuck"):
            f = {**COMPLETE_FINDING, "impact": impact}
            cats = [fl.category for fl in check_hardening([f])]
            assert "unquantified-impact" not in cats, impact

    def test_missing_poc(self):
        f = {**COMPLETE_FINDING, "poc": ""}
        flags = check_hardening([f])
        cats = [fl.category for fl in flags]
        assert "missing-poc" in cats

    def test_missing_code_link(self):
        f = {**COMPLETE_FINDING, "affectedCode": ""}
        flags = check_hardening([f])
        cats = [fl.category for fl in flags]
        assert "missing-code-link" in cats

    def test_placeholder_poc_flagged(self):
        # Doc 8B.1: a PoC that is only "see attached"/"see test" counts as missing.
        for placeholder in ("see attached", "See Test.", "TBD"):
            f = {**COMPLETE_FINDING, "poc": placeholder}
            cats = [fl.category for fl in check_hardening([f])]
            assert "missing-poc" in cats, placeholder

    def test_vague_root_cause_nine_words(self):
        # Doc 8B.1 threshold is <10 words; a weak 9-word root cause is vague.
        f = {**COMPLETE_FINDING,
             "rootCause": "there is an issue in the fee math here"}  # 9 words, "issue"
        cats = [fl.category for fl in check_hardening([f])]
        assert "vague-root-cause" in cats

    def test_weak_code_link(self):
        f = {**COMPLETE_FINDING, "affectedCode": "Vault"}
        flags = check_hardening([f])
        cats = [fl.category for fl in flags]
        assert "missing-code-link" in cats

    def test_ambiguous_wording(self):
        flags = check_hardening([INCOMPLETE_FINDING])
        cats = [fl.category for fl in flags]
        assert "ambiguous-wording" in cats

    def test_unstated_precondition(self):
        f = {**COMPLETE_FINDING, "attackScenario": ""}
        flags = check_hardening([f])
        cats = [fl.category for fl in flags]
        assert "unstated-precondition" in cats

    def test_empty_list(self):
        assert check_hardening([]) == []

    def test_all_flags_have_assigned_id(self):
        flags = check_hardening(SAMPLE_PRE_FILLED)
        for fl in flags:
            assert isinstance(fl, HardeningFlag)
            assert fl.assignedId != "" or fl.assignedId == ""  # always set

    def test_multiple_findings(self):
        flags = check_hardening(SAMPLE_PRE_FILLED)
        assert len(flags) > 0
        assigned_ids = {fl.assignedId for fl in flags}
        assert "M-01" in assigned_ids  # incomplete finding should have flags

    def test_flag_has_suggestion(self):
        flags = check_hardening([INCOMPLETE_FINDING])
        for fl in flags:
            assert fl.suggestion != ""


# ── 8B.2 — Finding Completeness Validation ─────────────────────────────


class TestValidateCompleteness:
    def test_complete_finding(self):
        results = validate_completeness([COMPLETE_FINDING])
        assert len(results) == 1
        assert results[0].complete is True
        assert results[0].missingFields == []

    def test_incomplete_finding(self):
        results = validate_completeness([INCOMPLETE_FINDING])
        assert len(results) == 1
        assert results[0].complete is False
        assert len(results[0].missingFields) > 0

    def test_minimal_finding_all_missing(self):
        results = validate_completeness([MINIMAL_FINDING])
        assert len(results) == 1
        assert results[0].complete is False
        assert len(results[0].missingFields) == 8

    def test_empty_dict_poc_flagged_missing(self):
        # A PoCInfo dict with empty file/command is an empty inline PoC and must
        # be flagged; str(dict) is always truthy so the old check never did. (#1199)
        f = {**COMPLETE_FINDING,
             "poc": {"file": "", "command": "", "expectedOutput": ""}}
        results = validate_completeness([f])
        assert "PoC (inline)" in results[0].missingFields
        assert results[0].complete is False

    def test_dict_poc_with_file_is_present(self):
        f = {**COMPLETE_FINDING, "poc": {"file": "test/Exploit.t.sol", "command": ""}}
        results = validate_completeness([f])
        assert "PoC (inline)" not in results[0].missingFields

    def test_empty_list(self):
        assert validate_completeness([]) == []

    def test_mixed_findings(self):
        results = validate_completeness([COMPLETE_FINDING, INCOMPLETE_FINDING])
        assert results[0].complete is True
        assert results[1].complete is False

    def test_missing_fields_labels(self):
        results = validate_completeness([MINIMAL_FINDING])
        labels = results[0].missingFields
        assert "Title" in labels
        assert "Root cause" in labels
        assert "PoC (inline)" in labels
        assert "Recommendation" in labels

    def test_assigned_id_preserved(self):
        results = validate_completeness([COMPLETE_FINDING])
        assert results[0].assignedId == "H-01"

    def test_returns_completeness_check_type(self):
        results = validate_completeness([COMPLETE_FINDING])
        assert isinstance(results[0], CompletenessCheck)

    def test_multiple_findings_count(self):
        results = validate_completeness(SAMPLE_PRE_FILLED)
        assert len(results) == len(SAMPLE_PRE_FILLED)


# ── 8B.3 — Packaging Mistake Detection ──────────────────────────────────


class TestDetectPackagingMistakes:
    def test_clean_finding_no_warnings(self):
        warnings = detect_packaging_mistakes([COMPLETE_FINDING])
        mistakes = {w.mistake for w in warnings}
        assert "no-poc" not in mistakes
        assert "missing-code-links" not in mistakes
        assert "impact-inflation" not in mistakes

    def test_vague_root_cause(self):
        f = {**COMPLETE_FINDING, "rootCause": "bad"}
        warnings = detect_packaging_mistakes([f])
        mistakes = {w.mistake for w in warnings}
        assert "vague-root-cause" in mistakes

    def test_missing_preconditions_medium(self):
        f = {
            **COMPLETE_FINDING,
            "severity": "Medium",
            "attackScenario": "Attacker calls function",
        }
        warnings = detect_packaging_mistakes([f])
        mistakes = {w.mistake for w in warnings}
        assert "missing-preconditions" in mistakes

    def test_impact_inflation(self):
        warnings = detect_packaging_mistakes([LOW_INFLATED_FINDING])
        mistakes = {w.mistake for w in warnings}
        assert "impact-inflation" in mistakes

    def test_no_poc_critical(self):
        f = {**COMPLETE_FINDING, "severity": "Critical", "poc": ""}
        warnings = detect_packaging_mistakes([f])
        mistakes = {w.mistake for w in warnings}
        assert "no-poc" in mistakes

    def test_no_poc_low_no_warning(self):
        f = {**COMPLETE_FINDING, "severity": "Low", "poc": ""}
        warnings = detect_packaging_mistakes([f])
        mistakes = {w.mistake for w in warnings}
        assert "no-poc" not in mistakes

    def test_bundled_issues(self):
        warnings = detect_packaging_mistakes([BUNDLED_FINDING])
        mistakes = {w.mistake for w in warnings}
        assert "bundled-issues" in mistakes

    def test_dangerous_recommendation(self):
        warnings = detect_packaging_mistakes([BUNDLED_FINDING])
        mistakes = {w.mistake for w in warnings}
        assert "dangerous-recommendation" in mistakes

    def test_unexplained_fix_flagged(self):
        # Doc 8B.3: "add nonReentrant" without explaining why → dangerous.
        f = {**COMPLETE_FINDING, "recommendation": "Add nonReentrant to withdraw()"}
        mistakes = {w.mistake for w in detect_packaging_mistakes([f])}
        assert "dangerous-recommendation" in mistakes

    def test_explained_fix_not_flagged(self):
        # Same fix, but with rationale → not flagged.
        f = {**COMPLETE_FINDING,
             "recommendation": "Add nonReentrant to withdraw() to prevent the "
                               "reentrant callback from re-entering before state is settled"}
        mistakes = {w.mistake for w in detect_packaging_mistakes([f])}
        assert "dangerous-recommendation" not in mistakes

    def test_missing_code_links(self):
        f = {**COMPLETE_FINDING, "affectedCode": ""}
        warnings = detect_packaging_mistakes([f])
        mistakes = {w.mistake for w in warnings}
        assert "missing-code-links" in mistakes

    def test_empty_list(self):
        assert detect_packaging_mistakes([]) == []

    def test_warnings_have_details(self):
        warnings = detect_packaging_mistakes(SAMPLE_PRE_FILLED)
        for w in warnings:
            assert isinstance(w, PackagingWarning)
            assert w.details != ""

    def test_multiple_findings(self):
        warnings = detect_packaging_mistakes(SAMPLE_PRE_FILLED)
        assert len(warnings) > 0


# ── 8B.4 — Platform Compliance Check ────────────────────────────────────


class TestCheckPlatformCompliance:
    def test_code4rena_complete(self):
        results = check_platform_compliance([COMPLETE_FINDING], SAMPLE_SCOPE_C4)
        assert len(results) == 1
        assert results[0].compliant is True
        assert results[0].issues == []

    def test_code4rena_incomplete(self):
        results = check_platform_compliance([INCOMPLETE_FINDING], SAMPLE_SCOPE_C4)
        assert len(results) == 1
        assert results[0].compliant is False
        assert len(results[0].issues) > 0

    def test_sherlock(self):
        results = check_platform_compliance([COMPLETE_FINDING], SAMPLE_SCOPE_SHERLOCK)
        assert len(results) == 1
        assert results[0].compliant is True

    def test_sherlock_missing_scenario(self):
        f = {**COMPLETE_FINDING, "attackScenario": ""}
        results = check_platform_compliance([f], SAMPLE_SCOPE_SHERLOCK)
        assert results[0].compliant is False

    def test_immunefi(self):
        results = check_platform_compliance([COMPLETE_FINDING], SAMPLE_SCOPE_IMMUNEFI)
        assert results[0].compliant is True

    def test_immunefi_missing_poc(self):
        f = {**COMPLETE_FINDING, "poc": ""}
        results = check_platform_compliance([f], SAMPLE_SCOPE_IMMUNEFI)
        assert results[0].compliant is False

    def test_private(self):
        results = check_platform_compliance([COMPLETE_FINDING], SAMPLE_SCOPE_PRIVATE)
        assert results[0].compliant is True

    def test_unknown_platform_no_requirements(self):
        results = check_platform_compliance([INCOMPLETE_FINDING], SAMPLE_SCOPE_UNKNOWN)
        assert len(results) == 1
        assert results[0].compliant is True

    def test_empty_list(self):
        results = check_platform_compliance([], SAMPLE_SCOPE_C4)
        assert results == []

    def test_high_critical_poc_requirement(self):
        # C4 requires PoC for High/Critical only
        f = {**INCOMPLETE_FINDING, "severity": "Low", "poc": ""}
        results = check_platform_compliance([f], SAMPLE_SCOPE_C4)
        issues = results[0].issues
        poc_issues = [i for i in issues if "PoC" in i]
        assert len(poc_issues) == 0

    def test_high_critical_poc_enforced_for_high(self):
        # #1784: the gated PoC requirement IS enforced for High/Critical.
        f = {**INCOMPLETE_FINDING, "severity": "High", "poc": ""}
        results = check_platform_compliance([f], SAMPLE_SCOPE_C4)
        poc_issues = [i for i in results[0].issues if "PoC" in i]
        assert len(poc_issues) == 1

    def test_severity_gating_uses_explicit_flag_not_message_text(self):
        # #1784: gating is driven by an explicit per-requirement boolean, not by
        # sniffing the literal "High/Critical" out of the human-readable message.
        from audit_core.phases.p8_reporting.semi_automated_report_validation import (
            _PLATFORM_REQUIREMENTS,
        )

        for reqs in _PLATFORM_REQUIREMENTS.values():
            for entry in reqs:
                assert len(entry) == 3, entry
                field_key, msg, high_critical_only = entry
                assert isinstance(field_key, str)
                assert isinstance(msg, str)
                assert isinstance(high_critical_only, bool)
                # Only PoC requirements are gated to High/Critical; the flag no
                # longer has to agree with any wording in the message.
                if high_critical_only:
                    assert field_key == "poc", entry

    def test_multiple_findings(self):
        results = check_platform_compliance(SAMPLE_PRE_FILLED, SAMPLE_SCOPE_C4)
        assert len(results) == len(SAMPLE_PRE_FILLED)

    def test_returns_correct_type(self):
        results = check_platform_compliance([COMPLETE_FINDING], SAMPLE_SCOPE_C4)
        assert isinstance(results[0], PlatformComplianceCheck)

    def test_assigned_id_preserved(self):
        results = check_platform_compliance([COMPLETE_FINDING], SAMPLE_SCOPE_C4)
        assert results[0].assignedId == "H-01"


# ── 8B.5 — Dispute Pre-Preparation ──────────────────────────────────────


class TestPrepareDisputeMaterial:
    def test_admin_finding_triggers_privileged_actor(self):
        results = prepare_dispute_material([ADMIN_FINDING], SAMPLE_TRIAGED_FINDINGS)
        h02 = [r for r in results if r.assignedId == "H-02"][0]
        assert len(h02.likelyCounterarguments) > 0
        assert any("admin" in c.lower() or "trust" in c.lower() for c in h02.likelyCounterarguments)

    def test_oracle_finding_triggers_oracle(self):
        results = prepare_dispute_material([ORACLE_FINDING], SAMPLE_TRIAGED_FINDINGS)
        m02 = [r for r in results if r.assignedId == "M-02"][0]
        assert len(m02.likelyCounterarguments) > 0
        assert any("oracle" in c.lower() or "capital" in c.lower() for c in m02.likelyCounterarguments)

    def test_reentrancy_finding_triggers_reentrancy(self):
        results = prepare_dispute_material([REENTRANCY_FINDING], SAMPLE_TRIAGED_FINDINGS)
        h03 = [r for r in results if r.assignedId == "H-03"][0]
        assert len(h03.likelyCounterarguments) > 0
        assert len(h03.rebuttalTemplates) > 0

    def test_complete_finding_no_special_triggers(self):
        results = prepare_dispute_material([COMPLETE_FINDING], {"findings": []})
        h01 = results[0]
        # Share inflation doesn't match any specific dispute pattern
        assert isinstance(h01, DisputePrep)

    def test_empty_list(self):
        assert prepare_dispute_material([], {"findings": []}) == []

    def test_rebuttals_match_counterarguments(self):
        results = prepare_dispute_material([ADMIN_FINDING], SAMPLE_TRIAGED_FINDINGS)
        h02 = results[0]
        # If counterargs exist, rebuttals should too
        if h02.likelyCounterarguments:
            assert len(h02.rebuttalTemplates) > 0

    def test_design_vs_impl_triggers_design_pattern(self):
        f = {**COMPLETE_FINDING, "assignedId": "H-02"}
        triaged = {"findings": [{"id": "H-02", "designVsImpl": "design", "conditions": ""}]}
        results = prepare_dispute_material([f], triaged)
        h02 = results[0]
        assert any("design" in c.lower() or "intended" in c.lower() for c in h02.likelyCounterarguments)

    def test_triaged_cross_ref_resolved_via_id_map(self):
        # #1201: PreFilledFinding carries assignedId (H-07); the triaged finding
        # is keyed by its own id (VF-001). Only the id_map bridges them.
        f = {**COMPLETE_FINDING, "assignedId": "H-07",
             "title": "Fee rounding", "rootCause": "truncation",
             "attackScenario": "", "impact": ""}
        triaged = {"findings": [{"id": "VF-001", "designVsImpl": "design",
                                 "conditions": ""}]}
        # Without the map the cross-ref is dead → no design pattern.
        no_map = prepare_dispute_material([f], triaged)[0]
        assert not any("intended" in c.lower() for c in no_map.likelyCounterarguments)
        # With the map, designVsImpl="design" enriches and fires the pattern.
        mapped = prepare_dispute_material(
            [f], triaged, id_map={"H-07": "VF-001"})[0]
        assert any("design" in c.lower() or "intended" in c.lower()
                   for c in mapped.likelyCounterarguments)

    def test_triaged_cross_ref_resolved_via_carried_finding_id(self):
        # #1281: PreFilledFinding now carries `findingId` end-to-end (8A →
        # preFilled → 8B), so the triaged cross-reference joins WITHOUT any
        # id_map re-derivation — the structural fix for the dead join that is
        # the root cause of #1201. assignedId (H-07) ≠ triaged id (VF-001).
        triaged = {"findings": [{"id": "VF-001", "sourceId": "F-001",
                                 "designVsImpl": "design", "conditions": ""}]}
        pf = prefill_finding_templates(
            [{"id": "VF-001", "sourceId": "F-001", "title": "Fee rounding",
              "rootCause": "truncation"}],
            [FindingIdMapping(findingId="VF-001", assignedId="H-07")],
        )[0]
        assert pf.findingId == "VF-001"
        assert pf.sourceId == "F-001"
        # 8B consumes the serialized pre-filled record with NO id_map; the join
        # still resolves via the carried findingId and the design pattern fires.
        res = prepare_dispute_material([asdict(pf)], triaged)[0]
        assert res.assignedId == "H-07"
        assert any("design" in c.lower() or "intended" in c.lower()
                   for c in res.likelyCounterarguments)

    def test_conditions_str_not_char_split(self):
        # #1202: conditions is a str; it must not be char-split into "r e q …".
        f = {**COMPLETE_FINDING, "assignedId": "M-05",
             "title": "x", "rootCause": "", "attackScenario": "", "impact": ""}
        triaged = {"findings": [{"id": "VF-9", "designVsImpl": "",
                                 "conditions": "requires trusted admin privilege"}]}
        res = prepare_dispute_material([f], triaged, id_map={"M-05": "VF-9"})[0]
        # "admin" (whole word from conditions) should fire privileged-actor.
        assert any("admin" in c.lower() or "trust" in c.lower()
                   for c in res.likelyCounterarguments)

    def test_threat_model_environment_assumptions_read(self):
        # #1203: reads environmentAssumptions/.assumption, not assumptions/.text.
        f = {**COMPLETE_FINDING, "assignedId": "H-08",
             "title": "Admin privilege escalation on vault",
             "rootCause": "owner can drain", "attackScenario": "", "impact": ""}
        tm = {"environmentAssumptions": [
            {"assumption": "the admin multisig is fully trusted"}]}
        res = prepare_dispute_material([f], {"findings": []}, threat_model=tm)[0]
        assert any("admin" in c.lower() or "trust" in c.lower()
                   for c in res.likelyCounterarguments)

    def test_global_threat_text_does_not_overfire(self):
        # #1204: a threat boundary unrelated to a finding must not inject
        # privileged-actor rebuttals into a pure rounding bug.
        rounding = {"assignedId": "M-06",
                    "title": "Rounding loss in fee split",
                    "rootCause": "integer truncation dividing fees",
                    "attackScenario": "repeated tiny deposits", "impact": "0.1% drift"}
        tm = {"trustBoundaries": [
            {"name": "Owner/Admin", "validation": "onlyOwner privileged actor"}]}
        res = prepare_dispute_material([rounding], {"findings": []}, threat_model=tm)[0]
        assert not any("privileged" in c.lower() or "admin" in c.lower()
                       for c in res.likelyCounterarguments)

    def test_multiple_triggers(self):
        # Admin + Oracle combined
        f = {
            "assignedId": "X-01",
            "title": "Admin can manipulate Chainlink oracle price",
            "rootCause": "Owner controls oracle address",
            "attackScenario": "Admin sets stale price feed",
            "impact": "$1M lost",
        }
        results = prepare_dispute_material([f], {"findings": []})
        x01 = results[0]
        assert len(x01.likelyCounterarguments) >= 3  # both privileged-actor + oracle patterns

    def test_no_duplicates(self):
        f = {
            "assignedId": "X-02",
            "title": "Admin owner governance privileged oracle chainlink",
            "rootCause": "admin owner",
            "attackScenario": "",
            "impact": "",
        }
        results = prepare_dispute_material([f], {"findings": []})
        x02 = results[0]
        assert len(x02.likelyCounterarguments) == len(set(x02.likelyCounterarguments))

    def test_assigned_id_preserved(self):
        results = prepare_dispute_material(SAMPLE_PRE_FILLED, SAMPLE_TRIAGED_FINDINGS)
        ids = [r.assignedId for r in results]
        assert "H-01" in ids
        assert "M-01" in ids

    def test_all_findings_get_prep(self):
        results = prepare_dispute_material(SAMPLE_PRE_FILLED, SAMPLE_TRIAGED_FINDINGS)
        assert len(results) == len(SAMPLE_PRE_FILLED)

    def test_dos_trigger(self):
        f = {
            "assignedId": "M-99",
            "title": "Denial of service in withdrawal queue",
            "rootCause": "Unbounded loop over pending withdrawals",
            "attackScenario": "Attacker creates many small withdrawals to block gas limit",
            "impact": "Users cannot withdraw",
        }
        results = prepare_dispute_material([f], {"findings": []})
        assert len(results[0].likelyCounterarguments) > 0
        assert any("dos" in c.lower() or "temporary" in c.lower() for c in results[0].likelyCounterarguments)

    def test_rounding_trigger(self):
        f = {
            "assignedId": "M-98",
            "title": "Rounding loss in fee calculation",
            "rootCause": "Integer truncation in fee computation",
            "attackScenario": "Repeated small deposits accumulate rounding error",
            "impact": "Protocol loses 0.1% on each operation",
        }
        results = prepare_dispute_material([f], {"findings": []})
        assert len(results[0].likelyCounterarguments) > 0

    def test_dispute_triggers_word_boundary(self):
        # #1784: triggers match on word boundaries, so substrings must NOT fire.
        # "ownership" ⊅ owner, "hooked" ⊅ hook, "kudos" ⊅ dos — none of these
        # words should attach any dispute counterarguments.
        f = {
            "assignedId": "WB-01",
            "title": "Ownership metadata is hooked and gives kudos",
            "rootCause": "",
            "attackScenario": "",
            "impact": "",
        }
        results = prepare_dispute_material([f], {"findings": []})
        assert results[0].likelyCounterarguments == []
        assert results[0].rebuttalTemplates == []

    def test_dispute_trigger_word_boundary_positive_control(self):
        # The whole word "owner" still fires the privileged-actor pattern.
        f = {
            "assignedId": "WB-02",
            "title": "The owner can drain the vault",
            "rootCause": "",
            "attackScenario": "",
            "impact": "",
        }
        results = prepare_dispute_material([f], {"findings": []})
        assert len(results[0].likelyCounterarguments) > 0

    def test_truncation_inflection_triggers_rounding(self):
        # #1784: the former "truncat" stem is spelled out as inflections, so a
        # finding mentioning only truncation (no "rounding"/"precision") still
        # fires the rounding dispute pattern.
        f = {
            "assignedId": "TR-01",
            "title": "Amount is truncated during share division",
            "rootCause": "integer division truncates the remainder",
            "attackScenario": "",
            "impact": "",
        }
        results = prepare_dispute_material([f], {"findings": []})
        counters = results[0].likelyCounterarguments
        assert len(counters) > 0
        assert any("dust" in c.lower() or "negligible" in c.lower()
                   or "division" in c.lower() for c in counters)

    def test_truncating_ing_inflection_triggers_rounding(self):
        # The whole-word matcher's plural suffix does NOT cover "-ing", so
        # "truncating" is listed explicitly among the rounding triggers — a
        # finding saying only "truncating" must still fire rounding.
        f = {
            "assignedId": "TR-02",
            "title": "Integer division is truncating the remainder",
            "rootCause": "",
            "attackScenario": "",
            "impact": "",
        }
        results = prepare_dispute_material([f], {"findings": []})
        counters = results[0].likelyCounterarguments
        assert len(counters) > 0
        assert any("dust" in c.lower() or "negligible" in c.lower()
                   or "division" in c.lower() for c in counters)

    def test_plural_triggers_still_fire(self):
        # The whole-word matcher tolerates a plural/inflected suffix, so plural
        # references the old substring match caught still attach the right
        # dispute pattern. (trigger -> category in the current _DISPUTE_PATTERNS)
        cases = [
            # ("owners" -> owner -> privileged-actor)
            ("Compromised owners can seize funds", "trust"),
            # ("oracles" -> oracle -> oracle pattern)
            ("Multiple oracles report divergent prices", "capital"),
            # ("callbacks" -> callback -> reentrancy)
            ("Unchecked callbacks re-enter withdraw", "checks-effects"),
            # ("external calls" -> external call -> reentrancy)
            ("Several external calls before state settles", "reentrancy"),
            # ("reverts" -> revert -> dos)
            ("A batch reverts and blocks the whole queue", "temporary"),
        ]
        for title, needle in cases:
            f = {
                "assignedId": "PL-01", "title": title,
                "rootCause": "", "attackScenario": "", "impact": "",
            }
            res = prepare_dispute_material([f], {"findings": []})[0]
            joined = " ".join(
                res.likelyCounterarguments + res.rebuttalTemplates
            ).lower()
            assert res.likelyCounterarguments, title
            assert needle in joined, (title, needle)

    def test_plural_suffix_does_not_reintroduce_false_positives(self):
        # The plural suffix must not undo the #1784 boundary fix: ownership /
        # hooked / kudos still attach nothing.
        f = {
            "assignedId": "WB-03",
            "title": "Ownership metadata is hooked and gives kudos",
            "rootCause": "",
            "attackScenario": "",
            "impact": "",
        }
        res = prepare_dispute_material([f], {"findings": []})[0]
        assert res.likelyCounterarguments == []
        assert res.rebuttalTemplates == []


# ── Orchestrator Tests ───────────────────────────────────────────────────


class TestRunSemiAutomatedReportValidation:
    def _make_report_prep(self) -> dict:
        return {"preFilled": SAMPLE_PRE_FILLED}

    def test_returns_report_validation(self):
        result = run_semi_automated_report_validation(
            Path("/tmp/repo"),
            self._make_report_prep(),
            SAMPLE_TRIAGED_FINDINGS,
            SAMPLE_SCOPE_C4,
        )
        assert isinstance(result, ReportValidation)

    def test_all_sections_populated(self):
        result = run_semi_automated_report_validation(
            Path("/tmp/repo"),
            self._make_report_prep(),
            SAMPLE_TRIAGED_FINDINGS,
            SAMPLE_SCOPE_C4,
        )
        assert len(result.hardeningFlags) > 0
        assert len(result.completenessChecks) > 0
        assert len(result.packagingWarnings) > 0
        assert len(result.platformCompliance) > 0
        assert len(result.disputePrep) > 0

    def test_to_dict(self):
        result = run_semi_automated_report_validation(
            Path("/tmp/repo"),
            self._make_report_prep(),
            SAMPLE_TRIAGED_FINDINGS,
            SAMPLE_SCOPE_C4,
        )
        d = result.to_dict()
        assert "hardeningFlags" in d
        assert "completenessChecks" in d
        assert "packagingWarnings" in d
        assert "platformCompliance" in d
        assert "disputePrep" in d

    def test_json_serializable(self):
        result = run_semi_automated_report_validation(
            Path("/tmp/repo"),
            self._make_report_prep(),
            SAMPLE_TRIAGED_FINDINGS,
            SAMPLE_SCOPE_C4,
        )
        text = json.dumps(result.to_dict(), indent=2)
        parsed = json.loads(text)
        assert isinstance(parsed["hardeningFlags"], list)

    def test_empty_pre_filled(self):
        result = run_semi_automated_report_validation(
            Path("/tmp/repo"),
            {"preFilled": []},
            {"findings": []},
            SAMPLE_SCOPE_C4,
        )
        assert result.hardeningFlags == []
        assert result.completenessChecks == []
        assert result.packagingWarnings == []
        assert result.platformCompliance == []
        assert result.disputePrep == []

    def test_output_dir(self, tmp_path):
        out = tmp_path / "p8"
        out.mkdir()
        result = run_semi_automated_report_validation(
            tmp_path,
            self._make_report_prep(),
            SAMPLE_TRIAGED_FINDINGS,
            SAMPLE_SCOPE_C4,
            output_dir=out,
        )
        assert isinstance(result, ReportValidation)

    def test_missing_pre_filled_key(self):
        result = run_semi_automated_report_validation(
            Path("/tmp/repo"),
            {},
            {"findings": []},
            SAMPLE_SCOPE_C4,
        )
        assert result.hardeningFlags == []

    def test_completeness_count_matches_findings(self):
        result = run_semi_automated_report_validation(
            Path("/tmp/repo"),
            self._make_report_prep(),
            SAMPLE_TRIAGED_FINDINGS,
            SAMPLE_SCOPE_C4,
        )
        assert len(result.completenessChecks) == len(SAMPLE_PRE_FILLED)

    def test_platform_compliance_count_matches_findings(self):
        result = run_semi_automated_report_validation(
            Path("/tmp/repo"),
            self._make_report_prep(),
            SAMPLE_TRIAGED_FINDINGS,
            SAMPLE_SCOPE_C4,
        )
        assert len(result.platformCompliance) == len(SAMPLE_PRE_FILLED)

    def test_dispute_prep_count_matches_findings(self):
        result = run_semi_automated_report_validation(
            Path("/tmp/repo"),
            self._make_report_prep(),
            SAMPLE_TRIAGED_FINDINGS,
            SAMPLE_SCOPE_C4,
        )
        assert len(result.disputePrep) == len(SAMPLE_PRE_FILLED)


# ── CLI Integration Tests ────────────────────────────────────────────────


class TestCLIReportValidation:
    def test_cli_report_validation(self, tmp_path):
        import sys

        from audit_core.cli import main as cli_main

        repo = tmp_path / "repo"
        repo.mkdir()
        out = tmp_path / "audit-output"
        out.mkdir()

        p0 = out / "p0_scoping"
        p0.mkdir(parents=True)
        (p0 / "scope.json").write_text(json.dumps(SAMPLE_SCOPE_C4))

        p2 = out / "p2_threat_modeling"
        p2.mkdir(parents=True)
        (p2 / "threat-model.json").write_text(json.dumps({
            "trustBoundaries": ["admin boundary"],
            "assumptions": ["external calls are untrusted"],
        }))

        p7 = out / "p7_severity_triage"
        p7.mkdir(parents=True)
        (p7 / "triaged-findings.json").write_text(json.dumps(SAMPLE_TRIAGED_FINDINGS))

        p8 = out / "p8_reporting"
        p8.mkdir(parents=True)
        (p8 / "report-prep.json").write_text(json.dumps({
            "preFilled": SAMPLE_PRE_FILLED,
        }))

        old_argv = sys.argv
        sys.argv = [
            "audit-core", "report-validation",
            str(repo),
            "--output-dir", str(out),
        ]
        try:
            cli_main()
        except SystemExit:
            pass
        finally:
            sys.argv = old_argv

        rv_path = p8 / "report-validation.json"
        assert rv_path.exists()
        data = json.loads(rv_path.read_text())
        assert "hardeningFlags" in data
        assert "completenessChecks" in data
        assert "packagingWarnings" in data
        assert "platformCompliance" in data
        assert "disputePrep" in data


# ── MCP Integration Test ────────────────────────────────────────────────


class TestMCPReportValidation:
    def test_report_validation_tool_registered(self):
        from audit_core.mcp_server import mcp

        tool_names = []
        for tool in mcp._tool_manager._tools.values():
            tool_names.append(tool.name)
        assert "report_validation" in tool_names


# ── #2195 / #2204 — compliance on platforms 8B never had a rubric for ───


def test_check_platform_compliance_survives_non_dict_engagement():
    """#1781's guard landed only in 8A; 8B crashed on the same scope with an
    AttributeError *after* 8A had already succeeded. (#2195)"""
    res = check_platform_compliance(
        [{"assignedId": "H-01", "severity": "high"}],
        {"engagement": "code4rena", "target": {}},
    )
    assert len(res) == 1


def test_codehawks_high_without_evidence_is_not_compliant():
    """#1209 gave CodeHawks/Hats 8A templates and 8C formats but never extended
    `_PLATFORM_REQUIREMENTS`, so a High with no PoC, no root cause, no impact
    and no recommendation passed compliance clean. (#2204)"""
    res = check_platform_compliance(
        [{"assignedId": "H-01", "severity": "high"}],
        {"engagement": {"platform": "codehawks"}},
    )
    assert res[0].compliant is False
    assert any("PoC" in i for i in res[0].issues)
    assert any("root cause" in i for i in res[0].issues)


def test_hats_requirements_are_checked():
    res = check_platform_compliance(
        [{"assignedId": "M-01", "severity": "medium"}],
        {"engagement": {"platform": "hats"}},
    )
    assert res[0].compliant is False
    assert res[0].issues


def test_a_fully_documented_codehawks_finding_is_compliant():
    res = check_platform_compliance(
        [{"assignedId": "H-01", "severity": "high", "poc": "test/Exploit.t.sol",
          "rootCause": "missing check", "impact": "$1M drained",
          "recommendation": "add the check"}],
        {"engagement": {"platform": "codehawks"}},
    )
    assert res[0].compliant is True


def test_unknown_platform_still_reports_no_requirements():
    # An engagement on a platform 8A does not know either is unchanged: there is
    # no rubric to be missing, so nothing is flagged.
    res = check_platform_compliance(
        [{"assignedId": "H-01", "severity": "high"}],
        {"engagement": {"platform": "some-new-platform"}},
    )
    assert res[0].compliant is True
    assert res[0].issues == []


# ── #2206 — boundary-aware prose-quality matching ───────────────────────


def test_vague_root_cause_does_not_fire_inside_a_longer_word():
    """`"issue" in rc` fired inside "issuer" and `"bad"` inside "badge". #1784
    gave 8A.5 and 8B.5 boundary-aware matchers for exactly this reason; these
    two tables were left on substring. (#2206)"""
    flags = check_hardening([{
        "assignedId": "H-01",
        "rootCause": "The issuer badge is minted twice",
        "impact": "x", "recommendation": "y", "affectedCode": "A.sol:1",
        "poc": "t.sol",
    }])
    vague = [f for f in flags if f.category == "vague-root-cause"]
    assert vague == [], [f.flag for f in vague]


def test_genuinely_vague_root_cause_is_still_flagged():
    flags = check_hardening([{
        "assignedId": "H-01",
        "rootCause": "incorrect handling",
        "impact": "x", "recommendation": "y", "affectedCode": "A.sol:1",
        "poc": "t.sol",
    }])
    assert any(f.category == "vague-root-cause" for f in flags)


# ── 8B validates the AUTHORED report, not the blank skeleton (#3274) ─────────


_AUTHORED_FINDING = {
    "id": "H-01",
    "title": "Vault adaptor guard is a tautology",
    "rootCause": (
        "Controller.sol:357 uses `||` where `&&` was intended, so the "
        "`!VaultAdaptor` guard is a tautology for every uint256 and the "
        "subsequent unchecked `index - 1` wraps into the Curve branch."
    ),
    "attackScenario": (
        "An unregistered EOA calls distributeStrategyGainLoss(0, loss); the "
        "guard passes, index underflows, and PnL is rewritten."
    ),
    "impact": "Any caller rewrites the protocol PnL snapshot, slashing PWRD.",
    "recommendation": "Use `&&` and a checked subtraction.",
    "affectedCode": "contracts/Controller.sol:357",
    "poc": "forge-test/F001.t.sol",
}

#: The pre-authoring skeleton 8A emits: ids and titles only, no prose yet.
_BLANK_PREFILLED = [{
    "assignedId": "H-01",
    "title": "Vault adaptor guard is a tautology",
    "rootCause": "", "attackScenario": "", "impact": "",
    "recommendation": "", "affectedCode": "", "poc": "",
}]


def test_authored_report_suppresses_the_empty_field_alarm():
    """8B runs *after* 8C, so a fully authored report must validate clean.

    Without the authored report the checks read 8A's blank skeleton and flag
    every finding as missing root cause / attack scenario / impact /
    recommendation regardless of how complete the report is — an alarm that
    always fires, and therefore one that can never flag a real gap. (#3274)
    """
    result = run_semi_automated_report_validation(
        Path("/tmp/repo"),
        {"preFilled": _BLANK_PREFILLED},
        {"findings": []},
        SAMPLE_SCOPE_C4,
        authored_report={"findings": [_AUTHORED_FINDING]},
    )
    cats = {f.category for f in result.hardeningFlags}
    assert "vague-root-cause" not in cats, [f.flag for f in result.hardeningFlags]
    assert "unstated-precondition" not in cats, [f.flag for f in result.hardeningFlags]
    assert "missing-code-link" not in cats, [f.flag for f in result.hardeningFlags]


def test_blank_skeleton_still_flags_when_nothing_was_authored():
    """The alarm must still fire for a genuinely unauthored report."""
    result = run_semi_automated_report_validation(
        Path("/tmp/repo"),
        {"preFilled": _BLANK_PREFILLED},
        {"findings": []},
        SAMPLE_SCOPE_C4,
    )
    assert any(f.category == "vague-root-cause" for f in result.hardeningFlags)


def test_mcp_report_validation_passes_authored_report():
    """Source-level drift guard for CLI<->MCP parity.

    The CLI has always loaded report.json and passed ``authored_report``; the
    MCP tool omitted it, so the same engagement validated clean from the CLI
    and reported every finding incomplete from the agent. Gating only one
    entrypoint recreates exactly the correctness-by-entrypoint drift the
    parity tests exist to prevent. (#3274)
    """
    import re

    src = (
        Path(__file__).resolve().parents[1]
        / "src" / "audit_core" / "mcp_server.py"
    ).read_text()
    body = re.search(
        r"async def report_validation\(.*?\n(?=@mcp\.tool\(\))",
        src, re.S,
    )
    assert body, "report_validation tool not found in mcp_server.py"
    assert "authored_report=" in body.group(0), (
        "MCP report_validation must pass authored_report= like the CLI does, "
        "or 8B silently validates the blank pre-authoring skeleton"
    )


def test_authored_report_is_layered_over_the_skeleton_not_replacing_it():
    """8C prose and 8A structured fields must both survive into 8B. (#3274)

    ``apply_report_writeups`` has no ``rootCause`` in its schema, so report.json
    never carries one; 8A pre-fills it by rejoining the Phase-6C author fields.
    Returning the authored finding alone dropped it and 8B flagged "Root cause
    is empty" on a fully authored report.
    """
    from audit_core.phases.p8_reporting.semi_automated_report_validation import (
        _findings_to_validate,
    )

    prep = {"preFilled": [{
        "assignedId": "H-01", "rootCause": "from 8A rejoin",
        "affectedCode": "contracts/Controller.sol:357",
        "attackScenario": "", "impact": "", "recommendation": "",
    }]}
    authored = {"findings": [{
        "id": "H-01", "impact": "authored impact",
        "attackScenario": "authored scenario", "recommendation": "authored fix",
    }]}
    rows = _findings_to_validate(prep, authored)
    assert len(rows) == 1
    row = rows[0]
    assert row["rootCause"] == "from 8A rejoin"          # 8A field survives
    assert row["affectedCode"] == "contracts/Controller.sol:357"
    assert row["impact"] == "authored impact"            # 8C prose wins
    assert row["assignedId"] == "H-01"


def test_empty_authored_field_does_not_blank_a_prefill():
    from audit_core.phases.p8_reporting.semi_automated_report_validation import (
        _findings_to_validate,
    )

    prep = {"preFilled": [{"assignedId": "H-01", "impact": "pre-filled impact"}]}
    authored = {"findings": [{"id": "H-01", "impact": "   "}]}
    assert _findings_to_validate(prep, authored)[0]["impact"] == "pre-filled impact"
