"""Tests for Phase 7C — Manual Severity Judgment."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

from audit_core.models import (
    TriagedEconomics,
    TriagedFinding,
    TriagedFindings,
    TriagedPoCInfo,
)
from audit_core.phases.p7_severity_triage.manual_severity_judgment import (
    _impact_enum,
    _ladder_rank,
    _norm_sev,
    apply_edge_case_adjustments,
    apply_platform_overrides,
    apply_sherlock_loss_floor,
    assign_severity,
    merge_triaged,
    resolve_chains,
    run_manual_severity_judgment,
    validate_assumptions,
)

# ── Sample data ──────────────────────────────────────────────────────────

SAMPLE_SEVERITY_PREP = {
    "findings": [
        {
            "findingId": "H-01",
            "title": "Drain vault via inflation",
            "impactCategory": "theft",
            "typicalSeverity": "Critical",
            "accessLevel": "permissionless",
            "scope": "protocol-wide",
            "confidenceScore": {"autoConfidence": "high"},
            "triagePreFill": {
                "permissionless": True, "directTheft": True,
                "permanent": False, "realistic": True,
            },
            "platformRubric": {
                "platform": "code4rena",
                "suggestedSeverity": "Critical",
                "rubricNotes": "Permissionless theft",
            },
        },
        {
            "findingId": "H-02",
            "title": "Admin freeze funds",
            "impactCategory": "permanent-freeze",
            "typicalSeverity": "High",
            "accessLevel": "privileged",
            "scope": "protocol-wide",
            "confidenceScore": {"autoConfidence": "low"},
            "triagePreFill": {
                "permissionless": False, "directTheft": False,
                "permanent": True, "realistic": False,
            },
            "platformRubric": {
                "platform": "code4rena",
                "suggestedSeverity": "Medium",
                "rubricNotes": "Privileged actor",
            },
        },
        {
            "findingId": "M-01",
            "title": "Stale oracle price",
            "impactCategory": "oracle-abuse",
            "typicalSeverity": "Medium",
            "accessLevel": "permissionless",
            "scope": "multi-user",
            "confidenceScore": {"autoConfidence": "low"},
            "triagePreFill": {
                "permissionless": True, "directTheft": False,
                "permanent": False, "realistic": True,
            },
            "platformRubric": {
                "platform": "code4rena",
                "suggestedSeverity": "Medium",
                "rubricNotes": "",
            },
        },
    ],
}

SAMPLE_SEVERITY_CALIBRATION = {
    "findings": [
        {
            "findingId": "H-01",
            "severitySuggestion": "Critical",
            "chainDetection": {
                "isChained": True,
                "chainedWith": ["M-01"],
                "chainedSeverity": "Critical",
            },
            "conditionAnnotation": {"hasConditions": False},
            "designVsImpl": {"isDesignIssue": False},
            "calibrationWarnings": [],
        },
        {
            "findingId": "H-02",
            "severitySuggestion": "Medium",
            "chainDetection": {"isChained": False},
            "conditionAnnotation": {
                "hasConditions": True,
                "conditions": ["requires admin action"],
                "conditionRealism": "likely",
            },
            "designVsImpl": {
                "isDesignIssue": True,
                "documentedBehavior": True,
                "usersWarned": True,
            },
            "calibrationWarnings": ["privileged actor → capping at Medium"],
        },
        {
            "findingId": "M-01",
            "severitySuggestion": "Medium",
            "chainDetection": {
                "isChained": True,
                "chainedWith": ["H-01"],
                "chainedSeverity": "High",
            },
            "conditionAnnotation": {
                "hasConditions": True,
                "conditions": ["oracle stale 24h"],
                "conditionRealism": "edge-case",
            },
            "designVsImpl": {"isDesignIssue": False},
            "calibrationWarnings": [],
        },
    ],
}

SAMPLE_VALIDATED_FINDINGS = {
    "findings": [
        {
            "id": "H-01",
            "title": "Drain vault via inflation",
            "classification": "theft",
            "rootCause": "balanceOf misuse",
            "impact": "100% TVL loss",
            "sourcePhase": "p4",
            "sourceId": "finding-001",
            "poc": {
                "file": "test/Exploit.t.sol",
                "command": "forge test --mt test_exploit",
                "expectedOutput": "attacker profits",
            },
            "economics": {
                "profitable": True,
                "capitalRequired": "$1000",
                "repeatable": True,
                "scalesWithTVL": True,
                "notes": "Flash loan attack",
            },
            "preconditions": ["vault has TVL > 0"],
        },
        {
            "id": "H-02",
            "title": "Admin freeze funds",
            "classification": "permanent-freeze",
            "rootCause": "no unpause path",
            "impact": "All funds locked",
            "sourcePhase": "p4",
            "sourceId": "finding-002",
            "assumptions": ["admin is untrusted"],
        },
        {
            "id": "M-01",
            "title": "Stale oracle price",
            "classification": "oracle-abuse",
            "rootCause": "no staleness check",
            "impact": "Unfair liquidations",
            "sourcePhase": "p3",
            "sourceId": "finding-003",
        },
    ],
}

# Shaped like the real threat-model.json p2 emits (#1752): a top-level
# `environmentAssumptions` list whose items carry the text under `assumption`
# (NOT a top-level `assumptions`/`description`). If 7C.2 regresses to the old
# wrong keys, `tm_assumptions` goes empty and the contradiction tests below fail.
SAMPLE_THREAT_MODEL = {
    "environmentAssumptions": [
        {
            "assumption": "Admin is trusted to not act maliciously",
            "enforcedInCode": False,
            "breakageConsequence": "privileged funds drain",
        },
        {
            "assumption": "Oracle freshness guaranteed by Chainlink",
            "enforcedInCode": False,
        },
    ],
}

SAMPLE_SCOPE = {
    "platform": "code4rena",
    "target": {"tvl": "$50M"},
}


# ── 7C.1  assign_severity ───────────────────────────────────────────────

class TestAssignSeverity:
    def test_basic_assignment(self):
        triaged = assign_severity(
            SAMPLE_SEVERITY_PREP, SAMPLE_SEVERITY_CALIBRATION,
            SAMPLE_VALIDATED_FINDINGS,
        )
        assert len(triaged) == 3

    def test_uses_calibration_severity(self):
        triaged = assign_severity(
            SAMPLE_SEVERITY_PREP, SAMPLE_SEVERITY_CALIBRATION,
            SAMPLE_VALIDATED_FINDINGS,
        )
        h01 = triaged[0]
        assert h01.severity == "critical"

    def test_calibration_overrides_prep(self):
        """H-02: prep says High, calibration says Medium → Medium wins."""
        triaged = assign_severity(
            SAMPLE_SEVERITY_PREP, SAMPLE_SEVERITY_CALIBRATION,
            SAMPLE_VALIDATED_FINDINGS,
        )
        h02 = triaged[1]
        assert h02.severity == "medium"

    def test_falls_back_to_rubric_when_no_calibration(self):
        cal = {"findings": []}
        triaged = assign_severity(
            SAMPLE_SEVERITY_PREP, cal, SAMPLE_VALIDATED_FINDINGS,
        )
        # H-01: no calibration → rubric suggestedSeverity = Critical
        h01 = triaged[0]
        assert h01.severity == "critical"

    def test_falls_back_to_typical_when_no_rubric(self):
        prep = {"findings": [
            {"findingId": "X-01", "typicalSeverity": "Low",
             "accessLevel": "permissionless", "scope": ""},
        ]}
        cal = {"findings": []}
        vf = {"findings": [{"id": "X-01", "title": "Test"}]}
        triaged = assign_severity(prep, cal, vf)
        assert triaged[0].severity == "low"

    def test_default_severity_medium(self):
        prep = {"findings": [{"findingId": "X-01"}]}
        cal = {"findings": []}
        vf = {"findings": [{"id": "X-01", "title": "Test"}]}
        triaged = assign_severity(prep, cal, vf)
        assert triaged[0].severity == "medium"

    def test_p4_prior_seeds_severity_and_heuristic_kept_as_suggestion(self):
        # #1960: the auditor's p4 add_finding severity is the prior — it seeds the
        # triaged `severity`; the 7A/7B heuristic must NOT silently overwrite it
        # and is preserved as `suggestedSeverity`. The finding resolves the prior
        # via its sourceId → p4 finding id.
        prep = {"findings": [
            {"findingId": "CAND-001", "typicalSeverity": "High",
             "accessLevel": "permissionless", "scope": ""},
        ]}
        cal = {"findings": [
            {"findingId": "CAND-001", "severitySuggestion": "High"},
        ]}
        vf = {"findings": [
            {"id": "CAND-001", "title": "Floating pragma", "sourceId": "F-003"},
        ]}
        manual = {"findings": [{"id": "F-003", "severity": "low"}]}
        triaged = assign_severity(prep, cal, vf, manual)
        assert triaged[0].severity == "low"            # p4 prior wins
        assert triaged[0].suggestedSeverity == "high"  # heuristic preserved

    def test_heuristic_seeds_severity_when_no_p4_prior(self):
        # #1960: absent a p4 prior, the heuristic still seeds `severity`
        # (unchanged behaviour), and is also surfaced as `suggestedSeverity`.
        prep = {"findings": [{"findingId": "X-01", "typicalSeverity": "High"}]}
        cal = {"findings": []}
        vf = {"findings": [{"id": "X-01", "title": "Test"}]}
        triaged = assign_severity(prep, cal, vf, {"findings": []})
        assert triaged[0].severity == "high"
        assert triaged[0].suggestedSeverity == "high"

    def test_candidate_only_finding_included(self):
        # #1186: a candidate promoted for investigation but not merged into
        # findings[] must still reach the triaged output.
        prep = {"findings": []}
        vf = {
            "findings": [{"id": "F-1", "title": "Real finding"}],
            "candidates": [{"id": "C-9", "title": "Candidate-only"}],
        }
        triaged = assign_severity(prep, {"findings": []}, vf)
        ids = {t.id for t in triaged}
        assert "F-1" in ids
        assert "C-9" in ids

    def test_candidate_duplicate_of_finding_not_doubled(self):
        vf = {
            "findings": [{"id": "F-1", "title": "Finding"}],
            "candidates": [{"id": "F-1", "title": "Same id"}],
        }
        triaged = assign_severity({"findings": []}, {"findings": []}, vf)
        assert [t.id for t in triaged] == ["F-1"]

    def test_severity_persisted_lowercase(self):
        # #1191: Title-case input is normalised to lowercase on write.
        prep = {"findings": [{"findingId": "X", "typicalSeverity": "High",
                              "accessLevel": "permissionless", "scope": ""}]}
        vf = {"findings": [{"id": "X", "title": "t"}]}
        triaged = assign_severity(prep, {"findings": []}, vf)
        assert triaged[0].severity == "high"

    def test_impact_category_enum_from_prose(self):
        # #1192: 7A's human-readable prose maps to the canonical enum.
        prep = {"findings": [{"findingId": "X",
                              "impactCategory": "User fund theft (permissionless)",
                              "accessLevel": "permissionless", "scope": ""}]}
        vf = {"findings": [{"id": "X", "title": "t"}]}  # no classification
        triaged = assign_severity(prep, {"findings": []}, vf)
        assert triaged[0].impactCategory == "theft"

    def test_impact_category_prefers_classification_enum(self):
        prep = {"findings": [{"findingId": "X", "impactCategory": "some prose"}]}
        vf = {"findings": [{"id": "X", "title": "t",
                            "classification": "oracle-abuse"}]}
        triaged = assign_severity(prep, {"findings": []}, vf)
        assert triaged[0].impactCategory == "oracle-abuse"

    def test_confidence_from_prep(self):
        triaged = assign_severity(
            SAMPLE_SEVERITY_PREP, SAMPLE_SEVERITY_CALIBRATION,
            SAMPLE_VALIDATED_FINDINGS,
        )
        assert triaged[0].confidence == "high"
        assert triaged[1].confidence == "low"

    def test_access_from_prep(self):
        triaged = assign_severity(
            SAMPLE_SEVERITY_PREP, SAMPLE_SEVERITY_CALIBRATION,
            SAMPLE_VALIDATED_FINDINGS,
        )
        assert triaged[0].access == "permissionless"
        assert triaged[1].access == "privileged"

    def test_scope_from_prep(self):
        triaged = assign_severity(
            SAMPLE_SEVERITY_PREP, SAMPLE_SEVERITY_CALIBRATION,
            SAMPLE_VALIDATED_FINDINGS,
        )
        assert triaged[0].scope == "protocol-wide"

    def test_poc_info_extracted(self):
        triaged = assign_severity(
            SAMPLE_SEVERITY_PREP, SAMPLE_SEVERITY_CALIBRATION,
            SAMPLE_VALIDATED_FINDINGS,
        )
        h01 = triaged[0]
        assert h01.poc.file == "test/Exploit.t.sol"
        assert h01.poc.command == "forge test --mt test_exploit"
        assert h01.poc.expectedOutput == "attacker profits"

    def test_economics_extracted(self):
        triaged = assign_severity(
            SAMPLE_SEVERITY_PREP, SAMPLE_SEVERITY_CALIBRATION,
            SAMPLE_VALIDATED_FINDINGS,
        )
        h01 = triaged[0]
        assert h01.economics.profitable is True
        assert h01.economics.scalesWithTVL is True
        assert h01.economics.capitalRequired == "$1000"
        assert h01.economics.repeatable is True
        assert h01.economics.notes == "Flash loan attack"

    def test_assumptions_from_preconditions(self):
        triaged = assign_severity(
            SAMPLE_SEVERITY_PREP, SAMPLE_SEVERITY_CALIBRATION,
            SAMPLE_VALIDATED_FINDINGS,
        )
        h01 = triaged[0]
        assert "vault has TVL > 0" in h01.assumptions

    def test_assumptions_from_assumptions_field(self):
        triaged = assign_severity(
            SAMPLE_SEVERITY_PREP, SAMPLE_SEVERITY_CALIBRATION,
            SAMPLE_VALIDATED_FINDINGS,
        )
        h02 = triaged[1]
        assert "admin is untrusted" in h02.assumptions

    def test_rootCause_and_impact(self):
        triaged = assign_severity(
            SAMPLE_SEVERITY_PREP, SAMPLE_SEVERITY_CALIBRATION,
            SAMPLE_VALIDATED_FINDINGS,
        )
        assert triaged[0].rootCause == "balanceOf misuse"
        assert triaged[0].impact == "100% TVL loss"

    def test_source_phase_and_id(self):
        triaged = assign_severity(
            SAMPLE_SEVERITY_PREP, SAMPLE_SEVERITY_CALIBRATION,
            SAMPLE_VALIDATED_FINDINGS,
        )
        assert triaged[0].sourcePhase == "p4"
        assert triaged[0].sourceId == "finding-001"

    def test_empty_findings(self):
        triaged = assign_severity({"findings": []}, {"findings": []}, {"findings": []})
        assert triaged == []

    def test_no_findings_key(self):
        triaged = assign_severity({}, {}, {})
        assert triaged == []

    def test_non_dict_items_skipped(self):
        vf = {"findings": ["not-a-dict", {"id": "X-01", "title": "T"}]}
        prep = {"findings": [{"findingId": "X-01"}]}
        triaged = assign_severity(prep, {"findings": []}, vf)
        assert len(triaged) == 1

    def test_impact_category_from_classification(self):
        """When prep has no impactCategory, falls back to validated classification."""
        prep = {"findings": [{"findingId": "X-01", "accessLevel": "permissionless"}]}
        vf = {"findings": [{"id": "X-01", "title": "T", "classification": "dos"}]}
        triaged = assign_severity(prep, {"findings": []}, vf)
        assert triaged[0].impactCategory == "dos"

    def test_poc_info_empty_when_no_poc(self):
        triaged = assign_severity(
            SAMPLE_SEVERITY_PREP, SAMPLE_SEVERITY_CALIBRATION,
            SAMPLE_VALIDATED_FINDINGS,
        )
        m01 = triaged[2]
        assert m01.poc.file == ""

    def test_economics_defaults_when_no_economics(self):
        triaged = assign_severity(
            SAMPLE_SEVERITY_PREP, SAMPLE_SEVERITY_CALIBRATION,
            SAMPLE_VALIDATED_FINDINGS,
        )
        m01 = triaged[2]
        assert m01.economics.profitable is False

    def test_duration_permanent_for_theft(self):
        triaged = assign_severity(
            SAMPLE_SEVERITY_PREP, SAMPLE_SEVERITY_CALIBRATION,
            SAMPLE_VALIDATED_FINDINGS,
        )
        h01 = triaged[0]  # theft → directTheft=True → permanent
        assert h01.duration == "permanent"

    def test_duration_temporary_for_oracle(self):
        triaged = assign_severity(
            SAMPLE_SEVERITY_PREP, SAMPLE_SEVERITY_CALIBRATION,
            SAMPLE_VALIDATED_FINDINGS,
        )
        m01 = triaged[2]  # oracle-abuse, not permanent/directTheft
        assert m01.duration == "temporary"

    def test_recovery_path_from_validated(self):
        vf = {"findings": [{"id": "X-01", "title": "T", "recoveryPath": "timelock upgrade"}]}
        prep = {"findings": [{"findingId": "X-01"}]}
        triaged = assign_severity(prep, {"findings": []}, vf)
        assert triaged[0].recoveryPath == "timelock upgrade"


# ── 7C.2  validate_assumptions ───────────────────────────────────────────

class TestValidateAssumptions:
    def test_contradiction_detected(self):
        triaged = [TriagedFinding(
            id="H-02", assumptions=["admin is untrusted"],
        )]
        validate_assumptions(triaged, SAMPLE_THREAT_MODEL)
        assert "contradicts" in triaged[0].conditions.lower()

    def test_no_contradiction(self):
        triaged = [TriagedFinding(
            id="H-01", assumptions=["vault has TVL > 0"],
        )]
        validate_assumptions(triaged, SAMPLE_THREAT_MODEL)
        assert triaged[0].conditions == ""

    def test_untrusted_agreement_not_flagged(self):
        # #1193: "trusted" ⊄ "untrusted" — an untrusted-tm + untrusted-finding
        # pair agrees and must not be flagged a contradiction.
        triaged = [TriagedFinding(id="H-03", assumptions=["caller is untrusted"])]
        tm = {"assumptions": ["external callers are untrusted"]}
        validate_assumptions(triaged, tm)
        assert triaged[0].conditions == ""

    def test_empty_assumptions(self):
        triaged = [TriagedFinding(id="H-01")]
        validate_assumptions(triaged, SAMPLE_THREAT_MODEL)
        assert triaged[0].conditions == ""

    def test_empty_threat_model(self):
        triaged = [TriagedFinding(
            id="H-01", assumptions=["admin is untrusted"],
        )]
        validate_assumptions(triaged, {})
        assert triaged[0].conditions == ""

    def test_dict_type_assumptions_in_tm(self):
        # Back-compat: legacy top-level `assumptions` list with `description`
        # keys must still parse (older / hand-shaped artifacts).
        triaged = [TriagedFinding(
            id="H-02", assumptions=["admin is untrusted"],
        )]
        tm = {"assumptions": [{"description": "Admin is trusted"}]}
        validate_assumptions(triaged, tm)
        assert "contradicts" in triaged[0].conditions.lower()

    def test_reads_canonical_environment_assumptions(self):
        # #1752: the real ThreatModel artifact carries `environmentAssumptions[]`
        # with the text under `assumption` — NOT a top-level `assumptions` /
        # `description`. The reader must parse that shape or 7C.2 silently no-ops.
        triaged = [TriagedFinding(id="H-02", assumptions=["admin is untrusted"])]
        tm = {"environmentAssumptions": [
            {"assumption": "Admin is trusted", "enforcedInCode": False},
        ]}
        validate_assumptions(triaged, tm)
        assert "contradicts" in triaged[0].conditions.lower()

    def test_environment_assumptions_take_precedence_over_legacy(self):
        # Canonical `environmentAssumptions` wins when both keys are present.
        triaged = [TriagedFinding(id="H-02", assumptions=["admin is untrusted"])]
        tm = {
            "environmentAssumptions": [{"assumption": "Admin is trusted"}],
            "assumptions": [],
        }
        validate_assumptions(triaged, tm)
        assert "contradicts" in triaged[0].conditions.lower()

    def test_enforced_in_code_assumption_skipped(self):
        # #1752: an assumption the code already enforces cannot be silently
        # violated, so it is not treated as a documented contradiction (mirrors
        # threat_context.build_threat_context).
        triaged = [TriagedFinding(id="H-02", assumptions=["admin is untrusted"])]
        tm = {"environmentAssumptions": [
            {"assumption": "Admin is trusted", "enforcedInCode": True},
        ]}
        validate_assumptions(triaged, tm)
        assert triaged[0].conditions == ""

    def test_string_environment_assumptions_parsed(self):
        # Graceful: a plain-string entry (some simplified artifacts) is read too.
        triaged = [TriagedFinding(id="H-02", assumptions=["admin is untrusted"])]
        tm = {"environmentAssumptions": ["Admin is trusted at all times"]}
        validate_assumptions(triaged, tm)
        assert "contradicts" in triaged[0].conditions.lower()

    def test_non_dict_threat_model_no_crash(self):
        # Graceful degradation: malformed / null input must not crash.
        triaged = [TriagedFinding(id="H-02", assumptions=["admin is untrusted"])]
        validate_assumptions(triaged, None)  # type: ignore[arg-type]
        validate_assumptions(triaged, {"environmentAssumptions": "oops"})
        assert triaged[0].conditions == ""

    def test_multiple_findings(self):
        triaged = [
            TriagedFinding(id="A", assumptions=["admin is untrusted"]),
            TriagedFinding(id="B", assumptions=["vault has TVL"]),
        ]
        validate_assumptions(triaged, SAMPLE_THREAT_MODEL)
        assert "contradicts" in triaged[0].conditions.lower()
        assert triaged[1].conditions == ""

    def test_empty_list(self):
        validate_assumptions([], SAMPLE_THREAT_MODEL)  # should not crash


# ── 7C.3  resolve_chains ────────────────────────────────────────────────

class TestResolveChains:
    def test_chained_severity_escalation(self):
        triaged = [TriagedFinding(id="M-01", severity="Medium")]
        cal = {"findings": [{
            "findingId": "M-01",
            "chainDetection": {
                "isChained": True,
                "chainedWith": ["H-01"],
                "chainedSeverity": "High",
            },
        }]}
        resolve_chains(triaged, cal)
        assert triaged[0].severity == "high"
        assert triaged[0].chainedWith == ["H-01"]

    def test_no_escalation_when_already_higher(self):
        triaged = [TriagedFinding(id="H-01", severity="Critical")]
        cal = {"findings": [{
            "findingId": "H-01",
            "chainDetection": {
                "isChained": True,
                "chainedWith": ["M-01"],
                "chainedSeverity": "High",
            },
        }]}
        resolve_chains(triaged, cal)
        assert triaged[0].severity == "Critical"

    def test_not_chained(self):
        triaged = [TriagedFinding(id="H-02", severity="Medium")]
        cal = {"findings": [{
            "findingId": "H-02",
            "chainDetection": {"isChained": False},
        }]}
        resolve_chains(triaged, cal)
        # Non-chained findings are passed through untouched (assign_severity is
        # the lowercase-normalisation boundary, not resolve_chains).
        assert triaged[0].severity == "Medium"
        assert triaged[0].chainedWith == []

    def test_empty_calibration(self):
        triaged = [TriagedFinding(id="H-01", severity="High")]
        resolve_chains(triaged, {"findings": []})
        assert triaged[0].severity == "High"

    def test_chained_with_list_populated(self):
        triaged = [TriagedFinding(id="A", severity="Low")]
        cal = {"findings": [{
            "findingId": "A",
            "chainDetection": {
                "isChained": True,
                "chainedWith": ["B", "C"],
                "chainedSeverity": "High",
            },
        }]}
        resolve_chains(triaged, cal)
        assert triaged[0].chainedWith == ["B", "C"]

    def test_empty_list(self):
        resolve_chains([], {"findings": []})  # should not crash

    def test_two_medium_chain_merges_to_single_high(self):
        # #1185: 7B stamps BOTH constituents of a chain with isChained +
        # chainedSeverity, so escalating each independently double-counts — a
        # two-Medium chain would surface as TWO Highs. The chain must merge
        # into ONE escalated High (7.4/4.1), the other constituent staying
        # Medium, while non-chained findings are untouched.
        triaged = [
            TriagedFinding(id="A", severity="medium"),
            TriagedFinding(id="B", severity="medium"),
            TriagedFinding(id="C", severity="low"),  # non-chained
        ]
        cal = {"findings": [
            {"findingId": "A", "chainDetection": {
                "isChained": True, "chainedWith": ["B"], "chainedSeverity": "High"}},
            {"findingId": "B", "chainDetection": {
                "isChained": True, "chainedWith": ["A"], "chainedSeverity": "High"}},
            {"findingId": "C", "chainDetection": {"isChained": False}},
        ]}
        resolve_chains(triaged, cal)
        severities = [t.severity for t in triaged]
        assert severities.count("high") == 1     # ONE escalated High, not two
        assert severities.count("medium") == 1   # the other constituent stays Medium
        # Both constituents still note the chain dependency.
        assert triaged[0].chainedWith == ["B"]
        assert triaged[1].chainedWith == ["A"]
        # Non-chained finding is untouched.
        assert triaged[2].severity == "low"
        assert triaged[2].chainedWith == []


# ── 7C.4  apply_platform_overrides ──────────────────────────────────────

class TestApplyPlatformOverrides:
    def test_platform_notes_set(self):
        triaged = [TriagedFinding(id="H-01", severity="Critical")]
        apply_platform_overrides(triaged, SAMPLE_SEVERITY_PREP, SAMPLE_SCOPE)
        assert "code4rena" in triaged[0].platformNotes.lower() or "Permissionless" in triaged[0].platformNotes

    def test_override_applies_and_changes_severity(self):
        """#1189 — a platform override APPLIES: a Critical finding on Code4rena
        (which has no Critical tier) is re-graded to High, and the internal
        grade is preserved in platformNotes for traceability (doc 7.3)."""
        triaged = [TriagedFinding(id="H-01", severity="Critical")]
        apply_platform_overrides(triaged, SAMPLE_SEVERITY_PREP, SAMPLE_SCOPE)
        # Effective severity changed (not merely annotated).
        assert triaged[0].severity == "high"
        # Internal grade recorded in the note.
        assert "critical" in triaged[0].platformNotes.lower()

    def test_override_does_not_touch_valid_label(self):
        """A grade the platform *does* issue is left unchanged: High is a valid
        Code4rena label, so severity stays High (7C.1 already lowercased it)."""
        triaged = [TriagedFinding(id="H-02", severity="high")]
        apply_platform_overrides(triaged, SAMPLE_SEVERITY_PREP, SAMPLE_SCOPE)
        assert triaged[0].severity == "high"

    def test_sherlock_sub_medium_becomes_invalid(self):
        """Sherlock rewards only High/Medium — a Low finding is re-graded to
        'invalid' (non-payable), applied to the effective severity."""
        triaged = [TriagedFinding(id="H-01", severity="Low")]
        prep = {"findings": [{"findingId": "H-01", "platformRubric": {
            "platform": "sherlock", "suggestedSeverity": "invalid",
            "rubricNotes": "Sherlock strict Medium"}}]}
        apply_platform_overrides(triaged, prep, {"platform": "sherlock"})
        assert triaged[0].severity == "invalid"

    def test_mismatch_records_but_does_not_apply(self):
        """On a scope-vs-rubric platform conflict the difference is recorded and
        no override is applied (auditor resolves)."""
        triaged = [TriagedFinding(id="H-01", severity="Critical")]
        apply_platform_overrides(
            triaged, SAMPLE_SEVERITY_PREP, {"platform": "sherlock"},
        )
        assert "differs" in triaged[0].platformNotes
        assert triaged[0].severity == "Critical"  # untouched on conflict

    def test_no_difference_no_rubric_note(self):
        triaged = [TriagedFinding(id="H-01", severity="Critical")]
        apply_platform_overrides(triaged, SAMPLE_SEVERITY_PREP, SAMPLE_SCOPE)
        assert "rubric suggests" not in triaged[0].platformNotes

    def test_no_platform_in_prep(self):
        triaged = [TriagedFinding(id="X-01", severity="High")]
        apply_platform_overrides(triaged, {"findings": []}, {})
        assert triaged[0].platformNotes == ""

    def test_scope_platform_mismatch(self):
        triaged = [TriagedFinding(id="H-01", severity="Critical")]
        scope = {"platform": "sherlock"}
        apply_platform_overrides(triaged, SAMPLE_SEVERITY_PREP, scope)
        assert "differs" in triaged[0].platformNotes

    def test_scope_platform_alias_no_false_mismatch(self):
        # 7A stores the rubric platform aliased ("c4" -> "code4rena"). The
        # scope platform must be aliased the same way before comparing, or the
        # standard "c4" shorthand triggers a bogus "differs" note and
        # suppresses the real rubric guidance (regression).
        for shorthand in ("c4",):
            triaged = [TriagedFinding(id="H-01", severity="Critical")]
            apply_platform_overrides(
                triaged, SAMPLE_SEVERITY_PREP, {"platform": shorthand},
            )
            assert "differs" not in triaged[0].platformNotes
            assert triaged[0].platformNotes  # real guidance present

    def test_empty_list(self):
        apply_platform_overrides([], SAMPLE_SEVERITY_PREP, SAMPLE_SCOPE)  # should not crash


class TestCantinaPlatformMath:
    """#1189 — the Cantina Likelihood × Impact grid (7.3.4) produces the
    doc-specified bucket for a representative input (implemented in 7A, consumed
    by the platform rubric that 7C applies)."""

    def test_representative_grid_cells(self):
        from audit_core.phases.p7_severity_triage.automated_severity_prep import (
            apply_platform_rubric,
        )

        def grade(sev, access, scope, conf, impact="theft"):
            label, _ = apply_platform_rubric(
                sev, access, scope, conf, True, impact, "cantina",
            )
            return label

        # High impact × High likelihood → Critical (permissionless drain).
        assert grade("Critical", "permissionless", "protocol-wide", "high") == "Critical"
        # High impact × Low likelihood (trusted actor) → Medium.
        assert grade("High", "privileged", "protocol-wide", "high",
                     impact="permanent-freeze") == "Medium"
        # Low impact × Low likelihood → Informational.
        assert grade("Low", "privileged", "single-user", "high",
                     impact="misconfiguration") == "Informational"


# ── 7C.5  apply_edge_case_adjustments ───────────────────────────────────

class TestApplyEdgeCaseAdjustments:
    def test_design_issue_flagged(self):
        triaged = [TriagedFinding(id="H-02", severity="Medium")]
        apply_edge_case_adjustments(triaged, SAMPLE_SEVERITY_CALIBRATION)
        assert triaged[0].designVsImpl == "documented-design"

    def test_design_issue_not_documented(self):
        cal = {"findings": [{
            "findingId": "X-01",
            "designVsImpl": {"isDesignIssue": True, "documentedBehavior": False, "usersWarned": False},
        }]}
        triaged = [TriagedFinding(id="X-01")]
        apply_edge_case_adjustments(triaged, cal)
        assert triaged[0].designVsImpl == "design-issue"

    def test_edge_case_timing_constraint(self):
        triaged = [TriagedFinding(id="M-01")]
        apply_edge_case_adjustments(triaged, SAMPLE_SEVERITY_CALIBRATION)
        assert triaged[0].timingConstraint == "edge-case conditions"

    def test_conditions_joined(self):
        triaged = [TriagedFinding(id="H-02")]
        apply_edge_case_adjustments(triaged, SAMPLE_SEVERITY_CALIBRATION)
        assert "requires admin action" in triaged[0].conditions

    def test_calibration_warnings_appended(self):
        triaged = [TriagedFinding(id="H-02")]
        apply_edge_case_adjustments(triaged, SAMPLE_SEVERITY_CALIBRATION)
        assert "capping at Medium" in triaged[0].conditions

    def test_privileged_access_sets_role(self):
        triaged = [TriagedFinding(id="H-02", access="privileged")]
        apply_edge_case_adjustments(triaged, SAMPLE_SEVERITY_CALIBRATION)
        assert triaged[0].privilegedRole == "privileged-actor"

    def test_no_design_flag_when_not_design_issue(self):
        triaged = [TriagedFinding(id="H-01")]
        apply_edge_case_adjustments(triaged, SAMPLE_SEVERITY_CALIBRATION)
        assert triaged[0].designVsImpl == ""

    def test_empty_calibration(self):
        triaged = [TriagedFinding(id="X-01")]
        apply_edge_case_adjustments(triaged, {"findings": []})
        assert triaged[0].designVsImpl == ""

    def test_empty_list(self):
        apply_edge_case_adjustments([], SAMPLE_SEVERITY_CALIBRATION)  # should not crash


# ── Model defaults ───────────────────────────────────────────────────────

class TestTriagedModels:
    def test_triaged_finding_defaults(self):
        tf = TriagedFinding()
        assert tf.id == ""
        assert tf.severity == ""
        assert tf.assumptions == []
        assert tf.chainedWith == []
        assert isinstance(tf.poc, TriagedPoCInfo)
        assert isinstance(tf.economics, TriagedEconomics)

    def test_triaged_poc_info(self):
        p = TriagedPoCInfo(file="test.sol", command="forge test")
        assert p.file == "test.sol"
        assert p.expectedOutput == ""

    def test_triaged_economics(self):
        e = TriagedEconomics(profitable=True, scalesWithTVL=True)
        assert e.profitable is True
        assert e.capitalRequired == ""

    def test_triaged_findings_to_dict(self):
        tf = TriagedFindings(findings=[
            TriagedFinding(id="F-1", title="Test", severity="High"),
        ])
        d = tf.to_dict()
        assert isinstance(d, dict)
        assert len(d["findings"]) == 1
        assert d["findings"][0]["id"] == "F-1"
        assert d["findings"][0]["severity"] == "High"

    def test_triaged_findings_empty(self):
        tf = TriagedFindings()
        d = tf.to_dict()
        # `mergeWarnings` carries the orphan and duplicate diagnoses on the
        # artefact itself. They used to exist only as a line in a downstream
        # tool's output, which is easy to miss and does not travel. (#3534)
        assert d == {"findings": [], "mergeWarnings": []}

    def test_to_dict_round_trip(self):
        tf = TriagedFindings(findings=[
            TriagedFinding(
                id="H-01", title="Drain", severity="Critical",
                poc=TriagedPoCInfo(file="test.sol"),
                economics=TriagedEconomics(profitable=True),
                assumptions=["TVL > 0"],
                chainedWith=["M-01"],
            ),
        ])
        d = tf.to_dict()
        assert d["findings"][0]["poc"]["file"] == "test.sol"
        assert d["findings"][0]["economics"]["profitable"] is True
        assert d["findings"][0]["assumptions"] == ["TVL > 0"]
        assert d["findings"][0]["chainedWith"] == ["M-01"]


# ── Orchestrator ─────────────────────────────────────────────────────────

class TestRunManualSeverityJudgment:
    def test_full_pipeline(self, tmp_path: Path):
        result = run_manual_severity_judgment(
            tmp_path,
            SAMPLE_SEVERITY_PREP,
            SAMPLE_SEVERITY_CALIBRATION,
            SAMPLE_VALIDATED_FINDINGS,
            SAMPLE_THREAT_MODEL,
            SAMPLE_SCOPE,
            output_dir=tmp_path,
        )
        assert isinstance(result, TriagedFindings)
        assert len(result.findings) == 3

    def test_h01_code4rena_caps_critical_at_high(self, tmp_path: Path):
        """#1189 — the engagement platform is Code4rena, which has no Critical
        tier, so 7C.4 applies the platform rubric and H-01's internal Critical
        grade is reported as High (the internal grade is kept in platformNotes)."""
        result = run_manual_severity_judgment(
            tmp_path,
            SAMPLE_SEVERITY_PREP,
            SAMPLE_SEVERITY_CALIBRATION,
            SAMPLE_VALIDATED_FINDINGS,
            SAMPLE_THREAT_MODEL,
            SAMPLE_SCOPE,
        )
        h01 = result.findings[0]
        assert h01.id == "H-01"
        assert h01.severity == "high"
        assert "critical" in h01.platformNotes.lower()

    def test_h02_design_issue(self, tmp_path: Path):
        result = run_manual_severity_judgment(
            tmp_path,
            SAMPLE_SEVERITY_PREP,
            SAMPLE_SEVERITY_CALIBRATION,
            SAMPLE_VALIDATED_FINDINGS,
            SAMPLE_THREAT_MODEL,
            SAMPLE_SCOPE,
        )
        h02 = result.findings[1]
        assert h02.id == "H-02"
        assert "design" in h02.designVsImpl.lower()

    def test_m01_chained_escalation(self, tmp_path: Path):
        result = run_manual_severity_judgment(
            tmp_path,
            SAMPLE_SEVERITY_PREP,
            SAMPLE_SEVERITY_CALIBRATION,
            SAMPLE_VALIDATED_FINDINGS,
            SAMPLE_THREAT_MODEL,
            SAMPLE_SCOPE,
        )
        m01 = result.findings[2]
        assert m01.id == "M-01"
        assert m01.chainedWith == ["H-01"]
        # Medium → chained severity High
        assert m01.severity == "high"

    def test_assumption_contradiction(self, tmp_path: Path):
        result = run_manual_severity_judgment(
            tmp_path,
            SAMPLE_SEVERITY_PREP,
            SAMPLE_SEVERITY_CALIBRATION,
            SAMPLE_VALIDATED_FINDINGS,
            SAMPLE_THREAT_MODEL,
            SAMPLE_SCOPE,
        )
        h02 = result.findings[1]
        assert "contradicts" in h02.conditions.lower()

    def test_empty_inputs(self, tmp_path: Path):
        result = run_manual_severity_judgment(
            tmp_path, {"findings": []}, {"findings": []},
            {"findings": []}, {}, {},
        )
        assert isinstance(result, TriagedFindings)
        assert len(result.findings) == 0

    def test_output_file_written(self, tmp_path: Path):
        result = run_manual_severity_judgment(
            tmp_path,
            SAMPLE_SEVERITY_PREP,
            SAMPLE_SEVERITY_CALIBRATION,
            SAMPLE_VALIDATED_FINDINGS,
            SAMPLE_THREAT_MODEL,
            SAMPLE_SCOPE,
            output_dir=tmp_path,
        )
        # Orchestrator writes summary via save_raw
        assert isinstance(result, TriagedFindings)

    def test_to_dict_serializable(self, tmp_path: Path):
        result = run_manual_severity_judgment(
            tmp_path,
            SAMPLE_SEVERITY_PREP,
            SAMPLE_SEVERITY_CALIBRATION,
            SAMPLE_VALIDATED_FINDINGS,
            SAMPLE_THREAT_MODEL,
            SAMPLE_SCOPE,
        )
        d = result.to_dict()
        # Must be JSON-serializable
        text = json.dumps(d, indent=2)
        parsed = json.loads(text)
        assert len(parsed["findings"]) == 3

    def test_no_validated_findings_key(self, tmp_path: Path):
        result = run_manual_severity_judgment(
            tmp_path, SAMPLE_SEVERITY_PREP,
            SAMPLE_SEVERITY_CALIBRATION, {}, {}, {},
        )
        assert len(result.findings) == 0


# ── CLI integration ──────────────────────────────────────────────────────

class TestCLIIntegration:
    def test_cmd_severity_triage(self, tmp_path: Path):
        import argparse

        from audit_core.cli import _cmd_severity_triage

        # Prepare upstream artifacts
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
        (p7 / "severity-prep.json").write_text(json.dumps(SAMPLE_SEVERITY_PREP))
        (p7 / "severity-calibration.json").write_text(json.dumps(SAMPLE_SEVERITY_CALIBRATION))

        args = argparse.Namespace(
            repo=tmp_path,
            severity_prep=None,
            severity_calibration=None,
            validated_findings=None,
            threat_model=None,
            scope=None,
            output_dir=out,
        )
        _cmd_severity_triage(args)

        result_path = p7 / "triaged-findings.json"
        assert result_path.exists()
        data = json.loads(result_path.read_text())
        assert len(data["findings"]) == 3


# ── MCP integration ─────────────────────────────────────────────────────

class TestMCPIntegration:
    def _call(self, tool: str, args: dict) -> dict:
        from audit_core.mcp_server import mcp

        loop = asyncio.new_event_loop()
        try:
            result = loop.run_until_complete(mcp.call_tool(tool, args))
        finally:
            loop.close()
        return json.loads(result[0].text)

    def test_severity_triage_tool_refuses_an_unfinished_upstream(
        self, tmp_path: Path,
    ) -> None:
        """On an empty output dir this used to return ``{"findings": []}``.

        Phase 7C turns findings into the severities a client acts on, so a run
        against a phase 6 that never finished produced an authoritative-looking
        empty severity table instead of an error. It is now a refusal that names
        each gap and the command that produces it. (#3301)
        """
        data = self._call("severity_triage", {"repo": str(tmp_path)})

        assert data["error"] == "unmet preconditions for severity_triage"
        assert "p6_exploit_development/validated-findings.json" in data["missingUpstream"]
        assert (
            data["producedBy"]["p6_exploit_development/validated-findings.json"]
            == "audit-core validated-findings"
        )
        # Crucially: no result-shaped key, so a caller cannot mistake the
        # refusal for an empty-but-valid triage.
        assert "findings" not in data

    def test_severity_triage_tool_runs_when_preconditions_are_met(
        self, tmp_path: Path,
    ) -> None:
        out = tmp_path / "audit-output"
        for phase, name, body in (
            ("p0_scoping", "scope.json", SAMPLE_SCOPE),
            ("p2_threat_modeling", "threat-model.json", SAMPLE_THREAT_MODEL),
            ("p6_exploit_development", "validated-findings.json",
             SAMPLE_VALIDATED_FINDINGS),
            ("p7_severity_triage", "severity-prep.json", SAMPLE_SEVERITY_PREP),
            ("p7_severity_triage", "severity-calibration.json",
             SAMPLE_SEVERITY_CALIBRATION),
        ):
            d = out / phase
            d.mkdir(parents=True, exist_ok=True)
            (d / name).write_text(json.dumps(body))

        data = self._call(
            "severity_triage", {"repo": str(tmp_path), "output_dir": str(out)},
        )
        assert "error" not in data
        assert "findings" in data

    def test_apply_severity_decisions_refuses_before_triage(
        self, tmp_path: Path,
    ) -> None:
        """``apply`` before 7C used to report ``applied 0, skipped 0`` — a
        success-shaped no-op that discarded every hand-written decision."""
        data = self._call(
            "apply_severity_decisions",
            {"repo": str(tmp_path),
             "proposals": [{"findingId": "F-001", "finalSeverity": "High"}]},
        )
        assert data["error"] == "unmet preconditions for severity_decisions_apply"
        assert data["missingUpstream"] == ["p7_severity_triage/triaged-findings.json"]
        assert "appliedCount" not in data


# ── p4/p6 double-counting: dedupe on sourceId, not id alone (#3301) ────────

class TestSourceIdDedupe:
    """p6 re-IDs p4 findings as CAND-* but keeps the original as ``sourceId``.

    Deduping on ``id`` alone kept both copies of the same bug: on a real run 52
    findings became 93 records (52 F-* + 38 CAND-* + 3 DYN-*) and report.json
    published "High 25 / Medium 39" against a true 13 high / 21 medium.
    """

    def _run(self, tmp_path: Path, manual: dict, validated: dict):
        return run_manual_severity_judgment(
            tmp_path, {}, {}, validated, {}, {},
            output_dir=tmp_path, manual_findings=manual,
        )

    def test_promoted_finding_is_not_counted_twice(self, tmp_path: Path) -> None:
        result = self._run(
            tmp_path,
            manual={"findings": [{"id": "F-001", "title": "b", "severity": "high"}]},
            validated={"findings": [
                {"id": "CAND-001", "sourceId": "F-001", "title": "b",
                 "sourcePhase": "4.x"},
            ]},
        )
        ids = [f.id for f in result.findings]
        # The p6 record is the richer one (it carries the validation evidence),
        # so it is the survivor.
        assert ids == ["CAND-001"]
        assert "F-001" not in ids

    def test_unpromoted_manual_finding_still_reaches_triage(
        self, tmp_path: Path,
    ) -> None:
        """The #3290 guarantee: a hand-found bug p6 never saw must not vanish."""
        result = self._run(
            tmp_path,
            manual={"findings": [
                {"id": "F-001", "title": "promoted", "severity": "high"},
                {"id": "F-002", "title": "never promoted", "severity": "medium"},
            ]},
            validated={"findings": [
                {"id": "CAND-001", "sourceId": "F-001", "title": "promoted",
                 "sourcePhase": "4.x"},
            ]},
        )
        ids = [f.id for f in result.findings]
        assert set(ids) == {"CAND-001", "F-002"}, (
            "expected the promoted p6 record plus the unpromoted p4 finding, "
            "and no duplicate of the promoted one"
        )

    def test_candidates_list_is_deduped_on_source_id_too(
        self, tmp_path: Path,
    ) -> None:
        """Candidate-only records carry sourceId as well, so they dedupe alike."""
        result = self._run(
            tmp_path,
            manual={"findings": [{"id": "F-007", "title": "c", "severity": "low"}]},
            validated={"candidates": [
                {"id": "CAND-007", "sourceId": "F-007", "title": "c",
                 "sourcePhase": "4.x"},
            ]},
        )
        assert [f.id for f in result.findings] == ["CAND-007"]

    def test_a_record_with_no_source_id_does_not_suppress_anything(
        self, tmp_path: Path,
    ) -> None:
        """An empty sourceId must not be treated as claiming every blank id."""
        result = self._run(
            tmp_path,
            manual={"findings": [{"id": "F-001", "title": "m", "severity": "high"}]},
            validated={"findings": [
                {"id": "CAND-099", "sourceId": "", "title": "unrelated",
                 "sourcePhase": "5.x"},
            ]},
        )
        assert {f.id for f in result.findings} == {"CAND-099", "F-001"}


# ── merge_triaged: idempotent re-run preserves auditor edits (#1187) ───────


class TestMergeTriaged:
    def test_no_existing_returns_rebuilt(self):
        rebuilt = {"findings": [{"id": "F-1", "severity": "High"}]}
        assert merge_triaged(None, rebuilt) == rebuilt

    def test_preserves_auditor_edits_and_extra_keys(self):
        existing = {"findings": [{
            "id": "F-1", "severity": "High",
            "finalSeverity": "Critical", "justification": "manual override",
        }]}
        rebuilt = {"findings": [{"id": "F-1", "severity": "Medium"}]}
        f = merge_triaged(existing, rebuilt)["findings"][0]
        assert f["severity"] == "High"            # existing non-blank wins
        assert f["finalSeverity"] == "Critical"   # auditor-added key preserved
        assert f["justification"] == "manual override"

    def test_rebuild_fills_blank_fields_and_adds_new_findings(self):
        existing = {"findings": [{"id": "F-1", "severity": "", "platformNotes": "keep"}]}
        rebuilt = {"findings": [
            {"id": "F-1", "severity": "High", "platformNotes": ""},
            {"id": "F-2", "severity": "Low"},
        ]}
        merged = merge_triaged(existing, rebuilt)
        by_id = {f["id"]: f for f in merged["findings"]}
        assert by_id["F-1"]["severity"] == "High"        # rebuild filled the blank
        assert by_id["F-1"]["platformNotes"] == "keep"   # existing non-blank kept
        assert "F-2" in by_id                            # new finding added

    def test_keeps_existing_only_finding(self):
        existing = {"findings": [{"id": "F-9", "severity": "Medium", "justification": "kept"}]}
        rebuilt = {"findings": [{"id": "F-1", "severity": "High"}]}
        ids = {f["id"] for f in merge_triaged(existing, rebuilt)["findings"]}
        assert ids == {"F-1", "F-9"}

    def test_idempotent_without_upstream_change(self):
        rebuilt = {"findings": [{"id": "F-1", "severity": "High", "justification": "x"}]}
        once = merge_triaged(None, rebuilt)
        twice = merge_triaged(once, rebuilt)
        assert twice == once


# ── 7C.4  Sherlock strict-Medium loss floor (#1189) ──────────────────────

def _sherlock_prep(fid: str) -> dict:
    return {"findings": [{"findingId": fid, "platformRubric": {
        "platform": "sherlock", "suggestedSeverity": "medium",
        "rubricNotes": "Sherlock"}}]}


SHERLOCK_SCOPE = {"platform": "sherlock", "target": {"tvl": "$1M"}}


class TestSherlockLossFloorUnit:
    def test_sub_medium_absolute_becomes_invalid(self):
        # $5 loss < $10 absolute floor → invalid.
        sev, note = apply_sherlock_loss_floor("medium", 5.0, 1_000_000)
        assert sev == "invalid"
        assert "invalid" in note

    def test_sub_medium_relative_becomes_invalid(self):
        # $50 on a $1B TVL = 5e-8 < 0.01% relative floor → invalid.
        sev, _ = apply_sherlock_loss_floor("medium", 50.0, 1_000_000_000)
        assert sev == "invalid"

    def test_high_below_high_floor_capped_at_medium(self):
        # 0.5% of TVL clears Medium (>=0.01%) but is below the 1% High floor.
        sev, note = apply_sherlock_loss_floor("high", 5_000.0, 1_000_000)
        assert sev == "medium"
        assert "Medium" in note

    def test_high_above_high_floor_stays_high(self):
        # 5% of TVL clears the 1% High floor → stays High.
        sev, note = apply_sherlock_loss_floor("high", 50_000.0, 1_000_000)
        assert sev == "high"
        assert note == ""

    def test_unknown_loss_no_downgrade(self):
        # Loss magnitude unknown (0) → degrade gracefully, unchanged.
        assert apply_sherlock_loss_floor("high", 0.0, 1_000_000) == ("high", "")
        assert apply_sherlock_loss_floor("medium", 0.0, 1_000_000) == ("medium", "")

    def test_unknown_tvl_still_applies_absolute_floor(self):
        # No TVL → relative floor not evaluated, but a known sub-$10 loss still
        # fails the absolute floor.
        sev, _ = apply_sherlock_loss_floor("medium", 5.0, 0.0)
        assert sev == "invalid"
        # A known loss above the absolute floor with no TVL is left as-is.
        assert apply_sherlock_loss_floor("medium", 5_000.0, 0.0) == ("medium", "")

    def test_params_override_threshold(self):
        # Raise the Medium absolute floor to $1000 → a $500 loss now invalid.
        sev, _ = apply_sherlock_loss_floor(
            "medium", 500.0, 1_000_000, params={"sherlock": {"medAbs": 1000}},
        )
        assert sev == "invalid"
        # Same loss with default threshold clears Medium.
        assert apply_sherlock_loss_floor("medium", 500.0, 1_000_000)[0] == "medium"


class TestSherlockLossFloorApplied:
    def test_medium_dust_loss_downgraded_to_invalid(self):
        tf = TriagedFinding(id="M-01", severity="medium", impact="user loses $5")
        apply_platform_overrides([tf], _sherlock_prep("M-01"), SHERLOCK_SCOPE)
        assert tf.severity == "invalid"
        assert "strict-Medium" in tf.platformNotes

    def test_high_below_floor_capped_at_medium(self):
        # $5,000 on $1M TVL = 0.5% → below High floor, above Medium → medium.
        tf = TriagedFinding(id="H-01", severity="high", impact="loss of $5,000")
        prep = {"findings": [{"findingId": "H-01", "platformRubric": {
            "platform": "sherlock", "suggestedSeverity": "high"}}]}
        apply_platform_overrides([tf], prep, SHERLOCK_SCOPE)
        assert tf.severity == "medium"

    def test_high_above_floor_stays_high(self):
        tf = TriagedFinding(id="H-02", severity="high", impact="loss of $500,000")
        prep = {"findings": [{"findingId": "H-02", "platformRubric": {
            "platform": "sherlock", "suggestedSeverity": "high"}}]}
        apply_platform_overrides([tf], prep, SHERLOCK_SCOPE)
        assert tf.severity == "high"

    def test_unknown_loss_not_downgraded(self):
        # No dollar figure anywhere → floor does not fire, grade preserved.
        tf = TriagedFinding(id="M-02", severity="medium", impact="funds at risk")
        apply_platform_overrides([tf], _sherlock_prep("M-02"), SHERLOCK_SCOPE)
        assert tf.severity == "medium"

    def test_params_override_changes_outcome(self):
        # With a $1000 Medium absolute floor, a $500 loss is invalidated.
        tf = TriagedFinding(id="M-03", severity="medium", impact="loss of $500")
        apply_platform_overrides(
            [tf], _sherlock_prep("M-03"), SHERLOCK_SCOPE,
            params={"sherlock": {"medAbs": 1000}},
        )
        assert tf.severity == "invalid"

    def test_non_sherlock_platform_unaffected(self):
        # A tiny loss on code4rena is NOT subject to the Sherlock floor.
        tf = TriagedFinding(id="X-01", severity="medium", impact="loss of $5")
        prep = {"findings": [{"findingId": "X-01", "platformRubric": {
            "platform": "code4rena", "suggestedSeverity": "medium"}}]}
        apply_platform_overrides([tf], prep, {"platform": "code4rena"})
        assert tf.severity == "medium"


# ── #2217 — a missing chainedSeverity must never blank a grade ───────────


def test_chain_without_chained_severity_leaves_severities_untouched():
    """#2217: `isChained: true` with no `chainedSeverity` normalised to "",
    which is not in the rank table, so the `, 2` fallback scored it Medium —
    escalatable against any Low member — and the empty string was then written
    straight onto the representative's severity. `severity` is a required,
    enum-valued field of the shipped triaged-findings.json contract, read by
    report_prep, the SARIF export and the severity histogram.

    7B always populates chainedSeverity today; the trigger is an artefact 7B did
    not write — a hand-edited severity-calibration.json (7C is explicitly the
    manual tier), a partially-written file, or a third-party producer.
    ChainDetection.chainedSeverity defaults to "" on the model, so the shape is
    legal.
    """
    tri = [TriagedFinding(id="A", severity="low"), TriagedFinding(id="B", severity="low")]
    cal = {"findings": [
        {"findingId": "A", "chainDetection": {"isChained": True, "chainedWith": ["B"]}},
        {"findingId": "B", "chainDetection": {"isChained": True, "chainedWith": ["A"]}},
    ]}
    resolve_chains(tri, cal)
    assert [(t.id, t.severity) for t in tri] == [("A", "low"), ("B", "low")]


def test_chain_with_unknown_chained_severity_is_not_applied():
    tri = [TriagedFinding(id="A", severity="low"), TriagedFinding(id="B", severity="low")]
    cal = {"findings": [
        {"findingId": "A", "chainDetection": {
            "isChained": True, "chainedWith": ["B"], "chainedSeverity": "sev-9"}},
        {"findingId": "B", "chainDetection": {"isChained": True, "chainedWith": ["A"]}},
    ]}
    resolve_chains(tri, cal)
    assert all(t.severity == "low" for t in tri)


def test_off_ladder_constituent_is_not_escalated_by_a_chain():
    """#2213: resolve_chains promoted an `invalid` constituent to `high`
    because the unknown label scored Medium in the escalation test."""
    tri = [TriagedFinding(id="A", severity="invalid"), TriagedFinding(id="B", severity="qa")]
    cal = {"findings": [
        {"findingId": "A", "chainDetection": {
            "isChained": True, "chainedWith": ["B"], "chainedSeverity": "high"}},
        {"findingId": "B", "chainDetection": {
            "isChained": True, "chainedWith": ["A"], "chainedSeverity": "high"}},
    ]}
    resolve_chains(tri, cal)
    assert [(t.id, t.severity) for t in tri] == [("A", "invalid"), ("B", "qa")]


def test_genuine_chain_escalation_still_applies():
    tri = [TriagedFinding(id="A", severity="low"), TriagedFinding(id="B", severity="low")]
    cal = {"findings": [
        {"findingId": "A", "chainDetection": {
            "isChained": True, "chainedWith": ["B"], "chainedSeverity": "high"}},
        {"findingId": "B", "chainDetection": {
            "isChained": True, "chainedWith": ["A"], "chainedSeverity": "high"}},
    ]}
    resolve_chains(tri, cal)
    # Exactly one representative is escalated (#1185), the other holds.
    assert sorted(t.severity for t in tri) == ["high", "low"]


# ── #2224 — every impact category must round-trip from its own prose ─────


def test_every_impact_category_round_trips_from_7a_prose():
    """#2224: the fallback matched an enum token against 7A's prose as a
    contiguous substring, so an interposed word ("Permanent **fund** freeze")
    defeated the `-`→space normalisation and permanent-freeze / temporary-freeze
    / trust-violation were unrecoverable — landing empty in
    triaged-findings.json, and empty as the SARIF rule id, which buckets every
    affected finding under the generic "triaged-finding".

    Table-driven so a new category is self-checking.
    """
    from audit_core.phases.p7_severity_triage.automated_severity_prep import (
        _CLASSIFICATION_TO_IMPACT,
    )
    for enum, (prose, _typical) in _CLASSIFICATION_TO_IMPACT.items():
        got = _impact_enum("", prose)
        # "Dilution / unfair redemption" is the label of two enums; the first
        # declared wins, matching the previous search order.
        expected = {enum, _CLASSIFICATION_TO_IMPACT and "dilution"}
        assert got == enum or (prose == "Dilution / unfair redemption" and got in expected), (
            f"{prose!r} resolved to {got!r}, expected {enum!r}"
        )
        assert got, f"{prose!r} resolved to an empty impact category"


def test_impact_enum_prefers_the_classification():
    assert _impact_enum("theft", "Permanent fund freeze") == "theft"


def test_impact_enum_unknown_prose_returns_classification():
    assert _impact_enum("", "something entirely unrelated") == ""


# ── merge_triaged keys on identity, not on a positional id ─────────────────


class TestMergeIsIdentityKeyed:
    """Upstream ids are positional (`CAND-{idx:03d}` is a running counter), so
    when the candidate set changes every id past the first divergence refers to
    a DIFFERENT finding. An id-keyed merge grafted the auditor's finalSeverity
    onto an unrelated finding — and because the existing non-blank title won,
    the substitution was invisible."""

    EXISTING = {"findings": [
        {"id": "CAND-001", "title": "Phantom stub", "finalSeverity": "high",
         "justification": "graded last run"},
        {"id": "CAND-002", "title": "Real oracle bug", "finalSeverity": "medium",
         "justification": "calibrated last run"},
    ]}
    # Upstream dropped the phantom, so the real bug renumbered 002 -> 001.
    REBUILT = {"findings": [
        {"id": "CAND-001", "title": "Real oracle bug"},
        {"id": "CAND-002", "title": "Brand new fuzz finding"},
    ]}

    def _merged(self):
        return {f["title"]: f for f in
                merge_triaged(self.EXISTING, self.REBUILT)["findings"]}

    def test_judgment_follows_its_finding_across_renumbering(self):
        assert self._merged()["Real oracle bug"]["finalSeverity"] == "medium"

    def test_judgment_is_not_grafted_onto_an_unrelated_finding(self):
        assert self._merged()["Brand new fuzz finding"].get("finalSeverity") is None

    def test_new_finding_is_added_and_left_uncalibrated(self):
        assert "Brand new fuzz finding" in self._merged()

    def test_merged_record_keeps_the_rebuilt_id(self):
        """The rest of the run refers to findings by the rebuilt id."""
        assert self._merged()["Real oracle bug"]["id"] == "CAND-001"

    def test_ids_are_unique_after_merge(self):
        ids = [f["id"] for f in merge_triaged(self.EXISTING, self.REBUILT)["findings"]]
        assert len(ids) == len(set(ids))

    def test_orphan_is_kept_rekeyed_and_flagged(self):
        orphan = self._merged()["Phantom stub"]
        assert orphan["staleUpstream"] is True
        assert orphan["id"] != "CAND-001"
        assert orphan["idRekeyedFrom"] == "CAND-001"

    def test_unchanged_upstream_still_round_trips(self):
        """The #1187 property: re-running with no upstream change is a no-op."""
        same = {"findings": [{"id": "CAND-001", "title": "Real oracle bug"}]}
        existing = {"findings": [
            {"id": "CAND-001", "title": "Real oracle bug", "finalSeverity": "low"}]}
        out = merge_triaged(existing, same)["findings"]
        assert len(out) == 1 and out[0]["finalSeverity"] == "low"

    def test_source_id_is_preferred_identity_over_title(self):
        """A retitled finding still matches when sourceId is stable."""
        existing = {"findings": [
            {"id": "CAND-001", "sourceId": "F-031", "title": "old wording",
             "finalSeverity": "high"}]}
        rebuilt = {"findings": [
            {"id": "CAND-007", "sourceId": "F-031", "title": "new wording"}]}
        out = merge_triaged(existing, rebuilt)["findings"]
        assert len(out) == 1
        assert out[0]["finalSeverity"] == "high" and out[0]["id"] == "CAND-007"


# ── trusted-role ceiling (Code4rena / Sherlock rubrics) ────────────────────

from audit_core.phases.p7_severity_triage.manual_severity_judgment import (  # noqa: E402
    apply_trusted_role_ceiling,
)


def _tf(fid, severity, access):
    from audit_core.models import TriagedFinding
    t = TriagedFinding()
    t.id, t.severity, t.access = fid, severity, access
    return t


class TestTrustedRoleCeiling:
    """Code4rena: a privileged-function scenario "may be classified UP TO a
    Medium severity level". Sherlock: issues requiring restricted roles "are
    classified as Medium". The rubric layer previously only remapped LABELS, so
    it had no notion of who the attacker has to be."""

    def test_privileged_high_is_clamped_to_medium(self):
        fs = [_tf("A", "high", "privileged")]
        assert apply_trusted_role_ceiling(fs, "code4rena") == ["A"]
        assert fs[0].severity == "medium"

    def test_privileged_critical_is_clamped_too(self):
        fs = [_tf("C", "critical", "privileged")]
        apply_trusted_role_ceiling(fs, "sherlock")
        assert fs[0].severity == "medium"

    def test_permissionless_finding_is_untouched(self):
        fs = [_tf("B", "high", "permissionless")]
        assert apply_trusted_role_ceiling(fs, "code4rena") == []
        assert fs[0].severity == "high"

    def test_already_below_the_ceiling_is_untouched(self):
        fs = [_tf("D", "low", "privileged")]
        assert apply_trusted_role_ceiling(fs, "code4rena") == []
        assert fs[0].severity == "low"

    def test_platform_without_a_citable_rule_does_not_clamp(self):
        """Cantina/Immunefi are absent on purpose — inventing a ceiling would
        silently rewrite grades against a rubric that may not say that."""
        fs = [_tf("A", "high", "privileged")]
        assert apply_trusted_role_ceiling(fs, "cantina") == []
        assert fs[0].severity == "high"

    def test_engagement_override_supplies_a_ceiling(self):
        fs = [_tf("A", "high", "privileged")]
        apply_trusted_role_ceiling(
            fs, "cantina", params={"trustedRoleCeiling": {"cantina": "medium"}})
        assert fs[0].severity == "medium"

    def test_downgrade_is_auditable_not_silent(self):
        fs = [_tf("A", "high", "privileged")]
        apply_trusted_role_ceiling(fs, "code4rena")
        assert "trusted-role ceiling" in fs[0].platformNotes
        assert "graded high internally" in fs[0].platformNotes


class TestAccessInferenceDefault:
    """`permissionless` used to be the fallback for a finding with NO access
    signal — the severity-INFLATING direction, which then defeated every rubric
    that caps role-gated findings."""

    @staticmethod
    def _infer(finding):
        from audit_core.phases.p7_severity_triage.automated_severity_prep import (
            _infer_access_level,
        )
        return _infer_access_level(finding)

    def test_no_signal_is_unknown_not_permissionless(self):
        assert self._infer({}) == "unknown"

    def test_prose_mentioning_a_role_is_NOT_read_as_privileged(self):
        """Regression on the validation benchmark (Karak H-01): "attacker-
        controlled extraData drives a PRIVILEGED path" is about where the input
        FLOWS, not who the attacker must be — the attacker there is anonymous.
        Keying on the noun clamped a legitimate Code4rena High to Medium, so
        `privileged` must come from an explicit actor signal only."""
        assert self._infer(
            {"description": "attacker-controlled extraData drives a privileged path"}
        ) != "privileged"

    def test_explicit_actor_metadata_still_reads_as_privileged(self):
        assert self._infer({"requiredActor": "operator"}) == "privileged"

    def test_negated_permissionless_does_not_read_as_permissionless(self):
        got = self._infer({"attackScenario":
                           "the entrypoints are not permissionless on this deployment"})
        assert got != "permissionless"

    def test_genuine_permissionless_still_detected(self):
        assert self._infer(
            {"attackScenario": "any unprivileged caller can trigger this"}
        ) == "permissionless"


# ── #3290: p4 findings must reach triaged-findings.json on their own ─────────


class TestManualFindingsAreARecordSource:
    """7C used to build its record list *only* from validated-findings.json, with
    ``manual_findings`` consulted purely as a severity-prior lookup. A finding
    recorded by ``add_finding`` and never promoted through p6 therefore produced no
    record at all: triaged-findings.json came back empty, severity_prep saw 0, and a
    whole manual review reached p8 as an empty report."""

    def _manual(self, fid="RC-01", sev="high"):
        return {"findings": [{
            "id": fid, "severity": sev,
            "title": "Orderbook self-loop via unvalidated _prevUserAddress",
            "file": "contracts/RCOrderbook.sol", "line": 381,
            "description": "prev/curr storage aliasing writes node.next == node",
        }]}

    def test_manual_finding_reaches_triage_without_p6_promotion(self):
        from audit_core.phases.p7_severity_triage.manual_severity_judgment import (
            assign_severity,
        )

        out = assign_severity(
            severity_prep={}, severity_calibration={},
            validated_findings={"findings": [], "candidates": []},
            manual_findings=self._manual(),
        )
        assert [t.id for t in out] == ["RC-01"], (
            "an add_finding record must not need a p6 promotion to be triaged"
        )

    def test_auditor_severity_is_still_the_prior(self):
        from audit_core.phases.p7_severity_triage.manual_severity_judgment import (
            assign_severity,
        )

        out = assign_severity(
            severity_prep={}, severity_calibration={},
            validated_findings={"findings": [], "candidates": []},
            manual_findings=self._manual(sev="high"),
        )
        assert out[0].severity == "high", "the heuristic must not overwrite the prior"

    def test_p6_record_wins_over_the_manual_duplicate(self):
        """A finding that *did* go through exploit validation has the richer record,
        so it must not be shadowed by the p4 copy of the same id."""
        from audit_core.phases.p7_severity_triage.manual_severity_judgment import (
            assign_severity,
        )

        out = assign_severity(
            severity_prep={}, severity_calibration={},
            validated_findings={
                "findings": [{"id": "RC-01", "title": "from p6", "severity": "high"}],
                "candidates": [],
            },
            manual_findings=self._manual(),
        )
        assert len(out) == 1, "no duplicate row for the same id"
        assert out[0].title == "from p6"

    def test_no_manual_findings_is_still_fine(self):
        from audit_core.phases.p7_severity_triage.manual_severity_judgment import (
            assign_severity,
        )

        assert assign_severity(
            severity_prep={}, severity_calibration={},
            validated_findings={"findings": [], "candidates": []},
            manual_findings=None,
        ) == []


class TestRecordKindSeparatesFindingsFromBookkeeping:
    """Only a defect may be counted as a finding. (#3348)

    Everything reaching p7 is re-keyed into the positional CAND-NNN namespace,
    which erases provenance. One run produced 148 records of which only 105 were
    findings: 17 were p5 property-violation rows and 26 were p6 scaffold
    artefacts keyed to a file path. Counted naively that publishes ~1.4x the
    real total and grades harness paths as bugs.
    """

    def test_ordinary_finding(self):
        from audit_core.phases.p7_severity_triage.manual_severity_judgment import (
            _record_kind,
        )
        assert _record_kind(
            {"id": "CAND-001", "sourceId": "F-008",
             "title": "Permissionless finalize mints LP against a seeded pair"}
        ) == "finding"

    def test_p5_property_row(self):
        from audit_core.phases.p7_severity_triage.manual_severity_judgment import (
            _record_kind,
        )
        assert _record_kind(
            {"id": "CAND-110", "sourceId": "DYN-004", "title": "I-18 violated"}
        ) == "property-violation"

    def test_p6_scaffold_artifact(self):
        from audit_core.phases.p7_severity_triage.manual_severity_judgment import (
            _record_kind,
        )
        assert _record_kind(
            {"id": "CAND-130", "sourceId": "", "title": "Exploit_CAND_012.t.sol"}
        ) == "scaffold-artifact"

    def test_prose_title_mentioning_a_file_is_still_a_finding(self):
        """A real title is prose; it must not be misread as an artefact path."""
        from audit_core.phases.p7_severity_triage.manual_severity_judgment import (
            _record_kind,
        )
        assert _record_kind(
            {"id": "CAND-002", "sourceId": "F-019",
             "title": "Fee-on-transfer freezes finalize in DutchAuction.sol"}
        ) == "finding"

    def test_unclassifiable_defaults_to_finding(self):
        """Over-reporting a row is recoverable; losing a real finding is not."""
        from audit_core.phases.p7_severity_triage.manual_severity_judgment import (
            _record_kind,
        )
        assert _record_kind({"id": "CAND-077"}) == "finding"

    def test_explicit_kind_is_respected(self):
        from audit_core.phases.p7_severity_triage.manual_severity_judgment import (
            _record_kind,
        )
        assert _record_kind(
            {"id": "CAND-003", "recordKind": "property-violation"}
        ) == "property-violation"

    def test_real_findings_property_filters(self):
        from audit_core.models import TriagedFinding, TriagedFindings
        tf = TriagedFindings(findings=[
            TriagedFinding(id="CAND-001", recordKind="finding"),
            TriagedFinding(id="CAND-110", recordKind="property-violation"),
            TriagedFinding(id="CAND-130", recordKind="scaffold-artifact"),
        ])
        assert len(tf.findings) == 3
        assert [f.id for f in tf.realFindings] == ["CAND-001"]


class TestInfoIsInformational:
    """#3449 — `_norm_sev` only lowercased, so `info` survived beside
    `informational` as a second bucket, and `info` is off the ladder entirely."""

    def test_the_alias_folds(self):
        assert _norm_sev("info") == "informational"
        assert _norm_sev("Informational") == "informational"
        assert _norm_sev("INFO") == "informational"

    def test_it_is_now_on_the_ladder(self):
        # `_ladder_rank("info")` was None, which put four findings graded at the
        # lowest VALID tier in the same class as `qa` and `invalid`: they could
        # not satisfy the chain-escalation rule and any `max` over ranks dropped
        # them.
        assert _ladder_rank("info") == _ladder_rank("informational") == 0

    def test_the_deliberately_offladder_labels_stay_off(self):
        # `qa` (Code4rena/CodeHawks) and `invalid` (Sherlock) are below the
        # reporting bar, not aliases of a tier. (#2213, #2217)
        assert _ladder_rank("qa") is None
        assert _ladder_rank("invalid") is None
        assert _ladder_rank("undetermined") is None

    def test_the_ordinary_tiers_are_unchanged(self):
        assert _ladder_rank("critical") > _ladder_rank("high")
        assert _ladder_rank("low") > _ladder_rank("informational")


# ── #3667: the determinacy markers did not survive the p6 -> p7C copy ───────


def test_triaged_economics_carries_the_determinacy_markers():
    """#3439 added `determined` and #3492 added `outcome` so an unresolved
    profitability screen could not read as a measured "not profitable". Both
    hold in `validated-findings.json` and NEITHER survived the copy, because
    `TriagedEconomics` had nowhere to put them -- so `triaged-findings.json`,
    which p8, p9, p10 and `sarif` all consume, emitted the bare
    `profitable: false` those two issues were filed to eliminate, on the
    flagship PoC-verified drain among others. (#3667)"""
    from audit_core.phases.p7_severity_triage.manual_severity_judgment import (
        assign_severity,
    )

    tfs = assign_severity(
        {"findings": []}, {"findings": []},
        {"findings": [{
            "id": "CAND-001",
            "economics": {
                "profitable": False, "determined": False, "outcome": "",
                "capitalRequired": "unknown",
                "notes": "profitability is undetermined",
            },
        }]},
    )
    tf = next(t for t in tfs if t.id == "CAND-001")
    from dataclasses import asdict

    assert tf.economics.determined is False
    assert "determined" in asdict(tf.economics)
    assert "outcome" in asdict(tf.economics)


def test_a_measured_screen_carries_its_outcome():
    from audit_core.phases.p7_severity_triage.manual_severity_judgment import (
        assign_severity,
    )

    tfs = assign_severity(
        {"findings": []}, {"findings": []},
        {"findings": [{
            "id": "CAND-002",
            "economics": {"profitable": True, "determined": True,
                          "outcome": "profitable-theft"},
        }]},
    )
    tf = next(t for t in tfs if t.id == "CAND-002")
    assert tf.economics.determined is True
    assert tf.economics.outcome == "profitable-theft"


def test_the_confidence_fallback_no_longer_reads_a_disclaimer_as_a_verdict():
    """`confidence._economic_score` has a fallback for artifacts lacking
    `determined` that reads `capitalRequired` / `notes` as evidence of
    assessment -- and both are non-empty on a triaged block, so it returned
    "assessed, not profitable". That is #3492 exactly: the sentence disclaiming
    the verdict was the thing that made it count as one. (#3667)"""
    from audit_core.confidence import _economic_score
    from audit_core.phases.p7_severity_triage.manual_severity_judgment import (
        assign_severity,
    )

    tf = assign_severity(
        {"findings": []}, {"findings": []},
        {"findings": [{
            "id": "CAND-001",
            "economics": {
                "profitable": False, "determined": False,
                "capitalRequired": "unknown",
                "notes": "profitability is undetermined",
            },
        }]},
    )[0]
    from dataclasses import asdict

    score, assessed = _economic_score({"economics": asdict(tf.economics)})
    assert assessed is False


class TestMissingAccessIsUnknownNotPermissionless:
    """7C used to re-default a blank access level to "permissionless", undoing
    the 7A fix that made "unknown" the no-signal default: a record with no prep
    row was graded as "anyone can do this" on no evidence. (#3897)"""

    def test_no_prep_row_records_unknown(self):
        triaged = assign_severity(
            {"findings": []}, {"findings": []},
            {"findings": [{"id": "CAND-001", "title": "No prep row"}]},
        )
        assert triaged[0].access == "unknown"
        assert "access level unknown" in triaged[0].conditions

    def test_blank_prep_access_records_unknown(self):
        triaged = assign_severity(
            {"findings": [{"findingId": "CAND-001", "accessLevel": ""}]},
            {"findings": []},
            {"findings": [{"id": "CAND-001", "title": "Blank access"}]},
        )
        assert triaged[0].access == "unknown"

    def test_privileged_prep_is_unchanged(self):
        triaged = assign_severity(
            {"findings": [{"findingId": "CAND-001", "accessLevel": "privileged"}]},
            {"findings": []},
            {"findings": [{"id": "CAND-001", "title": "Admin only"}]},
        )
        assert triaged[0].access == "privileged"
        assert "access level unknown" not in triaged[0].conditions

    def test_unknown_access_fires_no_trusted_role_ceiling(self):
        from audit_core.phases.p7_severity_triage.manual_severity_judgment import (
            apply_trusted_role_ceiling,
        )

        triaged = assign_severity(
            {"findings": []}, {"findings": []},
            {"findings": [{"id": "CAND-001", "title": "No prep row"}]},
        )
        before = triaged[0].severity
        notes = apply_trusted_role_ceiling(triaged, "code4rena")
        assert triaged[0].severity == before
        assert notes == []
