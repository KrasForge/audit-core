"""Tests for Phase 8A — Automated Report Prep."""

from __future__ import annotations

import json
from datetime import date
from pathlib import Path

from audit_core.models import (
    FindingIdMapping,
    PreFilledFinding,
    ReportPrep,
)
from audit_core.phases.p8_reporting.automated_report_prep import (
    _attack_scenarios,
    _title_similarity,
    assign_finding_ids,
    generate_report_skeleton,
    prefill_finding_templates,
    presort_submissions,
    run_automated_report_prep,
    select_platform_template,
)

# ── Sample data ──────────────────────────────────────────────────────────

SAMPLE_TRIAGED_FINDINGS = {
    "findings": [
        {
            "findingId": "F-001",
            "title": "Share inflation via first-depositor attack",
            "severity": "Critical",
            "confidence": "high",
            "classification": "theft",
            "affectedCode": "src/Vault.sol:deposit()",
            "rootCause": "totalAssets uses balanceOf",
            "impact": "Attacker steals 100% of vault ($5M)",
            "poc": "function test_exploit() { ... }",
            "recommendation": "Track internal balance instead of balanceOf",
        },
        {
            "findingId": "F-002",
            "title": "Admin can freeze funds permanently",
            "severity": "High",
            "confidence": "medium",
            "classification": "permanent-freeze",
            "affectedCode": "src/Vault.sol:setPaused()",
            "rootCause": "No unpause path",
            "impact": "All user funds locked",
            "poc": "",
            "recommendation": "Add timelock and unpause mechanism",
        },
        {
            "findingId": "F-003",
            "title": "Stale oracle price for 24h",
            "severity": "Medium",
            "confidence": "high",
            "classification": "oracle-abuse",
            "affectedCode": "src/PriceOracle.sol:getPrice()",
            "rootCause": "No staleness check",
            "impact": "Users liquidated unfairly",
            "poc": "function test_stale() { ... }",
            "recommendation": "Add staleness check with heartbeat",
        },
        {
            "findingId": "F-004",
            "title": "Missing zero-address check",
            "severity": "Low",
            "confidence": "high",
            "classification": "misconfiguration",
            "affectedCode": "src/Vault.sol:constructor()",
            "rootCause": "No validation",
            "impact": "Constructor can brick deployment",
            "poc": "",
            "recommendation": "Add require(addr != address(0))",
        },
        {
            "findingId": "F-005",
            "title": "Missing event emission on state change",
            "severity": "Informational",
            "confidence": "high",
            "affectedCode": "src/Vault.sol:setFee()",
            "rootCause": "No event",
            "impact": "Off-chain monitoring misses state changes",
            "poc": "",
            "recommendation": "Emit event on fee change",
        },
    ],
}

SAMPLE_SCOPE = {
    "commitHash": "abc123def",
    "platform": "code4rena",
    "target": {
        "name": "VaultProtocol",
        "tvl": "$50M",
    },
    "deadline": "2026-04-15",
}

SAMPLE_FINGERPRINT = {
    "methodology": "Manual review + automated analysis with Slither and Foundry fuzz testing",
}

SAMPLE_THREAT_MODEL = {
    "trustBoundaries": [{"name": "admin"}],
    "assumptions": ["Admin is trusted"],
}

SAMPLE_TEST_RESULTS = {
    "provenProperties": [
        {"tool": "Slither", "property": "no-reentrancy"},
        {"tool": "Foundry", "property": "invariant-no-drain"},
    ],
    "toolsUsed": ["echidna"],
}

SAMPLE_VALIDATED_FINDINGS = {
    "findings": [],
    "discarded": [
        {
            # DiscardedCandidate carries its substance in `reason`,
            # not rootCause/impact (models.py: id/title/reason/…).
            "id": "D-001",
            "title": "Unused import in Token.sol",
            "reason": "Dead code — no security impact",
        },
    ],
}


# ── 8A.1  Report Skeleton ───────────────────────────────────────────────

class TestGenerateReportSkeleton:
    def test_extracts_commit_hash(self):
        meta = generate_report_skeleton(SAMPLE_SCOPE, {}, {})
        assert meta.commitHash == "abc123def"

    def test_extracts_platform(self):
        meta = generate_report_skeleton(SAMPLE_SCOPE, {}, {})
        assert meta.platform == "code4rena"

    def test_extracts_scope_name(self):
        meta = generate_report_skeleton(SAMPLE_SCOPE, {}, {})
        assert meta.scope == "VaultProtocol"

    def test_sets_today_date(self):
        meta = generate_report_skeleton({}, {}, {})
        assert meta.date == date.today().isoformat()

    def test_collects_tools_from_proven_properties(self):
        meta = generate_report_skeleton({}, {}, SAMPLE_TEST_RESULTS)
        assert "Slither" in meta.toolsUsed
        assert "Foundry" in meta.toolsUsed

    def test_collects_tools_from_tools_used(self):
        meta = generate_report_skeleton({}, {}, SAMPLE_TEST_RESULTS)
        assert "echidna" in meta.toolsUsed

    def test_deduplicates_tools(self):
        tr = {"provenProperties": [{"tool": "Slither"}], "toolsUsed": ["slither"]}
        meta = generate_report_skeleton({}, {}, tr)
        tool_names = [t.lower() for t in meta.toolsUsed]
        assert tool_names.count("slither") == 1

    def test_extracts_methodology(self):
        meta = generate_report_skeleton({}, SAMPLE_FINGERPRINT, {})
        assert "Manual review" in meta.methodology

    def test_methodology_from_list(self):
        fp = {"methodology": ["Manual review", "Fuzz testing"]}
        meta = generate_report_skeleton({}, fp, {})
        assert "Manual review" in meta.methodology
        assert "Fuzz testing" in meta.methodology

    def test_empty_inputs(self):
        meta = generate_report_skeleton({}, {}, {})
        assert meta.commitHash == ""
        assert meta.platform == ""
        assert meta.toolsUsed == []

    def test_commit_from_target(self):
        scope = {"target": {"commitHash": "xyz789"}}
        meta = generate_report_skeleton(scope, {}, {})
        assert meta.commitHash == "xyz789"

    def test_scope_string_target(self):
        scope = {"target": "MyProject"}
        meta = generate_report_skeleton(scope, {}, {})
        assert meta.scope == "MyProject"

    def test_engagement_dict_platform(self):
        scope = {"engagement": {"platform": "sherlock"}}
        meta = generate_report_skeleton(scope, {}, {})
        assert meta.platform == "sherlock"

    def test_engagement_non_dict_does_not_crash(self):
        # #1781: a truthy non-dict `engagement` must not raise; falls back to
        # the top-level `platform`.
        scope = {"engagement": "code4rena", "platform": "immunefi"}
        meta = generate_report_skeleton(scope, {}, {})
        assert meta.platform == "immunefi"

    def test_engagement_non_dict_no_platform(self):
        scope = {"engagement": "code4rena"}
        meta = generate_report_skeleton(scope, {}, {})
        assert meta.platform == ""

    def test_report_date_injectable(self):
        # #1781: an injected date makes the stamp deterministic/testable.
        meta = generate_report_skeleton({}, {}, {}, report_date="2024-01-15")
        assert meta.date == "2024-01-15"

    def test_report_date_defaults_to_today(self):
        # Omitted → previous behaviour (today's date).
        meta = generate_report_skeleton({}, {}, {})
        assert meta.date == date.today().isoformat()


# ── 8A.2  Finding ID Assignment ──────────────────────────────────────────

class TestAssignFindingIds:
    def test_assigns_by_severity(self):
        findings = [
            {"findingId": "A", "severity": "High", "title": "Z"},
            {"findingId": "B", "severity": "Critical", "title": "Y"},
            {"findingId": "C", "severity": "Low", "title": "X"},
        ]
        mappings = assign_finding_ids(findings)
        assert len(mappings) == 3
        ids = {m.findingId: m.assignedId for m in mappings}
        assert ids["B"] == "C-01"
        assert ids["A"] == "H-01"
        assert ids["C"] == "L-01"

    def test_sorts_by_confidence_then_title(self):
        findings = [
            {"findingId": "A", "severity": "High", "title": "Zebra", "confidence": "low"},
            {"findingId": "B", "severity": "High", "title": "Alpha", "confidence": "high"},
            {"findingId": "C", "severity": "High", "title": "Beta", "confidence": "high"},
        ]
        mappings = assign_finding_ids(findings)
        assigned = [m.assignedId for m in mappings]
        # B (high, alpha) → H-01, C (high, beta) → H-02, A (low, zebra) → H-03
        assert assigned == ["H-01", "H-02", "H-03"]
        assert mappings[0].findingId == "B"
        assert mappings[1].findingId == "C"
        assert mappings[2].findingId == "A"

    def test_unknown_severity_informational(self):
        findings = [{"findingId": "X", "severity": "unknown-sev", "title": "T"}]
        mappings = assign_finding_ids(findings)
        assert mappings[0].severity == "Informational"
        assert mappings[0].assignedId == "I-01"

    def test_empty_severity_informational(self):
        findings = [{"findingId": "X", "severity": "", "title": "T"}]
        mappings = assign_finding_ids(findings)
        assert mappings[0].severity == "Informational"

    def test_empty_list(self):
        assert assign_finding_ids([]) == []

    def test_multiple_per_severity(self):
        findings = [
            {"findingId": "A", "severity": "Medium", "title": "First", "confidence": "high"},
            {"findingId": "B", "severity": "Medium", "title": "Second", "confidence": "high"},
        ]
        mappings = assign_finding_ids(findings)
        assert mappings[0].assignedId == "M-01"
        assert mappings[1].assignedId == "M-02"

    def test_preserves_title(self):
        findings = [{"findingId": "A", "severity": "High", "title": "My Finding"}]
        mappings = assign_finding_ids(findings)
        assert mappings[0].title == "My Finding"

    def test_uses_typical_severity_fallback(self):
        findings = [{"findingId": "A", "typicalSeverity": "Critical", "title": "T"}]
        mappings = assign_finding_ids(findings)
        assert mappings[0].severity == "Critical"
        assert mappings[0].assignedId == "C-01"

    def test_finalseverity_overrides_severity(self):
        # #1960/#1962: a calibrated finalSeverity is authoritative over the
        # triage-time severity, so the id + bucket track the calibration, not the
        # stale prior.
        findings = [
            {"findingId": "A", "severity": "high", "finalSeverity": "low",
             "title": "downgraded on calibration"},
        ]
        mappings = assign_finding_ids(findings)
        assert mappings[0].severity == "Low"
        assert mappings[0].assignedId == "L-01"

    def test_full_sample(self):
        mappings = assign_finding_ids(SAMPLE_TRIAGED_FINDINGS["findings"])
        assert len(mappings) == 5
        sevs = [m.severity for m in mappings]
        assert sevs == ["Critical", "High", "Medium", "Low", "Informational"]


# ── 8A.3  Finding Template Pre-Fill ──────────────────────────────────────

class TestPrefillFindingTemplates:
    def test_maps_fields(self):
        findings = [{"findingId": "F-1", "title": "Bug", "severity": "High",
                      "confidence": "high", "affectedCode": "src/A.sol",
                      "rootCause": "Bug X", "impact": "Loss", "poc": "test()",
                      "recommendation": "Fix it"}]
        mappings = [FindingIdMapping(findingId="F-1", assignedId="H-01", severity="High", title="Bug")]
        result = prefill_finding_templates(findings, mappings)
        assert len(result) == 1
        pf = result[0]
        assert pf.assignedId == "H-01"
        assert pf.title == "Bug"
        assert pf.severity == "High"
        assert pf.confidence == "high"
        assert pf.affectedCode == "src/A.sol"
        assert pf.rootCause == "Bug X"
        assert pf.impact == "Loss"
        assert pf.poc == "test()"
        assert pf.recommendation == "Fix it"

    def test_missing_fields_empty(self):
        findings = [{"findingId": "F-1", "title": "Bug"}]
        mappings = [FindingIdMapping(findingId="F-1", assignedId="H-01", severity="High")]
        result = prefill_finding_templates(findings, mappings)
        assert result[0].affectedCode == ""
        assert result[0].poc == ""

    def test_no_mapping_still_works(self):
        findings = [{"findingId": "F-1", "title": "Bug", "severity": "Low"}]
        result = prefill_finding_templates(findings, [])
        assert result[0].assignedId == ""
        assert result[0].severity == "Low"

    def test_empty_findings(self):
        assert prefill_finding_templates([], []) == []

    def test_attack_scenario_not_borrowed_from_assumptions_or_conditions(self):
        # #1966: the templated p7 threat-model strings that land in `assumptions`/
        # `conditions` (joined by loose token overlap) are non-sequiturs on most
        # findings, so they must NOT become the Attack Scenario. With no real
        # scenario source, the field is left empty (the renderer suppresses it).
        findings = [{"findingId": "F-1", "title": "Bug",
                     "assumptions": ["violates 'storage layout compatible across upgrade'"],
                     "conditions": "external dependency behaves as expected"}]
        mappings = [FindingIdMapping(findingId="F-1", assignedId="M-01", severity="Medium")]
        result = prefill_finding_templates(findings, mappings)
        assert result[0].attackScenario == ""

    def test_attack_scenario_from_validated_call_sequence(self):
        # #1966: Attack Scenario is bound to the finding's REAL exploit narrative
        # (the validated call sequence), rejoined via the finding's ids.
        findings = [{"findingId": "CAND-001", "title": "Sig reuse", "sourceId": "F-2"}]
        mappings = [FindingIdMapping(findingId="CAND-001", assignedId="M-01",
                                     severity="Medium")]
        scenarios = {"F-2": "Attacker call sequence: sign() → replay() → withdraw()"}
        result = prefill_finding_templates(findings, mappings, None, scenarios)
        assert "replay()" in result[0].attackScenario

    def test_build_attack_scenarios_from_validated_findings(self):
        # #1966: _attack_scenarios composes a real narrative from callSequence,
        # keyed by both id and sourceId.
        vf = {"findings": [
            {"id": "CAND-001", "sourceId": "F-2",
             "callSequence": ["sign(op)", "frontrun", "withdraw()"]},
            {"id": "CAND-002", "redTeamReason": "drains via rounding"},
        ]}
        m = _attack_scenarios(vf)
        assert "sign(op), then frontrun, then withdraw()" in m["CAND-001"]
        assert m["F-2"] == m["CAND-001"]          # keyed by sourceId too
        assert m["CAND-002"] == "drains via rounding"

    def test_poc_dict_is_flattened_whole_not_reduced_to_its_path(self):
        # TriagedFinding.poc is a TriagedPoCInfo dict {file,command,expectedOutput}
        # and PreFilledFinding.poc is a str, so the dict is flattened to text.
        # It previously took poc.file ALONE, which silently dropped the reproduce
        # command that every downstream renderer looks for. (#3274)
        #
        # "Affected Code" must still NOT be the PoC path — it stays empty here
        # (no source location known) rather than pointing at the test. (#1967)
        findings = [{"findingId": "F-1", "title": "Bug",
                      "poc": {"file": "test/Exploit.t.sol", "command": "forge test"}}]
        mappings = [FindingIdMapping(findingId="F-1", assignedId="H-01", severity="High")]
        result = prefill_finding_templates(findings, mappings)
        assert "test/Exploit.t.sol" in result[0].poc
        assert "forge test" in result[0].poc
        assert result[0].affectedCode == ""  # not the PoC path (#1967)

    def test_affected_code_from_source_location(self):
        # #1967: "Affected Code" is the source file:line rejoined from p4
        # findings.json via the finding's sourceId, NOT the PoC scaffold path.
        findings = [{"findingId": "CAND-001", "title": "Bug", "sourceId": "F-3",
                      "poc": {"file": "audit-output/.../Exploit_CAND_001.t.sol"}}]
        mappings = [FindingIdMapping(findingId="CAND-001", assignedId="H-01",
                                     severity="High")]
        src_locs = {"F-3": "src/MagicSpend.sol:142"}
        result = prefill_finding_templates(findings, mappings, src_locs)
        assert result[0].affectedCode == "src/MagicSpend.sol:142"
        assert "Exploit_CAND_001" in result[0].poc  # PoC path kept in poc field

    def test_the_records_own_poc_caveat_survives_p6s_file_level_command(self):
        # #3677: #3274 made p6 win, and the record's own authored caveat was
        # the last term of a four-way `or`, so it was reachable only when p6
        # knew nothing. On the reported run 18 of 29 findings therefore shared
        # 3 file-level `--match-path` commands.
        findings = [{"id": "H-01", "sourceId": "F-1",
                     "poc": "Run test_F042 in DSWitness.t.sol; the assert "
                            "shows the zero-burn redemption."}]
        result = prefill_finding_templates(
            findings, [], None, None,
            {"F-1": "forge-test/DSWitness.t.sol forge test --match-path "
                    "forge-test/DSWitness.t.sol -vv"})
        poc = result[0].poc
        assert "test_F042" in poc, "the per-finding caveat is the point"
        assert "--match-path forge-test/DSWitness.t.sol" in poc, \
            "p6 is still the authority on the file and the command"

    def test_a_scaffold_reservation_still_loses_to_p6(self):
        # Only an authored STRING merges. A dict is p7's structured scaffold
        # reservation, which is what #3274 removed from the report.
        findings = [{"id": "H-01", "sourceId": "F-1",
                     "poc": {"file": "poc-scaffolds/Exploit_CAND_001.t.sol"}}]
        result = prefill_finding_templates(
            findings, [], None, None, {"F-1": "test/Real.t.sol forge test"})
        assert result[0].poc == "test/Real.t.sol forge test"

    def test_a_duplicated_caveat_is_not_appended_twice(self):
        findings = [{"id": "H-01", "sourceId": "F-1",
                     "poc": "forge test --match-path test/A.t.sol"}]
        result = prefill_finding_templates(
            findings, [], None, None,
            {"F-1": "forge test --match-path test/A.t.sol"})
        assert result[0].poc == "forge test --match-path test/A.t.sol"

    def test_confidence_from_nested(self):
        findings = [{"findingId": "F-1", "title": "Bug",
                      "confidenceScore": {"autoConfidence": "medium"}}]
        result = prefill_finding_templates(findings, [])
        assert result[0].confidence == "medium"

    def test_carries_upstream_identity(self):
        # #1281: PreFilledFinding must carry the upstream findingId (candidate
        # id) and sourceId so 8B/8C join without re-deriving the assignedId →
        # findingId map (the ad-hoc lookup 8B.5 forgot — root cause of #1201).
        findings = [{"id": "VF-001", "sourceId": "F-001", "title": "Bug",
                      "severity": "High"}]
        mappings = [FindingIdMapping(findingId="VF-001", assignedId="H-01",
                                     severity="High")]
        pf = prefill_finding_templates(findings, mappings)[0]
        assert pf.assignedId == "H-01"
        assert pf.findingId == "VF-001"
        assert pf.sourceId == "F-001"

    def test_carries_impact_category_as_classification(self):
        # #1780: a p7 TriagedFinding carries the canonical class in
        # `impactCategory` (no `classification`); it must be carried forward so
        # 8C can derive CWE/SWC tags. Previously dropped → blank tags.
        findings = [{"findingId": "F-1", "title": "Stale oracle",
                     "severity": "Medium", "impactCategory": "oracle-abuse"}]
        result = prefill_finding_templates(findings, [])
        assert result[0].classification == "oracle-abuse"

    def test_classification_precedence_over_impact_category(self):
        # An explicit `classification` still wins over `impactCategory`.
        findings = [{"findingId": "F-1", "title": "Bug",
                     "classification": "reentrancy",
                     "impactCategory": "oracle-abuse"}]
        result = prefill_finding_templates(findings, [])
        assert result[0].classification == "reentrancy"

    def test_no_class_at_all_is_blank(self):
        findings = [{"findingId": "F-1", "title": "Bug"}]
        result = prefill_finding_templates(findings, [])
        assert result[0].classification == ""


# ── 8A.4  Platform Template Selection ────────────────────────────────────

class TestSelectPlatformTemplate:
    def test_code4rena(self):
        assert select_platform_template({"platform": "code4rena"}) == "markdown-c4"

    def test_c4_alias(self):
        assert select_platform_template({"platform": "c4"}) == "markdown-c4"

    def test_cantina(self):
        # Cantina has its own format, not C4's (#1209)
        assert select_platform_template({"platform": "cantina"}) == "markdown-cantina"

    def test_codehawks_and_hats(self):
        assert select_platform_template({"platform": "codehawks"}) == "markdown-codehawks"
        assert select_platform_template({"platform": "hats"}) == "markdown-hats"

    def test_sherlock(self):
        assert select_platform_template({"platform": "sherlock"}) == "markdown-sherlock"

    def test_immunefi(self):
        assert select_platform_template({"platform": "immunefi"}) == "impact-first-immunefi"

    def test_private(self):
        assert select_platform_template({"platform": "private"}) == "pdf-private"

    def test_unknown_platform(self):
        assert select_platform_template({"platform": "unknown"}) == "markdown-generic"

    def test_empty_platform(self):
        assert select_platform_template({}) == "markdown-generic"

    def test_case_insensitive(self):
        assert select_platform_template({"platform": "Code4rena"}) == "markdown-c4"

    def test_engagement_dict_platform(self):
        assert select_platform_template(
            {"engagement": {"platform": "cantina"}}
        ) == "markdown-cantina"

    def test_engagement_non_dict_does_not_crash(self):
        # #1781: a truthy non-dict `engagement` must not raise; falls back to
        # the top-level `platform`.
        assert select_platform_template(
            {"engagement": "sherlock", "platform": "immunefi"}
        ) == "impact-first-immunefi"

    def test_engagement_non_dict_defaults_generic(self):
        assert select_platform_template(
            {"engagement": "sherlock"}
        ) == "markdown-generic"


# ── 8A.5  Submission Pre-Sort ────────────────────────────────────────────

class TestTitleSimilarity:
    def test_identical_titles(self):
        assert _title_similarity("drain vault", "drain vault") == 1.0

    def test_no_overlap(self):
        assert _title_similarity("drain vault", "oracle stale") == 0.0

    def test_partial_overlap(self):
        sim = _title_similarity("drain vault via flash loan", "drain vault via reentrancy")
        assert 0.3 < sim < 1.0

    def test_empty_titles(self):
        assert _title_similarity("", "") == 0.0

    def test_ignores_stop_words(self):
        sim = _title_similarity("the drain of vault", "drain vault")
        assert sim == 1.0


class TestPresortSubmissions:
    def test_severity_order(self):
        mappings = [
            FindingIdMapping(findingId="A", assignedId="L-01", severity="Low", title="Low bug"),
            FindingIdMapping(findingId="B", assignedId="C-01", severity="Critical", title="Crit bug"),
            FindingIdMapping(findingId="C", assignedId="M-01", severity="Medium", title="Med bug"),
        ]
        order = presort_submissions(mappings, [])
        assert order[0].startswith("C-01")
        assert order[1].startswith("M-01")
        assert order[2].startswith("L-01")

    def test_flags_low_value_pattern(self):
        mappings = [FindingIdMapping(findingId="A", assignedId="L-01", severity="Low",
                                      title="Missing zero-address check")]
        findings = [{"findingId": "A", "title": "Missing zero-address check"}]
        order = presort_submissions(mappings, findings)
        assert "low-value-pattern" in order[0]

    def test_non_zero_address_not_low_value(self):
        # "zero address" must NOT match inside "non-zero address" (word boundary).
        mappings = [FindingIdMapping(findingId="A", assignedId="H-01", severity="High",
                                      title="Missing non-zero address validation")]
        findings = [{"findingId": "A", "title": "Missing non-zero address validation",
                      "rootCause": "the non-zero address check is absent"}]
        order = presort_submissions(mappings, findings)
        assert "low-value-pattern" not in order[0]

    def test_flags_duplicate(self):
        mappings = [
            FindingIdMapping(findingId="A", assignedId="H-01", severity="High",
                              title="Drain vault via share inflation"),
            FindingIdMapping(findingId="B", assignedId="H-02", severity="High",
                              title="Drain vault via share inflation attack"),
        ]
        order = presort_submissions(mappings, [])
        has_dup = any("possible-duplicate" in entry for entry in order)
        assert has_dup is True

    def test_no_flags_clean(self):
        mappings = [FindingIdMapping(findingId="A", assignedId="H-01", severity="High",
                                      title="Unique finding")]
        findings = [{"findingId": "A", "title": "Unique finding"}]
        order = presort_submissions(mappings, findings)
        assert order == ["H-01"]

    def test_empty_list(self):
        assert presort_submissions([], []) == []

    def test_confidence_ordering_within_severity(self):
        mappings = [
            FindingIdMapping(findingId="A", assignedId="H-01", severity="High", title="Alpha"),
            FindingIdMapping(findingId="B", assignedId="H-02", severity="High", title="Beta"),
        ]
        findings = [
            {"findingId": "A", "confidence": "low"},
            {"findingId": "B", "confidence": "high"},
        ]
        order = presort_submissions(mappings, findings)
        assert order[0].startswith("H-02")  # high confidence first
        assert order[1].startswith("H-01")


# ── Orchestrator ─────────────────────────────────────────────────────────

class TestRunAutomatedReportPrep:
    def test_full_pipeline(self, tmp_path: Path):
        result = run_automated_report_prep(
            tmp_path, SAMPLE_TRIAGED_FINDINGS, SAMPLE_SCOPE,
            SAMPLE_FINGERPRINT, SAMPLE_THREAT_MODEL,
            SAMPLE_TEST_RESULTS, SAMPLE_VALIDATED_FINDINGS,
            output_dir=tmp_path,
        )
        assert isinstance(result, ReportPrep)
        assert result.meta.commitHash == "abc123def"
        assert result.meta.platform == "code4rena"
        assert result.platformTemplate == "markdown-c4"
        # 5 triaged + 1 discarded (informational)
        assert len(result.findingIds) == 5
        assert len(result.preFilled) == 5
        assert len(result.submissionPreSort) == 5

    def test_finding_ids_assigned_correctly(self, tmp_path: Path):
        result = run_automated_report_prep(
            tmp_path, SAMPLE_TRIAGED_FINDINGS, SAMPLE_SCOPE,
            SAMPLE_FINGERPRINT, SAMPLE_THREAT_MODEL,
            SAMPLE_TEST_RESULTS, SAMPLE_VALIDATED_FINDINGS,
        )
        ids = {m.findingId: m.assignedId for m in result.findingIds}
        assert ids["F-001"] == "C-01"
        assert ids["F-002"] == "H-01"
        assert ids["F-003"] == "M-01"
        assert ids["F-004"] == "L-01"

    def test_pre_filled_matches_ids(self, tmp_path: Path):
        result = run_automated_report_prep(
            tmp_path, SAMPLE_TRIAGED_FINDINGS, SAMPLE_SCOPE,
            SAMPLE_FINGERPRINT, SAMPLE_THREAT_MODEL,
            SAMPLE_TEST_RESULTS, SAMPLE_VALIDATED_FINDINGS,
        )
        assigned_ids = {pf.assignedId for pf in result.preFilled if pf.assignedId}
        mapping_ids = {m.assignedId for m in result.findingIds}
        # Pre-filled should have assigned IDs from the mapping
        assert assigned_ids <= mapping_ids

    def test_discarded_candidates_stay_out_of_the_finding_set(self, tmp_path: Path):
        """#2198: a p6 *discarded* candidate is an explicit false positive. It
        used to be appended as Informational, so it was assigned a real `I-`
        report id, rendered in the numbered finding table, and counted in the
        exec summary's "Identified N finding(s)". Its home is
        report.informationals (with the discard reason), not the finding set.
        """
        validated = {
            "findings": [],
            "discarded": [
                {"id": "D-001", "title": "Unused import",
                 "reason": "Dead code — no security impact"},
            ],
        }
        result = run_automated_report_prep(
            tmp_path, {"findings": []}, {}, {}, {},
            {}, validated,
        )
        assert result.findingIds == []
        assert result.preFilled == []
        # The caller's input dict must NOT be mutated.
        assert "severity" not in validated["discarded"][0]

    def test_empty_findings(self, tmp_path: Path):
        result = run_automated_report_prep(
            tmp_path, {"findings": []}, {}, {}, {}, {}, {},
        )
        assert len(result.findingIds) == 0
        assert len(result.preFilled) == 0
        assert len(result.submissionPreSort) == 0

    def test_saves_raw_summary(self, tmp_path: Path):
        run_automated_report_prep(
            tmp_path, SAMPLE_TRIAGED_FINDINGS, SAMPLE_SCOPE,
            SAMPLE_FINGERPRINT, SAMPLE_THREAT_MODEL,
            SAMPLE_TEST_RESULTS, SAMPLE_VALIDATED_FINDINGS,
            output_dir=tmp_path,
        )
        raw_files = list(tmp_path.glob("raw/report-prep-summary*"))
        assert len(raw_files) == 1

    def test_serialization_roundtrip(self, tmp_path: Path):
        result = run_automated_report_prep(
            tmp_path, SAMPLE_TRIAGED_FINDINGS, SAMPLE_SCOPE,
            SAMPLE_FINGERPRINT, SAMPLE_THREAT_MODEL,
            SAMPLE_TEST_RESULTS, SAMPLE_VALIDATED_FINDINGS,
        )
        d = result.to_dict()
        j = json.dumps(d, indent=2)
        loaded = json.loads(j)
        assert "meta" in loaded
        assert "findingIds" in loaded
        assert "preFilled" in loaded
        assert "platformTemplate" in loaded
        assert "submissionPreSort" in loaded
        assert loaded["meta"]["commitHash"] == "abc123def"
        assert len(loaded["findingIds"]) == 5

    def test_no_output_dir(self, tmp_path: Path):
        result = run_automated_report_prep(
            tmp_path, SAMPLE_TRIAGED_FINDINGS, SAMPLE_SCOPE,
            SAMPLE_FINGERPRINT, SAMPLE_THREAT_MODEL,
            SAMPLE_TEST_RESULTS, SAMPLE_VALIDATED_FINDINGS,
        )
        assert len(result.findingIds) == 5

    def test_no_duplicate_discarded(self, tmp_path: Path):
        """If finding ID appears in both triaged and discarded, don't duplicate."""
        validated = {
            "discarded": [{"id": "F-001", "title": "Duplicate entry"}],
        }
        result = run_automated_report_prep(
            tmp_path, SAMPLE_TRIAGED_FINDINGS, {}, {}, {}, {}, validated,
        )
        f001_count = sum(1 for m in result.findingIds if m.findingId == "F-001")
        assert f001_count == 1

    def test_report_date_threaded(self, tmp_path: Path):
        # #1781: the orchestrator threads an injected report date into the meta.
        result = run_automated_report_prep(
            tmp_path, SAMPLE_TRIAGED_FINDINGS, SAMPLE_SCOPE,
            SAMPLE_FINGERPRINT, SAMPLE_THREAT_MODEL,
            SAMPLE_TEST_RESULTS, SAMPLE_VALIDATED_FINDINGS,
            report_date="2024-06-01",
        )
        assert result.meta.date == "2024-06-01"

    def test_engagement_non_dict_full_pipeline(self, tmp_path: Path):
        # A non-dict engagement must not abort 8A skeleton / template selection.
        scope = {"engagement": "code4rena", "platform": "code4rena",
                 "target": {"name": "P"}}
        result = run_automated_report_prep(
            tmp_path, {"findings": []}, scope, {}, {}, {}, {},
        )
        assert result.meta.platform == "code4rena"
        assert result.platformTemplate == "markdown-c4"

    def test_impact_category_carried_end_to_end(self, tmp_path: Path):
        # #1780: impactCategory on a TriagedFinding survives into preFilled.
        triaged = {"findings": [
            {"findingId": "F-1", "title": "Stale oracle", "severity": "Medium",
             "impactCategory": "oracle-abuse"},
        ]}
        result = run_automated_report_prep(
            tmp_path, triaged, {}, {}, {}, {}, {},
        )
        pf = next(p for p in result.preFilled if p.title == "Stale oracle")
        assert pf.classification == "oracle-abuse"

    def test_low_value_flagged_in_presort(self, tmp_path: Path):
        findings = {
            "findings": [
                {"findingId": "F-1", "title": "Missing event emission on state change",
                 "severity": "Informational", "confidence": "high"},
            ],
        }
        result = run_automated_report_prep(
            tmp_path, findings, {}, {}, {}, {}, {},
        )
        assert any("low-value-pattern" in s for s in result.submissionPreSort)


MOD = "audit_core.phases.p8_reporting.automated_report_prep"






class TestGenerateReportDraftsLLM:
    def _make_pf(self, **kw) -> PreFilledFinding:
        defaults = {
            "assignedId": "H-01", "title": "Bug", "severity": "High",
            "confidence": "high", "affectedCode": "src/A.sol:foo()",
            "rootCause": "X", "impact": "", "attackScenario": "",
            "recommendation": "",
        }
        defaults.update(kw)
        return PreFilledFinding(**defaults)














class TestRunReportPrepLLM:


    def test_description_field_in_output(self, tmp_path: Path):
        result = run_automated_report_prep(
            tmp_path, SAMPLE_TRIAGED_FINDINGS, SAMPLE_SCOPE,
            SAMPLE_FINGERPRINT, SAMPLE_THREAT_MODEL,
            SAMPLE_TEST_RESULTS, SAMPLE_VALIDATED_FINDINGS,
        )
        d = result.to_dict()
        # All preFilled entries should have the description field
        for pf in d["preFilled"]:
            assert "description" in pf


# ── #1279 degradation provenance (p5 → p8 report surfacing) ────────────────


class TestReportDegradationLimitations:
    def test_degraded_empty_dynamic_adds_limitation(self):
        # A degraded, empty test-results.json surfaces a Coverage & Limitations
        # note in the report meta instead of reading absence as a clean pass.
        meta = generate_report_skeleton(
            {}, {}, {"violations": [], "provenProperties": [], "degraded": True},
        )
        assert meta.coverageLimitations
        assert "Dynamic analysis did not run" in meta.coverageLimitations[0]

    def test_clean_empty_dynamic_no_limitation(self):
        # Runners ran, found nothing → no limitation note (unchanged behaviour).
        meta = generate_report_skeleton(
            {}, {}, {"violations": [], "provenProperties": [], "degraded": False},
        )
        assert meta.coverageLimitations == []

    def test_degraded_but_proven_present_no_limitation(self):
        meta = generate_report_skeleton(
            {}, {},
            {"violations": [], "provenProperties": [{"property": "p"}],
             "degraded": True},
        )
        assert meta.coverageLimitations == []

    def test_limitation_reaches_report_prep_meta(self, tmp_path):
        prep = run_automated_report_prep(
            tmp_path, {"findings": []}, {}, {}, {},
            {"violations": [], "provenProperties": [], "degraded": True},
            {},
        )
        assert prep.meta.coverageLimitations


# ── 6C's authored rootCause must reach the pre-filled write-up (#3274) ───────


def test_root_cause_carried_forward_from_validated_findings():
    """8A must rejoin the root cause Phase 6C authored into p6.

    ``rootCause`` is one of the six author fields ``prepare_author_fields`` /
    ``apply_author_field_proposals`` exist to fill, and they write it to
    ``validated-findings.json``. 8A read only the p7 triaged finding, which has
    no ``rootCause``, so every write-up was pre-filled empty and 8B.1 flagged
    *every* finding "Root cause is empty" however thoroughly 6C had been run.
    """
    from audit_core.phases.p8_reporting.automated_report_prep import (
        _root_causes,
        prefill_finding_templates,
    )

    validated = {"findings": [{
        "id": "CAND-001",
        "sourceId": "F-001",
        "rootCause": "`||` where `&&` was intended at Controller.sol:357.",
    }]}
    triaged = [{"id": "CAND-001", "title": "Tautological guard", "severity": "high"}]
    mappings = assign_finding_ids(triaged)

    pre = prefill_finding_templates(
        triaged, mappings, {}, {}, {}, _root_causes(validated),
    )
    assert pre[0].rootCause == "`||` where `&&` was intended at Controller.sol:357."


def test_root_cause_rejoins_by_source_id_back_ref():
    """The rejoin must work from either back-ref, like the sibling maps."""
    from audit_core.phases.p8_reporting.automated_report_prep import (
        _root_causes,
        prefill_finding_templates,
    )

    validated = {"findings": [{
        "id": "CAND-009", "sourceId": "F-033", "rootCause": "Asymmetric valuation.",
    }]}
    triaged = [{"id": "F-033", "title": "Emergency cycle", "severity": "high"}]
    pre = prefill_finding_templates(
        triaged, assign_finding_ids(triaged), {}, {}, {}, _root_causes(validated),
    )
    assert pre[0].rootCause == "Asymmetric valuation."


def test_authored_root_cause_wins_over_rejoin():
    """A root cause already on the finding is never overwritten."""
    from audit_core.phases.p8_reporting.automated_report_prep import (
        _root_causes,
        prefill_finding_templates,
    )

    validated = {"findings": [
        {"id": "CAND-001", "sourceId": "F-001", "rootCause": "from p6"},
    ]}
    triaged = [{
        "id": "CAND-001", "title": "T", "severity": "high", "rootCause": "already set",
    }]
    pre = prefill_finding_templates(
        triaged, assign_finding_ids(triaged), {}, {}, {}, _root_causes(validated),
    )
    assert pre[0].rootCause == "already set"


def test_root_cause_rejoin_refuses_file_path_identities():
    """A file path is not an identity — it would map many findings onto one."""
    from audit_core.phases.p8_reporting.automated_report_prep import _root_causes

    out = _root_causes({"findings": [{
        "id": "contracts/Buoy3Pool.sol",
        "sourceId": "contracts/Buoy3Pool.sol",
        "rootCause": "x",
    }]})
    assert out == {}


def test_affected_code_falls_back_to_a_path_like_source_id():
    """A contract path in ``sourceId`` is a location even if not an identity.

    Findings promoted from a suspicious site carry the contract they were found
    in as ``sourceId``. ``_is_identity`` refuses it for rejoins (many findings
    share one path), but discarding it entirely emitted "No affected code
    reference" for a finding whose file was known all along. (#3274)
    """
    from audit_core.phases.p8_reporting.automated_report_prep import (
        prefill_finding_templates,
    )

    triaged = [{
        "id": "CAND-052", "sourceId": "contracts/vaults/BaseVaultAdaptor.sol",
        "title": "Harvest reporting", "severity": "informational",
    }]
    pre = prefill_finding_templates(triaged, assign_finding_ids(triaged))
    assert pre[0].affectedCode == "contracts/vaults/BaseVaultAdaptor.sol"


def test_affected_code_prefers_a_real_file_line_over_the_path_fallback():
    from audit_core.phases.p8_reporting.automated_report_prep import (
        prefill_finding_templates,
    )

    triaged = [{
        "id": "F-001", "sourceId": "contracts/Controller.sol",
        "title": "T", "severity": "high",
    }]
    pre = prefill_finding_templates(
        triaged, assign_finding_ids(triaged),
        {"F-001": "contracts/Controller.sol:357"},
    )
    assert pre[0].affectedCode == "contracts/Controller.sol:357"


def test_non_path_source_id_is_not_used_as_a_location():
    from audit_core.phases.p8_reporting.automated_report_prep import (
        prefill_finding_templates,
    )

    triaged = [{"id": "CAND-001", "sourceId": "F-001", "title": "T", "severity": "high"}]
    pre = prefill_finding_templates(triaged, assign_finding_ids(triaged))
    assert pre[0].affectedCode == ""


def test_poc_verified_rejoins_from_p6_when_the_p7_copy_dropped_the_flag():
    """``pocVerified`` came out false on every record of a run with 80 PoCs.

    p7's ``TriagedPoCInfo`` is ``{file, command, expectedOutput}`` — there is
    no ``verified`` key on it — and 8A read the flag straight off the triaged
    finding, so the answer was false by construction however many PoCs had
    actually been run. ``_poc_proves_permissionless`` and the per-finding
    reporter both key off it, so 119 findings were about to be reported as
    having no runnable PoC. (#3789)
    """
    from audit_core.phases.p8_reporting.automated_report_prep import (
        _poc_verified_flags,
        prefill_finding_templates,
    )

    validated = {"findings": [{
        "id": "CAND-007",
        "sourceId": "F-007",
        "poc": {
            "file": "audit-tests/mechanisms/PrimeDebt.t.sol",
            "command": "forge test --match-test test_AC01",
            "verified": True,
            "scaffold": False,
        },
    }]}
    triaged = [{
        "id": "CAND-007", "sourceId": "F-007", "title": "T", "severity": "high",
        "poc": {
            "file": "audit-tests/mechanisms/PrimeDebt.t.sol",
            "command": "forge test --match-test test_AC01",
            "expectedOutput": "the snapshot moves",
        },
    }]
    pre = prefill_finding_templates(
        triaged, assign_finding_ids(triaged), {}, {}, {}, {}, {},
        _poc_verified_flags(validated),
    )
    assert pre[0].pocVerified is True


def test_poc_verified_rejoin_still_refuses_a_scaffold():
    """A scaffold is not a proof, whichever side of the copy it comes from.

    The rejoin must not become a way around ``is_scaffold_poc``: an
    unimplemented stub reverts by construction, and a report that calls it a
    verified exploit is worse than one that admits no PoC exists.
    """
    from audit_core.phases.p8_reporting.automated_report_prep import (
        _poc_verified_flags,
        prefill_finding_templates,
    )

    validated = {"findings": [{
        "id": "CAND-008", "sourceId": "F-008",
        "poc": {
            "file": "poc-scaffolds/Exploit_CAND_008.t.sol.scaffold",
            "verified": True,
            "scaffold": True,
        },
    }]}
    assert _poc_verified_flags(validated) == {}

    triaged = [{"id": "CAND-008", "sourceId": "F-008", "title": "T", "severity": "high"}]
    pre = prefill_finding_templates(
        triaged, assign_finding_ids(triaged), {}, {}, {}, {}, {},
        _poc_verified_flags(validated),
    )
    assert pre[0].pocVerified is False
