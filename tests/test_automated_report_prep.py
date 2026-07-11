"""Tests for Phase 8A — Automated Report Prep."""

from __future__ import annotations

import json
from datetime import date
from pathlib import Path
from unittest.mock import patch as mock_patch

from audit_core.models import (
    FindingIdMapping,
    PreFilledFinding,
    ReportPrep,
)
from audit_core.phases.p8_reporting.automated_report_prep import (
    _collect_sources,
    _title_similarity,
    assign_finding_ids,
    generate_report_drafts_llm,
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

    def test_attack_scenario_fallback(self):
        # `conditions` (str) is the secondary carrier when assumptions is empty.
        findings = [{"findingId": "F-1", "title": "Bug", "conditions": "need stale oracle"}]
        mappings = [FindingIdMapping(findingId="F-1", assignedId="M-01", severity="Medium")]
        result = prefill_finding_templates(findings, mappings)
        assert result[0].attackScenario == "need stale oracle"

    def test_attack_scenario_from_assumptions(self):
        # #1272: 7C.1 carries the scenario/precondition content in `assumptions`
        # (a list) — the primary carrier, ahead of `conditions`.
        findings = [{"findingId": "F-1", "title": "Bug",
                     "assumptions": ["oracle stale > 1h", "no circuit breaker"],
                     "conditions": ""}]
        mappings = [FindingIdMapping(findingId="F-1", assignedId="M-01", severity="Medium")]
        result = prefill_finding_templates(findings, mappings)
        assert "oracle stale" in result[0].attackScenario
        assert "circuit breaker" in result[0].attackScenario

    def test_poc_dict_extracts_file(self):
        # TriagedFinding.poc is a TriagedPoCInfo dict {file,command,expectedOutput};
        # PreFilledFinding.poc/affectedCode are str → take poc.file.
        findings = [{"findingId": "F-1", "title": "Bug",
                      "poc": {"file": "test/Exploit.t.sol", "command": "forge test"}}]
        mappings = [FindingIdMapping(findingId="F-1", assignedId="H-01", severity="High")]
        result = prefill_finding_templates(findings, mappings)
        assert result[0].poc == "test/Exploit.t.sol"
        assert result[0].affectedCode == "test/Exploit.t.sol"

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
        assert len(result.findingIds) == 6
        assert len(result.preFilled) == 6
        assert len(result.submissionPreSort) == 6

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

    def test_discarded_becomes_informational(self, tmp_path: Path):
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
        assert len(result.findingIds) == 1
        assert result.findingIds[0].severity == "Informational"
        # `reason` must surface as the informational note's rootCause…
        assert result.preFilled[0].rootCause == "Dead code — no security impact"
        # …and the caller's input dict must NOT be mutated (no injected severity).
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
        assert len(loaded["findingIds"]) == 6

    def test_no_output_dir(self, tmp_path: Path):
        result = run_automated_report_prep(
            tmp_path, SAMPLE_TRIAGED_FINDINGS, SAMPLE_SCOPE,
            SAMPLE_FINGERPRINT, SAMPLE_THREAT_MODEL,
            SAMPLE_TEST_RESULTS, SAMPLE_VALIDATED_FINDINGS,
        )
        assert len(result.findingIds) == 6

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


LLM = "audit_core.llm"
MOD = "audit_core.phases.p8_reporting.automated_report_prep"


# ── _collect_sources ─────────────────────────────────────────────────────


class TestCollectSourcesReport:
    def test_collects_sol_files(self, tmp_path: Path):
        src = tmp_path / "src"
        src.mkdir()
        (src / "A.sol").write_text("contract A {}")
        (src / "B.sol").write_text("contract B {}")
        result = _collect_sources(tmp_path)
        assert "contract A" in result
        assert "contract B" in result

    def test_skips_node_modules(self, tmp_path: Path):
        src = tmp_path / "src"
        src.mkdir()
        (src / "A.sol").write_text("contract A {}")
        nm = tmp_path / "node_modules"
        nm.mkdir()
        (nm / "Dep.sol").write_text("contract Dep {}")
        result = _collect_sources(tmp_path)
        assert "contract A" in result
        assert "Dep" not in result

    def test_empty_repo(self, tmp_path: Path):
        assert _collect_sources(tmp_path) == ""


# ── generate_report_drafts_llm ───────────────────────────────────────────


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

    def test_not_available(self, tmp_path: Path):
        pf = self._make_pf()
        with mock_patch(f"{LLM}.available", return_value=False):
            count = generate_report_drafts_llm(tmp_path, [pf], {})
        assert count == 0

    def test_no_findings(self, tmp_path: Path):
        with mock_patch(f"{LLM}.available", return_value=True):
            count = generate_report_drafts_llm(tmp_path, [], {})
        assert count == 0

    def test_no_sources(self, tmp_path: Path):
        pf = self._make_pf()
        with mock_patch(f"{LLM}.available", return_value=True):
            count = generate_report_drafts_llm(tmp_path, [pf], {})
        assert count == 0

    def test_enriches_findings(self, tmp_path: Path):
        src = tmp_path / "src"
        src.mkdir()
        (src / "Vault.sol").write_text("contract Vault { function withdraw() external {} }")
        pf = self._make_pf(impact="", attackScenario="", recommendation="")
        llm_response = {
            "findings": [{
                "index": 0,
                "description": "The withdraw function lacks access control.",
                "impact": "Attacker can drain all vault funds.",
                "attackScenario": "1. Call withdraw() 2. Profit",
                "recommendation": "Add onlyOwner modifier.",
            }],
        }
        with mock_patch(f"{LLM}.available", return_value=True), \
             mock_patch(f"{LLM}.complete_json", return_value=llm_response):
            count = generate_report_drafts_llm(tmp_path, [pf], {}, output_dir=tmp_path)
        assert count == 1
        assert pf.description == "The withdraw function lacks access control."
        assert pf.impact == "Attacker can drain all vault funds."
        assert pf.attackScenario == "1. Call withdraw() 2. Profit"
        assert pf.recommendation == "Add onlyOwner modifier."

    def test_does_not_overwrite_long_existing(self, tmp_path: Path):
        src = tmp_path / "src"
        src.mkdir()
        (src / "A.sol").write_text("contract A {}")
        existing_impact = "This is a very detailed existing impact description already written by the auditor."
        pf = self._make_pf(impact=existing_impact, attackScenario="", recommendation="")
        llm_response = {
            "findings": [{
                "index": 0,
                "description": "desc",
                "impact": "LLM-generated impact",
                "attackScenario": "LLM scenario",
                "recommendation": "LLM fix",
            }],
        }
        with mock_patch(f"{LLM}.available", return_value=True), \
             mock_patch(f"{LLM}.complete_json", return_value=llm_response):
            generate_report_drafts_llm(tmp_path, [pf], {})
        # Long existing impact should NOT be overwritten
        assert pf.impact == existing_impact
        # Short/empty fields should be enriched
        assert pf.attackScenario == "LLM scenario"
        assert pf.recommendation == "LLM fix"

    def test_graceful_failure(self, tmp_path: Path):
        src = tmp_path / "src"
        src.mkdir()
        (src / "A.sol").write_text("contract A {}")
        pf = self._make_pf()
        with mock_patch(f"{LLM}.available", return_value=True), \
             mock_patch(f"{LLM}.complete_json", side_effect=RuntimeError("fail")):
            count = generate_report_drafts_llm(tmp_path, [pf], {})
        assert count == 0

    def test_invalid_index_skipped(self, tmp_path: Path):
        src = tmp_path / "src"
        src.mkdir()
        (src / "A.sol").write_text("contract A {}")
        pf = self._make_pf(impact="", recommendation="")
        llm_response = {
            "findings": [
                {"index": 99, "description": "bad", "impact": "bad", "attackScenario": "bad", "recommendation": "bad"},
                {"index": 0, "description": "good desc", "impact": "good impact", "attackScenario": "s", "recommendation": "r"},
            ],
        }
        with mock_patch(f"{LLM}.available", return_value=True), \
             mock_patch(f"{LLM}.complete_json", return_value=llm_response):
            count = generate_report_drafts_llm(tmp_path, [pf], {})
        assert count == 1
        assert pf.description == "good desc"

    def test_saves_raw_artifact(self, tmp_path: Path):
        src = tmp_path / "src"
        src.mkdir()
        (src / "A.sol").write_text("contract A {}")
        pf = self._make_pf(impact="", recommendation="")
        llm_response = {
            "findings": [{
                "index": 0, "description": "d", "impact": "i",
                "attackScenario": "a", "recommendation": "r",
            }],
        }
        with mock_patch(f"{LLM}.available", return_value=True), \
             mock_patch(f"{LLM}.complete_json", return_value=llm_response):
            generate_report_drafts_llm(tmp_path, [pf], {}, output_dir=tmp_path)
        raws = list(tmp_path.glob("raw/llm-report-drafts*"))
        assert len(raws) >= 1

    def test_empty_llm_response(self, tmp_path: Path):
        src = tmp_path / "src"
        src.mkdir()
        (src / "A.sol").write_text("contract A {}")
        pf = self._make_pf()
        with mock_patch(f"{LLM}.available", return_value=True), \
             mock_patch(f"{LLM}.complete_json", return_value={"findings": []}):
            count = generate_report_drafts_llm(tmp_path, [pf], {})
        assert count == 0

    def test_fingerprint_passed_to_prompt(self, tmp_path: Path):
        src = tmp_path / "src"
        src.mkdir()
        (src / "A.sol").write_text("contract A {}")
        pf = self._make_pf(impact="")
        calls = []

        def fake_json(system, user, **kw):
            calls.append(user)
            return {"findings": [{"index": 0, "description": "d", "impact": "i",
                                   "attackScenario": "a", "recommendation": "r"}]}

        with mock_patch(f"{LLM}.available", return_value=True), \
             mock_patch(f"{LLM}.complete_json", side_effect=fake_json):
            # Real Fingerprint keys: protocol/category/ercsDetected/…
            generate_report_drafts_llm(
                tmp_path, [pf], {"protocol": "DeFi", "ercsDetected": ["ERC-20"]},
            )
        assert len(calls) == 1
        assert "DeFi" in calls[0]


# ── orchestrator LLM integration ─────────────────────────────────────────


class TestRunReportPrepLLM:
    def test_llm_flag_calls_generator(self, tmp_path: Path):
        with mock_patch(f"{MOD}.generate_report_drafts_llm", return_value=2) as gen:
            run_automated_report_prep(
                tmp_path, SAMPLE_TRIAGED_FINDINGS, SAMPLE_SCOPE,
                SAMPLE_FINGERPRINT, SAMPLE_THREAT_MODEL,
                SAMPLE_TEST_RESULTS, SAMPLE_VALIDATED_FINDINGS,
                output_dir=tmp_path, llm=True,
            )
        gen.assert_called_once()

    def test_llm_false_skips_generator(self, tmp_path: Path):
        with mock_patch(f"{MOD}.generate_report_drafts_llm") as gen:
            run_automated_report_prep(
                tmp_path, SAMPLE_TRIAGED_FINDINGS, SAMPLE_SCOPE,
                SAMPLE_FINGERPRINT, SAMPLE_THREAT_MODEL,
                SAMPLE_TEST_RESULTS, SAMPLE_VALIDATED_FINDINGS,
                output_dir=tmp_path, llm=False,
            )
        gen.assert_not_called()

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
