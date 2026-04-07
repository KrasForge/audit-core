"""Tests for Phase 3.2.1 — Triage Workflow."""

from __future__ import annotations

import json
from dataclasses import asdict
from pathlib import Path

import pytest

from audit_core.models import (
    ConfirmedLead,
    DismissedItem,
    ExtraReviewTarget,
    SuspiciousItem,
    Triage,
)
from audit_core.phases.p3_automated_triage.triage_workflow import (
    _flatten_findings,
    _is_test_file,
    _is_zero_coverage,
    _match_fp_rule,
    _matches_risk_cluster,
    _is_critical_function,
    _is_informational,
    _severity_rank,
    deduplicate_findings,
    run_triage_workflow,
    sort_findings,
)


# ── helpers ────────────────────────────────────────────────────────────────

def _finding(
    detector="det",
    severity="High",
    file="src/Vault.sol",
    line=10,
    description="desc",
    confidence="High",
    tool="slither",
):
    return {
        "detector": detector,
        "severity": severity,
        "file": file,
        "line": line,
        "description": description,
        "confidence": confidence,
        "tool": tool,
    }


def _static_analysis(*runs):
    return {"runs": list(runs)}


def _run(tool, findings):
    return {"tool": tool, "findings": findings}


# ── model tests ────────────────────────────────────────────────────────────


class TestTriageModels:
    def test_confirmed_lead_defaults(self):
        c = ConfirmedLead()
        assert c.detector == ""
        assert c.file == ""
        assert c.line == 0
        assert c.matchesRiskCluster == ""
        assert c.reason == ""

    def test_confirmed_lead_values(self):
        c = ConfirmedLead(
            detector="reentrancy-eth",
            file="src/Vault.sol",
            line=42,
            matchesRiskCluster="reentrancy",
            reason="matches risk cluster 'reentrancy'",
        )
        assert c.detector == "reentrancy-eth"
        assert c.matchesRiskCluster == "reentrancy"

    def test_suspicious_defaults(self):
        s = SuspiciousItem()
        assert s.detector == ""
        assert s.reason == ""

    def test_suspicious_values(self):
        s = SuspiciousItem(
            detector="unprotected-upgrade",
            file="src/Proxy.sol",
            line=5,
            reason="high/medium finding",
        )
        assert s.line == 5

    def test_dismissed_defaults(self):
        d = DismissedItem()
        assert d.dismissalReason == ""

    def test_dismissed_values(self):
        d = DismissedItem(
            detector="solc-version",
            file="src/A.sol",
            line=1,
            dismissalReason="Compiler version pragma — informational",
        )
        assert "pragma" in d.dismissalReason.lower()

    def test_extra_review_target_defaults(self):
        e = ExtraReviewTarget()
        assert e.file == ""
        assert e.function == ""
        assert e.reason == ""

    def test_triage_defaults(self):
        t = Triage()
        assert t.confirmedLeads == []
        assert t.suspicious == []
        assert t.dismissed == []
        assert t.extraReviewTargets == []
        assert t.notes == ""

    def test_triage_to_dict(self):
        t = Triage(
            confirmedLeads=[ConfirmedLead(detector="a")],
            suspicious=[SuspiciousItem(detector="b")],
            dismissed=[DismissedItem(detector="c")],
            extraReviewTargets=[ExtraReviewTarget(file="d.sol")],
            notes="test note",
        )
        d = t.to_dict()
        assert len(d["confirmedLeads"]) == 1
        assert d["confirmedLeads"][0]["detector"] == "a"
        assert d["suspicious"][0]["detector"] == "b"
        assert d["dismissed"][0]["detector"] == "c"
        assert d["extraReviewTargets"][0]["file"] == "d.sol"
        assert d["notes"] == "test note"

    def test_triage_to_dict_roundtrip(self):
        t = Triage(
            confirmedLeads=[ConfirmedLead(detector="x", matchesRiskCluster="rc")],
        )
        raw = json.dumps(t.to_dict())
        loaded = json.loads(raw)
        assert loaded["confirmedLeads"][0]["matchesRiskCluster"] == "rc"


# ── severity rank ──────────────────────────────────────────────────────────


class TestSeverityRank:
    @pytest.mark.parametrize(
        "sev, expected",
        [
            ("High", 0),
            ("high", 0),
            ("error", 0),
            ("Medium", 1),
            ("medium", 1),
            ("Low", 2),
            ("low", 2),
            ("warning", 2),
            ("Informational", 3),
            ("info", 3),
            ("Info", 3),
            ("optimization", 4),
            ("Optimization", 4),
            ("unknown", 5),
            ("", 5),
        ],
    )
    def test_severity_rank(self, sev, expected):
        assert _severity_rank(sev) == expected


# ── flatten findings ───────────────────────────────────────────────────────


class TestFlattenFindings:
    def test_empty(self):
        assert _flatten_findings({}) == []
        assert _flatten_findings({"runs": []}) == []

    def test_single_run(self):
        sa = _static_analysis(
            _run("slither", [{"detector": "a", "severity": "High"}])
        )
        flat = _flatten_findings(sa)
        assert len(flat) == 1
        assert flat[0]["tool"] == "slither"
        assert flat[0]["detector"] == "a"

    def test_multiple_runs(self):
        sa = _static_analysis(
            _run("slither", [{"detector": "a"}, {"detector": "b"}]),
            _run("aderyn", [{"detector": "c"}]),
        )
        flat = _flatten_findings(sa)
        assert len(flat) == 3
        tools = [f["tool"] for f in flat]
        assert tools == ["slither", "slither", "aderyn"]

    def test_preserves_fields(self):
        sa = _static_analysis(
            _run("slither", [{"detector": "d", "severity": "High", "file": "x.sol", "line": 5}])
        )
        f = _flatten_findings(sa)[0]
        assert f["file"] == "x.sol"
        assert f["line"] == 5

    def test_tool_tag_overwrites_finding_tool(self):
        sa = _static_analysis(
            _run("slither", [{"detector": "a", "tool": "wrong"}])
        )
        f = _flatten_findings(sa)[0]
        assert f["tool"] == "slither"


# ── sort findings ──────────────────────────────────────────────────────────


class TestSortFindings:
    def test_empty(self):
        assert sort_findings([]) == []

    def test_sorts_by_severity(self):
        findings = [
            _finding(severity="Low"),
            _finding(severity="High"),
            _finding(severity="Medium"),
            _finding(severity="Informational"),
        ]
        result = sort_findings(findings)
        sevs = [f["severity"] for f in result]
        assert sevs == ["High", "Medium", "Low", "Informational"]

    def test_stable_order_within_severity(self):
        findings = [
            _finding(detector="a", severity="High"),
            _finding(detector="b", severity="High"),
        ]
        result = sort_findings(findings)
        assert result[0]["detector"] == "a"
        assert result[1]["detector"] == "b"


# ── deduplication ──────────────────────────────────────────────────────────


class TestDeduplicateFindings:
    def test_empty(self):
        assert deduplicate_findings([]) == []

    def test_no_dupes(self):
        findings = [
            _finding(detector="a", file="x.sol", line=1),
            _finding(detector="b", file="x.sol", line=1),
        ]
        assert len(deduplicate_findings(findings)) == 2

    def test_exact_dupe(self):
        findings = [
            _finding(detector="a", file="x.sol", line=1, severity="High"),
            _finding(detector="a", file="x.sol", line=1, severity="Low"),
        ]
        result = deduplicate_findings(findings)
        assert len(result) == 1
        assert result[0]["severity"] == "High"

    def test_keeps_higher_severity(self):
        findings = [
            _finding(detector="a", file="x.sol", line=1, severity="Low"),
            _finding(detector="a", file="x.sol", line=1, severity="High"),
        ]
        result = deduplicate_findings(findings)
        assert len(result) == 1
        assert result[0]["severity"] == "High"

    def test_different_lines_not_deduped(self):
        findings = [
            _finding(detector="a", file="x.sol", line=1),
            _finding(detector="a", file="x.sol", line=2),
        ]
        assert len(deduplicate_findings(findings)) == 2

    def test_different_files_not_deduped(self):
        findings = [
            _finding(detector="a", file="x.sol", line=1),
            _finding(detector="a", file="y.sol", line=1),
        ]
        assert len(deduplicate_findings(findings)) == 2


# ── false positive patterns ────────────────────────────────────────────────


class TestFalsePositiveMatching:
    def test_reentrancy_on_view(self):
        reason = _match_fp_rule(
            {"detector": "reentrancy-eth", "description": "view function", "file": "x.sol"}
        )
        assert reason is not None
        assert "view" in reason.lower()

    def test_reentrancy_with_guard(self):
        reason = _match_fp_rule(
            {"detector": "reentrancy-eth", "description": "has nonReentrant", "file": "x.sol"}
        )
        assert reason is not None
        assert "nonReentrant" in reason

    def test_solc_version(self):
        reason = _match_fp_rule(
            {"detector": "solc-version", "description": "Use a fixed version", "file": "x.sol"}
        )
        assert reason is not None
        assert "pragma" in reason.lower() or "version" in reason.lower()

    def test_naming_convention(self):
        reason = _match_fp_rule(
            {"detector": "naming-convention", "description": "not in mixedCase", "file": "x.sol"}
        )
        assert reason is not None

    def test_no_match(self):
        reason = _match_fp_rule(
            {"detector": "arbitrary-send-eth", "description": "sends eth", "file": "x.sol"}
        )
        assert reason is None

    def test_constable_states(self):
        reason = _match_fp_rule(
            {"detector": "constable-states", "description": "can be const", "file": "x.sol"}
        )
        assert reason is not None

    def test_dead_code(self):
        reason = _match_fp_rule(
            {"detector": "dead-code", "description": "unused internal", "file": "x.sol"}
        )
        assert reason is not None

    def test_assembly(self):
        reason = _match_fp_rule(
            {"detector": "assembly", "description": "inline assembly", "file": "x.sol"}
        )
        assert reason is not None


# ── test file detection ────────────────────────────────────────────────────


class TestIsTestFile:
    @pytest.mark.parametrize(
        "path",
        [
            "test/Vault.t.sol",
            "tests/TestVault.sol",
            "test_vault.sol",
            "src/mocks/MockVault.sol",
            "script/Deploy.s.sol",
        ],
    )
    def test_test_files(self, path):
        assert _is_test_file(path) is True

    @pytest.mark.parametrize(
        "path",
        [
            "src/Vault.sol",
            "src/core/Lending.sol",
            "lib/openzeppelin/ERC20.sol",
        ],
    )
    def test_non_test_files(self, path):
        assert _is_test_file(path) is False


# ── informational checks ──────────────────────────────────────────────────


class TestIsInformational:
    @pytest.mark.parametrize("sev", ["informational", "Informational", "info", "Info", "optimization", "Optimization"])
    def test_informational(self, sev):
        assert _is_informational({"severity": sev}) is True

    @pytest.mark.parametrize("sev", ["High", "Medium", "Low", "warning", "error", ""])
    def test_not_informational(self, sev):
        assert _is_informational({"severity": sev}) is False


# ── risk cluster matching ─────────────────────────────────────────────────


class TestRiskClusterMatching:
    def test_no_clusters(self):
        assert _matches_risk_cluster({"detector": "x", "description": "y"}, []) == ""

    def test_name_match(self):
        clusters = [{"name": "reentrancy", "keywords": []}]
        result = _matches_risk_cluster(
            {"detector": "reentrancy-eth", "description": "x"}, clusters
        )
        assert result == "reentrancy"

    def test_keyword_match(self):
        clusters = [{"name": "Access Control", "keywords": ["unauthorized", "privilege"]}]
        result = _matches_risk_cluster(
            {"detector": "missing-auth", "description": "unauthorized access"}, clusters
        )
        assert result == "Access Control"

    def test_no_match(self):
        clusters = [{"name": "reentrancy", "keywords": ["reentrant"]}]
        result = _matches_risk_cluster(
            {"detector": "integer-overflow", "description": "overflow"}, clusters
        )
        assert result == ""


# ── zero coverage ──────────────────────────────────────────────────────────


class TestZeroCoverage:
    def test_no_list(self):
        assert _is_zero_coverage({"file": "x.sol"}, []) is False

    def test_match(self):
        assert _is_zero_coverage({"file": "src/Vault.sol"}, ["src/Vault.sol"]) is True

    def test_partial_match(self):
        assert _is_zero_coverage({"file": "src/Vault.sol"}, ["Vault.sol"]) is True

    def test_no_match(self):
        assert _is_zero_coverage({"file": "src/Vault.sol"}, ["src/Other.sol"]) is False


# ── critical function ─────────────────────────────────────────────────────


class TestCriticalFunction:
    def test_no_queue(self):
        assert _is_critical_function({"file": "x.sol"}, []) is False

    def test_match(self):
        queue = [{"file": "src/Vault.sol", "function": "withdraw"}]
        assert _is_critical_function({"file": "src/Vault.sol"}, queue) is True

    def test_contract_key(self):
        queue = [{"contract": "Vault.sol"}]
        assert _is_critical_function({"file": "src/Vault.sol"}, queue) is True

    def test_no_match(self):
        queue = [{"file": "src/Other.sol"}]
        assert _is_critical_function({"file": "src/Vault.sol"}, queue) is False


# ── orchestrator ───────────────────────────────────────────────────────────


class TestRunTriageWorkflow:
    def test_empty_inputs(self, tmp_path):
        result = run_triage_workflow({}, {}, {}, {}, output_dir=tmp_path)
        assert isinstance(result, Triage)
        assert result.confirmedLeads == []
        assert result.suspicious == []
        assert result.dismissed == []
        assert result.extraReviewTargets == []

    def test_test_file_dismissed(self, tmp_path):
        sa = _static_analysis(
            _run("slither", [
                {"detector": "reentrancy", "severity": "High", "file": "test/Vault.t.sol", "line": 5, "description": "x"},
            ])
        )
        result = run_triage_workflow(sa, {}, {}, {}, output_dir=tmp_path)
        assert len(result.dismissed) == 1
        assert result.dismissed[0].dismissalReason == "Finding in test/mock file"

    def test_fp_informational_dismissed(self, tmp_path):
        sa = _static_analysis(
            _run("slither", [
                {"detector": "solc-version", "severity": "Informational", "file": "src/A.sol", "line": 1, "description": "version"},
            ])
        )
        result = run_triage_workflow(sa, {}, {}, {}, output_dir=tmp_path)
        assert len(result.dismissed) == 1
        assert "pragma" in result.dismissed[0].dismissalReason.lower() or "version" in result.dismissed[0].dismissalReason.lower()

    def test_risk_cluster_confirmed(self, tmp_path):
        sa = _static_analysis(
            _run("slither", [
                {"detector": "reentrancy-eth", "severity": "High", "file": "src/Vault.sol", "line": 42, "description": "reentrancy"},
            ])
        )
        tm = {"riskClusters": [{"name": "reentrancy", "keywords": ["reentrant"]}]}
        result = run_triage_workflow(sa, tm, {}, {}, output_dir=tmp_path)
        assert len(result.confirmedLeads) == 1
        assert result.confirmedLeads[0].matchesRiskCluster == "reentrancy"

    def test_critical_function_confirmed(self, tmp_path):
        sa = _static_analysis(
            _run("slither", [
                {"detector": "arbitrary-send", "severity": "High", "file": "src/Vault.sol", "line": 10, "description": "sends eth"},
            ])
        )
        tm = {"reviewQueue": [{"file": "src/Vault.sol", "function": "withdraw"}]}
        result = run_triage_workflow(sa, tm, {}, {}, output_dir=tmp_path)
        assert len(result.confirmedLeads) == 1
        assert "critical function" in result.confirmedLeads[0].reason

    def test_high_severity_suspicious(self, tmp_path):
        sa = _static_analysis(
            _run("slither", [
                {"detector": "arbitrary-send", "severity": "High", "file": "src/Vault.sol", "line": 10, "description": "sends eth"},
            ])
        )
        result = run_triage_workflow(sa, {}, {}, {}, output_dir=tmp_path)
        assert len(result.suspicious) == 1
        assert "high/medium" in result.suspicious[0].reason

    def test_medium_severity_suspicious(self, tmp_path):
        sa = _static_analysis(
            _run("aderyn", [
                {"detector": "unchecked-call", "severity": "Medium", "file": "src/X.sol", "line": 3, "description": "unchecked"},
            ])
        )
        result = run_triage_workflow(sa, {}, {}, {}, output_dir=tmp_path)
        assert len(result.suspicious) == 1

    def test_low_severity_no_fp_suspicious(self, tmp_path):
        sa = _static_analysis(
            _run("slither", [
                {"detector": "arbitrary-send", "severity": "Low", "file": "src/A.sol", "line": 1, "description": "x"},
            ])
        )
        result = run_triage_workflow(sa, {}, {}, {}, output_dir=tmp_path)
        assert len(result.suspicious) == 1
        assert "low severity" in result.suspicious[0].reason

    def test_informational_dismissed(self, tmp_path):
        sa = _static_analysis(
            _run("slither", [
                {"detector": "something-unknown", "severity": "Informational", "file": "src/A.sol", "line": 1, "description": "x"},
            ])
        )
        result = run_triage_workflow(sa, {}, {}, {}, output_dir=tmp_path)
        assert len(result.dismissed) == 1
        assert "low priority" in result.dismissed[0].dismissalReason.lower()

    def test_dedup_removes_duplicates(self, tmp_path):
        sa = _static_analysis(
            _run("slither", [
                {"detector": "reentrancy-eth", "severity": "High", "file": "src/V.sol", "line": 10, "description": "x"},
            ]),
            _run("aderyn", [
                {"detector": "reentrancy-eth", "severity": "Medium", "file": "src/V.sol", "line": 10, "description": "y"},
            ]),
        )
        result = run_triage_workflow(sa, {}, {}, {}, output_dir=tmp_path)
        # Should have only 1 item total (deduped), not 2
        total = len(result.confirmedLeads) + len(result.suspicious) + len(result.dismissed)
        assert total == 1

    def test_extra_review_targets(self, tmp_path):
        sa = _static_analysis(
            _run("slither", [
                {"detector": "x", "severity": "High", "file": "src/New.sol", "line": 1, "description": "x"},
            ])
        )
        tm = {"reviewQueue": [{"file": "src/Vault.sol"}]}
        result = run_triage_workflow(sa, tm, {}, {}, output_dir=tmp_path)
        assert len(result.extraReviewTargets) >= 1
        files = [e.file for e in result.extraReviewTargets]
        assert "src/New.sol" in files

    def test_zero_coverage_note(self, tmp_path):
        sa = _static_analysis(
            _run("slither", [
                {"detector": "x", "severity": "High", "file": "src/A.sol", "line": 1, "description": "x"},
            ])
        )
        as_data = {"testCoverage": {"zeroCoverage": ["src/A.sol"]}}
        result = run_triage_workflow(sa, {}, {}, as_data, output_dir=tmp_path)
        assert len(result.suspicious) == 1
        assert "zero-coverage" in result.suspicious[0].reason

    def test_writes_summary_file(self, tmp_path):
        sa = _static_analysis(
            _run("slither", [
                {"detector": "x", "severity": "High", "file": "src/A.sol", "line": 1, "description": "x"},
            ])
        )
        run_triage_workflow(sa, {}, {}, {}, output_dir=tmp_path)
        raw_dir = tmp_path / "raw"
        assert raw_dir.exists()
        summary_files = list(raw_dir.glob("phase-3.2.1-summary*"))
        assert len(summary_files) >= 1

    def test_to_dict_json_serializable(self, tmp_path):
        sa = _static_analysis(
            _run("slither", [
                {"detector": "a", "severity": "High", "file": "src/A.sol", "line": 1, "description": "x"},
                {"detector": "solc-version", "severity": "Informational", "file": "src/B.sol", "line": 1, "description": "version"},
            ])
        )
        result = run_triage_workflow(sa, {}, {}, {}, output_dir=tmp_path)
        raw = json.dumps(result.to_dict())
        loaded = json.loads(raw)
        assert "confirmedLeads" in loaded
        assert "suspicious" in loaded
        assert "dismissed" in loaded
        assert "extraReviewTargets" in loaded

    def test_mixed_scenario(self, tmp_path):
        sa = _static_analysis(
            _run("slither", [
                {"detector": "reentrancy-eth", "severity": "High", "file": "src/Vault.sol", "line": 42, "description": "reentrant"},
                {"detector": "solc-version", "severity": "Informational", "file": "src/Vault.sol", "line": 1, "description": "version"},
                {"detector": "arbitrary-send", "severity": "High", "file": "src/Other.sol", "line": 5, "description": "sends eth"},
                {"detector": "naming-convention", "severity": "Informational", "file": "src/X.sol", "line": 3, "description": "not mixedCase"},
                {"detector": "something", "severity": "Low", "file": "test/T.t.sol", "line": 1, "description": "test finding"},
            ]),
        )
        tm = {
            "riskClusters": [{"name": "reentrancy", "keywords": []}],
            "reviewQueue": [{"file": "src/Vault.sol"}],
        }
        result = run_triage_workflow(sa, tm, {}, {}, output_dir=tmp_path)
        # reentrancy-eth → confirmed (risk cluster match)
        assert len(result.confirmedLeads) >= 1
        confirmed_dets = [c.detector for c in result.confirmedLeads]
        assert "reentrancy-eth" in confirmed_dets
        # solc-version informational → dismissed
        dismissed_dets = [d.detector for d in result.dismissed]
        assert "solc-version" in dismissed_dets
        # test file → dismissed
        assert any("test/mock file" in d.dismissalReason for d in result.dismissed)
        # naming-convention informational → dismissed
        assert "naming-convention" in dismissed_dets
        # arbitrary-send high → suspicious (no cluster match, not on review queue)
        suspicious_dets = [s.detector for s in result.suspicious]
        assert "arbitrary-send" in suspicious_dets

    def test_fp_match_low_severity_dismissed(self, tmp_path):
        """A finding matching FP rule with non-informational severity is still
        dismissed via the fp_reason branch."""
        sa = _static_analysis(
            _run("slither", [
                {"detector": "naming-convention", "severity": "Low", "file": "src/A.sol",
                 "line": 1, "description": "not mixedCase"},
            ])
        )
        result = run_triage_workflow(sa, {}, {}, {}, output_dir=tmp_path)
        assert len(result.dismissed) == 1

    def test_zero_coverage_from_fingerprint(self, tmp_path):
        sa = _static_analysis(
            _run("slither", [
                {"detector": "x", "severity": "High", "file": "src/A.sol", "line": 1, "description": "x"},
            ])
        )
        fp = {"testCoverage": {"zeroCoverage": ["src/A.sol"]}}
        result = run_triage_workflow(sa, {}, fp, {}, output_dir=tmp_path)
        assert len(result.suspicious) == 1
        assert "zero-coverage" in result.suspicious[0].reason


# ── CLI parser ─────────────────────────────────────────────────────────────


class TestTriageWorkflowCLI:
    def test_parser_has_triage_workflow(self):
        from audit_core.cli import main
        import argparse

        # Verify the subcommand exists by checking help doesn't crash
        import sys
        from io import StringIO

        with pytest.raises(SystemExit):
            sys.argv = ["audit-core", "triage-workflow", "--help"]
            main()

    def test_parser_alias(self):
        import sys
        from io import StringIO

        with pytest.raises(SystemExit):
            sys.argv = ["audit-core", "tw", "--help"]
            from audit_core.cli import main
            main()
