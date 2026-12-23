"""Tests for Phase 3.2.1 — Triage Workflow."""

from __future__ import annotations

import json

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
    _is_critical_function,
    _is_informational,
    _is_test_file,
    _is_zero_coverage,
    _match_fp_rule,
    _matches_risk_cluster,
    _severity_rank,
    _static_analysis_degraded,
    collapse_cross_source_duplicates,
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

    def test_cross_tool_same_category_deduped(self):
        # #1053: reentrancy-eth (slither) + reentrancy (aderyn) at the same line
        # are one root cause → collapse to the highest-severity finding.
        findings = [
            _finding(detector="reentrancy-eth", file="V.sol", line=10,
                     severity="Medium"),
            _finding(detector="reentrancy", file="V.sol", line=10,
                     severity="High"),
        ]
        result = deduplicate_findings(findings)
        assert len(result) == 1
        assert result[0]["severity"] == "High"

    def test_unknown_category_keeps_detector(self):
        # #1053: two unrelated no-category findings at one line stay distinct.
        findings = [
            _finding(detector="naming-convention", file="V.sol", line=10),
            _finding(detector="dead-code", file="V.sol", line=10),
        ]
        assert len(deduplicate_findings(findings)) == 2


# ── cross-source collapse (#1935) ───────────────────────────────────────────


class TestCollapseCrossSource:
    def test_semgrep_and_python_floor_collapse(self):
        # A semgrep rule-id maps to the same canonical shape as the Python pass;
        # within the line window they are one bug → collapse, keep the floor.
        findings = [
            _finding(detector="call-in-loop", file="A.sol", line=10,
                     severity="High", tool="dos-scan"),
            _finding(detector="dos-external-call-in-loop", file="A.sol", line=11,
                     severity="High", tool="semgrep-custom/dos-griefing"),
        ]
        result = collapse_cross_source_duplicates(findings)
        assert len(result) == 1
        assert result[0]["tool"] == "dos-scan"  # floor is authoritative

    def test_distinct_sites_same_pass_not_collapsed(self):
        # Two hits from the SAME pass are distinct loops — never merged.
        findings = [
            _finding(detector="call-in-loop", file="A.sol", line=10, tool="dos-scan"),
            _finding(detector="call-in-loop", file="A.sol", line=50, tool="dos-scan"),
        ]
        assert len(collapse_cross_source_duplicates(findings)) == 2

    def test_outside_window_not_collapsed(self):
        findings = [
            _finding(detector="call-in-loop", file="A.sol", line=10, tool="dos-scan"),
            _finding(detector="dos-external-call-in-loop", file="A.sol", line=20,
                     tool="semgrep-custom/dos-griefing"),
        ]
        assert len(collapse_cross_source_duplicates(findings)) == 2

    def test_different_shape_not_collapsed(self):
        findings = [
            _finding(detector="missing-slippage", file="A.sol", line=10,
                     tool="mev-scan"),
            _finding(detector="unprotected-deadline", file="A.sol", line=11,
                     tool="mev-scan"),
        ]
        assert len(collapse_cross_source_duplicates(findings)) == 2

    def test_slither_complement_wins_for_dataflow_shape(self):
        # read-only-reentrancy is a compile-gated slither shape: the plugin's
        # CFG verdict is authoritative over the offline Python approximation.
        findings = [
            _finding(detector="read-only-reentrancy", file="A.sol", line=10,
                     severity="High", tool="reentrancy-pass"),
            _finding(detector="audit-core-read-only-reentrancy", file="A.sol",
                     line=12, severity="High",
                     tool="slither-custom/audit-core-read-only-reentrancy"),
        ]
        result = collapse_cross_source_duplicates(findings)
        assert len(result) == 1
        assert result[0]["tool"].startswith("slither-custom/")

    def test_shipped_nonce_rule_maps_to_python_shape(self):
        # replay-no-nonce-tracking.yaml rule-id → signature_replay missing-nonce.
        findings = [
            _finding(detector="missing-nonce", file="A.sol", line=30,
                     tool="signature-replay"),
            _finding(detector="bridge-receive-no-nonce-write", file="A.sol",
                     line=31, tool="semgrep-custom/bridge"),
        ]
        assert len(collapse_cross_source_duplicates(findings)) == 1

    def test_no_false_collapse_across_files(self):
        findings = [
            _finding(detector="call-in-loop", file="A.sol", line=10, tool="dos-scan"),
            _finding(detector="dos-external-call-in-loop", file="B.sol", line=10,
                     tool="semgrep-custom/dos-griefing"),
        ]
        assert len(collapse_cross_source_duplicates(findings)) == 2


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

    def test_unused_return_on_unchecked_transfer_is_not_an_fp(self):
        """The blanket unused-return row had no `_unused_return_is_safe` guard
        here, so 3.2.1 dismissed a real unchecked transfer before 3.2.3's
        guarded copy of the same rule saw it. (#3902)"""
        reason = _match_fp_rule(
            {"detector": "unused-return", "description": "ignores return value",
             "snippet": "token.transfer(to, amt);", "file": "x.sol"}
        )
        assert reason is None

    def test_unused_return_on_known_safe_call_is_an_fp(self):
        reason = _match_fp_rule(
            {"detector": "unused-return", "description": "ignores return value",
             "snippet": "known-safe call: oracle.latestRoundData();",
             "file": "x.sol"}
        )
        assert reason == "Unused return value on known-safe call"

    def test_one_fp_table_shared_with_fp_classification(self):
        from audit_core.phases.p3_automated_triage import (
            fp_classification,
            triage_workflow,
        )
        assert triage_workflow._FP_RULES is fp_classification._STATIC_FP_RULES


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
        clusters = [{"name": "reentrancy", "risks": []}]
        result = _matches_risk_cluster(
            {"detector": "reentrancy-eth", "description": "x"}, clusters
        )
        assert result == "reentrancy"

    def test_keyword_match(self):
        clusters = [{"name": "Access Control", "risks": ["unauthorized", "privilege"]}]
        result = _matches_risk_cluster(
            {"detector": "missing-auth", "description": "unauthorized access"}, clusters
        )
        assert result == "Access Control"

    def test_no_match(self):
        clusters = [{"name": "reentrancy", "risks": ["reentrant"]}]
        result = _matches_risk_cluster(
            {"detector": "integer-overflow", "description": "overflow"}, clusters
        )
        assert result == ""

    def test_blank_named_cluster_matches_nothing(self):
        # #1054: a cluster with an empty name must not match every finding.
        clusters = [{"name": "", "risks": ["reentrant"]}]
        result = _matches_risk_cluster(
            {"detector": "reentrancy-eth", "description": "reentrant call"}, clusters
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
        queue = [{"entryPoint": "src/Vault.sol"}]
        assert _is_critical_function({"file": "src/Vault.sol"}, queue) is True

    def test_contract_key(self):
        # entryPoint of the form "Contract.func" matches by contract name.
        queue = [{"entryPoint": "Vault.withdraw"}]
        assert _is_critical_function({"file": "src/Vault.sol"}, queue) is True

    def test_no_match(self):
        queue = [{"entryPoint": "src/Other.sol"}]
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

    def test_sarif_dead_path_retired(self, tmp_path):
        """#1055: the removed ``ingest_sarif_runs`` path read a ``sarifFiles``
        key never produced by any upstream. It must no longer exist, and a
        ``sarifFiles`` blob supplied on the static-analysis dict must be inert
        (SARIF is already ingested upstream into ``runs[].findings``)."""
        import audit_core.phases.p3_automated_triage.triage_workflow as tw

        # The dead helper and its dead read are gone.
        assert not hasattr(tw, "ingest_sarif_runs")

        # A stray ``sarifFiles`` key does not resurrect any phantom findings:
        # only the real ``runs[].findings[]`` are triaged.
        sa = {
            "sarifFiles": ["{\"runs\": [{\"results\": [{\"ruleId\": \"x\"}]}]}"],
            "runs": [_run("slither", [
                {"detector": "reentrancy-eth", "severity": "High",
                 "file": "src/Vault.sol", "line": 42, "description": "reentrancy"},
            ])],
        }
        result = run_triage_workflow(sa, {}, {}, {}, output_dir=tmp_path)
        total = (len(result.confirmedLeads) + len(result.suspicious)
                 + len(result.dismissed))
        assert total == 1  # only the real run's finding, nothing from sarifFiles

    def test_fp_informational_dismissed(self, tmp_path):
        sa = _static_analysis(
            _run("slither", [
                {"detector": "solc-version", "severity": "Informational", "file": "src/A.sol", "line": 1, "description": "version"},
            ])
        )
        result = run_triage_workflow(sa, {}, {}, {}, output_dir=tmp_path)
        assert len(result.dismissed) == 1
        assert "pragma" in result.dismissed[0].dismissalReason.lower() or "version" in result.dismissed[0].dismissalReason.lower()

    def test_unchecked_transfer_unused_return_is_not_dismissed(self, tmp_path):
        """(#3902)"""
        sa = _static_analysis(_run("slither", [
            {"detector": "unused-return", "severity": "Low", "file": "src/A.sol",
             "line": 7, "description": "ignores return value",
             "snippet": "token.transfer(to, amt);"},
        ]))
        result = run_triage_workflow(sa, {}, {}, {}, output_dir=tmp_path)
        assert result.dismissed == []
        assert len(result.suspicious) == 1

    def test_known_safe_unused_return_is_dismissed(self, tmp_path):
        """(#3902)"""
        sa = _static_analysis(_run("slither", [
            {"detector": "unused-return", "severity": "Low", "file": "src/A.sol",
             "line": 7, "description": "ignores return value",
             "snippet": "known-safe call: oracle.latestRoundData();"},
        ]))
        result = run_triage_workflow(sa, {}, {}, {}, output_dir=tmp_path)
        assert [d.dismissalReason for d in result.dismissed] == [
            "Unused return value on known-safe call",
        ]

    def test_risk_cluster_confirmed(self, tmp_path):
        sa = _static_analysis(
            _run("slither", [
                {"detector": "reentrancy-eth", "severity": "High", "file": "src/Vault.sol", "line": 42, "description": "reentrancy"},
            ])
        )
        tm = {"riskClusters": [{"name": "reentrancy", "risks": ["reentrant"]}]}
        result = run_triage_workflow(sa, tm, {}, {}, output_dir=tmp_path)
        assert len(result.confirmedLeads) == 1
        assert result.confirmedLeads[0].matchesRiskCluster == "reentrancy"

    def test_critical_function_confirmed(self, tmp_path):
        sa = _static_analysis(
            _run("slither", [
                {"detector": "arbitrary-send", "severity": "High", "file": "src/Vault.sol", "line": 10, "description": "sends eth"},
            ])
        )
        tm = {"reviewQueue": [{"entryPoint": "src/Vault.sol"}]}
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

        # Verify the subcommand exists by checking help doesn't crash
        import sys

        from audit_core.cli import main

        with pytest.raises(SystemExit):
            sys.argv = ["audit-core", "triage-workflow", "--help"]
            main()

    def test_parser_alias(self):
        import sys

        with pytest.raises(SystemExit):
            sys.argv = ["audit-core", "tw", "--help"]
            from audit_core.cli import main
            main()


# ── DASP-10 category + correlation group tests ──────────────────────────


class TestDASPCategoryPreservation:
    """Verify DASP-10 category is assigned and stored on findings."""

    def test_category_on_confirmed_lead(self):
        sa = _static_analysis(_run("slither", [
            _finding(detector="reentrancy-eth", severity="High", file="src/V.sol"),
        ]))
        tm = {"riskClusters": [{"name": "reentrancy", "components": ["src/V.sol"]}], "reviewQueue": []}
        result = run_triage_workflow(sa, tm, {}, {})
        assert result.confirmedLeads
        c = result.confirmedLeads[0]
        assert c.category != ""
        assert "DASP" in c.category

    def test_category_on_suspicious_item(self):
        sa = _static_analysis(_run("slither", [
            _finding(detector="unprotected-upgrade", severity="High", file="src/P.sol"),
        ]))
        tm = {"riskClusters": [], "reviewQueue": []}
        result = run_triage_workflow(sa, tm, {}, {})
        assert result.suspicious
        s = result.suspicious[0]
        # May or may not match a DASP category, but field is set
        assert isinstance(s.category, str)

    def test_unknown_detector_maps_to_dasp10_unknown(self):
        # Was `test_category_empty_for_unknown_detector`, which asserted nothing
        # about the category it was named for: it looped `isinstance(category,
        # str)` over the items, which passes vacuously when triage produces no
        # items at all, and the real contract is not an empty category — an
        # unrecognised detector is tagged "DASP-10: Unknown" so it still reaches
        # the auditor as a triaged item instead of dropping out of the queue.
        # Pin the count and the exact label. (#2700)
        sa = _static_analysis(_run("slither", [
            _finding(detector="totally-unknown-xyz", severity="High", file="src/X.sol"),
        ]))
        tm = {"riskClusters": [], "reviewQueue": []}
        result = run_triage_workflow(sa, tm, {}, {})
        items = result.confirmedLeads + result.suspicious
        assert len(items) == 1
        assert items[0].detector == "totally-unknown-xyz"
        assert items[0].category == "DASP-10: Unknown"
        # An unclassified detector must stay inert for correlation — grouping on
        # "DASP-10: Unknown" would fuse findings that merely failed to classify.
        assert items[0].correlationGroup == ""


class TestCorrelationGrouping:
    """Verify root-cause grouping assigns correlationGroup."""

    def test_two_findings_same_file_same_category_grouped(self):
        # #1051: two INDEPENDENT tools flagging the same category within a line
        # bucket correlate; the group id carries the line bucket.
        from audit_core.phases.p3_automated_triage.triage_workflow import (
            assign_correlation_groups,
        )
        c1 = ConfirmedLead(detector="reentrancy-eth", file="src/V.sol", line=10, category="DASP-1: Reentrancy", tool="slither")
        c2 = ConfirmedLead(detector="reentrancy", file="src/V.sol", line=20, category="DASP-1: Reentrancy", tool="aderyn")
        assign_correlation_groups([c1, c2], [])
        assert c1.correlationGroup == "src/V.sol:0:DASP-1: Reentrancy"
        assert c2.correlationGroup == c1.correlationGroup

    def test_same_tool_not_grouped(self):
        # #1051: two hits from the SAME tool are not independent corroboration.
        from audit_core.phases.p3_automated_triage.triage_workflow import (
            assign_correlation_groups,
        )
        c1 = ConfirmedLead(detector="reentrancy-eth", file="src/V.sol", line=10, category="DASP-1: Reentrancy", tool="slither")
        c2 = ConfirmedLead(detector="reentrancy-no-eth", file="src/V.sol", line=20, category="DASP-1: Reentrancy", tool="slither")
        assign_correlation_groups([c1, c2], [])
        assert c1.correlationGroup == ""
        assert c2.correlationGroup == ""

    def test_far_apart_lines_not_grouped(self):
        # #1051: findings in different line buckets are not one root cause.
        from audit_core.phases.p3_automated_triage.triage_workflow import (
            assign_correlation_groups,
        )
        c1 = ConfirmedLead(detector="reentrancy-eth", file="src/V.sol", line=10, category="DASP-1: Reentrancy", tool="slither")
        c2 = ConfirmedLead(detector="reentrancy", file="src/V.sol", line=900, category="DASP-1: Reentrancy", tool="aderyn")
        assign_correlation_groups([c1, c2], [])
        assert c1.correlationGroup == ""
        assert c2.correlationGroup == ""

    def test_single_finding_not_grouped(self):
        from audit_core.phases.p3_automated_triage.triage_workflow import (
            assign_correlation_groups,
        )
        c1 = ConfirmedLead(detector="reentrancy-eth", file="src/V.sol", line=10, category="DASP-1: Reentrancy")
        assign_correlation_groups([c1], [])
        assert c1.correlationGroup == ""

    def test_different_files_not_grouped(self):
        from audit_core.phases.p3_automated_triage.triage_workflow import (
            assign_correlation_groups,
        )
        c1 = ConfirmedLead(detector="reentrancy-eth", file="src/A.sol", line=10, category="DASP-1: Reentrancy")
        c2 = ConfirmedLead(detector="reentrancy-eth", file="src/B.sol", line=20, category="DASP-1: Reentrancy")
        assign_correlation_groups([c1, c2], [])
        assert c1.correlationGroup == ""
        assert c2.correlationGroup == ""

    def test_suspicious_and_confirmed_can_share_group(self):
        from audit_core.phases.p3_automated_triage.triage_workflow import (
            assign_correlation_groups,
        )
        c = ConfirmedLead(detector="reentrancy-eth", file="src/V.sol", line=10, category="DASP-1: Reentrancy", tool="slither")
        s = SuspiciousItem(detector="reentrancy-no-eth", file="src/V.sol", line=20, category="DASP-1: Reentrancy", tool="aderyn")
        assign_correlation_groups([c], [s])
        assert c.correlationGroup == s.correlationGroup
        assert c.correlationGroup != ""

    def test_unknown_category_not_grouped(self):
        from audit_core.phases.p3_automated_triage.triage_workflow import (
            assign_correlation_groups,
        )
        c1 = ConfirmedLead(detector="det1", file="src/V.sol", line=10, category="DASP-10: Unknown")
        c2 = ConfirmedLead(detector="det2", file="src/V.sol", line=20, category="DASP-10: Unknown")
        assign_correlation_groups([c1, c2], [])
        assert c1.correlationGroup == ""
        assert c2.correlationGroup == ""

    def test_empty_category_not_grouped(self):
        from audit_core.phases.p3_automated_triage.triage_workflow import (
            assign_correlation_groups,
        )
        c1 = ConfirmedLead(detector="det1", file="src/V.sol", line=10, category="")
        c2 = ConfirmedLead(detector="det2", file="src/V.sol", line=20, category="")
        assign_correlation_groups([c1, c2], [])
        assert c1.correlationGroup == ""

    def test_orchestrator_assigns_groups(self):
        """End-to-end: run_triage_workflow correlates a category two independent
        tools corroborate within a line bucket. (#1051)"""
        sa = _static_analysis(
            _run("slither", [
                _finding(detector="reentrancy-eth", severity="High",
                         file="src/V.sol", line=10),
            ]),
            _run("aderyn", [
                _finding(detector="reentrancy", severity="High",
                         file="src/V.sol", line=20),
            ]),
        )
        tm = {
            "riskClusters": [{"name": "reentrancy", "components": ["src/V.sol"]}],
            "reviewQueue": [],
        }
        result = run_triage_workflow(sa, tm, {}, {})
        grouped = [c for c in result.confirmedLeads if c.correlationGroup]
        assert len(grouped) >= 2

    def test_orchestrator_single_tool_not_grouped(self):
        """#1051: two findings from the SAME tool are not correlated."""
        sa = _static_analysis(_run("slither", [
            _finding(detector="reentrancy-eth", severity="High",
                     file="src/V.sol", line=10),
            _finding(detector="reentrancy-no-eth", severity="High",
                     file="src/V.sol", line=20),
        ]))
        tm = {
            "riskClusters": [{"name": "reentrancy", "components": ["src/V.sol"]}],
            "reviewQueue": [],
        }
        result = run_triage_workflow(sa, tm, {}, {})
        assert [c for c in result.confirmedLeads if c.correlationGroup] == []








# ── llmReasoning provenance field ──────────────────────────────────────────


class TestLlmReasoningField:

    def test_llmReasoning_in_to_dict(self):
        """Verify llmReasoning field appears in serialized output."""
        c = ConfirmedLead(detector="a", llmReasoning="test reasoning")
        t = Triage(confirmedLeads=[c])
        d = t.to_dict()
        assert d["confirmedLeads"][0]["llmReasoning"] == "test reasoning"

    def test_llmReasoning_defaults_empty(self):
        """All triage item types default to empty llmReasoning."""
        assert ConfirmedLead().llmReasoning == ""
        assert SuspiciousItem().llmReasoning == ""
        assert DismissedItem().llmReasoning == ""


# ── #1846 critical severity is ranked most-severe ──────────────────────────


class TestCriticalSeverityRank:
    """#1846: ``critical`` must be the MOST severe rank, not fall through to the
    unknown default (which is *less* severe than Informational)."""

    @pytest.mark.parametrize("sev", ["Critical", "critical", "CRITICAL", " Critical "])
    def test_critical_ranks_most_severe(self, sev):
        # Critical derives to rank −1 — below High (0) and far below the unknown
        # default (5) it used to land on.
        assert _severity_rank(sev) == -1
        assert _severity_rank(sev) < _severity_rank("High")
        assert _severity_rank(sev) < _severity_rank("Informational")
        assert _severity_rank(sev) < _severity_rank("unknown")

    def test_sort_puts_critical_first(self):
        findings = [
            _finding(severity="Informational"),
            _finding(severity="Critical"),
            _finding(severity="High"),
        ]
        sevs = [f["severity"] for f in sort_findings(findings)]
        assert sevs == ["Critical", "High", "Informational"]

    def test_dedup_keeps_critical_over_high(self):
        # #1846: on a (file, line, DASP-category) collision the Critical must win,
        # not be silently discarded in favour of a colliding High.
        findings = [
            _finding(detector="reentrancy", file="V.sol", line=10, severity="High"),
            _finding(detector="reentrancy-eth", file="V.sol", line=10, severity="Critical"),
        ]
        result = deduplicate_findings(findings)
        assert len(result) == 1
        assert result[0]["severity"] == "Critical"

    def test_dedup_keeps_critical_when_seen_first(self):
        # Order-independent: Critical wins whether it is seen first or second.
        findings = [
            _finding(detector="reentrancy-eth", file="V.sol", line=10, severity="Critical"),
            _finding(detector="reentrancy", file="V.sol", line=10, severity="High"),
        ]
        result = deduplicate_findings(findings)
        assert len(result) == 1
        assert result[0]["severity"] == "Critical"

    def test_orchestrator_critical_is_suspicious_not_low(self, tmp_path):
        # A Critical with no cluster match is a high/medium-grade suspicious lead,
        # NOT triaged as "low severity, no clear FP match" (the pre-fix behaviour
        # when Critical fell through to rank 5).
        sa = _static_analysis(
            _run("slither", [
                {"detector": "arbitrary-send-eth", "severity": "Critical",
                 "file": "src/Vault.sol", "line": 10, "description": "sends eth"},
            ])
        )
        result = run_triage_workflow(sa, {}, {}, {}, output_dir=tmp_path)
        assert len(result.suspicious) == 1
        assert "high/medium" in result.suspicious[0].reason
        assert "low severity" not in result.suspicious[0].reason


# ── #1846 FP context must not match the file path ───────────────────────────


class TestFpRuleNoPathMatch:
    """#1846: the FP context pattern must match detector+description ONLY, never
    the file path (re-introduced the path-match bug #1016/#1017)."""

    def test_reentrancy_in_views_dir_not_dismissed(self):
        # A real cross-function reentrancy under ``src/views/`` must NOT be
        # dismissed as "reentrancy on a view function" just because the path
        # contains "view".
        reason = _match_fp_rule({
            "detector": "reentrancy-eth",
            "description": "cross-function reentrancy",
            "file": "src/views/Router.sol",
        })
        assert reason is None

    def test_reentrancy_in_nonreentrant_dir_not_dismissed(self):
        # Likewise a path segment "nonReentrant" must not trigger the guard rule.
        reason = _match_fp_rule({
            "detector": "reentrancy-eth",
            "description": "external call before state update",
            "file": "src/nonReentrant/Pool.sol",
        })
        assert reason is None

    def test_view_in_description_still_matches(self):
        # The rule still fires when "view" is a genuine description token.
        reason = _match_fp_rule({
            "detector": "reentrancy-eth",
            "description": "reentrancy on view function",
            "file": "src/Pool.sol",
        })
        assert reason is not None
        assert "view" in reason.lower()

    def test_orchestrator_view_path_reentrancy_not_dismissed(self, tmp_path):
        sa = _static_analysis(
            _run("slither", [
                {"detector": "reentrancy-eth", "severity": "Low",
                 "file": "src/views/Router.sol", "line": 7,
                 "description": "cross-function reentrancy"},
            ])
        )
        result = run_triage_workflow(sa, {}, {}, {}, output_dir=tmp_path)
        # Not dismissed as a view-function FP — surfaces as a suspicious lead.
        assert not any(
            "view function" in d.dismissalReason for d in result.dismissed
        )
        assert any(s.detector == "reentrancy-eth" for s in result.suspicious)


# ── #1846 confidence scored off real severity (dead medium branch) ──────────


class TestConfidenceSeverityScoring:
    """#1846: suspicious confidence must reflect the finding's REAL severity, so
    a Medium scores below a High (the old reason-string sniff scored both 0.6)."""

    def _susp_by_detector(self, result, detector):
        return next(s for s in result.suspicious if s.detector == detector)

    def test_medium_scores_below_high(self, tmp_path):
        sa = _static_analysis(
            _run("slither", [
                {"detector": "arbitrary-send", "severity": "High",
                 "file": "src/A.sol", "line": 1, "description": "sends eth"},
                {"detector": "unchecked-call", "severity": "Medium",
                 "file": "src/B.sol", "line": 2, "description": "unchecked"},
            ])
        )
        result = run_triage_workflow(sa, {}, {}, {}, output_dir=tmp_path)
        high = self._susp_by_detector(result, "arbitrary-send")
        med = self._susp_by_detector(result, "unchecked-call")
        # High: 0.3 base + 0.3 severity; Medium: 0.3 base + 0.15 severity.
        assert high.confidence == pytest.approx(0.6)
        assert med.confidence == pytest.approx(0.45)
        assert med.confidence < high.confidence

    def test_low_severity_gets_no_severity_boost(self, tmp_path):
        sa = _static_analysis(
            _run("slither", [
                {"detector": "arbitrary-send", "severity": "Low",
                 "file": "src/A.sol", "line": 1, "description": "x"},
            ])
        )
        result = run_triage_workflow(sa, {}, {}, {}, output_dir=tmp_path)
        assert len(result.suspicious) == 1
        # Low → base confidence only, no severity boost.
        assert result.suspicious[0].confidence == pytest.approx(0.3)

    def test_critical_gets_top_severity_boost(self, tmp_path):
        sa = _static_analysis(
            _run("slither", [
                {"detector": "arbitrary-send-eth", "severity": "Critical",
                 "file": "src/A.sol", "line": 1, "description": "sends eth"},
            ])
        )
        result = run_triage_workflow(sa, {}, {}, {}, output_dir=tmp_path)
        assert len(result.suspicious) == 1
        # Critical (rank −1) gets the same top +0.3 boost as High.
        assert result.suspicious[0].confidence == pytest.approx(0.6)


# ── #1846 zero-coverage dict entries must not crash ─────────────────────────


class TestZeroCoverageDictEntries:
    """#1846: ``_is_zero_coverage`` must tolerate ``{"file": ...}`` dict entries
    (the caller normalizes the same shape) instead of raising ``TypeError``."""

    def test_dict_entry_match(self):
        assert _is_zero_coverage(
            {"file": "src/A.sol"}, [{"file": "src/A.sol"}]
        ) is True

    def test_dict_entry_no_match(self):
        assert _is_zero_coverage(
            {"file": "src/A.sol"}, [{"file": "src/Other.sol"}]
        ) is False

    def test_mixed_dict_and_str_entries(self):
        assert _is_zero_coverage(
            {"file": "src/B.sol"}, [{"file": "src/A.sol"}, "src/B.sol"]
        ) is True

    def test_dict_entry_missing_file_key_is_skipped(self):
        # A dict with no "file" key normalizes to "" and is skipped — no crash,
        # and it does not match everything.
        assert _is_zero_coverage({"file": "src/A.sol"}, [{}]) is False

    def test_orchestrator_zero_coverage_dict_entries(self, tmp_path):
        # Regression: the classification loop calls _is_zero_coverage with the raw
        # (possibly dict-shaped) zeroCoverage list — must not crash.
        sa = _static_analysis(
            _run("slither", [
                {"detector": "arbitrary-send", "severity": "High",
                 "file": "src/A.sol", "line": 1, "description": "x"},
            ])
        )
        as_data = {"testCoverage": {"zeroCoverage": [{"file": "src/A.sol"}]}}
        result = run_triage_workflow(sa, {}, {}, as_data, output_dir=tmp_path)
        assert len(result.suspicious) == 1
        assert "zero-coverage" in result.suspicious[0].reason


# ── #1279 degradation provenance (p3 → p4) ─────────────────────────────────


class TestDegradationProvenance:
    def _run(self, sa, tmp_path):
        return run_triage_workflow(sa, {}, {}, {}, output_dir=tmp_path)

    def test_helper_missing_artifact_is_degraded(self):
        # A missing/`{}` static-analysis.json has no runs → degraded (unknown).
        assert _static_analysis_degraded({}) is True
        assert _static_analysis_degraded({"runs": []}) is True

    def test_helper_all_runs_errored_is_degraded(self):
        sa = {"runs": [{"tool": "slither", "findings": [], "status": "error"}]}
        assert _static_analysis_degraded(sa) is True

    def test_helper_clean_run_is_not_degraded(self):
        # A scanner ran (status ok) and simply found nothing → clean, NOT degraded.
        sa = _static_analysis(_run("slither", []))
        assert _static_analysis_degraded(sa) is False

    def test_helper_explicit_flag(self):
        assert _static_analysis_degraded({"runs": [], "degraded": True}) is True

    def test_degraded_empty_marks_triage_unknown(self, tmp_path):
        # No scanner ran and no findings → triage flags the empty result unknown.
        result = self._run({}, tmp_path)
        assert result.confirmedLeads == []
        assert result.suspicious == []
        assert result.degraded is True

    def test_tool_ran_empty_reads_clean(self, tmp_path):
        # A scanner ran and found nothing → an empty triage is clean, not unknown.
        sa = _static_analysis(_run("slither", []))
        result = self._run(sa, tmp_path)
        assert result.confirmedLeads == []
        assert result.degraded is False

    def test_degraded_but_nonempty_is_not_unknown(self, tmp_path):
        # Even a degraded-flagged input that still produced findings is not
        # "unknown" — there is a real lead to review.
        sa = {
            "runs": [_run("slither", [_finding(
                detector="reentrancy-eth", severity="High", file="src/V.sol",
            )])],
            "degraded": True,
        }
        result = self._run(sa, tmp_path)
        assert (result.confirmedLeads or result.suspicious)
        assert result.degraded is False

    def test_degraded_propagates_through_to_dict(self, tmp_path):
        result = self._run({}, tmp_path)
        assert result.to_dict()["degraded"] is True


# ── review-defect regressions (#2595, #2721) ───────────────────────────────


class TestRiskClusterPromotionBar:
    """`_matches_risk_cluster` promoted on a single >3-char token from a risk
    cluster's prose description, so ordinary English words turned
    Informational/Optimization findings into priority-1 confirmed leads that
    nothing downstream can demote. (#2595)"""

    # The verbatim cluster boundary_analysis emits.
    COMPOSABILITY = {
        "name": "Composability risk",
        "description": ("External position or strategy can change behaviour or "
                        "become insolvent"),
        "risks": [],
        "relatedBoundaries": [],
    }

    def test_single_english_word_no_longer_promotes(self):
        finding = {
            "detector": "missing-natspec",
            "description": ("function `name` has no NatSpec documentation "
                            "describing behaviour"),
        }
        assert _matches_risk_cluster(finding, [self.COMPOSABILITY]) == ""

    def test_two_distinctive_terms_still_match(self):
        finding = {
            "detector": "strategy-insolvency",
            "description": "the external strategy can become insolvent on loss",
        }
        assert _matches_risk_cluster(
            finding, [self.COMPOSABILITY]) == "Composability risk"

    def test_cluster_name_substring_still_matches(self):
        finding = {"detector": "x", "description": "composability risk in hook"}
        assert _matches_risk_cluster(
            finding, [self.COMPOSABILITY]) == "Composability risk"

    def test_curated_risk_phrase_still_matches_on_one_hit(self):
        """`risks[]` / `relatedBoundaries[]` are curated phrases, not prose — a
        single whole-phrase hit there is real evidence. (#2595)"""
        cluster = {
            "name": "Oracle Manipulation",
            "description": "Spot price feed",
            "risks": ["flashloan"],
            "relatedBoundaries": [],
        }
        finding = {"detector": "arbitrary-send",
                   "description": "flashloan drains the pool"}
        assert _matches_risk_cluster(finding, [cluster]) == "Oracle Manipulation"

    def test_generic_stopword_alone_does_not_match(self):
        cluster = {"name": "Access control bypass",
                   "description": ("Privileged role boundary may have escalation "
                                   "or missing guards"),
                   "risks": [], "relatedBoundaries": []}
        finding = {"detector": "missing-natspec",
                   "description": "external function has no documentation"}
        assert _matches_risk_cluster(finding, [cluster]) == ""


class TestInScopeConfidenceBoost:
    """The in-scope +0.1 boost read `fingerprint["sourceFiles"]`, a key no
    producer writes — the in-scope list is `fingerprint["scope"]["contracts"]`.
    `scope_files` was empty in every real run, so the boost never applied and
    every suspicious item was under-scored. (#2721)"""

    def _run(self, fingerprint):
        return run_triage_workflow(
            static_analysis={"runs": [{
                "tool": "slither", "findings": [{
                    "detector": "arbitrary-send-eth", "severity": "high",
                    "file": "src/Vault.sol", "line": 10,
                    "description": "unrestricted eth transfer to a caller target",
                }],
            }]},
            threat_model={"riskClusters": [], "reviewQueue": []},
            fingerprint=fingerprint,
            attack_surface={},
        )

    def _confidence(self, triage):
        items = list(triage.suspicious) + list(triage.confirmedLeads)
        assert items, "expected the finding to survive triage"
        return max(i.confidence for i in items)

    def test_scope_contracts_raises_confidence(self):
        with_scope = self._confidence(
            self._run({"scope": {"contracts": ["src/Vault.sol"]}}))
        without = self._confidence(self._run({"scope": {"contracts": []}}))
        assert with_scope > without

    def test_dict_shaped_scope_entries_are_read(self):
        c = self._confidence(
            self._run({"scope": {"contracts": [{"path": "src/Vault.sol"}]}}))
        assert c > self._confidence(self._run({"scope": {"contracts": []}}))

    def test_out_of_scope_file_gets_no_boost(self):
        assert self._confidence(
            self._run({"scope": {"contracts": ["src/Other.sol"]}})
        ) == self._confidence(self._run({"scope": {"contracts": []}}))

    def test_null_scope_block_does_not_raise(self):
        assert self._run({"scope": None}) is not None


def test_the_confirmed_queue_carries_the_severity_it_is_ordered_by():
    """261 of 261 confirmed leads arrived with no severity, so the
    "risk-ordered" queue Phase 4 is handed was in whatever order the merge
    produced. The ranking information was in the source finding all along; the
    promotion just dropped it. (#3652)"""
    from audit_core.phases.p3_automated_triage.triage_workflow import (
        run_triage_workflow,
    )

    static = {"runs": [{"tool": "slither", "status": "ok", "findings": [
        {"detector": "reentrancy-eth", "file": "contracts/V.sol", "line": 10,
         "severity": "High", "description": "reentrancy"},
        {"detector": "timestamp", "file": "contracts/V.sol", "line": 40,
         "severity": "Low", "description": "timestamp"},
    ]}]}
    threat = {"riskClusters": [{"name": "reentrancy", "keywords": ["reentrancy"]}]}
    art = run_triage_workflow(static, threat, {}, {})
    graded = [*art.confirmedLeads, *art.suspicious]
    assert graded, "expected the fixture to produce at least one lead"
    assert all(item.severity for item in graded), (
        f"a null severity on the queue's ordering key: "
        f"{[(i.detector, i.severity) for i in graded]}")
    assert {i.severity for i in graded} == {"High", "Low"}
