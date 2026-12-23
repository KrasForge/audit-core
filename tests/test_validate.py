"""Tests for the audit-output validator (schema + cross-phase drift)."""

from __future__ import annotations

import json
from pathlib import Path

from audit_core.init import init_output
from audit_core.validate import (
    ValidationIssue,
    format_report,
    validate_audit_output,
)


def _init(tmp_path: Path) -> Path:
    out = tmp_path / "audit-output"
    init_output(out)
    return out


def _templated_artefact_count() -> int:
    """How many artefacts `init_output` can seed — i.e. those with a template."""
    from audit_core.validate import PHASE_DIRS, _templates_root

    root = _templates_root()
    return sum(len(list((root / p).glob("*.json")))
               for p in PHASE_DIRS if (root / p).is_dir())


def _write(path: Path, mutate) -> None:
    data = json.loads(path.read_text())
    mutate(data)
    path.write_text(json.dumps(data))


class TestCleanTree:
    def test_fresh_init_has_no_issues(self, tmp_path):
        out = _init(tmp_path)
        result = validate_audit_output(out)
        assert result["errorCount"] == 0
        assert result["warningCount"] == 0
        assert result["artefactsPresent"] > 0
        # `init_output` seeds from the golden templates, so the declared
        # artefacts that ship no template cannot be seeded — they are genuinely
        # absent until a real run writes them. They still count toward
        # `artefactsExpected`: leaving them out of the total is what let a
        # structurally broken untemplated artefact read as a clean report.
        # (#2881, #2970)
        assert result["artefactsPresent"] <= result["artefactsExpected"]
        assert result["artefactsPresent"] == _templated_artefact_count()

    def test_every_declared_artefact_is_counted(self, tmp_path):
        """Every declared artefact counts, template or not. (#2881, #2970)

        The backlog is empty now, so `expected` equals the template count
        rather than exceeding it -- the original assertion (`>`) encoded the
        backlog's existence, not the counting rule it was guarding. What must
        hold is that nothing declared goes uncounted. (#3313)
        """
        out = _init(tmp_path)
        result = validate_audit_output(out)
        from audit_core.mcp_server import _ARTIFACT_MAP

        assert result["artefactsExpected"] >= _templated_artefact_count()
        assert result["artefactsExpected"] >= len(_ARTIFACT_MAP)

    def test_broken_untemplated_artefact_is_not_clean(self, tmp_path):
        """A structurally broken untemplated artefact used to yield "No schema
        or cross-phase issues found ✓" — it was neither validated nor counted.
        (#2881, #2970)"""
        out = _init(tmp_path)
        (out / "p1_fingerprinting" / "skeleton.json").write_text("[1, 2, 3]")
        result = validate_audit_output(out)
        assert result["errorCount"] >= 1
        assert any(i["artefact"].endswith("skeleton.json")
                   for i in result["issues"])

    def test_unparseable_untemplated_artefact_is_reported(self, tmp_path):
        out = _init(tmp_path)
        (out / "p1_fingerprinting" / "skeleton.json").write_text("{not json")
        assert validate_audit_output(out)["errorCount"] >= 1

    def test_empty_dir_reports_none_present(self, tmp_path):
        result = validate_audit_output(tmp_path)
        assert result["artefactsPresent"] == 0
        assert result["errorCount"] == 0  # nothing to validate, not an error


class TestTemplateShapeChecks:
    def test_top_level_field_type_drift(self, tmp_path):
        out = _init(tmp_path)
        # riskClusters is an array in the template; make it a string.
        _write(out / "p2_threat_modeling" / "threat-model.json",
               lambda d: d.__setitem__("riskClusters", "oops"))
        result = validate_audit_output(out)
        assert result["errorCount"] == 1
        assert result["issues"][0]["path"] == "riskClusters"

    def test_invalid_json_is_error(self, tmp_path):
        out = _init(tmp_path)
        (out / "p2_threat_modeling" / "threat-model.json").write_text("{not json")
        result = validate_audit_output(out)
        assert any("invalid JSON" in i["message"] for i in result["issues"])

    def test_top_level_container_swap(self, tmp_path):
        out = _init(tmp_path)
        # triaged-findings.json top level is an object; replace with an array.
        (out / "p7_severity_triage" / "triaged-findings.json").write_text("[]")
        result = validate_audit_output(out)
        assert any(
            "top-level type is array" in i["message"] for i in result["issues"]
        )

    def test_scalar_types_are_lenient(self, tmp_path):
        out = _init(tmp_path)
        # number where template had a number-ish default should be fine; and a
        # filled string where template had "" is fine.
        _write(out / "p0_scoping" / "scope.json",
               lambda d: d.__setitem__("upgradeModel", "UUPS proxy"))
        result = validate_audit_output(out)
        assert result["errorCount"] == 0

    def test_null_default_field_filled_is_ok(self, tmp_path):
        # A template default of null is a typeless placeholder; a real run fills
        # it with the field's actual value (mutationSummary/forkSummary objects,
        # mutationScore a float). Filling a null default must NOT read as drift.
        out = _init(tmp_path)
        _write(out / "p5_dynamic_analysis" / "test-results.json",
               lambda d: d.__setitem__("mutationSummary", {"killed": 3, "total": 5}))
        _write(out / "p8_reporting" / "coverage.json",
               lambda d: d.__setitem__("mutationScore", 0.82))
        result = validate_audit_output(out)
        assert result["errorCount"] == 0, result["issues"]


class TestInvariantChecks:
    def test_topbugclasses_must_be_objects(self, tmp_path):
        out = _init(tmp_path)
        _write(out / "p2_threat_modeling" / "threat-model.json",
               lambda d: d.__setitem__("topBugClasses", ["reentrancy", "acl"]))
        result = validate_audit_output(out)
        paths = [i["path"] for i in result["issues"]]
        assert "topBugClasses[0]" in paths
        assert "topBugClasses[1]" in paths

    def test_topbugclasses_objects_ok(self, tmp_path):
        out = _init(tmp_path)
        _write(out / "p2_threat_modeling" / "threat-model.json",
               lambda d: d.__setitem__(
                   "topBugClasses", [{"bugClass": "reentrancy", "rationale": "x"}]))
        result = validate_audit_output(out)
        assert result["errorCount"] == 0

    def test_poc_must_be_object(self, tmp_path):
        out = _init(tmp_path)
        _write(out / "p6_exploit_development" / "validated-findings.json",
               lambda d: d.__setitem__("findings", [{"id": "F-1", "poc": "forge test"}]))
        result = validate_audit_output(out)
        assert any(i["path"] == "findings[0].poc" for i in result["issues"])

    def test_poc_object_ok(self, tmp_path):
        out = _init(tmp_path)
        _write(out / "p6_exploit_development" / "validated-findings.json",
               lambda d: d.__setitem__(
                   "findings", [{"id": "F-1", "poc": {
                       "file": "t.sol", "verified": True,
                       "gates": {"lint": "pass", "counterfactual": "pass",
                                 "fork": "pass"}}}]))
        result = validate_audit_output(out)
        assert result["errorCount"] == 0

    def test_proven_without_a_passing_poc_is_an_error(self, tmp_path):
        """6C wrote "proven" from a prove-worthy heuristic verdict alone. (#3913)"""
        out = _init(tmp_path)
        _write(out / "p6_exploit_development" / "validated-findings.json",
               lambda d: d.__setitem__("findings", [
                   {"id": "CAND-001", "status": "proven",
                    "poc": {"file": "t.sol", "verified": False}}]))
        result = validate_audit_output(out)
        assert any(i["path"] == "findings[0].status" for i in result["issues"])

    def test_proven_with_verified_poc_or_passing_run_is_ok(self, tmp_path):
        out = _init(tmp_path)
        _write(out / "p6_exploit_development" / "validated-findings.json",
               lambda d: d.__setitem__("findings", [
                   {"id": "CAND-001", "status": "proven",
                    "poc": {"file": "t.sol", "verified": True}},
                   {"id": "CAND-002", "status": "proven",
                    "poc": {"file": "u.sol", "verified": False}}]))
        _write(out / "p6_exploit_development" / "exploit-validation.json",
               lambda d: d.__setitem__("pocRuns", [
                   {"candidateId": "CAND-002", "status": "passing"}]))
        result = validate_audit_output(out)
        assert not any(i["path"].endswith(".status") for i in result["issues"])

    def test_chain_addresses_list_is_warning(self, tmp_path):
        out = _init(tmp_path)
        _write(out / "p0_scoping" / "scope.json",
               lambda d: d.__setitem__(
                   "chains", [{"chainId": 1, "addresses": ["0xabc"]}]))
        result = validate_audit_output(out)
        assert result["warningCount"] == 1
        assert result["issues"][0]["severity"] == "warning"


class TestFormatReport:
    def test_clean_report(self, tmp_path):
        out = _init(tmp_path)
        report = format_report(validate_audit_output(out))
        assert "No schema" in report

    def test_issue_report_lists_errors(self, tmp_path):
        out = _init(tmp_path)
        _write(out / "p2_threat_modeling" / "threat-model.json",
               lambda d: d.__setitem__("topBugClasses", ["x"]))
        report = format_report(validate_audit_output(out))
        assert "ERRORS" in report
        assert "topBugClasses" in report


class TestValidationIssue:
    def test_to_dict(self):
        issue = ValidationIssue("error", "a.json", "field", "msg")
        assert issue.to_dict() == {
            "severity": "error", "artefact": "a.json",
            "path": "field", "message": "msg",
        }


class TestCLI:
    def test_validate_subcommand_exists(self):
        import sys
        from unittest.mock import patch

        import pytest

        from audit_core.cli import main

        with patch.object(sys, "argv", ["audit-core", "validate", "--help"]):
            with pytest.raises(SystemExit) as exc:
                main()
            assert exc.value.code == 0

    def test_check_alias(self):
        import sys
        from unittest.mock import patch

        import pytest

        from audit_core.cli import main

        with patch.object(sys, "argv", ["audit-core", "check", "--help"]):
            with pytest.raises(SystemExit) as exc:
                main()
            assert exc.value.code == 0

    def test_clean_tree_exits_zero(self, tmp_path):
        import sys
        from unittest.mock import patch

        from audit_core.cli import main

        out = _init(tmp_path)
        with patch.object(sys, "argv", ["audit-core", "validate", str(out)]):
            main()  # no SystemExit on success

    def test_corrupt_tree_exits_one(self, tmp_path):
        import sys
        from unittest.mock import patch

        import pytest

        from audit_core.cli import main

        out = _init(tmp_path)
        _write(out / "p2_threat_modeling" / "threat-model.json",
               lambda d: d.__setitem__("topBugClasses", ["reentrancy"]))
        with patch.object(sys, "argv", ["audit-core", "check", str(out)]):
            with pytest.raises(SystemExit) as exc:
                main()
            assert exc.value.code == 1


class TestMCP:
    def test_validate_tool_returns_issues(self, tmp_path):
        from audit_core.mcp_server import validate as validate_tool

        out = _init(tmp_path)
        _write(out / "p6_exploit_development" / "validated-findings.json",
               lambda d: d.__setitem__("findings", [{"id": "F-1", "poc": "str"}]))
        result = validate_tool(str(out))
        assert result["errorCount"] >= 1
        assert any(i["path"] == "findings[0].poc" for i in result["issues"])


class TestPhase3Invariants:
    """Phase 3 had no element-level rules at all: static-analysis.json and
    triage.json got only the top-level JSON-category check, so an empty `file`,
    `line: 0`, an arbitrary severity string, and a string in the float
    `confidence` field all validated clean. A finding with no location is one an
    auditor cannot act on. (#2693)"""

    def _sa(self, out: Path, findings: list[dict]) -> None:
        (out / "p3_automated_triage" / "static-analysis.json").write_text(
            json.dumps({"runs": [{"tool": "slither", "command": "",
                                  "pathFilters": [], "findings": findings}]}))

    def _tri(self, out: Path, **kw) -> None:
        data = {"confirmedLeads": [], "suspicious": [], "dismissed": [],
                "extraReviewTargets": [], "notes": ""}
        data.update(kw)
        (out / "p3_automated_triage" / "triage.json").write_text(json.dumps(data))

    def _errors(self, out: Path) -> list[dict]:
        return [i for i in validate_audit_output(out)["issues"]
                if i["severity"] == "error"]

    def test_empty_file_is_an_error(self, tmp_path):
        out = _init(tmp_path)
        self._sa(out, [{"detector": "reentrancy", "severity": "high",
                        "file": "", "line": 12, "description": "x"}])
        assert any(i["path"].endswith(".file") for i in self._errors(out))

    def test_a_project_level_finding_may_have_no_file(self, tmp_path):
        """slither's `solc-version` genuinely has no anchor. (#3707)

        It emits `elements: []` because "solc-0.4.18 is outdated" is a property
        of the compilation unit. Three of these were the only errors standing
        between a live engagement and a clean validate, and the findings are
        real detector output that must not be dropped or given a made-up path.
        """
        out = _init(tmp_path)
        self._sa(out, [{"detector": "solc-version", "severity": "info",
                        "file": "", "line": 0, "description": "outdated solc",
                        "projectLevel": True}])
        result = validate_audit_output(out)
        assert self._errors(out) == []
        # And it does not merely swap the error for a warning about the line.
        assert not [i for i in result["issues"]
                    if i["path"].endswith((".line", ".file"))]

    def test_an_unmarked_empty_file_is_still_an_error(self, tmp_path):
        # The marker is the only exemption. A parser that dropped an anchor
        # looks identical from here, so it must keep failing.
        out = _init(tmp_path)
        self._sa(out, [{"detector": "reentrancy", "severity": "high",
                        "file": "", "line": 12, "description": "x",
                        "projectLevel": False}])
        assert any(i["path"].endswith(".file") for i in self._errors(out))

    def test_project_level_with_a_file_is_a_contradiction(self, tmp_path):
        # Otherwise the flag becomes a way to launder any malformed row.
        out = _init(tmp_path)
        self._sa(out, [{"detector": "d", "severity": "high", "file": "src/V.sol",
                        "line": 0, "description": "x", "projectLevel": True}])
        assert any(i["path"].endswith(".projectLevel") for i in self._errors(out))

    def test_zero_line_is_a_warning(self, tmp_path):
        out = _init(tmp_path)
        self._sa(out, [{"detector": "reentrancy", "severity": "high",
                        "file": "src/V.sol", "line": 0, "description": "x"}])
        result = validate_audit_output(out)
        assert any(i["severity"] == "warning" and i["path"].endswith(".line")
                   for i in result["issues"])

    def test_arbitrary_severity_is_an_error(self, tmp_path):
        out = _init(tmp_path)
        self._sa(out, [{"detector": "reentrancy", "severity": "catastrophic",
                        "file": "src/V.sol", "line": 12, "description": "x"}])
        assert any(i["path"].endswith(".severity") for i in self._errors(out))

    def test_canonical_severities_are_accepted(self, tmp_path):
        out = _init(tmp_path)
        self._sa(out, [{"detector": "d", "severity": sev, "file": "src/V.sol",
                        "line": 3, "description": "x"}
                       for sev in ("high", "Medium", "LOW", "info")])
        assert self._errors(out) == []

    def test_string_confidence_is_an_error(self, tmp_path):
        out = _init(tmp_path)
        self._tri(out, confirmedLeads=[{
            "detector": "d", "file": "src/V.sol", "line": 1,
            "matchesRiskCluster": "", "reason": "r", "confidence": "high"}])
        assert any(i["path"].endswith(".confidence") for i in self._errors(out))

    def test_numeric_confidence_is_accepted(self, tmp_path):
        out = _init(tmp_path)
        self._tri(out, confirmedLeads=[{
            "detector": "d", "file": "src/V.sol", "line": 1,
            "matchesRiskCluster": "", "reason": "r", "confidence": 0.8}])
        assert self._errors(out) == []

    def test_lead_with_no_file_is_an_error(self, tmp_path):
        out = _init(tmp_path)
        self._tri(out, suspicious=[{"detector": "d", "file": "", "line": 1,
                                    "reason": "r", "confidence": 0.3}])
        assert any(i["path"].startswith("suspicious[0]")
                   for i in self._errors(out))

    def test_a_real_clean_phase3_still_validates(self, tmp_path):
        out = _init(tmp_path)
        self._sa(out, [{"detector": "reentrancy-eth", "severity": "high",
                        "file": "src/Vault.sol", "line": 42,
                        "description": "state after call"}])
        self._tri(out, confirmedLeads=[{
            "detector": "reentrancy-eth", "file": "src/Vault.sol", "line": 42,
            "matchesRiskCluster": "Fund Drain", "reason": "r",
            "confidence": 0.9}])
        assert validate_audit_output(out)["errorCount"] == 0


class TestPhase4Invariants:
    """`_check_invariants` covered p0/p1/p2/p3/p6 but no p4 artefact at all, and
    `_check_findings_invariants` was wired only into the pack subtree path — so a
    p4 findings ledger whose `findings` array held strings, nulls or a row with a
    numeric id and a made-up severity passed `audit-core validate` with zero
    errors, and the corruption only surfaced when p6/p7/p8 crashed on it.
    (#2470)"""

    def _p4(self, out: Path, name: str, data: dict) -> None:
        (out / "p4_manual_review" / name).write_text(json.dumps(data))

    def _issues(self, out: Path, sev: str) -> list[dict]:
        return [i for i in validate_audit_output(out)["issues"]
                if i["severity"] == sev]

    def test_corrupt_findings_ledger_is_not_clean(self, tmp_path):
        # The issue's own reproduction: strings, nulls and a row with a numeric
        # id and an invalid severity all validated clean. (#2470)
        out = _init(tmp_path)
        self._p4(out, "findings.json", {
            "findings": ["F-001", None, {"id": 3, "severity": "CRITICAL!!"}],
            "notes": "",
        })
        errors = self._issues(out, "error")
        paths = [i["path"] for i in errors]
        assert "findings[0]" in paths
        assert "findings[1]" in paths
        assert "findings[2].id" in paths
        assert "findings[2].severity" in paths

    def test_non_numeric_finding_line_is_an_error(self, tmp_path):
        out = _init(tmp_path)
        self._p4(out, "findings.json", {"findings": [
            {"id": "F-001", "severity": "high", "file": "src/V.sol",
             "line": "42"}]})
        assert any(i["path"] == "findings[0].line"
                   for i in self._issues(out, "error"))

    def test_reporting_ladder_severities_are_accepted(self, tmp_path):
        # A manual finding is graded on the p7/p8 ladder (Critical …
        # Informational), not the four-value detector vocabulary — flagging an
        # ordinary Critical would be a false alarm. (#2470)
        out = _init(tmp_path)
        self._p4(out, "findings.json", {"findings": [
            {"id": f"F-{n:03d}", "severity": sev, "file": "src/V.sol", "line": 1}
            for n, sev in enumerate(
                ("Critical", "high", "medium", "LOW", "info", "informational"))]})
        assert self._issues(out, "error") == []

    def test_ungraded_finding_is_not_flagged(self, tmp_path):
        # `add_finding` may record a finding before it is graded; an empty
        # severity is "not graded yet", not an invalid one. (#2470)
        out = _init(tmp_path)
        self._p4(out, "findings.json", {"findings": [
            {"id": "F-001", "severity": "", "file": "src/V.sol", "line": 7}]})
        assert self._issues(out, "error") == []

    def test_suspicious_site_elements_are_checked(self, tmp_path):
        out = _init(tmp_path)
        self._p4(out, "suspicious-sites.json", {"sites": [
            "src/V.sol:withdraw",
            {"file": "src/V.sol", "function": "withdraw", "severity": "bogus"},
        ]})
        paths = [i["path"] for i in self._issues(out, "error")]
        assert "sites[0]" in paths
        assert "sites[1].severity" in paths

    def test_unlocated_suspicious_site_is_a_warning(self, tmp_path):
        # A site may be located by function/reason alone, so a blank file is a
        # warning — withhold the hard signal rather than guess. (#2470)
        out = _init(tmp_path)
        self._p4(out, "suspicious-sites.json", {"sites": [
            {"file": "", "function": "withdraw", "reason": "unchecked"}]})
        result = validate_audit_output(out)
        assert result["errorCount"] == 0
        assert any(i["path"] == "sites[0].file" for i in result["issues"])

    def test_exploit_candidate_elements_are_checked(self, tmp_path):
        out = _init(tmp_path)
        self._p4(out, "exploit-candidates.json", {"candidates": [
            None,
            {"findingId": ["F-001"], "severity": "high"},
        ]})
        paths = [i["path"] for i in self._issues(out, "error")]
        assert "candidates[0]" in paths
        assert "candidates[1].findingId" in paths

    def test_a_real_clean_phase4_still_validates(self, tmp_path):
        out = _init(tmp_path)
        self._p4(out, "findings.json", {"findings": [
            {"id": "F-001", "lane": "accounting", "status": "confirmed",
             "severity": "high", "title": "Share rounding drains the vault",
             "file": "src/Vault.sol", "line": 42, "description": "d"}],
            "notes": ""})
        self._p4(out, "suspicious-sites.json", {"sites": [
            {"file": "src/Vault.sol", "function": "withdraw",
             "reason": "unchecked transfer", "lane": "accounting",
             "severity": "medium"}]})
        self._p4(out, "exploit-candidates.json", {"candidates": [
            {"findingId": "F-001", "lane": "accounting", "title": "t",
             "severity": "high", "attackPath": "p", "readyForPoc": True}]})
        result = validate_audit_output(out)
        assert result["errorCount"] == 0, result["issues"]
        assert result["warningCount"] == 0, result["issues"]


class TestReportingNoise:
    """A producer defect repeating per element must not bury a one-off (#3282)."""

    def test_repeated_issues_collapse_to_one_line_with_a_count(self):
        from audit_core.validate import format_report

        issues = [
            {"severity": "warning", "artefact": "a.json",
             "path": f"runs[0].findings[{i}].line",
             "message": f"expected a line >= 1, got {i}"}
            for i in range(303)
        ]
        issues.append({
            "severity": "error", "artefact": "b.json", "path": "x.y",
            "message": "a genuine one-off cross-phase failure",
        })
        text = format_report({
            "artefactsPresent": 73, "artefactsExpected": 108,
            "errorCount": 1, "warningCount": 303, "issues": issues,
        })
        assert "[x303]" in text
        assert "a genuine one-off cross-phase failure" in text
        # 303 identical warnings must not cost 303 lines.
        assert len(text.splitlines()) < 15, text

    def test_zero_artefacts_is_not_a_clean_bill_of_health(self):
        from audit_core.validate import format_report

        text = format_report({
            "artefactsPresent": 0, "artefactsExpected": 108,
            "errorCount": 0, "warningCount": 0, "issues": [],
        })
        assert "nothing was validated" in text
        assert "No schema or cross-phase issues found" not in text


class TestAnalyzerSeverityVocabulary:
    """validate must accept the vocabulary the p3 analyzers normalise to."""

    def test_informational_and_critical_are_accepted(self, tmp_path):
        out = _init(tmp_path)
        TestPhase3Invariants()._sa(out, [
            {"detector": "d", "severity": sev, "file": "src/V.sol",
             "line": 3, "description": "x"}
            for sev in ("Informational", "Critical", "informational")
        ])
        errs = [i for i in validate_audit_output(out)["issues"]
                if i["severity"] == "error" and i["path"].endswith(".severity")]
        assert not errs, errs

    def test_a_genuinely_bogus_severity_is_still_an_error(self, tmp_path):
        out = _init(tmp_path)
        TestPhase3Invariants()._sa(out, [
            {"detector": "d", "severity": "catastrophic", "file": "src/V.sol",
             "line": 3, "description": "x"}])
        assert any(i["path"].endswith(".severity")
                   for i in validate_audit_output(out)["issues"]
                   if i["severity"] == "error")


class TestTheGradedLedgerIsChecked:
    """#3447 — `validate` never opened `p7_severity_triage/`, so the artifact
    p8, the SARIF export, `doctor` and the p9 fix set all consume was the one
    findings ledger with no element-level check."""

    def _run(self, tmp_path, findings):
        p7 = tmp_path / "p7_severity_triage"
        p7.mkdir(parents=True, exist_ok=True)
        (p7 / "triaged-findings.json").write_text(
            json.dumps({"findings": findings}))
        return validate_audit_output(tmp_path)

    def test_an_offladder_severity_errors(self, tmp_path):
        """A label no producer writes is still an error."""
        res = self._run(tmp_path, [{"id": "F-1", "severity": "spicy"}])
        assert any("invalid severity" in i["message"]
                   and "triaged-findings" in i["artefact"]
                   for i in res["issues"])

    def test_a_label_the_framework_itself_writes_is_accepted(self, tmp_path):
        """#3610 — `severity_triage` maps sub-Medium to `qa` on Code4rena and
        CodeHawks and to `invalid` on Sherlock, by construction; the p5
        orphan-violation path writes `undetermined` for a counterexample the
        harness graded with nothing. This enum was the only place in the
        codebase that had not been told they exist, so a clean Code4rena run
        failed its own validator 192 times — 180 of them on its own output. A
        gate that fails that often on a clean run stops being read."""
        for label in ("qa", "gas", "invalid", "undetermined"):
            res = self._run(tmp_path, [{"id": "F-1", "severity": label}])
            assert not any(
                "invalid severity" in i["message"] for i in res["issues"]
            ), label

    def test_an_offladder_final_severity_errors(self, tmp_path):
        res = self._run(tmp_path, [{"id": "F-1", "finalSeverity": "spicy"}])
        assert any("invalid finalSeverity" in i["message"] for i in res["issues"])

    def test_a_contradiction_between_the_two_is_flagged(self, tmp_path):
        # 38 of 102 records carried two answers; the SARIF export read the
        # stale one. (#3446)
        res = self._run(
            tmp_path, [{"id": "F-1", "severity": "low", "finalSeverity": "Critical"}])
        assert any("contradicts severity" in i["message"] for i in res["issues"])

    def test_an_agreeing_pair_is_clean(self, tmp_path):
        res = self._run(
            tmp_path, [{"id": "F-1", "severity": "critical",
                        "finalSeverity": "Critical"}])
        assert not any("triaged-findings" in i["artefact"] for i in res["issues"])

    def test_a_noncanonical_spelling_warns_rather_than_passing(self, tmp_path):
        # The check lowercased before comparing, so mixed case was invisible by
        # construction and nine spellings of five tiers passed clean. (#3450)
        res = self._run(tmp_path, [{"id": "F-1", "severity": "Info"}])
        issues = [i for i in res["issues"] if "triaged-findings" in i["artefact"]]
        assert any(i["severity"] == "warning"
                   and "canonical spelling" in i["message"] for i in issues)


# ── #3658: a correct N/A reported as a validation failure ───────────────────


def test_a_not_applicable_artifact_with_a_stamp_is_not_an_error(tmp_path):
    """The incompleteness backstop treated EVERY surviving stamp as an error,
    with no exemption. On a target with no cross-chain surface at all,
    `bridge_contracts` correctly concluded "not applicable" -- and `validate`
    reported that conclusion as a defect. The two "missing" upstream artifacts
    are missing BECAUSE the target has no cross-chain surface, which is the
    same fact that produced the N/A. An operator who sees `validate` flag a
    correct N/A learns to discount `validate`. (#3658)"""
    import json

    from audit_core.validate import _check_incompleteness_stamps

    d = tmp_path / "p5_dynamic_analysis"
    d.mkdir(parents=True)
    (d / "bridge-interface-contracts.json").write_text(json.dumps({
        "status": "not-applicable", "channel": 0, "pairs": 0, "findings": 0,
        "residualTrustAssumptions": 0,
        "skippedReason": "no cross-chain packet fields on record",
        "incomplete": {
            "phase": "bridge_contracts",
            "missingUpstream": ["p2_threat_modeling/message-lifecycle.json"],
        },
    }))
    issues = _check_incompleteness_stamps(tmp_path)
    assert not [i for i in issues if i.severity == "error"]
    assert [i.severity for i in issues] == ["info"]


def test_a_stamped_artifact_that_asserts_content_is_still_an_error(tmp_path):
    """The backstop keeps its teeth: a degraded run can be finished, but never
    reported as clean. The exemption is only for a producer that built nothing.
    """
    import json

    from audit_core.validate import _check_incompleteness_stamps

    d = tmp_path / "p5_dynamic_analysis"
    d.mkdir(parents=True)
    (d / "bridge-interface-contracts.json").write_text(json.dumps({
        "status": "not-applicable", "pairs": 0, "findings": 3,
        "incomplete": {"phase": "bridge_contracts",
                       "missingUpstream": ["p2_threat_modeling/x.json"]},
    }))
    errors = [i for i in _check_incompleteness_stamps(tmp_path)
              if i.severity == "error"]
    assert errors


def test_a_run_status_with_a_stamp_is_still_an_error(tmp_path):
    import json

    from audit_core.validate import _check_incompleteness_stamps

    d = tmp_path / "p5_dynamic_analysis"
    d.mkdir(parents=True)
    (d / "x.json").write_text(json.dumps({
        "status": "run", "pairs": 0,
        "incomplete": {"phase": "x", "missingUpstream": ["y.json"]},
    }))
    assert [i.severity for i in _check_incompleteness_stamps(tmp_path)] == ["error"]


# ── #3665: a contradiction filed against an artifact that does not exist ────


def test_a_contradiction_names_the_artifact_the_record_came_from(tmp_path):
    """`_check_claim_contradictions` reads findings from a union of three
    artifacts (p7, p6, p4) and filed every hit against a hardcoded
    `p7_severity_triage/triaged-findings.json`. On a run that has not reached
    p7 the operator gets a warning pointing at a file that does not exist,
    about a record that lives in p4 -- and the first thing an operator does is
    open the named artifact. The check is right; the attribution made it
    unactionable. (#3665)"""
    import json

    from audit_core.validate import validate_audit_output

    d = tmp_path / "p4_manual_review"
    d.mkdir(parents=True)
    (d / "findings.json").write_text(json.dumps({"findings": [{
        "id": "F-016",
        "title": "the withdraw path cannot underflow",
        "file": "contracts/V.sol", "line": 40,
        "description": "the guard makes underflow unreachable, so this is safe",
    }]}))
    (d / "refutations.json").write_text(json.dumps({"verdicts": [{
        "claimId": "F-016", "verdict": "refuted",
        "file": "contracts/V.sol", "line": 40,
        "pocStatus": "passing",
        "rationale": "the PoC reaches the path at contracts/V.sol:40",
    }]}))
    res = validate_audit_output(tmp_path)
    hits = [i for i in res["issues"]
            if str(i["path"]).startswith("contradiction[")]
    for hit in hits:
        assert hit["artefact"] != "p7_severity_triage/triaged-findings.json"
        assert (tmp_path / hit["artefact"]).exists(), hit["artefact"]


def test_no_validation_issue_names_an_absent_artifact(tmp_path):
    """The cheap general guard: an issue whose artifact is not on disk cannot
    be acted on, whatever the check that raised it."""
    import json

    from audit_core.validate import validate_audit_output

    d = tmp_path / "p4_manual_review"
    d.mkdir(parents=True)
    (d / "findings.json").write_text(json.dumps({"findings": []}))
    res = validate_audit_output(tmp_path)
    for issue in res["issues"]:
        artefact = str(issue["artefact"])
        if not artefact or "/" not in artefact:
            continue
        # A "missing artefact" issue names the file it is about, by design.
        if "not found" in str(issue["message"]) or "missing" in str(issue["message"]):
            continue
        assert (tmp_path / artefact).exists(), f"{artefact}: {issue['message']}"
