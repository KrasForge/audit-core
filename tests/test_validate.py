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
        assert result["artefactsPresent"] == result["artefactsExpected"]
        assert result["artefactsPresent"] > 0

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
                   "findings", [{"id": "F-1", "poc": {"file": "t.sol"}}]))
        result = validate_audit_output(out)
        assert result["errorCount"] == 0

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
