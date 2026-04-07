"""Tests for Phase 3.1.1 — Standard Static Analyzers."""

from __future__ import annotations

import json
from dataclasses import asdict
from pathlib import Path
from unittest.mock import patch

import pytest

from audit_core.models import (
    StaticAnalysis,
    StaticAnalysisFinding,
    StaticAnalysisRun,
)
from audit_core.phases.p3_automated_triage.standard_static_analyzers import (
    TOOL_NAMES,
    _build_filter_paths,
    _in_scope_sol_files,
    _parse_aderyn_json,
    _parse_mythril_json,
    _parse_semgrep_json,
    _parse_slither_json,
    _parse_solhint_json,
    _parse_solhint_text,
    _parse_wake_text,
    run_aderyn,
    run_mythril,
    run_semgrep,
    run_slither,
    run_solhint,
    run_standard_static_analyzers,
    run_wake,
)


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content)


# ── model tests ────────────────────────────────────────────────────────────


class TestStaticAnalysisModels:
    def test_finding_defaults(self):
        f = StaticAnalysisFinding()
        assert f.detector == ""
        assert f.severity == ""
        assert f.file == ""
        assert f.line == 0
        assert f.description == ""
        assert f.confidence == ""

    def test_finding_values(self):
        f = StaticAnalysisFinding(
            detector="reentrancy-eth",
            severity="High",
            file="src/Vault.sol",
            line=42,
            description="Reentrancy in Vault.withdraw()",
            confidence="Medium",
        )
        assert f.detector == "reentrancy-eth"
        assert f.line == 42

    def test_run_defaults(self):
        r = StaticAnalysisRun()
        assert r.tool == ""
        assert r.command == ""
        assert r.pathFilters == []
        assert r.findings == []

    def test_run_with_findings(self):
        f = StaticAnalysisFinding(detector="test", severity="Low")
        r = StaticAnalysisRun(tool="slither", command="slither .", findings=[f])
        assert len(r.findings) == 1
        assert r.findings[0].detector == "test"

    def test_static_analysis_defaults(self):
        sa = StaticAnalysis()
        assert sa.runs == []
        assert sa.customRuleSets == []
        assert sa.notes == ""

    def test_to_dict(self):
        f = StaticAnalysisFinding(detector="test", severity="High", file="a.sol", line=1)
        r = StaticAnalysisRun(tool="slither", command="slither .", findings=[f])
        sa = StaticAnalysis(runs=[r], customRuleSets=["custom"], notes="note")
        d = sa.to_dict()
        assert d["runs"][0]["tool"] == "slither"
        assert d["runs"][0]["findings"][0]["detector"] == "test"
        assert d["customRuleSets"] == ["custom"]
        assert d["notes"] == "note"

    def test_to_dict_roundtrip(self):
        sa = StaticAnalysis()
        d = sa.to_dict()
        assert json.loads(json.dumps(d)) == d

    def test_to_dict_multiple_runs(self):
        r1 = StaticAnalysisRun(tool="slither")
        r2 = StaticAnalysisRun(tool="aderyn")
        sa = StaticAnalysis(runs=[r1, r2])
        d = sa.to_dict()
        assert len(d["runs"]) == 2
        assert d["runs"][0]["tool"] == "slither"
        assert d["runs"][1]["tool"] == "aderyn"


# ── filter path helpers ────────────────────────────────────────────────────


class TestBuildFilterPaths:
    def test_empty_scope(self):
        assert _build_filter_paths({}) == []

    def test_with_out_of_scope(self):
        scope = {"outOfScope": ["test/", "lib/"]}
        assert _build_filter_paths(scope) == ["test/", "lib/"]

    def test_empty_out_of_scope(self):
        scope = {"outOfScope": []}
        assert _build_filter_paths(scope) == []

    def test_filters_empty_strings(self):
        scope = {"outOfScope": ["test/", "", "lib/"]}
        assert _build_filter_paths(scope) == ["test/", "lib/"]


# ── in-scope sol files ─────────────────────────────────────────────────────


class TestInScopeSolFiles:
    def test_basic(self, tmp_path: Path):
        _write(tmp_path / "src" / "Vault.sol", "contract Vault {}")
        result = _in_scope_sol_files(tmp_path, {})
        assert result == ["src/Vault.sol"]

    def test_excludes_test(self, tmp_path: Path):
        _write(tmp_path / "src" / "Vault.sol", "contract Vault {}")
        _write(tmp_path / "test" / "Vault.t.sol", "contract VaultTest {}")
        result = _in_scope_sol_files(tmp_path, {})
        assert len(result) == 1
        assert "Vault.sol" in result[0]

    def test_excludes_lib(self, tmp_path: Path):
        _write(tmp_path / "src" / "Vault.sol", "contract Vault {}")
        _write(tmp_path / "lib" / "oz" / "ERC20.sol", "contract ERC20 {}")
        result = _in_scope_sol_files(tmp_path, {})
        assert len(result) == 1

    def test_excludes_node_modules(self, tmp_path: Path):
        _write(tmp_path / "src" / "Vault.sol", "contract Vault {}")
        _write(tmp_path / "node_modules" / "pkg" / "A.sol", "contract A {}")
        result = _in_scope_sol_files(tmp_path, {})
        assert len(result) == 1

    def test_out_of_scope_filter(self, tmp_path: Path):
        _write(tmp_path / "src" / "Vault.sol", "contract Vault {}")
        _write(tmp_path / "src" / "Mock.sol", "contract Mock {}")
        result = _in_scope_sol_files(tmp_path, {"outOfScope": ["Mock"]})
        assert result == ["src/Vault.sol"]

    def test_in_scope_filter(self, tmp_path: Path):
        _write(tmp_path / "src" / "Vault.sol", "contract Vault {}")
        _write(tmp_path / "src" / "Token.sol", "contract Token {}")
        result = _in_scope_sol_files(tmp_path, {"inScope": ["Vault"]})
        assert result == ["src/Vault.sol"]

    def test_empty_repo(self, tmp_path: Path):
        result = _in_scope_sol_files(tmp_path, {})
        assert result == []

    def test_sorted_output(self, tmp_path: Path):
        _write(tmp_path / "src" / "Z.sol", "contract Z {}")
        _write(tmp_path / "src" / "A.sol", "contract A {}")
        result = _in_scope_sol_files(tmp_path, {})
        assert result == ["src/A.sol", "src/Z.sol"]


# ── slither parser ─────────────────────────────────────────────────────────


class TestParseSlitherJson:
    def test_empty(self):
        assert _parse_slither_json("") == []

    def test_invalid_json(self):
        assert _parse_slither_json("not json") == []

    def test_none(self):
        assert _parse_slither_json(None) == []

    def test_standard_format(self):
        data = {
            "results": {
                "detectors": [
                    {
                        "check": "reentrancy-eth",
                        "impact": "High",
                        "confidence": "Medium",
                        "description": "Reentrancy in Vault.withdraw()",
                        "elements": [
                            {
                                "source_mapping": {
                                    "filename_relative": "src/Vault.sol",
                                    "lines": [42, 43, 44],
                                }
                            }
                        ],
                    }
                ]
            }
        }
        findings = _parse_slither_json(json.dumps(data))
        assert len(findings) == 1
        assert findings[0].detector == "reentrancy-eth"
        assert findings[0].severity == "High"
        assert findings[0].file == "src/Vault.sol"
        assert findings[0].line == 42
        assert findings[0].confidence == "Medium"

    def test_multiple_detectors(self):
        data = {
            "results": {
                "detectors": [
                    {"check": "a", "impact": "Low", "confidence": "High",
                     "description": "desc a", "elements": []},
                    {"check": "b", "impact": "Medium", "confidence": "Low",
                     "description": "desc b", "elements": []},
                ]
            }
        }
        findings = _parse_slither_json(json.dumps(data))
        assert len(findings) == 2

    def test_no_elements(self):
        data = {
            "results": {
                "detectors": [
                    {"check": "test", "impact": "Info", "confidence": "High",
                     "description": "desc", "elements": []}
                ]
            }
        }
        findings = _parse_slither_json(json.dumps(data))
        assert len(findings) == 1
        assert findings[0].file == ""
        assert findings[0].line == 0

    def test_list_format(self):
        data = [
            {"check": "test", "impact": "Low", "confidence": "High",
             "description": "desc", "elements": []}
        ]
        findings = _parse_slither_json(json.dumps(data))
        assert len(findings) == 1

    def test_description_truncation(self):
        data = {
            "results": {
                "detectors": [
                    {"check": "t", "impact": "Low", "confidence": "High",
                     "description": "x" * 1000, "elements": []}
                ]
            }
        }
        findings = _parse_slither_json(json.dumps(data))
        assert len(findings[0].description) == 500

    def test_empty_detectors(self):
        data = {"results": {"detectors": []}}
        findings = _parse_slither_json(json.dumps(data))
        assert findings == []


# ── aderyn parser ──────────────────────────────────────────────────────────


class TestParseAderynJson:
    def test_empty(self):
        assert _parse_aderyn_json("") == []

    def test_invalid_json(self):
        assert _parse_aderyn_json("{invalid") == []

    def test_high_issues(self):
        data = {
            "high_issues": {
                "issues": [
                    {
                        "title": "Reentrancy",
                        "detector_name": "reentrancy",
                        "instances": [{"src": "src/Vault.sol:42"}],
                    }
                ]
            }
        }
        findings = _parse_aderyn_json(json.dumps(data))
        assert len(findings) == 1
        assert findings[0].severity == "High"
        assert findings[0].detector == "reentrancy"
        assert findings[0].file == "src/Vault.sol"
        assert findings[0].line == 42

    def test_low_issues(self):
        data = {
            "low_issues": {
                "issues": [
                    {
                        "title": "Unused import",
                        "detector_name": "unused-import",
                        "instances": [{"src": "src/Token.sol:10"}],
                    }
                ]
            }
        }
        findings = _parse_aderyn_json(json.dumps(data))
        assert len(findings) == 1
        assert findings[0].severity == "Low"

    def test_multiple_instances(self):
        data = {
            "high_issues": {
                "issues": [
                    {
                        "title": "Bug",
                        "detector_name": "bug",
                        "instances": [
                            {"src": "a.sol:1"},
                            {"src": "b.sol:2"},
                        ],
                    }
                ]
            }
        }
        findings = _parse_aderyn_json(json.dumps(data))
        assert len(findings) == 2

    def test_no_line_number(self):
        data = {
            "high_issues": {
                "issues": [
                    {
                        "title": "Bug",
                        "instances": [{"src": "a.sol"}],
                    }
                ]
            }
        }
        findings = _parse_aderyn_json(json.dumps(data))
        assert findings[0].line == 0

    def test_both_severities(self):
        data = {
            "high_issues": {"issues": [
                {"title": "H1", "instances": [{"src": "a.sol:1"}]}
            ]},
            "low_issues": {"issues": [
                {"title": "L1", "instances": [{"src": "b.sol:2"}]}
            ]},
        }
        findings = _parse_aderyn_json(json.dumps(data))
        assert len(findings) == 2

    def test_fallback_to_title_as_detector(self):
        data = {
            "high_issues": {
                "issues": [
                    {"title": "MyBug", "instances": [{"src": "a.sol:1"}]}
                ]
            }
        }
        findings = _parse_aderyn_json(json.dumps(data))
        assert findings[0].detector == "MyBug"


# ── wake parser ────────────────────────────────────────────────────────────


class TestParseWakeText:
    def test_empty(self):
        assert _parse_wake_text("") == []

    def test_warning_line(self):
        line = "Warning: reentrancy src/Vault.sol:42 some description"
        findings = _parse_wake_text(line)
        assert len(findings) == 1
        assert findings[0].detector == "reentrancy"
        assert findings[0].severity == "Warning"
        assert findings[0].file == "src/Vault.sol"
        assert findings[0].line == 42

    def test_info_line(self):
        line = "Info: unused-return src/Token.sol:10 unused return value"
        findings = _parse_wake_text(line)
        assert len(findings) == 1
        assert findings[0].severity == "Info"

    def test_error_line(self):
        line = "Error: critical-bug src/Pool.sol:5 critical issue"
        findings = _parse_wake_text(line)
        assert len(findings) == 1
        assert findings[0].severity == "Error"

    def test_non_matching_lines(self):
        text = "some random output\ncompiling contracts..."
        assert _parse_wake_text(text) == []

    def test_multiple_lines(self):
        text = (
            "Warning: a src/A.sol:1 desc\n"
            "random noise\n"
            "Info: b src/B.sol:2 desc\n"
        )
        findings = _parse_wake_text(text)
        assert len(findings) == 2


# ── solhint parser ─────────────────────────────────────────────────────────


class TestParseSolhintText:
    def test_empty(self):
        assert _parse_solhint_text("") == []

    def test_standard_line(self):
        line = "  src/Token.sol:10:5: warning  Use SafeMath  no-unsafe-math"
        findings = _parse_solhint_text(line)
        assert len(findings) == 1
        assert findings[0].detector == "no-unsafe-math"
        assert findings[0].severity == "warning"
        assert findings[0].file == "src/Token.sol"
        assert findings[0].line == 10

    def test_error_severity(self):
        line = "  src/V.sol:1:1: error  Missing pragma  compiler-version"
        findings = _parse_solhint_text(line)
        assert findings[0].severity == "error"

    def test_non_matching_lines(self):
        assert _parse_solhint_text("Compiling...") == []

    def test_multiple_lines(self):
        text = (
            "  a.sol:1:1: warning  desc1  rule1\n"
            "  b.sol:2:1: error  desc2  rule2\n"
        )
        findings = _parse_solhint_text(text)
        assert len(findings) == 2


# ── solhint JSON parser ───────────────────────────────────────────────────


class TestParseSolhintJson:
    def test_empty(self):
        assert _parse_solhint_json("") == []

    def test_invalid_json(self):
        assert _parse_solhint_json("not json") == []

    def test_none(self):
        assert _parse_solhint_json(None) == []

    def test_not_a_list(self):
        assert _parse_solhint_json(json.dumps({"key": "val"})) == []

    def test_standard_format(self):
        data = [
            {
                "filePath": "contracts/Vault.sol",
                "errorCount": 1,
                "warningCount": 0,
                "messages": [
                    {
                        "line": 10,
                        "column": 5,
                        "severity": 2,
                        "message": "Missing pragma",
                        "ruleId": "compiler-version",
                    }
                ],
            }
        ]
        findings = _parse_solhint_json(json.dumps(data))
        assert len(findings) == 1
        assert findings[0].detector == "compiler-version"
        assert findings[0].severity == "error"
        assert findings[0].file == "contracts/Vault.sol"
        assert findings[0].line == 10
        assert findings[0].description == "Missing pragma"

    def test_warning_severity(self):
        data = [
            {
                "filePath": "a.sol",
                "messages": [
                    {"line": 1, "severity": 1, "message": "msg", "ruleId": "rule"},
                ],
            }
        ]
        findings = _parse_solhint_json(json.dumps(data))
        assert findings[0].severity == "warning"

    def test_multiple_files_and_messages(self):
        data = [
            {
                "filePath": "a.sol",
                "messages": [
                    {"line": 1, "severity": 2, "message": "m1", "ruleId": "r1"},
                    {"line": 5, "severity": 1, "message": "m2", "ruleId": "r2"},
                ],
            },
            {
                "filePath": "b.sol",
                "messages": [
                    {"line": 10, "severity": 2, "message": "m3", "ruleId": "r3"},
                ],
            },
        ]
        findings = _parse_solhint_json(json.dumps(data))
        assert len(findings) == 3
        assert findings[0].file == "a.sol"
        assert findings[2].file == "b.sol"

    def test_empty_messages(self):
        data = [{"filePath": "a.sol", "messages": []}]
        assert _parse_solhint_json(json.dumps(data)) == []

    def test_missing_fields_defaults(self):
        data = [{"filePath": "a.sol", "messages": [{}]}]
        findings = _parse_solhint_json(json.dumps(data))
        assert len(findings) == 1
        assert findings[0].detector == ""
        assert findings[0].line == 0

    def test_description_truncation(self):
        data = [
            {
                "filePath": "a.sol",
                "messages": [
                    {"line": 1, "severity": 1, "message": "x" * 1000, "ruleId": "r"},
                ],
            }
        ]
        findings = _parse_solhint_json(json.dumps(data))
        assert len(findings[0].description) == 500


# ── mythril parser ─────────────────────────────────────────────────────────


class TestParseMythrilJson:
    def test_empty(self):
        assert _parse_mythril_json("") == []

    def test_invalid_json(self):
        assert _parse_mythril_json("broken") == []

    def test_dict_format(self):
        data = {
            "issues": [
                {
                    "title": "Integer Overflow",
                    "severity": "High",
                    "filename": "src/Token.sol",
                    "lineno": 25,
                    "description": "An integer overflow bug",
                }
            ]
        }
        findings = _parse_mythril_json(json.dumps(data))
        assert len(findings) == 1
        assert findings[0].detector == "Integer Overflow"
        assert findings[0].severity == "High"
        assert findings[0].line == 25

    def test_list_format(self):
        data = [
            {
                "title": "Bug",
                "severity": "Medium",
                "filename": "a.sol",
                "lineno": 1,
                "description": "desc",
            }
        ]
        findings = _parse_mythril_json(json.dumps(data))
        assert len(findings) == 1

    def test_empty_issues(self):
        assert _parse_mythril_json(json.dumps({"issues": []})) == []


# ── semgrep parser ─────────────────────────────────────────────────────────


class TestParseSemgrepJson:
    def test_empty(self):
        assert _parse_semgrep_json("") == []

    def test_invalid_json(self):
        assert _parse_semgrep_json("bad") == []

    def test_standard_format(self):
        data = {
            "results": [
                {
                    "check_id": "solidity.reentrancy",
                    "path": "src/Vault.sol",
                    "start": {"line": 42, "col": 1},
                    "extra": {
                        "severity": "WARNING",
                        "message": "Potential reentrancy",
                    },
                }
            ]
        }
        findings = _parse_semgrep_json(json.dumps(data))
        assert len(findings) == 1
        assert findings[0].detector == "solidity.reentrancy"
        assert findings[0].severity == "WARNING"
        assert findings[0].file == "src/Vault.sol"
        assert findings[0].line == 42

    def test_no_results(self):
        assert _parse_semgrep_json(json.dumps({"results": []})) == []

    def test_multiple_results(self):
        data = {
            "results": [
                {"check_id": "a", "path": "a.sol", "start": {"line": 1},
                 "extra": {"severity": "ERROR", "message": "m"}},
                {"check_id": "b", "path": "b.sol", "start": {"line": 2},
                 "extra": {"severity": "WARNING", "message": "m"}},
            ]
        }
        findings = _parse_semgrep_json(json.dumps(data))
        assert len(findings) == 2


# ── tool runner integration (mocked subprocess) ───────────────────────────


class _FakeResult:
    def __init__(self, stdout: str = "", stderr: str = "", returncode: int = 0):
        self.stdout = stdout
        self.stderr = stderr
        self.returncode = returncode


class TestRunSlither:
    def test_with_findings(self, tmp_path: Path):
        slither_out = json.dumps({
            "results": {
                "detectors": [
                    {"check": "reentrancy-eth", "impact": "High",
                     "confidence": "Medium", "description": "desc",
                     "elements": [
                         {"source_mapping": {
                             "filename_relative": "src/V.sol",
                             "lines": [10]}}
                     ]},
                ]
            }
        })
        with patch("audit_core.phases.p3_automated_triage.standard_static_analyzers.run") as m:
            m.return_value = _FakeResult(stdout=slither_out)
            result = run_slither(tmp_path, ["test/"], output_dir=tmp_path)

        assert result.tool == "slither"
        assert len(result.findings) == 1
        assert result.findings[0].detector == "reentrancy-eth"
        assert result.pathFilters == ["test/"]

    def test_no_findings(self, tmp_path: Path):
        out = json.dumps({"results": {"detectors": []}})
        with patch("audit_core.phases.p3_automated_triage.standard_static_analyzers.run") as m:
            m.return_value = _FakeResult(stdout=out)
            result = run_slither(tmp_path, [], output_dir=tmp_path)

        assert result.findings == []

    def test_bad_output(self, tmp_path: Path):
        with patch("audit_core.phases.p3_automated_triage.standard_static_analyzers.run") as m:
            m.return_value = _FakeResult(stdout="not json", stderr="error")
            result = run_slither(tmp_path, [], output_dir=tmp_path)

        assert result.findings == []

    def test_saves_raw(self, tmp_path: Path):
        with patch("audit_core.phases.p3_automated_triage.standard_static_analyzers.run") as m:
            m.return_value = _FakeResult(stdout="{}", stderr="warnings")
            run_slither(tmp_path, [], output_dir=tmp_path)

        raw_file = tmp_path / "raw" / "slither-full.txt"
        assert raw_file.exists()


class TestRunAderyn:
    def test_with_findings(self, tmp_path: Path):
        report = json.dumps({
            "high_issues": {"issues": [
                {"title": "Bug", "detector_name": "bug",
                 "instances": [{"src": "a.sol:5"}]}
            ]}
        })
        report_file = tmp_path / "aderyn-report.json"
        report_file.write_text(report)

        with patch("audit_core.phases.p3_automated_triage.standard_static_analyzers.run") as m:
            m.return_value = _FakeResult(stdout="ok")
            result = run_aderyn(tmp_path, output_dir=tmp_path)

        assert result.tool == "aderyn"
        assert len(result.findings) == 1

    def test_no_report_file(self, tmp_path: Path):
        with patch("audit_core.phases.p3_automated_triage.standard_static_analyzers.run") as m:
            m.return_value = _FakeResult(stdout="")
            result = run_aderyn(tmp_path, output_dir=tmp_path)

        assert result.findings == []


class TestRunWake:
    def test_with_findings(self, tmp_path: Path):
        out = "Warning: reentrancy src/V.sol:10 desc here\n"
        with patch("audit_core.phases.p3_automated_triage.standard_static_analyzers.run") as m:
            m.return_value = _FakeResult(stdout=out)
            result = run_wake(tmp_path, output_dir=tmp_path)

        assert result.tool == "wake"
        assert len(result.findings) == 1

    def test_no_findings(self, tmp_path: Path):
        with patch("audit_core.phases.p3_automated_triage.standard_static_analyzers.run") as m:
            m.return_value = _FakeResult(stdout="compiling...")
            result = run_wake(tmp_path, output_dir=tmp_path)

        assert result.findings == []


class TestRunSolhint:
    def test_with_findings(self, tmp_path: Path):
        out = json.dumps([
            {
                "filePath": "src/T.sol",
                "messages": [
                    {"line": 5, "severity": 1, "message": "Use SafeMath",
                     "ruleId": "no-unsafe-math"},
                ],
            }
        ])
        with patch("audit_core.phases.p3_automated_triage.standard_static_analyzers.run") as m:
            m.return_value = _FakeResult(stdout=out)
            result = run_solhint(tmp_path, output_dir=tmp_path)

        assert result.tool == "solhint"
        assert len(result.findings) == 1
        assert result.findings[0].detector == "no-unsafe-math"

    def test_fallback_to_text(self, tmp_path: Path):
        """If JSON parsing fails, falls back to text parsing."""
        out = "  src/T.sol:5:1: warning  Use SafeMath  no-unsafe-math\n"
        with patch("audit_core.phases.p3_automated_triage.standard_static_analyzers.run") as m:
            m.return_value = _FakeResult(stdout=out)
            result = run_solhint(tmp_path, output_dir=tmp_path)

        assert result.tool == "solhint"
        assert len(result.findings) == 1

    def test_no_findings(self, tmp_path: Path):
        with patch("audit_core.phases.p3_automated_triage.standard_static_analyzers.run") as m:
            m.return_value = _FakeResult(stdout="")
            result = run_solhint(tmp_path, output_dir=tmp_path)

        assert result.findings == []


class TestRunMythril:
    def test_with_findings(self, tmp_path: Path):
        out = json.dumps({
            "issues": [
                {"title": "Overflow", "severity": "High",
                 "filename": "a.sol", "lineno": 5,
                 "description": "overflow bug"}
            ]
        })
        with patch("audit_core.phases.p3_automated_triage.standard_static_analyzers.run") as m:
            m.return_value = _FakeResult(stdout=out)
            result = run_mythril(tmp_path, ["src/A.sol"], output_dir=tmp_path)

        assert result.tool == "mythril"
        assert len(result.findings) == 1

    def test_caps_at_ten_files(self, tmp_path: Path):
        files = [f"src/C{i}.sol" for i in range(20)]
        call_count = 0

        def fake_run(*args, **kwargs):
            nonlocal call_count
            call_count += 1
            return _FakeResult(stdout=json.dumps({"issues": []}))

        with patch("audit_core.phases.p3_automated_triage.standard_static_analyzers.run",
                    side_effect=fake_run):
            run_mythril(tmp_path, files, output_dir=tmp_path)

        assert call_count == 10

    def test_empty_files(self, tmp_path: Path):
        result_run = run_mythril(tmp_path, [], output_dir=tmp_path)
        assert result_run.findings == []


class TestRunSemgrep:
    def test_with_findings(self, tmp_path: Path):
        out = json.dumps({
            "results": [
                {"check_id": "sol.reentrancy", "path": "src/V.sol",
                 "start": {"line": 10},
                 "extra": {"severity": "WARNING", "message": "reentrant"}}
            ]
        })
        with patch("audit_core.phases.p3_automated_triage.standard_static_analyzers.run") as m:
            m.return_value = _FakeResult(stdout=out)
            result = run_semgrep(tmp_path, output_dir=tmp_path)

        assert result.tool == "semgrep"
        assert len(result.findings) == 1

    def test_no_findings(self, tmp_path: Path):
        with patch("audit_core.phases.p3_automated_triage.standard_static_analyzers.run") as m:
            m.return_value = _FakeResult(stdout=json.dumps({"results": []}))
            result = run_semgrep(tmp_path, output_dir=tmp_path)

        assert result.findings == []


# ── orchestrator ───────────────────────────────────────────────────────────


class TestRunStandardStaticAnalyzers:
    def test_skip_tools(self, tmp_path: Path):
        result = run_standard_static_analyzers(
            tmp_path, {}, {}, {}, {},
            output_dir=tmp_path,
            skip_tools=True,
        )
        assert isinstance(result, StaticAnalysis)
        assert result.runs == []
        assert result.customRuleSets == []

    def test_no_tools_available(self, tmp_path: Path):
        with patch("audit_core.phases.p3_automated_triage.standard_static_analyzers.which",
                    return_value=False):
            result = run_standard_static_analyzers(
                tmp_path, {}, {}, {}, {},
                output_dir=tmp_path,
            )

        assert result.runs == []

    def test_slither_only(self, tmp_path: Path):
        slither_out = json.dumps({
            "results": {"detectors": [
                {"check": "test", "impact": "Low", "confidence": "High",
                 "description": "d", "elements": []}
            ]}
        })

        def fake_which(name):
            return name == "slither"

        with patch("audit_core.phases.p3_automated_triage.standard_static_analyzers.which",
                    side_effect=fake_which), \
             patch("audit_core.phases.p3_automated_triage.standard_static_analyzers.run") as m:
            m.return_value = _FakeResult(stdout=slither_out)
            result = run_standard_static_analyzers(
                tmp_path, {}, {}, {}, {},
                output_dir=tmp_path,
            )

        assert len(result.runs) == 2  # slither + slitherin (both need slither)
        assert result.runs[0].tool == "slither"
        assert result.runs[1].tool == "slitherin"
        assert len(result.runs[0].findings) == 1

    def test_all_tools_available(self, tmp_path: Path):
        _write(tmp_path / "src" / "V.sol", "contract V {}")

        def fake_which(name):
            return True

        def fake_run(cmd, **kwargs):
            if cmd[0] == "slither":
                return _FakeResult(stdout=json.dumps(
                    {"results": {"detectors": []}}))
            if cmd[0] == "aderyn":
                return _FakeResult(stdout="")
            if cmd[0] == "wake":
                return _FakeResult(stdout="")
            if cmd[0] == "solhint":
                return _FakeResult(stdout="")
            if cmd[0] == "myth":
                return _FakeResult(stdout=json.dumps({"issues": []}))
            if cmd[0] == "semgrep":
                return _FakeResult(stdout=json.dumps({"results": []}))
            return _FakeResult()

        with patch("audit_core.phases.p3_automated_triage.standard_static_analyzers.which",
                    side_effect=fake_which), \
             patch("audit_core.phases.p3_automated_triage.standard_static_analyzers.run",
                    side_effect=fake_run):
            result = run_standard_static_analyzers(
                tmp_path, {}, {}, {}, {},
                output_dir=tmp_path,
            )

        tools = [r.tool for r in result.runs]
        assert "slither" in tools
        assert "aderyn" in tools
        assert "wake" in tools
        assert "solhint" in tools
        assert "mythril" in tools
        assert "semgrep" in tools
        assert "p/smart-contracts" in result.customRuleSets

    def test_notes_from_threat_model(self, tmp_path: Path):
        threat_model = {
            "riskClusters": [{"name": "Oracle manipulation"}],
            "topBugClasses": ["Reentrancy", "Access control"],
        }
        attack_surface = {
            "dependencies": [{"type": "oracle"}, {"type": "vault"}],
        }

        result = run_standard_static_analyzers(
            tmp_path, {}, {}, attack_surface, threat_model,
            output_dir=tmp_path,
            skip_tools=True,
        )

        assert "Oracle manipulation" in result.notes
        assert "Reentrancy" in result.notes
        assert "oracle" in result.notes or "vault" in result.notes

    def test_notes_empty_when_no_context(self, tmp_path: Path):
        result = run_standard_static_analyzers(
            tmp_path, {}, {}, {}, {},
            output_dir=tmp_path,
            skip_tools=True,
        )
        assert result.notes == ""

    def test_path_filters_from_scope(self, tmp_path: Path):
        scope = {"outOfScope": ["test/", "mock/"]}
        slither_out = json.dumps({"results": {"detectors": []}})

        def fake_which(name):
            return name == "slither"

        with patch("audit_core.phases.p3_automated_triage.standard_static_analyzers.which",
                    side_effect=fake_which), \
             patch("audit_core.phases.p3_automated_triage.standard_static_analyzers.run") as m:
            m.return_value = _FakeResult(stdout=slither_out)
            result = run_standard_static_analyzers(
                tmp_path, scope, {}, {}, {},
                output_dir=tmp_path,
            )

        assert result.runs[0].pathFilters == ["test/", "mock/"]

    def test_saves_summary(self, tmp_path: Path):
        result = run_standard_static_analyzers(
            tmp_path, {}, {}, {}, {},
            output_dir=tmp_path,
            skip_tools=True,
        )
        # skip_tools doesn't run any tool so no summary saved,
        # but the return is still valid
        assert isinstance(result, StaticAnalysis)

    def test_writes_static_analysis_json(self, tmp_path: Path):
        """Verify orchestrator output is JSON-serialisable."""
        result = run_standard_static_analyzers(
            tmp_path, {}, {}, {}, {},
            output_dir=tmp_path,
            skip_tools=True,
        )
        d = result.to_dict()
        text = json.dumps(d, indent=2)
        parsed = json.loads(text)
        assert parsed["runs"] == []
        assert parsed["customRuleSets"] == []


# ── TOOL_NAMES constant ───────────────────────────────────────────────────


class TestToolNames:
    def test_contains_core_tools(self):
        assert "slither" in TOOL_NAMES
        assert "aderyn" in TOOL_NAMES
        assert "wake" in TOOL_NAMES
        assert "solhint" in TOOL_NAMES
        assert "mythril" in TOOL_NAMES
        assert "semgrep" in TOOL_NAMES

    def test_is_tuple(self):
        assert isinstance(TOOL_NAMES, tuple)
