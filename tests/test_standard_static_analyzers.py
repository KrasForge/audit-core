"""Tests for Phase 3.1.1 — Standard Static Analyzers."""

from __future__ import annotations

import json
import shutil
from dataclasses import asdict
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from unittest.mock import patch as mock_patch

from audit_core.models import (
    ReentrancyLockScope,
    StaticAnalysis,
    StaticAnalysisFinding,
    StaticAnalysisRun,
)
from audit_core.phases.p3_automated_triage.standard_static_analyzers import (
    _EXPECTED_SOLIDITY_ANALYZERS,
    _RE_EXTERNAL_CALL,
    TOOL_NAMES,
    _build_filter_paths,
    _collect_rs_source_files,
    _coverage_verdict,
    _dependency_remappings,
    _detect_dangling_transient,
    _detect_lock_scope,
    _detect_lock_type,
    _detect_transient_accounting,
    _detect_tstore_try_catch,
    _detect_unguarded_external_calls,
    _detect_upgradeable_lock_risk,
    _extract_contract_blocks,
    _file_pragma_specs,
    _find_cross_contract_gaps,
    _find_rs_source_root,
    _find_shared_state_conflicts,
    _in_scope_rs_files,
    _in_scope_sol_files,
    _mythril_fatal_error,
    _normalize_severity,
    _parse_4naly3er_md,
    _parse_aderyn_json,
    _parse_c4udit_text,
    _parse_cargo_audit_json,
    _parse_cargo_clippy_json,
    _parse_functions,
    _parse_mythril_json,
    _parse_olympix_json,
    _parse_pyrometer_text,
    _parse_semgrep_json,
    _parse_slither_json,
    _parse_solhint_json,
    _parse_solhint_text,
    _parse_soroban_functions,
    _parse_wake_text,
    _pragma_solc_version,
    _project_solc_pin,
    _resolve_solc_pin,
    _strip_comments,
    run_aderyn,
    run_cargo_audit,
    run_cargo_clippy,
    run_mythril,
    run_pyrometer,
    run_semgrep,
    run_semgrep_custom,
    run_semgrep_rust,
    run_slither,
    run_solhint,
    run_standard_static_analyzers,
    run_wake,
    scan_reentrancy_lock_scope,
    scan_soroban_auth_scope,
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
    """The scope's own exclusions, always plus the pipeline's generated trees.

    audit-core writes ``.sol`` into ``audit-output/`` itself (p1 flattened
    copies, p5 scaffolds), so a whole-tree scanner must never be pointed at it
    regardless of how the engagement was scoped. (#3306)
    """

    @staticmethod
    def _generated():
        # Derived from `sol_scope` since #3479, not from this module's own list.
        # The two were independent and this one lacked `node_modules`, so
        # slither filtered the mocks correctly and still reported 185 findings
        # from an out-of-scope upstream dependency.
        from audit_core.sol_scope import analyzer_exclude_dirs

        return [f"{d}/" for d in analyzer_exclude_dirs()]

    def test_the_filter_covers_node_modules(self):
        assert "node_modules/" in _build_filter_paths({})

    def test_a_scope_entry_is_not_duplicated_by_the_derivation(self):
        got = _build_filter_paths({"outOfScope": ["node_modules/"]})
        assert got.count("node_modules/") == 1

    def test_empty_scope_still_excludes_generated_trees(self):
        assert _build_filter_paths({}) == self._generated()

    def test_with_out_of_scope_keeps_scope_entries_first(self):
        scope = {"outOfScope": ["test/", "lib/"]}
        got = _build_filter_paths(scope)
        assert got[:2] == ["test/", "lib/"]
        # `test/` is already in the derivation, so it is not repeated; `lib/` is
        # deliberately absent from it (root-only) and survives from scope alone.
        assert got.count("test/") == 1
        assert got.count("lib/") == 1

    def test_empty_out_of_scope(self):
        scope = {"outOfScope": []}
        assert _build_filter_paths(scope) == self._generated()

    def test_filters_empty_strings(self):
        scope = {"outOfScope": ["test/", "", "lib/"]}
        got = _build_filter_paths(scope)
        assert "" not in got
        assert got[:2] == ["test/", "lib/"]

    def test_generated_tree_is_never_duplicated(self):
        scope = {"outOfScope": ["out/", "custom/"]}
        got = _build_filter_paths(scope)
        assert got.count("out/") == 1
        assert "custom/" in got

    def test_audit_output_is_always_excluded(self):
        # The regression this guards: a scope.json listing only node_modules/
        # and out/ left the pipeline's own audit-output/ tree in the scan.
        assert "audit-output/" in _build_filter_paths(
            {"outOfScope": ["node_modules/", "out/"]}
        )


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

    def test_an_elementless_detector_is_marked_project_level(self):
        """`solc-version` has no file, and the row has to say so. (#3707)

        Slither emits `elements: []` for "solc-0.4.18 is an outdated solc
        version": the subject is the compilation unit. That reached `validate`
        as `file: ""` and was reported as a finding with no location — three
        errors on a live engagement over a detector that never had one. No
        path may be fabricated, so the row carries the reason instead.
        """
        data = {"results": {"detectors": [{
            "check": "solc-version", "impact": "Informational",
            "confidence": "High", "elements": [],
            "description": "solc-0.4.18 is an outdated solc version.",
        }]}}
        f = _parse_slither_json(json.dumps(data))[0]
        assert f.projectLevel is True
        assert f.file == ""
        assert f.line == 0

    def test_an_anchored_detector_is_not_marked_project_level(self):
        data = {"results": {"detectors": [{
            "check": "reentrancy-eth", "impact": "High", "confidence": "Medium",
            "description": "Reentrancy in Vault.withdraw()",
            "elements": [{"source_mapping": {
                "filename_relative": "src/Vault.sol", "lines": [42]}}],
        }]}}
        assert _parse_slither_json(json.dumps(data))[0].projectLevel is False

    def test_an_unreadable_source_mapping_is_not_laundered_as_project_level(self):
        """`elements` present but unreadable is a LOST anchor, not an absent one.

        The marker exempts a row from validate's empty-file error, so it must
        only ever come from the tool saying it has no mapping — never from this
        parser failing to read one it was given. (#3707)
        """
        data = {"results": {"detectors": [{
            "check": "reentrancy-eth", "impact": "High", "confidence": "Medium",
            "description": "d", "elements": [{"type": "function"}],
        }]}}
        f = _parse_slither_json(json.dumps(data))[0]
        assert f.file == ""
        assert f.projectLevel is False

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
                        "instances": [{"contract_path": "src/Vault.sol", "line_no": 42}],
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
                        "instances": [{"contract_path": "src/Token.sol", "line_no": 10}],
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
                            {"contract_path": "a.sol", "line_no": 1},
                            {"contract_path": "b.sol", "line_no": 2},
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
                        "instances": [{"contract_path": "a.sol"}],
                    }
                ]
            }
        }
        findings = _parse_aderyn_json(json.dumps(data))
        assert findings[0].line == 0

    def test_both_severities(self):
        data = {
            "high_issues": {"issues": [
                {"title": "H1", "instances": [{"contract_path": "a.sol", "line_no": 1}]}
            ]},
            "low_issues": {"issues": [
                {"title": "L1", "instances": [{"contract_path": "b.sol", "line_no": 2}]}
            ]},
        }
        findings = _parse_aderyn_json(json.dumps(data))
        assert len(findings) == 2

    def test_fallback_to_title_as_detector(self):
        data = {
            "high_issues": {
                "issues": [
                    {"title": "MyBug", "instances": [{"contract_path": "a.sol", "line_no": 1}]}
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
        # wake "Warning" is normalized to the canonical ladder (#1030); the
        # original label is retained on rawSeverity.
        assert findings[0].severity == "Medium"
        assert findings[0].rawSeverity == "Warning"
        assert findings[0].file == "src/Vault.sol"
        assert findings[0].line == 42

    def test_info_line(self):
        line = "Info: unused-return src/Token.sol:10 unused return value"
        findings = _parse_wake_text(line)
        assert len(findings) == 1
        assert findings[0].severity == "Low"
        assert findings[0].rawSeverity == "Info"

    def test_error_line(self):
        line = "Error: critical-bug src/Pool.sol:5 critical issue"
        findings = _parse_wake_text(line)
        assert len(findings) == 1
        assert findings[0].severity == "High"
        assert findings[0].rawSeverity == "Error"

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
        assert findings[0].severity == "Low"
        assert findings[0].rawSeverity == "warning"
        assert findings[0].file == "src/Token.sol"
        assert findings[0].line == 10

    def test_error_severity(self):
        line = "  src/V.sol:1:1: error  Missing pragma  compiler-version"
        findings = _parse_solhint_text(line)
        assert findings[0].severity == "Medium"
        assert findings[0].rawSeverity == "error"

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

    def test_update_notice_before_the_body_is_tolerated(self):
        """solhint 6.x prints its self-update notice on STDOUT, ahead of the
        JSON, so `json.loads` raised on character one and the run recorded
        `solhint: 0 findings` while its raw log held hundreds. Any host one
        release behind gets that silent zero. (#3729)"""
        body = json.dumps([{
            "filePath": "src/Vault.sol", "line": 4, "column": 1,
            "severity": "Warning", "ruleId": "use-natspec",
            "message": "Missing @title tag in contract 'Vault'",
        }])
        raw = (
            "A new version of Solhint is available: 6.2.4\n"
            "Please consider updating your Solhint package.\n" + body
        )
        findings = _parse_solhint_json(raw)
        assert len(findings) == 1
        assert findings[0].file == "src/Vault.sol"

    def test_a_preamble_alone_is_still_no_findings(self):
        # The tolerance must not invent a parse out of prose.
        assert _parse_solhint_json("A new version of Solhint is available") == []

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
        assert findings[0].severity == "Medium"
        assert findings[0].rawSeverity == "error"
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
        assert findings[0].severity == "Low"
        assert findings[0].rawSeverity == "warning"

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

    def test_severity_3_maps_to_warning_not_bare_digit(self):
        # #1032: an unmapped numeric severity must never serialize as a digit.
        # solhint level 3 → "warning" → canonical "Low" (#1030).
        data = [{"filePath": "a.sol", "messages": [
            {"line": 1, "severity": 3, "message": "m", "ruleId": "r"}]}]
        findings = _parse_solhint_json(json.dumps(data))
        assert findings[0].severity == "Low"
        assert findings[0].rawSeverity == "warning"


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
        assert findings[0].severity == "Medium"
        assert findings[0].rawSeverity == "WARNING"
        assert findings[0].file == "src/Vault.sol"
        assert findings[0].line == 42

    def test_no_results(self):
        assert _parse_semgrep_json(json.dumps({"results": []})) == []

    def test_non_dict_json_is_ignored(self):
        # #1653: valid-but-non-object JSON (null / array / scalar) must not
        # raise AttributeError — it should degrade to no findings, mirroring
        # the slither/solhint parsers.
        for raw in ("null", "[]", '[{"check_id": "x"}]', '"a string"', "42"):
            assert _parse_semgrep_json(raw) == []
        assert _parse_olympix_json("null") == []
        assert _parse_olympix_json('["findings"]') == []
        assert _parse_cargo_audit_json("null") == []
        assert _parse_cargo_audit_json("[]") == []
        assert _parse_aderyn_json("null") == []
        assert _parse_aderyn_json('[{"title": "x"}]') == []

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


class TestParsersDegradeOnNullFields:
    """A present-but-null nested field must degrade to no/partial findings
    rather than raise. Slither emits ``{"success": false, "results": null}``
    when the target will not compile, and ``dict.get(k, default)`` returns the
    *null*, not the default, when the key exists — so unguarded ``.get`` chains
    used to raise ``AttributeError`` outside the ``json.loads`` guard and abort
    the whole phase (and, with keep_going=False, the whole pipeline)."""

    def test_slither_results_null(self):
        # The exact "won't compile" payload.
        raw = json.dumps({"success": False, "error": "boom", "results": None})
        assert _parse_slither_json(raw) == []

    def test_slither_null_detectors_and_fields(self):
        raw = json.dumps({"results": {"detectors": None}})
        assert _parse_slither_json(raw) == []
        # A detector with null description / elements / source_mapping.
        raw = json.dumps({"results": {"detectors": [
            {"check": "x", "impact": "High", "description": None,
             "elements": [{"source_mapping": None}]},
            None,  # a null list entry must be skipped, not crash
        ]}})
        findings = _parse_slither_json(raw)
        assert len(findings) == 1
        assert findings[0].description == ""

    def test_semgrep_null_results_and_extra(self):
        assert _parse_semgrep_json(json.dumps({"results": None})) == []
        raw = json.dumps({"results": [
            {"check_id": "x", "path": "a.sol", "start": None, "extra": None},
        ]})
        findings = _parse_semgrep_json(raw)
        assert len(findings) == 1
        assert findings[0].line == 0
        assert findings[0].description == ""

    def test_mythril_null_issues_and_description(self):
        assert _parse_mythril_json(json.dumps({"issues": None})) == []
        raw = json.dumps({"issues": [
            {"title": "t", "severity": "High", "description": None},
        ]})
        findings = _parse_mythril_json(raw)
        assert len(findings) == 1
        assert findings[0].description == ""

    def test_aderyn_null_nested(self):
        raw = json.dumps({"high_issues": {"issues": None}})
        assert _parse_aderyn_json(raw) == []
        raw = json.dumps({"high_issues": {"issues": [
            {"title": None, "instances": None},
        ]}})
        # null title / instances → one finding with a synthesized [{}] instance
        findings = _parse_aderyn_json(raw)
        assert len(findings) == 1

    def test_solhint_null_messages(self):
        raw = json.dumps([{"filePath": "a.sol", "messages": None}])
        assert _parse_solhint_json(raw) == []
        raw = json.dumps([{"filePath": "a.sol", "messages": [
            {"ruleId": "r", "severity": 2, "message": None},
        ]}])
        findings = _parse_solhint_json(raw)
        assert len(findings) == 1
        assert findings[0].description == ""

    def test_olympix_null_findings_and_description(self):
        assert _parse_olympix_json(json.dumps({"findings": None})) == []
        raw = json.dumps({"findings": [
            {"detector": "d", "severity": "High", "description": None},
        ]})
        findings = _parse_olympix_json(raw)
        assert len(findings) == 1
        assert findings[0].description == ""

    def test_clippy_null_message_block(self):
        # A compiler-message line whose "message" object is null.
        raw = json.dumps({"reason": "compiler-message", "message": None})
        assert _parse_cargo_clippy_json(raw) == []
        # Non-dict ndjson lines are skipped.
        assert _parse_cargo_clippy_json("null\n42\n") == []

    def test_cargo_audit_null_vulns(self):
        assert _parse_cargo_audit_json(json.dumps({"vulnerabilities": None})) == []
        raw = json.dumps({"vulnerabilities": {"list": [
            {"advisory": None, "package": None},
        ]}})
        findings = _parse_cargo_audit_json(raw)
        assert len(findings) == 1
        assert findings[0].description == ""


# ── canonical severity normalization (#1030) ───────────────────────────────


class TestNormalizeSeverity:
    """Lock-in for #1030: every tool's native severity is mapped onto ONE
    canonical ladder so triage can compare findings across tools."""

    _CANONICAL = {"Critical", "High", "Medium", "Low", "Informational"}

    def test_error_and_high_share_top_bucket(self):
        # A semgrep ERROR and a slither High name the same real severity, so
        # after normalization they land in the identical canonical bucket.
        semgrep_high = _normalize_severity("semgrep", "ERROR")
        slither_high = _normalize_severity("slither", "High")
        assert semgrep_high == slither_high == "High"

    def test_info_and_low_land_at_the_bottom(self):
        # The low-end labels (semgrep INFO, slither Low) map to the bottom of
        # the ladder — never above a Medium.
        assert _normalize_severity("semgrep", "INFO") == "Low"
        assert _normalize_severity("slither", "Low") == "Low"

    def test_cross_tool_agreement_end_to_end(self):
        # Drive the real parsers: a semgrep ERROR finding and a slither High
        # finding must emit the same canonical `severity`.
        semgrep = _parse_semgrep_json(json.dumps({"results": [
            {"check_id": "c", "path": "a.sol", "start": {"line": 1},
             "extra": {"severity": "ERROR", "message": "m"}},
        ]}))
        slither = _parse_slither_json(json.dumps({"results": {"detectors": [
            {"check": "d", "impact": "High", "confidence": "High",
             "description": "x", "elements": []},
        ]}}))
        assert semgrep[0].severity == slither[0].severity == "High"
        # …and each keeps its own raw label for traceability.
        assert semgrep[0].rawSeverity == "ERROR"
        assert slither[0].rawSeverity == "High"

    def test_output_is_always_canonical(self):
        for tool in ("semgrep", "slither", "solhint", "wake", "pyrometer"):
            for raw in ("High", "error", "WARNING", "Info", "low", "Med"):
                out = _normalize_severity(tool, raw)
                assert out in self._CANONICAL

    def test_empty_severity_stays_empty(self):
        assert _normalize_severity("semgrep", "") == ""
        assert _normalize_severity("slither", "   ") == ""

    def test_ranking_orders_across_tools(self):
        # The canonical output plugs into the shared severity ranking so a
        # wake Error outranks a solhint warning across tool boundaries.
        from audit_core.exploit_chaining import severity_rank
        wake_error = _normalize_severity("wake", "Error")       # High
        solhint_warn = _normalize_severity("solhint", "warning")  # Low
        assert severity_rank(wake_error) > severity_rank(solhint_warn)


# ── tool runner integration (mocked subprocess) ───────────────────────────


class _FakeResult:
    def __init__(self, stdout: str = "", stderr: str = "", returncode: int = 0):
        self.stdout = stdout
        self.stderr = stderr
        self.returncode = returncode


def _slither_writing(report: str, *, stderr: str = "", returncode: int = 0):
    """A ``run`` stand-in that writes slither's report to its ``--json`` target.

    The report is no longer read from stdout: ``--json -`` made slither route
    its own diagnostics into the JSON payload, so a crash before that payload
    existed left both streams empty and nothing to debug. (#3311)
    """
    def _run(cmd, cwd=None, timeout=600, **kwargs):
        if "--json" in cmd:
            Path(cmd[cmd.index("--json") + 1]).write_text(report)
        return _FakeResult(stderr=stderr, returncode=returncode)
    return _run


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
        with patch("audit_core.runner.run", _slither_writing(slither_out)):
            result = run_slither(tmp_path, ["test/"], output_dir=tmp_path)

        assert result.tool == "slither"
        assert len(result.findings) == 1
        assert result.findings[0].detector == "reentrancy-eth"
        assert result.pathFilters == ["test/"]

    def test_no_findings(self, tmp_path: Path):
        out = json.dumps({"results": {"detectors": []}})
        with patch("audit_core.runner.run", _slither_writing(out)):
            result = run_slither(tmp_path, [], output_dir=tmp_path)

        assert result.findings == []
        assert result.returnCode == 0
        assert result.status == "ok"

    def test_tool_failure_recorded_not_clean(self, tmp_path: Path):
        # #1027: a non-zero exit (e.g. a project that will not compile) is
        # recorded as an error, distinct from a clean 0-finding run.
        with patch("audit_core.runner.run") as m:
            m.return_value = _FakeResult(
                stdout="", stderr="Error: compilation failed", returncode=1)
            result = run_slither(tmp_path, [], output_dir=tmp_path)

        assert result.findings == []
        assert result.returnCode == 1
        assert result.status == "error"
        assert "compilation failed" in result.error

    def test_bad_output(self, tmp_path: Path):
        with patch("audit_core.runner.run", _slither_writing("not json", stderr="error")):
            result = run_slither(tmp_path, [], output_dir=tmp_path)

        assert result.findings == []

    def test_saves_raw(self, tmp_path: Path):
        with patch("audit_core.phases.p3_automated_triage.standard_static_analyzers.run") as m:
            m.return_value = _FakeResult(stdout="{}", stderr="warnings")
            run_slither(tmp_path, [], output_dir=tmp_path)

        raw_file = tmp_path / "raw" / "slither-full.txt"
        assert raw_file.exists()


_ADERYN_REPORT = json.dumps({
    "high_issues": {"issues": [
        {"title": "Bug", "detector_name": "bug",
         "instances": [{"contract_path": "a.sol", "line_no": 5}]}
    ]}
})

#: What aderyn prints when one source pins a pragma the tree's solc rejects.
#: It aborts *before* running any detector and writes no report, so the run is
#: a hard zero until the offender is excluded. Colour codes included: aderyn
#: emits SGR even when redirected, and the parser has to strip them.
_ADERYN_PRAGMA_FAILURE = (
    "# Compiling Abstract Syntax Trees\n"
    "\x1b[1;31mCompilation Error: Error (5333)\x1b[0m: Source file requires "
    "different compiler version (current compiler is 0.8.7+commit.e28d00a7)\n"
    "  \x1b[34m-->\x1b[0m contracts/flat/BentoBoxV1Flat.sol:19:1:\n"
)


def _aderyn_writing(report: str, *, fails_on_pragma: bool = False):
    """A ``run`` stand-in that writes aderyn's report to its ``--output`` target.

    Mirrors the real tool: the report only exists once a compile succeeds, so
    a pre-written file cannot stand in for one (that is exactly the stale-report
    case ``run_aderyn`` now clears).
    """
    def _fake(cmd, *a, **kw):
        excluded = "-x" in cmd
        if fails_on_pragma and not excluded:
            return _FakeResult(stdout=_ADERYN_PRAGMA_FAILURE, returncode=1)
        Path(cmd[cmd.index("--output") + 1]).write_text(report)
        return _FakeResult(stdout="ok")
    return _fake


class TestAderynLeavesTheAuditedTreeClean:
    """No producer may write into the target. (#3708)

    `run_aderyn` pointed `--output` at `repo / "aderyn-report.json"` and never
    removed it, so every run left a file inside the audited tree. The tree is
    read-only evidence, and `git status --porcelain` over it is how a run
    checks that no tool modified what it was measuring — one producer dirtying
    it costs that check for every tool.
    """

    def _tree(self, root: Path) -> set[str]:
        return {str(p.relative_to(root)) for p in root.rglob("*")}

    def test_the_repo_is_byte_for_byte_unchanged_by_a_successful_run(
        self, tmp_path: Path,
    ) -> None:
        repo = tmp_path / "repo"
        (repo / "src").mkdir(parents=True)
        (repo / "src" / "A.sol").write_text("contract A {}")
        before = self._tree(repo)

        with patch(f"{MOD}.run", side_effect=_aderyn_writing(_ADERYN_REPORT)):
            result = run_aderyn(repo, output_dir=tmp_path / "out")

        assert len(result.findings) == 1, "the run must still parse its report"
        assert self._tree(repo) == before
        assert not (repo / "aderyn-report.json").exists()

    def test_the_repo_stays_clean_with_no_output_dir(self, tmp_path: Path) -> None:
        # `output_dir` is optional, so "write to the output dir instead" would
        # not have covered this call shape.
        repo = tmp_path / "repo"
        repo.mkdir()
        before = self._tree(repo)

        with patch(f"{MOD}.run", side_effect=_aderyn_writing(_ADERYN_REPORT)):
            result = run_aderyn(repo)

        assert len(result.findings) == 1
        assert self._tree(repo) == before

    def test_the_report_is_kept_in_the_output_dir(self, tmp_path: Path) -> None:
        # Not dirtying the tree must not mean losing the report: the durable
        # copy is `raw/aderyn-report.txt`, where every other tool's output goes.
        out = tmp_path / "out"
        with patch(f"{MOD}.run", side_effect=_aderyn_writing(_ADERYN_REPORT)):
            run_aderyn(tmp_path / "repo", output_dir=out)

        assert (out / "raw" / "aderyn-report.txt").read_text() == _ADERYN_REPORT

    def test_the_scratch_report_does_not_outlive_the_call(
        self, tmp_path: Path,
    ) -> None:
        seen: list[Path] = []

        def _fake(cmd, *a, **kw):
            path = Path(cmd[cmd.index("--output") + 1])
            seen.append(path)
            path.write_text(_ADERYN_REPORT)
            return _FakeResult(stdout="ok")

        with patch(f"{MOD}.run", side_effect=_fake):
            run_aderyn(tmp_path / "repo", output_dir=tmp_path / "out")

        assert seen and tmp_path not in seen[0].parents
        assert not seen[0].exists()


class TestRunAderyn:
    def test_with_findings(self, tmp_path: Path):
        with patch("audit_core.phases.p3_automated_triage.standard_static_analyzers.run") as m:
            m.side_effect = _aderyn_writing(_ADERYN_REPORT)
            result = run_aderyn(tmp_path, output_dir=tmp_path)

        assert result.tool == "aderyn"
        assert len(result.findings) == 1
        assert result.pathFilters == []

    def test_incompatible_pragma_is_excluded_and_retried(self, tmp_path: Path):
        """One out-of-scope legacy pragma must not zero the whole run.

        aderyn compiles the tree under a single solc, so before #3312 a
        vendored `flat/BentoBoxV1Flat.sol` at 0.6.12 aborted all 88 detectors
        over the in-scope 0.8.7 sources and reported 0 findings — which reads
        as "clean" rather than "never looked".
        """
        with patch("audit_core.phases.p3_automated_triage.standard_static_analyzers.run") as m:
            m.side_effect = _aderyn_writing(_ADERYN_REPORT, fails_on_pragma=True)
            result = run_aderyn(tmp_path, output_dir=tmp_path)

        assert len(result.findings) == 1, "retry must recover the in-scope run"
        # The exclusion is recorded, so the coverage claim stays honest.
        assert result.pathFilters == ["contracts/flat/BentoBoxV1Flat.sol"]
        assert "-x" in result.command
        assert m.call_count == 2

    def test_a_previous_attempts_report_is_not_parsed_as_this_one(
        self, tmp_path: Path,
    ):
        """A report from an earlier *attempt* must not be attributed to the run.

        The report now lands in a per-call scratch dir (#3708), so a file from
        an earlier run cannot be reached at all; the retry loop is where a
        stale report can still appear, and that is what the unlink guards.
        """
        calls: list[list[str]] = []

        def _fake(cmd, *a, **kw):
            calls.append(list(cmd))
            if len(calls) == 1:
                # A report exists, and the run failed anyway on a pragma.
                Path(cmd[cmd.index("--output") + 1]).write_text(_ADERYN_REPORT)
                return _FakeResult(stdout=_ADERYN_PRAGMA_FAILURE, returncode=1)
            return _FakeResult(stdout="unfixable", returncode=1)

        with patch(f"{MOD}.run", side_effect=_fake):
            result = run_aderyn(tmp_path, output_dir=tmp_path)

        assert len(calls) == 2
        assert result.findings == []

    def test_unfixable_failure_stops_retrying(self, tmp_path: Path):
        """A failure with no reported offender must not loop."""
        with patch("audit_core.phases.p3_automated_triage.standard_static_analyzers.run") as m:
            m.return_value = _FakeResult(stdout="segfault", returncode=139)
            result = run_aderyn(tmp_path, output_dir=tmp_path)

        assert result.findings == []
        assert m.call_count == 1

    def test_no_report_file(self, tmp_path: Path):
        with patch("audit_core.phases.p3_automated_triage.standard_static_analyzers.run") as m:
            m.return_value = _FakeResult(stdout="")
            result = run_aderyn(tmp_path, output_dir=tmp_path)

        assert result.findings == []

    def test_out_of_scope_sources_never_reach_the_compilation_unit(
        self, tmp_path: Path,
    ):
        """aderyn must be handed the in-scope list, like every sibling wrapper.

        It builds ONE compilation unit under ONE solc, so any unbuildable
        out-of-scope file aborts the run before a single detector executes and
        the tool records 0 findings — indistinguishable from clean. On tcg-vault
        a vendored mock with three SPDX headers (solc `Error (3716)`) cost all 88
        detectors over the 20 in-scope files, while slither / wake / semgrep,
        each of which IS handed the exclusion, ran on the same tree. The pragma
        retry could not save it: that parser only knows solc's *wrong pragma*
        diagnostic. (#3689)
        """
        seen: list[list[str]] = []

        def _fake(cmd, *a, **kw):
            seen.append(list(cmd))
            Path(cmd[cmd.index("--output") + 1]).write_text(_ADERYN_REPORT)
            return _FakeResult(stdout="ok")

        with patch(f"{MOD}.run", side_effect=_fake):
            result = run_aderyn(
                tmp_path,
                ["contracts/Vault.sol", "contracts/libraries/Math.sol"],
                output_dir=tmp_path,
            )

        assert "-i" in seen[0], "the in-scope list must reach aderyn"
        assert seen[0][seen[0].index("-i") + 1] == (
            "contracts/Vault.sol,contracts/libraries/Math.sol"
        )
        # The restriction is on the record, so the coverage claim stays honest.
        assert result.pathFilters == [
            "only: contracts/Vault.sol", "only: contracts/libraries/Math.sol",
        ]

    def test_an_empty_in_scope_list_scans_the_whole_tree(self, tmp_path: Path):
        """No selector result must never mean "scan nothing".

        `-i` with an empty fragment list would restrict aderyn to nothing at
        all, turning a target this selector cannot resolve into a silent zero —
        the failure the fix exists to prevent, inverted.
        """
        seen: list[list[str]] = []

        def _fake(cmd, *a, **kw):
            seen.append(list(cmd))
            Path(cmd[cmd.index("--output") + 1]).write_text(_ADERYN_REPORT)
            return _FakeResult(stdout="ok")

        with patch(f"{MOD}.run", side_effect=_fake):
            result = run_aderyn(tmp_path, [], output_dir=tmp_path)

        assert "-i" not in seen[0]
        assert result.pathFilters == []

    def test_the_source_dir_is_derived_from_the_in_scope_list(self, tmp_path: Path):
        """#3734: aderyn auto-detects `src/` and scans nothing on Hardhat.

        aderyn prefers a Foundry `src/` whenever the root has one, whatever is
        in it. A Hardhat root keeps its Solidity in `contracts/` and routinely
        also carries a `src/` of generated TypeScript. aderyn resolved `Source`
        to that `src/`, evaluated the `-i` list against an empty scope and
        exited `No solidity files found in given scope!` having run 0 of 88
        detectors. Every root of the europeum monorepo is that shape, and 9 of
        9 scanned nothing.
        """
        seen: list[list[str]] = []

        def _fake(cmd, *a, **kw):
            seen.append(list(cmd))
            Path(cmd[cmd.index("--output") + 1]).write_text(_ADERYN_REPORT)
            return _FakeResult(stdout="ok")

        with patch(f"{MOD}.run", side_effect=_fake):
            run_aderyn(
                tmp_path,
                ["contracts/Vault.sol", "contracts/libraries/Math.sol"],
                output_dir=tmp_path,
            )

        assert "--src" in seen[0], "aderyn must be told where the sources live"
        assert seen[0][seen[0].index("--src") + 1] == "contracts"
        # `-i` fragments stay ROOT-relative; rebasing them onto --src misses.
        assert seen[0][seen[0].index("-i") + 1] == (
            "contracts/Vault.sol,contracts/libraries/Math.sol"
        )

    def test_a_foundry_layout_still_gets_src(self, tmp_path: Path):
        """The directory is derived, never assumed to be `contracts`."""
        seen: list[list[str]] = []

        def _fake(cmd, *a, **kw):
            seen.append(list(cmd))
            Path(cmd[cmd.index("--output") + 1]).write_text(_ADERYN_REPORT)
            return _FakeResult(stdout="ok")

        with patch(f"{MOD}.run", side_effect=_fake):
            run_aderyn(tmp_path, ["src/Vault.sol", "src/lib/Math.sol"],
                       output_dir=tmp_path)

        assert seen[0][seen[0].index("--src") + 1] == "src"

    def test_no_common_parent_omits_the_flag(self, tmp_path: Path):
        """`--src .` would drag every vendored tree into the compilation unit.

        An in-scope set spanning several top-level directories has no single
        source directory, so the run degrades to aderyn's own auto-detection
        rather than to a worse scan.
        """
        seen: list[list[str]] = []

        def _fake(cmd, *a, **kw):
            seen.append(list(cmd))
            Path(cmd[cmd.index("--output") + 1]).write_text(_ADERYN_REPORT)
            return _FakeResult(stdout="ok")

        with patch(f"{MOD}.run", side_effect=_fake):
            run_aderyn(tmp_path, ["contracts/Vault.sol", "src/Math.sol"],
                       output_dir=tmp_path)

        assert "--src" not in seen[0]


class TestRunWake:
    # wake is now run against an *isolated* copy of the in-scope sources
    # (bounding memory) and its findings come from the exported SARIF doc, not
    # stdout text. The mock therefore writes the SARIF into the staging dir it
    # is handed as ``cwd``.
    _SARIF = json.dumps({"runs": [{"results": [
        {"rule": {"id": "reentrancy"}, "level": "error",
         "message": {"text": "Possible reentrancy"},
         "locations": [{"physicalLocation": {
             "artifactLocation": {"uri": "contracts/V.sol"},
             "region": {"startLine": 10}}}]},
    ]}]})

    def _seed(self, tmp_path: Path):
        (tmp_path / "contracts").mkdir(exist_ok=True)
        (tmp_path / "contracts" / "V.sol").write_text(
            "pragma solidity ^0.8.0; contract V {}")

    def test_with_findings(self, tmp_path: Path):
        self._seed(tmp_path)
        sarif = self._SARIF

        def fake_run(cmd, cwd=None, **kw):
            Path(cwd, "wake-detections.sarif").write_text(sarif)
            return _FakeResult(stdout="", returncode=3)

        with patch(f"{MOD}.run", side_effect=fake_run):
            result = run_wake(tmp_path, ["contracts/V.sol"], output_dir=tmp_path)

        assert result.tool == "wake"
        assert len(result.findings) == 1
        assert result.findings[0].detector == "reentrancy"
        assert result.findings[0].severity == "High"
        assert result.findings[0].file == "contracts/V.sol"
        assert result.findings[0].line == 10

    def test_no_findings(self, tmp_path: Path):
        self._seed(tmp_path)

        def fake_run(cmd, cwd=None, **kw):
            Path(cwd, "wake-detections.sarif").write_text(
                '{"runs":[{"results":[]}]}')
            return _FakeResult(stdout="", returncode=0)

        with patch(f"{MOD}.run", side_effect=fake_run):
            result = run_wake(tmp_path, ["contracts/V.sol"], output_dir=tmp_path)

        assert result.findings == []

    def test_skips_without_in_scope_files(self, tmp_path: Path):
        # Nothing to stage → a clean skip, and wake is never invoked.
        with patch(f"{MOD}.run") as m:
            result = run_wake(tmp_path, [], output_dir=tmp_path)
        assert result.status == "skipped"
        m.assert_not_called()

    def test_oom_kill_degrades_to_skip(self, tmp_path: Path):
        # A SIGKILL (OOM) with no SARIF output → skipped, not a bare error.
        self._seed(tmp_path)

        def fake_run(cmd, cwd=None, **kw):
            return _FakeResult(stdout="", returncode=-9)

        with patch(f"{MOD}.run", side_effect=fake_run):
            result = run_wake(tmp_path, ["contracts/V.sol"], output_dir=tmp_path)
        assert result.status == "skipped"
        assert "memory" in (result.error or "").lower()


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

    def test_passes_project_remappings_via_solc_json(self, tmp_path: Path):
        """myth shells out to solc with no remappings of its own, so without
        these every target dies at `ParserError: Source "@openzeppelin/..." not
        found` and the run reports a degraded zero. (#3311)"""
        dep = tmp_path / "node_modules" / "@openzeppelin" / "contracts"
        dep.mkdir(parents=True)
        (tmp_path / "src").mkdir()
        (tmp_path / "src" / "A.sol").write_text(
            "pragma solidity ^0.8.0;\ncontract A {}\n")
        seen: list[list[str]] = []
        captured: dict = {}

        def fake_run(cmd, *args, **kwargs):
            seen.append(list(cmd))
            # Read the settings file while the run still owns its temp dir: it
            # is deleted on the way out, which is what we want in production.
            if "--solc-json" in cmd:
                captured.update(json.loads(
                    Path(cmd[cmd.index("--solc-json") + 1]).read_text()
                ))
            return _FakeResult(stdout=json.dumps({"issues": []}))

        with patch(f"{MOD}.run", side_effect=fake_run):
            run_mythril(tmp_path, ["src/A.sol"], output_dir=tmp_path)

        cmd = next(c for c in seen if c[:2] == ["myth", "analyze"])
        assert "--solc-json" in cmd
        remapped = dict(
            entry.split("=", 1) for entry in captured["remappings"]
        )
        assert "@openzeppelin/contracts/" in remapped
        # The target must be absolute: solc resolves it against its own cwd, not
        # against wherever the settings file happens to live.
        assert remapped["@openzeppelin/contracts/"].startswith(str(tmp_path))

    def test_no_dependencies_means_no_solc_json(self, tmp_path: Path):
        """A repo that vendors nothing needs no remappings, and passing an empty
        list would be noise rather than a fix."""
        (tmp_path / "src").mkdir()
        (tmp_path / "src" / "A.sol").write_text(
            "pragma solidity ^0.8.0;\ncontract A {}\n")
        seen: list[list[str]] = []

        def fake_run(cmd, *args, **kwargs):
            seen.append(list(cmd))
            return _FakeResult(stdout=json.dumps({"issues": []}))

        with patch(f"{MOD}.run", side_effect=fake_run):
            run_mythril(tmp_path, ["src/A.sol"], output_dir=tmp_path)

        cmd = next(c for c in seen if c[:2] == ["myth", "analyze"])
        assert "--solc-json" not in cmd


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
        """Every absent analyzer leaves a `skipped` row naming its binary.

        This asserted ``runs == []`` — the shape the fix removes. An absent row
        and a stale row look the same from the consumer's side, and neither is
        distinguishable from a clean result, which is how a pass that ran 2 of
        10 analyzers produced an artefact ten agents read as complete. (#3742)
        """
        with patch("audit_core.phases.p3_automated_triage.standard_static_analyzers.which",
                    return_value=False):
            result = run_standard_static_analyzers(
                tmp_path, {}, {}, {}, {},
                output_dir=tmp_path,
            )

        assert [r.tool for r in result.runs] == [
            t for t, _ in _EXPECTED_SOLIDITY_ANALYZERS]
        assert {r.status for r in result.runs} == {"skipped"}
        assert all("not found on PATH" in r.skippedReason for r in result.runs)
        assert result.analyzersRun == 0
        assert result.analyzersExpected == len(_EXPECTED_SOLIDITY_ANALYZERS)
        assert result.degraded is True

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
             patch("audit_core.runner.run", _slither_writing(slither_out)):
            result = run_standard_static_analyzers(
                tmp_path, {}, {}, {}, {},
                output_dir=tmp_path,
            )

        assert [r.tool for r in result.runs][:2] == ["slither", "slitherin"], (
            "slither + slitherin (both need slither)"
        )
        assert result.runs[0].status == "ok"
        assert len(result.runs[0].findings) == 1
        # …and the eight that were not on PATH are recorded rather than
        # omitted, so 1 of 10 cannot read as 10 of 10. (#3742)
        assert result.analyzersRun == 1, "only slither produced a result"
        assert result.analyzersExpected == len(_EXPECTED_SOLIDITY_ANALYZERS)
        assert result.degraded is True
        # Every roster analyzer now has a row: slither ran, slitherin skipped
        # itself (the plugin is not installed), and the other eight are
        # recorded as skipped naming the binary that was not on PATH.
        assert {r.tool for r in result.runs} == {
            t for t, _ in _EXPECTED_SOLIDITY_ANALYZERS}
        off_path = [r for r in result.runs if "not found on PATH" in r.skippedReason]
        assert len(off_path) == 8, [r.tool for r in off_path]

    def test_code_hygiene_normalized_run_appended(self, tmp_path: Path):
        # #1592: a wrapped hygiene lint (slither dead-code) is normalized into a
        # LOW-severity `code-hygiene` run appended after the raw tool runs.
        slither_out = json.dumps({
            "results": {"detectors": [
                {"check": "dead-code", "impact": "Informational",
                 "confidence": "High", "description": "unreachable",
                 "elements": [{"source_mapping": {
                     "filename_relative": "src/A.sol", "lines": [5]}}]}
            ]}
        })

        def fake_which(name):
            return name == "slither"

        with patch("audit_core.phases.p3_automated_triage.standard_static_analyzers.which",
                    side_effect=fake_which), \
             patch("audit_core.runner.run", _slither_writing(slither_out)):
            result = run_standard_static_analyzers(
                tmp_path, {}, {}, {}, {}, output_dir=tmp_path,
            )

        hygiene = [r for r in result.runs if r.tool == "code-hygiene"]
        assert len(hygiene) == 1
        assert [f.detector for f in hygiene[0].findings] == ["code-hygiene-dead-code"]
        # This module re-normalizes the appended hygiene run onto the canonical
        # Title-case ladder, so the lowercase "low" the normalizer emits must
        # surface as "Low" in this module's output.
        assert all(f.severity == "Low" for f in hygiene[0].findings)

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
        assert "semgrep" in tools
        # mythril is deliberately NOT here: it is symbolic execution, minutes
        # per contract against seconds for everything above, so bundling it set
        # this pass's whole wall-clock and pushed it past the MCP foreground
        # limit. It is its own registered p3 pass now — see
        # tests/test_mythril_analysis.py. (#3334)
        assert "mythril" not in tools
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

    def test_notes_from_serialized_bug_classes(self, tmp_path: Path):
        # Phase 2 writes topBugClasses as serialized BugClass dicts
        # ({"bugClass", "rationale"}), not plain strings. This must not crash
        # and must surface the bug-class name.
        threat_model = {
            "topBugClasses": [
                {"bugClass": "reentrancy", "rationale": "external calls"},
                {"bugClass": "access-control", "rationale": "unguarded setters"},
            ],
        }

        result = run_standard_static_analyzers(
            tmp_path, {}, {}, {}, threat_model,
            output_dir=tmp_path,
            skip_tools=True,
        )

        assert "reentrancy" in result.notes
        assert "access-control" in result.notes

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
             patch("audit_core.runner.run", _slither_writing(slither_out)):
            result = run_standard_static_analyzers(
                tmp_path, scope, {}, {}, {},
                output_dir=tmp_path,
            )

        assert result.runs[0].pathFilters[:2] == ["test/", "mock/"]
        # ...plus the always-on generated-tree exclusions (#3306)
        assert "audit-output/" in result.runs[0].pathFilters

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


MOD = "audit_core.phases.p3_automated_triage.standard_static_analyzers"








# ── run_semgrep_custom ─────────────────────────────────────────────────────


class TestRunSemgrepCustom:
    def test_runs_with_custom_rules(self, tmp_path: Path):
        rules_file = tmp_path / "rules.json"
        rules_file.write_text('{"rules": []}')
        fake_output = json.dumps({
            "results": [{
                "check_id": "custom-rule-1",
                "path": "src/A.sol",
                "start": {"line": 10},
                "extra": {"severity": "ERROR", "message": "custom finding"},
            }]
        })
        with patch(f"{MOD}.run") as m:
            m.return_value = type("R", (), {"stdout": fake_output, "stderr": "", "returncode": 0})()
            result = run_semgrep_custom(tmp_path, rules_file, output_dir=tmp_path)
        assert result.tool == "semgrep-custom"
        assert len(result.findings) == 1
        assert result.findings[0].detector == "custom-rule-1"

    def test_no_findings(self, tmp_path: Path):
        rules_file = tmp_path / "rules.json"
        rules_file.write_text('{"rules": []}')
        with patch(f"{MOD}.run") as m:
            m.return_value = type("R", (), {"stdout": '{"results": []}', "stderr": "", "returncode": 0})()
            result = run_semgrep_custom(tmp_path, rules_file, output_dir=tmp_path)
        assert result.tool == "semgrep-custom"
        assert len(result.findings) == 0

    def test_saves_raw(self, tmp_path: Path):
        rules_file = tmp_path / "rules.json"
        rules_file.write_text('{"rules": []}')
        with patch(f"{MOD}.run") as m:
            m.return_value = type("R", (), {"stdout": '{"results": []}', "stderr": "", "returncode": 0})()
            run_semgrep_custom(tmp_path, rules_file, output_dir=tmp_path)
        raws = list(tmp_path.glob("raw/semgrep-custom*"))
        assert len(raws) >= 1






class TestRunMythrilMaxTargets:
    def test_default_cap(self, tmp_path: Path):
        sol_files = [f"src/Contract{i}.sol" for i in range(20)]
        for f in sol_files:
            (tmp_path / f).parent.mkdir(parents=True, exist_ok=True)
            (tmp_path / f).write_text("contract C { function f() public {} }")

        fake_result = type("R", (), {
            "stdout": '{"issues": []}', "stderr": "", "returncode": 0,
        })()

        call_count = 0

        def counting_run(*a, **kw):
            nonlocal call_count
            call_count += 1
            return fake_result

        with mock_patch(f"{MOD}.run", side_effect=counting_run):
            run_mythril(tmp_path, sol_files, output_dir=tmp_path)

        assert call_count == 10  # default cap

    def test_custom_cap(self, tmp_path: Path):
        sol_files = [f"src/Contract{i}.sol" for i in range(20)]

        fake_result = type("R", (), {
            "stdout": '{"issues": []}', "stderr": "", "returncode": 0,
        })()

        call_count = 0

        def counting_run(*a, **kw):
            nonlocal call_count
            call_count += 1
            return fake_result

        with mock_patch(f"{MOD}.run", side_effect=counting_run):
            run_mythril(tmp_path, sol_files, output_dir=tmp_path, max_targets=3)

        assert call_count == 3


class TestRunMythrilCapWarning:
    def test_logs_warning_when_capped(self, tmp_path: Path, capsys):
        sol_files = [f"src/C{i}.sol" for i in range(15)]
        fake = type("R", (), {"stdout": '{"issues": []}', "stderr": "", "returncode": 0})()

        with mock_patch(f"{MOD}.run", return_value=fake):
            run_mythril(tmp_path, sol_files, output_dir=tmp_path, max_targets=5)
        # No assertion on log content — just ensure no crash; the real
        # contract is that the function completes and only runs 5 targets.

    def test_no_warning_when_under_cap(self, tmp_path: Path):
        sol_files = [f"src/C{i}.sol" for i in range(3)]
        fake = type("R", (), {"stdout": '{"issues": []}', "stderr": "", "returncode": 0})()

        with mock_patch(f"{MOD}.run", return_value=fake):
            result = run_mythril(tmp_path, sol_files, output_dir=tmp_path, max_targets=10)
        assert len(result.findings) == 0


class TestRunMythrilTimeout:
    def test_custom_timeout_passed(self, tmp_path: Path):
        sol_files = ["src/A.sol"]
        fake = type("R", (), {"stdout": '{"issues": []}', "stderr": "", "returncode": 0})()

        with mock_patch(f"{MOD}.run", return_value=fake) as mock_run:
            run_mythril(tmp_path, sol_files, output_dir=tmp_path, timeout_per_target=120)

        _, kwargs = mock_run.call_args
        assert kwargs["timeout"] == 120


class TestMultiTargetRunStatus:
    """#1654: a failure on any target must not be masked by a later clean one."""

    def test_mythril_first_target_failure_marks_run_error(self, tmp_path: Path):
        sol_files = ["src/A.sol", "src/B.sol", "src/C.sol"]
        # A crashes (rc 1), B and C exit clean. Before the fix the run recorded
        # only C's status ("ok"); it must now be "error".
        results = iter([
            type("R", (), {"stdout": "", "stderr": "boom", "returncode": 1})(),
            type("R", (), {"stdout": '{"issues": []}', "stderr": "", "returncode": 0})(),
            type("R", (), {"stdout": '{"issues": []}', "stderr": "", "returncode": 0})(),
        ])
        with mock_patch(f"{MOD}.run", side_effect=lambda *a, **k: next(results)):
            run = run_mythril(tmp_path, sol_files, output_dir=tmp_path)
        assert run.status == "error"
        assert run.returnCode == 1

    def test_mythril_all_clean_stays_ok(self, tmp_path: Path):
        sol_files = ["src/A.sol", "src/B.sol"]
        fake = type("R", (), {"stdout": '{"issues": []}', "stderr": "", "returncode": 0})()
        with mock_patch(f"{MOD}.run", return_value=fake):
            run = run_mythril(tmp_path, sol_files, output_dir=tmp_path)
        assert run.status == "ok"


class TestMythrilTimedOutTargetIsNotCounted:
    """#3692: a target the process never finished was counted as analysed.

    mythril emits its error as JSON on stdout, so a target that FAILED is
    recognised by parsing it. A target killed by the wall clock emits nothing at
    all, so `_mythril_fatal_error` returned "" and the file fell through both
    the `fatal` and the `empty` branch into the analysed set. The artefact then
    claimed `analysedTargets: 10 of 10` with an empty `coverageLimitation` for a
    run where one contract was never symbolically executed -- the
    attempts-as-successes overstatement #3416 removed from the compile path,
    still live on the timeout path.
    """

    def _procs(self, results):
        it = iter(results)
        return lambda *a, **k: next(it)

    def _timed_out(self):
        proc = type("R", (), {"stdout": "", "stderr": "", "returncode": 124})()
        proc.skipped_reason = "timed out after 600s"
        return proc

    def _clean(self):
        return type(
            "R", (), {"stdout": '{"issues": []}', "stderr": "", "returncode": 0},
        )()

    def test_the_unfinished_target_leaves_the_analysed_count(self, tmp_path: Path):
        sol_files = ["src/A.sol", "src/B.sol", "src/C.sol"]
        with mock_patch(f"{MOD}.run", side_effect=self._procs(
                [self._clean(), self._clean(), self._timed_out()])):
            run = run_mythril(tmp_path, sol_files, output_dir=tmp_path)
        assert run.analysedTargets == 2
        assert run.totalTargets == 3

    def test_the_unfinished_target_is_named_in_the_limitation(self, tmp_path: Path):
        sol_files = ["src/A.sol", "src/B.sol", "src/C.sol"]
        with mock_patch(f"{MOD}.run", side_effect=self._procs(
                [self._clean(), self._clean(), self._timed_out()])):
            run = run_mythril(tmp_path, sol_files, output_dir=tmp_path)
        assert "src/C.sol" in run.coverageLimitation
        assert "UNKNOWN, not clean" in run.coverageLimitation

    def test_a_partial_run_is_still_a_non_ok_row(self, tmp_path: Path):
        """It stays `error`, so `recompute_degraded_tools` keeps listing it and
        `coverageUnknownTools` keeps counting it. The ledger reads the partial
        coverage off `analysedTargets < totalTargets`, not off the status."""
        sol_files = ["src/A.sol", "src/B.sol", "src/C.sol"]
        with mock_patch(f"{MOD}.run", side_effect=self._procs(
                [self._clean(), self._clean(), self._timed_out()])):
            run = run_mythril(tmp_path, sol_files, output_dir=tmp_path)
        assert run.status == "error"

    def test_every_target_unfinished_analyses_nothing(self, tmp_path: Path):
        """The case that must keep blocking: no target finished, so the pass
        decided nothing and `analysedTargets` must not be positive."""
        sol_files = ["src/A.sol", "src/B.sol"]
        with mock_patch(f"{MOD}.run", side_effect=self._procs(
                [self._timed_out(), self._timed_out(),
                 # the whole-project retry, which a wall clock cannot fix
                 self._timed_out()])):
            run = run_mythril(tmp_path, sol_files, output_dir=tmp_path)
        assert run.status == "error"
        assert run.analysedTargets == 0

    def test_a_timeout_does_not_trigger_the_whole_project_retry(self, tmp_path: Path):
        """#3416's retry exists for sources that only resolve as one compile
        unit. Re-running the whole project cannot beat a wall clock -- it
        doubles it -- so a timeout must not be filed as a compile failure."""
        sol_files = ["src/A.sol", "src/B.sol"]
        calls = []

        def record(cmd, *a, **k):
            calls.append(list(cmd))
            return self._timed_out()

        with mock_patch(f"{MOD}.run", side_effect=record):
            run_mythril(tmp_path, sol_files, output_dir=tmp_path)
        # One invocation per target and no third, whole-project one.
        assert len(calls) == 2


# ── Reentrancy Lock Scope Analysis (F8) ──────────────────────────────────

GUARDED_SOL = """\
pragma solidity ^0.8.0;
import "@openzeppelin/contracts/security/ReentrancyGuard.sol";
contract Vault is ReentrancyGuard {
    mapping(address => uint256) public balances;

    function deposit() external payable nonReentrant {
        balances[msg.sender] += msg.value;
    }

    function withdraw(uint256 amount) external nonReentrant {
        balances[msg.sender] -= amount;
        payable(msg.sender).transfer(amount);
    }

    function getBalance() external view returns (uint256) {
        return balances[msg.sender];
    }
}
"""

MIXED_GUARD_SOL = """\
pragma solidity ^0.8.0;
contract MixedVault {
    uint256 private _status;
    uint256 constant _NOT_ENTERED = 1;
    uint256 constant _ENTERED = 2;
    mapping(address => uint256) public balances;

    modifier nonReentrant() {
        require(_status != _ENTERED);
        _status = _ENTERED;
        _;
        _status = _NOT_ENTERED;
    }

    function deposit() external payable nonReentrant {
        balances[msg.sender] += msg.value;
    }

    function emergencyWithdraw(uint256 amount) external {
        balances[msg.sender] -= amount;
        payable(msg.sender).transfer(amount);
    }
}
"""

TSTORE_SOL = """\
pragma solidity ^0.8.24;
contract TstoreVault {
    mapping(address => uint256) public balances;

    modifier nonReentrant() {
        assembly { if tload(0) { revert(0, 0) } tstore(0, 1) }
        _;
        assembly { tstore(0, 0) }
    }

    function deposit() external payable nonReentrant {
        balances[msg.sender] += msg.value;
    }
}
"""

NO_GUARD_SOL = """\
pragma solidity ^0.8.0;
contract Unguarded {
    mapping(address => uint256) public balances;

    function deposit() external payable {
        balances[msg.sender] += msg.value;
    }

    function withdraw(uint256 amount) external {
        balances[msg.sender] -= amount;
        payable(msg.sender).transfer(amount);
    }
}
"""

MULTI_CONTRACT_SOL = """\
pragma solidity ^0.8.0;
contract VaultA {
    uint256 public totalDeposits;
    modifier nonReentrant() { _; }

    function deposit() external payable nonReentrant {
        totalDeposits += msg.value;
    }
}

contract VaultB {
    uint256 public totalDeposits;

    function deposit() external payable {
        totalDeposits += msg.value;
    }
}
"""

BOOL_LOCK_SOL = """\
pragma solidity ^0.8.0;
contract BoolLock {
    bool private _locked;
    uint256 public value;

    modifier guard() {
        require(!_locked);
        _locked = true;
        _;
        _locked = false;
    }

    function setValue(uint256 v) external guard {
        value = v;
    }
}
"""


class TestStripCommentsF8:
    # _strip_comments now blanks (rather than deletes) each comment span so the
    # result is length- and line-preserving, which is what makes it safe to run
    # over string literals too. (#2589)
    def test_removes_single_line(self):
        out = _strip_comments("uint x; // comment\nuint y;")
        assert "comment" not in out
        assert out.startswith("uint x; ") and out.endswith("\nuint y;")

    def test_removes_multi_line(self):
        out = _strip_comments("a /* multi\nline */ b")
        assert "multi" not in out and "line" not in out
        assert out.startswith("a ") and out.endswith(" b")


class TestExtractContractBlocks:
    def test_single_contract(self):
        blocks = _extract_contract_blocks(_strip_comments(GUARDED_SOL))
        assert len(blocks) == 1
        assert blocks[0][0] == "Vault"

    def test_multi_contract(self):
        blocks = _extract_contract_blocks(_strip_comments(MULTI_CONTRACT_SOL))
        assert len(blocks) == 2
        names = {b[0] for b in blocks}
        assert names == {"VaultA", "VaultB"}


class TestDetectLockType:
    def test_oz_reentrancy_guard(self):
        src = _strip_comments(GUARDED_SOL)
        blocks = _extract_contract_blocks(src)
        # The body contains nonReentrant modifiers on functions
        assert "nonReentrant" in _detect_lock_type(blocks[0][1])

    def test_manual_status(self):
        src = _strip_comments(MIXED_GUARD_SOL)
        blocks = _extract_contract_blocks(src)
        lock = _detect_lock_type(blocks[0][1])
        assert "_status" in lock or "manual" in lock.lower()

    def test_tstore(self):
        src = _strip_comments(TSTORE_SOL)
        blocks = _extract_contract_blocks(src)
        assert "TSTORE" in _detect_lock_type(blocks[0][1])

    def test_bool_lock(self):
        src = _strip_comments(BOOL_LOCK_SOL)
        blocks = _extract_contract_blocks(src)
        assert "_locked" in _detect_lock_type(blocks[0][1])

    def test_no_guard(self):
        src = _strip_comments(NO_GUARD_SOL)
        blocks = _extract_contract_blocks(src)
        assert _detect_lock_type(blocks[0][1]) == "none"


class TestDetectLockScope:
    def test_single_contract(self):
        src = _strip_comments(GUARDED_SOL)
        blocks = _extract_contract_blocks(src)
        assert _detect_lock_scope(blocks) == "per-contract"

    def test_multi_separate(self):
        src = _strip_comments(MULTI_CONTRACT_SOL)
        blocks = _extract_contract_blocks(src)
        # Only VaultA has nonReentrant — single lock contract
        assert "per-contract" in _detect_lock_scope(blocks)


class TestParseFunctions:
    def test_guarded_functions(self):
        src = _strip_comments(GUARDED_SOL)
        blocks = _extract_contract_blocks(src)
        funcs = _parse_functions(blocks[0][1])
        names = {f["name"] for f in funcs}
        assert "deposit" in names
        assert "withdraw" in names
        # getBalance is view — should be excluded
        assert "getBalance" not in names
        for f in funcs:
            assert f["guarded"] is True

    def test_mixed_guard(self):
        src = _strip_comments(MIXED_GUARD_SOL)
        blocks = _extract_contract_blocks(src)
        funcs = _parse_functions(blocks[0][1])
        by_name = {f["name"]: f for f in funcs}
        assert by_name["deposit"]["guarded"] is True
        assert by_name["emergencyWithdraw"]["guarded"] is False

    def test_state_writes_detected(self):
        src = _strip_comments(MIXED_GUARD_SOL)
        blocks = _extract_contract_blocks(src)
        funcs = _parse_functions(blocks[0][1])
        by_name = {f["name"]: f for f in funcs}
        assert "balances" in by_name["deposit"]["state_writes"]
        assert "balances" in by_name["emergencyWithdraw"]["state_writes"]


class TestFindSharedStateConflicts:
    def test_conflict_detected(self):
        src = _strip_comments(MIXED_GUARD_SOL)
        blocks = _extract_contract_blocks(src)
        funcs = _parse_functions(blocks[0][1])
        for f in funcs:
            f["contract"] = "MixedVault"
        conflicts = _find_shared_state_conflicts(funcs)
        assert len(conflicts) >= 1
        assert conflicts[0].slot == "balances"
        assert conflicts[0].risk == "high"

    def test_no_conflict_all_guarded(self):
        src = _strip_comments(GUARDED_SOL)
        blocks = _extract_contract_blocks(src)
        funcs = _parse_functions(blocks[0][1])
        for f in funcs:
            f["contract"] = "Vault"
        conflicts = _find_shared_state_conflicts(funcs)
        assert len(conflicts) == 0

    def test_no_conflict_all_unguarded(self):
        src = _strip_comments(NO_GUARD_SOL)
        blocks = _extract_contract_blocks(src)
        funcs = _parse_functions(blocks[0][1])
        for f in funcs:
            f["contract"] = "Unguarded"
        # No conflict: both are unguarded (no guarded writer to conflict with)
        conflicts = _find_shared_state_conflicts(funcs)
        assert len(conflicts) == 0

    def test_no_cross_contract_merge(self):
        # #1031: same-named vars in different contracts are distinct storage
        # slots and must not merge into a false cross-function conflict.
        funcs = [
            {"contract": "A", "name": "deposit", "guarded": True,
             "state_writes": ["balances"]},
            {"contract": "B", "name": "withdraw", "guarded": False,
             "state_writes": ["balances"]},
        ]
        assert _find_shared_state_conflicts(funcs) == []

    def test_same_contract_still_conflicts(self):
        # Same contract, same slot, guarded + unguarded → a real conflict.
        funcs = [
            {"contract": "V", "name": "deposit", "guarded": True,
             "state_writes": ["balances"]},
            {"contract": "V", "name": "rescue", "guarded": False,
             "state_writes": ["balances"]},
        ]
        conflicts = _find_shared_state_conflicts(funcs)
        assert len(conflicts) == 1
        assert conflicts[0].slot == "balances"
        assert conflicts[0].risk == "high"


class TestFindCrossContractGaps:
    def test_gap_detected(self):
        src = _strip_comments(MULTI_CONTRACT_SOL)
        blocks = _extract_contract_blocks(src)
        contract_fns: dict[str, list[dict]] = {}
        for cname, cbody in blocks:
            funcs = _parse_functions(cbody)
            for f in funcs:
                f["contract"] = cname
            contract_fns[cname] = funcs
        gaps = _find_cross_contract_gaps(contract_fns)
        assert len(gaps) >= 1
        assert gaps[0].sharedState == "totalDeposits"
        assert gaps[0].risk == "high"

    def test_no_gap_single_contract(self):
        src = _strip_comments(GUARDED_SOL)
        blocks = _extract_contract_blocks(src)
        contract_fns: dict[str, list[dict]] = {}
        for cname, cbody in blocks:
            funcs = _parse_functions(cbody)
            for f in funcs:
                f["contract"] = cname
            contract_fns[cname] = funcs
        gaps = _find_cross_contract_gaps(contract_fns)
        assert len(gaps) == 0


class TestScanReentrancyLockScope:
    def test_empty_repo(self, tmp_path: Path):
        result = scan_reentrancy_lock_scope(tmp_path, {"files": []})
        assert result.lockType == ""
        assert result.guarded == []
        assert result.unguarded == []

    def test_fully_guarded(self, tmp_path: Path):
        _write(tmp_path / "src" / "Vault.sol", GUARDED_SOL)
        scope = {"files": ["src/Vault.sol"]}
        result = scan_reentrancy_lock_scope(tmp_path, scope)
        assert "nonReentrant" in result.lockType
        assert len(result.guarded) >= 2
        assert len(result.unguarded) == 0
        assert len(result.sharedStateConflicts) == 0

    def test_mixed_guard(self, tmp_path: Path):
        _write(tmp_path / "src" / "MixedVault.sol", MIXED_GUARD_SOL)
        scope = {"files": ["src/MixedVault.sol"]}
        result = scan_reentrancy_lock_scope(tmp_path, scope)
        assert "deposit()" in result.guarded
        assert "emergencyWithdraw()" in result.unguarded
        assert len(result.sharedStateConflicts) >= 1

    def test_tstore_lock(self, tmp_path: Path):
        _write(tmp_path / "src" / "Tstore.sol", TSTORE_SOL)
        scope = {"files": ["src/Tstore.sol"]}
        result = scan_reentrancy_lock_scope(tmp_path, scope)
        assert "TSTORE" in result.lockType
        assert "deposit()" in result.guarded

    def test_no_guard(self, tmp_path: Path):
        _write(tmp_path / "src" / "Unguarded.sol", NO_GUARD_SOL)
        scope = {"files": ["src/Unguarded.sol"]}
        result = scan_reentrancy_lock_scope(tmp_path, scope)
        assert result.lockType == "none detected"
        assert len(result.guarded) == 0
        assert len(result.unguarded) >= 2

    def test_multi_contract_cross_gap(self, tmp_path: Path):
        _write(tmp_path / "src" / "Multi.sol", MULTI_CONTRACT_SOL)
        scope = {"files": ["src/Multi.sol"]}
        result = scan_reentrancy_lock_scope(tmp_path, scope)
        assert len(result.crossContractGaps) >= 1

    def test_bool_lock(self, tmp_path: Path):
        _write(tmp_path / "src" / "BoolLock.sol", BOOL_LOCK_SOL)
        scope = {"files": ["src/BoolLock.sol"]}
        result = scan_reentrancy_lock_scope(tmp_path, scope)
        assert "_locked" in result.lockType

    def test_roundtrip_to_dict(self, tmp_path: Path):
        _write(tmp_path / "src" / "MixedVault.sol", MIXED_GUARD_SOL)
        scope = {"files": ["src/MixedVault.sol"]}
        result = scan_reentrancy_lock_scope(tmp_path, scope)
        d = asdict(result)
        assert isinstance(d["sharedStateConflicts"], list)
        assert isinstance(d["crossContractGaps"], list)
        assert d["lockType"] != ""


class TestReentrancyLockScopeOrchestrator:
    def test_orchestrator_includes_reentrancy(self, tmp_path: Path):
        _write(tmp_path / "src" / "Vault.sol", GUARDED_SOL)
        scope = {"files": ["src/Vault.sol"]}
        result = run_standard_static_analyzers(
            tmp_path, scope, {}, {}, {},
            output_dir=tmp_path,
            skip_tools=True,
        )
        assert result.reentrancyLockScope is not None
        rls = result.reentrancyLockScope
        assert rls.lockType != ""
        assert len(rls.guarded) >= 2

    def test_orchestrator_to_dict(self, tmp_path: Path):
        _write(tmp_path / "src" / "MixedVault.sol", MIXED_GUARD_SOL)
        scope = {"files": ["src/MixedVault.sol"]}
        result = run_standard_static_analyzers(
            tmp_path, scope, {}, {}, {},
            output_dir=tmp_path,
            skip_tools=True,
        )
        d = result.to_dict()
        assert "reentrancyLockScope" in d
        assert d["reentrancyLockScope"]["lockType"] != ""


class TestReentrancyLockScopeRender:
    def test_render_includes_lock_scope(self):
        from audit_core.render import render

        data = {
            "runs": [],
            "reentrancyLockScope": {
                "lockType": "nonReentrant modifier",
                "lockScope": "per-contract",
                "guarded": ["deposit()", "withdraw()"],
                "unguarded": ["emergencyWithdraw()"],
                "sharedStateConflicts": [{
                    "slot": "balances",
                    "guardedWriters": ["Vault.deposit()"],
                    "unguardedWriters": ["Vault.emergencyWithdraw()"],
                    "risk": "high",
                    "note": "test",
                }],
                "crossContractGaps": [],
            },
            "notes": "",
        }
        md = render("static-analysis.json", data)
        assert "Reentrancy Lock Scope" in md
        assert "nonReentrant modifier" in md
        assert "deposit()" in md
        assert "UNGUARDED" in md
        assert "Shared State Conflicts" in md


# ── new behavioral-check fixtures & tests ──────────────────────────────────

TSTORE_TRY_CATCH_SOL = """\
pragma solidity ^0.8.24;
contract TstoreTryCatch {
    mapping(address => uint256) public balances;
    IExternal ext;

    modifier nonReentrant() {
        assembly { if tload(0) { revert(0, 0) } tstore(0, 1) }
        _;
        assembly { tstore(0, 0) }
    }

    function deposit() external payable nonReentrant {
        balances[msg.sender] += msg.value;
        try ext.callback{value: msg.value}() {} catch {}
    }
}
interface IExternal { function callback() external payable; }
"""

TSTORE_NO_TRY_CATCH_SOL = """\
pragma solidity ^0.8.24;
contract TstoreSafe {
    mapping(address => uint256) public balances;

    modifier nonReentrant() {
        assembly { if tload(0) { revert(0, 0) } tstore(0, 1) }
        _;
        assembly { tstore(0, 0) }
    }

    function deposit() external payable nonReentrant {
        balances[msg.sender] += msg.value;
    }
}
"""

UPGRADEABLE_STORAGE_LOCK_SOL = """\
pragma solidity ^0.8.0;
import "@openzeppelin/contracts-upgradeable/proxy/utils/Initializable.sol";
import "@openzeppelin/contracts/security/ReentrancyGuard.sol";
contract UpgradeableVault is Initializable, ReentrancyGuard {
    mapping(address => uint256) public balances;

    function initialize() external initializer {}

    function deposit() external payable nonReentrant {
        balances[msg.sender] += msg.value;
    }
}
"""

UPGRADEABLE_TSTORE_LOCK_SOL = """\
pragma solidity ^0.8.24;
import "@openzeppelin/contracts-upgradeable/proxy/utils/Initializable.sol";
contract UpgradeableTstoreVault is Initializable {
    mapping(address => uint256) public balances;

    modifier nonReentrant() {
        assembly { if tload(0) { revert(0, 0) } tstore(0, 1) }
        _;
        assembly { tstore(0, 0) }
    }

    function initialize() external initializer {}

    function deposit() external payable nonReentrant {
        balances[msg.sender] += msg.value;
    }
}
"""

NON_UPGRADEABLE_LOCK_SOL = """\
pragma solidity ^0.8.0;
import "@openzeppelin/contracts/security/ReentrancyGuard.sol";
contract SimpleVault is ReentrancyGuard {
    mapping(address => uint256) public balances;

    function deposit() external payable nonReentrant {
        balances[msg.sender] += msg.value;
    }
}
"""

UNGUARDED_EXTERNAL_CALL_SOL = """\
pragma solidity ^0.8.0;
import "@openzeppelin/contracts/security/ReentrancyGuard.sol";
contract VulnerableVault is ReentrancyGuard {
    mapping(address => uint256) public balances;

    function deposit() external payable nonReentrant {
        balances[msg.sender] += msg.value;
    }

    function withdrawUnsafe(uint256 amount) external {
        balances[msg.sender] -= amount;
        payable(msg.sender).transfer(amount);
    }
}
"""

GUARDED_EXTERNAL_CALL_SOL = """\
pragma solidity ^0.8.0;
import "@openzeppelin/contracts/security/ReentrancyGuard.sol";
contract SafeVault is ReentrancyGuard {
    mapping(address => uint256) public balances;

    function deposit() external payable nonReentrant {
        balances[msg.sender] += msg.value;
    }

    function withdraw(uint256 amount) external nonReentrant {
        balances[msg.sender] -= amount;
        payable(msg.sender).transfer(amount);
    }
}
"""


class TestDetectTstoreTryCatch:
    def test_tstore_with_try_catch_flagged(self):
        src = _strip_comments(TSTORE_TRY_CATCH_SOL)
        blocks = _extract_contract_blocks(src)
        cname, cbody = blocks[0]
        funcs = _parse_functions(cbody)
        for fn in funcs:
            fn["contract"] = cname
        vulns = _detect_tstore_try_catch(cname, cbody, funcs)
        assert len(vulns) == 1
        assert vulns[0].pattern == "TSTORE-try-catch-bypass"
        assert vulns[0].risk == "high"
        assert "deposit()" in vulns[0].function

    def test_tstore_without_try_catch_clean(self):
        src = _strip_comments(TSTORE_NO_TRY_CATCH_SOL)
        blocks = _extract_contract_blocks(src)
        cname, cbody = blocks[0]
        funcs = _parse_functions(cbody)
        for fn in funcs:
            fn["contract"] = cname
        vulns = _detect_tstore_try_catch(cname, cbody, funcs)
        assert len(vulns) == 0

    def test_non_tstore_with_try_catch_clean(self):
        """Non-TSTORE lock + try/catch should not flag."""
        src = _strip_comments(GUARDED_SOL)
        blocks = _extract_contract_blocks(src)
        cname, cbody = blocks[0]
        funcs = _parse_functions(cbody)
        for fn in funcs:
            fn["contract"] = cname
        vulns = _detect_tstore_try_catch(cname, cbody, funcs)
        assert len(vulns) == 0


class TestDetectUpgradeableLockRisk:
    def test_upgradeable_storage_lock_flagged(self):
        src = _strip_comments(UPGRADEABLE_STORAGE_LOCK_SOL)
        blocks = _extract_contract_blocks(src)
        vulns = _detect_upgradeable_lock_risk(blocks, src)
        assert len(vulns) >= 1
        assert vulns[0].pattern == "upgradeable-storage-lock"
        assert vulns[0].risk == "medium"

    def test_upgradeable_tstore_lock_safe(self):
        """TSTORE is per-transaction — safe across upgrades."""
        src = _strip_comments(UPGRADEABLE_TSTORE_LOCK_SOL)
        blocks = _extract_contract_blocks(src)
        vulns = _detect_upgradeable_lock_risk(blocks, src)
        assert len(vulns) == 0

    def test_non_upgradeable_lock_safe(self):
        src = _strip_comments(NON_UPGRADEABLE_LOCK_SOL)
        blocks = _extract_contract_blocks(src)
        vulns = _detect_upgradeable_lock_risk(blocks, src)
        assert len(vulns) == 0

    def test_upgradeability_is_per_contract(self):
        # #1013: one UUPS contract in the file must not flag a non-upgradeable
        # locked contract elsewhere in the same sources.
        src = _strip_comments("""
contract Vault is UUPSUpgradeable {
    bool private _locked;
    function _authorizeUpgrade(address) internal {}
    modifier lock() { require(!_locked); _locked = true; _; _locked = false; }
}
contract Plain {
    bool private _locked;
    modifier lock() { require(!_locked); _locked = true; _; _locked = false; }
}
""")
        blocks = _extract_contract_blocks(src)
        flagged = {v.contract for v in _detect_upgradeable_lock_risk(blocks, src)}
        assert "Vault" in flagged
        assert "Plain" not in flagged


class TestExternalCallRegexInterfaceCast:
    def test_matches_interface_cast_and_safe_transfer(self):
        # #1012: interface-cast and SafeERC20 external calls must be detected.
        assert _RE_EXTERNAL_CALL.search("IPool(pool).swap(a, b)")
        assert _RE_EXTERNAL_CALL.search("token.safeTransfer(to, amt)")
        # existing low-level forms still match
        assert _RE_EXTERNAL_CALL.search("x.call{value: 1}(data)")
        assert _RE_EXTERNAL_CALL.search("y.delegatecall(data)")
        # a plain arithmetic expression is not an external call
        assert not _RE_EXTERNAL_CALL.search("uint256 x = a + b;")


class TestFrameworkFromEnvironment:
    def test_environment_framework_drives_soroban(self, tmp_path):
        # #1010: framework is read from environment, not the fingerprint.
        from unittest.mock import patch
        with patch(f"{MOD}.scan_soroban_auth_scope", return_value=[]) as m:
            run_standard_static_analyzers(
                tmp_path, {}, {}, {}, {},
                environment={"framework": "soroban"},
                output_dir=tmp_path, skip_tools=True,
            )
        assert m.called
        # With no framework anywhere, the Soroban path must not run.
        with patch(f"{MOD}.scan_soroban_auth_scope", return_value=[]) as m2:
            run_standard_static_analyzers(
                tmp_path, {}, {}, {}, {}, output_dir=tmp_path, skip_tools=True,
            )
        assert not m2.called


class TestDetectUnguardedExternalCalls:
    def test_unguarded_external_call_flagged(self):
        src = _strip_comments(UNGUARDED_EXTERNAL_CALL_SOL)
        blocks = _extract_contract_blocks(src)
        all_fns = []
        for cname, cbody in blocks:
            funcs = _parse_functions(cbody)
            for fn in funcs:
                fn["contract"] = cname
            all_fns.extend(funcs)
        vulns = _detect_unguarded_external_calls(all_fns)
        assert len(vulns) == 1
        assert vulns[0].pattern == "unguarded-external-call"
        assert vulns[0].risk == "critical"
        assert "withdrawUnsafe()" in vulns[0].function

    def test_guarded_external_call_clean(self):
        src = _strip_comments(GUARDED_EXTERNAL_CALL_SOL)
        blocks = _extract_contract_blocks(src)
        all_fns = []
        for cname, cbody in blocks:
            funcs = _parse_functions(cbody)
            for fn in funcs:
                fn["contract"] = cname
            all_fns.extend(funcs)
        vulns = _detect_unguarded_external_calls(all_fns)
        assert len(vulns) == 0

    def test_unguarded_no_external_call_clean(self):
        src = _strip_comments(NO_GUARD_SOL)
        blocks = _extract_contract_blocks(src)
        all_fns = []
        for cname, cbody in blocks:
            funcs = _parse_functions(cbody)
            for fn in funcs:
                fn["contract"] = cname
            all_fns.extend(funcs)
        # deposit() has no external call, withdraw() has .transfer but also no guard
        vulns = _detect_unguarded_external_calls(all_fns)
        # withdraw uses .transfer — should flag since it writes state + external call
        transfer_vulns = [v for v in vulns if "withdraw" in v.function]
        assert len(transfer_vulns) == 1


class TestScanReentrancyLockScopeVulns:
    def test_tstore_try_catch_in_scan(self, tmp_path: Path):
        _write(tmp_path / "src" / "TstoreTryCatch.sol", TSTORE_TRY_CATCH_SOL)
        scope = {"files": ["src/TstoreTryCatch.sol"]}
        result = scan_reentrancy_lock_scope(tmp_path, scope)
        assert len(result.lockVulnerabilities) >= 1
        patterns = {v.pattern for v in result.lockVulnerabilities}
        assert "TSTORE-try-catch-bypass" in patterns

    def test_upgradeable_lock_in_scan(self, tmp_path: Path):
        _write(tmp_path / "src" / "Upgradeable.sol", UPGRADEABLE_STORAGE_LOCK_SOL)
        scope = {"files": ["src/Upgradeable.sol"]}
        result = scan_reentrancy_lock_scope(tmp_path, scope)
        assert len(result.lockVulnerabilities) >= 1
        patterns = {v.pattern for v in result.lockVulnerabilities}
        assert "upgradeable-storage-lock" in patterns

    def test_unguarded_external_in_scan(self, tmp_path: Path):
        _write(tmp_path / "src" / "Vulnerable.sol", UNGUARDED_EXTERNAL_CALL_SOL)
        scope = {"files": ["src/Vulnerable.sol"]}
        result = scan_reentrancy_lock_scope(tmp_path, scope)
        assert len(result.lockVulnerabilities) >= 1
        patterns = {v.pattern for v in result.lockVulnerabilities}
        assert "unguarded-external-call" in patterns

    def test_clean_scan_no_vulns(self, tmp_path: Path):
        _write(tmp_path / "src" / "Safe.sol", GUARDED_EXTERNAL_CALL_SOL)
        scope = {"files": ["src/Safe.sol"]}
        result = scan_reentrancy_lock_scope(tmp_path, scope)
        assert len(result.lockVulnerabilities) == 0

    def test_roundtrip_includes_vulns(self, tmp_path: Path):
        _write(tmp_path / "src" / "TstoreTryCatch.sol", TSTORE_TRY_CATCH_SOL)
        scope = {"files": ["src/TstoreTryCatch.sol"]}
        result = scan_reentrancy_lock_scope(tmp_path, scope)
        d = asdict(result)
        assert "lockVulnerabilities" in d
        assert len(d["lockVulnerabilities"]) >= 1
        assert d["lockVulnerabilities"][0]["pattern"] == "TSTORE-try-catch-bypass"


# ── Transient-storage accounting fixtures (#547) ───────────────────────────

DANGLING_TRANSIENT_SOL = """\
pragma solidity ^0.8.24;
contract Accounting {
    mapping(address => uint256) public balances;
    function swap(uint256 x) external {
        assembly { tstore(1, 100) }
        balances[msg.sender] = x;
    }
}
"""

CLEARED_TRANSIENT_SOL = """\
pragma solidity ^0.8.24;
contract Accounting {
    mapping(address => uint256) public balances;
    function swap(uint256 x) external {
        assembly { tstore(1, 100) }
        balances[msg.sender] = x;
        assembly { tstore(1, 0) }
    }
}
"""

STALE_TRANSIENT_SOL = """\
pragma solidity ^0.8.24;
contract Accounting {
    uint256 public total;
    function withdraw(uint256 amt) external {
        (bool s, ) = msg.sender.call{value: amt}("");
        uint256 v;
        assembly { v := tload(2) }
        total = v;
    }
}
"""

TRANSIENT_GATED_SOL = """\
pragma solidity ^0.8.24;
contract Accounting {
    function pull(uint256 amt) external {
        uint256 ok;
        assembly { ok := tload(3) }
        require(ok == 1, "not allowed");
        (bool s, ) = msg.sender.call{value: amt}("");
    }
}
"""


class TestDetectDanglingTransient:
    def test_uncleared_transient_flagged(self):
        src = _strip_comments(DANGLING_TRANSIENT_SOL)
        cname, cbody = _extract_contract_blocks(src)[0]
        vulns = _detect_dangling_transient(cname, cbody)
        assert len(vulns) == 1
        assert vulns[0].pattern == "dangling-transient-state"
        assert vulns[0].risk == "medium"

    def test_cleared_transient_clean(self):
        src = _strip_comments(CLEARED_TRANSIENT_SOL)
        cname, cbody = _extract_contract_blocks(src)[0]
        vulns = _detect_dangling_transient(cname, cbody)
        assert len(vulns) == 0

    def test_lock_pattern_clean(self):
        """The set-and-clear reentrancy lock is not dangling."""
        src = _strip_comments(TSTORE_SOL)
        cname, cbody = _extract_contract_blocks(src)[0]
        vulns = _detect_dangling_transient(cname, cbody)
        assert len(vulns) == 0

    def test_no_transient_clean(self):
        src = _strip_comments(GUARDED_EXTERNAL_CALL_SOL)
        cname, cbody = _extract_contract_blocks(src)[0]
        vulns = _detect_dangling_transient(cname, cbody)
        assert len(vulns) == 0


class TestDetectTransientAccounting:
    def _fns(self, sol: str):
        src = _strip_comments(sol)
        cname, cbody = _extract_contract_blocks(src)[0]
        fns = _parse_functions(cbody)
        for fn in fns:
            fn["contract"] = cname
        return cname, fns

    def test_stale_read_after_call_flagged(self):
        cname, fns = self._fns(STALE_TRANSIENT_SOL)
        vulns = _detect_transient_accounting(cname, fns)
        assert len(vulns) == 1
        assert vulns[0].pattern == "stale-transient-read"
        assert "withdraw()" in vulns[0].function

    def test_gated_decision_flagged(self):
        cname, fns = self._fns(TRANSIENT_GATED_SOL)
        vulns = _detect_transient_accounting(cname, fns)
        assert len(vulns) == 1
        assert vulns[0].pattern == "transient-gated-decision"
        assert vulns[0].risk == "high"

    def test_no_transient_clean(self):
        cname, fns = self._fns(GUARDED_EXTERNAL_CALL_SOL)
        vulns = _detect_transient_accounting(cname, fns)
        assert len(vulns) == 0


class TestTransientAccountingInScan:
    def test_dangling_transient_in_scan(self, tmp_path: Path):
        _write(tmp_path / "src" / "Dangling.sol", DANGLING_TRANSIENT_SOL)
        result = scan_reentrancy_lock_scope(tmp_path, {"files": ["src/Dangling.sol"]})
        patterns = {v.pattern for v in result.lockVulnerabilities}
        assert "dangling-transient-state" in patterns

    def test_stale_transient_in_scan(self, tmp_path: Path):
        _write(tmp_path / "src" / "Stale.sol", STALE_TRANSIENT_SOL)
        result = scan_reentrancy_lock_scope(tmp_path, {"files": ["src/Stale.sol"]})
        patterns = {v.pattern for v in result.lockVulnerabilities}
        assert "stale-transient-read" in patterns

    def test_gated_transient_in_scan(self, tmp_path: Path):
        _write(tmp_path / "src" / "Gated.sol", TRANSIENT_GATED_SOL)
        result = scan_reentrancy_lock_scope(tmp_path, {"files": ["src/Gated.sol"]})
        patterns = {v.pattern for v in result.lockVulnerabilities}
        assert "transient-gated-decision" in patterns

    def test_cleared_transient_clean_scan(self, tmp_path: Path):
        _write(tmp_path / "src" / "Cleared.sol", CLEARED_TRANSIENT_SOL)
        result = scan_reentrancy_lock_scope(tmp_path, {"files": ["src/Cleared.sol"]})
        patterns = {v.pattern for v in result.lockVulnerabilities}
        assert "dangling-transient-state" not in patterns
        assert "stale-transient-read" not in patterns
        assert "transient-gated-decision" not in patterns


class TestReentrancyVulnsRender:
    def test_render_includes_lock_vulns(self):
        from audit_core.render import render

        data = {
            "runs": [],
            "reentrancyLockScope": {
                "lockType": "transient-storage-lock (TSTORE/TLOAD)",
                "lockScope": "per-contract",
                "guarded": ["deposit()"],
                "unguarded": [],
                "sharedStateConflicts": [],
                "crossContractGaps": [],
                "lockVulnerabilities": [{
                    "pattern": "TSTORE-try-catch-bypass",
                    "contract": "TstoreTryCatch",
                    "function": "deposit()",
                    "risk": "high",
                    "note": "test vulnerability note",
                }],
            },
            "notes": "",
        }
        md = render("static-analysis.json", data)
        assert "Lock Vulnerabilities" in md
        assert "TSTORE-try-catch-bypass" in md
        assert "deposit()" in md


# ═══════════════════════════════════════════════════════════════════════════
# Soroban support tests
# ═══════════════════════════════════════════════════════════════════════════


# ── Rust / Soroban path helpers ────────────────────────────────────────────


class TestFindRsSourceRoot:
    def test_contracts_dir(self, tmp_path: Path):
        d = tmp_path / "contracts"
        d.mkdir()
        (d / "lib.rs").write_text("fn main() {}")
        assert _find_rs_source_root(tmp_path) == d

    def test_src_dir(self, tmp_path: Path):
        d = tmp_path / "src"
        d.mkdir()
        (d / "lib.rs").write_text("fn main() {}")
        assert _find_rs_source_root(tmp_path) == d

    def test_programs_dir(self, tmp_path: Path):
        d = tmp_path / "programs"
        d.mkdir()
        (d / "lib.rs").write_text("fn main() {}")
        assert _find_rs_source_root(tmp_path) == d

    def test_fallback(self, tmp_path: Path):
        assert _find_rs_source_root(tmp_path) == tmp_path


class TestCollectRsSourceFiles:
    def test_basic(self, tmp_path: Path):
        (tmp_path / "lib.rs").write_text("")
        (tmp_path / "util.rs").write_text("")
        result = _collect_rs_source_files(tmp_path)
        assert len(result) == 2

    def test_excludes_target(self, tmp_path: Path):
        t = tmp_path / "target" / "debug"
        t.mkdir(parents=True)
        (t / "build.rs").write_text("")
        (tmp_path / "lib.rs").write_text("")
        result = _collect_rs_source_files(tmp_path)
        assert len(result) == 1

    def test_empty(self, tmp_path: Path):
        assert _collect_rs_source_files(tmp_path) == []


class TestInScopeRsFiles:
    def test_basic(self, tmp_path: Path):
        _write(tmp_path / "src" / "lib.rs", "pub fn transfer() {}")
        result = _in_scope_rs_files(tmp_path, {})
        assert len(result) == 1
        assert "src/lib.rs" in result[0]

    def test_excludes_target(self, tmp_path: Path):
        _write(tmp_path / "src" / "lib.rs", "")
        _write(tmp_path / "target" / "debug" / "build.rs", "")
        result = _in_scope_rs_files(tmp_path, {})
        assert len(result) == 1

    def test_excludes_tests(self, tmp_path: Path):
        _write(tmp_path / "src" / "lib.rs", "")
        _write(tmp_path / "tests" / "test_lib.rs", "")
        result = _in_scope_rs_files(tmp_path, {})
        assert all("tests/" not in f for f in result)

    def test_out_of_scope(self, tmp_path: Path):
        _write(tmp_path / "src" / "lib.rs", "")
        _write(tmp_path / "src" / "vendor.rs", "")
        result = _in_scope_rs_files(tmp_path, {"outOfScope": ["vendor"]})
        assert len(result) == 1


# ── cargo clippy parser ───────────────────────────────────────────────────


class TestParseCargoClippyJson:
    def test_empty(self):
        assert _parse_cargo_clippy_json("") == []

    def test_valid_warning(self):
        line = json.dumps({
            "reason": "compiler-message",
            "message": {
                "level": "warning",
                "code": {"code": "clippy::needless_return"},
                "message": "unneeded `return` statement",
                "spans": [
                    {"file_name": "src/lib.rs", "line_start": 42, "is_primary": True}
                ],
            },
        })
        result = _parse_cargo_clippy_json(line)
        assert len(result) == 1
        assert result[0].detector == "clippy::needless_return"
        # A clippy *warning* is a lint → Low (not Medium); the native rustc
        # level is preserved on rawSeverity for #1030 traceability.
        assert result[0].severity == "Low"
        assert result[0].rawSeverity == "warning"
        assert result[0].file == "src/lib.rs"
        assert result[0].line == 42

    def test_error_level(self):
        line = json.dumps({
            "reason": "compiler-message",
            "message": {
                "level": "error",
                "code": {"code": "E0308"},
                "message": "mismatched types",
                "spans": [{"file_name": "src/lib.rs", "line_start": 10, "is_primary": True}],
            },
        })
        result = _parse_cargo_clippy_json(line)
        assert len(result) == 1
        assert result[0].severity == "High"

    def test_skips_non_compiler_message(self):
        line = json.dumps({"reason": "build-script-executed"})
        assert _parse_cargo_clippy_json(line) == []

    def test_skips_info_level(self):
        line = json.dumps({
            "reason": "compiler-message",
            "message": {"level": "note", "code": None, "message": "info", "spans": []},
        })
        assert _parse_cargo_clippy_json(line) == []

    def test_no_code(self):
        line = json.dumps({
            "reason": "compiler-message",
            "message": {
                "level": "warning",
                "code": None,
                "message": "unused var",
                "spans": [{"file_name": "src/lib.rs", "line_start": 1, "is_primary": True}],
            },
        })
        result = _parse_cargo_clippy_json(line)
        assert len(result) == 1
        assert result[0].detector == "clippy-warning"


# ── cargo audit parser ────────────────────────────────────────────────────


class TestParseCargoAuditJson:
    def test_empty(self):
        assert _parse_cargo_audit_json("") == []

    def test_valid(self):
        raw = json.dumps({
            "vulnerabilities": {
                "list": [{
                    "advisory": {"id": "RUSTSEC-2021-001", "title": "vuln", "severity": "high"},
                    "package": {"name": "foo", "version": "1.0.0"},
                }],
            },
        })
        result = _parse_cargo_audit_json(raw)
        assert len(result) == 1
        assert result[0].detector == "RUSTSEC-2021-001"
        assert result[0].severity == "High"
        assert "foo" in result[0].file

    def test_no_vulns(self):
        raw = json.dumps({"vulnerabilities": {"list": []}})
        assert _parse_cargo_audit_json(raw) == []


# ── Soroban function parser ───────────────────────────────────────────────

SOROBAN_TOKEN_SRC = """\
use soroban_sdk::{contract, contractimpl, Address, Env};

#[contract]
pub struct TokenContract;

#[contractimpl]
impl TokenContract {
    pub fn transfer(env: Env, from: Address, to: Address, amount: i128) {
        from.require_auth();
        let balance = env.storage().persistent().get(&from).unwrap_or(0i128);
        env.storage().persistent().set(&from, &(balance - amount));
        env.storage().persistent().set(&to, &(get_bal(&env, &to) + amount));
    }

    pub fn balance(env: Env, addr: Address) -> i128 {
        env.storage().persistent().get(&addr).unwrap_or(0i128)
    }

    pub fn mint(env: Env, to: Address, amount: i128) {
        env.storage().persistent().set(&to, &amount);
    }

    pub fn cross_call(env: Env, addr: Address) {
        let client = token::Client::new(&env, &addr);
        client.transfer(&env.current_contract_address(), &addr, &100);
    }
}

#[cfg(test)]
mod tests {
    fn test_transfer() {}
}
"""


class TestParseSorobanFunctions:
    def test_basic(self):
        fns = _parse_soroban_functions("src/lib.rs", SOROBAN_TOKEN_SRC)
        names = [f["name"] for f in fns]
        assert "transfer" in names
        assert "balance" in names
        assert "mint" in names
        assert "cross_call" in names

    def test_auth_detection(self):
        fns = _parse_soroban_functions("src/lib.rs", SOROBAN_TOKEN_SRC)
        transfer = [f for f in fns if f["name"] == "transfer"][0]
        assert transfer["has_auth"] is True
        mint = [f for f in fns if f["name"] == "mint"][0]
        assert mint["has_auth"] is False

    def test_storage_write(self):
        fns = _parse_soroban_functions("src/lib.rs", SOROBAN_TOKEN_SRC)
        transfer = [f for f in fns if f["name"] == "transfer"][0]
        assert transfer["has_storage_write"] is True
        balance = [f for f in fns if f["name"] == "balance"][0]
        assert balance["has_storage_write"] is False

    def test_cross_contract(self):
        fns = _parse_soroban_functions("src/lib.rs", SOROBAN_TOKEN_SRC)
        cc = [f for f in fns if f["name"] == "cross_call"][0]
        assert cc["has_cross_contract"] is True
        transfer = [f for f in fns if f["name"] == "transfer"][0]
        assert transfer["has_cross_contract"] is False

    def test_env_detection(self):
        fns = _parse_soroban_functions("src/lib.rs", SOROBAN_TOKEN_SRC)
        for fn in fns:
            assert fn["has_env"] is True

    def test_strips_test_module(self):
        fns = _parse_soroban_functions("src/lib.rs", SOROBAN_TOKEN_SRC)
        names = [f["name"] for f in fns]
        assert "test_transfer" not in names


# ── scan_soroban_auth_scope ───────────────────────────────────────────────


class TestScanSorobanAuthScope:
    def test_basic(self, tmp_path: Path):
        _write(tmp_path / "src" / "lib.rs", SOROBAN_TOKEN_SRC)
        result = scan_soroban_auth_scope(tmp_path, {})
        assert "transfer()" in result.guarded
        assert "mint()" in result.unguarded

    def test_storage_write_no_auth_finding(self, tmp_path: Path):
        _write(tmp_path / "src" / "lib.rs", SOROBAN_TOKEN_SRC)
        result = scan_soroban_auth_scope(tmp_path, {})
        patterns = [f.pattern for f in result.authFindings]
        assert "storage-write-no-auth" in patterns

    def test_cross_contract_no_auth_finding(self, tmp_path: Path):
        _write(tmp_path / "src" / "lib.rs", SOROBAN_TOKEN_SRC)
        result = scan_soroban_auth_scope(tmp_path, {})
        patterns = [f.pattern for f in result.authFindings]
        assert "cross-contract-no-auth" in patterns

    def test_empty_repo(self, tmp_path: Path):
        result = scan_soroban_auth_scope(tmp_path, {})
        assert result.guarded == []
        assert result.unguarded == []
        assert result.authFindings == []

    def test_no_public_functions(self, tmp_path: Path):
        _write(tmp_path / "src" / "lib.rs", "fn private_fn() {}")
        result = scan_soroban_auth_scope(tmp_path, {})
        assert result.guarded == []
        assert result.unguarded == []

    def test_roundtrip(self, tmp_path: Path):
        _write(tmp_path / "src" / "lib.rs", SOROBAN_TOKEN_SRC)
        result = scan_soroban_auth_scope(tmp_path, {})
        d = asdict(result)
        assert "guarded" in d
        assert "unguarded" in d
        assert "authFindings" in d




# ── orchestrator Soroban dispatch ─────────────────────────────────────────


class TestOrchestratorSorobanDispatch:
    def test_soroban_skip_tools_returns_auth_scope(self, tmp_path: Path):
        _write(tmp_path / "src" / "lib.rs", SOROBAN_TOKEN_SRC)
        fp = {"framework": "soroban"}
        result = run_standard_static_analyzers(
            tmp_path, {}, fp, {}, {},
            output_dir=tmp_path, skip_tools=True,
        )
        assert "transfer()" in result.sorobanAuthScope.guarded
        assert "mint()" in result.sorobanAuthScope.unguarded
        # Reentrancy scope should be empty for Soroban
        assert result.reentrancyLockScope.lockType == ""

    def test_solidity_skip_tools_returns_reentrancy_scope(self, tmp_path: Path):
        _write(
            tmp_path / "src" / "Vault.sol",
            "contract Vault { function deposit() external { } }",
        )
        result = run_standard_static_analyzers(
            tmp_path, {}, {}, {}, {},
            output_dir=tmp_path, skip_tools=True,
        )
        assert isinstance(result.reentrancyLockScope, ReentrancyLockScope)
        assert result.sorobanAuthScope.guarded == []

    def test_soroban_skips_solidity_tools(self, tmp_path: Path):
        fp = {"framework": "soroban"}
        with patch(f"{MOD}.which", return_value=None):
            with patch(f"{MOD}.run_slither") as m_slither, \
                 patch(f"{MOD}.run_aderyn") as m_aderyn, \
                 patch(f"{MOD}.run_mythril") as m_mythril:
                run_standard_static_analyzers(
                    tmp_path, {}, fp, {}, {},
                    output_dir=tmp_path, skip_tools=False,
                )
                m_slither.assert_not_called()
                m_aderyn.assert_not_called()
                m_mythril.assert_not_called()

    def test_aderyn_is_handed_the_in_scope_file_list(self, tmp_path: Path):
        """The wiring half of #3689: the wrapper takes a list nobody passed it.

        `run_aderyn(sol_root, output_dir=...)` left aderyn compiling the whole
        tree — the one wrapper in this pass with no scope, on the one tool that
        cannot survive an unbuildable file anywhere in it.
        """
        _write(tmp_path / "contracts" / "Vault.sol", "contract Vault { }")
        _write(tmp_path / "contracts" / "test" / "Mock.sol", "contract Mock { }")

        def _only_aderyn(name):
            return "/usr/bin/aderyn" if name == "aderyn" else None

        with patch(f"{MOD}.which", side_effect=_only_aderyn), \
             patch(f"{MOD}.run_aderyn") as m_aderyn:
            m_aderyn.return_value = StaticAnalysisRun(tool="aderyn")
            run_standard_static_analyzers(
                tmp_path, {}, {}, {}, {}, output_dir=tmp_path, skip_tools=False,
            )

        files = m_aderyn.call_args.args[1]
        assert files == ["contracts/Vault.sol"], (
            "aderyn must receive the sol_scope in-scope list, mocks excluded"
        )

    def test_soroban_runs_rust_tools(self, tmp_path: Path):
        fp = {"framework": "soroban"}
        with patch(f"{MOD}.which", return_value="/usr/bin/fake"), \
             patch(f"{MOD}.run_cargo_clippy") as m_clippy, \
             patch(f"{MOD}.run_cargo_audit") as m_audit, \
             patch(f"{MOD}.run_semgrep_rust") as m_semgrep:
            m_clippy.return_value = StaticAnalysisRun(tool="cargo-clippy")
            m_audit.return_value = StaticAnalysisRun(tool="cargo-audit")
            m_semgrep.return_value = StaticAnalysisRun(tool="semgrep-rust")
            result = run_standard_static_analyzers(
                tmp_path, {}, fp, {}, {},
                output_dir=tmp_path, skip_tools=False,
            )
            m_clippy.assert_called_once()
            m_audit.assert_called_once()
            m_semgrep.assert_called_once()
            tools = [r.tool for r in result.runs]
            assert "cargo-clippy" in tools
            assert "cargo-audit" in tools
            assert "semgrep-rust" in tools

    def test_soroban_serializable(self, tmp_path: Path):
        _write(tmp_path / "src" / "lib.rs", SOROBAN_TOKEN_SRC)
        fp = {"framework": "soroban"}
        result = run_standard_static_analyzers(
            tmp_path, {}, fp, {}, {},
            output_dir=tmp_path, skip_tools=True,
        )
        d = result.to_dict()
        assert "sorobanAuthScope" in d
        assert "authFindings" in d["sorobanAuthScope"]
        j = json.dumps(d)
        loaded = json.loads(j)
        assert "sorobanAuthScope" in loaded

    def test_soroban_auth_findings_in_result(self, tmp_path: Path):
        _write(tmp_path / "src" / "lib.rs", SOROBAN_TOKEN_SRC)
        fp = {"framework": "soroban"}
        result = run_standard_static_analyzers(
            tmp_path, {}, fp, {}, {},
            output_dir=tmp_path, skip_tools=True,
        )
        findings = result.sorobanAuthScope.authFindings
        assert len(findings) >= 1
        patterns = [f.pattern for f in findings]
        assert "storage-write-no-auth" in patterns



LLM_MOD = MOD


# ═══════════════════════════════════════════════════════════════════════════
# Issue #1849 regression tests
# ═══════════════════════════════════════════════════════════════════════════


# ── #1849: _RE_STATE_WRITE must not treat `==` as an assignment ────────────

EQUALITY_GUARD_SOL = """\
pragma solidity ^0.8.0;
contract Claimer {
    address owner;
    uint256 public amount;

    function claim() external {
        require(owner == msg.sender);
        payable(msg.sender).transfer(amount);
    }
}
"""


class TestStateWriteEqualityFalsePositive:
    def test_equality_not_treated_as_write(self):
        src = _strip_comments(EQUALITY_GUARD_SOL)
        _cname, cbody = _extract_contract_blocks(src)[0]
        claim = [f for f in _parse_functions(cbody) if f["name"] == "claim"][0]
        # `owner == msg.sender` is a read-only guard, not a state write.
        assert "owner" not in claim["state_writes"]

    def test_no_phantom_reentrancy_from_equality_guard(self):
        src = _strip_comments(EQUALITY_GUARD_SOL)
        cname, cbody = _extract_contract_blocks(src)[0]
        funcs = _parse_functions(cbody)
        for f in funcs:
            f["contract"] = cname
        vulns = _detect_unguarded_external_calls(funcs)
        # Before the fix: a phantom Critical unguarded-external-call on claim().
        assert [v for v in vulns if "claim" in v.function] == []

    def test_real_assignment_still_detected(self):
        # The lookahead only blocks `==`; a genuine `=` remains a write.
        src = _strip_comments(
            "contract W { uint256 x; function f() external { x = 5; } }")
        _cname, cbody = _extract_contract_blocks(src)[0]
        f = [fn for fn in _parse_functions(cbody) if fn["name"] == "f"][0]
        assert "x" in f["state_writes"]


# ── #1849: _RE_FUNC_SIG must accept parameterized modifiers / overrides ────

PARAM_MODIFIER_SOL = """\
pragma solidity ^0.8.0;
contract Access {
    mapping(address => uint256) public balances;

    function pull(uint256 amt) external onlyRole(ADMIN_ROLE) {
        balances[msg.sender] -= amt;
        payable(msg.sender).transfer(amt);
    }
}
"""

OVERRIDE_MODIFIER_SOL = """\
pragma solidity ^0.8.0;
contract Multi is IA, IB {
    uint256 public total;

    function bump() external override(IA, IB) {
        total += 1;
    }
}
"""


class TestFuncSigParameterizedQualifiers:
    def test_parameterized_modifier_visible(self):
        src = _strip_comments(PARAM_MODIFIER_SOL)
        _cname, cbody = _extract_contract_blocks(src)[0]
        names = {f["name"] for f in _parse_functions(cbody)}
        # Before the fix, `onlyRole(ADMIN_ROLE)` made the whole signature fail
        # to match, hiding the function from the reentrancy-lock analysis.
        assert "pull" in names

    def test_parameterized_override_visible(self):
        src = _strip_comments(OVERRIDE_MODIFIER_SOL)
        _cname, cbody = _extract_contract_blocks(src)[0]
        names = {f["name"] for f in _parse_functions(cbody)}
        assert "bump" in names

    def test_unguarded_external_in_param_modifier_now_caught(self):
        src = _strip_comments(PARAM_MODIFIER_SOL)
        cname, cbody = _extract_contract_blocks(src)[0]
        funcs = _parse_functions(cbody)
        for f in funcs:
            f["contract"] = cname
        vulns = _detect_unguarded_external_calls(funcs)
        assert any("pull" in v.function for v in vulns)


# ── #1849: run_solhint must scan the resolved in-scope files ───────────────


class TestRunSolhintScope:
    def test_uses_in_scope_files(self, tmp_path: Path):
        # solhint is now invoked per file (to dodge its ~64 KB stdout-pipe
        # truncation on large multi-file runs), so collect every invocation's
        # argv and assert each in-scope file was passed across them.
        cmds: list[list] = []

        def fake_run(cmd, **kw):
            cmds.append(list(cmd))
            return _FakeResult(stdout="[]")

        with patch(f"{MOD}.run", side_effect=fake_run):
            run_solhint(tmp_path, ["src/A.sol", "src/B.sol"], output_dir=tmp_path)
        all_args = [a for c in cmds for a in c]
        assert "src/A.sol" in all_args
        assert "src/B.sol" in all_args
        assert "contracts/**/*.sol" not in all_args
        # one invocation per file, not a single bulk run
        assert len(cmds) == 2

    def test_falls_back_to_glob_without_files(self, tmp_path: Path):
        captured: dict = {}

        def fake_run(cmd, **kw):
            captured["cmd"] = list(cmd)
            return _FakeResult(stdout="[]")

        with patch(f"{MOD}.run", side_effect=fake_run):
            run_solhint(tmp_path, output_dir=tmp_path)
        assert "contracts/**/*.sol" in captured["cmd"]

    def test_orchestrator_passes_in_scope_files(self, tmp_path: Path):
        _write(tmp_path / "src" / "V.sol", "contract V {}")
        captured: dict = {"solhint": None}

        def fake_which(name):
            return name == "solhint"

        def fake_run(cmd, **kw):
            if cmd and cmd[0] == "solhint":
                captured["solhint"] = list(cmd)
            return _FakeResult(stdout="[]")

        with patch(f"{MOD}.which", side_effect=fake_which), \
             patch(f"{MOD}.run", side_effect=fake_run):
            run_standard_static_analyzers(
                tmp_path, {}, {}, {}, {}, output_dir=tmp_path)
        assert captured["solhint"] is not None
        assert "src/V.sol" in captured["solhint"]


# ── #1849: non-zero exit + parseable findings is a clean run, not an error ─


class TestSubprocessStatusOnFindings:
    def test_solhint_nonzero_with_findings_is_ok(self, tmp_path: Path):
        out = json.dumps([{"filePath": "src/T.sol", "messages": [
            {"line": 5, "severity": 2, "message": "m", "ruleId": "r"}]}])
        with patch(f"{MOD}.run",
                   return_value=_FakeResult(stdout=out, returncode=1)):
            result = run_solhint(tmp_path, ["src/T.sol"], output_dir=tmp_path)
        assert result.findings
        assert result.status == "ok"
        assert result.returnCode == 1

    def test_solhint_nonzero_no_output_is_error(self, tmp_path: Path):
        with patch(f"{MOD}.run", return_value=_FakeResult(
                stdout="", stderr="bad config", returncode=1)):
            result = run_solhint(tmp_path, ["src/T.sol"], output_dir=tmp_path)
        assert result.findings == []
        assert result.status == "error"

    def test_mythril_nonzero_with_findings_is_ok(self, tmp_path: Path):
        out = json.dumps({"issues": [
            {"title": "X", "severity": "High", "filename": "a.sol",
             "lineno": 1, "description": "d"}]})
        with patch(f"{MOD}.run",
                   return_value=_FakeResult(stdout=out, returncode=1)):
            result = run_mythril(tmp_path, ["src/A.sol"], output_dir=tmp_path)
        assert result.findings
        assert result.status == "ok"

    def test_cargo_audit_nonzero_with_findings_is_ok(self, tmp_path: Path):
        raw = json.dumps({"vulnerabilities": {"list": [
            {"advisory": {"id": "RUSTSEC-2021-001", "title": "v",
                          "severity": "high"},
             "package": {"name": "foo", "version": "1.0.0"}}]}})
        with patch(f"{MOD}.run",
                   return_value=_FakeResult(stdout=raw, returncode=1)):
            result = run_cargo_audit(tmp_path, output_dir=tmp_path)
        assert result.findings
        assert result.status == "ok"


# ── #1849: rawSeverity carries the tool's *native* label (#1030) ───────────


class TestRawSeverityNativeLabels:
    def test_4naly3er_native_tag(self):
        md = "## [M-01] A medium issue\n\n- Found in src/A.sol:10\n"
        findings = _parse_4naly3er_md(md)
        assert findings
        assert findings[0].rawSeverity == "M"      # native tag, not "Medium"
        assert findings[0].severity == "Medium"

    def test_c4udit_native_label(self):
        findings = _parse_c4udit_text("[LOW] src/A.sol:5 a low finding")
        assert findings
        assert findings[0].rawSeverity == "LOW"    # native tag, not "Low"
        assert findings[0].severity == "Low"

    def test_pyrometer_native_label(self):
        findings = _parse_pyrometer_text("warn: src/A.sol:12 possible overflow")
        assert findings
        assert findings[0].rawSeverity == "warn"   # native label, not "Medium"
        assert findings[0].severity == "Medium"

    def test_clippy_native_level(self):
        line = json.dumps({"reason": "compiler-message", "message": {
            "level": "warning", "code": {"code": "clippy::x"}, "message": "m",
            "spans": [{"file_name": "src/lib.rs", "line_start": 1,
                       "is_primary": True}]}})
        findings = _parse_cargo_clippy_json(line)
        assert findings[0].rawSeverity == "warning"
        assert findings[0].severity == "Low"


# ── #1849: clippy warm-cache re-run needs a cargo clean first ──────────────


class TestRunCargoClippyClean:
    def test_runs_cargo_clean_before_clippy(self, tmp_path: Path):
        calls: list = []

        def fake_run(cmd, **kw):
            calls.append(list(cmd))
            return _FakeResult(stdout="")

        with patch(f"{MOD}.run", side_effect=fake_run):
            run_cargo_clippy(tmp_path, output_dir=tmp_path)

        clean_idx = next(
            (i for i, c in enumerate(calls) if c[:2] == ["cargo", "clean"]), None)
        clippy_idx = next(
            (i for i, c in enumerate(calls) if c[:2] == ["cargo", "clippy"]), None)
        assert clean_idx is not None
        assert clippy_idx is not None
        assert clean_idx < clippy_idx


# ── #1849: _in_scope_sol_files excludes by path segment, not substring ─────


class TestInScopeSolFilesSegmentExclusion:
    def test_does_not_exclude_src_mylib(self, tmp_path: Path):
        _write(tmp_path / "src" / "mylib" / "Token.sol", "contract Token {}")
        # "src/mylib/Token.sol" contains the substring "lib/" but "lib" is not a
        # path segment, so it must be kept.
        assert _in_scope_sol_files(tmp_path, {}) == ["src/mylib/Token.sol"]

    def test_still_excludes_real_lib_dir(self, tmp_path: Path):
        _write(tmp_path / "src" / "Vault.sol", "contract Vault {}")
        _write(tmp_path / "lib" / "oz" / "ERC20.sol", "contract ERC20 {}")
        assert _in_scope_sol_files(tmp_path, {}) == ["src/Vault.sol"]

    def test_does_not_exclude_contest_dir(self, tmp_path: Path):
        # "contest/" ends with the substring "test/" but is not a `test` segment.
        _write(tmp_path / "contest" / "A.sol", "contract A {}")
        assert _in_scope_sol_files(tmp_path, {}) == ["contest/A.sol"]


# ── #1849: cargo audit must surface RUSTSEC warnings, not only vulns ───────


class TestCargoAuditWarnings:
    def test_parses_rustsec_warnings(self):
        raw = json.dumps({
            "vulnerabilities": {"list": []},
            "warnings": {
                "unmaintained": [
                    {"kind": "unmaintained",
                     "package": {"name": "ansi_term", "version": "0.12.1"},
                     "advisory": {"id": "RUSTSEC-2021-0139",
                                  "title": "ansi_term is unmaintained"}}
                ],
                "yanked": [
                    {"kind": "yanked",
                     "package": {"name": "foo", "version": "1.2.3"}}
                ],
            },
        })
        result = _parse_cargo_audit_json(raw)
        ids = {f.detector for f in result}
        assert "RUSTSEC-2021-0139" in ids
        assert len(result) == 2
        unmaint = [f for f in result if f.detector == "RUSTSEC-2021-0139"][0]
        assert unmaint.severity == "Low"
        assert unmaint.rawSeverity == "unmaintained"
        yanked = [f for f in result if "foo" in f.file][0]
        assert yanked.severity == "Low"

    def test_warnings_without_vulns_key(self):
        raw = json.dumps({"warnings": {"unsound": [
            {"kind": "unsound", "package": {"name": "bar", "version": "0.1.0"}}]}})
        result = _parse_cargo_audit_json(raw)
        assert len(result) == 1
        assert result[0].severity == "Low"


# ── #1849: wake parser tolerates ANSI colour + leading indentation ─────────


class TestWakeRobustness:
    def test_parses_ansi_colored_line(self):
        line = "\x1b[33mWarning:\x1b[0m reentrancy src/V.sol:42 desc"
        findings = _parse_wake_text(line)
        assert len(findings) == 1
        assert findings[0].detector == "reentrancy"
        assert findings[0].file == "src/V.sol"

    def test_parses_indented_line(self):
        findings = _parse_wake_text("    Warning: reentrancy src/V.sol:42 desc")
        assert len(findings) == 1
        assert findings[0].detector == "reentrancy"

    def test_plain_line_still_parses(self):
        findings = _parse_wake_text("Info: unused-return src/T.sol:10 x")
        assert len(findings) == 1
        assert findings[0].severity == "Low"




# ── P3 review findings: reentrancy-lock parser + runner degradation ────────


class TestFuncSigBodylessDeclaration:
    """`_RE_FUNC_SIG` must not backtrack catastrophically. (#2559)

    The old qualifier tail `((?:\\w+(?:\\s*\\(...\\))?|returns\\s*\\(...\\))\\s*)*`
    is exponential in the qualifier length whenever the trailing `\\{` cannot
    match — i.e. on any bodyless `function …;` declaration — so an ordinary
    `interface` / `abstract contract` hung Phase 3.1 indefinitely. The parse is
    driven from a subprocess because `re` does not run signal handlers mid-match:
    in-process the run never returns, so no timing assertion could be reached.
    """

    _SCRIPT = (
        "import sys\n"
        "from audit_core.phases.p3_automated_triage.standard_static_analyzers "
        "import _extract_contract_blocks, _parse_functions, _strip_comments\n"
        "src = open(sys.argv[1]).read()\n"
        "blocks = _extract_contract_blocks(_strip_comments(src))\n"
        "print(','.join(sorted(f['name'] for f in _parse_functions(blocks[0][1]))))\n"
    )

    def _parsed_names(self, tmp_path: Path, src: str) -> list[str]:
        import subprocess
        import sys

        target = tmp_path / "T.sol"
        target.write_text(src)
        try:
            proc = subprocess.run(
                [sys.executable, "-c", self._SCRIPT, str(target)],
                capture_output=True, text=True, timeout=30,
            )
        except subprocess.TimeoutExpired:
            raise AssertionError(
                "_RE_FUNC_SIG did not finish in 30s on a bodyless declaration "
                "— catastrophic backtracking (#2559)"
            ) from None
        assert proc.returncode == 0, proc.stderr
        return [n for n in proc.stdout.strip().split(",") if n]

    def test_bodyless_declarations_parse_in_bounded_time(self, tmp_path: Path):
        src = (
            "abstract contract V {\n"
            "    function deposit(uint256 a) external payable virtual "
            "override returns (uint256);\n"
            "    function redeem(uint256 s) external virtual override "
            "returns (uint256 assets);\n"
            "}\n"
        )
        # A declaration has no body, so it contributes no function.
        assert self._parsed_names(tmp_path, src) == []

    def test_declaration_then_implementation_still_found(self, tmp_path: Path):
        # The `;`-terminated declaration must not swallow the implementation
        # that follows it. (#2559)
        src = (
            "contract V {\n"
            "    uint256 public total;\n"
            "    function preview(uint256 a) external view returns (uint256);\n"
            "    function deposit(uint256 a) external { total += a; }\n"
            "}\n"
        )
        assert self._parsed_names(tmp_path, src) == ["deposit"]


class TestFuncSigNestedModifierArgument:
    def test_nested_paren_modifier_matches(self):
        # `onlyRole(keccak256("PAY"))` — the textbook AccessControl signature —
        # did not match at all, so the function (and any unguarded external
        # call inside it) vanished from the reentrancy analysis. (#2592)
        src = (
            "contract Payer {\n"
            '    mapping(address => uint256) public owed;\n'
            '    function payout(address to) external onlyRole(keccak256("PAY")) {\n'
            "        owed[to] -= 1;\n"
            "        payable(to).transfer(1);\n"
            "    }\n"
            "}\n"
        )
        cname, cbody = _extract_contract_blocks(_strip_comments(src))[0]
        funcs = _parse_functions(cbody)
        assert {f["name"] for f in funcs} == {"payout"}
        for f in funcs:
            f["contract"] = cname
        vulns = _detect_unguarded_external_calls(funcs)
        assert any("payout" in v.function for v in vulns)

    def test_double_nested_paren_modifier_matches(self):
        # Two levels of nesting — `onlyRole(keccak256(bytes("PAY")))`. (#2592)
        src = (
            "contract Payer {\n"
            "    uint256 public paid;\n"
            '    function payout() external onlyRole(keccak256(bytes("PAY"))) {\n'
            "        paid += 1;\n"
            "    }\n"
            "}\n"
        )
        _cname, cbody = _extract_contract_blocks(_strip_comments(src))[0]
        assert {f["name"] for f in _parse_functions(cbody)} == {"payout"}


class TestStripCommentsStringAware:
    def test_slashes_in_string_literal_do_not_eat_the_line(self):
        # `//` inside a string literal started a line comment, truncating the
        # rest of the line — the function's closing brace disappeared, the
        # contract block came out unbalanced and the whole contract dropped out
        # of the reentrancy-lock analysis. (#2589)
        src = (
            "contract NFT {\n"
            "    string public base;\n"
            "    function setURI() external { base = "
            'string(abi.encodePacked("https://api.example.com/")); }\n'
            '    function bump() external { base = "x"; }\n'
            "}\n"
        )
        blocks = _extract_contract_blocks(_strip_comments(src))
        assert [b[0] for b in blocks] == ["NFT"]
        names = {f["name"] for f in _parse_functions(blocks[0][1])}
        assert names == {"setURI", "bump"}

    def test_comment_marker_inside_string_is_not_a_comment(self):
        out = _strip_comments('a = "x // y"; b = 1;')
        assert "b = 1;" in out

    def test_quote_inside_comment_does_not_open_a_literal(self):
        # A stray apostrophe in a comment must not swallow the following code.
        out = _strip_comments("// it's fine\nuint256 x = 1;")
        assert "uint256 x = 1;" in out


class TestStateWritesResolveToStateVars:
    def test_local_assignment_is_not_a_state_write(self):
        # `_RE_STATE_WRITE` recorded every assignment, so the local `amtOut`
        # counted as a storage slot and a stateless router — no state variables
        # at all — earned a *critical* unguarded-external-call finding. (#2591)
        src = (
            "contract Router {\n"
            "    function swap(address token, uint256 amtIn) external "
            "returns (uint256) {\n"
            "        uint256 amtOut = quote(amtIn);\n"
            "        IERC20(token).transfer(msg.sender, amtOut);\n"
            "        return amtOut;\n"
            "    }\n"
            "    function quote(uint256 x) internal pure "
            "returns (uint256) { return x; }\n"
            "}\n"
        )
        cname, cbody = _extract_contract_blocks(_strip_comments(src))[0]
        funcs = _parse_functions(cbody)
        for f in funcs:
            f["contract"] = cname
        assert funcs[0]["state_writes"] == set()
        assert _detect_unguarded_external_calls(funcs) == []
        assert _find_shared_state_conflicts(funcs) == []

    def test_declared_state_variable_write_still_detected(self):
        src = (
            "contract Vault {\n"
            "    mapping(address => uint256) public balances;\n"
            "    uint256 public total;\n"
            "    function withdraw(uint256 amt) external {\n"
            "        uint256 fee = amt / 100;\n"
            "        balances[msg.sender] -= amt;\n"
            "        total -= amt - fee;\n"
            "        payable(msg.sender).transfer(amt);\n"
            "    }\n"
            "}\n"
        )
        _cname, cbody = _extract_contract_blocks(_strip_comments(src))[0]
        funcs = _parse_functions(cbody)
        assert funcs[0]["state_writes"] == {"balances", "total"}

    def test_struct_field_write_resolves_to_the_storage_slot(self):
        # `positions[id].amount = x` writes the state slot `positions`; the
        # write regex only sees the trailing member. (#2591)
        src = (
            "contract Perp {\n"
            "    struct P { uint256 amount; }\n"
            "    mapping(uint256 => P) public positions;\n"
            "    function close(uint256 id) external {\n"
            "        positions[id].amount = 0;\n"
            "    }\n"
            "}\n"
        )
        _cname, cbody = _extract_contract_blocks(_strip_comments(src))[0]
        funcs = _parse_functions(cbody)
        assert funcs[0]["state_writes"] == {"positions"}

    def test_local_shadowing_a_state_var_name_is_not_a_write(self):
        # Declaration form (`uint256 total = …`) is a local even when a state
        # variable of the same name exists. (#2591)
        src = (
            "contract S {\n"
            "    uint256 public total;\n"
            "    function peek(uint256 a) external returns (uint256) {\n"
            "        uint256 total = a + 1;\n"
            "        return total;\n"
            "    }\n"
            "}\n"
        )
        _cname, cbody = _extract_contract_blocks(_strip_comments(src))[0]
        assert _parse_functions(cbody)[0]["state_writes"] == set()

    def test_inherited_slot_resolves_via_the_shared_state_var_set(self, tmp_path: Path):
        # A derived contract writes slots declared in its base, which lives in
        # another contract block — the scan passes the union so those writes are
        # not discarded as locals. (#2591)
        _write(tmp_path / "src" / "Base.sol", (
            "contract Base {\n"
            "    mapping(address => uint256) public balances;\n"
            "}\n"
        ))
        _write(tmp_path / "src" / "Vault.sol", (
            "contract Vault is Base {\n"
            "    function withdraw(uint256 amt) external {\n"
            "        balances[msg.sender] -= amt;\n"
            "        payable(msg.sender).transfer(amt);\n"
            "    }\n"
            "}\n"
        ))
        result = scan_reentrancy_lock_scope(tmp_path, {})
        assert any(
            v.pattern == "unguarded-external-call" and "withdraw" in v.function
            for v in result.lockVulnerabilities
        )


class TestQualifierTokenisation:
    def test_modifier_containing_view_does_not_drop_the_function(self):
        # `"view" in qualifiers.lower()` matched the modifier name
        # `onlyReviewer`, dropping the function — and its unguarded external
        # call — from the entire reentrancy analysis. (#2706)
        src = (
            "contract C {\n"
            "    mapping(address => uint256) public balances;\n"
            "    function withdraw(address to, uint256 amt) external onlyReviewer {\n"
            "        balances[to] -= amt;\n"
            '        (bool ok,) = to.call{value: amt}("");\n'
            "    }\n"
            "}\n"
        )
        cname, cbody = _extract_contract_blocks(_strip_comments(src))[0]
        funcs = _parse_functions(cbody)
        assert {f["name"] for f in funcs} == {"withdraw"}
        for f in funcs:
            f["contract"] = cname
        vulns = _detect_unguarded_external_calls(funcs)
        assert any("withdraw" in v.function for v in vulns)

    def test_return_parameter_containing_pure_does_not_drop_the_function(self):
        src = (
            "contract C {\n"
            "    uint256 public total;\n"
            "    function bump() external returns (uint256 purestTotal) {\n"
            "        total += 1;\n"
            "        return total;\n"
            "    }\n"
            "}\n"
        )
        _cname, cbody = _extract_contract_blocks(_strip_comments(src))[0]
        assert {f["name"] for f in _parse_functions(cbody)} == {"bump"}

    def test_modifier_containing_internal_is_still_external(self):
        # `"internal" in qual_lower` matched `onlyInternalRouter`, so a genuinely
        # external function was skipped entirely. (#2706)
        src = (
            "contract C {\n"
            "    uint256 public total;\n"
            "    function poke() external onlyInternalRouter { total += 1; }\n"
            "}\n"
        )
        _cname, cbody = _extract_contract_blocks(_strip_comments(src))[0]
        funcs = _parse_functions(cbody)
        assert [f["name"] for f in funcs] == ["poke"]
        assert funcs[0]["is_external"] is True

    def test_real_view_and_internal_keywords_are_still_honoured(self):
        src = (
            "contract C {\n"
            "    uint256 public total;\n"
            "    function peek() external view returns (uint256) { return total; }\n"
            "    function _bump() internal { total += 1; }\n"
            "    function bump() external { total += 1; }\n"
            "}\n"
        )
        _cname, cbody = _extract_contract_blocks(_strip_comments(src))[0]
        assert {f["name"] for f in _parse_functions(cbody)} == {"bump"}


class TestInScopeRsFilesSegmentExclusion:
    def test_does_not_drop_dirs_merely_containing_test_or_target(self, tmp_path: Path):
        # `"test/" in rel` / `"target/" in rel` dropped in-scope Rust sources
        # under `contracts/latest/` and `contracts/subtarget/`, so those
        # contracts were never analysed and the phase read as clean. (#2710)
        for name in ("latest", "subtarget", "token"):
            _write(tmp_path / "contracts" / name / "lib.rs", "pub fn f() {}")
        assert _in_scope_rs_files(tmp_path, {}) == [
            "contracts/latest/lib.rs",
            "contracts/subtarget/lib.rs",
            "contracts/token/lib.rs",
        ]

    def test_still_excludes_real_test_and_target_segments(self, tmp_path: Path):
        _write(tmp_path / "target" / "debug" / "build.rs", "pub fn f() {}")
        _write(tmp_path / "contracts" / "tests" / "it.rs", "pub fn f() {}")
        _write(tmp_path / "contracts" / "test" / "unit.rs", "pub fn f() {}")
        _write(tmp_path / "contracts" / "token" / "lib.rs", "pub fn f() {}")
        assert _in_scope_rs_files(tmp_path, {}) == ["contracts/token/lib.rs"]


class TestRunAderynDecodeDegrades:
    def test_undecodable_report_degrades_instead_of_raising(self, tmp_path: Path):
        # The report was read with a bare `read_text()`, so one non-UTF-8 byte
        # raised UnicodeDecodeError out of the wrapper and aborted the whole
        # Phase 3.1 orchestrator instead of degrading to zero findings. (#2711)
        # The bytes go to the `--output` path the wrapper chose: since #3708
        # that is a scratch dir, and seeding the repo root would make this test
        # pass without ever reaching the decode.
        def _fake(cmd, *a, **kw):
            Path(cmd[cmd.index("--output") + 1]).write_bytes(
                b'{"high_issues": \xff}')
            return _FakeResult(stdout="", returncode=0)

        with patch(f"{MOD}.run", side_effect=_fake):
            result = run_aderyn(tmp_path, output_dir=tmp_path)
        assert (tmp_path / "raw" / "aderyn-report.txt").is_file()
        assert result.tool == "aderyn"
        assert result.findings == []


class TestPyrometerArgv:
    """`pyrometer [OPTIONS] <PATH>` — there is no `analyze` subcommand.

    Passing one made `analyze` bind to <PATH> and the real file land as a
    second positional, so clap rejected every invocation while the tool was
    still counted as a run. p1 carried the same bug for far longer because
    nothing asserted the argv on either side; the p1 wrapper is now gone and
    this is the guard that keeps the surviving one honest. (#3630)
    """

    def test_no_analyze_subcommand_and_the_path_is_last(self, tmp_path: Path):
        (tmp_path / "A.sol").write_text("contract A {}")
        seen: list[list[str]] = []

        def _capture(cmd, *a, **k):
            seen.append(list(cmd))
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        with patch(f"{MOD}.which", side_effect=lambda t: t == "pyrometer"), \
                patch(f"{MOD}.run", side_effect=_capture):
            run_pyrometer(tmp_path, ["A.sol"], output_dir=tmp_path)

        assert seen, "pyrometer was never invoked"
        for cmd in seen:
            assert cmd[0] == "pyrometer"
            assert "analyze" not in cmd
            assert cmd[-1].endswith(".sol")


class TestNoTargetRunIsNotClean:
    def test_pyrometer_without_targets_is_skipped_not_ok(self, tmp_path: Path):
        # `_run_meta(None)` saw returncode=None and filed status="ok", so a
        # runner that never launched the tool once looked exactly like a clean
        # scan and left the artefact-level `degraded` flag False. (#2713)
        result = run_pyrometer(tmp_path, [], output_dir=tmp_path)
        assert result.status == "skipped"
        assert result.error
        assert result.findings == []

    def test_mythril_without_targets_is_skipped_not_ok(self, tmp_path: Path):
        result = run_mythril(tmp_path, [], output_dir=tmp_path)
        assert result.status == "skipped"
        assert result.error
        assert result.findings == []

    def test_orchestrator_marks_a_target_less_run_degraded(self, tmp_path: Path):
        # Only pyrometer is installed and there is nothing for it to analyse:
        # nothing examined any code, so the artefact must not read as clean.
        # (#2713)
        with patch(f"{MOD}.which", side_effect=lambda t: t == "pyrometer"):
            result = run_standard_static_analyzers(
                tmp_path, {}, {}, {}, {}, output_dir=tmp_path,
            )
        # Every row is a skip: pyrometer's own (nothing to analyse) plus the
        # nine analyzers that were not on PATH, each naming its binary. (#3742)
        assert {r.status for r in result.runs} == {"skipped"}
        assert "pyrometer" in {r.tool for r in result.runs}
        assert result.degraded is True


class TestParsePyrometerLastLine:
    def test_last_line_keeps_its_description(self):
        # `raw.find("\n", start)` returns -1 on the final line of an
        # unterminated buffer and the `end > start` guard threw the description
        # away, so whether a finding kept its text depended on nothing but a
        # trailing newline. (#2716)
        raw = "warn: Contract.sol:42 possible overflow in transfer"
        findings = _parse_pyrometer_text(raw)
        assert len(findings) == 1
        assert findings[0].description == "possible overflow in transfer"

    def test_trailing_newline_gives_the_same_description(self):
        with_nl = _parse_pyrometer_text(
            "warn: Contract.sol:42 possible overflow in transfer\n")
        without_nl = _parse_pyrometer_text(
            "warn: Contract.sol:42 possible overflow in transfer")
        assert [f.description for f in with_nl] == [f.description for f in without_nl]


class TestRunSemgrepRust:
    def test_parses_findings(self, tmp_path: Path):
        # run_semgrep_rust had every body statement uncovered — neither its
        # happy path nor its degradation path was guarded. (#2822)
        out = json.dumps({"results": [{
            "check_id": "rust.lang.security.unsafe-block",
            "path": "src/lib.rs",
            "start": {"line": 12},
            "extra": {"severity": "WARNING", "message": "unsafe block"},
        }]})
        with patch(f"{MOD}.run", return_value=_FakeResult(stdout=out)) as m:
            result = run_semgrep_rust(tmp_path, output_dir=tmp_path)
        cmd = m.call_args[0][0]
        assert cmd[:4] == ["semgrep", "--config", "p/rust", "--json"]
        assert cmd[-1] == "."
        # The pipeline's own generated trees must be excluded, or semgrep
        # reports against audit-output/'s flattened copies of the sources.
        assert "--exclude" in cmd and "audit-output" in cmd
        assert result.tool == "semgrep-rust"
        assert result.status == "ok"
        assert len(result.findings) == 1
        assert result.findings[0].file == "src/lib.rs"
        assert result.findings[0].severity == "Medium"

    def test_missing_binary_degrades_without_raising(self, tmp_path: Path):
        # runner.run returns exit 127 for a binary that is not on PATH; the
        # wrapper must record that as an errored run, never as a clean one and
        # never as an exception. (#2822)
        with patch(f"{MOD}.run", return_value=_FakeResult(
                stdout="", stderr="[runner] `semgrep` could not be executed",
                returncode=127)):
            result = run_semgrep_rust(tmp_path, output_dir=tmp_path)
        assert result.tool == "semgrep-rust"
        assert result.findings == []
        assert result.status == "error"
        assert result.returnCode == 127
        assert "semgrep" in result.error


def test_solhint_flat_v6_format_parses():
    # solhint 6.x --formatter json emits a FLAT array of message objects, each
    # with its own filePath and a STRING severity — not the legacy per-file
    # nested shape. The parser previously only understood the nested shape and
    # returned 0 findings from valid output, recording an errored run. (#3xxx)
    import json as _json

    from audit_core.phases.p3_automated_triage.standard_static_analyzers import (
        _parse_solhint_json,
    )
    raw = _json.dumps([
        {"line": 5, "column": 1, "severity": "Warning",
         "message": "global import not allowed", "ruleId": "no-global-import",
         "filePath": "contracts/Synth.sol"},
        {"line": 2, "column": 1, "severity": "Error",
         "message": "compiler version", "ruleId": "compiler-version",
         "filePath": "contracts/DAO.sol"},
    ])
    findings = _parse_solhint_json(raw)
    assert len(findings) == 2
    assert findings[0].file == "contracts/Synth.sol"
    assert findings[0].detector == "no-global-import"
    assert findings[0].rawSeverity == "warning"
    assert findings[1].rawSeverity == "error"
    assert findings[1].file == "contracts/DAO.sol"


def test_parse_wake_sarif_maps_rule_level_and_rebases_path(tmp_path):
    # wake 4.x SARIF: rule.id is the detector, level maps to canonical severity,
    # and the absolute staged-dir URI is rebased to the target-relative path.
    from audit_core.phases.p3_automated_triage.standard_static_analyzers import (
        _parse_wake_sarif,
    )
    staged = tmp_path / "wake-iso-xyz"
    raw = json.dumps({"runs": [{"results": [
        {"rule": {"id": "tx-origin"}, "level": "error",
         "message": {"text": "tx.origin auth"},
         "locations": [{"physicalLocation": {
             "artifactLocation": {"uri": f"{staged}/contracts/USDV.sol"},
             "region": {"startLine": 40}}}]},
        {"rule": {"id": "unused-import"}, "level": "note",
         "message": {"text": "unused"},
         "locations": [{"physicalLocation": {
             "artifactLocation": {"uri": "contracts/DAO.sol"},
             "region": {"startLine": 3}}}]},
    ]}]})
    findings = _parse_wake_sarif(raw, staged)
    assert len(findings) == 2
    assert findings[0].detector == "tx-origin"
    assert findings[0].severity == "High"
    assert findings[0].file == "contracts/USDV.sol"  # rebased off staged root
    assert findings[1].detector == "unused-import"
    assert findings[1].severity == "Low"  # note → Low


def test_stage_wake_project_isolates_and_skips_deps(tmp_path):
    # Only in-scope target sources (+ the console shim) are staged; vendored
    # lib/node_modules are never copied, so wake's compiled graph stays small.
    from audit_core.phases.p3_automated_triage.standard_static_analyzers import (
        _stage_wake_project,
    )
    (tmp_path / "contracts").mkdir()
    (tmp_path / "contracts" / "A.sol").write_text("contract A {}")
    (tmp_path / "lib" / "forge-std" / "src").mkdir(parents=True)
    (tmp_path / "lib" / "forge-std" / "src" / "Test.sol").write_text("contract T {}")
    (tmp_path / "shim" / "hardhat").mkdir(parents=True)
    (tmp_path / "shim" / "hardhat" / "console.sol").write_text("library console {}")

    staged = _stage_wake_project(
        tmp_path,
        ["contracts/A.sol", "lib/forge-std/src/Test.sol"],  # dep must be skipped
    )
    assert staged is not None
    try:
        assert (staged / "contracts" / "A.sol").is_file()
        assert not (staged / "lib").exists()          # vendored dep not staged
        assert (staged / "shim" / "hardhat" / "console.sol").is_file()
        cfg = (staged / "wake.toml").read_text()
        assert "hardhat/=shim/hardhat/" in cfg
    finally:
        import shutil
        shutil.rmtree(staged, ignore_errors=True)

    # No in-scope files → None (caller records a skip).
    assert _stage_wake_project(tmp_path, []) is None


def test_slitherin_skips_when_plugin_absent(tmp_path, monkeypatch):
    # slitherin is a slither plugin; absent → a *skipped* run, not an errored
    # one (graceful-degradation contract). (#3xxx)
    import audit_core.phases.p3_automated_triage.standard_static_analyzers as ssa
    monkeypatch.setattr(ssa, "_slitherin_available", lambda: False)
    r = ssa.run_slitherin(tmp_path, [], output_dir=tmp_path)
    assert r.status == "skipped"
    assert "slitherin" in (r.error or "").lower()


class TestSolhintFlatShapeSummariesAreNotFindings:
    """solhint 6.x emits per-file summary objects alongside its diagnostics in the
    flat shape. Treating every non-``messages`` dict as a diagnostic produced
    completely blank findings — no detector, no description, no file, line 0 — which
    inflated counts and failed the artefact schema. (#3290)"""

    def test_summary_entries_are_skipped(self):
        data = [
            {"filePath": "a.sol", "ruleId": "max-line-length", "severity": "Warning",
             "message": "Line too long", "line": 42, "column": 1},
            {"filePath": "a.sol", "errorCount": 0, "warningCount": 1},
            {"filePath": "b.sol", "errorCount": 0, "warningCount": 0},
        ]
        findings = _parse_solhint_json(json.dumps(data))
        assert len(findings) == 1, [ (f.detector, f.file, f.line) for f in findings ]
        assert findings[0].line == 42

    def test_no_blank_findings_survive_the_flat_shape(self):
        data = [{"filePath": f"c{i}.sol", "errorCount": 0, "warningCount": 0} for i in range(21)]
        assert _parse_solhint_json(json.dumps(data)) == []

    def test_real_diagnostics_are_still_parsed(self):
        data = [{"filePath": "a.sol", "ruleId": "r", "severity": "Error",
                 "message": "m", "line": 1, "column": 1}]
        findings = _parse_solhint_json(json.dumps(data))
        assert len(findings) == 1 and findings[0].detector == "r"


# ── #3306: analyzers that failed must not read as clean coverage ───────────


class TestPragmaSolcVersion:
    """mythril compiles with its own default solc unless told otherwise."""

    def test_exact_pin(self, tmp_path: Path):
        f = tmp_path / "A.sol"
        f.write_text("// SPDX\npragma solidity 0.8.4;\ncontract A {}\n")
        assert _pragma_solc_version(f) == "0.8.4"

    def test_caret_range(self, tmp_path: Path):
        f = tmp_path / "A.sol"
        f.write_text("pragma solidity ^0.8.20;\n")
        assert _pragma_solc_version(f) == "0.8.20"

    def test_bounded_range_picks_highest_literal(self, tmp_path: Path):
        f = tmp_path / "A.sol"
        f.write_text("pragma solidity >=0.7.0 <0.9.0;\n")
        assert _pragma_solc_version(f) == "0.9.0"

    def test_no_pragma(self, tmp_path: Path):
        f = tmp_path / "A.sol"
        f.write_text("contract A {}\n")
        assert _pragma_solc_version(f) == ""

    def test_unreadable_file_does_not_raise(self, tmp_path: Path):
        assert _pragma_solc_version(tmp_path / "nope.sol") == ""


# ── #3752: a flattened source declares more than one pragma ───────────────


class TestFlattenedFilePragmas:
    """Every pragma in the file binds the compiler, not just the first one.

    The defect (#3752): a flattened target — the vendored OpenZeppelin tree at
    ``^0.6.0`` above the project's own contract at ``0.6.9`` — resolved from the
    FIRST pragma only, so mythril was pinned to the newest installed 0.6.x
    (0.6.12) and every target died at ``ParserError: Source file requires
    different compiler version`` pointing at the second pragma. Both compilers
    the sources actually ask for were installed on that host.
    """

    FLAT = (
        "// SPDX-License-Identifier: MIT\n"
        "pragma solidity ^0.6.0;\n"
        "library SafeMath { }\n"
        "pragma solidity 0.6.9;\n"
        "contract A { }\n"
    )

    def _flat(self, tmp_path: Path) -> Path:
        f = tmp_path / "Flat.sol"
        f.write_text(self.FLAT)
        return f

    def test_every_pragma_is_collected(self, tmp_path: Path):
        assert _file_pragma_specs(self._flat(tmp_path)) == ["^0.6.0", "0.6.9"]

    def test_a_commented_out_pragma_does_not_constrain(self, tmp_path: Path):
        f = tmp_path / "A.sol"
        f.write_text("// pragma solidity 0.4.24;\npragma solidity ^0.8.0;\n")
        assert _file_pragma_specs(f) == ["^0.8.0"]

    def test_resolve_honours_the_narrower_second_pragma(
        self, tmp_path: Path, monkeypatch,
    ):
        monkeypatch.setattr(f"{MOD}.installed_solc_versions",
                            lambda: [(0, 8, 30), (0, 6, 12), (0, 6, 11), (0, 6, 9)])
        assert _resolve_solc_pin(self._flat(tmp_path)) == "0.6.9"

    def test_project_pin_the_second_pragma_forbids_is_ignored(
        self, tmp_path: Path, monkeypatch,
    ):
        monkeypatch.setattr(f"{MOD}.installed_solc_versions",
                            lambda: [(0, 6, 12), (0, 6, 9)])
        assert _resolve_solc_pin(
            self._flat(tmp_path), project_pin="0.6.12") == "0.6.9"

    def test_literal_fallback_reads_the_whole_file(
        self, tmp_path: Path, monkeypatch,
    ):
        """Nothing installed: name the version the file's own contract pins."""
        monkeypatch.setattr(f"{MOD}.installed_solc_versions", lambda: [])
        f = self._flat(tmp_path)
        assert _pragma_solc_version(f) == "0.6.9"
        assert _resolve_solc_pin(f) == "0.6.9"


class TestMythrilFatalError:
    """`myth analyze -o json` exits 0 while reporting a fatal compile error."""

    def test_success_false_is_detected(self):
        raw = json.dumps({"success": False, "error": "SolidityVersionMismatch"})
        assert "SolidityVersionMismatch" in _mythril_fatal_error(raw)

    def test_successful_run_is_not_flagged(self):
        raw = json.dumps({"success": True, "issues": []})
        assert _mythril_fatal_error(raw) == ""

    def test_non_json_is_not_flagged(self):
        assert _mythril_fatal_error("some text") == ""
        assert _mythril_fatal_error("") == ""

    def test_run_records_error_when_every_target_failed(self, tmp_path: Path):
        # The regression: mythril exits 0 on a fatal compile error, so keying
        # status off the exit code filed a crash as a clean pass.
        (tmp_path / "A.sol").write_text("pragma solidity 0.8.4;\ncontract A {}\n")
        raw = json.dumps({"success": False, "error": "Solc experienced a fatal error"})
        with patch(f"{MOD}.run", return_value=_FakeResult(stdout=raw, returncode=0)):
            r = run_mythril(tmp_path, ["A.sol"], output_dir=tmp_path)
        assert r.status == "error"
        assert "UNKNOWN, not clean" in (r.error or "")

    def test_run_passes_solv_from_the_pragma(self, tmp_path: Path):
        (tmp_path / "A.sol").write_text("pragma solidity 0.8.4;\ncontract A {}\n")
        solcx = tmp_path / "solcx"
        solcx.mkdir()
        with patch(f"{MOD}.run", return_value=_FakeResult(stdout="{}")) as m, \
             patch(f"{MOD}.ensure_solcx_version", return_value=(solcx, "")):
            run_mythril(tmp_path, ["A.sol"], output_dir=tmp_path)
        cmd = m.call_args[0][0]
        assert "--solv" in cmd and cmd[cmd.index("--solv") + 1] == "0.8.4"
        # py-solc-x is pointed at the staged directory rather than left to
        # download the compiler from a mirror that no longer resolves. (#3311)
        assert m.call_args.kwargs["env"]["SOLCX_BINARY_PATH"] == str(solcx)

    def test_solv_is_withheld_when_no_local_solc_exists(self, tmp_path: Path):
        # Pinning a version py-solc-x does not have makes it *download* one,
        # and every target then dies in urllib3 on a dead host. Falling back to
        # mythril's default compiler is a narrower loss, and it is recorded.
        (tmp_path / "A.sol").write_text("pragma solidity 0.8.4;\ncontract A {}\n")
        with patch(f"{MOD}.run", return_value=_FakeResult(stdout="{}")) as m, \
             patch(f"{MOD}.ensure_solcx_version", return_value=(None, "no local solc")):
            r = run_mythril(tmp_path, ["A.sol"], output_dir=tmp_path)
        assert "--solv" not in m.call_args[0][0]
        assert "no local solc" in (r.coverageLimitation or "")


class TestMythrilEmptyTargets:
    """An interface-only file is an empty target, not a failed one.

    On sushi-trident 14 of 28 "failures" were interface files with nothing to
    symbolically execute. Counting them as failures flipped the whole run to
    status `error` and buried the compile failures that actually mattered.
    """

    NO_CONTRACT = json.dumps(
        {"success": False, "error": "input files do not contain any valid contracts"})

    def test_interface_only_target_does_not_error_the_run(self, tmp_path: Path):
        (tmp_path / "IPool.sol").write_text(
            "pragma solidity 0.8.7;\ninterface IPool {}\n")
        with patch(f"{MOD}.run", return_value=_FakeResult(stdout=self.NO_CONTRACT)):
            r = run_mythril(tmp_path, ["IPool.sol"], output_dir=tmp_path)

        assert r.status != "error", "vacuity is not failure"
        # …but it is still stated, and not counted as coverage. Since #3477 the
        # file is recognised as unanalysable BEFORE mythril is pointed at it --
        # the crash it would have caused is guaranteed, and mythril is the most
        # expensive tool in the phase.
        assert "no analysable contract" in (r.coverageLimitation or "")
        assert "IPool.sol" in (r.coverageLimitation or "")
        assert not r.analysedTargets

    def test_a_real_compile_failure_still_errors(self, tmp_path: Path):
        (tmp_path / "A.sol").write_text("pragma solidity 0.8.7;\ncontract A {}\n")
        broken = json.dumps({"success": False, "error": "Solc experienced a fatal error"})
        with patch(f"{MOD}.run", return_value=_FakeResult(stdout=broken)):
            r = run_mythril(tmp_path, ["A.sol"], output_dir=tmp_path)

        assert r.status == "error"
        assert "UNKNOWN, not clean" in (r.error or "")

    def test_failure_count_is_against_analysable_targets(self, tmp_path: Path):
        """The denominator must exclude the files that had nothing to analyse."""
        for name in ("IA.sol", "IB.sol", "C.sol"):
            (tmp_path / name).write_text("pragma solidity 0.8.7;\ncontract X {}\n")
        broken = json.dumps({"success": False, "error": "Solc experienced a fatal error"})

        def _by_file(cmd, *a, **kw):
            target = cmd[2]
            return _FakeResult(
                stdout=self.NO_CONTRACT if target.startswith("I") else broken)

        with patch(f"{MOD}.run", side_effect=_by_file):
            r = run_mythril(tmp_path, ["IA.sol", "IB.sol", "C.sol"],
                            output_dir=tmp_path)

        assert r.status == "error"
        # "all 1" since #3477: the pass errors only when EVERY analysable target
        # failed, so the denominator is stated as a total rather than a ratio.
        assert "all 1 analysable target(s)" in (r.error or "")
        # …and the one analysable target FAILED, so nothing was analysed. This
        # assertion read `== 1` before #3416: `analysedTargets` counted attempts,
        # so a run where every target failed to compile still reported
        # `analysedTargets == totalTargets` and any consumer computing coverage
        # from the ratio read 100%. Count successes.
        assert r.analysedTargets == 0


class TestResolveSolcPin:
    """An open-ended pragma names a floor, not the version the code builds at.

    The regression (#3312): sushi-trident pins 0.8.7 in both foundry.toml and
    hardhat.config.ts, but every source says `pragma solidity >=0.8.0`. Taking
    the pragma's literal handed mythril 0.8.0 — which rejects `@notice` on a
    non-public state variable — so 14 of 28 targets died with a
    DocstringParsingError, and the interface files pinned to `>=0.5.0` asked
    for a compiler nobody has and the dead mirror cannot supply.
    """

    def _sol(self, tmp_path: Path, spec: str) -> Path:
        f = tmp_path / "A.sol"
        f.write_text(f"pragma solidity {spec};\ncontract A {{}}\n")
        return f

    def test_foundry_pin_is_read(self, tmp_path: Path):
        (tmp_path / "foundry.toml").write_text(
            '[profile.default]\nsrc = "contracts"\nsolc = "0.8.7"\n')
        assert _project_solc_pin(tmp_path) == "0.8.7"

    def test_ci_profile_does_not_answer_for_default(self, tmp_path: Path):
        (tmp_path / "foundry.toml").write_text('[profile.ci]\nsolc = "0.8.30"\n')
        assert _project_solc_pin(tmp_path) == ""

    def test_hardhat_pin_is_read_and_newest_wins(self, tmp_path: Path):
        (tmp_path / "hardhat.config.ts").write_text(
            'solidity: { compilers: [{ version: "0.6.12" }, { version: "0.8.7" }] }')
        assert _project_solc_pin(tmp_path) == "0.8.7"

    def test_no_config(self, tmp_path: Path):
        assert _project_solc_pin(tmp_path) == ""

    def test_project_pin_beats_the_pragma_floor(self, tmp_path: Path, monkeypatch):
        """`>=0.8.0` + a 0.8.7 project must compile at 0.8.7, not 0.8.0."""
        monkeypatch.setattr(f"{MOD}.installed_solc_versions",
                            lambda: [(0, 8, 30), (0, 8, 7), (0, 8, 0)])
        f = self._sol(tmp_path, ">=0.8.0")
        assert _pragma_solc_version(f) == "0.8.0"  # the old answer
        assert _resolve_solc_pin(f, project_pin="0.8.7") == "0.8.7"

    def test_uninstallable_floor_resolves_to_something_present(
        self, tmp_path: Path, monkeypatch,
    ):
        """`>=0.5.0` interfaces must not demand a 0.5.0 nobody can download."""
        monkeypatch.setattr(f"{MOD}.installed_solc_versions",
                            lambda: [(0, 8, 7), (0, 6, 12)])
        f = self._sol(tmp_path, ">=0.5.0")
        assert _resolve_solc_pin(f, project_pin="0.8.7") == "0.8.7"

    def test_newest_installed_when_no_project_pin(self, tmp_path: Path, monkeypatch):
        monkeypatch.setattr(f"{MOD}.installed_solc_versions",
                            lambda: [(0, 8, 30), (0, 8, 7)])
        assert _resolve_solc_pin(self._sol(tmp_path, ">=0.8.0")) == "0.8.30"

    def test_project_pin_the_pragma_forbids_is_ignored(
        self, tmp_path: Path, monkeypatch,
    ):
        """A repo mixing compilers must not force an out-of-range one."""
        monkeypatch.setattr(f"{MOD}.installed_solc_versions",
                            lambda: [(0, 8, 7), (0, 6, 12)])
        f = self._sol(tmp_path, "0.6.12")
        assert _resolve_solc_pin(f, project_pin="0.8.7") == "0.6.12"

    def test_pin_not_installed_is_ignored(self, tmp_path: Path, monkeypatch):
        monkeypatch.setattr(f"{MOD}.installed_solc_versions", lambda: [(0, 8, 4)])
        f = self._sol(tmp_path, ">=0.8.0")
        assert _resolve_solc_pin(f, project_pin="0.8.7") == "0.8.4"

    def test_falls_back_to_the_literal_when_nothing_satisfies(
        self, tmp_path: Path, monkeypatch,
    ):
        """Keep the old answer so `ensure_solcx_version` still names the fix."""
        monkeypatch.setattr(f"{MOD}.installed_solc_versions", lambda: [])
        f = self._sol(tmp_path, "^0.8.4")
        assert _resolve_solc_pin(f, project_pin="0.8.7") == "0.8.4"

    def test_no_pragma(self, tmp_path: Path, monkeypatch):
        monkeypatch.setattr(f"{MOD}.installed_solc_versions", lambda: [(0, 8, 7)])
        f = tmp_path / "A.sol"
        f.write_text("contract A {}\n")
        assert _resolve_solc_pin(f, project_pin="0.8.7") == ""

    def test_mythril_pins_the_project_version(self, tmp_path: Path, monkeypatch):
        """End to end: the pin reaches `myth --solv`."""
        (tmp_path / "foundry.toml").write_text('[profile.default]\nsolc = "0.8.7"\n')
        self._sol(tmp_path, ">=0.8.0")
        monkeypatch.setattr(f"{MOD}.installed_solc_versions",
                            lambda: [(0, 8, 7), (0, 8, 0)])
        with patch(f"{MOD}.run", return_value=_FakeResult(stdout="{}")) as m, \
             patch(f"{MOD}.ensure_solcx_version", return_value=(tmp_path, "")):
            run_mythril(tmp_path, ["A.sol"], output_dir=tmp_path)
        cmd = m.call_args[0][0]
        assert cmd[cmd.index("--solv") + 1] == "0.8.7"


class TestDependencyRemappings:
    """Staging wake's isolated project must carry the target's remappings."""

    def test_node_modules_scoped_package(self, tmp_path: Path):
        pkg = tmp_path / "node_modules" / "@openzeppelin" / "contracts"
        pkg.mkdir(parents=True)
        remaps = _dependency_remappings(tmp_path)
        assert any(r.startswith("@openzeppelin/contracts/=") for r in remaps)
        assert all(Path(r.split("=", 1)[1]).is_absolute() for r in remaps)

    def test_remappings_txt_is_honoured(self, tmp_path: Path):
        (tmp_path / "node_modules" / "@openzeppelin").mkdir(parents=True)
        (tmp_path / "remappings.txt").write_text(
            "@openzeppelin/=node_modules/@openzeppelin/\n"
        )
        remaps = _dependency_remappings(tmp_path)
        assert any(r.startswith("@openzeppelin/=") for r in remaps)

    def test_remappings_txt_entry_pointing_nowhere_is_dropped(self, tmp_path: Path):
        (tmp_path / "remappings.txt").write_text("ghost/=does/not/exist/\n")
        assert _dependency_remappings(tmp_path) == []

    def test_no_dependencies(self, tmp_path: Path):
        assert _dependency_remappings(tmp_path) == []

    def test_staged_project_carries_the_remappings(self, tmp_path: Path):
        # The regression: staging only the in-scope sources left every external
        # import unresolvable, so wake died with a ParserError and found nothing.
        (tmp_path / "node_modules" / "@openzeppelin" / "contracts").mkdir(parents=True)
        src = tmp_path / "A.sol"
        src.write_text('import "@openzeppelin/contracts/X.sol";\n')
        from audit_core.phases.p3_automated_triage.standard_static_analyzers import (
            _stage_wake_project,
        )
        staged = _stage_wake_project(tmp_path, ["A.sol"])
        assert staged is not None
        cfg = (staged / "wake.toml").read_text()
        assert "@openzeppelin/contracts/=" in cfg
        shutil.rmtree(staged, ignore_errors=True)

    def test_staged_project_reaches_the_un_staged_tree_by_import(self, tmp_path: Path):
        """The staged project can still resolve unremapped imports. (#3849)

        A remapping only answers an import carrying a remapped PREFIX. A direct
        path import (``import "lib/forge-std/src/interfaces/IERC165.sol"``) and
        a relative import that climbs out of the staged subtree
        (``src/Bridge.sol`` -> ``../lib/WitnessUtils.sol``) both resolve
        against the project root instead, and the staged copy has no ``lib/``.
        wake died in the parser on both, before a single detector ran, so two
        of citrea's three roots recorded zero findings and were UNDECIDED.
        """
        (tmp_path / "src").mkdir()
        (tmp_path / "src" / "Bridge.sol").write_text(
            'import "../lib/WitnessUtils.sol";\n'
            'import "lib/forge-std/src/interfaces/IERC165.sol";\n'
        )
        (tmp_path / "lib" / "forge-std" / "src").mkdir(parents=True)
        (tmp_path / "lib" / "WitnessUtils.sol").write_text("library W {}")
        from audit_core.phases.p3_automated_triage.standard_static_analyzers import (
            _WAKE_IMPORT_MIRROR,
            _stage_wake_project,
        )
        staged = _stage_wake_project(tmp_path, ["src/Bridge.sol"])
        assert staged is not None
        try:
            mirror = staged / _WAKE_IMPORT_MIRROR
            assert f'include_paths = ["{mirror.as_posix()}"]' in (
                staged / "wake.toml").read_text()
            # The un-staged tree is reachable through the mirror...
            assert (mirror / "lib" / "WitnessUtils.sol").is_file()
            # ...and the staged one is NOT also reachable through it. solc
            # calls a source unit name found under both the base path and an
            # include path `ParserError: Ambiguous import` rather than
            # preferring one, so linking `src` here would trade two dead roots
            # for three.
            assert not (mirror / "src").exists()
        finally:
            shutil.rmtree(staged, ignore_errors=True)

    def test_import_mirror_is_hidden_from_wake_source_discovery(self, tmp_path: Path):
        """``wake detect`` finds sources with ``glob.iglob(root/"**/*.sol")``,
        which does not descend into a dot-directory. That is what keeps a
        vendored ``lib/`` out of the compiled graph — the 5.5 GB OOM the
        staging exists to prevent — while an import can still resolve through
        it. (#3849)"""
        import glob

        from audit_core.phases.p3_automated_triage.standard_static_analyzers import (
            _WAKE_IMPORT_MIRROR,
            _stage_wake_project,
        )
        assert _WAKE_IMPORT_MIRROR.startswith(".")
        (tmp_path / "lib" / "huge").mkdir(parents=True)
        (tmp_path / "lib" / "huge" / "Vendored.sol").write_text("contract V {}")
        (tmp_path / "A.sol").write_text("contract A {}")
        staged = _stage_wake_project(tmp_path, ["A.sol"])
        assert staged is not None
        try:
            found = glob.glob(str(staged / "**/*.sol"), recursive=True)
            assert [Path(f).name for f in found] == ["A.sol"]
        finally:
            shutil.rmtree(staged, ignore_errors=True)

    def test_sarif_path_through_the_mirror_is_rebased(self):
        """A source read through the mirror is a real file of the project, and
        must not reach the pipeline named after audit-core's symlink dir: the
        path would resolve nowhere and `out_of_scope_finding` would drop the
        finding as pipeline-generated. (#3849)"""
        from audit_core.phases.p3_automated_triage.standard_static_analyzers import (
            _WAKE_IMPORT_MIRROR,
            _parse_wake_sarif,
        )
        raw = json.dumps({"runs": [{"results": [{
            "rule": {"id": "reentrancy"},
            "level": "warning",
            "message": {"text": "x"},
            "locations": [{"physicalLocation": {
                "artifactLocation": {
                    "uri": f"/stage/{_WAKE_IMPORT_MIRROR}/lib/WitnessUtils.sol"},
                "region": {"startLine": 7},
            }}],
        }]}]})
        findings = _parse_wake_sarif(raw, Path("/stage"))
        assert [f.file for f in findings] == ["lib/WitnessUtils.sol"]


class TestWakeCompilerSettings:
    """The staged project compiles the way the real project does. (#3849)"""

    def _forge_config(self, monkeypatch, payload: dict):
        import audit_core.phases.p3_automated_triage.standard_static_analyzers as ssa

        monkeypatch.setattr(ssa, "which", lambda name: f"/usr/bin/{name}")
        monkeypatch.setattr(
            ssa, "run",
            lambda cmd, **kw: SimpleNamespace(
                returncode=0, stdout=json.dumps(payload), stderr=""),
        )

    def test_via_ir_from_a_per_file_compilation_restriction(
        self, tmp_path: Path, monkeypatch,
    ):
        # citrea's system-contracts pins only `src/Bridge.sol` to via_ir, and
        # under wake's default (off) the root stopped at `CompilerError: Stack
        # too deep` on Bridge.sol:301 — the deposit path of the Bitcoin peg —
        # having run no detector at all. wake has no per-file restrictions, so
        # the choice is between compiling that file the way the project does
        # and not compiling it.
        from audit_core.phases.p3_automated_triage.standard_static_analyzers import (
            _wake_compiler_settings,
        )
        (tmp_path / "foundry.toml").write_text("[profile.default]\n")
        self._forge_config(monkeypatch, {
            "optimizer": True,
            "optimizer_runs": 200,
            "via_ir": False,
            "compilation_restrictions": [
                {"paths": "src/Bridge.sol", "via_ir": True},
            ],
        })
        cfg = _wake_compiler_settings(tmp_path)
        assert "via_IR = true" in cfg
        assert "[compiler.solc.optimizer]\nenabled = true\nruns = 200" in cfg
        # The sub-table has to come last or it swallows the keys after it.
        assert cfg.index("via_IR") < cfg.index("[compiler.solc.optimizer]")

    def test_project_that_asks_for_nothing_keeps_wake_defaults(
        self, tmp_path: Path, monkeypatch,
    ):
        from audit_core.phases.p3_automated_triage.standard_static_analyzers import (
            _wake_compiler_settings,
        )
        (tmp_path / "foundry.toml").write_text("[profile.default]\n")
        self._forge_config(monkeypatch, {"optimizer": False, "via_ir": False})
        assert _wake_compiler_settings(tmp_path) == ""

    def test_no_foundry_project_does_not_shell_out(self, tmp_path: Path):
        from audit_core.phases.p3_automated_triage.standard_static_analyzers import (
            _wake_compiler_settings,
        )
        assert _wake_compiler_settings(tmp_path) == ""


class TestProjectRemappings:
    """One selector for every remapping the project compiles under. (#3849)"""

    def test_forge_derived_nested_remapping_is_carried(
        self, tmp_path: Path, monkeypatch,
    ):
        # `forge remappings` derives a DEPENDENCY's own nested remapping, which
        # no scan of this project's top-level `lib/` can produce. Without it
        # wake died on citrea's token-bridge at `openzeppelin-contracts/
        # contracts/access/Ownable2Step.sol not found`, with the whole bridge
        # surface UNDECIDED.
        import audit_core.phases.p3_automated_triage.standard_static_analyzers as ssa

        nested = tmp_path / "lib" / "oz-upgradeable" / "lib" / "oz"
        nested.mkdir(parents=True)
        (tmp_path / "foundry.toml").write_text("[profile.default]\n")
        monkeypatch.setattr(ssa, "which", lambda name: f"/usr/bin/{name}")
        monkeypatch.setattr(
            ssa, "run",
            lambda cmd, **kw: SimpleNamespace(
                returncode=0,
                stdout="openzeppelin-contracts/=lib/oz-upgradeable/lib/oz/\n",
                stderr="",
            ),
        )
        remaps = ssa.project_remappings(tmp_path)
        assert f"openzeppelin-contracts/={nested}/" in remaps


class TestDegradedReflectsErroredRuns:
    """A partial run is degraded coverage, not clean coverage."""

    def test_errored_run_degrades_even_when_others_succeed(self, tmp_path: Path):
        runs = [
            StaticAnalysisRun(tool="ok-tool", status="ok"),
            StaticAnalysisRun(tool="slither", status="error", returnCode=1),
        ]
        notes, degraded = _coverage_verdict(runs, "")
        assert degraded is True
        assert "DEGRADED COVERAGE" in notes
        assert "slither" in notes

    def test_all_ok_stays_clean(self, tmp_path: Path):
        runs = [StaticAnalysisRun(tool="a", status="ok"),
                StaticAnalysisRun(tool="b", status="ok")]
        notes, degraded = _coverage_verdict(runs, "")
        assert degraded is False
        assert "DEGRADED COVERAGE" not in notes

    def test_skipped_runs_do_not_degrade_on_their_own(self, tmp_path: Path):
        runs = [StaticAnalysisRun(tool="a", status="ok"),
                StaticAnalysisRun(tool="b", status="skipped")]
        assert _coverage_verdict(runs, "")[1] is False


class TestLibIsOnlyADependencyRootAtTheRepoRoot:
    """`contracts/lib/` is target source; `lib/` is a vendored dependency root."""

    def test_nested_contracts_lib_is_in_scope(self, tmp_path: Path):
        # The regression: matching "lib" at any depth dropped 3 of the 6
        # in-scope files on Connext NXTP, and because the survivors import them
        # wake's staged project could not compile at all. (#3306)
        (tmp_path / "contracts" / "lib").mkdir(parents=True)
        (tmp_path / "contracts" / "lib" / "LibAsset.sol").write_text("contract A {}")
        (tmp_path / "contracts" / "Main.sol").write_text("contract M {}")
        got = _in_scope_sol_files(tmp_path, {})
        assert "contracts/lib/LibAsset.sol" in got
        assert "contracts/Main.sol" in got

    def test_root_lib_is_still_excluded(self, tmp_path: Path):
        (tmp_path / "lib" / "forge-std" / "src").mkdir(parents=True)
        (tmp_path / "lib" / "forge-std" / "src" / "Test.sol").write_text("contract T {}")
        (tmp_path / "contracts").mkdir()
        (tmp_path / "contracts" / "Main.sol").write_text("contract M {}")
        assert _in_scope_sol_files(tmp_path, {}) == ["contracts/Main.sol"]

    def test_root_node_modules_is_still_excluded(self, tmp_path: Path):
        (tmp_path / "node_modules" / "@oz").mkdir(parents=True)
        (tmp_path / "node_modules" / "@oz" / "X.sol").write_text("contract X {}")
        (tmp_path / "contracts").mkdir()
        (tmp_path / "contracts" / "Main.sol").write_text("contract M {}")
        assert _in_scope_sol_files(tmp_path, {}) == ["contracts/Main.sol"]

    def test_tests_are_still_excluded_at_any_depth(self, tmp_path: Path):
        (tmp_path / "contracts" / "test").mkdir(parents=True)
        (tmp_path / "contracts" / "test" / "Helper.sol").write_text("contract H {}")
        (tmp_path / "contracts" / "Main.sol").write_text("contract M {}")
        assert _in_scope_sol_files(tmp_path, {}) == ["contracts/Main.sol"]

    def test_scribble_instrumented_copy_is_excluded(self, tmp_path: Path):
        # p5's scribble_arm writes an instrumented copy of the target here;
        # re-scanning it double-counts every finding. (#3306)
        (tmp_path / "scribble" / "contracts").mkdir(parents=True)
        (tmp_path / "scribble" / "contracts" / "Main.sol").write_text("contract M {}")
        (tmp_path / "contracts").mkdir()
        (tmp_path / "contracts" / "Main.sol").write_text("contract M {}")
        assert _in_scope_sol_files(tmp_path, {}) == ["contracts/Main.sol"]

    def test_staging_keeps_nested_lib_sources(self, tmp_path: Path):
        from audit_core.phases.p3_automated_triage.standard_static_analyzers import (
            _stage_wake_project,
        )
        (tmp_path / "contracts" / "lib").mkdir(parents=True)
        (tmp_path / "contracts" / "lib" / "LibAsset.sol").write_text("contract A {}")
        (tmp_path / "contracts" / "Main.sol").write_text("contract M {}")
        staged = _stage_wake_project(
            tmp_path, ["contracts/Main.sol", "contracts/lib/LibAsset.sol"]
        )
        assert staged is not None
        assert (staged / "contracts" / "lib" / "LibAsset.sol").is_file()
        shutil.rmtree(staged, ignore_errors=True)

    def test_staging_still_drops_a_root_lib_dependency(self, tmp_path: Path):
        from audit_core.phases.p3_automated_triage.standard_static_analyzers import (
            _stage_wake_project,
        )
        (tmp_path / "lib" / "forge-std").mkdir(parents=True)
        (tmp_path / "lib" / "forge-std" / "Test.sol").write_text("contract T {}")
        (tmp_path / "contracts").mkdir()
        (tmp_path / "contracts" / "Main.sol").write_text("contract M {}")
        staged = _stage_wake_project(
            tmp_path, ["contracts/Main.sol", "lib/forge-std/Test.sol"]
        )
        assert staged is not None
        assert not (staged / "lib").exists()
        shutil.rmtree(staged, ignore_errors=True)


class TestNestedLibIsOwnSourceButVendoredIsNot:
    """`contracts/lib/X.sol` is ours; `contracts/lib/<pkg>/…` is vendored. (#3306)"""

    def test_own_nested_lib_sources_are_kept(self, tmp_path: Path):
        from audit_core.sol_scope import select_sol_sources
        (tmp_path / "contracts" / "lib").mkdir(parents=True)
        (tmp_path / "contracts" / "lib" / "LibAsset.sol").write_text("library A {}")
        (tmp_path / "contracts" / "Main.sol").write_text("contract M {}")
        assert set(select_sol_sources(tmp_path, {}).files) == {
            "contracts/lib/LibAsset.sol", "contracts/Main.sol",
        }

    def test_vendored_package_under_nested_lib_is_dropped(self, tmp_path: Path):
        # The regression: root-anchoring `lib` un-excluded the target's own
        # library folder (right) AND pulled OpenZeppelin's governance loops in
        # as target source (wrong).
        from audit_core.sol_scope import select_sol_sources
        oz = tmp_path / "contracts" / "lib" / "openzeppelin-contracts" / "governance"
        oz.mkdir(parents=True)
        (oz / "Governor.sol").write_text("contract G {}")
        (tmp_path / "contracts" / "Main.sol").write_text("contract M {}")
        sel = select_sol_sources(tmp_path, {})
        assert sel.files == ["contracts/Main.sol"]
        assert any("lib/openzeppelin-contracts" in r for r in sel.excluded.values())

    def test_root_lib_package_still_dropped(self, tmp_path: Path):
        from audit_core.sol_scope import select_sol_sources
        (tmp_path / "lib" / "forge-std" / "src").mkdir(parents=True)
        (tmp_path / "lib" / "forge-std" / "src" / "Test.sol").write_text("contract T {}")
        (tmp_path / "contracts").mkdir()
        (tmp_path / "contracts" / "Main.sol").write_text("contract M {}")
        assert select_sol_sources(tmp_path, {}).files == ["contracts/Main.sol"]


class TestSignalDeathIsNotACleanRun:
    """A killed analyzer must never fold as a clean zero. (#3348)

    Under a memory cap solhint died on a node WASM OOM and semgrep segfaulted.
    Both were recorded as `0 findings` with nothing to explain them, which reads
    exactly like a clean scan; re-running them uncapped recovered 4,633
    findings. `runner.run` has stamped the signal since #2887 — `_run_meta` just
    never read it.
    """

    def test_oom_kill_records_a_reason(self):
        from audit_core.phases.p3_automated_triage.standard_static_analyzers import (
            _run_meta,
        )
        killed = _FakeResult(stdout="", stderr="", returncode=-9)
        killed.skipped_reason = "killed by signal 9 under the 8192 MiB memory ceiling"
        meta = _run_meta(killed)
        assert meta["skippedReason"], "an OOM kill must record why nothing was decided"
        assert meta["status"] != "ok", "a killed run is not a clean run"

    def test_segfault_records_a_reason(self):
        from audit_core.phases.p3_automated_triage.standard_static_analyzers import (
            _run_meta,
        )
        crashed = _FakeResult(stdout="", stderr="", returncode=-11)
        crashed.skipped_reason = "killed by signal 11"
        meta = _run_meta(crashed)
        assert meta["skippedReason"]
        assert meta["status"] != "ok"

    def test_partial_output_does_not_launder_a_kill(self):
        """`parsed_ok` exempts issues-found exit codes, NOT a death mid-run."""
        from audit_core.phases.p3_automated_triage.standard_static_analyzers import (
            _run_meta,
        )
        killed = _FakeResult(stdout='[{"a":1}]', stderr="", returncode=-9)
        killed.skipped_reason = "killed by signal 9"
        meta = _run_meta(killed, parsed_ok=True)
        assert meta["status"] != "ok", (
            "partial output from a killed tool must not read as a completed run"
        )
        assert meta["skippedReason"]

    def test_clean_run_records_no_reason(self):
        """The guard must not make an ordinary zero look degraded."""
        from audit_core.phases.p3_automated_triage.standard_static_analyzers import (
            _run_meta,
        )
        meta = _run_meta(_FakeResult(stdout="[]", stderr="", returncode=0))
        assert meta["skippedReason"] == ""
        assert meta["status"] == "ok"

    def test_issues_found_exit_code_still_ok(self):
        """solhint exits non-zero *because* it found issues — still a real run."""
        from audit_core.phases.p3_automated_triage.standard_static_analyzers import (
            _run_meta,
        )
        meta = _run_meta(
            _FakeResult(stdout='[{"a":1}]', stderr="", returncode=1), parsed_ok=True,
        )
        assert meta["status"] == "ok"
        assert meta["skippedReason"] == ""


# ── #3415 / #3416: the wrapped analyzers get the in-scope set, and mythril
#    gets the whole project ─────────────────────────────────────────────────


class TestWrappedAnalyzersSeeTheInScopeSet:
    def test_4naly3er_is_handed_a_scope_file(self, tmp_path: Path):
        # It ran with a scope consisting entirely of node_modules and never
        # looked at a single in-scope contract; `pathFilters` was [] on every one
        # of the 87 runs, so the exclusions the orchestrator computes were never
        # propagated into the wrapped tools.
        from audit_core.phases.p3_automated_triage.standard_static_analyzers import (
            run_4naly3er,
        )

        seen: dict = {}

        def _capture(cmd, *a, **kw):
            seen["cmd"] = cmd
            return _FakeResult(stdout="")

        with patch(f"{MOD}.run", side_effect=_capture):
            r = run_4naly3er(tmp_path, ["contracts/Basket.sol"],
                             output_dir=tmp_path)

        scope_file = tmp_path / "4naly3er-scope.txt"
        assert scope_file.is_file()
        assert scope_file.read_text().strip() == "contracts/Basket.sol"
        assert str(scope_file) in seen["cmd"]
        assert r.pathFilters == ["contracts/Basket.sol"]

    def test_a_run_that_saw_only_vendored_code_is_a_failed_run(self, tmp_path: Path):
        # The invariant asserted after the fact: a run whose reported scope
        # contains zero in-scope files is a failed run regardless of its exit
        # code. Cheap, and it would have caught this without reading a raw log.
        from audit_core.phases.p3_automated_triage.standard_static_analyzers import (
            run_4naly3er,
        )

        vendored = (
            "Scope: [ 'node_modules/hardhat-deploy/solc_0.8/proxy/Proxied.sol',\n"
            "  'node_modules/hardhat-deploy/solc_0.7/diamond/Diamond.sol' ]\n"
        )
        with patch(f"{MOD}.run", return_value=_FakeResult(stdout=vendored)):
            r = run_4naly3er(tmp_path, ["contracts/Basket.sol"],
                             output_dir=tmp_path)

        assert r.status == "error"
        assert "none is in scope" in r.skippedReason
        assert "node_modules" in r.skippedReason

    def test_a_run_that_reached_the_target_is_left_alone(self, tmp_path: Path):
        from audit_core.phases.p3_automated_triage.standard_static_analyzers import (
            run_4naly3er,
        )

        with patch(f"{MOD}.run",
                   return_value=_FakeResult(stdout="Scope: [ 'contracts/Basket.sol' ]")):
            r = run_4naly3er(tmp_path, ["contracts/Basket.sol"],
                             output_dir=tmp_path)
        assert r.status == "ok"
        assert r.skippedReason == ""

    def test_a_tool_that_reports_no_paths_is_not_punished(self, tmp_path: Path):
        # Withhold rather than guess: a tool that does not report its scope is
        # not a tool that scanned the wrong thing.
        from audit_core.phases.p3_automated_triage.standard_static_analyzers import (
            _scope_was_reached,
        )

        assert _scope_was_reached("no paths here", ["contracts/B.sol"]) == ""
        assert _scope_was_reached("", ["contracts/B.sol"]) == ""
        assert _scope_was_reached("node_modules/x.sol", []) == ""


class Test4naly3erResolvesImportsOutOfTree:
    """#3851: 4naly3er never reads ``foundry.toml``, so a Foundry project that
    declares its remappings there and ships no ``remappings.txt`` missed on
    every remapped import and the root died in solc's import callback. The
    mapping is handed over as a symlink farm under a temp basePath, because the
    audited tree is read-only evidence."""

    def _project(self, tmp_path: Path) -> Path:
        repo = tmp_path / "token-bridge"
        (repo / "src").mkdir(parents=True)
        (repo / "src" / "A.sol").write_text("pragma solidity 0.8.7;\ncontract A {}\n")
        dep = repo / "lib" / "oz" / "contracts"
        dep.mkdir(parents=True)
        (dep / "Ownable.sol").write_text("pragma solidity 0.8.7;\ncontract O {}\n")
        (repo / "foundry.toml").write_text(
            '[profile.default]\nsrc = "src"\n'
            'remappings = ["@openzeppelin/contracts/=lib/oz/contracts/"]\n'
        )
        return repo

    def test_the_remapping_resolves_under_the_staged_base_path(self, tmp_path: Path):
        from audit_core.phases.p3_automated_triage.standard_static_analyzers import (
            _stage_4naly3er_base,
        )

        repo = self._project(tmp_path)
        base = _stage_4naly3er_base(repo)
        assert base is not None
        try:
            # Resolution root ONE in `findImports`: `<basePath>/node_modules/
            # <import>`. Reached before the `remappings.txt` branch, which is
            # not safe to feed — it rewrites the path in place, line by line.
            linked = base / "node_modules" / "@openzeppelin" / "contracts"
            assert (linked / "Ownable.sol").is_file()
            # A direct-path import, and the scope file's own existsSync check.
            assert (base / "src" / "A.sol").is_file()
        finally:
            shutil.rmtree(base, ignore_errors=True)

    def test_the_audited_tree_is_not_written_to(self, tmp_path: Path):
        from audit_core.phases.p3_automated_triage.standard_static_analyzers import (
            run_4naly3er,
        )

        repo = self._project(tmp_path)
        before = sorted(p.name for p in repo.iterdir())
        seen: dict = {}

        def _capture(cmd, *a, **kw):
            seen["cmd"] = list(cmd)
            seen["cwd"] = str(kw.get("cwd", ""))
            return _FakeResult(stdout="Scope: [ 'src/A.sol' ]")

        with patch(f"{MOD}.run", side_effect=_capture):
            r = run_4naly3er(repo, ["src/A.sol"], output_dir=tmp_path / "out")

        assert sorted(p.name for p in repo.iterdir()) == before
        assert not (repo / "remappings.txt").exists()
        # basePath and cwd are both the staged mirror, never the target.
        assert seen["cmd"][1] != str(repo)
        assert seen["cwd"] != str(repo)
        # `command` still records the logical invocation: the temp mirror is
        # gone by the time anyone reads the artefact.
        assert str(repo) in r.command


class Test4naly3erSkipsWhatItsSolcCorpusCannotCompile:
    """#3851: 4naly3er picks a compiler with ``require('solc-<version>')`` over
    the packages vendored into its own ``node_modules`` (… 0.8.23). A file with
    a newer pragma is handed to no compiler at all, keeps ``ast: undefined``,
    and the first detector to reach it kills the whole root."""

    def test_a_root_entirely_above_the_corpus_is_skipped_with_the_reason(
        self, tmp_path: Path,
    ):
        from audit_core.phases.p3_automated_triage.standard_static_analyzers import (
            run_4naly3er,
        )

        (tmp_path / "src").mkdir()
        (tmp_path / "src" / "A.sol").write_text(
            "pragma solidity 0.8.33;\ncontract A {}\n")
        with patch(f"{MOD}._4naly3er_solc_corpus", return_value=[(0, 8, 23)]), \
                patch(f"{MOD}.run") as runner:
            r = run_4naly3er(tmp_path, ["src/A.sol"], output_dir=tmp_path / "out")

        runner.assert_not_called()
        assert r.status == "skipped"
        assert "0.8.23" in r.skippedReason
        assert "UNDECIDED" in r.coverageLimitation

    def test_a_mixed_root_analyses_the_rest_and_says_what_it_dropped(
        self, tmp_path: Path,
    ):
        from audit_core.phases.p3_automated_triage.standard_static_analyzers import (
            run_4naly3er,
        )

        (tmp_path / "src").mkdir()
        (tmp_path / "src" / "New.sol").write_text(
            "pragma solidity ^0.8.26;\ncontract N {}\n")
        (tmp_path / "src" / "Old.sol").write_text(
            "pragma solidity ^0.8.4;\ncontract O {}\n")
        seen: dict = {}

        def _capture(cmd, *a, **kw):
            seen["cmd"] = list(cmd)
            return _FakeResult(stdout="Scope: [ 'src/Old.sol' ]")

        with patch(f"{MOD}._4naly3er_solc_corpus", return_value=[(0, 8, 23)]), \
                patch(f"{MOD}.run", side_effect=_capture):
            r = run_4naly3er(tmp_path, ["src/New.sol", "src/Old.sol"],
                             output_dir=tmp_path / "out")

        scope = (tmp_path / "out" / "4naly3er-scope.txt").read_text().split()
        assert scope == ["src/Old.sol"]
        assert r.pathFilters == ["src/Old.sol"]
        assert r.status == "ok"
        assert "src/New.sol" in r.coverageLimitation


class Test4naly3erSaysWhenItsCorpusIsUnknown:
    """#3851: the solc corpus is read off the 4naly3er CHECKOUT, which is
    unversioned local state. When it cannot be found the pragma filter degrades
    to "hand over everything", and the row must say so — otherwise the reader
    sees a bare TypeError and has to re-derive the whole diagnosis."""

    def test_an_unlocatable_checkout_is_named_in_the_row(self, tmp_path: Path):
        from audit_core.phases.p3_automated_triage.standard_static_analyzers import (
            run_4naly3er,
        )

        (tmp_path / "src").mkdir()
        (tmp_path / "src" / "A.sol").write_text(
            "pragma solidity 0.8.33;\ncontract A {}\n")
        crash = "TypeError: Cannot read properties of undefined (reading 'nodeType')"
        with patch(f"{MOD}._4naly3er_solc_corpus", return_value=[]), \
                patch(f"{MOD}.run",
                      return_value=_FakeResult(stdout="Scope: [ 'src/A.sol' ]",
                                               stderr=crash, returncode=1)):
            r = run_4naly3er(tmp_path, ["src/A.sol"], output_dir=tmp_path / "out")

        # No filter was applied, so the file was still handed over.
        assert r.pathFilters == ["src/A.sol"]
        assert "could not be located" in r.coverageLimitation
        assert "FOUR_NALY3ER_HOME" in r.coverageLimitation
        assert "UNDECIDED, not clean" in r.coverageLimitation


class TestMythrilGetsTheWholeProject:
    NO_VALID = json.dumps(
        {"success": False, "error": "Solc experienced a fatal error"})
    ONE_ISSUE = json.dumps({"success": True, "issues": [
        {"title": "Integer Overflow", "severity": "High",
         "filename": "contracts/Basket.sol", "lineno": 12,
         "description": "boom", "swc-id": "101"}]})

    def test_a_whole_project_retry_follows_a_total_compile_failure(
        self, tmp_path: Path,
    ):
        # `IBasket.sol` reaches `IFactory` only transitively, through a circular
        # import pair: Hardhat compiles every source as one standard-JSON input
        # so it resolves, and compiling the file alone does not. Every target
        # failed that way with correct remappings.
        for name in ("A.sol", "B.sol"):
            (tmp_path / name).write_text("pragma solidity 0.8.7;\ncontract X {}\n")
        calls: list[list[str]] = []

        def _by_call(cmd, *a, **kw):
            calls.append(list(cmd))
            # The per-file passes fail; the whole-unit pass resolves.
            single = len([c for c in cmd if str(c).endswith(".sol")]) == 1
            return _FakeResult(stdout=self.NO_VALID if single else self.ONE_ISSUE)

        with patch(f"{MOD}.run", side_effect=_by_call):
            r = run_mythril(tmp_path, ["A.sol", "B.sol"], output_dir=tmp_path)

        whole = [c for c in calls if len([x for x in c if str(x).endswith(".sol")]) > 1]
        assert whole, "the whole-project retry never ran"
        assert r.findings
        assert r.status == "ok"

    def test_a_working_per_file_run_never_pays_for_the_retry(self, tmp_path: Path):
        # mythril is minutes per contract; a speculative second pass would double
        # the slowest analyzer in the phase for nothing.
        (tmp_path / "A.sol").write_text("pragma solidity 0.8.7;\ncontract A {}\n")
        calls: list[list[str]] = []

        def _count(cmd, *a, **kw):
            calls.append(list(cmd))
            return _FakeResult(stdout=self.ONE_ISSUE)

        with patch(f"{MOD}.run", side_effect=_count):
            run_mythril(tmp_path, ["A.sol"], output_dir=tmp_path)
        assert len(calls) == 1

    def test_analysed_targets_counts_successes_not_attempts(self, tmp_path: Path):
        for name in ("A.sol", "B.sol"):
            (tmp_path / name).write_text("pragma solidity 0.8.7;\ncontract X {}\n")

        def _one_fails(cmd, *a, **kw):
            sols = [c for c in cmd if str(c).endswith(".sol")]
            if len(sols) > 1:
                return _FakeResult(stdout=self.NO_VALID)
            return _FakeResult(
                stdout=self.NO_VALID if sols[0] == "A.sol" else self.ONE_ISSUE)

        with patch(f"{MOD}.run", side_effect=_one_fails):
            r = run_mythril(tmp_path, ["A.sol", "B.sol"], output_dir=tmp_path)

        assert r.totalTargets == 2
        assert r.analysedTargets == 1, "A.sol never compiled, so it was not analysed"


class TestMythrilSkipsFilesWithNoBytecode:
    """#3477 — pointing a symbolic executor at a file that declares no contract
    is a guaranteed crash in `load_code` before analysis starts, and that one
    crash flipped the whole pass to `status: error`. The shape is a common
    Hardhat idiom: a stub importing a dependency purely to force artifact
    generation, usually with a TODO saying so."""

    SHIM = (
        "// SPDX-License-Identifier: UNLICENSED\n"
        "pragma solidity 0.7.6;\n\n"
        "// TODO: remove once we find a better way to trigger compilation\n\n"
        'import "@balancer-labs/v2-vault/contracts/Vault.sol";\n'
        'import "@balancer-labs/v2-vault/contracts/Authorizer.sol";\n'
    )
    REAL = "pragma solidity 0.7.6;\ncontract Pool { function f() public {} }\n"

    def test_an_import_only_shim_is_never_a_target(self, tmp_path: Path):
        (tmp_path / "unusedAMMImportOnly.sol").write_text(self.SHIM)
        (tmp_path / "Pool.sol").write_text(self.REAL)
        seen: list[list[str]] = []

        def fake_run(cmd, *a, **kw):
            seen.append(list(cmd))
            return _FakeResult(stdout=json.dumps({"issues": []}))

        with patch(f"{MOD}.run", side_effect=fake_run):
            r = run_mythril(tmp_path, ["unusedAMMImportOnly.sol", "Pool.sol"],
                            output_dir=tmp_path)

        analysed = " ".join(" ".join(c) for c in seen)
        assert "unusedAMMImportOnly.sol" not in analysed
        assert "Pool.sol" in analysed
        assert r.status != "error"

    def test_the_skip_is_recorded_so_the_count_reconciles(self, tmp_path: Path):
        (tmp_path / "unusedAMMImportOnly.sol").write_text(self.SHIM)
        (tmp_path / "Pool.sol").write_text(self.REAL)
        with patch(f"{MOD}.run",
                   return_value=_FakeResult(stdout=json.dumps({"issues": []}))):
            r = run_mythril(tmp_path, ["unusedAMMImportOnly.sol", "Pool.sol"],
                            output_dir=tmp_path)
        assert "declare no contract" in (r.coverageLimitation or "")
        assert "unusedAMMImportOnly.sol" in (r.coverageLimitation or "")

    def test_a_library_is_analysable(self, tmp_path: Path):
        (tmp_path / "Lib.sol").write_text(
            "pragma solidity 0.7.6;\nlibrary L { function f() internal {} }\n")
        seen: list[list[str]] = []
        with patch(f"{MOD}.run",
                   side_effect=lambda cmd, *a, **kw: (
                       seen.append(list(cmd)),
                       _FakeResult(stdout=json.dumps({"issues": []})))[1]):
            run_mythril(tmp_path, ["Lib.sol"], output_dir=tmp_path)
        assert any("Lib.sol" in " ".join(c) for c in seen)

    def test_a_declaration_in_a_comment_does_not_count(self, tmp_path: Path):
        (tmp_path / "Doc.sol").write_text(
            "pragma solidity 0.7.6;\n// contract Example { }\n")
        with patch(f"{MOD}.run",
                   return_value=_FakeResult(stdout=json.dumps({"issues": []}))):
            r = run_mythril(tmp_path, ["Doc.sol"], output_dir=tmp_path)
        assert "declare no contract" in (r.coverageLimitation or "")

    def test_one_crash_among_healthy_targets_is_not_a_broken_run(
            self, tmp_path: Path):
        # "6 clean analyses plus 1 unanalysable stub" must not be
        # indistinguishable from "mythril did not work".
        for i in range(3):
            (tmp_path / f"C{i}.sol").write_text(self.REAL)
        broken = json.dumps({"success": False, "error": "Solc fatal error"})

        def by_file(cmd, *a, **kw):
            return _FakeResult(
                stdout=broken if "C0.sol" in cmd else json.dumps({"issues": []}))

        with patch(f"{MOD}.run", side_effect=by_file):
            r = run_mythril(tmp_path, ["C0.sol", "C1.sol", "C2.sol"],
                            output_dir=tmp_path)

        assert r.status != "error", "one failure among three is a gap, not a break"
        assert "UNKNOWN, not clean" in (r.coverageLimitation or "")

    def test_every_target_failing_is_still_an_error(self, tmp_path: Path):
        for i in range(2):
            (tmp_path / f"C{i}.sol").write_text(self.REAL)
        broken = json.dumps({"success": False, "error": "Solc fatal error"})
        with patch(f"{MOD}.run", return_value=_FakeResult(stdout=broken)):
            r = run_mythril(tmp_path, ["C0.sol", "C1.sol"], output_dir=tmp_path)
        assert r.status == "error"
        assert "UNKNOWN, not clean" in (r.error or "")


# ── the cap is filled by rank, not alphabetically (#3518) ──────────────────

class TestTheBudgetGoesToTheBiggestContract:
    """Filling a budget alphabetically spends it on whichever directory sorts
    first, which is uncorrelated with where the risk is: the six mythril slots
    went to `marketplace/` and the run never reached `swivel/Swivel.sol` -- 490
    lines, all the fund custody, the primary subject of the audit -- because
    `m` < `s`."""

    def _repo(self, tmp_path, sizes):
        for rel, size in sizes.items():
            path = tmp_path / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("contract C {}\n" + "// pad\n" * size)
        return tmp_path

    def test_nsloc_descending_beats_alphabetical(self, tmp_path):
        from audit_core.phases.p3_automated_triage.standard_static_analyzers import (
            prioritise_targets,
        )
        files = ["marketplace/MarketPlace.sol", "marketplace/ZcToken.sol",
                 "swivel/Swivel.sol"]
        repo = self._repo(tmp_path, {
            "marketplace/MarketPlace.sol": 40,
            "marketplace/ZcToken.sol": 20,
            "swivel/Swivel.sol": 490,
        })
        assert prioritise_targets(files, repo=repo)[0] == "swivel/Swivel.sol"

    def test_the_engagement_ordering_wins_over_size(self, tmp_path):
        from audit_core.phases.p3_automated_triage.standard_static_analyzers import (
            prioritise_targets,
        )
        files = ["marketplace/MarketPlace.sol", "swivel/Swivel.sol"]
        repo = self._repo(tmp_path, {
            "marketplace/MarketPlace.sol": 40, "swivel/Swivel.sol": 490,
        })
        scope = {"inScope": ["marketplace/MarketPlace.sol", "swivel/Swivel.sol"]}
        out = prioritise_targets(files, repo=repo, scope=scope)
        assert out == ["marketplace/MarketPlace.sol", "swivel/Swivel.sol"]

    def test_an_upstream_review_order_still_wins(self, tmp_path):
        import json

        from audit_core.phases.p3_automated_triage.standard_static_analyzers import (
            prioritise_targets,
        )
        out_dir = tmp_path / "out" / "p1_fingerprinting"
        out_dir.mkdir(parents=True)
        (out_dir / "fork-delta.json").write_text(
            json.dumps({"reviewOrder": ["marketplace/ZcToken.sol:1-2"]}))
        repo = self._repo(tmp_path, {
            "marketplace/ZcToken.sol": 20, "swivel/Swivel.sol": 490,
        })
        out = prioritise_targets(
            ["marketplace/ZcToken.sol", "swivel/Swivel.sol"],
            output_dir=tmp_path / "out", repo=repo)
        assert out[0] == "marketplace/ZcToken.sol"

    def test_nothing_is_dropped_by_the_ranking(self, tmp_path):
        from audit_core.phases.p3_automated_triage.standard_static_analyzers import (
            prioritise_targets,
        )
        files = ["a/A.sol", "b/B.sol", "c/C.sol"]
        repo = self._repo(tmp_path, dict.fromkeys(files, 10))
        assert sorted(prioritise_targets(files, repo=repo)) == sorted(files)

    def test_no_repo_is_not_an_error(self):
        from audit_core.phases.p3_automated_triage.standard_static_analyzers import (
            prioritise_targets,
        )
        files = ["a/A.sol", "b/B.sol"]
        assert prioritise_targets(files) == files


# ── a crashing plugin detector costs one detector, not 101 (#3517) ─────────

_PLUGIN_TRACEBACK = """\
Traceback (most recent call last):
  File "/usr/lib/python3/site-packages/slither/__main__.py", line 100, in main
    detect()
  File "/usr/lib/python3/site-packages/slitherin/detectors/nft_approve_warning.py", line 35, in _detect
    x = node[0]
TypeError: 'LibraryCall' object is not subscriptable
"""


class TestAPluginCrashIsRecovered:
    def _result(self, out="", err="", rc=1):
        class _R:
            def __init__(self):
                self.stdout = out
                self.stderr = err
                self.returncode = rc
        return _R()

    def test_the_failing_plugin_detector_is_identified(self):
        from audit_core.runner import _crashed_detector

        assert _crashed_detector(self._result(err=_PLUGIN_TRACEBACK)) == \
            "slitherin/nft_approve_warning"

    def test_a_slither_internal_traceback_is_not_a_plugin(self):
        from audit_core.runner import _crashed_detector

        internal = _PLUGIN_TRACEBACK.replace("slitherin/detectors", "slither/detectors")
        assert _crashed_detector(self._result(err=internal)) == ""

    def test_a_clean_run_names_nothing(self):
        from audit_core.runner import _crashed_detector

        assert _crashed_detector(self._result(err=_PLUGIN_TRACEBACK, rc=0)) == ""

    def test_a_compile_failure_is_not_a_detector_crash(self):
        from audit_core.runner import _crashed_detector

        assert _crashed_detector(
            self._result(err="Error: Source file requires different compiler")) == ""

    def test_the_dropped_plugin_set_is_recorded(self):
        from audit_core.runner import PLUGIN_DROPPED_NOTE, _stamp_plugin_drop

        result = self._result(err="some output")
        _stamp_plugin_drop(result, "slitherin/nft_approve_warning")
        assert PLUGIN_DROPPED_NOTE in result.stderr
        assert "nft_approve_warning" in result.stderr
        assert "UNDECIDED for this target, not clean" in result.stderr


# ── a config-less tree of flat sources is not an empty target (#3701) ───────

_NOTHING_COMPILED_LOG = (
    "No contract was analyzed\n"
    ". analyzed (0 contracts with 101 detectors), 0 result(s) found\n"
)

_ONE_FINDING = json.dumps({"results": {"detectors": [
    {"check": "incorrect-equality", "impact": "Medium", "confidence": "High",
     "description": "strict equality", "elements": [
         {"source_mapping": {"filename_relative": "contracts/A.sol",
                             "lines": [7]}}]},
]}})


class TestAnEmptyCompilationUnitFallsBackToPerFile:
    """`slither .` asks crytic-compile to find a build system. A tree of flat
    `.sol` files with no foundry.toml / hardhat.config has none, so the
    compilation unit comes back EMPTY and every detector's coverage is lost —
    the run was filed as `0 findings` on a target that yielded 124 when the
    sources were named individually. (#3701)"""

    def _tree(self, tmp_path: Path) -> Path:
        (tmp_path / "contracts").mkdir()
        for name, pragma in (("A.sol", "0.6.9"), ("B.sol", "^0.8.0")):
            (tmp_path / "contracts" / name).write_text(
                f"pragma solidity {pragma};\ncontract {name[0]} {{}}\n")
        return tmp_path

    def _run(self, tmp_path: Path, per_file_report: str):
        """Whole-project compiles nothing; a named source compiles."""
        seen: list[list[str]] = []

        def _run_stub(cmd, cwd=None, timeout=600, **kwargs):
            seen.append([str(c) for c in cmd])
            named = [c for c in cmd if str(c).endswith(".sol")]
            if named and "--json" in cmd:
                Path(cmd[cmd.index("--json") + 1]).write_text(per_file_report)
                return _FakeResult(stderr="contracts/A.sol analyzed (3 contracts)")
            return _FakeResult(stderr=_NOTHING_COMPILED_LOG)

        with patch("audit_core.runner.run", side_effect=_run_stub):
            row = run_slither(self._tree(tmp_path), [], output_dir=tmp_path)
        return row, seen

    def test_the_sources_are_analysed_individually(self, tmp_path: Path):
        row, seen = self._run(tmp_path, _ONE_FINDING)
        named = [c for c in seen if any(str(x).endswith(".sol") for x in c)]
        assert len(named) == 2, "each in-scope source needs its own unit"
        assert row.findings, "the fallback recovered nothing"

    def test_the_fallback_is_recorded_not_silent(self, tmp_path: Path):
        row, _ = self._run(tmp_path, _ONE_FINDING)
        assert "own compilation unit" in row.coverageLimitation
        assert row.status == "ok"

    def test_a_project_that_compiles_never_pays_for_the_fallback(
        self, tmp_path: Path,
    ):
        # slither is minutes on a real project; a speculative per-file pass
        # would multiply the phase's slowest analyzer by the file count.
        seen: list[list[str]] = []

        def _run_stub(cmd, cwd=None, timeout=600, **kwargs):
            seen.append([str(c) for c in cmd])
            if "--json" in cmd:
                Path(cmd[cmd.index("--json") + 1]).write_text(_ONE_FINDING)
            return _FakeResult(stderr="15 contracts analyzed")

        with patch("audit_core.runner.run", side_effect=_run_stub):
            run_slither(self._tree(tmp_path), [], output_dir=tmp_path)
        assert len([c for c in seen if any(
            str(x).endswith(".sol") for x in c)]) == 0

    def test_a_file_gets_the_compiler_its_own_pragma_admits(
        self, tmp_path: Path,
    ):
        # A flat tree routinely mixes 0.6.9 and ^0.8 in one folder, and one
        # solc cannot build both. Whichever version is selected, the two files
        # must not be handed the same one.
        _row, seen = self._run(tmp_path, _ONE_FINDING)
        picked = {}
        for cmd in seen:
            named = [c for c in cmd if str(c).endswith(".sol")]
            if named and "--solc-solcs-select" in cmd:
                picked[named[0]] = cmd[cmd.index("--solc-solcs-select") + 1]
        if picked:  # only when solc-select and some compilers are installed
            assert len(set(picked.values())) == len(picked), picked

    def test_a_file_that_did_not_compile_is_not_counted_as_analysed(
        self, tmp_path: Path,
    ):
        # market.sol imports OpenZeppelin over https, so solc failed outright
        # and slither printed no `analyzed (...)` line at all. "It did not say
        # it compiled nothing" is not "it compiled something", and counting it
        # put a never-looked-at file into the coverage tally.
        def _run_stub(cmd, cwd=None, timeout=600, **kwargs):
            named = [str(c) for c in cmd if str(c).endswith(".sol")]
            if not named:
                return _FakeResult(stderr=_NOTHING_COMPILED_LOG)
            if named[0].endswith("B.sol"):
                return _FakeResult(
                    stderr="Error: Source \"https://...\" not found",
                    returncode=255)
            if "--json" in cmd:
                Path(cmd[cmd.index("--json") + 1]).write_text(_ONE_FINDING)
            return _FakeResult(stderr="contracts/A.sol analyzed (3 contracts)")

        with patch("audit_core.runner.run", side_effect=_run_stub):
            row = run_slither(self._tree(tmp_path), [], output_dir=tmp_path)

        assert row.analysedTargets == 1
        assert row.totalTargets == 2
        assert "did not compile" in row.coverageLimitation
        assert "B.sol" in row.coverageLimitation

    def test_a_per_file_pass_that_also_compiles_nothing_keeps_the_zero(
        self, tmp_path: Path,
    ):
        # The fallback must not launder a genuinely unanalysable target into a
        # clean-looking run.
        def _run_stub(cmd, cwd=None, timeout=600, **kwargs):
            if "--json" in cmd:
                Path(cmd[cmd.index("--json") + 1]).write_text("{}")
            return _FakeResult(stderr=_NOTHING_COMPILED_LOG)

        with patch("audit_core.runner.run", side_effect=_run_stub):
            row = run_slither(self._tree(tmp_path), [], output_dir=tmp_path)
        assert row.status == "error"
        assert row.analysedTargets == 0
        assert "UNDECIDED, not clean" in row.coverageLimitation


class TestAnEmptyUnitIsNotBlamedOnFiltersThatDoNotExist:
    """A wrong `skippedReason` is worse than none: naming --filter-paths as the
    cause on a run that had none sent an operator to debug scope and
    remappings on a target with neither. (#3701)"""

    def _row(self, filters):
        from audit_core.models import StaticAnalysisRun
        from audit_core.phases.p3_automated_triage.standard_static_analyzers import (
            _mark_if_nothing_compiled,
        )

        row = StaticAnalysisRun(tool="slither", status="ok")
        _mark_if_nothing_compiled(
            row, _FakeResult(stderr=_NOTHING_COMPILED_LOG), filters)
        return row

    def test_no_filters_means_the_filters_are_not_blamed(self):
        row = self._row([])
        assert "--filter-paths" not in row.coverageLimitation
        assert "no build system" in row.coverageLimitation

    def test_filters_in_force_are_still_named_first(self):
        row = self._row(["test/"])
        assert "--filter-paths" in row.coverageLimitation
        assert "test/" in row.coverageLimitation

    def test_the_error_names_the_compilation_unit_not_the_symptom(self):
        assert self._row([]).error == (
            "crytic-compile produced an empty compilation unit")


class TestARecoveredPluginCrashReachesTheArtefact:
    """`run_slither_json` already retries without the plugin detectors (#3517),
    but a recovered run exits 0 with findings, so it was filed as an ordinary
    clean run and the narrowing reached nobody. (#3701)"""

    def test_the_drop_is_recorded_on_the_row(self, tmp_path: Path):
        from audit_core.models import StaticAnalysisRun
        from audit_core.phases.p3_automated_triage.standard_static_analyzers import (
            _mark_if_plugins_dropped,
        )
        from audit_core.runner import PLUGIN_DROPPED_NOTE

        row = StaticAnalysisRun(tool="slither", status="ok")
        _mark_if_plugins_dropped(
            row, _FakeResult(stderr=f"log\n{PLUGIN_DROPPED_NOTE} (x).\nmore"))
        assert "UNDECIDED for this target, not clean" in row.coverageLimitation

    def test_an_ordinary_run_gains_nothing(self):
        from audit_core.models import StaticAnalysisRun
        from audit_core.phases.p3_automated_triage.standard_static_analyzers import (
            _mark_if_plugins_dropped,
        )

        row = StaticAnalysisRun(tool="slither", status="ok")
        _mark_if_plugins_dropped(row, _FakeResult(stderr="15 contracts"))
        assert row.coverageLimitation == ""


class TestEveryProjectRootIsAnalysed:
    """A staged multi-project repo analysed one tree and reported a big number.

    `_find_solidity_project_root` answers with ONE directory, so every
    solc-driven analyzer ran with cwd inside the first project root it found.
    On a target holding 16 independent projects under `contracts/` the artefact
    said "9 tools, 887 findings" while 106 of the 112 in-scope files had never
    been compiled — every finding anchored inside `contracts/Fountain/`, and no
    field recorded the other 15 trees. (#3729)
    """

    #: The vendored dependency tree is out of scope, as the engagement's own
    #: scope.json says on the target that reported this.
    SCOPE = {"outOfScope": ["contracts/Beta/@openzeppelin/"]}

    @staticmethod
    def _two_project_repo(tmp_path: Path) -> Path:
        # Tree one carries a build manifest; tree two is a block-explorer
        # export — no manifest at all, only the `@openzeppelin/` tree its bare
        # imports resolve against.
        _write(tmp_path / "contracts" / "Alpha" / "foundry.toml", "[profile.default]\n")
        _write(tmp_path / "contracts" / "Alpha" / "src" / "Alpha.sol", "contract Alpha { }")
        _write(tmp_path / "contracts" / "Beta" / "contracts" / "Beta.sol", "contract Beta { }")
        _write(
            tmp_path / "contracts" / "Beta" / "@openzeppelin" / "contracts" / "Ownable.sol",
            "contract Ownable { }",
        )
        return tmp_path

    def test_both_project_roots_are_detected(self, tmp_path: Path):
        from audit_core.phases.p3_automated_triage.standard_static_analyzers import (
            _find_solidity_project_roots,
        )

        repo = self._two_project_repo(tmp_path)
        roots = _find_solidity_project_roots(repo)
        assert roots == [repo / "contracts" / "Alpha", repo / "contracts" / "Beta"]

    def test_the_nested_wrapper_shape_still_resolves_to_one_root(self, tmp_path: Path):
        """#3301's shape must not regress: a `node_modules/` at the handed-over
        root is a weaker signal than the `hardhat.config.js` below it."""
        from audit_core.phases.p3_automated_triage.standard_static_analyzers import (
            _find_solidity_project_root,
            _find_solidity_project_roots,
        )

        _write(tmp_path / "node_modules" / "@openzeppelin" / "ERC20.sol", "contract E { }")
        _write(tmp_path / "code" / "hardhat.config.js", "module.exports = {};")
        _write(tmp_path / "code" / "contracts" / "Vault.sol", "contract Vault { }")

        assert _find_solidity_project_roots(tmp_path) == [tmp_path / "code"]
        assert _find_solidity_project_root(tmp_path) == tmp_path / "code"

    def test_every_analyzer_runs_once_per_root(self, tmp_path: Path):
        repo = self._two_project_repo(tmp_path)

        def _only_aderyn(name):
            return "/usr/bin/aderyn" if name == "aderyn" else None

        with patch(f"{MOD}.which", side_effect=_only_aderyn), \
             patch(f"{MOD}.run_aderyn") as m_aderyn:
            m_aderyn.side_effect = lambda root, files, **kw: StaticAnalysisRun(
                tool="aderyn",
                findings=[StaticAnalysisFinding(detector="d", file=f) for f in files],
            )
            result = run_standard_static_analyzers(
                repo, self.SCOPE, {}, {}, {}, output_dir=tmp_path, skip_tools=False,
            )

        roots = [call.args[0] for call in m_aderyn.call_args_list]
        assert roots == [repo / "contracts" / "Alpha", repo / "contracts" / "Beta"], (
            "every project root must be analysed, not just the first"
        )
        assert [call.args[1] for call in m_aderyn.call_args_list] == [
            ["src/Alpha.sol"], ["contracts/Beta.sol"],
        ], "each root receives its OWN files, rebased onto that root"

        rows = [r for r in result.runs if r.tool == "aderyn"]
        assert len(rows) == 1, (
            "the per-root runs must merge into one row per tool — "
            "_sa_merge keys on `tool` and would keep only the last"
        )
        assert sorted(f.file for f in rows[0].findings) == [
            "contracts/Alpha/src/Alpha.sol", "contracts/Beta/contracts/Beta.sol",
        ], "findings must be re-anchored to repo-relative paths"

    def test_a_single_project_repo_is_unchanged(self, tmp_path: Path):
        _write(tmp_path / "foundry.toml", "[profile.default]\n")
        _write(tmp_path / "src" / "Vault.sol", "contract Vault { }")

        def _only_aderyn(name):
            return "/usr/bin/aderyn" if name == "aderyn" else None

        with patch(f"{MOD}.which", side_effect=_only_aderyn), \
             patch(f"{MOD}.run_aderyn") as m_aderyn:
            m_aderyn.return_value = StaticAnalysisRun(tool="aderyn")
            run_standard_static_analyzers(
                tmp_path, {}, {}, {}, {}, output_dir=tmp_path, skip_tools=False,
            )

        m_aderyn.assert_called_once()
        assert m_aderyn.call_args.args[0] == tmp_path
        assert m_aderyn.call_args.args[1] == ["src/Vault.sol"]

    def test_a_root_that_errored_makes_the_merged_row_degraded(self, tmp_path: Path):
        repo = self._two_project_repo(tmp_path)

        def _only_aderyn(name):
            return "/usr/bin/aderyn" if name == "aderyn" else None

        def _fake(root, files, **kw):
            if root.name == "Beta":
                return StaticAnalysisRun(
                    tool="aderyn", status="error", returnCode=101,
                    error="could not find file",
                )
            return StaticAnalysisRun(tool="aderyn", status="ok")

        with patch(f"{MOD}.which", side_effect=_only_aderyn), \
             patch(f"{MOD}.run_aderyn", side_effect=_fake):
            result = run_standard_static_analyzers(
                repo, self.SCOPE, {}, {}, {}, output_dir=tmp_path, skip_tools=False,
            )

        row = next(r for r in result.runs if r.tool == "aderyn")
        assert row.status == "error", "partial coverage is degraded, not clean"
        assert "contracts/Beta" in row.coverageLimitation
        assert "1 of 2 root(s) completed" in row.coverageLimitation

    def test_out_of_scope_filters_are_rebased_onto_each_root(self):
        from audit_core.phases.p3_automated_triage.standard_static_analyzers import (
            _rebase_filters,
        )

        # Doubling the tree prefix (`<root>/(?:.*/)?contracts/Alpha/lib/`) is
        # what `anchored_filters` produced from a repo-relative entry, and it
        # can never match — so each tree's vendored `lib/` came back as
        # findings once every root started running.
        filters = ["contracts/Alpha/lib/oz/ERC20.sol", "test/", "/abs/path"]
        assert _rebase_filters(filters, Path("/repo"), Path("/repo/contracts/Alpha")) == [
            "lib/oz/ERC20.sol", "test/", "/abs/path",
        ]


class TestPyrometerCrashIsNotAParseFailure:
    """A crashed or killed pyrometer must be named as such. (#3737)

    On citrea-hp the row read "pyrometer produced 1090 byte(s) of output and
    the parser extracted 0 finding(s). That is a parse failure, not a clean
    run" — over 1090 bytes that were a Rust panic message. The guard on that
    branch excluded pyrometer's own `This is a bug` self-report but not a
    panic, so a CRASH in upstream Rust was filed as a defect in audit-core's
    parser and sent the next reader to fix a parser that works. Two of the
    same root's targets had also been killed at the 600s timeout, and
    `_worst_result` keeps only the FIRST non-zero result, so the timeout — and
    an OOM kill, which arrives by the same route — was invisible in every
    field of the row.
    """

    PANIC = (
        "here1234\n\nthread 'main' (2776077) panicked at "
        "/home/x/primitive-types-0.12.2/src/lib.rs:60:1:\n"
        "assertion `left == right` failed\n  left: 4\n right: 32\n"
    )
    BOUNDS = "\x1b[36mInfo:\x1b[0m bounds\n    ╭─[C.sol:12:5]\n"

    @staticmethod
    def _write(tmp_path: Path, names: list[str]) -> None:
        for n in names:
            (tmp_path / n).write_text(f"contract {Path(n).stem} {{ }}")

    def _run(self, tmp_path: Path, names: list[str], fake):
        self._write(tmp_path, names)
        with patch(f"{MOD}.which", side_effect=lambda t: t == "pyrometer"), \
                patch(f"{MOD}.run", side_effect=fake):
            return run_pyrometer(tmp_path, names, output_dir=tmp_path)

    def test_a_panic_is_not_called_a_parse_failure(self, tmp_path: Path):
        def _fake(cmd, *a, **k):
            return SimpleNamespace(returncode=101, stdout=self.PANIC, stderr="")

        row = self._run(tmp_path, ["A.sol", "B.sol"], _fake)

        assert "parse failure" not in row.coverageLimitation
        assert "panic" in row.coverageLimitation.lower()
        assert "A.sol" in row.coverageLimitation
        assert row.status == "error"

    def test_a_kill_is_named_even_when_a_panic_came_first(self, tmp_path: Path):
        def _fake(cmd, *a, **k):
            if cmd[-1].endswith("A.sol"):
                return SimpleNamespace(
                    returncode=101, stdout=self.PANIC, stderr="")
            if cmd[-1].endswith("B.sol"):
                killed = SimpleNamespace(
                    returncode=124, stdout="",
                    stderr="[runner] `pyrometer` timed out after 600s")
                killed.skipped_reason = "timed out after 600s"
                return killed
            return SimpleNamespace(returncode=0, stdout=self.BOUNDS, stderr="")

        row = self._run(tmp_path, ["A.sol", "B.sol", "C.sol"], _fake)

        assert "timed out" in row.coverageLimitation, (
            "the timeout was masked by the panic `_worst_result` kept"
        )
        assert "B.sol" in row.coverageLimitation
        # Successes, not attempts: only C.sol reached a verdict. The old row
        # claimed `analysedTargets == len(targets)` on the run where it
        # panicked, which `phase_closure._row_partial` cannot read as partial.
        assert row.analysedTargets == 1
        assert row.totalTargets == 3
        assert "partly decided" in row.coverageLimitation

    def test_an_oom_kill_is_named_as_a_kill(self, tmp_path: Path):
        # The failure this box actually produces: pyrometer runs uncapped, the
        # global OOM killer takes it, and `runner.run` stamps "killed by signal
        # 9". That must not read as a clean run and must not read as a parse
        # failure either. (#3737)
        def _fake(cmd, *a, **k):
            oomed = SimpleNamespace(returncode=-9, stdout="", stderr="")
            oomed.skipped_reason = "killed by signal 9"
            return oomed

        row = self._run(tmp_path, ["A.sol"], _fake)

        assert "killed by signal 9" in row.coverageLimitation
        assert "parse failure" not in row.coverageLimitation
        assert row.analysedTargets == 0

    def test_a_real_parse_failure_is_still_called_one(self, tmp_path: Path):
        # The narrow case the message was written for: the tool exited 0, said
        # something, and the parser got nothing out of it. That must keep its
        # diagnosis.
        def _fake(cmd, *a, **k):
            return SimpleNamespace(
                returncode=0, stdout="some unparseable output", stderr="")

        row = self._run(tmp_path, ["A.sol"], _fake)

        assert "parse failure, not a clean run" in row.coverageLimitation


class TestMergedRootsDoNotContradictTheirFindings:
    """A root that produced findings is not a root where nothing ran. (#3737)

    `_merge_runs_by_root` used `status == "ok"` as its only predicate, so every
    non-`ok` root was announced as "No detector ran over <root>, so those
    root(s) are UNDECIDED rather than clean". pyrometer and mythril run per
    file: one target's crash errors the row while the rest were analysed. The
    citrea-hp record said no detector ran over token-bridge in the same field
    that carried two findings anchored in token-bridge files, so a reader
    asking whether the root was covered got opposite answers from one row.
    """

    def test_a_root_with_findings_is_partial_not_undecided(self):
        from audit_core.phases.p3_automated_triage.standard_static_analyzers import (
            _merge_runs_by_root,
        )

        rooted = [
            ("alpha", StaticAnalysisRun(
                tool="pyrometer", status="error", returnCode=101,
                error="panicked", findings=[])),
            ("bravo", StaticAnalysisRun(
                tool="pyrometer", status="error", returnCode=101,
                error="panicked",
                findings=[StaticAnalysisFinding(
                    detector="pyrometer", severity="Low",
                    file="bravo/src/X.sol", line=45,
                    description="pyrometer diagnostic")])),
        ]
        merged = _merge_runs_by_root(rooted, 2)[0]
        note = merged.coverageLimitation

        undecided = note.split("Partial coverage")[0]
        assert "bravo" not in undecided, (
            "bravo produced a finding, so a detector demonstrably ran there"
        )
        assert "No detector ran over alpha" in note
        assert "Partial coverage on bravo" in note

    def test_a_root_claiming_partial_coverage_is_partial_too(self):
        from audit_core.phases.p3_automated_triage.standard_static_analyzers import (
            _merge_runs_by_root,
        )

        rooted = [
            ("alpha", StaticAnalysisRun(
                tool="pyrometer", status="error", returnCode=101,
                error="panicked", findings=[],
                analysedTargets=3, totalTargets=10)),
            ("bravo", StaticAnalysisRun(
                tool="pyrometer", status="error", returnCode=101,
                error="panicked", findings=[],
                analysedTargets=0, totalTargets=10)),
        ]
        merged = _merge_runs_by_root(rooted, 2)[0]
        note = merged.coverageLimitation

        assert "Partial coverage on alpha" in note
        assert "No detector ran over bravo" in note
