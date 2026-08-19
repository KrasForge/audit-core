"""Tests for Phase 3 new tools added in this session."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

# ── helpers ────────────────────────────────────────────────────────────────


def _completed(stdout="", stderr="", rc=0):
    return subprocess.CompletedProcess([], rc, stdout=stdout, stderr=stderr)


# ============================================================================
# 3.1.1 — Standard Static Analyzers: 4naly3er, c4udit, pyrometer, slitherin
# ============================================================================

SSA = "audit_core.phases.p3_automated_triage.standard_static_analyzers"
_RUNNER_MOD = "audit_core.runner"


def _slither_writing(report: str, *, rc: int = 0):
    """A ``run`` stand-in writing slither's report to its ``--json`` target.

    The report is no longer read from stdout: ``--json -`` made slither fold its
    diagnostics into the JSON payload, so a crash before that payload existed
    left both streams empty and nothing to debug. (#3311)
    """
    def _run(cmd, cwd=None, timeout=600, **kwargs):
        if "--json" in cmd:
            Path(cmd[cmd.index("--json") + 1]).write_text(report)
        return _completed(rc=rc)
    return _run

from audit_core.phases.p3_automated_triage.standard_static_analyzers import (
    LEGACY_SLITHERIN_DETECTORS,
    TOOL_NAMES,
    _parse_4naly3er_md,
    _parse_c4udit_text,
    _parse_pyrometer_text,
    run_4naly3er,
    run_c4udit,
    run_pyrometer,
    run_slitherin,
)

# ── 4naly3er parser ───────────────────────────────────────────────────────


# Shaped exactly like 4naly3er's `analyze.ts` writes a report: an anchored
# `###` heading per issue, then one fenced block per file in which `File:` is a
# header for the `<line>: <source>` rows under it. The previous sample used a
# `## [L-01]` heading and `- Found in <file>:<line>` bullets, which the tool has
# never emitted — so these tests passed while every real report parsed to zero.
ANALYSER_SAMPLE = """\
# Report


## Low Issues


| |Issue|Instances|
|-|:-|:-:|
| [L-1](#L-1) | Unsafe ERC20 operation | 1 |
### <a name="L-1"></a>[L-1] Unsafe ERC20 operation
Return value not checked

*Instances (1)*:
```solidity
File: src/Vault.sol

42: token.transfer(to, amount);

```

## Medium Issues

### <a name="M-1"></a>[M-1] Centralization risk

*Instances (1)*:
```solidity
File: src/Token.sol

10: function mint(address to) external onlyOwner {

```

## Non Critical Issues

### <a name="NC-1"></a>[NC-1] Missing NatSpec

*Instances (1)*:
```solidity
File: src/Utils.sol

5: function helper() public {

```

## Gas Optimizations

### <a name="GAS-1"></a>[GAS-1] Use calldata instead of memory

*Instances (1)*:
```solidity
File: src/Router.sol

20: function swap(uint[] memory path) external {

```
"""

# The bullet form the parser also has to keep accepting.
ANALYSER_LEGACY_SAMPLE = """\
# Report

## [M-01] Centralization risk

- Found in `src/Token.sol`:10
"""

# 4naly3er's IssueTypes enum includes H; it must not land in the
# `Informational` default.
ANALYSER_HIGH_SAMPLE = """\
### <a name="H-1"></a>[H-1] Arbitrary external call

*Instances (1)*:
```solidity
File: src/Bridge.sol

77: target.call(data);

```
"""


class TestParse4naly3er:
    def test_parse_all_severities(self):
        findings = _parse_4naly3er_md(ANALYSER_SAMPLE)
        assert len(findings) == 4

    def test_low_severity(self):
        findings = _parse_4naly3er_md(ANALYSER_SAMPLE)
        low = [f for f in findings if "L-" in f.detector]
        assert len(low) == 1
        assert low[0].severity == "Low"

    def test_medium_severity(self):
        findings = _parse_4naly3er_md(ANALYSER_SAMPLE)
        med = [f for f in findings if "M-" in f.detector]
        assert len(med) == 1
        assert med[0].severity == "Medium"

    def test_nc_and_gas_are_informational(self):
        findings = _parse_4naly3er_md(ANALYSER_SAMPLE)
        info = [f for f in findings if f.severity == "Informational"]
        assert len(info) == 2

    def test_file_extraction(self):
        findings = _parse_4naly3er_md(ANALYSER_SAMPLE)
        files = {f.file for f in findings}
        assert "src/Vault.sol" in files

    def test_empty_input(self):
        assert _parse_4naly3er_md("") == []

    def test_no_findings(self):
        assert _parse_4naly3er_md("# Report\nNo issues found.") == []

    def test_line_extraction(self):
        findings = _parse_4naly3er_md(ANALYSER_SAMPLE)
        vault = [f for f in findings if f.file == "src/Vault.sol"]
        assert vault[0].line == 42

    def test_summary_table_is_not_a_finding(self):
        """The `| [L-1](#L-1) | … |` index row precedes the issue bodies; it
        must not be counted a second time."""
        findings = _parse_4naly3er_md(ANALYSER_SAMPLE)
        assert [f.detector for f in findings].count("4naly3er-L-1") == 1

    def test_high_is_not_filed_as_informational(self):
        findings = _parse_4naly3er_md(ANALYSER_HIGH_SAMPLE)
        assert len(findings) == 1
        assert findings[0].severity == "High"
        assert findings[0].rawSeverity == "H"
        assert findings[0].file == "src/Bridge.sol"
        assert findings[0].line == 77

    def test_legacy_bullet_form_still_parses(self):
        findings = _parse_4naly3er_md(ANALYSER_LEGACY_SAMPLE)
        assert len(findings) == 1
        assert findings[0].file == "src/Token.sol"
        assert findings[0].line == 10

    def test_wrapped_snippet_line_is_not_an_instance(self):
        """A multi-line snippet indents its continuations; source that starts
        with `<digits>:` must not register as another instance."""
        md = (
            '### <a name="L-1"></a>[L-1] T\n\n'
            "*Instances (1)*:\n"
            "```solidity\n"
            "File: src/A.sol\n"
            "\n"
            "10: function f() {\n"
            "     11: not_a_real_instance();\n"
            "```\n"
        )
        findings = _parse_4naly3er_md(md)
        assert [f.line for f in findings] == [10]


class TestRun4naly3er:
    def test_run(self, tmp_path: Path):
        with patch(f"{SSA}.which", return_value=True), \
             patch(f"{SSA}.run", return_value=_completed(stdout=ANALYSER_SAMPLE)):
            result = run_4naly3er(tmp_path, output_dir=tmp_path)
        assert result.tool == "4naly3er"
        assert len(result.findings) == 4


# ── c4udit parser ─────────────────────────────────────────────────────────

C4UDIT_SAMPLE = """\
[LOW] src/Vault.sol:42 Unsafe ERC20 operation
[NC] src/Token.sol:10 Missing events
[GAS] src/Router.sol:20 Use calldata
"""


class TestParseC4udit:
    def test_parse_all(self):
        findings = _parse_c4udit_text(C4UDIT_SAMPLE)
        assert len(findings) == 3

    def test_low_severity(self):
        findings = _parse_c4udit_text(C4UDIT_SAMPLE)
        low = [f for f in findings if f.severity == "Low"]
        assert len(low) == 1
        assert low[0].file == "src/Vault.sol"
        assert low[0].line == 42

    def test_nc_is_informational(self):
        findings = _parse_c4udit_text(C4UDIT_SAMPLE)
        info = [f for f in findings if f.severity == "Informational"]
        assert len(info) == 2

    def test_detector_prefix(self):
        findings = _parse_c4udit_text(C4UDIT_SAMPLE)
        assert all(f.detector.startswith("c4udit-") for f in findings)

    def test_empty(self):
        assert _parse_c4udit_text("") == []


#: c4udit's REAL stdout, copied verbatim off a run against the europeum
#: core-services monorepo. `C4UDIT_SAMPLE` above is the bracketed
#: `[GAS] path:123 desc` form the parser was written for and that c4udit does
#: not emit.
C4UDIT_REAL_SAMPLE = """\
Files analyzed:
- contracts/Timestamp.sol
- contracts/libraries/RecordLib.sol

Issues found:
 G001:
  contracts/Timestamp.sol::366 => for (uint256 i = 0; i < howMany; i++) {
  contracts/libraries/RecordLib.sol::52 => for (uint256 i = 0; i < timestampIds.length; i++) {

 G002:
  contracts/Timestamp.sol::4 => // solhint-disable-next-line max-line-length

 L003:
  contracts/Timestamp.sol::2 => pragma solidity ^0.8.20;

"""


class TestParseC4uditRealFormat:
    """#3734: the parser matched a format c4udit does not emit.

    `_C4UDIT_LINE_RE` wanted `[GAS] path:123 description`. c4udit prints an
    `Issues found:` section of bare `G001:` code headers over indented
    `file::line => source` rows. So a 10.5 KB report full of hits parsed to
    zero findings and the wrapper filed `status: ok, 0 findings` — a failed
    parse that read as a clean scan, the same class as the taint_scan
    slither-data-dependency parser that matched a format slither never emits.
    """

    def test_the_real_format_parses(self):
        findings = _parse_c4udit_text(C4UDIT_REAL_SAMPLE)
        assert len(findings) == 4, "an `Issues found:` block must never parse to 0"

    def test_file_and_line_come_off_the_double_colon(self):
        findings = _parse_c4udit_text(C4UDIT_REAL_SAMPLE)
        assert (findings[0].file, findings[0].line) == ("contracts/Timestamp.sol", 366)
        assert (findings[1].file, findings[1].line) == (
            "contracts/libraries/RecordLib.sol", 52,
        )

    def test_the_code_header_governs_the_block_beneath_it(self):
        findings = _parse_c4udit_text(C4UDIT_REAL_SAMPLE)
        assert [f.rawSeverity for f in findings] == ["G001", "G001", "G002", "L003"]

    def test_the_code_prefix_picks_the_severity_bucket(self):
        findings = _parse_c4udit_text(C4UDIT_REAL_SAMPLE)
        # G is a gas optimization -> Informational; L is c4-common-issues "low risk".
        assert [f.severity for f in findings] == [
            "Informational", "Informational", "Informational", "Low",
        ]

    def test_the_native_code_survives_into_the_detector(self):
        # #1030 traceability: `G001` is the identity of the issue, not `gas`.
        findings = _parse_c4udit_text(C4UDIT_REAL_SAMPLE)
        assert findings[0].detector == "c4udit-G001"
        assert findings[0].description.startswith("G001: for (uint256 i = 0;")

    def test_the_files_analyzed_header_yields_no_findings(self):
        assert _parse_c4udit_text(
            "Files analyzed:\n- contracts/Timestamp.sol\n\nIssues found:\n"
        ) == []

    def test_the_bracketed_form_still_parses(self):
        # Kept in case some c4udit build emits it; the fix adds a grammar
        # rather than replacing one.
        assert len(_parse_c4udit_text(C4UDIT_SAMPLE)) == 3


class TestRunC4udit:
    def test_run(self, tmp_path: Path):
        with patch(f"{SSA}.which", return_value=True), \
             patch(f"{SSA}.run", return_value=_completed(stdout=C4UDIT_SAMPLE)):
            result = run_c4udit(tmp_path, output_dir=tmp_path)
        assert result.tool == "c4udit"
        assert len(result.findings) == 3


# ── pyrometer parser ───────────────────────────────────────────────────────

PYRO_SAMPLE = """\
warn: src/Vault.sol:42 value may overflow uint128 range
error: src/Pool.sol:10 division by zero possible
info: src/Utils.sol:5 constant range detected
"""


class TestParsePyrometer:
    def test_parse_all(self):
        findings = _parse_pyrometer_text(PYRO_SAMPLE)
        assert len(findings) == 3

    def test_severity_mapping(self):
        findings = _parse_pyrometer_text(PYRO_SAMPLE)
        sevs = {f.file: f.severity for f in findings}
        assert sevs["src/Vault.sol"] == "Medium"
        assert sevs["src/Pool.sol"] == "High"
        assert sevs["src/Utils.sol"] == "Low"

    def test_empty(self):
        assert _parse_pyrometer_text("") == []

    def test_line_extraction(self):
        findings = _parse_pyrometer_text(PYRO_SAMPLE)
        vault = [f for f in findings if f.file == "src/Vault.sol"]
        assert vault[0].line == 42


class TestRunPyrometer:
    def test_run(self, tmp_path: Path):
        with patch(f"{SSA}.which", return_value=True), \
             patch(f"{SSA}.run", return_value=_completed(stdout=PYRO_SAMPLE)):
            result = run_pyrometer(tmp_path, ["src/Vault.sol"], output_dir=tmp_path)
        assert result.tool == "pyrometer"
        assert len(result.findings) == 3

    def test_empty_files(self, tmp_path: Path):
        result = run_pyrometer(tmp_path, [], output_dir=tmp_path)
        assert result.findings == []


# ── slitherin ──────────────────────────────────────────────────────────────


class TestSlitherin:
    def test_run(self, tmp_path: Path):
        slither_out = json.dumps({
            "results": {"detectors": [
                {"check": "pess-ecrecover", "impact": "High",
                 "confidence": "Medium", "description": "d", "elements": []}
            ]}
        })
        with patch(f"{_RUNNER_MOD}.run", _slither_writing(slither_out)), \
             patch(f"{SSA}._slitherin_available", return_value=True), \
             patch(f"{SSA}.slitherin_detectors",
                   return_value=("pess-ecrecover", "pess-arbitrary-call")):
            result = run_slitherin(tmp_path, [], output_dir=tmp_path)
        assert result.tool == "slitherin"
        assert len(result.findings) == 1
        assert result.findings[0].detector == "pess-ecrecover"

    def test_detect_list_comes_from_the_installed_registry(self, tmp_path: Path):
        """The --detect list must be what slither actually knows.

        A hardcoded wishlist goes stale: slither validates every --detect name
        *before* compiling, so one renamed detector aborts the whole run and the
        empty result reads as a clean codebase. (#3311)"""
        with patch(f"{_RUNNER_MOD}.run", _slither_writing('{"results":{}}')), \
             patch(f"{SSA}._slitherin_available", return_value=True), \
             patch(f"{SSA}.slitherin_detectors",
                   return_value=("pess-ecrecover", "pess-magic-number")):
            result = run_slitherin(tmp_path, [], output_dir=tmp_path)
        assert "--detect pess-ecrecover,pess-magic-number" in result.command
        for stale in LEGACY_SLITHERIN_DETECTORS:
            assert stale not in result.command

    def test_empty_registry_skips_rather_than_guessing(self, tmp_path: Path):
        """No enumerable detectors means skip, never a guessed list."""
        with patch(f"{SSA}._slitherin_available", return_value=True), \
             patch(f"{SSA}.slitherin_detectors", return_value=()):
            result = run_slitherin(tmp_path, [], output_dir=tmp_path)
        assert result.status == "skipped"
        assert result.findings == []
        # The skip must not read as a clean result.
        assert "UNKNOWN, not clean" in (result.error or "")

    def test_one_crashing_detector_does_not_zero_the_run(self, tmp_path: Path):
        """slither runs all requested detectors in one loop, so an exception in
        one discards every other detector's results and the run reports nothing.
        Isolation must keep the survivors and name the casualty. (#3311)"""
        good = json.dumps({"results": {"detectors": [
            {"check": "pess-ecrecover", "impact": "High", "confidence": "Medium",
             "description": "unchecked ecrecover", "elements": []}
        ]}})

        def fake(cmd, repo, *, output_dir, raw_name, timeout=600):
            requested = cmd[cmd.index("--detect") + 1].split(",")
            crashed = SimpleNamespace(returncode=1, stdout="", stderr="TypeError")
            if "pess-nft-approve-warning" in requested:
                return crashed, ""
            if requested == ["pess-ecrecover"]:
                return SimpleNamespace(returncode=0, stdout="", stderr=""), good
            return SimpleNamespace(returncode=0, stdout="", stderr=""), \
                '{"results":{"detectors":[]}}'

        with patch(f"{SSA}._slitherin_available", return_value=True), \
             patch(f"{SSA}.slitherin_detectors",
                   return_value=("pess-ecrecover", "pess-nft-approve-warning",
                                 "pess-magic-number")), \
             patch(f"{SSA}.run_slither_json", side_effect=fake):
            result = run_slitherin(tmp_path, [], output_dir=tmp_path)

        # The survivor's finding is kept rather than discarded with the crash.
        assert [f.detector for f in result.findings] == ["pess-ecrecover"]
        assert result.status == "ok"
        # ...and the partial coverage is stated, not passed off as clean.
        assert "pess-nft-approve-warning" in result.coverageLimitation
        assert "UNKNOWN, not clean" in result.coverageLimitation
        assert "pess-ecrecover" not in result.coverageLimitation


class TestToolNames:
    def test_new_tools_in_tool_names(self):
        assert "4naly3er" in TOOL_NAMES
        assert "c4udit" in TOOL_NAMES
        assert "pyrometer" in TOOL_NAMES
        assert "slitherin" in TOOL_NAMES


# ============================================================================
# 3.1.2 — Custom Pattern Matching: CodeQL + SARIF parser
# ============================================================================

CPM = "audit_core.phases.p3_automated_triage.custom_pattern_matching"

from audit_core.phases.p3_automated_triage.custom_pattern_matching import (
    _SARIF_LEVEL_MAP,
    parse_sarif,
    run_codeql,
)

SARIF_SAMPLE = json.dumps({
    "runs": [{
        "tool": {"driver": {"name": "codeql"}},
        "results": [
            {
                "ruleId": "sol/reentrancy",
                "level": "error",
                "message": {"text": "Reentrancy vulnerability"},
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {"uri": "src/Vault.sol"},
                        "region": {"startLine": 42},
                    }
                }],
            },
            {
                "ruleId": "sol/unused-variable",
                "level": "note",
                "message": {"text": "Unused variable"},
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {"uri": "src/Utils.sol"},
                        "region": {"startLine": 10},
                    }
                }],
            },
        ],
    }]
})


# CodeQL-style SARIF: results omit `level`, reference rules by index, and encode
# severity in the rule's defaultConfiguration.level / security-severity. (#1029)
SARIF_CODEQL_STYLE = json.dumps({
    "runs": [{
        "tool": {"driver": {"name": "codeql", "rules": [
            {"id": "sol/tainted-path",
             "defaultConfiguration": {"level": "error"},
             "properties": {"security-severity": "9.3"}},
            {"id": "sol/weak-hash",
             "properties": {"security-severity": "5.0"}},
        ]}},
        "results": [
            {"ruleIndex": 0, "message": {"text": "tainted path"},
             "locations": [{"physicalLocation": {
                 "artifactLocation": {"uri": "src/A.sol"},
                 "region": {"startLine": 5}}}]},
            {"ruleId": "sol/weak-hash", "ruleIndex": 1,
             "message": {"text": "weak hash"},
             "locations": [{"physicalLocation": {
                 "artifactLocation": {"uri": "src/B.sol"},
                 "region": {"startLine": 9}}}]},
        ],
    }]
})


class TestParseSarif:
    def test_parse_findings(self):
        findings = parse_sarif(SARIF_SAMPLE)
        assert len(findings) == 2

    def test_ruleindex_resolves_id_and_default_level(self):
        # #1029: no result level; resolve the rule by index and take its
        # defaultConfiguration.level (error -> High), keeping the detector id.
        findings = parse_sarif(SARIF_CODEQL_STYLE)
        by_det = {f.detector: f for f in findings}
        assert "sol/tainted-path" in by_det
        assert by_det["sol/tainted-path"].severity == "High"

    def test_security_severity_fallback(self):
        # #1029: severity from security-severity when no level is present.
        findings = parse_sarif(SARIF_CODEQL_STYLE)
        by_det = {f.detector: f for f in findings}
        assert by_det["sol/weak-hash"].severity == "Medium"

    def test_severity_mapping(self):
        findings = parse_sarif(SARIF_SAMPLE)
        sevs = {f.detector: f.severity for f in findings}
        assert sevs["sol/reentrancy"] == "High"
        assert sevs["sol/unused-variable"] == "Low"

    def test_file_and_line(self):
        findings = parse_sarif(SARIF_SAMPLE)
        vault = [f for f in findings if f.file == "src/Vault.sol"]
        assert vault[0].line == 42

    def test_empty_input(self):
        assert parse_sarif("") == []

    def test_invalid_json(self):
        assert parse_sarif("{invalid") == []

    def test_no_runs(self):
        assert parse_sarif(json.dumps({"runs": []})) == []

    def test_all_levels(self):
        for level, expected_sev in _SARIF_LEVEL_MAP.items():
            sarif = json.dumps({"runs": [{"tool": {"driver": {"name": "t"}}, "results": [
                {"ruleId": "r", "level": level, "message": {"text": "m"},
                 "locations": [{"physicalLocation": {
                     "artifactLocation": {"uri": "f.sol"},
                     "region": {"startLine": 1}}}]}
            ]}]})
            findings = parse_sarif(sarif)
            assert findings[0].severity == expected_sev


class TestRunCodeql:
    @patch(f"{CPM}._codeql_languages", lambda: frozenset({"solidity"}))
    def test_success(self, tmp_path: Path):
        sarif_path = tmp_path / "codeql-results.sarif"
        sarif_path.write_text(SARIF_SAMPLE)

        call_count = [0]

        def fake_run(cmd, **kwargs):
            call_count[0] += 1
            return _completed(stdout="", rc=0)

        with patch(f"{CPM}.which", return_value=True), \
             patch(f"{CPM}.run", side_effect=fake_run):
            result = run_codeql(tmp_path, output_dir=tmp_path)

        assert result.tool == "codeql"
        assert len(result.findings) == 2
        assert call_count[0] == 2  # create + analyze

    @patch(f"{CPM}._codeql_languages", lambda: frozenset({"solidity"}))
    def test_create_fails(self, tmp_path: Path):
        with patch(f"{CPM}.which", return_value=True), \
             patch(f"{CPM}.run", return_value=_completed(rc=1)):
            result = run_codeql(tmp_path, output_dir=tmp_path)
        assert result.findings == []

    @patch(f"{CPM}._codeql_languages", lambda: frozenset({"solidity"}))
    def test_analyze_fails_not_recorded_clean(self, tmp_path: Path):
        # #1028: a failed analyze (e.g. no queries) must not record a clean run.
        sarif_path = tmp_path / "codeql-results.sarif"
        sarif_path.write_text(SARIF_SAMPLE)  # even if a stale SARIF exists

        def fake_run(cmd, **kwargs):
            return _completed(rc=0 if "create" in cmd else 1)

        with patch(f"{CPM}.which", return_value=True), \
             patch(f"{CPM}.run", side_effect=fake_run):
            result = run_codeql(tmp_path, output_dir=tmp_path)
        assert result.findings == []

    @patch(f"{CPM}._codeql_languages", lambda: frozenset({"solidity"}))
    def test_analyze_passes_query_pack(self, tmp_path: Path):
        # #1028: the analyze invocation must pass a query pack, else CodeQL runs
        # no queries and always returns 0 findings.
        captured: list[list[str]] = []

        def fake_run(cmd, **kwargs):
            captured.append(cmd)
            return _completed(rc=0)

        with patch(f"{CPM}.which", return_value=True), \
             patch(f"{CPM}.run", side_effect=fake_run):
            run_codeql(tmp_path, output_dir=tmp_path)
        analyze = next(c for c in captured if "analyze" in c)
        assert any("queries" in a for a in analyze)


# ============================================================================
# 3.1.3 — Bytecode/EVM Analysis: evm-cfg-builder, ethersolve
# ============================================================================

BEA = "audit_core.phases.p3_automated_triage.bytecode_evm_analysis"

from audit_core.phases.p3_automated_triage.bytecode_evm_analysis import (
    TOOL_NAMES as BEA_TOOL_NAMES,
)
from audit_core.phases.p3_automated_triage.bytecode_evm_analysis import (
    _parse_ethersolve_output,
    _parse_evm_cfg_output,
    run_ethersolve,
    run_evm_cfg_builder,
)

# evm-cfg-builder and EtherSolve emit DOT CFGs; unreachable blocks / unresolved
# jumps are read from the graph's nodes and edges, not by grepping English
# phrases the tools never print. (#1038)

class TestParseEvmCfgBuilder:
    # Block "255" has no path from the entry "0" → unreachable dead code.
    _DOT_ONE_UNREACHABLE = (
        'digraph "" {\n'
        '  0 [label="0x0: PUSH1 0x06\\l0x2: JUMP\\l"];\n'
        '  6 [label="0x6: JUMPDEST\\l0x7: STOP\\l"];\n'
        '  255 [label="0xff: JUMPDEST\\l0x100: STOP\\l"];\n'
        '  0 -> 6;\n'
        '}\n'
    )

    def test_unreachable_block(self):
        findings = _parse_evm_cfg_output(self._DOT_ONE_UNREACHABLE, "Vault")
        assert len(findings) == 1
        assert findings[0].detector == "unreachable-code"
        assert findings[0].severity == "Low"

    def test_no_unreachable(self):
        dot = (
            'digraph "" {\n'
            '  0 [label="0x0: PUSH1 0x06\\l0x2: JUMP\\l"];\n'
            '  6 [label="0x6: JUMPDEST\\l0x7: STOP\\l"];\n'
            '  0 -> 6;\n'
            '}\n'
        )
        assert _parse_evm_cfg_output(dot, "Vault") == []

    def test_multiple_unreachable(self):
        # Two orphan blocks (8, 12) with no path from the entry.
        dot = (
            'digraph "" {\n'
            '  0 [label="0x0: PUSH1 0x04\\l0x2: JUMP\\l"];\n'
            '  4 [label="0x4: JUMPDEST\\l0x5: STOP\\l"];\n'
            '  8 [label="0x8: JUMPDEST\\l0x9: STOP\\l"];\n'
            '  12 [label="0xc: JUMPDEST\\l0xd: STOP\\l"];\n'
            '  0 -> 4;\n'
            '}\n'
        )
        findings = _parse_evm_cfg_output(dot, "Contract")
        assert len(findings) == 2

    def test_english_prose_not_matched(self):
        # Regression: the OLD parser matched this phrase; DOT-based must not.
        assert _parse_evm_cfg_output("Unreachable block at 0xFF\n", "Vault") == []

    def test_empty(self):
        assert _parse_evm_cfg_output("", "label") == []


class TestRunEvmCfgBuilder:
    def test_run(self, tmp_path: Path):
        dot = (
            'digraph "" {\n'
            '  0 [label="0x0: PUSH1 0x06\\l0x2: JUMP\\l"];\n'
            '  6 [label="0x6: JUMPDEST\\l0x7: STOP\\l"];\n'
            '  9 [label="0x9: JUMPDEST\\l0xa: STOP\\l"];\n'
            '  0 -> 6;\n'
            '}\n'
        )
        targets = [{"label": "Vault", "bytecode": "0x6060"}]
        with patch(f"{BEA}.run", return_value=_completed(stdout=dot)):
            result = run_evm_cfg_builder(targets, tmp_path, output_dir=tmp_path)
        assert result.tool == "evm-cfg-builder"
        assert len(result.findings) == 1

    def test_empty_targets(self, tmp_path: Path):
        result = run_evm_cfg_builder([], tmp_path, output_dir=tmp_path)
        assert result.findings == []


class TestParseEthersolve:
    # Block "16" ends in a computed (CALLER) JUMP with no out-edge → unresolved.
    _DOT_UNRESOLVED = (
        'digraph "" {\n'
        '  0 [label="0x0: PUSH1 0x10\\l0x2: JUMP\\l"];\n'
        '  16 [label="0x10: JUMPDEST\\l0x11: CALLER\\l0x12: JUMP\\l"];\n'
        '  0 -> 16;\n'
        '}\n'
    )

    def test_unresolved_jump(self):
        findings = _parse_ethersolve_output(self._DOT_UNRESOLVED, "Contract")
        assert len(findings) == 1
        assert findings[0].detector == "unresolved-jump"
        assert findings[0].severity == "Medium"

    def test_no_issues(self):
        dot = (
            'digraph "" {\n'
            '  0 [label="0x0: PUSH1 0x06\\l0x2: JUMP\\l"];\n'
            '  6 [label="0x6: JUMPDEST\\l0x7: STOP\\l"];\n'
            '  0 -> 6;\n'
            '}\n'
        )
        assert _parse_ethersolve_output(dot, "C") == []

    def test_empty(self):
        assert _parse_ethersolve_output("", "label") == []


class TestRunEthersolve:
    _JAR = "/opt/ethersolve/ethersolve.jar"

    def test_run(self, tmp_path: Path):
        dot = (
            'digraph "" {\n'
            '  0 [label="0x0: PUSH1 0x10\\l0x2: JUMP\\l"];\n'
            '  16 [label="0x10: JUMPDEST\\l0x11: CALLER\\l0x12: JUMP\\l"];\n'
            '  0 -> 16;\n'
            '}\n'
        )
        targets = [{"label": "Pool", "bytecode": "0x6060"}]
        with patch(f"{BEA}.run", return_value=_completed(stdout=dot)) as m:
            result = run_ethersolve(targets, tmp_path, self._JAR, output_dir=tmp_path)
        assert result.tool == "ethersolve"
        assert len(result.findings) == 1
        # driven via `java -jar <jar>`, never a bare `ethersolve` binary (#1038)
        assert m.call_args[0][0][:3] == ["java", "-jar", self._JAR]

    def test_empty_bytecode(self, tmp_path: Path):
        targets = [{"label": "Empty", "bytecode": ""}]
        with patch(f"{BEA}.run") as m:
            result = run_ethersolve(targets, tmp_path, self._JAR, output_dir=tmp_path)
        m.assert_not_called()
        assert result.findings == []


class TestBEAToolNames:
    def test_new_tools(self):
        assert "evm-cfg-builder" in BEA_TOOL_NAMES
        assert "ethersolve" in BEA_TOOL_NAMES


# ============================================================================
# 3.2.1 — Triage Workflow: DASP-10 + SARIF ingest
# ============================================================================

TW = "audit_core.phases.p3_automated_triage.triage_workflow"

from audit_core.phases.p3_automated_triage.triage_workflow import (
    _DASP_10,
    classify_dasp10,
)


class TestClassifyDasp10:
    def test_reentrancy(self):
        assert classify_dasp10("reentrancy-eth") == "DASP-1: Reentrancy"

    def test_access_control(self):
        assert classify_dasp10("missing-auth") == "DASP-2: Access Control"

    def test_arithmetic(self):
        assert classify_dasp10("integer-overflow") == "DASP-3: Arithmetic"

    def test_unchecked(self):
        assert classify_dasp10("unused-return") == "DASP-4: Unchecked Returns"

    def test_dos(self):
        assert classify_dasp10("unbounded-loop") == "DASP-5: Denial of Service"

    def test_randomness(self):
        assert classify_dasp10("weak-prng") == "DASP-6: Bad Randomness"

    def test_front_running(self):
        assert classify_dasp10("front-running") == "DASP-7: Front-Running"

    def test_timestamp(self):
        assert classify_dasp10("block.timestamp") == "DASP-8: Time Manipulation"

    def test_short_address(self):
        assert classify_dasp10("short-address") == "DASP-9: Short Addresses"

    def test_unknown(self):
        assert classify_dasp10("some-random-detector") == "DASP-10: Unknown"

    def test_empty(self):
        assert classify_dasp10("") == "DASP-10: Unknown"

    def test_case_insensitive(self):
        assert classify_dasp10("REENTRANCY-ETH") == "DASP-1: Reentrancy"

    def test_all_categories_covered(self):
        assert len(_DASP_10) == 13  # DASP 1-9 + DeFi 1-4


# ============================================================================
# 3.2.2 — Cross-Referencing: Slither printers
# ============================================================================

XREF = "audit_core.phases.p3_automated_triage.cross_referencing"

from audit_core.phases.p3_automated_triage.cross_referencing import (
    run_cross_referencing,
    run_slither_printers,
)

_RUNNER = "audit_core.runner"


class TestRunSlitherPrinters:
    def test_no_slither(self, tmp_path: Path):
        with patch(f"{_RUNNER}.which", return_value=False):
            result = run_slither_printers(tmp_path)
        assert result == {"unguarded_writes": [], "high_complexity": []}

    def test_with_slither(self, tmp_path: Path):
        va_output = json.dumps({
            "results": {"printers": [{"elements": [
                {"name": "withdraw (no auth)", "source_mapping": {"filename_relative": "src/V.sol"}},
            ]}]}
        })
        hs_output = json.dumps({"results": {"printers": []}})

        call_count = [0]

        def fake_run(cmd, cwd=None, timeout=600, **kwargs):
            nonlocal call_count
            call_count[0] += 1
            payload = va_output if "vars-and-auth" in cmd else hs_output
            if "--json" in cmd:
                Path(cmd[cmd.index("--json") + 1]).write_text(payload)
            # The `analyzed (N contracts)` line is how the multi-root sweep
            # tells a root that compiled from one that did not; a stand-in
            # without it is a root that produced nothing. (#3774)
            return _completed(stdout=". analyzed (1 contracts)")

        with patch(f"{_RUNNER}.which", return_value=True), \
             patch("audit_core.slither_multiroot.which", return_value=True), \
             patch("audit_core.slither_multiroot.slither_compile_flags",
                   return_value=[]), \
             patch(f"{_RUNNER}.run", side_effect=fake_run):
            result = run_slither_printers(tmp_path, output_dir=tmp_path)

        assert len(result["unguarded_writes"]) == 1
        assert result["unguarded_writes"][0]["file"] == "src/V.sol"

    def test_invalid_json(self, tmp_path: Path):
        with patch(f"{_RUNNER}.which", return_value=True), \
             patch(f"{_RUNNER}.run", return_value=_completed(stdout="not json")):
            result = run_slither_printers(tmp_path, output_dir=tmp_path)
        assert result["unguarded_writes"] == []


class TestCrossRefWithPrinters:
    def test_unguarded_promotes(self, tmp_path: Path):
        triage = {
            "confirmedLeads": [],
            "suspicious": [
                {"detector": "reentrancy", "file": "src/V.sol", "line": 10, "reason": "sus"},
            ],
            "dismissed": [],
            "extraReviewTargets": [],
            "notes": "",
        }

        def fake_printers(repo, **kwargs):
            return {
                "unguarded_writes": [{"function": "withdraw", "file": "src/V.sol"}],
                "high_complexity": [],
            }

        with patch(f"{XREF}.run_slither_printers", side_effect=fake_printers):
            result = run_cross_referencing(
                triage, {}, {}, {},
                repo=tmp_path,
                output_dir=tmp_path,
            )

        assert len(result.confirmedLeads) == 1
        assert "unguarded" in result.confirmedLeads[0].reason

    def test_skip_tools(self, tmp_path: Path):
        triage = {
            "confirmedLeads": [],
            "suspicious": [],
            "dismissed": [],
            "extraReviewTargets": [],
            "notes": "",
        }
        with patch(f"{XREF}.run_slither_printers") as mock_printers:
            run_cross_referencing(
                triage, {}, {}, {},
                repo=tmp_path,
                output_dir=tmp_path,
                skip_tools=True,
            )
        mock_printers.assert_not_called()


# ============================================================================
# 3.3 — Coverage Analysis: LCOV, Gambit, Forge gas snapshot
# ============================================================================

COV = "audit_core.phases.p3_automated_triage.coverage_analysis"

from audit_core.phases.p3_automated_triage.coverage_analysis import (
    _parse_forge_snapshot,
    _parse_gambit_json,
    classify_zero_coverage_functions,
    compute_mutation_score,
    identify_gas_outliers,
    parse_lcov,
    run_forge_snapshot,
    run_gambit,
)

LCOV_SAMPLE = """\
SF:src/Vault.sol
FN:10,deposit
FN:20,withdraw
FNDA:5,deposit
FNDA:0,withdraw
end_of_record
SF:src/Utils.sol
FN:1,helper
FNDA:3,helper
end_of_record
"""


class TestParseLcov:
    def test_parse_records(self):
        records = parse_lcov(LCOV_SAMPLE)
        assert len(records) == 3

    def test_zero_hits(self):
        records = parse_lcov(LCOV_SAMPLE)
        zero = [r for r in records if r["hits"] == 0]
        assert len(zero) == 1
        assert zero[0]["function"] == "withdraw"
        assert zero[0]["file"] == "src/Vault.sol"
        assert zero[0]["line"] == 20

    def test_nonzero_hits(self):
        records = parse_lcov(LCOV_SAMPLE)
        nonzero = [r for r in records if r["hits"] > 0]
        assert len(nonzero) == 2

    def test_empty(self):
        assert parse_lcov("") == []

    def test_no_functions(self):
        lcov = "SF:src/A.sol\nend_of_record\n"
        assert parse_lcov(lcov) == []


class TestClassifyZeroCoverageFunctions:
    def test_classify(self):
        records = parse_lcov(LCOV_SAMPLE)
        zero = classify_zero_coverage_functions(records)
        assert len(zero) == 1
        assert zero[0]["function"] == "withdraw"

    def test_all_covered(self):
        records = [{"file": "a.sol", "function": "f", "line": 1, "hits": 1}]
        assert classify_zero_coverage_functions(records) == []

    def test_empty(self):
        assert classify_zero_coverage_functions([]) == []


GAMBIT_SAMPLE = json.dumps({
    "mutants": [
        {"file": "src/Vault.sol", "line": 10, "name": "ArithOp", "killed": True},
        {"file": "src/Vault.sol", "line": 20, "name": "CondNeg", "killed": False},
        {"file": "src/Pool.sol", "line": 5, "name": "StmtDel", "killed": False},
        {"file": "src/Pool.sol", "line": 15, "name": "ArithOp", "killed": True},
    ]
})


class TestParseGambit:
    def test_parse(self):
        mutants = _parse_gambit_json(GAMBIT_SAMPLE)
        assert len(mutants) == 4

    def test_fields(self):
        mutants = _parse_gambit_json(GAMBIT_SAMPLE)
        assert mutants[0]["file"] == "src/Vault.sol"
        assert mutants[0]["killed"] is True

    def test_empty(self):
        assert _parse_gambit_json("") == []

    def test_invalid(self):
        assert _parse_gambit_json("{bad") == []

    def test_list_format(self):
        raw = json.dumps([{"file": "a.sol", "line": 1, "name": "X", "killed": True}])
        mutants = _parse_gambit_json(raw)
        assert len(mutants) == 1

    def test_sourceroot_does_not_override_file(self):
        # Real Gambit records carry both a shared "sourceroot" dir and the
        # per-file path; per-file grouping must use "file", not "sourceroot".
        raw = json.dumps({"mutants": [
            {"file": "src/Vault.sol", "sourceroot": "src", "line": 1,
             "name": "X", "killed": True},
            {"file": "src/Pool.sol", "sourceroot": "src", "line": 2,
             "name": "Y", "killed": False},
        ]})
        mutants = _parse_gambit_json(raw)
        assert {m["file"] for m in mutants} == {"src/Vault.sol", "src/Pool.sol"}
        score = compute_mutation_score(mutants)
        assert len(score["files"]) == 2


class TestComputeMutationScore:
    def test_score(self):
        mutants = _parse_gambit_json(GAMBIT_SAMPLE)
        score = compute_mutation_score(mutants)
        assert score["overallScore"] == 50.0
        assert len(score["files"]) == 2

    def test_per_file_score(self):
        mutants = _parse_gambit_json(GAMBIT_SAMPLE)
        score = compute_mutation_score(mutants)
        vault = [f for f in score["files"] if f["file"] == "src/Vault.sol"][0]
        assert vault["score"] == 50.0
        assert vault["total"] == 2
        assert vault["killed"] == 1

    def test_empty(self):
        # #1019: no mutants → unmeasured, not a fabricated 0% kill-rate.
        score = compute_mutation_score([])
        assert score["overallScore"] is None
        assert score["measured"] is False
        assert score["files"] == []

    def test_all_killed(self):
        mutants = [{"file": "a.sol", "line": 1, "type": "X", "killed": True}]
        score = compute_mutation_score(mutants)
        assert score["overallScore"] == 100.0


class TestRunGambit:
    def test_run(self, tmp_path: Path):
        with patch(f"{COV}.run", return_value=_completed(stdout=GAMBIT_SAMPLE)):
            result = run_gambit(tmp_path, ["src/Vault.sol"], output_dir=tmp_path)
        assert result["overallScore"] == 50.0
        assert len(result["files"]) == 2

    def test_empty_files(self, tmp_path: Path):
        # #1019: no target files → nothing executed → unmeasured, not 0%.
        result = run_gambit(tmp_path, [], output_dir=tmp_path)
        assert result["overallScore"] is None
        assert result["measured"] is False


SNAPSHOT_JSON = json.dumps({
    "test_deposit()": 50000,
    "test_withdraw()": 150000,
    "test_swap()": 300000,
    "test_transfer()": 25000,
})

SNAPSHOT_TEXT = """\
test_deposit() (gas: 50000)
test_withdraw() (gas: 150000)
test_swap() (gas: 300000)
test_transfer() (gas: 25000)
"""


class TestParseForgeSnapshot:
    def test_parse_json(self):
        records = _parse_forge_snapshot(SNAPSHOT_JSON)
        assert len(records) == 4

    def test_parse_text(self):
        records = _parse_forge_snapshot(SNAPSHOT_TEXT)
        assert len(records) == 4

    def test_gas_values_json(self):
        records = _parse_forge_snapshot(SNAPSHOT_JSON)
        by_name = {r["test"]: r["gas"] for r in records}
        assert by_name["test_swap()"] == 300000

    def test_gas_values_text(self):
        records = _parse_forge_snapshot(SNAPSHOT_TEXT)
        by_name = {r["test"]: r["gas"] for r in records}
        assert by_name["test_swap()"] == 300000

    def test_empty(self):
        assert _parse_forge_snapshot("") == []


class TestIdentifyGasOutliers:
    def test_outliers(self):
        snapshots = [
            {"test": "a", "gas": 100},
            {"test": "b", "gas": 200},
            {"test": "c", "gas": 300},
            {"test": "d", "gas": 400},
            {"test": "e", "gas": 500},
            {"test": "f", "gas": 600},
            {"test": "g", "gas": 700},
            {"test": "h", "gas": 800},
            {"test": "i", "gas": 900},
            {"test": "j", "gas": 10000},
        ]
        outliers = identify_gas_outliers(snapshots, percentile=90)
        assert len(outliers) >= 1
        assert any(o["test"] == "j" for o in outliers)

    def test_empty(self):
        assert identify_gas_outliers([]) == []

    def test_single(self):
        outliers = identify_gas_outliers([{"test": "a", "gas": 100}])
        assert len(outliers) == 1


class TestRunForgeSnapshot:
    def test_run(self, tmp_path: Path):
        with patch(f"{COV}.run", return_value=_completed(stdout=SNAPSHOT_JSON)):
            result = run_forge_snapshot(tmp_path, output_dir=tmp_path)
        assert result["totalTests"] == 4
        assert len(result["outliers"]) >= 1

    def test_empty_output(self, tmp_path: Path):
        with patch(f"{COV}.run", return_value=_completed(stdout="")):
            result = run_forge_snapshot(tmp_path, output_dir=tmp_path)
        assert result["totalTests"] == 0
        assert result["outliers"] == []
