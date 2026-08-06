"""Tests for the analyzer-degradation fixes (#3311).

Six of one run's static analyzers reported zero findings for reasons that had
nothing to do with the code under audit, and the artefact recorded ``error: ""``
for three of them — so the coverage loss was neither explained nor acted on.
Each class here pins one of the causes.
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from unittest.mock import patch

from audit_core.phase_closure import ERRORED, status_after_run
from audit_core.phases.p3_automated_triage.standard_static_analyzers import (
    _absolutise_remappings,
    _has_bare_imports,
    _run_meta,
)
from audit_core.runner import (
    DEAD_SOLC_HOST,
    describe_process_failure,
    ensure_solcx_version,
    local_solc_binary,
    run_slither_json,
    slither_detector_exclusions,
)


def _proc(rc: int, stdout: str = "", stderr: str = "") -> subprocess.CompletedProcess:
    return subprocess.CompletedProcess([], rc, stdout, stderr)


class TestFailedRunAlwaysExplained:
    """``error: ""`` on a failed run destroys the evidence at write time."""

    def test_silent_failure_still_yields_a_reason(self):
        text = describe_process_failure(_proc(1))
        assert text
        assert "no diagnostic" in text
        assert "exited 1" in text

    def test_points_at_the_raw_capture(self):
        text = describe_process_failure(_proc(1), raw_name="slither-full")
        assert "raw/slither-full.txt" in text

    def test_synthetic_timeout_code_is_explained(self):
        assert "timed out" in describe_process_failure(_proc(124))

    def test_missing_binary_code_is_explained(self):
        assert "not found on PATH" in describe_process_failure(_proc(127))

    def test_signal_death_is_explained(self):
        assert "signal 9" in describe_process_failure(_proc(-9))

    def test_stderr_wins_when_present(self):
        assert describe_process_failure(_proc(1, stderr="boom")) == "boom"

    def test_stdout_used_when_stderr_is_empty(self):
        assert describe_process_failure(_proc(1, stdout="details")) == "details"

    def test_run_meta_never_leaves_a_failed_run_blank(self):
        meta = _run_meta(_proc(1), raw_name="slither-full")
        assert meta["status"] == "error"
        assert meta["error"].strip()

    def test_run_meta_keeps_a_clean_run_blank(self):
        assert _run_meta(_proc(0))["error"] == ""


class TestSlitherReportGoesToAFile:
    """``--json -`` makes slither route diagnostics into the JSON payload, so a
    crash before that payload exists leaves both streams empty."""

    def test_json_flag_targets_a_file_not_stdout(self, tmp_path):
        seen: dict = {}

        def fake_run(cmd, cwd, timeout=600, **kw):
            seen["cmd"] = cmd
            Path(cmd[cmd.index("--json") + 1]).write_text('{"results": {}}')
            return _proc(0)

        with patch(
            "audit_core.runner.run", fake_run,
        ):
            _result, raw = run_slither_json(
                ["slither", "."], tmp_path, output_dir=None, raw_name="x",
            )
        target = seen["cmd"][seen["cmd"].index("--json") + 1]
        assert target != "-"
        assert raw == '{"results": {}}'

    def test_raw_capture_keeps_stderr_and_the_report(self, tmp_path):
        def fake_run(cmd, cwd, timeout=600, **kw):
            Path(cmd[cmd.index("--json") + 1]).write_text('{"ok": 1}')
            return _proc(1, stdout="out", stderr="traceback here")

        with patch(
            "audit_core.runner.run", fake_run,
        ):
            run_slither_json(
                ["slither", "."], tmp_path, output_dir=tmp_path, raw_name="slither-full",
            )
        captured = (tmp_path / "raw" / "slither-full.txt").read_text()
        assert "traceback here" in captured
        assert '{"ok": 1}' in captured

    def test_missing_report_file_is_not_an_exception(self, tmp_path):
        with patch(
            "audit_core.runner.run",
            lambda *a, **k: _proc(1, stderr="died before writing"),
        ):
            _result, raw = run_slither_json(
                ["slither", "."], tmp_path, output_dir=None, raw_name="x",
            )
        assert raw == ""


class TestPluginDetectorsAreIsolated:
    """One third-party detector raising aborts slither's whole detector loop,
    and the builtin coverage that already ran is reported as zero findings."""

    def test_plugin_detectors_are_excluded(self):
        with patch(
            "audit_core.runner.slither_plugin_detectors",
            lambda: ("pess-a", "pess-b"),
        ):
            assert slither_detector_exclusions() == ["--exclude", "pess-a,pess-b"]

    def test_no_exclusions_when_no_plugin_is_installed(self):
        with patch("audit_core.runner.slither_plugin_detectors", tuple):
            assert slither_detector_exclusions() == []


class TestSolcResolvedLocally:
    """mythril pins the compiler to the source pragma and then *downloads* it,
    from a mirror that no longer resolves."""

    def test_unknown_version_is_not_downloaded(self):
        path, why = ensure_solcx_version("9.9.9")
        assert path is None
        assert DEAD_SOLC_HOST in why

    def test_no_version_degrades_quietly(self):
        assert ensure_solcx_version("")[0] is None

    def test_missing_version_is_not_found(self):
        assert local_solc_binary("9.9.9") is None

    def test_empty_version_is_not_found(self):
        assert local_solc_binary("") is None

    def test_staged_binary_is_reused(self, tmp_path, monkeypatch):
        monkeypatch.setenv("SOLCX_BINARY_PATH", str(tmp_path))
        binary = tmp_path / "solc-v0.8.7"
        binary.write_text("#!/bin/sh\n")
        binary.chmod(0o755)
        path, why = ensure_solcx_version("0.8.7")
        assert path == tmp_path
        assert why == ""


class TestPyrometerRemappings:
    """pyrometer resolves a remapping target relative to the remappings file's
    own directory, and panics on an import it cannot resolve."""

    def test_targets_are_made_absolute(self, tmp_path):
        out = _absolutise_remappings(tmp_path, ["@oz/=node_modules/@oz/"])
        assert out == [f"@oz/={tmp_path}/node_modules/@oz/"]

    def test_trailing_slash_is_preserved(self, tmp_path):
        # "@oz/" is a directory prefix; losing the slash breaks every import.
        assert _absolutise_remappings(tmp_path, ["@oz/=lib/oz/"])[0].endswith("/")

    def test_no_trailing_slash_is_not_invented(self, tmp_path):
        assert not _absolutise_remappings(tmp_path, ["a=b"])[0].endswith("/")

    def test_absolute_targets_are_left_alone(self, tmp_path):
        out = _absolutise_remappings(tmp_path, ["@oz/=/abs/oz/"])
        assert out == ["@oz/=/abs/oz/"]

    def test_blank_and_comment_lines_are_dropped(self, tmp_path):
        assert _absolutise_remappings(tmp_path, ["", "# c", "no-equals"]) == []

    def test_bare_import_is_detected(self, tmp_path):
        (tmp_path / "A.sol").write_text('import "@openzeppelin/x.sol";')
        assert _has_bare_imports(tmp_path, ["A.sol"])

    def test_relative_import_is_not_a_bare_import(self, tmp_path):
        (tmp_path / "A.sol").write_text('import "./sibling.sol";')
        assert not _has_bare_imports(tmp_path, ["A.sol"])

    def test_named_bare_import_is_detected(self, tmp_path):
        (tmp_path / "A.sol").write_text('import {X} from "solmate/X.sol";')
        assert _has_bare_imports(tmp_path, ["A.sol"])

    def test_unreadable_file_degrades_quietly(self, tmp_path):
        assert not _has_bare_imports(tmp_path, ["missing.sol"])


class TestDegradedAnalyzersHoldThePhaseOpen:
    """A partial static-analysis run is degraded coverage, not clean coverage,
    so it must not close its phase on its own."""

    def _artifact(self, out: Path, degraded: bool) -> None:
        d = out / "p3_automated_triage"
        d.mkdir(parents=True, exist_ok=True)
        (d / "static-analysis.json").write_text(
            json.dumps({"degraded": degraded, "runs": []})
        )

    def test_degraded_artifact_does_not_account_for_the_tool(self, tmp_path):
        self._artifact(tmp_path, True)
        assert status_after_run("standard_static_analyzers", tmp_path) == ERRORED

    def test_clean_artifact_accounts_normally(self, tmp_path):
        self._artifact(tmp_path, False)
        assert status_after_run("standard_static_analyzers", tmp_path) == "ran"

    def test_scan_all_is_covered_too(self, tmp_path):
        self._artifact(tmp_path, True)
        assert status_after_run("scan_all", tmp_path) == ERRORED

    def test_unrelated_tool_is_unaffected(self, tmp_path):
        # `degraded` means different things per artefact; gating on it
        # everywhere would refuse to let any audit proceed.
        self._artifact(tmp_path, True)
        assert status_after_run("trust_boundaries", tmp_path) == "ran"

    def test_missing_artifact_degrades_quietly(self, tmp_path):
        assert status_after_run("scan_all", tmp_path / "absent") == "ran"

    def test_unparseable_artifact_degrades_quietly(self, tmp_path):
        d = tmp_path / "p3_automated_triage"
        d.mkdir(parents=True)
        (d / "static-analysis.json").write_text("{not json")
        assert status_after_run("scan_all", tmp_path) == "ran"


# ── #3414: a run that decided nothing says so where consumers look ─────────


class TestNonOkRunsAreNeverMute:
    def test_an_errored_run_gets_a_skipped_reason(self):
        # Four of ten wrapped analyzers finished with status "error", 0 findings
        # and skippedReason "" on a cleanly-building target. The diagnostic
        # existed — in `error`, which the phase reconciliation, the coverage
        # dashboard and the report's degradation section do not read.
        from audit_core.models import StaticAnalysisRun

        run = StaticAnalysisRun(
            tool="pyrometer", status="error", returnCode=101,
            error="thread 'main' panicked at analyzer_backend.rs:377")
        assert "panicked" in run.skippedReason

    def test_a_mute_failure_still_says_it_decided_nothing(self):
        from audit_core.models import StaticAnalysisRun

        run = StaticAnalysisRun(tool="wake", status="error", returnCode=2)
        assert "UNKNOWN, not clean" in run.skippedReason

    def test_an_ok_run_is_left_alone(self):
        from audit_core.models import StaticAnalysisRun

        assert StaticAnalysisRun(tool="slither", status="ok").skippedReason == ""

    def test_the_artefact_names_the_tools_that_broke(self):
        # `degraded: true` named nobody, so an operator had to walk 87 run
        # records to find out what broke.
        from audit_core.models import StaticAnalysisFinding, StaticAnalysisRun
        from audit_core.phases.p3_automated_triage.standard_static_analyzers import (
            _degraded_tools,
        )

        runs = [
            StaticAnalysisRun(tool="slither", status="ok",
                              findings=[StaticAnalysisFinding(detector="x")]),
            StaticAnalysisRun(tool="wake", status="error", returnCode=2,
                              error="No such option: --ignore-errors"),
            StaticAnalysisRun(tool="codeql", status="skipped",
                              error="CodeQL has no Solidity extractor"),
        ]
        degraded = _degraded_tools(runs)
        assert [d.tool for d in degraded] == ["wake", "codeql"]
        assert "No such option" in degraded[0].reason
        assert degraded[0].returnCode == 2
        assert degraded[0].findings == 0


class TestTheDiagnosticIsTheDiagnosticNotTheProgressLog:
    def test_the_tail_of_a_stream_wins_over_its_head(self):
        # wake's recorded `error` was "Found 6 *.sol files in 0.00 s / Failed to
        # load previous build artifacts / Compiled 18 files" — progress logging.
        # A tool logs progress first and fails last, and the parameter has
        # always been called `tail`.
        noisy = (
            "[21:55:55] Found 6 *.sol files in 0.00 s    detect.py:729\n"
            "           Compiled 18 files using 3 s\n"
            "Error: no such detector 'all'\n"
        )
        text = describe_process_failure(_proc(2, stderr=noisy))
        assert "no such detector" in text
        assert "Found 6 *.sol files" not in text

    def test_a_stream_with_no_diagnostic_line_keeps_its_tail(self):
        text = describe_process_failure(
            _proc(1, stderr="line one\nline two\nline three"))
        assert "line three" in text

    def test_a_single_line_diagnostic_is_unchanged(self):
        assert describe_process_failure(_proc(1, stderr="boom")) == "boom"
