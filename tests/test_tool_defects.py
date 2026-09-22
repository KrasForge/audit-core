"""The mid-run framework-defect record, and the staleness trap under it.

An audit that fixes audit-core while it runs produces artefacts from two
framework versions. These tests pin the two things that keeps honest: the
record itself, and the fact that the MCP server holding the pre-fix modules
cannot be the thing that verifies the fix.
"""

from __future__ import annotations

import json

import pytest

from audit_core.tool_defects import (
    RERUN_STATES,
    VERDICTS,
    ToolDefect,
    coverage_note,
    load_defects,
    record_defect,
    rerun_command,
    validation_issues,
)


def _fixed(**over) -> ToolDefect:
    base = {
        "tool": "value_flow_scan",
        "phase": "p1",
        "symptom": "valueCustody.ledgers: [] on a share-accounting contract",
        "diagnosis": "the scalar decl regex requires a visibility keyword",
        "verdict": "framework-defect",
        "filesChanged": ["src/audit_core/phases/p1_fingerprinting/x.py"],
        "regressionTest": "tests/test_x.py::test_bare_scalar",
        "rerun": "clean",
        "rerunVia": "cli",
        "revBefore": "aaaaaaa",
        "revAfter": "bbbbbbb",
    }
    base.update(over)
    return ToolDefect(**base)


class TestTheRecord:
    def test_a_defect_round_trips(self, tmp_path):
        record_defect(tmp_path, _fixed())
        rows = load_defects(tmp_path)["defects"]
        assert len(rows) == 1
        assert rows[0]["tool"] == "value_flow_scan"
        assert rows[0]["revBefore"] != rows[0]["revAfter"]

    def test_defects_accumulate(self, tmp_path):
        record_defect(tmp_path, _fixed())
        record_defect(tmp_path, _fixed(tool="erc_compliance"))
        assert [r["tool"] for r in load_defects(tmp_path)["defects"]] == [
            "value_flow_scan", "erc_compliance"]

    def test_a_missing_record_is_empty_not_an_error(self, tmp_path):
        assert load_defects(tmp_path) == {"defects": []}
        assert load_defects(None) == {"defects": []}

    def test_a_corrupt_record_degrades(self, tmp_path):
        (tmp_path / "tool-defects.json").write_text("{not json")
        assert load_defects(tmp_path) == {"defects": []}

    def test_a_clean_fix_raises_nothing(self, tmp_path):
        record_defect(tmp_path, _fixed())
        assert validation_issues(tmp_path) == []


class TestTheGuardAgainstEditingACorrectTool:
    """The failure mode a self-repairing pipeline invites: loosen a
    zero-false-positive detector until the finding an agent expected appears."""

    def test_a_non_defect_verdict_that_changed_source_is_an_error(self, tmp_path):
        record_defect(tmp_path, _fixed(
            verdict="target-property", rerun="not-rerun", rerunVia=""))
        errors = [m for sev, m in validation_issues(tmp_path) if sev == "error"]
        assert any("must not be edited" in m for m in errors)

    def test_a_target_property_verdict_with_no_edit_is_fine(self, tmp_path):
        record_defect(tmp_path, _fixed(
            verdict="target-property", filesChanged=[], regressionTest="",
            rerun="not-rerun", rerunVia=""))
        assert validation_issues(tmp_path) == []

    def test_a_framework_defect_with_no_edit_is_a_contradiction(self, tmp_path):
        record_defect(tmp_path, _fixed(filesChanged=[]))
        errors = [m for sev, m in validation_issues(tmp_path) if sev == "error"]
        assert any("changed no source file" in m for m in errors)

    @pytest.mark.parametrize("bad", ["fixed", "", "FRAMEWORK-DEFECT"])
    def test_an_unknown_verdict_is_rejected(self, tmp_path, bad):
        record_defect(tmp_path, _fixed(verdict=bad))
        errors = [m for sev, m in validation_issues(tmp_path) if sev == "error"]
        assert any("unknown verdict" in m for m in errors)

    def test_the_vocabularies_are_closed(self):
        assert "framework-defect" in VERDICTS
        assert "clean" in RERUN_STATES


class TestAFixMustActuallyReachTheRun:
    def test_a_fix_that_was_never_rerun_is_an_error(self, tmp_path):
        record_defect(tmp_path, _fixed(rerun="not-rerun", rerunVia=""))
        errors = [m for sev, m in validation_issues(tmp_path) if sev == "error"]
        assert any("never re-run" in m for m in errors)

    def test_a_rerun_that_is_still_wrong_is_an_error(self, tmp_path):
        record_defect(tmp_path, _fixed(rerun="still-wrong"))
        errors = [m for sev, m in validation_issues(tmp_path) if sev == "error"]
        assert any("STILL wrong" in m for m in errors)

    def test_a_fix_with_no_regression_test_warns(self, tmp_path):
        record_defect(tmp_path, _fixed(regressionTest=""))
        warns = [m for sev, m in validation_issues(tmp_path) if sev == "warning"]
        assert any("regression test" in m for m in warns)

    def test_an_invalidated_artifact_that_is_missing_warns(self, tmp_path):
        record_defect(tmp_path, _fixed(
            artifactsInvalidated=["p3_automated_triage/triage.json"]))
        warns = [m for sev, m in validation_issues(tmp_path) if sev == "warning"]
        assert any("triage.json" in m for m in warns)

    def test_a_regenerated_artifact_does_not_warn(self, tmp_path):
        (tmp_path / "p3_automated_triage").mkdir()
        (tmp_path / "p3_automated_triage" / "triage.json").write_text("{}")
        record_defect(tmp_path, _fixed(
            at="2020-01-01T00:00:00Z",
            artifactsInvalidated=["p3_automated_triage/triage.json"]))
        assert validation_issues(tmp_path) == []


class TestTheStaleServerTrap:
    """The MCP server imported audit-core at startup, so a source edit does not
    change what it executes. "Call the tool again" re-runs the DEFECT and hands
    back an artefact that looks corrected only because the source is."""

    def test_a_clean_rerun_through_a_stale_server_is_an_error(self, tmp_path):
        record_defect(tmp_path, _fixed(
            rerun="clean", rerunVia="mcp", serverRestartRequired=True))
        errors = [m for sev, m in validation_issues(tmp_path) if sev == "error"]
        assert any("exercised the DEFECT" in m for m in errors)

    def test_a_cli_rerun_through_a_stale_server_is_accepted(self, tmp_path):
        """A fresh interpreter loads from disk, so the CLI re-run is real —
        the server being stale is a separate (warned) problem."""
        record_defect(tmp_path, _fixed(
            rerun="clean", rerunVia="cli", serverRestartRequired=True))
        assert not [m for sev, m in validation_issues(tmp_path) if sev == "error"]

    def test_a_stale_server_warns_regardless_of_the_rerun(self, tmp_path):
        record_defect(tmp_path, _fixed(
            rerun="clean", rerunVia="cli", serverRestartRequired=True))
        warns = [m for sev, m in validation_issues(tmp_path) if sev == "warning"]
        assert any("Restart it" in m for m in warns)

    def test_the_rerun_command_targets_the_cli_in_dash_case(self):
        argv = rerun_command("value_flow_scan", "/repo", "/out")
        assert argv[:3] == ["python", "-m", "audit_core.cli"]
        assert argv[3] == "value-flow-scan"
        assert argv[-2:] == ["--output-dir", "/out"]

    def test_the_rerun_command_omits_an_absent_output_dir(self):
        assert "--output-dir" not in rerun_command("validate", "/repo")

    @pytest.mark.parametrize("tool,subcommand", [
        ("prepare_invariant_expressions", "invariant-expressions-prepare"),
        ("apply_invariant_expressions", "invariant-expressions-apply"),
        ("apply_severity_decisions", "severity-decisions-apply"),
        ("vm_semantic_diff", "vm-diff"),
        ("tools_report", "doctor"),
        ("known_exploit_matching", "known-exploits"),
    ])
    def test_the_rerun_command_uses_the_real_subcommand(self, tool, subcommand):
        """Dash-case is not parity for 21 phase tools. (#3856)

        `rerun_command` dash-swapped the MCP name, so for every prepare/apply
        authoring pair — where the MCP verb leads and the CLI noun does — the
        one string this module exists to hand back named a subcommand argparse
        rejects. An agent following it would conclude the fix could not be
        re-run at all.
        """
        assert rerun_command(tool, "/repo")[3] == subcommand

    def test_every_rerun_command_is_a_subcommand_argparse_accepts(self):
        """The guarantee, over the whole surface rather than six samples."""
        from audit_core.cli import _subparser_action, build_parser
        from audit_core.phase_surface import TOOLS

        known = set(_subparser_action(build_parser()).choices)
        bad = sorted(
            t for t, cli, _p in TOOLS
            if cli and rerun_command(t, "/repo")[3] not in known
        )
        assert not bad, f"rerunCommand names non-existent subcommands: {bad}"


class TestTheReportCarriesIt:
    def test_a_fixed_run_states_it_ran_on_two_framework_versions(self, tmp_path):
        record_defect(tmp_path, _fixed())
        note = coverage_note(tmp_path)
        assert "framework defect" in note
        assert "value_flow_scan" in note
        assert "more than one version of audit-core" in note

    def test_an_unrerun_fix_is_named_in_the_note(self, tmp_path):
        record_defect(tmp_path, _fixed(rerun="not-rerun", rerunVia=""))
        assert "was not re-run clean" in coverage_note(tmp_path)

    def test_a_run_with_no_defects_says_nothing(self, tmp_path):
        assert coverage_note(tmp_path) == ""

    def test_a_rejected_report_is_not_a_framework_change(self, tmp_path):
        """A `target-property` verdict changed no code, so the run still used
        one framework version and the report owes no caveat."""
        record_defect(tmp_path, _fixed(
            verdict="target-property", filesChanged=[], regressionTest="",
            rerun="not-rerun", rerunVia=""))
        assert coverage_note(tmp_path) == ""


class TestValidateSurfacesIt:
    def test_validate_reports_a_fix_that_was_never_rerun(self, tmp_path):
        from audit_core.validate import _check_tool_defects

        record_defect(tmp_path, _fixed(rerun="not-rerun", rerunVia=""))
        issues = _check_tool_defects(tmp_path)
        assert any(i.severity == "error" for i in issues)
        assert all(i.artefact == "tool-defects.json" for i in issues)

    def test_validate_is_quiet_with_no_record(self, tmp_path):
        from audit_core.validate import _check_tool_defects

        assert _check_tool_defects(tmp_path) == []


class TestTheCliAndMcpSurfacesAgree:
    def test_the_cli_subcommand_exists_and_writes_the_record(self, tmp_path):
        from audit_core.cli import build_parser

        parser = build_parser(include_packs=False)
        args = parser.parse_args([
            "record-tool-defect", str(tmp_path),
            "--tool", "erc_compliance",
            "--symptom", "graded a staking contract as a broken ERC-20",
            "--diagnosis", "_INTERFACE_ANCHORS has no ERC-20 key",
            "--verdict", "framework-defect",
            "--file-changed", "src/audit_core/x.py",
            "--regression-test", "tests/test_x.py::t",
            "--rerun", "clean", "--rerun-via", "cli",
            "--output-dir", str(tmp_path),
        ])
        args.func(args)
        rows = json.loads((tmp_path / "tool-defects.json").read_text())["defects"]
        assert rows[0]["tool"] == "erc_compliance"
        assert rows[0]["rerunVia"] == "cli"

    def test_the_mcp_tool_is_registered_in_the_core_group(self):
        from audit_core import mcp_phases

        assert mcp_phases.group_for("record_tool_defect", "Record a defect") == "core"


# ── #3696: a completed re-run could not be recorded ──────────────────────────


class TestClosingOutARerun:
    """The record was append-only, so `validate`'s "fixed and never re-run"
    error could be tripped and never cleared: the row is written BEFORE the
    re-run (recording it is what hands back `rerunCommand`), and nothing could
    move `rerun` off `not-rerun` afterwards. The two available responses were a
    duplicate row -- 23 records becoming 24, one fix counted twice -- and a
    hand-edit of the JSON, which is what this module exists to make
    unnecessary. (#3696)
    """

    def _pending(self, tmp_path):
        record_defect(tmp_path, _fixed(rerun="not-rerun", rerunVia=""))
        return tmp_path

    def test_an_unrerun_fix_can_be_closed_out_in_place(self, tmp_path):
        from audit_core.tool_defects import update_rerun

        self._pending(tmp_path)
        assert any(sev == "error" and "never re-run" in msg
                   for sev, msg in validation_issues(tmp_path))
        row = update_rerun(
            tmp_path, 0, rerun="clean", rerun_via="cli",
            evidence="python -m audit_core.cli value-flow-scan repo -> 4 ledgers",
        )
        assert row["rerun"] == "clean"
        assert row["rerunVia"] == "cli"
        assert row["rerunAt"]
        assert "4 ledgers" in row["rerunEvidence"]
        assert validation_issues(tmp_path) == []

    def test_an_update_does_not_duplicate_the_row(self, tmp_path):
        from audit_core.tool_defects import update_rerun

        self._pending(tmp_path)
        update_rerun(tmp_path, 0, rerun="clean", rerun_via="cli")
        rows = load_defects(tmp_path)["defects"]
        assert len(rows) == 1, f"an update must not append: {len(rows)} rows"

    def test_appending_still_works_alongside_the_update_path(self, tmp_path):
        from audit_core.tool_defects import update_rerun

        record_defect(tmp_path, _fixed(tool="a", rerun="not-rerun", rerunVia=""))
        record_defect(tmp_path, _fixed(tool="b", rerun="not-rerun", rerunVia=""))
        update_rerun(tmp_path, 0, rerun="clean", rerun_via="cli")
        record_defect(tmp_path, _fixed(tool="c"))
        rows = load_defects(tmp_path)["defects"]
        assert [r["tool"] for r in rows] == ["a", "b", "c"]
        assert [r["rerun"] for r in rows] == ["clean", "not-rerun", "clean"]

    def test_an_update_cannot_rewrite_the_evidence(self, tmp_path):
        """The narrowness IS the safety property: if an update could reach
        `verdict` or `filesChanged`, a run could edit its own history and turn a
        `target-property` into a `framework-defect` after the fact."""
        from audit_core.tool_defects import _UPDATABLE, update_rerun

        self._pending(tmp_path)
        before = dict(load_defects(tmp_path)["defects"][0])
        after = update_rerun(tmp_path, 0, rerun="still-wrong", rerun_via="cli")
        for key, value in before.items():
            if key in _UPDATABLE:
                continue
            assert after[key] == value, f"update rewrote immutable field {key!r}"
        assert "verdict" not in _UPDATABLE and "filesChanged" not in _UPDATABLE

    def test_a_missing_row_is_refused_not_appended(self, tmp_path):
        from audit_core.tool_defects import update_rerun

        self._pending(tmp_path)
        with pytest.raises(IndexError):
            update_rerun(tmp_path, 7, rerun="clean", rerun_via="cli")
        assert len(load_defects(tmp_path)["defects"]) == 1

    def test_an_unknown_rerun_state_is_refused(self, tmp_path):
        from audit_core.tool_defects import update_rerun

        self._pending(tmp_path)
        with pytest.raises(ValueError):
            update_rerun(tmp_path, 0, rerun="probably-fine")
        assert load_defects(tmp_path)["defects"][0]["rerun"] == "not-rerun"

    def test_the_cli_closes_out_a_rerun_without_a_new_symptom(self, tmp_path):
        """The CLI is the surface the agent actually uses, and `--tool` /
        `--symptom` / `--diagnosis` were `required=True`, so the update could not
        even be expressed."""
        from audit_core.cli import build_parser

        self._pending(tmp_path)
        parser = build_parser(include_packs=False)
        args = parser.parse_args([
            "record-tool-defect", str(tmp_path),
            "--update-index", "0",
            "--rerun", "clean", "--rerun-via", "cli",
            "--rerun-evidence", "re-ran through the CLI; ledgers 0 -> 4",
            "--output-dir", str(tmp_path),
        ])
        args.func(args)
        rows = json.loads((tmp_path / "tool-defects.json").read_text())["defects"]
        assert len(rows) == 1
        assert rows[0]["rerun"] == "clean"
        assert rows[0]["rerunEvidence"].endswith("ledgers 0 -> 4")

    def test_the_cli_still_demands_evidence_for_a_new_record(self, tmp_path):
        from audit_core.cli import build_parser

        parser = build_parser(include_packs=False)
        args = parser.parse_args([
            "record-tool-defect", str(tmp_path),
            "--tool", "erc_compliance",
            "--output-dir", str(tmp_path),
        ])
        with pytest.raises(SystemExit):
            args.func(args)
        assert not (tmp_path / "tool-defects.json").exists()


class TestReportFirstRowCanBeCompleted3881:
    """A `framework-defect` filed BEFORE the patch could never be completed.

    The row is filed from the phase that HIT the bug, so `filesChanged` is
    honestly empty -- no patch exists yet. When the fix landed there was no way
    to say so: `update_rerun` accepted the fields and dropped them, and the row
    sat on `validate`'s "recorded as a framework defect but changed no source
    file" error permanently. Recording the defect AGAIN does not clear it
    either, because the error is on the ORIGINAL row, so the only escape was
    hand-editing the very file the immutability rule protects.

    The fix is a FILL, never an overwrite, so the integrity property the rule
    exists for is unchanged: a row that already names its files still cannot be
    rewritten.
    """

    def _reported(self, tmp_path):
        """A report-first row: real verdict, no fix yet."""
        record_defect(tmp_path, _fixed(
            filesChanged=[], regressionTest="", rerun="not-rerun", rerunVia=""))
        return tmp_path

    def test_a_report_first_row_preserves_unresolved_coverage(self, tmp_path):
        self._reported(tmp_path)
        assert any(sev == "warning" and "repair is reported" in msg
                   for sev, msg in validation_issues(tmp_path))

    def test_the_fix_can_be_filled_in_afterwards(self, tmp_path):
        from audit_core.tool_defects import update_rerun

        self._reported(tmp_path)
        row = update_rerun(
            tmp_path, 0, rerun="clean", rerun_via="cli",
            evidence="python -m audit_core.cli value-flow-scan repo -> 4 ledgers",
            files_changed=["src/audit_core/phases/p1_fingerprinting/x.py"],
            regression_test="tests/test_x.py::test_bare_scalar",
        )
        assert row["filesChanged"] == [
            "src/audit_core/phases/p1_fingerprinting/x.py"]
        assert row["regressionTest"] == "tests/test_x.py::test_bare_scalar"
        assert validation_issues(tmp_path) == [], (
            "completing the row is the only sanctioned way to clear the error"
        )

    def test_completing_a_row_does_not_append_a_second_one(self, tmp_path):
        from audit_core.tool_defects import update_rerun

        self._reported(tmp_path)
        update_rerun(tmp_path, 0, rerun="clean", rerun_via="cli",
                     files_changed=["src/a.py"], regression_test="tests/t.py::x")
        assert len(load_defects(tmp_path)["defects"]) == 1

    def test_a_set_field_is_refused_not_overwritten(self, tmp_path):
        """The integrity property. Rewriting evidence after the fact is the
        thing the immutability rule exists to stop, and it still stops it."""
        from audit_core.tool_defects import update_rerun

        record_defect(tmp_path, _fixed(rerun="not-rerun", rerunVia=""))
        with pytest.raises(ValueError, match="never rewrite"):
            update_rerun(tmp_path, 0, rerun="clean", rerun_via="cli",
                         files_changed=["src/audit_core/SOMETHING_ELSE.py"])
        row = load_defects(tmp_path)["defects"][0]
        assert row["filesChanged"] == [
            "src/audit_core/phases/p1_fingerprinting/x.py"]
        assert row["rerun"] == "not-rerun", (
            "a refused update must not half-apply the re-run fields either"
        )

    def test_refilling_the_same_value_is_idempotent(self, tmp_path):
        from audit_core.tool_defects import update_rerun

        self._reported(tmp_path)
        for _ in range(2):
            update_rerun(tmp_path, 0, rerun="clean", rerun_via="cli",
                         files_changed=["src/a.py"],
                         regression_test="tests/t.py::x")
        assert load_defects(tmp_path)["defects"][0]["filesChanged"] == ["src/a.py"]

    def test_the_diagnosis_and_verdict_are_still_immutable(self, tmp_path):
        from audit_core.tool_defects import _FILLABLE, _UPDATABLE, update_rerun

        self._reported(tmp_path)
        before = dict(load_defects(tmp_path)["defects"][0])
        after = update_rerun(
            tmp_path, 0, rerun="clean", rerun_via="cli",
            files_changed=["src/a.py"], regression_test="tests/t.py::x")
        for key, value in before.items():
            if key in _UPDATABLE or key in _FILLABLE:
                continue
            assert after[key] == value, f"update rewrote immutable field {key!r}"
        for key in ("tool", "symptom", "diagnosis", "verdict", "revBefore"):
            assert key not in _UPDATABLE and key not in _FILLABLE

    def test_closing_out_a_re_run_alone_still_touches_nothing_else(self, tmp_path):
        """The #3696 path is unchanged: no files given, nothing filled."""
        from audit_core.tool_defects import update_rerun

        self._reported(tmp_path)
        row = update_rerun(tmp_path, 0, rerun="clean", rerun_via="cli")
        assert row["filesChanged"] == [] and row["regressionTest"] == ""
