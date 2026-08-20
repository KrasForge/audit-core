"""The phase-order gate: no phase-N tool while an earlier phase is open. (#3301)

``phase_inputs`` gates eleven declared consumers on named artifacts. That left
the other 203 phase-tagged tools sequenced by nothing at all — which is how a
real run reached phase 4 with ``triage-output`` never invoked and the manual
review proceeding against a triage queue that did not exist.

These tests pin the rule and, just as importantly, the escape hatches: an
operator must always be able to record "this does not apply here" and move on,
because a gate with no honest way past it gets switched off and stays off.
"""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

import pytest

from audit_core import phase_closure as pc


@pytest.fixture(autouse=True)
def _gate_on(monkeypatch: pytest.MonkeyPatch) -> None:
    """Undo the suite-wide opt-out from conftest for this module."""
    monkeypatch.setenv("AUDIT_CORE_PHASE_GATE", "on")


@pytest.fixture()
def repo(tmp_path: Path) -> Path:
    r = tmp_path / "repo"
    (r / "src").mkdir(parents=True)
    (r / "src" / "C.sol").write_text(
        "pragma solidity ^0.8.20;\ncontract C { uint256 public x; }\n")
    return r


@pytest.fixture()
def out(tmp_path: Path) -> Path:
    d = tmp_path / "out"
    d.mkdir()
    return d


def _cli(monkeypatch: pytest.MonkeyPatch, *argv: str) -> None:
    from audit_core.cli import main

    monkeypatch.setattr(sys, "argv", ["audit-core", *argv])
    main()


def _close(out: Path, *phases: str) -> None:
    for p in phases:
        pc.record_waiver(out, p, (pc.ALL,), "not applicable to the fixture target")


# ── the rule ────────────────────────────────────────────────────────────────


def test_a_later_phase_is_blocked_while_an_earlier_one_is_open(out: Path) -> None:
    report = pc.check_phase_order("balance_scan", out)
    assert report is not None
    assert report.phase == "p3"
    assert [r.phase for r in report.blocked_by] == ["p0", "p1", "p2"]


def test_the_first_phase_is_never_blocked(out: Path) -> None:
    assert pc.check_phase_order("scope_recon", out) is None


def test_core_utilities_are_never_gated(out: Path) -> None:
    for tool in ("validate", "phase_status", "phase_waive", "set_phase"):
        assert pc.check_phase_order(tool, out) is None


def test_closing_the_earlier_phases_unblocks(out: Path) -> None:
    _close(out, "p0", "p1", "p2")
    assert pc.check_phase_order("balance_scan", out) is None


def test_closing_only_some_earlier_phases_still_blocks(out: Path) -> None:
    _close(out, "p0", "p2")
    report = pc.check_phase_order("balance_scan", out)
    assert report is not None and [r.phase for r in report.blocked_by] == ["p1"]


def test_both_tool_spellings_resolve_to_one_ledger_key(out: Path) -> None:
    """A phase closed from the CLI is closed for the MCP server."""
    pc.record_run(out, "balance-scan", via="cli")
    assert "balance_scan" in pc.load_ledger(out)["runs"]
    assert pc.phase_of_tool("balance-scan") == pc.phase_of_tool("balance_scan") == "p3"


# ── what counts as accounted for ────────────────────────────────────────────


@pytest.mark.parametrize("status", sorted(pc.ACCOUNTED))
def test_every_accounted_status_closes_a_tool(out: Path, status: str) -> None:
    for tool in pc.expected_tools("p0"):
        pc.record_run(out, tool, status=status)
    assert pc.closure(out)[0].closed()


def test_an_unrecognised_status_does_not_close_a_tool(out: Path) -> None:
    for tool in pc.expected_tools("p0"):
        pc.record_run(out, tool, status="failed")
    assert not pc.closure(out)[0].closed()


def test_scan_all_accounts_for_every_detector_it_runs(out: Path) -> None:
    """The one command CLAUDE.md tells you to use must be able to close its own surface."""
    pc.record_run(out, "scan_all")
    p3 = next(r for r in pc.closure(out) if r.phase == "p3")
    assert not any(t.endswith("_scan") and t in pc.SATISFIED_BY["scan_all"]
                   for t in p3.open_tools)
    # …but the p3 orchestration tools it does not run stay open. These are the
    # exact ones a real run skipped on its way into phase 4.
    assert {"correlate", "triage_output", "coverage_analysis"} <= set(p3.open_tools)


def test_a_degraded_run_counts_as_finished_but_is_reported_as_degraded(out: Path) -> None:
    for tool in pc.expected_tools("p0"):
        pc.record_run(out, tool, status="degraded")
    p0 = pc.closure(out)[0]
    assert p0.closed()
    assert len(p0.degraded) == p0.expected


# ── waivers ─────────────────────────────────────────────────────────────────


def test_a_waiver_needs_a_reason(out: Path) -> None:
    with pytest.raises(ValueError, match="reason"):
        pc.record_waiver(out, "p1", ("doc_recon",), "   ")


def test_a_waiver_must_name_a_tool_of_that_phase(out: Path) -> None:
    with pytest.raises(ValueError, match="not a tool of phase p1"):
        pc.record_waiver(out, "p1", ("balance_scan",), "wrong phase")


def test_an_unknown_phase_is_rejected(out: Path) -> None:
    with pytest.raises(ValueError, match="unknown phase"):
        pc.record_waiver(out, "p11", (pc.ALL,), "nope")


def test_the_wildcard_waives_only_what_is_still_open(out: Path) -> None:
    pc.record_run(out, "scope_recon")
    result = pc.record_waiver(out, "p0", (pc.ALL,), "single-file target")
    assert "scope_recon" not in result["waived"]
    assert pc.closure(out)[0].closed()
    assert pc.load_ledger(out)["waivers"]["intake"]["reason"] == "single-file target"


# ── the off switch ──────────────────────────────────────────────────────────


def test_the_gate_is_on_when_the_environment_says_nothing(
    out: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The shipped default is gated — covered, not assumed."""
    monkeypatch.delenv("AUDIT_CORE_PHASE_GATE", raising=False)
    assert pc.gate_enabled()
    assert pc.check_phase_order("balance_scan", out) is not None


@pytest.mark.parametrize("value", ["off", "0", "false", "no", ""])
def test_the_environment_can_switch_it_off(
    out: Path, monkeypatch: pytest.MonkeyPatch, value: str,
) -> None:
    monkeypatch.setenv("AUDIT_CORE_PHASE_GATE", value)
    assert pc.check_phase_order("balance_scan", out) is None


def test_switching_it_off_stops_the_bookkeeping_too(
    out: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The ledger serves the gate; with the gate off there is nothing to serve."""
    monkeypatch.setenv("AUDIT_CORE_PHASE_GATE", "off")
    pc.record_run(out, "scope_recon")
    assert not pc.ledger_path(out).is_file()


# ── the message ─────────────────────────────────────────────────────────────


def test_the_refusal_says_what_is_open_and_how_to_close_it(out: Path) -> None:
    msg = pc.check_phase_order("balance_scan", out).message(cli=True)
    assert "p0: not started" in msg
    assert "phase-waive" in msg and "--reason" in msg
    assert "--allow-open-phases" in msg


def test_the_mcp_message_names_the_mcp_lever(out: Path) -> None:
    msg = pc.check_phase_order("balance_scan", out).message()
    assert "phase_waive(" in msg
    assert "AUDIT_CORE_PHASE_GATE=off" in msg


# ── the CLI entrypoint ──────────────────────────────────────────────────────


def test_cli_refuses_a_later_phase(
    repo: Path, out: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    with pytest.raises(SystemExit) as exc:
        _cli(monkeypatch, "balance-scan", str(repo), "--output-dir", str(out))
    assert "phase p3 is gated" in str(exc.value)
    assert not (out / "p3_automated_triage").exists()


def test_cli_records_a_completed_run(
    repo: Path, out: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    _cli(monkeypatch, "scope-recon", str(repo), "--output-dir", str(out))
    entry = pc.load_ledger(out)["runs"]["scope_recon"]
    assert entry["status"] == "ran" and entry["via"] == "cli"


def test_cli_records_a_degraded_run_as_degraded(
    repo: Path, out: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    _close(out, "p0", "p1", "p2", "p3")
    _cli(monkeypatch, "review-workspace", str(repo),
         "--output-dir", str(out), "--skip-tools")
    assert pc.load_ledger(out)["runs"]["review_workspace"]["status"] == "degraded"


def test_a_failed_command_does_not_close_its_phase(
    repo: Path, out: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    with pytest.raises(SystemExit):
        _cli(monkeypatch, "scope-recon", str(repo / "nope"), "--output-dir", str(out))
    assert "scope_recon" not in pc.load_ledger(out)["runs"]


def test_cli_override_runs_without_closing_the_open_phases(
    repo: Path, out: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    _cli(monkeypatch, "--allow-open-phases", "balance-scan", str(repo),
         "--output-dir", str(out))
    assert (out / "p3_automated_triage" / "static-analysis.json").is_file()
    # The override is for one command; it is not a closure.
    assert pc.check_phase_order("effect_scan", out) is not None


def test_cli_phase_status_and_waive_round_trip(
    repo: Path, out: Path, monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _cli(monkeypatch, "phase-waive", str(repo), "--output-dir", str(out),
         "--phase", "p0", "--tool", "intake,sbom", "--reason", "no client intake")
    capsys.readouterr()
    _cli(monkeypatch, "phase-status", str(repo), "--output-dir", str(out),
         "--phase", "p0")
    report = json.loads(capsys.readouterr().out)["phases"][0]
    assert report["waived"] == ["intake", "sbom"]
    assert "scope_recon" in report["open"]


def test_the_pipeline_sweep_is_not_stopped_by_its_own_declared_omissions() -> None:
    """`audit-core run` skips four human-input p0 producers by design.

    Each step is a CLI subprocess, so without the override the sweep would gate
    itself out at its first p1 step. It still records every step it runs, so the
    omissions surface at the operator's next command instead.
    """
    import subprocess

    from audit_core import run_pipeline as rp

    seen: dict = {}

    def fake_run(argv, **kw):
        seen["argv"] = argv
        return subprocess.CompletedProcess(argv, 0, "", "")

    orig, subprocess.run = subprocess.run, fake_run
    try:
        rp._run_step(Path("/repo"), Path("/out"), "surface-scan", False)
    finally:
        subprocess.run = orig

    argv = seen["argv"]
    assert "--allow-open-phases" in argv
    assert argv.index("--allow-open-phases") < argv.index("surface-scan"), (
        "the override is a parent-parser flag; after the subcommand argparse "
        "never sees it"
    )


# ── the MCP entrypoint ──────────────────────────────────────────────────────


def _call(tool: str, args: dict) -> object:
    from audit_core.mcp_server import mcp

    return asyncio.run(mcp._tool_manager.call_tool(tool, args))


def test_mcp_refuses_a_later_phase(repo: Path, out: Path) -> None:
    from mcp.server.fastmcp.exceptions import ToolError

    with pytest.raises(ToolError, match="phase p3 is gated"):
        _call("balance_scan", {"repo": str(repo), "output_dir": str(out)})


def test_mcp_records_a_completed_run(repo: Path, out: Path) -> None:
    _call("scope_recon", {"repo": str(repo), "output_dir": str(out)})
    assert pc.load_ledger(out)["runs"]["scope_recon"]["via"] == "mcp"


def test_mcp_waiver_unblocks_the_next_phase(repo: Path, out: Path) -> None:
    for phase in ("p0", "p1", "p2"):
        _call("phase_waive", {
            "repo": str(repo), "output_dir": str(out), "phase": phase,
            "tool": "*", "reason": "fixture target",
        })
    _call("balance_scan", {"repo": str(repo), "output_dir": str(out)})
    assert (out / "p3_automated_triage" / "static-analysis.json").is_file()


def test_mcp_waiver_without_a_reason_is_refused(repo: Path, out: Path) -> None:
    result = _call("phase_waive", {
        "repo": str(repo), "output_dir": str(out), "phase": "p0",
        "tool": "intake", "reason": "",
    })
    assert "reason" in json.dumps(result)
    assert not pc.load_ledger(out)["waivers"]


# ── #3649 / #3650 / #3651: a completed tool that the ledger never heard about ──


class TestEveryCliAliasResolvesToItsLedgerKey:
    """Running a phase tool through its own DOCUMENTED alias completed the
    tool, wrote its artefact, and recorded nothing: `argparse` sets
    `dest="command"` to the alias as typed, and `CLI_TO_TOOL` holds one
    canonical spelling per tool, so `canonical_tool("ssa")` was `None` and
    `_record_phase_run` returned before `record_run`. 164 of the 174 registered
    aliases were affected. `phase_status` then held the phase open on a tool
    that ran, and the only exits were an expensive re-run or a waiver recording
    a false N/A. (#3649)"""

    @staticmethod
    def _alias_groups():
        from audit_core.cli import build_parser

        parser = build_parser(include_packs=False)
        sub = next(a for a in parser._actions if hasattr(a, "_name_parser_map"))
        groups: dict[int, tuple[str, list[str]]] = {}
        for name, sp in sub._name_parser_map.items():
            groups.setdefault(id(sp), (sp.prog.split()[-1], []))[1].append(name)
        return sub, groups

    def test_no_gated_alias_resolves_to_none(self):
        from audit_core.phase_closure import canonical_tool

        sub, groups = self._alias_groups()
        broken = []
        for canonical, names in groups.values():
            key = canonical_tool(canonical)
            if key is None:
                continue          # an ungated core utility
            for name in names:
                stamped = sub._name_parser_map[name].get_default("_canonical")
                if canonical_tool(stamped) != key:
                    broken.append((name, canonical))
        assert broken == [], (
            f"{len(broken)} alias(es) leave the phase ledger unwritten: "
            f"{broken[:8]}")

    def test_the_short_alias_from_the_issue_resolves(self):
        from audit_core.cli import _canonical_command, build_parser
        from audit_core.phase_closure import canonical_tool

        parser = build_parser(include_packs=False)
        args = parser.parse_args(["ssa", "."])
        assert _canonical_command(args) == "standard-static-analyzers"
        assert canonical_tool(_canonical_command(args)) == \
            "standard_static_analyzers"

    def test_the_canonical_spelling_is_unchanged(self):
        from audit_core.cli import _canonical_command, build_parser

        parser = build_parser(include_packs=False)
        args = parser.parse_args(["standard-static-analyzers", "."])
        assert _canonical_command(args) == "standard-static-analyzers"


class TestAPermanentlySkippedSubToolDoesNotErrorItsParent:
    """`codeql` sets both `status: "skipped"` and an `error` duplicating its
    `skippedReason`, and the reason is that no Solidity extractor for CodeQL
    exists — permanent by construction. `or run.get("error")` ignored the
    status, so `custom_pattern_matching` was graded `errored` on every run
    despite contributing 50 findings, and no re-run could ever clear it.
    (#3650)"""

    def _write(self, tmp_path, rows):
        import json

        d = tmp_path / "p3_automated_triage"
        d.mkdir(parents=True, exist_ok=True)
        (d / "static-analysis.json").write_text(json.dumps({"runs": rows}))

    def test_a_skipped_row_with_a_reason_is_not_an_error(self, tmp_path):
        from audit_core.phase_closure import status_after_run

        self._write(tmp_path, [
            {"tool": "codeql", "status": "skipped",
             "error": "CodeQL has no Solidity extractor", "findings": []},
            {"tool": "semgrep", "status": "ok", "error": "",
             "findings": [{"file": "T.sol", "line": 1}]},
        ])
        assert status_after_run("custom_pattern_matching", tmp_path) == "ran"

    def test_a_real_error_still_errors(self, tmp_path):
        from audit_core.phase_closure import status_after_run

        self._write(tmp_path, [
            {"tool": "semgrep", "status": "error", "error": "", "findings": []},
        ])
        assert status_after_run("custom_pattern_matching", tmp_path) == "errored"

    def test_error_text_with_no_status_still_errors(self, tmp_path):
        """The #2580 shape the disjunct was there for: a row that sets `error`
        and forgets `status`. Narrowing must not disarm it."""
        from audit_core.phase_closure import status_after_run

        self._write(tmp_path, [
            {"tool": "semgrep", "error": "boom", "findings": []},
        ])
        assert status_after_run("custom_pattern_matching", tmp_path) == "errored"

    def test_partial_coverage_is_degraded_not_errored(self, tmp_path):
        """#3692: 9 analyzers succeeded and 2 crashed, and the producer was
        graded the same as one where everything died."""
        from audit_core.phase_closure import status_after_run

        self._write(tmp_path, [
            {"tool": t, "status": "ok", "error": "", "findings": []}
            for t in ("slither", "aderyn", "wake", "solhint", "c4udit")
        ] + [
            {"tool": "4naly3er", "status": "error",
             "error": "TypeError: nodeType", "findings": []},
            {"tool": "pyrometer", "status": "error",
             "error": "panicked", "findings": []},
        ])
        assert status_after_run("standard_static_analyzers", tmp_path) == "degraded"

    def test_every_owned_row_failed_still_errors(self, tmp_path):
        """MUST NOT REGRESS. #3311's contract: a pass whose analyzers all died
        writes zero findings shaped exactly like a clean scan, so it holds the
        phase open until it is re-run or waived."""
        from audit_core.phase_closure import status_after_run

        self._write(tmp_path, [
            {"tool": "slither", "status": "error", "error": "boom",
             "findings": []},
            {"tool": "aderyn", "status": "error", "error": "boom",
             "findings": []},
        ])
        assert status_after_run("standard_static_analyzers", tmp_path) == "errored"

    def test_a_row_claiming_full_coverage_while_erroring_is_not_partial(
            self, tmp_path):
        """MUST NOT REGRESS, and the reason `_row_partial` needs both halves:
        `pyrometer` reports `analysedTargets: 20 of 20` on the run where it
        panicked. Crediting any positive `analysedTargets` as partial evidence
        would let one such row launder a producer where everything failed."""
        from audit_core.phase_closure import status_after_run

        self._write(tmp_path, [
            {"tool": "pyrometer", "status": "error", "error": "panicked",
             "findings": [], "analysedTargets": 20, "totalTargets": 20},
            {"tool": "slither", "status": "error", "error": "boom",
             "findings": []},
        ])
        assert status_after_run("standard_static_analyzers", tmp_path) == "errored"

    def test_a_single_row_reporting_partial_coverage_is_degraded(self, tmp_path):
        """`mythril_analysis` owns exactly one row, so it has no succeeding
        sibling to prove it did something. The row says so itself: 9 of 11
        targets analysed."""
        from audit_core.phase_closure import status_after_run

        self._write(tmp_path, [
            {"tool": "mythril", "status": "error",
             "error": "timed out after 600s", "findings": [],
             "analysedTargets": 9, "totalTargets": 11},
        ])
        assert status_after_run("mythril_analysis", tmp_path) == "degraded"

    def test_a_single_row_that_analysed_nothing_still_errors(self, tmp_path):
        """MUST NOT REGRESS: every target timed out, so the pass decided
        nothing."""
        from audit_core.phase_closure import status_after_run

        self._write(tmp_path, [
            {"tool": "mythril", "status": "error",
             "error": "timed out after 600s", "findings": [],
             "analysedTargets": 0, "totalTargets": 11},
        ])
        assert status_after_run("mythril_analysis", tmp_path) == "errored"

    def test_an_absent_capability_is_skipped(self, tmp_path):
        """A `solc` with no z3 is the graceful-degradation contract, so it
        accounts for the tool -- and as `skipped`, never silently as `ran`."""
        from audit_core.phase_closure import status_after_run

        self._write(tmp_path, [
            {"tool": "smtchecker", "status": "skipped", "error": "",
             "skippedReason": "solc built without an SMT solver (no z3)",
             "findings": []},
        ])
        assert status_after_run("smtcheck", tmp_path) == "skipped"

    def test_an_undecided_run_of_the_same_tool_still_errors(self, tmp_path):
        """MUST NOT REGRESS: the tool was there and reached no verdict."""
        from audit_core.phase_closure import status_after_run

        self._write(tmp_path, [
            {"tool": "smtchecker", "status": "error",
             "error": "solc reported a compile error", "findings": []},
        ])
        assert status_after_run("smtcheck", tmp_path) == "errored"

    def test_the_new_statuses_all_account_for_the_tool(self):
        """Whatever the classifier returns, the phase must be able to close on
        it -- except `errored`, which is the one that may not."""
        from audit_core.phase_closure import ACCOUNTED, DEGRADED, ERRORED, SKIPPED

        assert {DEGRADED, SKIPPED} <= ACCOUNTED
        assert ERRORED not in ACCOUNTED

    def test_codeql_no_longer_duplicates_its_reason_into_error(self):
        from unittest.mock import patch

        from audit_core.phases.p3_automated_triage import custom_pattern_matching

        with patch.object(custom_pattern_matching, "_codeql_languages",
                          return_value={"python"}):
            row = custom_pattern_matching.run_codeql(__import__("pathlib").Path("."))
        assert row.status == "skipped"
        assert "no Solidity extractor" in row.skippedReason
        assert row.error == ""


class TestARepoLessPhaseToolIsStillRecordable:
    """`detector_benchmark` scores every detector against the built-in labeled
    corpus, so it correctly takes no `repo` — and was therefore the one
    phase-gated MCP tool the ledger could never record, while the same tool
    recorded normally through the CLI. (#3651)"""

    def test_the_recorder_falls_back_to_output_dir(self, tmp_path):
        from audit_core.mcp_server import _gate_output_root

        args = {"output_dir": str(tmp_path)}
        assert _gate_output_root(args) is None
        assert _gate_output_root(args, allow_output_only=True) == tmp_path

    def test_the_order_gate_keeps_refusing_to_place_it(self, tmp_path):
        """A repo-less call must still never be BLOCKED by the order gate."""
        from audit_core.mcp_server import _phase_order_gate

        assert _phase_order_gate(
            "detector_benchmark", {"output_dir": str(tmp_path)}) is None

    def test_a_repo_less_tool_writes_a_ledger_entry(self, tmp_path):
        from audit_core.mcp_server import _record_phase_run
        from audit_core.phase_closure import load_ledger

        _record_phase_run("detector_benchmark", {"output_dir": str(tmp_path)})
        assert "detector_benchmark" in (load_ledger(tmp_path).get("runs") or {})

    def test_no_other_gated_tool_is_repo_less(self):
        """The blast radius is one tool. If a second repo-less phase tool is
        ever added, the fallback above already covers it — this pins that the
        set is known rather than growing unnoticed."""
        import inspect

        from audit_core import mcp_server
        from audit_core.phase_closure import canonical_tool

        repo_less = []
        for name, fn in vars(mcp_server).items():
            if not callable(fn) or canonical_tool(name) is None:
                continue
            try:
                params = inspect.signature(fn).parameters
            except (TypeError, ValueError):
                continue
            if "repo" not in params and "output_dir" in params:
                repo_less.append(name)
        assert set(repo_less) <= {"detector_benchmark"}, repo_less


class TestThePreflightCanNameTheRunItBelongsTo:
    """`check_external_server_env` ran, answered correctly, and was unrecordable.

    #3555 put the p0 pre-flight in the ledger denominator — a pre-flight
    invisible to closure is one a run can skip while still reporting the phase
    closed. It did not give it a numerator: the tool's MCP schema took only
    `name`, and `_record_phase_run` derives the ledger path from the call's OWN
    arguments, so on any run with a non-default output dir there was no argument
    that could place it. Observed on the account-abstraction run: the tool
    returned readiness for ~50 servers and `phase_status` still reported p0
    `expected 15, accounted 14, open ["check_external_server_env"]`. The only
    exit was a waiver, which records "does not apply" about a tool that ran.

    #3651 fixed the mirror-image case — `detector_benchmark` has `output_dir`
    and no `repo` — and its guard above tests for exactly that shape, so a tool
    with NEITHER slipped past it. The second test here pins the invariant that
    was actually wanted. (#3698)
    """

    def test_the_preflight_records_against_the_named_output_dir(self, tmp_path):
        from audit_core.mcp_server import (
            _record_phase_run,
            check_external_server_env,
        )

        args = {"output_dir": str(tmp_path)}
        result = check_external_server_env(**args)
        assert "error" not in result, "the probe itself must be unchanged"
        _record_phase_run("check_external_server_env", args, result)
        runs = pc.load_ledger(tmp_path).get("runs") or {}
        assert runs.get("check_external_server_env", {}).get("status") == "ran"

    def test_every_phase_tagged_tool_can_name_an_output_dir(self):
        """The invariant #3651 meant: a tool the ledger counts must be able to
        say WHICH run it ran in. Names a repo, an output dir, or both."""
        import inspect

        from audit_core import mcp_server
        from audit_core.phase_surface import TOOLS

        unplaceable = []
        for name, _cli, _phase in TOOLS:
            fn = getattr(mcp_server, name, None)
            if fn is None or not callable(fn):
                continue
            try:
                params = inspect.signature(fn).parameters
            except (TypeError, ValueError):
                continue
            if not ({"repo", "output_dir"} & set(params)):
                unplaceable.append(name)
        assert unplaceable == [], (
            "phase-tagged tools whose ledger row can never be written: "
            f"{unplaceable}"
        )


class TestAToolThatRanAndDecidedNothing:
    """Accounted for and decided something were the same claim. (#3697)

    Measured on one run: `differential_harness` reported "no divergence" when
    all three generated tests had failed on `ZeroAddress()` **before comparing
    anything**; `taint_scan` returns `flows: 0`, which is UNDECIDED rather than
    clean; `invariant_kill_rate` correctly returns `null` and nothing acted on
    it. Each was recorded `ran`, each closed its phase, and the closure report
    was silent about all three.
    """

    def test_an_artifact_that_says_it_decided_nothing_is_recorded_as_such(
            self, tmp_path):
        pc.reset_decisions()
        pc.note_artifact_decision("differential-results.json", {
            "ok": False, "divergences": [],
            "skippedReason": (
                "3 generated test(s) failed before comparing anything (first: "
                "ZeroAddress()). The campaign decided nothing, so this is "
                "UNDECIDED, not 'no divergence'"),
        })
        out = tmp_path / "audit-output"
        out.mkdir()
        pc.record_run(out, "differential_harness", via="cli", status="ran",
                      undecided=pc.undecided_reason())
        entry = pc.load_ledger(out)["runs"]["differential_harness"]
        assert entry["decided"] is False
        assert "decided nothing" in entry["undecidedReason"]

    def test_the_closure_report_counts_it(self, tmp_path):
        out = tmp_path / "audit-output"
        out.mkdir()
        pc.record_run(out, "taint_scan", via="cli", status="ran",
                      undecided="no sources or sinks were supplied, so the "
                                "join has nothing to join: UNDECIDED, not clean")
        p3 = next(c for c in pc.closure(out) if c.phase == "p3")
        assert p3.undecided == ("taint_scan",)
        assert p3.to_dict()["decidedNothing"] == 1

    def test_it_is_reported_but_never_gating(self, tmp_path):
        """MUST NOT REGRESS. A tool with nothing to decide on this target would
        otherwise become unclosable, and the escape would be a false N/A
        waiver."""
        out = tmp_path / "audit-output"
        out.mkdir()
        for tool in pc.expected_tools("p0"):
            pc.record_run(out, tool, via="cli", status="ran",
                          undecided="decided nothing")
        p0 = next(c for c in pc.closure(out) if c.phase == "p0")
        assert p0.closed() is True
        assert len(p0.undecided) == p0.expected
        assert not pc.open_before(out, "p1")

    def test_a_tool_that_decided_something_carries_no_undecided_flag(
            self, tmp_path):
        pc.reset_decisions()
        pc.note_artifact_decision("static-analysis.json",
                                  {"runs": [{"tool": "slither", "findings": [1]}]})
        assert pc.undecided_reason() == ""
        out = tmp_path / "audit-output"
        out.mkdir()
        pc.record_run(out, "scan_all", via="cli", status="ran",
                      undecided=pc.undecided_reason())
        entry = pc.load_ledger(out)["runs"]["scan_all"]
        assert "decided" not in entry
        assert next(c for c in pc.closure(out) if c.phase == "p3").undecided == ()

    def test_the_evidence_is_scoped_to_one_call(self, tmp_path):
        """The MCP server runs hundreds of calls in one process, so without the
        reset the previous tool's undecidedness lands on the next one."""
        pc.reset_decisions()
        pc.note_artifact_decision("taint.json", {"skippedReason": "no sinks"})
        assert pc.undecided_reason()
        pc.reset_decisions()
        assert pc.undecided_reason() == ""

    def test_both_entrypoints_grade_the_same_no_op_the_same_way(self, tmp_path):
        """The CLI recorder never sees a return value, so an artefact saying it
        decided nothing was recorded a plain `ran` from the CLI and `skipped`
        from MCP — the same tool, the same target, two verdicts."""
        pc.reset_decisions()
        pc.note_artifact_decision("x.json", {"skippedReason": "binary absent"})
        from_cli = pc.undecided_reason()
        pc.reset_decisions()
        from_mcp = pc.undecided_reason({"skippedReason": "binary absent"})
        assert from_cli and from_mcp
