"""Tests for Phase 3.1.5 — Mythril as its own pass (#3334).

Mythril used to run inside ``standard_static_analyzers``. It is symbolic
execution — minutes per contract against seconds for every other analyzer in
that pass, and self-capped at 10 targets because it cannot cover a codebase — so
it set the whole pass's wall-clock and pushed it past the MCP 120s foreground
limit, delaying the cheap high-signal analyzers triage actually keys off.

These tests pin the two halves of that split: the bundled pass must no longer
invoke mythril, and the standalone pass must invoke it over the *same* targets
it would have had before, so the split changed *when* it runs and never *what*
it looks at.
"""

from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

from audit_core.models import StaticAnalysisRun
from audit_core.phases.p3_automated_triage.mythril_analysis import (
    run_mythril_analysis,
)

_MOD = "audit_core.phases.p3_automated_triage.mythril_analysis"
_SSA = "audit_core.phases.p3_automated_triage.standard_static_analyzers"


def _project(tmp_path: Path) -> Path:
    (tmp_path / "contracts").mkdir(parents=True, exist_ok=True)
    (tmp_path / "contracts" / "Vault.sol").write_text(
        "pragma solidity 0.7.6;\ncontract Vault { function f() external {} }\n"
    )
    (tmp_path / "hardhat.config.js").write_text("module.exports = {}")
    return tmp_path


def _run(**kwargs) -> StaticAnalysisRun:
    return StaticAnalysisRun(tool="mythril", command="myth analyze", findings=[])


# ── the bundled pass no longer pays for it ─────────────────────────────────


def test_standard_analyzers_no_longer_invoke_mythril(tmp_path):
    # The point of the split: the fast pass must not wait on the slow tool.
    from audit_core.phases.p3_automated_triage.standard_static_analyzers import (
        run_standard_static_analyzers,
    )

    repo = _project(tmp_path)
    with patch(f"{_SSA}.which", return_value=True), \
            patch(f"{_SSA}.run_mythril") as mock_myth, \
            patch(f"{_SSA}.run_slither", side_effect=lambda *a, **k: _run()), \
            patch(f"{_SSA}.run_aderyn", side_effect=lambda *a, **k: _run()), \
            patch(f"{_SSA}.run_wake", side_effect=lambda *a, **k: _run()), \
            patch(f"{_SSA}.run_solhint", side_effect=lambda *a, **k: _run()):
        run_standard_static_analyzers(
            repo, {}, {}, {}, {}, output_dir=tmp_path / "out",
        )
    mock_myth.assert_not_called()


# ── the standalone pass still runs it, over the same targets ───────────────


def test_standalone_pass_invokes_mythril(tmp_path):
    repo = _project(tmp_path)
    with patch(f"{_MOD}.which", return_value=True), \
            patch(f"{_MOD}.run_mythril", side_effect=lambda *a, **k: _run()) as m:
        result = run_mythril_analysis(
            repo, {}, {}, {}, {}, output_dir=tmp_path / "out",
        )
    m.assert_called_once()
    assert [r.tool for r in result.runs] == ["mythril"]


def test_source_targets_match_the_pre_split_selection(tmp_path):
    # Same target set as the bundled pass used: in-scope .sol rebased onto the
    # detected Solidity project root. A split that quietly narrowed coverage
    # would be a silent loss, not a speedup.
    repo = _project(tmp_path)
    seen: dict = {}

    def spy(root, sol_files, **kwargs):
        seen["root"] = root
        seen["files"] = list(sol_files)
        seen["addresses"] = kwargs.get("addresses")
        return _run()

    with patch(f"{_MOD}.which", return_value=True), \
            patch(f"{_MOD}.run_mythril", side_effect=spy):
        run_mythril_analysis(repo, {}, {}, {}, {}, output_dir=tmp_path / "out")

    assert any("Vault.sol" in f for f in seen["files"]), seen["files"]
    assert seen["addresses"] == []


def test_falls_back_to_scope_addresses_when_no_sources(tmp_path):
    # Bytecode-only target: the pre-split call passed scope addresses whenever
    # there were no in-scope sources, and that has to survive the move.
    repo = tmp_path
    (repo / "contracts").mkdir(exist_ok=True)
    scope = {"chains": [{"name": "ethereum", "addresses": ["0x" + "ab" * 20]}]}
    seen: dict = {}

    def spy(root, sol_files, **kwargs):
        seen["addresses"] = kwargs.get("addresses")
        return _run()

    with patch(f"{_MOD}.which", return_value=True), \
            patch(f"{_MOD}.run_mythril", side_effect=spy):
        run_mythril_analysis(repo, scope, {}, {}, {}, output_dir=tmp_path / "out")

    assert seen["addresses"] == ["0x" + "ab" * 20]


# ── degradation contract ───────────────────────────────────────────────────


def test_absent_binary_degrades_without_a_run(tmp_path):
    repo = _project(tmp_path)
    with patch(f"{_MOD}.which", return_value=False), \
            patch(f"{_MOD}.run_mythril") as m:
        result = run_mythril_analysis(
            repo, {}, {}, {}, {}, output_dir=tmp_path / "out",
        )
    m.assert_not_called()
    assert result.runs == []


def test_skip_tools_suppresses_the_run(tmp_path):
    repo = _project(tmp_path)
    with patch(f"{_MOD}.which", return_value=True), \
            patch(f"{_MOD}.run_mythril") as m:
        result = run_mythril_analysis(
            repo, {}, {}, {}, {}, output_dir=tmp_path / "out", skip_tools=True,
        )
    m.assert_not_called()
    assert result.runs == []


def test_caps_are_forwarded(tmp_path):
    # The cap is what makes mythril tractable, and it is what makes an empty
    # result UNKNOWN rather than clean — so it has to be reachable from both
    # entrypoints, not hardcoded.
    repo = _project(tmp_path)
    seen: dict = {}

    def spy(root, sol_files, **kwargs):
        seen.update(kwargs)
        return _run()

    with patch(f"{_MOD}.which", return_value=True), \
            patch(f"{_MOD}.run_mythril", side_effect=spy):
        run_mythril_analysis(
            repo, {}, {}, {}, {}, output_dir=tmp_path / "out",
            max_targets=3, timeout_per_target=42,
        )
    assert seen["max_targets"] == 3
    assert seen["timeout_per_target"] == 42


# ── CLI ⇄ MCP parity ───────────────────────────────────────────────────────


def test_cli_subcommand_registered():
    from audit_core.cli import build_parser

    parser = build_parser(include_packs=False)
    choices = next(
        a.choices for a in parser._actions if getattr(a, "choices", None)
    )
    assert "mythril-analysis" in choices


def test_mcp_tool_is_in_phase_p3():
    # It must stay a registered p3 tool: the ledger still has to demand it be
    # run / skipped / degraded / waived, or splitting it out would turn a slow
    # tool into a silently-absent one.
    import inspect

    from audit_core.mcp_phases import group_for
    from audit_core.mcp_server import mythril_analysis

    fn = getattr(mythril_analysis, "fn", mythril_analysis)
    assert group_for("mythril_analysis", inspect.getdoc(fn) or "") == "p3"


# ── #3693 — a re-run replaced its own row, or stacked a stale one ──────────


class TestARerunReplacesItsOwnRow:
    """The three p3 commands that folded with a bare list concatenation.

    `merge_runs` has keyed static-analysis rows by tool since #3480; these three
    CLI commands were never converted, so a re-run APPENDED a second row for a
    tool that already had one. Nothing downstream reconciles two rows for one
    tool, so the stale one is permanent and it is the one that lies: a mythril
    re-run that completed cleanly landed beside the previous run's 600s timeout,
    and `recompute_degraded_tools`, `coverageUnknownTools` and the phase ledger
    all kept reading the dead row.
    """

    def _fold(self, existing, rows):
        from audit_core.cli import _merged_sa_runs

        return _merged_sa_runs(existing, {"runs": rows})

    def test_the_stale_row_is_replaced_not_stacked(self):
        merged = self._fold(
            {"runs": [{"tool": "mythril", "status": "error",
                       "skippedReason": "timed out after 600s"}]},
            [{"tool": "mythril", "status": "ok", "skippedReason": ""}],
        )
        assert len(merged) == 1
        assert merged[0]["status"] == "ok"

    def test_another_producers_rows_survive(self):
        """What `merge_runs` is for: folding one producer must not erase the
        coverage another one contributed."""
        merged = self._fold(
            {"runs": [{"tool": "slither", "status": "ok"},
                      {"tool": "mythril", "status": "error"}]},
            [{"tool": "mythril", "status": "ok"}],
        )
        assert [r["tool"] for r in merged] == ["slither", "mythril"]
        assert merged[1]["status"] == "ok"

    def test_duplicates_already_on_disk_are_collapsed(self):
        """A re-run through the fixed path repairs an artefact the broken one
        corrupted, rather than leaving the stale row to be re-merged forever."""
        merged = self._fold(
            {"runs": [{"tool": "mythril", "status": "error"},
                      {"tool": "mythril", "status": "ok"}]},
            [{"tool": "mythril", "status": "ok", "returnCode": 0}],
        )
        assert len(merged) == 1
        assert merged[0]["returnCode"] == 0

    def test_all_three_commands_use_the_keyed_merge(self):
        """The second-copy check: the defect was one shape in three commands,
        and a fix applied to one leaves the others silently broken."""
        import inspect

        from audit_core import cli

        for name in ("_cmd_mythril_analysis", "_cmd_bytecode_evm_analysis",
                     "_cmd_custom_pattern_matching"):
            src = inspect.getsource(getattr(cli, name))
            assert "_merged_sa_runs" in src, name
            assert 'existing.get("runs", []) +' not in src, name


# ── every project root is analysed, not just the first ─────────────────────


def _multi_root(tmp_path: Path) -> Path:
    """A repo shaped like a staged multi-project engagement. (#3729)

    Two independent roots under ``contracts/``: one Foundry-shaped with its own
    ``lib/`` and ``remappings.txt``, one block-explorer-shaped with a literal
    ``@openzeppelin/`` directory beside its sources. Neither is a subdirectory
    of the other and neither can compile from the repo root.
    """
    repo = tmp_path / "repo"
    alpha = repo / "contracts" / "Alpha"
    (alpha / "src").mkdir(parents=True)
    (alpha / "lib" / "openzeppelin-contracts").mkdir(parents=True)
    (alpha / "lib" / "openzeppelin-contracts" / "ERC20.sol").write_text(
        "pragma solidity 0.8.15;\ncontract ERC20 {}\n")
    (alpha / "remappings.txt").write_text(
        "@openzeppelin/=lib/openzeppelin-contracts/\n")
    (alpha / "src" / "Alpha.sol").write_text(
        "pragma solidity 0.8.15;\ncontract Alpha { function f() external {} }\n")

    beta = repo / "contracts" / "Beta"
    (beta / "contracts" / "core").mkdir(parents=True)
    (beta / "@openzeppelin" / "token").mkdir(parents=True)
    (beta / "@openzeppelin" / "token" / "IERC20.sol").write_text(
        "pragma solidity 0.8.17;\ninterface IERC20 {}\n")
    for name in ("Vault.sol", "Router.sol"):
        (beta / "contracts" / "core" / name).write_text(
            "pragma solidity 0.8.17;\n"
            'import "@openzeppelin/token/IERC20.sol";\n'
            f"contract {name[:-4]} {{ function f() external {{}} }}\n")
    return repo


class TestEveryProjectRootIsAnalysed:
    """`myth analyze` ran from ONE root while being handed the other roots'
    paths, so `load_code` could not open a single file and the pass recorded
    "0 findings across 0 files" — a hard failure shaped like a clean scan on
    15 of 16 project trees. (#3729)"""

    @staticmethod
    def _spy(repo: Path, tmp_path: Path, *, max_targets: int = 10):
        seen: list[tuple[Path, list[str], int]] = []

        def spy(root, files, **kwargs):
            seen.append((root, list(files), kwargs.get("max_targets")))
            return StaticAnalysisRun(
                tool="mythril", command="myth analyze", findings=[],
                analysedTargets=len(files), totalTargets=len(files),
            )

        scope = {"inScope": ["contracts/"]}
        with patch(f"{_MOD}.which", return_value=True), \
                patch(f"{_MOD}.run_mythril", side_effect=spy):
            result = run_mythril_analysis(
                repo, scope, {}, {}, {}, output_dir=tmp_path / "out",
                max_targets=max_targets,
            )
        return seen, result

    def test_each_root_is_run_from_itself(self, tmp_path):
        repo = _multi_root(tmp_path)
        seen, _ = self._spy(repo, tmp_path)
        roots = sorted(str(root.relative_to(repo)) for root, _, _ in seen)
        assert roots == ["contracts/Alpha", "contracts/Beta"]

    def test_paths_are_rebased_onto_the_root_they_run_from(self, tmp_path):
        # The defect verbatim: a repo-relative path handed to a process whose
        # cwd is one of the roots names a file that is not there.
        repo = _multi_root(tmp_path)
        seen, _ = self._spy(repo, tmp_path)
        for root, files, _ in seen:
            assert files, f"{root} got no targets"
            for rel in files:
                assert (root / rel).is_file(), f"{root}/{rel} does not exist"

    def test_the_cap_is_shared_not_multiplied(self, tmp_path):
        # The cap is a wall-clock budget: 2 roots must not buy 2x the run.
        repo = _multi_root(tmp_path)
        seen, _ = self._spy(repo, tmp_path, max_targets=2)
        assert sum(budget for _, _, budget in seen) <= 2

    def test_a_root_the_cap_never_reached_is_named(self, tmp_path):
        repo = _multi_root(tmp_path)
        seen, result = self._spy(repo, tmp_path, max_targets=1)
        assert len(seen) == 1
        row = result.runs[0]
        # UNKNOWN, not clean: the unanalysed root has to be readable from the
        # artefact, or a capped run reads as coverage it never had.
        assert "contracts/Beta" in row.coverageLimitation
        assert "UNKNOWN" in (row.coverageLimitation + row.skippedReason)

    def test_the_roots_fold_into_one_row(self, tmp_path):
        # `_sa_merge.merge_runs` keys on `tool`, so N rows named "mythril"
        # would keep the last and discard the rest.
        repo = _multi_root(tmp_path)
        _, result = self._spy(repo, tmp_path)
        assert [r.tool for r in result.runs] == ["mythril"]
        assert result.runs[0].analysedTargets == 5   # every file, both roots

    def test_single_root_repo_is_unchanged(self, tmp_path):
        repo = _project(tmp_path)
        seen, result = self._spy(repo, tmp_path, max_targets=7)
        assert len(seen) == 1
        assert seen[0][0] == repo
        assert seen[0][2] == 7          # the cap is forwarded verbatim
        assert seen[0][1] == ["contracts/Vault.sol"]


class TestAllocateTargetBudget:
    """The cap is wall-clock, so it is shared breadth-first. (#3729)"""

    @staticmethod
    def _alloc(sizes, cap):
        from audit_core.phases.p3_automated_triage.mythril_analysis import (
            allocate_target_budget,
        )
        return allocate_target_budget(sizes, cap)

    def test_never_exceeds_the_cap(self):
        assert sum(self._alloc([8, 8, 8, 8], 10)) == 10

    def test_breadth_before_depth(self):
        # One file from each of 10 trees says more than 10 files from one.
        assert self._alloc([6] * 16, 10) == [1] * 10 + [0] * 6

    def test_never_exceeds_what_a_root_holds(self):
        assert self._alloc([1, 1, 40], 10) == [1, 1, 8]

    def test_a_zero_cap_allocates_nothing(self):
        assert self._alloc([3, 3], 0) == [0, 0]
