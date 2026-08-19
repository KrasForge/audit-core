"""Tests for the multi-root slither sweep — #3774.

The defect: every ``slither .`` wrapper in the repo ran ONE invocation with
``cwd=repo``. On a staged multi-project engagement (26 explorer-export trees
under ``contracts/``, no build manifest anywhere) crytic-compile found no build
system at the repo root, slither printed ``. analyzed (0 contracts)``, and every
wrapper saved that as its result — a printer that saw nothing, recorded as a
printer that had nothing to say.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from audit_core import slither_multiroot
from audit_core.slither_multiroot import (
    SlitherUnit,
    solidity_project_roots,
    sweep_slither,
)

_OWNABLE = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;
contract Ownable {
    address public owner;
    modifier onlyOwner() { require(msg.sender == owner, "no"); _; }
}
"""


def _explorer_export(root: Path, name: str) -> None:
    """One block-explorer "download source" tree: sources beside a bare @scope."""
    (root / "contracts").mkdir(parents=True)
    (root / "@openzeppelin" / "contracts" / "access").mkdir(parents=True)
    (root / "@openzeppelin" / "contracts" / "access" / "Ownable.sol").write_text(
        _OWNABLE)
    (root / "contracts" / f"{name}.sol").write_text(
        "// SPDX-License-Identifier: MIT\n"
        "pragma solidity ^0.8.0;\n"
        'import "@openzeppelin/contracts/access/Ownable.sol";\n'
        f"contract {name} is Ownable {{ uint256 public bal; }}\n"
    )


@pytest.fixture
def multiroot(tmp_path: Path) -> Path:
    """A repo with TWO independent project roots and no manifest anywhere."""
    _explorer_export(tmp_path / "contracts" / "ProjA", "AlphaVault")
    _explorer_export(tmp_path / "contracts" / "ProjB", "BetaVault")
    return tmp_path


def _fake_run(recorded: list[tuple[Path, list[str]]], *, analysed: int):
    """Stand in for ``runner.run``, recording (cwd, argv) per invocation."""

    def _run(cmd, cwd, timeout=600, **kwargs):
        recorded.append((Path(cwd), list(cmd)))
        target = cmd[1]
        return subprocess.CompletedProcess(
            args=cmd, returncode=0,
            stdout=f"INFO:Slither:{target} analyzed ({analysed} contracts)\n",
            stderr="",
        )

    return _run


class TestEveryProjectRootIsSwept:
    """The core of #3774: N roots means N invocations, not one."""

    def test_both_roots_are_detected(self, multiroot: Path) -> None:
        roots = solidity_project_roots(multiroot)
        assert [r.name for r in roots] == ["ProjA", "ProjB"]

    def test_one_invocation_per_root_from_that_root(
        self, multiroot: Path, monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Before the fix this was ONE `slither .` with cwd=repo."""
        seen: list[tuple[Path, list[str]]] = []
        monkeypatch.setattr(slither_multiroot, "which", lambda _n: True)
        monkeypatch.setattr(
            slither_multiroot, "run", _fake_run(seen, analysed=2))
        monkeypatch.setattr(
            slither_multiroot, "slither_compile_flags", lambda _r: [])

        sweep = sweep_slither(multiroot, ["--print", "modifiers"])

        assert [cwd.name for cwd, _ in seen] == ["ProjA", "ProjB"]
        assert all(argv[1] == "." for _, argv in seen)
        assert multiroot not in [cwd for cwd, _ in seen]
        assert sweep.projectRoots == ["contracts/ProjA", "contracts/ProjB"]
        assert sweep.uncoveredRoots == []
        assert sweep.produced

    def test_a_root_that_compiles_nothing_falls_back_to_per_file(
        self, multiroot: Path, monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """The second half of the fix: a manifest-less root has no project unit.

        Without it a per-root sweep on this target still analyses ZERO
        contracts, because no root compiles as a whole project either.
        """
        seen: list[tuple[Path, list[str]]] = []

        def _run(cmd, cwd, timeout=600, **kwargs):
            seen.append((Path(cwd), list(cmd)))
            if cmd[1] == ".":  # the whole-project unit compiles nothing
                return subprocess.CompletedProcess(
                    args=cmd, returncode=1, stdout="",
                    stderr="INFO:Slither:. analyzed (0 contracts)\n")
            return subprocess.CompletedProcess(
                args=cmd, returncode=0,
                stdout=f"INFO:Slither:{cmd[1]} analyzed (2 contracts)\n",
                stderr="")

        monkeypatch.setattr(slither_multiroot, "which", lambda _n: True)
        monkeypatch.setattr(slither_multiroot, "run", _run)
        monkeypatch.setattr(
            slither_multiroot, "slither_compile_flags", lambda _r: [])
        monkeypatch.setattr(slither_multiroot, "_solcs_select_args", lambda _s: [])

        sweep = sweep_slither(multiroot, ["--print", "modifiers"])

        per_file = [(cwd, argv) for cwd, argv in seen if argv[1] != "."]
        assert {cwd.name for cwd, _ in per_file} == {"ProjA", "ProjB"}
        assert sweep.projectRoots == []
        assert sorted(sweep.fallbackRoots) == [
            "contracts/ProjA", "contracts/ProjB"]
        assert sweep.produced
        assert "compiled nothing as a whole project" in sweep.coverageLimitation

    def test_per_file_budget_is_shared_round_robin_across_roots(
        self, multiroot: Path, monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """A budget spent front-to-back never reaches the later trees. (#3732)"""
        seen: list[tuple[Path, list[str]]] = []

        def _run(cmd, cwd, timeout=600, **kwargs):
            seen.append((Path(cwd), list(cmd)))
            return subprocess.CompletedProcess(
                args=cmd, returncode=0, stdout="", stderr="analyzed (0 contracts)")

        monkeypatch.setattr(slither_multiroot, "which", lambda _n: True)
        monkeypatch.setattr(slither_multiroot, "run", _run)
        monkeypatch.setattr(
            slither_multiroot, "slither_compile_flags", lambda _r: [])
        monkeypatch.setattr(slither_multiroot, "_solcs_select_args", lambda _s: [])

        sweep_slither(multiroot, ["--print", "modifiers"], per_file_limit=2)

        per_file = [cwd.name for cwd, argv in seen if argv[1] != "."]
        assert per_file == ["ProjA", "ProjB"]

    def test_first_party_sources_are_analysed_before_vendored(self) -> None:
        ordered = slither_multiroot._first_party_first([
            Path("@openzeppelin/contracts/access/Ownable.sol"),
            Path("contracts/Vault.sol"),
            Path("node_modules/x/A.sol"),
            Path("contracts/core/Router.sol"),
        ])
        assert ordered[:2] == [
            Path("contracts/Vault.sol"), Path("contracts/core/Router.sol")]

    def test_single_root_repo_runs_exactly_once(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """The ordinary case must be byte-identical to the old behaviour."""
        (tmp_path / "foundry.toml").write_text("[profile.default]\n")
        (tmp_path / "src").mkdir()
        (tmp_path / "src" / "A.sol").write_text("contract A {}\n")
        seen: list[tuple[Path, list[str]]] = []
        monkeypatch.setattr(slither_multiroot, "which", lambda _n: True)
        monkeypatch.setattr(
            slither_multiroot, "run", _fake_run(seen, analysed=1))
        monkeypatch.setattr(
            slither_multiroot, "slither_compile_flags", lambda _r: [])

        sweep = sweep_slither(tmp_path, ["--print", "modifiers"])

        assert len(seen) == 1
        assert seen[0][0] == tmp_path
        assert sweep.coverageLimitation == ""

    def test_compile_flags_are_asked_about_the_root_not_the_repo(
        self, multiroot: Path, monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Build-artifact freshness belongs to the project being compiled."""
        asked: list[Path] = []
        monkeypatch.setattr(slither_multiroot, "which", lambda _n: True)
        monkeypatch.setattr(slither_multiroot, "run", _fake_run([], analysed=1))
        monkeypatch.setattr(
            slither_multiroot, "slither_compile_flags",
            lambda r: asked.append(Path(r)) or [])

        sweep_slither(multiroot, ["--print", "modifiers"])

        assert [p.name for p in asked] == ["ProjA", "ProjB"]


class TestCoverageIsReportedNeverAssumed:
    """A partial sweep must never be readable as a clean one."""

    def test_an_unreached_root_is_named_as_unknown(
        self, multiroot: Path, monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        def _run(cmd, cwd, timeout=600, **kwargs):
            ok = Path(cwd).name == "ProjA"
            return subprocess.CompletedProcess(
                args=cmd, returncode=0,
                stdout=f"analyzed ({1 if ok else 0} contracts)", stderr="")

        monkeypatch.setattr(slither_multiroot, "which", lambda _n: True)
        monkeypatch.setattr(slither_multiroot, "run", _run)
        monkeypatch.setattr(
            slither_multiroot, "slither_compile_flags", lambda _r: [])
        monkeypatch.setattr(slither_multiroot, "_solcs_select_args", lambda _s: [])

        sweep = sweep_slither(multiroot, ["--print", "modifiers"])

        assert sweep.uncoveredRoots == ["contracts/ProjB"]
        assert "contracts/ProjB" in sweep.coverageLimitation
        assert "UNKNOWN rather than clean" in sweep.coverageLimitation

    def test_absent_slither_is_a_named_zero_not_a_silent_one(
        self, multiroot: Path, monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setattr(slither_multiroot, "which", lambda _n: False)
        sweep = sweep_slither(multiroot, ["--print", "modifiers"])
        assert sweep.units == []
        assert not sweep.produced
        assert "not on PATH" in sweep.coverageLimitation

    def test_the_merged_text_names_the_root_each_block_came_from(self) -> None:
        """`Contract Vault` exists in several of the 26 trees."""
        sweep = slither_multiroot.SlitherSweep(units=[
            SlitherUnit(Path("/r/a"), "contracts/ProjA", ".", 0, "A", "", 1),
            SlitherUnit(Path("/r/b"), "contracts/ProjB", ".", 0, "B", "", 1),
        ])
        text = sweep.text()
        assert "=== slither: contracts/ProjA :: . ===" in text
        assert "=== slither: contracts/ProjB :: . ===" in text


class TestFindingPathsAreAnchoredBackToTheRepo:
    """`contracts/core/Vault.sol` names a different file in each of 26 roots."""

    def test_a_root_relative_path_becomes_repo_relative(self) -> None:
        unit = SlitherUnit(
            Path("/r/contracts/ProjA"), "contracts/ProjA", ".", 0, "", "", 1)
        assert unit.anchor("contracts/Vault.sol") == (
            "contracts/ProjA/contracts/Vault.sol")

    def test_the_repo_itself_is_left_alone(self) -> None:
        unit = SlitherUnit(Path("/r"), ".", ".", 0, "", "", 1)
        assert unit.anchor("src/Vault.sol") == "src/Vault.sol"


class TestThePrinterHalfRecoversFromAPoisonedCache:
    """#3776 — the retry lived on the ``--json`` branch of ``_invoke`` only.

    ``run_slither_json`` has dropped a poisoned build cache and retried once
    since #3474. The printer branch calls ``run`` directly and had no such
    recovery, so on a target whose ``artifacts/build-info`` was left behind by
    a coverage run the detector sweep recovered every root and the printer
    sweep lost them, in the same run over the same tree.
    """

    STALE = (
        "crytic_compile.platform.exceptions.InvalidCompilation: Unknown file: "
        "__NomicFoundationCoverage-1fe87c59-dedc-4831-8918-604bc223bbfa.sol"
    )

    def test_a_stale_cache_failure_is_retried_without_ignore_compile(
        self, multiroot: Path, monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        seen: list[list[str]] = []

        def _run(cmd, cwd, timeout=600, **kwargs):
            seen.append(list(cmd))
            if "--ignore-compile" in cmd:
                return subprocess.CompletedProcess(
                    args=cmd, returncode=1, stdout="", stderr=self.STALE)
            return subprocess.CompletedProcess(
                args=cmd, returncode=0,
                stdout="INFO:Slither:. analyzed (2 contracts)\n", stderr="")

        monkeypatch.setattr(slither_multiroot, "which", lambda _n: True)
        monkeypatch.setattr(slither_multiroot, "run", _run)
        monkeypatch.setattr(
            slither_multiroot, "slither_compile_flags",
            lambda _r: ["--skip-clean", "--ignore-compile",
                        "--compile-force-framework", "hardhat"])

        sweep = sweep_slither(multiroot, ["--print", "data-dependency"])

        # Two roots, each attempted once with the cache and once without.
        assert len(seen) == 4, seen
        assert sweep.projectRoots == ["contracts/ProjA", "contracts/ProjB"]
        assert sweep.uncoveredRoots == []

    def test_an_unrelated_failure_is_not_retried(
        self, multiroot: Path, monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        seen: list[list[str]] = []

        def _run(cmd, cwd, timeout=600, **kwargs):
            seen.append(list(cmd))
            return subprocess.CompletedProcess(
                args=cmd, returncode=127, stdout="", stderr="slither: not found")

        monkeypatch.setattr(slither_multiroot, "which", lambda _n: True)
        monkeypatch.setattr(slither_multiroot, "run", _run)
        monkeypatch.setattr(
            slither_multiroot, "slither_compile_flags", lambda _r: [])

        sweep_slither(multiroot, ["--print", "data-dependency"],
                      per_file=False)

        assert len(seen) == 2, seen
