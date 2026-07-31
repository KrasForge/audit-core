"""Tests for the slither/crytic-compile invocation flags (#3302).

crytic-compile calls the platform's ``clean()`` before compiling unless
``--skip-clean``/``--ignore-compile`` is passed, and hardhat's ``clean()`` runs
``npx hardhat clean --global`` — wiping the shared solc download cache, after
which the ``compile --force`` that follows can fail outright. Slither then
exits having analysed nothing, and its zero findings read downstream as a clean
scan. These tests pin the flags onto every project-mode invocation.
"""

from __future__ import annotations

import os
import re
from pathlib import Path

import pytest

from audit_core.runner import (
    SLITHER_FORCE_COMPILE_VAR,
    slither_compile_flags,
)

SRC = Path(__file__).resolve().parent.parent / "src" / "audit_core"


def _project(tmp_path: Path, *, build_info: bool, stale: bool = False) -> Path:
    """A repo with a .sol source and optionally a hardhat build-info artifact."""
    (tmp_path / "contracts").mkdir()
    sol = tmp_path / "contracts" / "A.sol"
    sol.write_text("contract A {}")
    if build_info:
        bi = tmp_path / "artifacts" / "build-info"
        bi.mkdir(parents=True)
        info = bi / "abc123.json"
        info.write_text("{}")
        # Source newer than the build ⇒ stale artifacts.
        newest = sol.stat().st_mtime
        os.utime(info, (newest - 100, newest - 100) if stale
                 else (newest + 100, newest + 100))
    return tmp_path


class TestSkipClean:
    """``--skip-clean`` is unconditional — the destructive global clean buys
    nothing, since the compile that follows passes ``--force`` anyway."""

    def test_present_without_build_artifacts(self, tmp_path):
        assert "--skip-clean" in slither_compile_flags(
            _project(tmp_path, build_info=False))

    def test_present_with_build_artifacts(self, tmp_path):
        assert "--skip-clean" in slither_compile_flags(
            _project(tmp_path, build_info=True))

    def test_present_for_an_empty_directory(self, tmp_path):
        assert slither_compile_flags(tmp_path) == ["--skip-clean"]

    def test_accepts_a_str_repo(self, tmp_path):
        # Several callers hold `repo` as a str; a TypeError here would take
        # down the slither run the flags exist to protect.
        assert "--skip-clean" in slither_compile_flags(
            str(_project(tmp_path, build_info=True)))

    def test_nonexistent_repo_degrades_quietly(self):
        assert slither_compile_flags(Path("/nonexistent/xyz")) == ["--skip-clean"]

    def test_present_even_when_recompile_is_forced(self, tmp_path, monkeypatch):
        monkeypatch.setenv(SLITHER_FORCE_COMPILE_VAR, "1")
        flags = slither_compile_flags(_project(tmp_path, build_info=True))
        assert flags == ["--skip-clean"]


class TestIgnoreCompile:
    """``--ignore-compile`` is an optimisation and must never be guessed at:
    reusing a stale build would swap a loud failure for findings describing
    code that is no longer there."""

    def test_added_when_build_is_current(self, tmp_path):
        assert "--ignore-compile" in slither_compile_flags(
            _project(tmp_path, build_info=True))

    def test_withheld_when_build_is_stale(self, tmp_path):
        assert "--ignore-compile" not in slither_compile_flags(
            _project(tmp_path, build_info=True, stale=True))

    def test_withheld_when_never_built(self, tmp_path):
        assert "--ignore-compile" not in slither_compile_flags(
            _project(tmp_path, build_info=False))

    def test_withheld_when_there_are_no_sources(self, tmp_path):
        # An artifact with nothing to compile is not evidence of a current
        # build — it is evidence the sources are somewhere else.
        bi = tmp_path / "artifacts" / "build-info"
        bi.mkdir(parents=True)
        (bi / "x.json").write_text("{}")
        assert "--ignore-compile" not in slither_compile_flags(tmp_path)

    def test_foundry_out_build_info_counts(self, tmp_path):
        (tmp_path / "src").mkdir()
        sol = tmp_path / "src" / "A.sol"
        sol.write_text("contract A {}")
        bi = tmp_path / "out" / "build-info"
        bi.mkdir(parents=True)
        info = bi / "x.json"
        info.write_text("{}")
        os.utime(info, (sol.stat().st_mtime + 100,) * 2)
        assert "--ignore-compile" in slither_compile_flags(tmp_path)

    def test_env_var_forces_recompile(self, tmp_path, monkeypatch):
        monkeypatch.setenv(SLITHER_FORCE_COMPILE_VAR, "1")
        assert "--ignore-compile" not in slither_compile_flags(
            _project(tmp_path, build_info=True))

    def test_node_modules_churn_does_not_stale_the_build(self, tmp_path):
        # A dependency install touching node_modules/**/*.sol must not be read
        # as the audited sources having changed.
        repo = _project(tmp_path, build_info=True)
        dep = repo / "node_modules" / "@openzeppelin"
        dep.mkdir(parents=True)
        vendored = dep / "ERC20.sol"
        vendored.write_text("contract E {}")
        os.utime(vendored, (vendored.stat().st_mtime + 10_000,) * 2)
        assert "--ignore-compile" in slither_compile_flags(repo)


#: A ``slither`` command literal built in the source tree. Address-mode
#: (``slither <0xaddr>``) targets etherscan, where there is no local project to
#: clean, so only the project-mode ``slither .`` form is covered.
_SLITHER_CALL = re.compile(r'\[\s*"slither"\s*,\s*"\."', re.MULTILINE)


def _project_mode_call_sites() -> list[tuple[Path, int]]:
    sites = []
    for py in SRC.rglob("*.py"):
        text = py.read_text()
        for m in _SLITHER_CALL.finditer(text):
            sites.append((py, text[:m.start()].count("\n") + 1))
    return sites


class TestEveryCallSiteIsWired:
    """The drift guard. The flags are only correct if *every* invocation
    carries them: a single unwired call site still wipes the global solc cache
    for the whole run, so a new one must not be addable without noticing."""

    def test_call_sites_are_found(self):
        # Guards the guard: a regex that matches nothing would pass vacuously.
        assert len(_project_mode_call_sites()) >= 15

    @pytest.mark.parametrize(
        "path,line",
        [pytest.param(p, ln, id=f"{p.name}:{ln}")
         for p, ln in _project_mode_call_sites()],
    )
    def test_call_site_passes_compile_flags(self, path, line):
        text = path.read_text()
        # The flags are appended within a few lines of the command literal —
        # either splatted into it or `cmd += slither_compile_flags(...)`.
        window = "\n".join(text.splitlines()[line - 1:line + 12])
        assert "slither_compile_flags(" in window, (
            f"{path.relative_to(SRC.parent.parent)}:{line} builds a project-mode "
            "slither command without slither_compile_flags(repo) — crytic-compile "
            "will run `hardhat clean --global` and wipe the solc cache"
        )
