"""Tests for the slither/crytic-compile invocation flags (#3302).

crytic-compile calls the platform's ``clean()`` before compiling unless
``--skip-clean``/``--ignore-compile`` is passed, and hardhat's ``clean()`` runs
``npx hardhat clean --global`` — wiping the shared solc download cache, after
which the ``compile --force`` that follows can fail outright. Slither then
exits having analysed nothing, and its zero findings read downstream as a clean
scan. These tests pin the flags onto every project-mode invocation.
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path

import pytest

from audit_core.runner import (
    SLITHER_FORCE_COMPILE_VAR,
    current_build_info_platform,
    slither_compile_flags,
)

SRC = Path(__file__).resolve().parent.parent / "src" / "audit_core"

#: The shape crytic-compile actually reads: the compiler version, the
#: standard-json input, and the output. An empty ``{}`` is not a build-info —
#: it is the metadata stub foundry writes for a cached build, and parsing it
#: raises rather than yielding zero contracts.
_FULL_BUILD_INFO = json.dumps({
    "_format": "hh-sol-build-info-1",
    "solcVersion": "0.8.7",
    "input": {"language": "Solidity", "settings": {}, "sources": {}},
    "output": {"contracts": {}, "sources": {}},
})

#: What ``forge`` drops beside a full record for an incremental build.
_STUB_BUILD_INFO = json.dumps({
    "id": "abc", "language": "Solidity", "source_id_to_path": {},
})


def _project(
    tmp_path: Path, *, build_info: bool, stale: bool = False,
    content: str = _FULL_BUILD_INFO,
) -> Path:
    """A repo with a .sol source and optionally a hardhat build-info artifact."""
    (tmp_path / "contracts").mkdir()
    sol = tmp_path / "contracts" / "A.sol"
    sol.write_text("contract A {}")
    if build_info:
        bi = tmp_path / "artifacts" / "build-info"
        bi.mkdir(parents=True)
        info = bi / "abc123.json"
        info.write_text(content)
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
        (bi / "x.json").write_text(_FULL_BUILD_INFO)
        assert "--ignore-compile" not in slither_compile_flags(tmp_path)

    def test_foundry_out_build_info_counts(self, tmp_path):
        (tmp_path / "src").mkdir()
        sol = tmp_path / "src" / "A.sol"
        sol.write_text("contract A {}")
        bi = tmp_path / "out" / "build-info"
        bi.mkdir(parents=True)
        info = bi / "x.json"
        info.write_text(_FULL_BUILD_INFO)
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


def _fresh(directory: Path, name: str, content: str, sol: Path) -> Path:
    """Write a build-info file newer than *sol*."""
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / name
    path.write_text(content)
    os.utime(path, (sol.stat().st_mtime + 100,) * 2)
    return path


class TestUnparseableBuildInfoIsNotCurrent:
    """``--ignore-compile`` means "trust what is on disk", so what is on disk
    has to be parseable. crytic-compile reads *every* build-info file in the
    directory, so one stub aborts the whole run. (#3311)"""

    def test_stub_only_directory_is_rejected(self, tmp_path):
        repo = _project(tmp_path, build_info=True, content=_STUB_BUILD_INFO)
        assert "--ignore-compile" not in slither_compile_flags(repo)

    def test_one_stub_beside_a_full_record_rejects_the_directory(self, tmp_path):
        # Exactly the observed foundry layout: a real build plus the metadata
        # stubs a later incremental build dropped next to it.
        repo = _project(tmp_path, build_info=False)
        sol = repo / "contracts" / "A.sol"
        out = repo / "out" / "build-info"
        _fresh(out, "full.json", _FULL_BUILD_INFO, sol)
        _fresh(out, "stub.json", _STUB_BUILD_INFO, sol)
        assert current_build_info_platform(repo) is None

    def test_v3_layout_sibling_output_file_is_accepted(self, tmp_path):
        repo = _project(tmp_path, build_info=False)
        sol = repo / "contracts" / "A.sol"
        out = repo / "artifacts" / "build-info"
        _fresh(out, "x.json", json.dumps({"input": {}, "solcVersion": "0.8.7"}), sol)
        _fresh(out, "x.output.json", json.dumps({"output": {}}), sol)
        assert current_build_info_platform(repo) == "hardhat"

    def test_a_large_record_is_trusted_without_being_parsed(self, tmp_path):
        # Reading a 46 MB standard-json blob to check three keys is not worth
        # it, and only a payload-bearing file can get that big.
        repo = _project(tmp_path, build_info=False)
        sol = repo / "contracts" / "A.sol"
        out = repo / "artifacts" / "build-info"
        _fresh(out, "big.json", "x" * 1_000_001, sol)
        assert current_build_info_platform(repo) == "hardhat"


class TestFrameworkIsPinned:
    """crytic-compile picks a framework by marker-file priority, not by which
    one has usable artifacts. Left to itself it reads a different build than
    the freshness check validated. (#3311)"""

    def test_pinned_to_the_platform_that_was_validated(self, tmp_path):
        repo = _project(tmp_path, build_info=True)
        flags = slither_compile_flags(repo)
        assert flags.count("--compile-force-framework") == 1
        assert flags[flags.index("--compile-force-framework") + 1] == "hardhat"

    def test_hardhat_wins_when_foundry_artifacts_are_stubs(self, tmp_path):
        # The p5/p6 Foundry harness adds foundry.toml to a hardhat target, which
        # flips crytic-compile's choice to a build directory full of stubs.
        repo = _project(tmp_path, build_info=True)
        (repo / "foundry.toml").write_text("[profile.default]\n")
        sol = repo / "contracts" / "A.sol"
        _fresh(repo / "out" / "build-info", "stub.json", _STUB_BUILD_INFO, sol)
        flags = slither_compile_flags(repo)
        assert flags[flags.index("--compile-force-framework") + 1] == "hardhat"

    def test_no_pin_without_ignore_compile(self, tmp_path):
        # Nothing to trust ⇒ a real compile, and crytic-compile may pick the
        # framework itself.
        flags = slither_compile_flags(_project(tmp_path, build_info=False))
        assert "--compile-force-framework" not in flags


#: A ``slither`` command literal built in the source tree. Address-mode
#: (``slither <0xaddr>``) targets etherscan, where there is no local project to
#: clean, so only the project-mode ``slither .`` form is covered.
_SLITHER_CALL = re.compile(r'\[\s*"slither"\s*,\s*"\."', re.MULTILINE)


#: The other wired route. :func:`audit_core.slither_multiroot.sweep_slither`
#: builds the command itself and appends the flags per project root, so a call
#: site that goes through it is wired by construction — and #3774 moved twelve
#: of the literal call sites onto it.
_SWEEP_CALL = re.compile(r"\bsweep_slither\s*\(", re.MULTILINE)


def _project_mode_call_sites() -> list[tuple[Path, int]]:
    sites = []
    for py in SRC.rglob("*.py"):
        text = py.read_text()
        for m in _SLITHER_CALL.finditer(text):
            sites.append((py, text[:m.start()].count("\n") + 1))
    return sites


def _sweep_call_sites() -> list[tuple[Path, int]]:
    sites = []
    for py in SRC.rglob("*.py"):
        if py.name == "slither_multiroot.py":
            continue  # the implementation, not a caller
        text = py.read_text()
        for m in _SWEEP_CALL.finditer(text):
            sites.append((py, text[:m.start()].count("\n") + 1))
    return sites


class TestEveryCallSiteIsWired:
    """The drift guard. The flags are only correct if *every* invocation
    carries them: a single unwired call site still wipes the global solc cache
    for the whole run, so a new one must not be addable without noticing."""

    def test_call_sites_are_found(self):
        # Guards the guard: a regex that matches nothing would pass vacuously.
        # Counted across BOTH wired routes. #3774 moved twelve literal
        # `["slither", "."]` sites onto `sweep_slither`, which applies the flags
        # per project root; asserting only on the literal form would have let
        # this guard decay to three sites and pass vacuously again. 14 rather
        # than the old 15 because #3774 also merged `control_plane_scan`'s two
        # near-identical printer wrappers into one parameterised helper — a
        # consolidation, not a lost invocation.
        assert len(_project_mode_call_sites()) + len(_sweep_call_sites()) >= 14

    def test_the_sweep_helper_itself_passes_the_flags(self):
        # Every call site routed through the sweep is only as wired as the
        # sweep is. It asks about the ROOT it is compiling, not about the repo.
        text = (SRC / "slither_multiroot.py").read_text()
        assert "slither_compile_flags(root)" in text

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


class TestCryticEngineFlags:
    """The echidna/medusa half of the same crytic-compile problem (#3433).

    Its foundry backend builds with ``--skip <test dir>``, so the generated fuzz
    harness (which lives in the test dir) is never compiled and the engine exits
    ``contract "X" not found``; and it runs ``forge clean`` first, wiping the
    build cache of the Foundry invariant campaign running in the same phase.
    """

    def test_a_foundry_target_gets_the_solc_backend(self, tmp_path):
        from audit_core.runner import crytic_compile_args

        (tmp_path / "foundry.toml").write_text("[profile.default]\n")
        assert crytic_compile_args(tmp_path)[:2] == [
            "--compile-force-framework", "solc"]

    def test_a_non_foundry_target_is_left_alone(self, tmp_path):
        from audit_core.runner import crytic_compile_args

        # On hardhat / plain solc neither failure mode exists, and overriding
        # the backend would lose the project's remappings.
        assert crytic_compile_args(tmp_path) == []

    def test_the_medusa_form_carries_solc_args(self, tmp_path):
        from audit_core.runner import CRYTIC_SOLC_ARGS, crytic_engine_flags

        (tmp_path / "foundry.toml").write_text("[profile.default]\n")
        flags = crytic_engine_flags(tmp_path)
        assert flags[-2:] == ["--solc-args", CRYTIC_SOLC_ARGS]

    def test_the_echidna_form_wraps_them_for_its_own_cli(self, tmp_path):
        from audit_core.runner import CRYTIC_SOLC_ARGS, echidna_compile_flags

        (tmp_path / "foundry.toml").write_text("[profile.default]\n")
        flags = echidna_compile_flags(tmp_path)
        # echidna owns --solc-args and forwards the rest via --crytic-args, so
        # the medusa list cannot simply be appended.
        assert flags[0] == "--crytic-args"
        assert "--compile-force-framework solc" in flags[1]
        assert flags[-2:] == ["--solc-args", CRYTIC_SOLC_ARGS]

    def test_an_uninstalled_solc_version_is_not_selected(self, tmp_path):
        from audit_core import runner

        (tmp_path / "foundry.toml").write_text(
            '[profile.default]\nsolc = "0.4.11"\n')
        # `--solc-solcs-select` on a version nobody has fails the compile, which
        # trades one dead engine for another.
        assert runner.crytic_solc_version(tmp_path) != "0.4.11"

    def test_an_installed_pin_is_selected(self, tmp_path, monkeypatch):
        from audit_core import runner

        (tmp_path / "foundry.toml").write_text(
            '[profile.default]\nsolc = "0.8.7"\n')
        monkeypatch.setattr(
            runner, "installed_solc_versions", lambda: [(0, 8, 7)])
        assert runner.crytic_solc_version(tmp_path) == "0.8.7"
        monkeypatch.setattr(runner, "which", lambda n: n == "solc-select")
        assert "--solc-solcs-select" in runner.crytic_compile_args(tmp_path)
