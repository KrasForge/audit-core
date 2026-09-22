"""A container repo root must not read as a clean scan. (#3341)

Two independent defects produced one indistinguishable-from-clean artefact:

1. ``gather_sources`` only looked at ``<repo>/src`` and ``<repo>/contracts``, so a
   root holding *sibling* projects (or a pnpm/yarn workspace) enumerated nothing.
2. Nothing recorded the corpus size, so every detector row came back
   ``status: "ok"`` with no findings — byte-identical to a clean run.

On the PoolTogether micro-contest target that combination reported "60 detectors,
0 findings, degraded: false" while hiding 255 findings across two sibling Hardhat
projects.
"""

from __future__ import annotations

import json
from pathlib import Path

from audit_core.phases.p1_fingerprinting.fork_delta import (
    gather_sources,
    iter_source_paths,
    source_roots,
)
from audit_core.phases.p3_automated_triage._sa_merge import (
    annotate_changed_runs,
    annotate_source_coverage,
)

_SOL = "// SPDX-License-Identifier: MIT\npragma solidity 0.8.20;\ncontract C {}\n"


def _write(path: Path, text: str = _SOL) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


# --------------------------------------------------------------------------
# 1. the enumerator finds nested project roots
# --------------------------------------------------------------------------


def test_container_of_sibling_projects_is_enumerated(tmp_path: Path) -> None:
    """The exact shape that produced the vacuous pass."""
    _write(tmp_path / "alpha" / "contracts" / "Alpha.sol")
    _write(tmp_path / "beta" / "contracts" / "yield" / "Beta.sol")

    names = [p.as_posix() for p in iter_source_paths(tmp_path)]

    assert names == ["alpha/contracts/Alpha.sol", "beta/contracts/yield/Beta.sol"]
    # The sub-project prefix must survive: it is what keeps findings' paths
    # consistent with scope.json and distinguishes same-named files.
    assert all("/" in n for n in names)
    assert len(gather_sources(tmp_path)) == 2


def test_workspace_layout_is_enumerated(tmp_path: Path) -> None:
    _write(tmp_path / "packages" / "core" / "src" / "Core.sol")
    _write(tmp_path / "packages" / "periphery" / "contracts" / "Periphery.sol")

    assert [p.as_posix() for p in iter_source_paths(tmp_path)] == [
        "packages/core/src/Core.sol",
        "packages/periphery/contracts/Periphery.sol",
    ]


def test_single_project_root_is_unchanged(tmp_path: Path) -> None:
    """The fast path must not shift — the fallback fires only when it finds nothing."""
    _write(tmp_path / "contracts" / "Real.sol")
    _write(tmp_path / "unrelated" / "contracts" / "Nested.sol")

    # `<repo>/contracts` exists, so the nested search never runs and the nested
    # tree stays out of the corpus exactly as before.
    assert source_roots(tmp_path) == [tmp_path / "contracts"]
    assert [p.as_posix() for p in iter_source_paths(tmp_path)] == ["contracts/Real.sol"]


def test_dependency_and_build_trees_are_never_mistaken_for_a_root(
    tmp_path: Path,
) -> None:
    """node_modules/lib/out hold thousands of `contracts/` dirs; none is the target."""
    _write(tmp_path / "node_modules" / "@openzeppelin" / "contracts" / "ERC20.sol")
    _write(tmp_path / "lib" / "forge-std" / "src" / "Test.sol")
    _write(tmp_path / "out" / "contracts" / "Artifact.sol")
    _write(tmp_path / "audit-output" / "flattened" / "contracts" / "Flat.sol")
    _write(tmp_path / "app" / "contracts" / "Real.sol")

    assert [p.as_posix() for p in iter_source_paths(tmp_path)] == [
        "app/contracts/Real.sol",
    ]


def test_project_own_contracts_lib_is_not_a_second_root(tmp_path: Path) -> None:
    """A found root is not descended into, so `contracts/lib` cannot re-register."""
    _write(tmp_path / "proj" / "contracts" / "Main.sol")
    _write(tmp_path / "proj" / "contracts" / "lib" / "Math.sol")

    roots = source_roots(tmp_path)
    assert roots == [tmp_path / "proj" / "contracts"]
    # `lib` is still skipped as a path segment, per _SKIP_DIRS.
    assert [p.as_posix() for p in iter_source_paths(tmp_path)] == [
        "proj/contracts/Main.sol",
    ]


def test_inscope_entry_outside_src_or_contracts_is_rescued(tmp_path: Path) -> None:
    """#3301's override could only rescue files the src/contracts loop already saw."""
    _write(tmp_path / "contracts" / "Main.sol")
    _write(tmp_path / "protocol" / "Odd.sol")

    scope = {"inScope": ["protocol/Odd.sol"]}
    names = [p.as_posix() for p in iter_source_paths(tmp_path, scope)]

    assert "protocol/Odd.sol" in names, (
        "a path the auditor named in scope must be scanned wherever it lives"
    )
    assert "contracts/Main.sol" not in names  # explicit scope is an allowlist


def test_no_solidity_anywhere_still_returns_empty(tmp_path: Path) -> None:
    (tmp_path / "docs").mkdir()
    assert iter_source_paths(tmp_path) == []
    assert gather_sources(tmp_path) == []


def test_search_depth_is_bounded(tmp_path: Path) -> None:
    """Guards against walking an arbitrarily deep tree."""
    deep = tmp_path / "a" / "b" / "c" / "d" / "e" / "contracts"
    _write(deep / "TooDeep.sol")
    assert source_roots(tmp_path) == []


# --------------------------------------------------------------------------
# 2. a zero-source run can never render as clean
# --------------------------------------------------------------------------


def _row(tool: str = "access-scan") -> dict:
    return {
        "tool": tool, "command": f"audit-core {tool}", "pathFilters": [],
        "findings": [], "returnCode": None, "status": "ok", "error": "",
        "coverageLimitation": "", "analysedTargets": None, "totalTargets": None,
    }


def test_empty_corpus_is_recorded_as_undecided_not_ok(tmp_path: Path) -> None:
    (tmp_path / "docs").mkdir()
    rows = annotate_source_coverage([_row()], tmp_path)

    assert rows[0]["analysedTargets"] == 0
    assert rows[0]["status"] != "ok", (
        "a detector that saw no files decided nothing; status 'ok' with 0 findings "
        "is indistinguishable from a clean run over the whole target"
    )
    assert "UNDECIDED" in rows[0]["coverageLimitation"]


def test_non_empty_corpus_stays_ok_and_records_the_count(tmp_path: Path) -> None:
    _write(tmp_path / "contracts" / "A.sol")
    _write(tmp_path / "contracts" / "B.sol")

    rows = annotate_source_coverage([_row()], tmp_path)

    assert rows[0]["analysedTargets"] == 2
    assert rows[0]["status"] == "ok"
    assert rows[0]["coverageLimitation"] == ""


def test_annotate_is_a_noop_without_a_repo() -> None:
    """Backwards compatibility: callers that pass no repo are unchanged."""
    rows = annotate_source_coverage([_row()], None)
    assert rows[0]["analysedTargets"] is None
    assert rows[0]["status"] == "ok"


def test_only_this_producers_rows_are_stamped(tmp_path: Path) -> None:
    """Rows folded from another repo root keep the coverage they were produced with."""
    (tmp_path / "docs").mkdir()
    prior = _row("oracle-scan")
    prior["analysedTargets"] = 7
    fresh = _row("access-scan")

    after = annotate_changed_runs([prior], [prior, fresh], tmp_path)

    assert after[0]["analysedTargets"] == 7, "a sibling project's row must not be rewritten"
    assert after[0]["status"] == "ok"
    assert after[1]["analysedTargets"] == 0
    assert after[1]["status"] != "ok"


def test_scan_all_fold_marks_a_vacuous_container_run(tmp_path: Path) -> None:
    """End-to-end: the exact artefact shape that read as clean."""
    from audit_core.phases.p3_automated_triage.scan_all import fold_into_static_analysis

    (tmp_path / "docs").mkdir()
    data = fold_into_static_analysis(None, [("oracle-scan", []), ("access-scan", [])], tmp_path)

    assert data["runs"], "the rows themselves must still be emitted"
    assert all(r["analysedTargets"] == 0 for r in data["runs"])
    assert all(r["status"] != "ok" for r in data["runs"])
    # And the artefact must survive a round-trip, since this is what gets written.
    assert json.loads(json.dumps(data))["runs"][0]["status"] != "ok"


# --------------------------------------------------------------------------
# 4. the auto-loaded scope must be found under the OUTPUT DIR ACTUALLY IN USE
#    (#3301 regressed by #3509)
# --------------------------------------------------------------------------


def _scoped_repo(tmp_path: Path) -> Path:
    """A repo whose only ``contracts/lib`` file is named in ``scope.inScope``."""
    repo = tmp_path / "target"
    _write(repo / "contracts" / "Vault.sol")
    _write(repo / "contracts" / "lib" / "DiamondStorageLib.sol")
    return repo


_SCOPE = {"inScope": ["contracts/Vault.sol", "contracts/lib/DiamondStorageLib.sol"]}


def test_scope_is_autoloaded_from_the_sibling_output_dir(tmp_path: Path) -> None:
    """The #3509 sibling layout is the DEFAULT, and it killed #3301's override.

    ``_scope_in_scope_entries`` hardcoded ``<repo>/audit-output/p0_scoping``.
    #3509 moved the default tree to ``<repo>-audit-output``, so the read raised,
    the override returned ``[]``, and ``_SKIP_DIRS`` ate every in-scope file
    under a directory called ``lib`` — on one engagement, 42 of them, invisible
    to every regex detector in p1/p2/p3 while scope.json listed them in scope.
    """
    repo = _scoped_repo(tmp_path)
    sibling = tmp_path / "target-audit-output" / "p0_scoping"
    sibling.mkdir(parents=True)
    (sibling / "scope.json").write_text(json.dumps(_SCOPE))

    names = [p.as_posix() for p in iter_source_paths(repo)]

    assert "contracts/lib/DiamondStorageLib.sol" in names, (
        "an inScope file under lib/ must survive _SKIP_DIRS when the scope "
        "lives in the sibling output dir that #3509 made the default"
    )
    assert "contracts/Vault.sol" in names


def test_scope_is_still_autoloaded_from_the_legacy_in_repo_output_dir(
    tmp_path: Path,
) -> None:
    """A pre-#3509 run keeps working: the in-repo tree is still searched."""
    repo = _scoped_repo(tmp_path)
    legacy = repo / "audit-output" / "p0_scoping"
    legacy.mkdir(parents=True)
    (legacy / "scope.json").write_text(json.dumps(_SCOPE))

    names = [p.as_posix() for p in iter_source_paths(repo)]

    assert "contracts/lib/DiamondStorageLib.sol" in names
    assert "contracts/Vault.sol" in names


def test_no_scope_anywhere_leaves_skip_dirs_in_charge(tmp_path: Path) -> None:
    """The override widens nothing on its own — without a scope, lib/ is vendored."""
    repo = _scoped_repo(tmp_path)

    names = [p.as_posix() for p in iter_source_paths(repo)]

    assert names == ["contracts/Vault.sol"]
