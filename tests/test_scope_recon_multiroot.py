"""A container of sibling build roots must not scope down to one of them. (#3741)

`find_project_root` elects a SINGLE project root — right for "where do I build",
and #3406 deliberately unified the framework / dependency / source-dir probes
onto it. `select_solidity_files` then enumerated only that root's `src`, so on a
container of nine separately-deployed Foundry projects `inScope` held one file
of sixty-six. Because the enumeration was non-empty, the #2687 whole-repo
fallback never fired and the artefact reported `degraded: false` at
`completeness: 1.0`: the sibling roots were not out of scope, they were never
looked at, and nothing said so.

Same failure as #3341's container root reading as a clean scan, in the p0 code
path rather than the p1/p3 source enumerator.
"""

from __future__ import annotations

from pathlib import Path

from audit_core.phases.p0_scoping.scope_recon import (
    _excluded_prefixes,
    run_scope_recon,
    select_solidity_files,
)

_SOL = "// SPDX-License-Identifier: MIT\npragma solidity 0.8.20;\ncontract C {}\n"


def _write(path: Path, text: str = _SOL) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


def _foundry_root(root: Path, *, src: str = "src") -> None:
    _write(root / "foundry.toml", f'[profile.default]\nsrc = "{src}"\n')


def _container(tmp_path: Path) -> Path:
    """The reported shape: sibling Foundry roots, each with its own vendored lib."""
    for name in ("Alpha", "Beta"):
        root = tmp_path / "onchain" / name
        _foundry_root(root)
        _write(root / "src" / f"{name}.sol")
        # Same basename, different content, in more than one root — the reason
        # the root-relative prefix has to survive into `inScope`.
        _write(root / "src" / "CommonStructs.sol", f"contract S {{ uint {name}; }}")
        _write(root / "lib" / "forge-std" / "src" / "Test.sol")
    gamma = tmp_path / "repo" / "gamma"
    _foundry_root(gamma)
    _write(gamma / "src" / "Gamma.sol")
    _write(gamma / "dependencies" / "oz-5.0.0" / "src" / "ERC20.sol")
    _write(gamma / "test" / "Gamma.t.sol")
    return tmp_path


# --------------------------------------------------------------------------
# 1. every root is enumerated, with its prefix
# --------------------------------------------------------------------------


def test_every_sibling_root_is_enumerated(tmp_path: Path) -> None:
    in_scope, _ = select_solidity_files(_container(tmp_path))

    assert in_scope == [
        "onchain/Alpha/src/Alpha.sol",
        "onchain/Alpha/src/CommonStructs.sol",
        "onchain/Beta/src/Beta.sol",
        "onchain/Beta/src/CommonStructs.sol",
        "repo/gamma/src/Gamma.sol",
    ]


def test_the_root_relative_prefix_survives(tmp_path: Path) -> None:
    """Two `CommonStructs.sol` with different content must stay distinguishable."""
    in_scope, _ = select_solidity_files(_container(tmp_path))
    commons = [p for p in in_scope if p.endswith("CommonStructs.sol")]

    assert len(commons) == 2
    assert len(set(commons)) == 2
    assert all(p.count("/") >= 2 for p in commons)


def test_a_root_without_a_declared_src_is_still_enumerated(tmp_path: Path) -> None:
    """A sibling that declares no `src` keeps its sources under a conventional name."""
    _foundry_root(tmp_path / "one")
    _write(tmp_path / "one" / "src" / "One.sol")
    _write(tmp_path / "two" / "foundry.toml", "[profile.default]\n")
    _write(tmp_path / "two" / "contracts" / "Two.sol")

    in_scope, _ = select_solidity_files(tmp_path)
    assert in_scope == ["one/src/One.sol", "two/contracts/Two.sol"]


# --------------------------------------------------------------------------
# 2. vendored trees stay out
# --------------------------------------------------------------------------


def test_vendored_trees_are_never_pulled_in(tmp_path: Path) -> None:
    """A hand-built `lib/` once contributed 32% of a run's p3 findings."""
    in_scope, out_of_scope = select_solidity_files(_container(tmp_path))

    assert not [p for p in in_scope
                if {"lib", "dependencies", "node_modules", "out"} & set(p.split("/"))]
    # …and each vendored tree is recorded as a prefix, because p3's slither
    # `--filter-paths` is built from `outOfScope`.
    assert "onchain/Alpha/lib/" in out_of_scope
    assert "onchain/Beta/lib/" in out_of_scope
    assert "repo/gamma/dependencies/" in out_of_scope


def test_a_vendored_root_with_its_own_config_is_not_a_project_root(
    tmp_path: Path,
) -> None:
    """`lib/<dep>/foundry.toml` is a dependency's build config, not the target's."""
    _foundry_root(tmp_path / "app")
    _write(tmp_path / "app" / "src" / "App.sol")
    _foundry_root(tmp_path / "app" / "lib" / "solmate")
    _write(tmp_path / "app" / "lib" / "solmate" / "src" / "ERC20.sol")
    _foundry_root(tmp_path / "app" / "node_modules" / "@oz" / "contracts")
    _write(tmp_path / "app" / "node_modules" / "@oz" / "contracts" / "src" / "A.sol")

    in_scope, _ = select_solidity_files(tmp_path)
    assert in_scope == ["app/src/App.sol"]


def test_excluded_prefixes_are_root_relative(tmp_path: Path) -> None:
    _foundry_root(tmp_path / "a")
    _write(tmp_path / "a" / "src" / "A.sol")
    _write(tmp_path / "a" / "lib" / "forge-std" / "src" / "Test.sol")

    assert _excluded_prefixes(tmp_path) == {"a/lib/"}


# --------------------------------------------------------------------------
# 3. the single-root case does not move
# --------------------------------------------------------------------------


def test_single_root_at_the_repo_root_is_unchanged(tmp_path: Path) -> None:
    _foundry_root(tmp_path)
    _write(tmp_path / "src" / "Main.sol")
    _write(tmp_path / "src" / "mocks" / "MockToken.sol")
    _write(tmp_path / "lib" / "forge-std" / "src" / "Test.sol")
    _write(tmp_path / "test" / "Main.t.sol")

    in_scope, out_of_scope = select_solidity_files(tmp_path)
    assert in_scope == ["src/Main.sol"]
    assert "src/mocks/MockToken.sol" in out_of_scope
    assert "lib/" in out_of_scope


def test_single_nested_root_is_unchanged(tmp_path: Path) -> None:
    """The contest-snapshot shape of #3406."""
    _write(tmp_path / "contracts" / "hardhat.config.ts", "export default {};\n")
    _write(tmp_path / "contracts" / "contracts" / "Main.sol")

    in_scope, _ = select_solidity_files(tmp_path)
    assert in_scope == ["contracts/contracts/Main.sol"]


# --------------------------------------------------------------------------
# 4. the artefact records every build root while retaining the legacy primary
# --------------------------------------------------------------------------


def test_multi_root_is_not_reported_as_a_complete_recon(tmp_path: Path) -> None:
    """Every root is explicit; legacy `target.projectRoot` is still singular."""
    scope = run_scope_recon(_container(tmp_path), skip_tools=True)

    assert len(scope.inScope) == 5
    assert scope.completeness < 1.0
    assert "3 independent build roots" in scope.notes
    assert scope.target.projectRoot in ("onchain/Alpha", "onchain/Beta", "repo/gamma")
    assert [p.root for p in scope.projects] == [
        "onchain/Alpha", "onchain/Beta", "repo/gamma"]
    assert all(p.framework == "foundry" for p in scope.projects)


def test_single_root_still_reports_a_complete_recon(tmp_path: Path) -> None:
    _foundry_root(tmp_path)
    _write(tmp_path / "src" / "Main.sol")

    scope = run_scope_recon(tmp_path, skip_tools=True)

    assert scope.inScope == ["src/Main.sol"]
    assert scope.completeness == 1.0
    assert scope.degraded is False
    assert "independent build roots" not in scope.notes
