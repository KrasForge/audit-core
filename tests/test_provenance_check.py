"""Tests for Phase 0.2 — Code Provenance Check."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

from audit_core.models import Provenance, SubmoduleEntry, VendoredDep
from audit_core.phases.p0_scoping.provenance_check import (
    _commit_status,
    _has_deployment_addresses,
    _is_git_worktree,
    _run,
    check_build_reproducible,
    check_vendored_deps,
    detect_generated_files,
    run_provenance_check,
    verify_commit,
    verify_deployed_bytecode,
    verify_submodules,
)


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content)


# ── model tests ────────────────────────────────────────────────────────────


def test_provenance_defaults() -> None:
    p = Provenance()
    assert p.commit == ""
    assert p.commitVerified is False
    assert p.submodules == []
    assert p.vendoredDeps == []
    assert p.generatedFiles == []
    assert p.buildReproducible is False
    assert p.deployedBytecodeMatch is False
    assert p.notes == ""


def test_provenance_to_dict() -> None:
    p = Provenance(commit="abc123", commitVerified=True, notes="ok")
    d = p.to_dict()
    assert d["commit"] == "abc123"
    assert d["commitVerified"] is True
    assert d["notes"] == "ok"
    assert isinstance(d["submodules"], list)
    assert isinstance(d["vendoredDeps"], list)


def test_submodule_entry_defaults() -> None:
    s = SubmoduleEntry(path="lib/oz", pinnedTo="abc123")
    assert s.verified is False


def test_vendored_dep_defaults() -> None:
    v = VendoredDep(path="lib/solmate")
    assert v.locallyModified is False
    assert v.diffSummary is None


def test_provenance_full_roundtrip() -> None:
    p = Provenance(
        commit="abc123",
        commitVerified=True,
        submodules=[SubmoduleEntry(path="lib/oz", pinnedTo="def456", verified=True)],
        vendoredDeps=[VendoredDep(path="lib/solmate", locallyModified=True, diffSummary="1 file changed")],
        generatedFiles=["src/Generated.sol"],
        buildReproducible=True,
    )
    d = p.to_dict()
    assert d["commit"] == "abc123"
    assert d["submodules"][0]["path"] == "lib/oz"
    assert d["vendoredDeps"][0]["locallyModified"] is True
    assert d["generatedFiles"] == ["src/Generated.sol"]


# ── commit verification (mocked) ──────────────────────────────────────────


def test_verify_commit_matches(tmp_path: Path) -> None:
    # Mock rewritten for #2573: verification now also requires a clean work
    # tree, so `git status --porcelain -uno` must report nothing here — the old
    # single-return mock made every command look like dirty status output.
    import subprocess

    def mock_run(cmd, **kwargs):
        if "status" in cmd:
            return subprocess.CompletedProcess([], 0, stdout="", stderr="")
        return subprocess.CompletedProcess([], 0, stdout="abc123def456789\n", stderr="")

    with patch(
        "audit_core.phases.p0_scoping.provenance_check.run", side_effect=mock_run,
    ):
        verified, actual = verify_commit(tmp_path, "abc123")
    assert verified is True
    assert actual == "abc123def456789"


def test_verify_commit_mismatch(tmp_path: Path) -> None:
    import subprocess
    with patch("audit_core.phases.p0_scoping.provenance_check.run") as m:
        m.return_value = subprocess.CompletedProcess(
            [], 0, stdout="abc123def456\n", stderr="",
        )
        verified, actual = verify_commit(tmp_path, "zzz999")
    assert verified is False


def test_verify_commit_no_expectation(tmp_path: Path) -> None:
    # #1750: no client-pinned commit → nothing was verified against anything, so
    # `verified` must be the *safe* False (was over-claiming True), even though
    # the resolved HEAD is still reported.
    import subprocess
    with patch("audit_core.phases.p0_scoping.provenance_check.run") as m:
        m.return_value = subprocess.CompletedProcess(
            [], 0, stdout="abc123\n", stderr="",
        )
        verified, actual = verify_commit(tmp_path, "")
    assert verified is False
    assert actual == "abc123"


def test_verify_commit_no_git(tmp_path: Path) -> None:
    import subprocess
    with patch("audit_core.phases.p0_scoping.provenance_check.run") as m:
        m.return_value = subprocess.CompletedProcess([], 128, stdout="", stderr="")
        verified, actual = verify_commit(tmp_path, "abc")
    assert verified is False
    assert actual == ""


# ── submodule verification (mocked) ───────────────────────────────────────


def test_verify_submodules_parsed(tmp_path: Path) -> None:
    import subprocess
    with patch("audit_core.phases.p0_scoping.provenance_check.run") as m:
        m.return_value = subprocess.CompletedProcess(
            [], 0,
            stdout=(
                " abc123 lib/openzeppelin-contracts (v5.0.0)\n"
                "+def456 lib/solmate (v7)\n"
                "-aaa111 lib/uninitialized\n"
                "Ubbb222 lib/conflicted\n"
            ),
            stderr="",
        )
        entries = verify_submodules(tmp_path)
    by_path = {e.path: e for e in entries}
    assert len(entries) == 4
    assert by_path["lib/openzeppelin-contracts"].pinnedTo == "abc123"
    assert by_path["lib/openzeppelin-contracts"].verified is True  # clean, at pin
    assert by_path["lib/solmate"].verified is False  # '+' = other SHA
    # '-' (not initialized) and 'U' (merge conflict) cannot be verified as pinned
    assert by_path["lib/uninitialized"].verified is False
    assert by_path["lib/conflicted"].verified is False


def test_verify_submodules_no_submodules(tmp_path: Path) -> None:
    import subprocess
    with patch("audit_core.phases.p0_scoping.provenance_check.run") as m:
        m.return_value = subprocess.CompletedProcess([], 0, stdout="", stderr="")
        entries = verify_submodules(tmp_path)
    assert entries == []


def test_verify_submodules_error(tmp_path: Path) -> None:
    import subprocess
    with patch("audit_core.phases.p0_scoping.provenance_check.run") as m:
        m.return_value = subprocess.CompletedProcess([], 128, stdout="", stderr="")
        entries = verify_submodules(tmp_path)
    assert entries == []


# ── vendored deps ──────────────────────────────────────────────────────────


def test_check_vendored_deps_clean(tmp_path: Path) -> None:
    # Rewritten for #3016: this used to assert that an empty git result for a
    # plain (non-submodule) vendored dir is a *clean* dep. It isn't — there is
    # no upstream reference to diff against, so the dep is unverifiable and the
    # entry must carry that instead of reading as checked-and-clean.
    (tmp_path / "lib" / "oz").mkdir(parents=True)
    import subprocess
    with patch("audit_core.phases.p0_scoping.provenance_check.run") as m:
        m.return_value = subprocess.CompletedProcess([], 0, stdout="", stderr="")
        failed: list[str] = []
        deps = check_vendored_deps(tmp_path, degraded=failed)
    assert len(deps) == 1
    assert deps[0].path == "lib/oz"
    assert deps[0].locallyModified is False
    assert "UNVERIFIABLE" in (deps[0].diffSummary or "")
    assert failed


def test_check_vendored_deps_modified(tmp_path: Path) -> None:
    (tmp_path / "lib" / "oz").mkdir(parents=True)
    import subprocess
    with patch("audit_core.phases.p0_scoping.provenance_check.run") as m:
        m.return_value = subprocess.CompletedProcess(
            [], 0, stdout=" 1 file changed, 2 insertions(+)\n", stderr="",
        )
        deps = check_vendored_deps(tmp_path)
    assert len(deps) == 1
    assert deps[0].locallyModified is True
    assert "1 file changed" in (deps[0].diffSummary or "")


def test_check_vendored_deps_no_lib(tmp_path: Path) -> None:
    deps = check_vendored_deps(tmp_path)
    assert deps == []


def test_check_vendored_deps_submodule_inspected_from_within(tmp_path: Path) -> None:
    # #896: a lib/ child that is its own work tree (.git present) is a submodule
    # gitlink — `git diff` from the parent shows only the pointer, so it must be
    # inspected from inside via `git status --porcelain`.
    (tmp_path / "lib" / "oz").mkdir(parents=True)
    (tmp_path / "lib" / "oz" / ".git").write_text("gitdir: ../../.git/modules/oz\n")
    import subprocess
    with patch("audit_core.phases.p0_scoping.provenance_check.run") as m:
        m.return_value = subprocess.CompletedProcess(
            [], 0, stdout=" M contracts/Foo.sol\n", stderr="",
        )
        deps = check_vendored_deps(tmp_path)
    assert len(deps) == 1
    assert deps[0].locallyModified is True
    # inspected from *inside* the submodule with a content-level status command
    assert m.call_args.args[0] == ["git", "status", "--porcelain"]
    assert m.call_args.kwargs["cwd"] == tmp_path / "lib" / "oz"


def _write_oz_copy(path: Path, upstream: str, version: str = "4.9.6") -> None:
    """A hand-copied OpenZeppelin source file, header and all."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        "// SPDX-License-Identifier: MIT\n"
        f"// OpenZeppelin Contracts (last updated v{version}) ({upstream})\n\n"
        "pragma solidity ^0.8.20;\n\n"
        f"abstract contract {path.stem} {{}}\n",
    )


def test_source_vendored_deps_reported_without_a_lib_dir(tmp_path: Path) -> None:
    """#3852: a dependency vendored by COPYING its sources into `contracts/`
    was structurally invisible — the whole walk was scoped to `lib/`, so a
    build root holding ~50 hand-copied OpenZeppelin files beside its own
    contracts reported `vendoredDeps: 0` with `degraded: false`, and a reader
    could not tell that apart from a repo that vendors nothing.
    """
    mods = tmp_path / "tron" / "contracts" / "main" / "modules" / "bridge"
    _write_oz_copy(mods / "AccessControlUpgradeable.sol", "access/AccessControl.sol")
    _write_oz_copy(mods / "UUPSUpgradeable.sol", "proxy/utils/UUPSUpgradeable.sol")
    (mods / "Bridge.sol").write_text(
        "// SPDX-License-Identifier: MIT\npragma solidity =0.8.24;\ncontract Bridge {}\n",
    )

    failed: list[str] = []
    deps = check_vendored_deps(tmp_path, degraded=failed)

    assert [d.path for d in deps] == ["tron/contracts/main/modules/bridge"]
    assert "2 source file(s)" in (deps[0].diffSummary or "")
    assert "OpenZeppelin Contracts 4.9.6" in (deps[0].diffSummary or "")
    # No upstream release is on disk, so modification is unverifiable — never
    # guessed, and never allowed to read as "compared, unmodified".
    assert deps[0].locallyModified is False
    assert "UNVERIFIABLE" in (deps[0].diffSummary or "")
    assert failed, "an unverifiable vendored tree must degrade the check"


def test_source_vendored_deps_ignores_first_party_only_tree(tmp_path: Path) -> None:
    """#3852: the header, not the directory, is the evidence — a repo whose
    sources declare no upstream release still reports nothing, so the new
    signal cannot manufacture a vendored dep out of ordinary first-party code.
    """
    src = tmp_path / "contracts"
    src.mkdir()
    (src / "Bridge.sol").write_text("pragma solidity =0.8.24;\ncontract Bridge {}\n")
    failed: list[str] = []
    assert check_vendored_deps(tmp_path, degraded=failed) == []
    assert failed == []


def test_source_vendored_deps_skips_lib_and_node_modules(tmp_path: Path) -> None:
    """#3852: `lib/` is already reported by the submodule/plain-dir walk and
    `node_modules/` is package-manager output — a second entry for either would
    double-count the same tree.
    """
    _write_oz_copy(
        tmp_path / "lib" / "openzeppelin-contracts" / "contracts" / "access" / "A.sol",
        "access/AccessControl.sol",
    )
    _write_oz_copy(
        tmp_path / "node_modules" / "@openzeppelin" / "contracts" / "B.sol",
        "token/ERC20/ERC20.sol",
    )
    import subprocess
    with patch("audit_core.phases.p0_scoping.provenance_check.run") as m:
        m.return_value = subprocess.CompletedProcess([], 0, stdout="", stderr="")
        deps = check_vendored_deps(tmp_path)
    assert [d.path for d in deps] == ["lib/openzeppelin-contracts"]


def test_source_vendored_deps_matches_the_older_header_form(tmp_path: Path) -> None:
    """#3852: OpenZeppelin v4.4-era files say `Contracts v4.4.1 (path)` rather
    than `Contracts (last updated v…) (path)`; both declare a copy.
    """
    src = tmp_path / "contracts"
    src.mkdir()
    (src / "ERC20.sol").write_text(
        "// SPDX-License-Identifier: MIT\n"
        "// OpenZeppelin Contracts v4.4.1 (token/ERC20/ERC20.sol)\n"
        "pragma solidity ^0.8.0;\ncontract ERC20 {}\n",
    )
    deps = check_vendored_deps(tmp_path)
    assert [d.path for d in deps] == ["contracts"]
    assert "OpenZeppelin Contracts 4.4.1" in (deps[0].diffSummary or "")


def test_check_vendored_deps_ignores_hidden(tmp_path: Path) -> None:
    (tmp_path / "lib" / ".git").mkdir(parents=True)
    (tmp_path / "lib" / "real").mkdir(parents=True)
    import subprocess
    with patch("audit_core.phases.p0_scoping.provenance_check.run") as m:
        m.return_value = subprocess.CompletedProcess([], 0, stdout="", stderr="")
        deps = check_vendored_deps(tmp_path)
    assert len(deps) == 1
    assert deps[0].path == "lib/real"


# ── generated files detection ──────────────────────────────────────────────


def test_detect_generated_do_not_edit(tmp_path: Path) -> None:
    _write(
        tmp_path / "src" / "Generated.sol",
        "// DO NOT EDIT - auto-generated\npragma solidity ^0.8.0;\n",
    )
    files = detect_generated_files(tmp_path)
    assert files == ["src/Generated.sol"]


def test_detect_generated_auto_generated(tmp_path: Path) -> None:
    _write(
        tmp_path / "src" / "ABI.sol",
        "// Auto-Generated by codegen\npragma solidity ^0.8.0;\n",
    )
    files = detect_generated_files(tmp_path)
    assert files == ["src/ABI.sol"]


def test_detect_generated_generated_by(tmp_path: Path) -> None:
    _write(
        tmp_path / "contracts" / "Types.sol",
        "/* Generated by protobuf-sol */\npragma solidity ^0.8.0;\n",
    )
    files = detect_generated_files(tmp_path)
    assert files == ["contracts/Types.sol"]


def test_detect_generated_no_markers(tmp_path: Path) -> None:
    _write(
        tmp_path / "src" / "Vault.sol",
        "pragma solidity ^0.8.0;\ncontract Vault {}\n",
    )
    files = detect_generated_files(tmp_path)
    assert files == []


def test_detect_generated_scans_all_source_dirs(tmp_path: Path) -> None:
    # #894: marker lives in contracts/ while src/ also exists — a scan that
    # stopped after the first existing dir (src/) would miss it.
    _write(tmp_path / "src" / "Plain.sol", "contract Plain {}")
    _write(tmp_path / "contracts" / "Gen.sol", "// AUTO-GENERATED\ncontract G {}")
    files = detect_generated_files(tmp_path)
    assert any("Gen.sol" in f for f in files)


def test_is_git_worktree_accepts_dir_and_file(tmp_path: Path) -> None:
    # #893: `.git` is a directory in a normal clone but a gitdir-pointer *file*
    # in a worktree/submodule checkout — both are git working trees.
    clone = tmp_path / "clone"
    (clone / ".git").mkdir(parents=True)
    assert _is_git_worktree(clone) is True

    worktree = tmp_path / "worktree"
    worktree.mkdir()
    (worktree / ".git").write_text("gitdir: /repo/.git/worktrees/wt\n")
    assert _is_git_worktree(worktree) is True

    plain = tmp_path / "plain"
    plain.mkdir()
    assert _is_git_worktree(plain) is False


def test_detect_generated_no_source(tmp_path: Path) -> None:
    files = detect_generated_files(tmp_path)
    assert files == []


def test_detect_generated_scans_nested_build_roots(tmp_path: Path) -> None:
    _write(tmp_path / "packages" / "vault" / "foundry.toml",
           '[profile.default]\nsrc = "src"\n')
    _write(tmp_path / "packages" / "vault" / "src" / "Gen.sol",
           "// AUTO-GENERATED\ncontract Gen {}\n")
    assert detect_generated_files(tmp_path) == ["packages/vault/src/Gen.sol"]


# ── build reproducibility (mocked) ────────────────────────────────────────


def test_build_reproducible_foundry_compiles_not_reproducible(tmp_path: Path) -> None:
    # #1670: a clean compile is not proof of reproducibility — degrade to
    # False with an explanatory note rather than over-claiming True.
    import subprocess
    with patch("audit_core.phases.p0_scoping.provenance_check.which") as w:
        w.return_value = True
        with patch("audit_core.phases.p0_scoping.provenance_check.run") as m:
            m.return_value = subprocess.CompletedProcess([], 0, stdout="ok", stderr="")
            reproducible, note = check_build_reproducible(tmp_path, "foundry")
    assert reproducible is False
    assert "reproducibility not verified" in note


def test_build_reproducible_foundry_fail(tmp_path: Path) -> None:
    import subprocess
    with patch("audit_core.phases.p0_scoping.provenance_check.which") as w:
        w.return_value = True
        with patch("audit_core.phases.p0_scoping.provenance_check.run") as m:
            m.return_value = subprocess.CompletedProcess([], 1, stdout="", stderr="err")
            reproducible, note = check_build_reproducible(tmp_path, "foundry")
    assert reproducible is False
    assert "failed to compile" in note


def test_build_reproducible_hardhat_compiles_not_reproducible(tmp_path: Path) -> None:
    import subprocess
    with patch("audit_core.phases.p0_scoping.provenance_check.which") as w:
        w.return_value = True
        with patch("audit_core.phases.p0_scoping.provenance_check.run") as m:
            m.return_value = subprocess.CompletedProcess([], 0, stdout="ok", stderr="")
            reproducible, note = check_build_reproducible(tmp_path, "hardhat")
    assert reproducible is False
    assert "reproducibility not verified" in note


def test_build_reproducible_skip_tools(tmp_path: Path) -> None:
    reproducible, note = check_build_reproducible(tmp_path, "foundry", skip_tools=True)
    assert reproducible is False
    assert "skipped" in note


def test_build_reproducible_no_tools(tmp_path: Path) -> None:
    with patch("audit_core.phases.p0_scoping.provenance_check.which") as w:
        w.return_value = False
        reproducible, note = check_build_reproducible(tmp_path, "foundry")
    assert reproducible is False
    assert "not verified" in note


def test_build_reproducible_unknown_framework(tmp_path: Path) -> None:
    reproducible, note = check_build_reproducible(tmp_path, "unknown")
    assert reproducible is False
    assert "not verified" in note


# ── orchestrator ────────────────────────────────────────────────────────────


def test_run_provenance_check_no_git(tmp_path: Path) -> None:
    result = run_provenance_check(
        tmp_path, {}, output_dir=tmp_path / "out", skip_tools=True,
    )
    assert isinstance(result, Provenance)
    assert result.commit == ""
    assert result.commitVerified is False
    assert result.submodules == []


def test_run_provenance_check_with_git(tmp_path: Path) -> None:
    (tmp_path / ".git").mkdir()
    _write(tmp_path / "foundry.toml", "[profile.default]")
    _write(tmp_path / "src" / "Vault.sol", "pragma solidity ^0.8.0;")

    scope = {"target": {"commit": "abc123", "framework": "foundry"}}

    # Mock rewritten for #2573: a clean work tree is now part of "verified", so
    # the status probe returns no output (the old blanket mock made it dirty).
    import subprocess

    def mock_run(cmd, **kwargs):
        if "status" in cmd:
            return subprocess.CompletedProcess([], 0, stdout="", stderr="")
        return subprocess.CompletedProcess([], 0, stdout="abc123def456\n", stderr="")

    with patch(
        "audit_core.phases.p0_scoping.provenance_check.run", side_effect=mock_run,
    ):
        result = run_provenance_check(
            tmp_path, scope, output_dir=tmp_path / "out", skip_tools=True,
        )

    assert result.commit == "abc123def456"
    assert result.commitVerified is True


def test_run_provenance_check_commit_mismatch(tmp_path: Path) -> None:
    (tmp_path / ".git").mkdir()
    scope = {"target": {"commit": "zzz999"}}

    import subprocess
    with patch("audit_core.phases.p0_scoping.provenance_check.run") as m:
        m.return_value = subprocess.CompletedProcess(
            [], 0, stdout="abc123\n", stderr="",
        )
        result = run_provenance_check(
            tmp_path, scope, output_dir=tmp_path / "out", skip_tools=True,
        )

    assert result.commitVerified is False


def test_run_provenance_check_with_submodules(tmp_path: Path) -> None:
    (tmp_path / ".git").mkdir()

    import subprocess

    def mock_run(cmd, **kwargs):
        if "submodule" in cmd:
            return subprocess.CompletedProcess(
                [], 0,
                stdout=" abc123 lib/oz (v5)\n",
                stderr="",
            )
        if "diff" in cmd:
            return subprocess.CompletedProcess([], 0, stdout="", stderr="")
        return subprocess.CompletedProcess([], 0, stdout="abc123\n", stderr="")

    with patch("audit_core.phases.p0_scoping.provenance_check.run", side_effect=mock_run):
        result = run_provenance_check(
            tmp_path, {}, output_dir=tmp_path / "out", skip_tools=True,
        )

    assert len(result.submodules) == 1
    assert result.submodules[0].path == "lib/oz"


def test_run_provenance_check_generated_files(tmp_path: Path) -> None:
    _write(
        tmp_path / "src" / "Generated.sol",
        "// DO NOT EDIT\npragma solidity ^0.8.0;\n",
    )
    result = run_provenance_check(
        tmp_path, {}, output_dir=tmp_path / "out", skip_tools=True,
    )
    assert result.generatedFiles == ["src/Generated.sol"]


def test_run_provenance_check_to_dict(tmp_path: Path) -> None:
    result = run_provenance_check(
        tmp_path, {}, output_dir=tmp_path / "out", skip_tools=True,
    )
    d = result.to_dict()
    assert isinstance(d, dict)
    assert "commit" in d
    assert "commitVerified" in d
    assert "submodules" in d
    assert "vendoredDeps" in d
    assert "generatedFiles" in d
    assert "buildReproducible" in d


def test_run_provenance_check_auto_detect_framework(tmp_path: Path) -> None:
    _write(tmp_path / "foundry.toml", "[profile.default]")
    result = run_provenance_check(
        tmp_path, {}, output_dir=tmp_path / "out", skip_tools=True,
    )
    assert isinstance(result, Provenance)


def test_run_provenance_check_empty_scope(tmp_path: Path) -> None:
    result = run_provenance_check(
        tmp_path, {}, output_dir=tmp_path / "out", skip_tools=True,
    )
    assert result.commit == ""
    assert result.buildReproducible is False


# ── deployed bytecode verification ─────────────────────────────────────────


def test_has_deployment_addresses_empty() -> None:
    assert _has_deployment_addresses({}) is False
    assert _has_deployment_addresses({"chains": []}) is False
    assert _has_deployment_addresses({"chains": [{"name": "Ethereum"}]}) is False
    assert _has_deployment_addresses({"chains": [{"addresses": {}}]}) is False


def test_has_deployment_addresses_present() -> None:
    scope = {"chains": [{"name": "Ethereum", "addresses": {"Vault": "0xabc"}}]}
    assert _has_deployment_addresses(scope) is True


def test_verify_no_addresses_source_only(tmp_path: Path) -> None:
    """No addresses → source-only audit note."""
    matched, notes = verify_deployed_bytecode(tmp_path, {}, "foundry")
    assert matched is False
    assert "Source-only audit" in notes


def test_verify_skip_tools(tmp_path: Path) -> None:
    scope = {"chains": [{"addresses": {"V": "0x1"}}]}
    matched, notes = verify_deployed_bytecode(
        tmp_path, scope, "foundry", skip_tools=True,
    )
    assert matched is False
    assert "skipped" in notes


def test_verify_evm_no_cast(tmp_path: Path) -> None:
    scope = {"chains": [{"name": "Ethereum", "addresses": {"V": "0x1"}, "rpcUrl": "https://rpc.example.com"}]}
    with patch("audit_core.phases.p0_scoping.provenance_check.which", return_value=False):
        matched, notes = verify_deployed_bytecode(tmp_path, scope, "foundry")
    assert matched is False
    assert "cast not found" in notes


def test_verify_evm_no_rpc(tmp_path: Path) -> None:
    scope = {"chains": [{"name": "Ethereum", "addresses": {"V": "0x1"}}]}
    with patch("audit_core.phases.p0_scoping.provenance_check.which", return_value=True):
        matched, notes = verify_deployed_bytecode(tmp_path, scope, "foundry")
    assert matched is False
    assert "rpcUrl" in notes


def test_verify_evm_bytecode_retrieved_not_matched(tmp_path: Path) -> None:
    # #1670: retrieving on-chain bytecode is not a *match* — with no local
    # reference artifact to diff against, matched must stay False with a note.
    #
    # #3395 made the comparison possible, so this case narrowed from "we can
    # never diff" to "this run had nothing to diff against", and the note it
    # emits changed from "match not verified" to a sentence naming the build
    # command that would fix it. The assertion tracks the new wording; the
    # property under test is unchanged, and it is the load-bearing one: with a
    # local artifact absent, `matched` is False and the note says NOT compared,
    # so "retrieved" can still never read as "matched".
    import subprocess
    scope = {
        "chains": [{
            "name": "Ethereum",
            "addresses": {"Vault": "0xabc"},
            "rpcUrl": "https://rpc.example.com",
        }],
    }
    with patch("audit_core.phases.p0_scoping.provenance_check.which", return_value=True):
        with patch("audit_core.phases.p0_scoping.provenance_check.run") as m:
            m.return_value = subprocess.CompletedProcess(
                [], 0, stdout="0x6080604052...\n", stderr="",
            )
            matched, notes = verify_deployed_bytecode(tmp_path, scope, "foundry")
    assert matched is False
    assert "retrieved" in notes
    assert "NOT compared" in notes
    assert "forge build" in notes


def test_verify_evm_empty_bytecode(tmp_path: Path) -> None:
    import subprocess
    scope = {
        "chains": [{
            "name": "Ethereum",
            "addresses": {"Vault": "0xabc"},
            "rpcUrl": "https://rpc.example.com",
        }],
    }
    with patch("audit_core.phases.p0_scoping.provenance_check.which", return_value=True):
        with patch("audit_core.phases.p0_scoping.provenance_check.run") as m:
            m.return_value = subprocess.CompletedProcess(
                [], 0, stdout="0x\n", stderr="",
            )
            matched, notes = verify_deployed_bytecode(tmp_path, scope, "foundry")
    assert matched is False
    assert "No deployed bytecode" in notes


def test_verify_soroban_no_stellar_cli(tmp_path: Path) -> None:
    scope = {"chains": [{"name": "Stellar", "addresses": {"Endpoint": "CABC..."}}]}
    with patch("audit_core.phases.p0_scoping.provenance_check.which", return_value=False):
        matched, notes = verify_deployed_bytecode(tmp_path, scope, "soroban")
    assert matched is False
    assert "stellar-cli not found" in notes


def test_verify_soroban_contract_found(tmp_path: Path) -> None:
    import subprocess
    scope = {"chains": [{"name": "Stellar", "addresses": {"Endpoint": "CABC..."}}]}

    def mock_which(name):
        return name == "stellar"

    with patch("audit_core.phases.p0_scoping.provenance_check.which", side_effect=mock_which):
        with patch("audit_core.phases.p0_scoping.provenance_check.run") as m:
            m.return_value = subprocess.CompletedProcess(
                [], 0, stdout="contract info...\n", stderr="",
            )
            matched, notes = verify_deployed_bytecode(tmp_path, scope, "soroban")
    # #1670: contract info retrieved, but with no local artifact to compare a
    # match cannot be confirmed — matched stays False with an explanatory note.
    assert matched is False
    assert "retrieved" in notes
    assert "match not verified" in notes


# ── build reproducibility: Soroban ─────────────────────────────────────────


def test_build_reproducible_soroban_stellar(tmp_path: Path) -> None:
    import subprocess

    def mock_which(name):
        return name == "stellar"

    with patch("audit_core.phases.p0_scoping.provenance_check.which", side_effect=mock_which):
        with patch("audit_core.phases.p0_scoping.provenance_check.run") as m:
            m.return_value = subprocess.CompletedProcess([], 0, stdout="ok", stderr="")
            reproducible, note = check_build_reproducible(tmp_path, "soroban")
    assert reproducible is False
    assert "reproducibility not verified" in note


def test_build_reproducible_soroban_cargo_fallback(tmp_path: Path) -> None:
    import subprocess

    def mock_which(name):
        return name == "cargo"

    with patch("audit_core.phases.p0_scoping.provenance_check.which", side_effect=mock_which):
        with patch("audit_core.phases.p0_scoping.provenance_check.run") as m:
            m.return_value = subprocess.CompletedProcess([], 0, stdout="ok", stderr="")
            reproducible, note = check_build_reproducible(tmp_path, "soroban")
    assert reproducible is False
    assert "reproducibility not verified" in note


def test_build_reproducible_soroban_no_tools(tmp_path: Path) -> None:
    with patch("audit_core.phases.p0_scoping.provenance_check.which", return_value=False):
        reproducible, note = check_build_reproducible(tmp_path, "soroban")
    assert reproducible is False
    assert "not verified" in note


# ── orchestrator with bytecode verification ────────────────────────────────


def test_run_provenance_source_only_notes(tmp_path: Path) -> None:
    """Source-only audit should set deployedBytecodeMatch=False with explanation."""
    result = run_provenance_check(
        tmp_path, {}, output_dir=tmp_path / "out", skip_tools=True,
    )
    assert result.deployedBytecodeMatch is False
    assert "source-only" in result.notes.lower() or "skipped" in result.notes.lower()


# ── #1750 Medium 1 — commitVerified must not over-claim ──────────────────────


def test_provenance_new_fields_defaults() -> None:
    p = Provenance()
    assert p.commitVerificationStatus == "not-checked"
    assert p.degraded is False
    assert p.completeness == 1.0


def test_commit_status_three_state() -> None:
    # not-checked: no client-pinned commit to check against
    assert _commit_status("", "abcdef", False) == "not-checked"
    assert _commit_status("", "", False) == "not-checked"
    # verified: pinned commit matched HEAD
    assert _commit_status("abc", "abcdef123", True) == "verified"
    # unverified: pinned commit but mismatch, or HEAD unresolved
    assert _commit_status("zzz", "abcdef123", False) == "unverified"
    assert _commit_status("abc", "", False) == "unverified"


def test_run_provenance_commit_not_over_claimed_without_pinned_commit(
    tmp_path: Path,
) -> None:
    # #1750: with no client-pinned commit, nothing was verified — commitVerified
    # must be the safe False (previously True) and the status must say so.
    (tmp_path / ".git").mkdir()
    import subprocess

    def mock_run(cmd, **kwargs):
        if "submodule" in cmd:
            return subprocess.CompletedProcess([], 0, stdout="", stderr="")
        return subprocess.CompletedProcess([], 0, stdout="deadbeef\n", stderr="")

    with patch("audit_core.phases.p0_scoping.provenance_check.which", return_value=True):
        with patch(
            "audit_core.phases.p0_scoping.provenance_check.run", side_effect=mock_run,
        ):
            result = run_provenance_check(
                tmp_path, {}, output_dir=tmp_path / "out", skip_tools=True,
            )

    assert result.commit == "deadbeef"
    assert result.commitVerified is False
    assert result.commitVerificationStatus == "not-checked"


def test_run_provenance_commit_verified_status(tmp_path: Path) -> None:
    (tmp_path / ".git").mkdir()
    scope = {"target": {"commit": "abc123"}}
    import subprocess

    # `status` added to the clean branch for #2573 — verification now requires a
    # clean work tree as well as a matching HEAD.
    def mock_run(cmd, **kwargs):
        if "submodule" in cmd or "status" in cmd:
            return subprocess.CompletedProcess([], 0, stdout="", stderr="")
        return subprocess.CompletedProcess([], 0, stdout="abc123def\n", stderr="")

    with patch("audit_core.phases.p0_scoping.provenance_check.which", return_value=True):
        with patch(
            "audit_core.phases.p0_scoping.provenance_check.run", side_effect=mock_run,
        ):
            result = run_provenance_check(
                tmp_path, scope, output_dir=tmp_path / "out", skip_tools=True,
            )

    assert result.commitVerified is True
    assert result.commitVerificationStatus == "verified"


# ── #1750 Medium 2 — malformed/untrusted scope.json must not crash ───────────


def test_has_deployment_addresses_malformed_no_crash() -> None:
    # Valid-JSON-but-malformed shapes read from the untrusted target repo.
    assert _has_deployment_addresses({"chains": None}) is False
    assert _has_deployment_addresses({"target": None}) is False
    assert _has_deployment_addresses({"chains": [None]}) is False
    assert _has_deployment_addresses({"chains": "nope"}) is False
    assert _has_deployment_addresses({"chains": [{"addresses": None}]}) is False
    assert _has_deployment_addresses([]) is False  # non-dict top-level


def test_verify_deployed_bytecode_malformed_scope_no_crash(tmp_path: Path) -> None:
    matched, notes = verify_deployed_bytecode(tmp_path, {"chains": None}, "foundry")
    assert matched is False
    assert "Source-only" in notes
    # non-dict chain entries are tolerated (no addresses → source-only)
    matched, notes = verify_deployed_bytecode(
        tmp_path, {"chains": [None, "x"]}, "foundry",
    )
    assert matched is False


def test_run_provenance_malformed_scope_target_null_no_crash(tmp_path: Path) -> None:
    # {"target": null} → the old `scope.get("target", {}).get(...)` raised
    # AttributeError (the present key returns None). Must degrade, not crash.
    result = run_provenance_check(
        tmp_path, {"target": None}, output_dir=tmp_path / "out", skip_tools=True,
    )
    assert isinstance(result, Provenance)
    assert result.commit == ""


def test_run_provenance_non_dict_scope_no_crash(tmp_path: Path) -> None:
    # A scope.json that was a JSON list / string rather than an object.
    result = run_provenance_check(
        tmp_path, [], output_dir=tmp_path / "out", skip_tools=True,  # type: ignore[arg-type]
    )
    assert isinstance(result, Provenance)


# ── #1750 Medium 3 — degraded / "couldn't-check ≠ clean" signal ──────────────


def test_run_provenance_degraded_when_no_git(tmp_path: Path) -> None:
    result = run_provenance_check(
        tmp_path, {}, output_dir=tmp_path / "out", skip_tools=True,
    )
    assert result.degraded is True
    assert result.completeness == 0.0
    assert "not a git worktree" in result.notes


def test_run_provenance_degraded_when_git_binary_absent(tmp_path: Path) -> None:
    # .git present but the git binary is not on PATH → git provenance is UNKNOWN,
    # not verified-clean.
    (tmp_path / ".git").mkdir()
    import subprocess

    with patch("audit_core.phases.p0_scoping.provenance_check.which", return_value=False):
        with patch("audit_core.phases.p0_scoping.provenance_check.run") as m:
            m.return_value = subprocess.CompletedProcess(
                [], 127, stdout="", stderr="git: not found",
            )
            result = run_provenance_check(
                tmp_path,
                {"target": {"commit": "abc"}},
                output_dir=tmp_path / "out",
                skip_tools=True,
            )

    assert result.degraded is True
    assert result.completeness == 0.0
    assert "git binary not found" in result.notes


def test_run_provenance_degraded_on_submodule_command_failure(tmp_path: Path) -> None:
    # git available, but `git submodule status` times out (rc 124) → the empty
    # submodule list must be flagged degraded rather than read as "clean".
    (tmp_path / ".git").mkdir()
    import subprocess

    def mock_run(cmd, **kwargs):
        if "submodule" in cmd:
            return subprocess.CompletedProcess([], 124, stdout="", stderr="timed out")
        return subprocess.CompletedProcess([], 0, stdout="abc123\n", stderr="")

    with patch("audit_core.phases.p0_scoping.provenance_check.which", return_value=True):
        with patch(
            "audit_core.phases.p0_scoping.provenance_check.run", side_effect=mock_run,
        ):
            result = run_provenance_check(
                tmp_path, {}, output_dir=tmp_path / "out", skip_tools=True,
            )

    assert result.degraded is True
    assert result.completeness < 1.0
    assert "submodule" in result.notes.lower()


def test_run_provenance_not_degraded_on_clean_git(tmp_path: Path) -> None:
    (tmp_path / ".git").mkdir()
    scope = {"target": {"commit": "abc123"}}
    import subprocess

    def mock_run(cmd, **kwargs):
        if "submodule" in cmd:
            return subprocess.CompletedProcess([], 0, stdout="", stderr="")
        return subprocess.CompletedProcess([], 0, stdout="abc123def\n", stderr="")

    with patch("audit_core.phases.p0_scoping.provenance_check.which", return_value=True):
        with patch(
            "audit_core.phases.p0_scoping.provenance_check.run", side_effect=mock_run,
        ):
            result = run_provenance_check(
                tmp_path, scope, output_dir=tmp_path / "out", skip_tools=True,
            )

    assert result.degraded is False
    assert result.completeness == 1.0


def test_verify_submodules_reports_command_failure_to_sink(tmp_path: Path) -> None:
    import subprocess
    with patch("audit_core.phases.p0_scoping.provenance_check.run") as m:
        m.return_value = subprocess.CompletedProcess([], 124, stdout="", stderr="")
        failed: list[str] = []
        entries = verify_submodules(tmp_path, degraded=failed)
    assert entries == []
    assert failed  # rc 124 (timeout) recorded as a degradation reason
    # rc 0 with no output is "no submodules", NOT a degradation
    with patch("audit_core.phases.p0_scoping.provenance_check.run") as m:
        m.return_value = subprocess.CompletedProcess([], 0, stdout="", stderr="")
        clean: list[str] = []
        verify_submodules(tmp_path, degraded=clean)
    assert clean == []


# ── #1750 Low 1 — cast argument-injection hardening (`--` separator) ─────────


def test_verify_evm_address_passed_after_separator(tmp_path: Path) -> None:
    import subprocess
    scope = {
        "chains": [{
            "name": "Ethereum",
            "addresses": {"V": "0xabc"},
            "rpcUrl": "https://rpc.example",
        }],
    }
    with patch("audit_core.phases.p0_scoping.provenance_check.which", return_value=True):
        with patch("audit_core.phases.p0_scoping.provenance_check.run") as m:
            m.return_value = subprocess.CompletedProcess(
                [], 0, stdout="0x6080\n", stderr="",
            )
            verify_deployed_bytecode(tmp_path, scope, "foundry")
    cmd = m.call_args.args[0]
    assert "--" in cmd
    assert cmd.index("--") < cmd.index("0xabc")
    assert cmd.index("--rpc-url") < cmd.index("--")


# ── #1750 Low 2 — non-UTF-8 tool output must degrade, not crash ──────────────


def test_run_wrapper_tolerates_non_utf8_output(tmp_path: Path) -> None:
    with patch("audit_core.phases.p0_scoping.provenance_check.run") as m:
        m.side_effect = UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid start byte")
        result = _run(["git", "status", "--porcelain"], cwd=tmp_path, timeout=5)
    assert result.returncode != 0
    assert result.stdout == ""


def test_check_vendored_deps_non_utf8_degrades(tmp_path: Path) -> None:
    (tmp_path / "lib" / "oz").mkdir(parents=True)
    with patch("audit_core.phases.p0_scoping.provenance_check.run") as m:
        m.side_effect = UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid start byte")
        failed: list[str] = []
        deps = check_vendored_deps(tmp_path, degraded=failed)
    assert len(deps) == 1
    assert deps[0].locallyModified is False  # not silently "clean"
    assert failed  # degradation recorded


# ── #1750 Low 3 — all chains processed; header-only generated-file scan ──────


def test_verify_evm_processes_all_chains(tmp_path: Path) -> None:
    # Old code returned after the first chain-with-addresses; every chain must be
    # queried and its outcome aggregated.
    import subprocess
    scope = {
        "chains": [
            {"name": "Ethereum", "addresses": {"V": "0x1"}, "rpcUrl": "https://eth"},
            {"name": "Polygon", "addresses": {"V": "0x2"}, "rpcUrl": "https://poly"},
        ],
    }
    with patch("audit_core.phases.p0_scoping.provenance_check.which", return_value=True):
        with patch("audit_core.phases.p0_scoping.provenance_check.run") as m:
            m.return_value = subprocess.CompletedProcess(
                [], 0, stdout="0x6080\n", stderr="",
            )
            matched, notes = verify_deployed_bytecode(tmp_path, scope, "foundry")
    assert matched is False
    assert "Ethereum" in notes
    assert "Polygon" in notes
    assert m.call_count >= 2


def test_detect_generated_only_reads_header(tmp_path: Path) -> None:
    # The marker beyond the first 5 lines is outside the scanned header window,
    # so it is not flagged (the code now actually reads only the header).
    _write(
        tmp_path / "src" / "Deep.sol",
        "// 1\n// 2\n// 3\n// 4\n// 5\n// DO NOT EDIT\ncontract D {}\n",
    )
    assert detect_generated_files(tmp_path) == []


# ── regression: pinned-commit whitespace + soroban workspace (phase-0 review) ──


def test_verify_commit_tolerates_whitespace_in_expected(tmp_path: Path) -> None:
    # A pinned commit carrying a trailing newline/space in scope.json must still
    # verify against a HEAD that genuinely matches — expected is stripped like
    # the resolved HEAD is.
    # Mock rewritten for #2573: the clean-work-tree probe must return empty
    # output, otherwise the (unrelated) whitespace assertion would fail on a
    # tree the mock made look dirty.
    head = "a" * 40
    proc = type("P", (), {"returncode": 0, "stdout": head + "\n", "stderr": ""})()
    clean = type("P", (), {"returncode": 0, "stdout": "", "stderr": ""})()

    def mock_run(cmd, **kwargs):
        return clean if "status" in cmd else proc

    with patch(
        "audit_core.phases.p0_scoping.provenance_check._run", side_effect=mock_run,
    ):
        verified, actual = verify_commit(tmp_path, "  " + head + "  \n")
    assert verified is True
    assert actual == head


def test_commit_status_whitespace_pin_is_not_checked() -> None:
    assert _commit_status("   ", "abc", False) == "not-checked"


def test_find_soroban_workspace_keeps_build_target_member(tmp_path: Path) -> None:
    from audit_core.phases.p0_scoping.provenance_check import _find_soroban_workspace
    member = tmp_path / "contracts" / "build-target"
    _write(member / "Cargo.toml",
           '[package]\nname = "x"\n[dependencies]\nsoroban-sdk = "20"\n')
    # A member dir merely ENDING in "target" must not be skipped as a build dir.
    assert _find_soroban_workspace(tmp_path) == member


# ── #2573 — a dirty work tree must never read as "verified" ──────────────────


def test_verify_commit_rejects_dirty_worktree(tmp_path: Path) -> None:
    # HEAD matched the client's pinned SHA but the tracked source had been
    # modified in place (a backdoored src/Vault.sol), and the check reported
    # commitVerified=True — an affirmative false claim that the audited bytes
    # are the pinned commit. (#2573)
    import subprocess
    head = "abc123def456"

    def mock_run(cmd, **kwargs):
        if "status" in cmd:
            return subprocess.CompletedProcess(
                [], 0, stdout=" M src/Vault.sol\n", stderr="",
            )
        return subprocess.CompletedProcess([], 0, stdout=head + "\n", stderr="")

    dirty: list[str] = []
    with patch(
        "audit_core.phases.p0_scoping.provenance_check.run", side_effect=mock_run,
    ) as m:
        verified, actual = verify_commit(tmp_path, head, dirty=dirty)
    assert verified is False
    assert actual == head
    assert dirty == ["src/Vault.sol"]
    # Untracked files are now visible so an untracked audited source cannot hide
    # behind `-uno`; irrelevant framework output is filtered after status read.
    status_cmd = [c.args[0] for c in m.call_args_list if "status" in c.args[0]][0]
    assert "--untracked-files=all" in status_cmd


def test_verify_commit_rejects_untracked_audited_source(tmp_path: Path) -> None:
    import subprocess
    head = "abc123def456"

    def mock_run(cmd, **kwargs):
        if "status" in cmd:
            return subprocess.CompletedProcess(
                [], 0, stdout="?? src/NewVault.sol\n?? audit-output/scope.json\n",
                stderr="")
        return subprocess.CompletedProcess([], 0, stdout=head + "\n", stderr="")

    dirty: list[str] = []
    with patch(
        "audit_core.phases.p0_scoping.provenance_check.run", side_effect=mock_run,
    ):
        verified, _ = verify_commit(
            tmp_path, head, dirty=dirty, audited_paths=["src/NewVault.sol"])

    assert verified is False
    assert dirty == ["src/NewVault.sol"]


def test_verify_commit_ignores_untracked_framework_output(tmp_path: Path) -> None:
    import subprocess
    head = "abc123def456"

    def mock_run(cmd, **kwargs):
        if "status" in cmd:
            return subprocess.CompletedProcess(
                [], 0, stdout="?? audit-output/p0_scoping/scope.json\n", stderr="")
        return subprocess.CompletedProcess([], 0, stdout=head + "\n", stderr="")

    with patch(
        "audit_core.phases.p0_scoping.provenance_check.run", side_effect=mock_run,
    ):
        verified, _ = verify_commit(
            tmp_path, head, audited_paths=["src/Vault.sol"])
    assert verified is True


def test_verify_commit_unreadable_status_is_not_verified(tmp_path: Path) -> None:
    # `git status` could not run (rc 127), so work-tree cleanliness is UNKNOWN —
    # "couldn't check" must not collapse to a verified commit. (#2573)
    import subprocess
    head = "abc123def456"

    def mock_run(cmd, **kwargs):
        if "status" in cmd:
            return subprocess.CompletedProcess([], 127, stdout="", stderr="no git")
        return subprocess.CompletedProcess([], 0, stdout=head + "\n", stderr="")

    degraded: list[str] = []
    with patch(
        "audit_core.phases.p0_scoping.provenance_check.run", side_effect=mock_run,
    ):
        verified, actual = verify_commit(tmp_path, head, degraded=degraded)
    assert verified is False
    assert actual == head
    assert degraded


def test_run_provenance_dirty_worktree_reported(tmp_path: Path) -> None:
    # End to end: a target whose tracked source differs from the pinned commit
    # was reported as commitVerified=True / status "verified" with no note, so
    # the report asserted the audited bytes were the client's commit. (#2573)
    (tmp_path / ".git").mkdir()
    import subprocess
    head = "abc123def456"

    def mock_run(cmd, **kwargs):
        if "submodule" in cmd:
            return subprocess.CompletedProcess([], 0, stdout="", stderr="")
        if "status" in cmd:
            return subprocess.CompletedProcess(
                [], 0, stdout=" M src/Vault.sol\n", stderr="",
            )
        return subprocess.CompletedProcess([], 0, stdout=head + "\n", stderr="")

    with patch("audit_core.phases.p0_scoping.provenance_check.which", return_value=True):
        with patch(
            "audit_core.phases.p0_scoping.provenance_check.run", side_effect=mock_run,
        ):
            result = run_provenance_check(
                tmp_path,
                {"target": {"commit": head}},
                output_dir=tmp_path / "out",
                skip_tools=True,
            )

    assert result.commitVerified is False
    assert result.commitVerificationStatus == "unverified"
    assert "WORKING TREE DIRTY" in result.notes
    assert "src/Vault.sol" in result.notes


# ── #2719 — a commit-pin mismatch must be visible in the artifact ────────────


def test_run_provenance_commit_mismatch_note(tmp_path: Path) -> None:
    # A pin mismatch — the strongest provenance failure this module detects —
    # produced no note at all, so the artifact (and the rendered report, which
    # collapses the three-state status to Verified: Yes/No) was identical to a
    # run where the client pinned nothing. (#2719)
    (tmp_path / ".git").mkdir()
    import subprocess
    pinned = "1" * 40

    def mock_run(cmd, **kwargs):
        if "submodule" in cmd or "status" in cmd:
            return subprocess.CompletedProcess([], 0, stdout="", stderr="")
        return subprocess.CompletedProcess([], 0, stdout="c157868abc\n", stderr="")

    with patch("audit_core.phases.p0_scoping.provenance_check.which", return_value=True):
        with patch(
            "audit_core.phases.p0_scoping.provenance_check.run", side_effect=mock_run,
        ):
            mismatch = run_provenance_check(
                tmp_path,
                {"target": {"commit": pinned}},
                output_dir=tmp_path / "out",
                skip_tools=True,
            )
            no_pin = run_provenance_check(
                tmp_path, {}, output_dir=tmp_path / "out", skip_tools=True,
            )

    assert mismatch.commitVerificationStatus == "unverified"
    assert "COMMIT MISMATCH" in mismatch.notes
    assert pinned in mismatch.notes
    assert "c157868abc" in mismatch.notes
    # the two runs must no longer be indistinguishable
    assert no_pin.notes != mismatch.notes
    assert "COMMIT MISMATCH" not in no_pin.notes


# ── #2714 — a build that never ran is not a build that failed to compile ─────


def test_build_reproducible_timeout_not_a_compile_failure(tmp_path: Path) -> None:
    # rc 124 is the runner's timeout, not a compiler verdict; reporting "build
    # failed to compile" told the client their source does not compile when a
    # cold `forge build` merely exceeded the 120s budget. (#2714)
    import subprocess
    with patch("audit_core.phases.p0_scoping.provenance_check.which", return_value=True):
        with patch("audit_core.phases.p0_scoping.provenance_check.run") as m:
            m.return_value = subprocess.CompletedProcess(
                [], 124, stdout="", stderr="timed out",
            )
            reproducible, note = check_build_reproducible(tmp_path, "foundry")
    assert reproducible is False
    assert "timed out" in note
    assert "not verified" in note
    assert "failed to compile" not in note


def test_build_reproducible_unrunnable_toolchain_not_a_compile_failure(
    tmp_path: Path,
) -> None:
    # rc 127 (binary vanished between `which` and the run) and rc 126 (output
    # was not decodable) mean no compile verdict was produced. (#2714)
    import subprocess
    for rc in (126, 127):
        with patch(
            "audit_core.phases.p0_scoping.provenance_check.which", return_value=True,
        ):
            with patch("audit_core.phases.p0_scoping.provenance_check.run") as m:
                m.return_value = subprocess.CompletedProcess([], rc, stdout="", stderr="")
                reproducible, note = check_build_reproducible(tmp_path, "hardhat")
        assert reproducible is False
        assert "could not be executed" in note
        assert "failed to compile" not in note


# ── #2574 — an unreachable RPC is an unknown, not "nothing is deployed" ──────


def test_verify_evm_fetch_failure_is_unknown_not_absent(tmp_path: Path) -> None:
    # `cast` exited non-zero (unreachable RPC / timeout / vanished binary) with
    # empty stdout, and the empty output was reported as the factual claim "No
    # deployed bytecode at <addr>" — an assertion about chain state derived from
    # a command that never answered. (#2574)
    import subprocess
    scope = {
        "chains": [{
            "name": "Ethereum",
            "addresses": {"Vault": "0xdeadbeef"},
            "rpcUrl": "https://rpc.example",
        }],
    }
    for rc in (1, 124, 127):
        with patch(
            "audit_core.phases.p0_scoping.provenance_check.which", return_value=True,
        ):
            with patch("audit_core.phases.p0_scoping.provenance_check.run") as m:
                m.return_value = subprocess.CompletedProcess(
                    [], rc, stdout="", stderr="connection refused",
                )
                matched, notes = verify_deployed_bytecode(tmp_path, scope, "foundry")
        assert matched is False
        assert "Could not fetch bytecode" in notes
        assert f"cast exited {rc}" in notes
        assert "No deployed bytecode" not in notes


# ── #3016 — a vendored dir with no reference is unverifiable, not clean ──────


def test_check_vendored_deps_plain_dir_not_reported_clean(tmp_path: Path) -> None:
    # A plain vendored dir was diffed against the index, which is empty by
    # construction in a freshly cloned audit target — so a heavily modified
    # vendored dependency was recorded as locallyModified=False with no
    # degradation, a false clean in an integrity check. (#3016)
    (tmp_path / "lib" / "solmate").mkdir(parents=True)
    import subprocess
    with patch("audit_core.phases.p0_scoping.provenance_check.run") as m:
        m.return_value = subprocess.CompletedProcess([], 0, stdout="", stderr="")
        failed: list[str] = []
        deps = check_vendored_deps(tmp_path, degraded=failed)
    assert len(deps) == 1
    assert "UNVERIFIABLE" in (deps[0].diffSummary or "")
    assert any("lib/solmate" in reason for reason in failed)
    # working-tree status (which can still *prove* modification), not a
    # diff against the index
    assert m.call_args.args[0][:3] == ["git", "status", "--porcelain"]


def test_run_provenance_plain_vendored_dep_degrades(tmp_path: Path) -> None:
    # The orchestrator logged "vendored deps: 1 (none modified)" and emitted
    # degraded=False / completeness=1.0 for a dependency whose integrity was
    # never established. (#3016)
    (tmp_path / ".git").mkdir()
    (tmp_path / "lib" / "solmate").mkdir(parents=True)
    import subprocess

    def mock_run(cmd, **kwargs):
        if "rev-parse" in cmd:
            return subprocess.CompletedProcess([], 0, stdout="abc123\n", stderr="")
        return subprocess.CompletedProcess([], 0, stdout="", stderr="")

    with patch("audit_core.phases.p0_scoping.provenance_check.which", return_value=True):
        with patch(
            "audit_core.phases.p0_scoping.provenance_check.run", side_effect=mock_run,
        ):
            result = run_provenance_check(
                tmp_path, {}, output_dir=tmp_path / "out", skip_tools=True,
            )

    assert result.degraded is True
    assert result.completeness < 1.0
    assert "lib/solmate" in result.notes


def test_check_vendored_deps_plain_dir_modification_still_detected(
    tmp_path: Path,
) -> None:
    # The unverifiable path must not swallow a real positive: non-empty status
    # output still means the vendored dep was locally modified. (#3016)
    (tmp_path / "lib" / "solmate").mkdir(parents=True)
    import subprocess
    with patch("audit_core.phases.p0_scoping.provenance_check.run") as m:
        m.return_value = subprocess.CompletedProcess(
            [], 0, stdout=" M lib/solmate/ERC20.sol\n", stderr="",
        )
        deps = check_vendored_deps(tmp_path)
    assert deps[0].locallyModified is True
    assert "ERC20.sol" in (deps[0].diffSummary or "")


# ── #3019 — submodule paths may contain spaces ──────────────────────────────


def test_verify_submodules_path_with_spaces(tmp_path: Path) -> None:
    # Whitespace-splitting the status line truncated "lib/my dep" to "lib/my",
    # attributing the pin verdict to a path that does not exist and hiding the
    # real submodule from any consumer keying on submodules[].path. (#3019)
    import subprocess
    with patch("audit_core.phases.p0_scoping.provenance_check.run") as m:
        m.return_value = subprocess.CompletedProcess(
            [], 0,
            stdout=(
                " abc123 lib/my dep (v5)\n"
                " abc124 lib/ok\n"
                "+def456 lib/other dep (heads/main)\n"
            ),
            stderr="",
        )
        entries = verify_submodules(tmp_path)
    by_path = {e.path: e for e in entries}
    assert set(by_path) == {"lib/my dep", "lib/ok", "lib/other dep"}
    assert by_path["lib/my dep"].pinnedTo == "abc123"
    assert by_path["lib/my dep"].verified is True
    assert by_path["lib/other dep"].verified is False


# ── #3697 — the diffyscan invocation p0 shares with p1 ──────────────────────


class TestDiffyscanInvocationP0:
    """#3697: ``["diffyscan", "--config", path]`` is an argv no released
    diffyscan accepts — the config path is positional. p0's copy of the defect
    degraded honestly (an argparse usage error carries no verdict marker, so
    the parse said ``undetermined``), but the ground-truth question "is the
    source I audited what is deployed?" got a second opinion from a tool that
    exited before reading its config."""

    @staticmethod
    def _cp(returncode: int, stdout: str = "", stderr: str = ""):
        import subprocess
        return subprocess.CompletedProcess([], returncode, stdout, stderr)

    def test_config_is_passed_positionally(self, tmp_path: Path) -> None:
        from audit_core.phases.p0_scoping import provenance_check as pc

        seen: list[list[str]] = []

        def _fake_run(cmd, cwd=None, timeout=None, **kwargs):
            seen.append(list(cmd))
            return self._cp(0, "fully matched")

        with (
            patch.object(pc, "which", lambda name: True),
            patch.object(pc, "_run", _fake_run),
        ):
            verdict, _ = pc._run_diffyscan_p0(
                tmp_path, "0xAAA", "https://rpc.example", None,
            )
        assert verdict == "match"
        assert len(seen) == 1
        assert "--config" not in seen[0]
        assert seen[0][-1].endswith(".json")

    def test_a_crash_is_undetermined_with_the_real_reason(self, tmp_path: Path) -> None:
        from audit_core.phases.p0_scoping import provenance_check as pc

        usage = (
            "usage: diffyscan [-h] [--version] [--yes] [path]\n"
            "diffyscan: error: unrecognized arguments: --config\n"
        )
        with (
            patch.object(pc, "which", lambda name: True),
            patch.object(pc, "_run", lambda *a, **k: self._cp(2, "", usage)),
        ):
            verdict, evidence = pc._run_diffyscan_p0(
                tmp_path, "0xAAA", "https://rpc.example", None,
            )
        assert verdict == "undetermined"
        assert "did not run to completion" in evidence
        assert "unrecognized arguments" in evidence

    def test_a_mismatch_exit_code_keeps_the_mismatch_verdict(self, tmp_path: Path) -> None:
        # diffyscan exits non-zero on a real mismatch; the crash-reporting path
        # must never overwrite that with "did not run".
        from audit_core.phases.p0_scoping import provenance_check as pc

        with (
            patch.object(pc, "which", lambda name: True),
            patch.object(
                pc, "_run", lambda *a, **k: self._cp(1, "bytecode differs", ""),
            ),
        ):
            verdict, evidence = pc._run_diffyscan_p0(
                tmp_path, "0xAAA", "https://rpc.example", None,
            )
        assert verdict == "mismatch"
        assert "did not run to completion" not in evidence


# ── #3707 — the build root and the build command must be a matched pair ──────


def test_build_root_and_framework_come_from_the_same_detection(
    tmp_path: Path,
) -> None:
    """A monorepo root must not be built with a *sibling* project's toolchain.

    `check_build_reproducible` took `build_root` from `find_project_root` and
    `framework` from the caller (`scope.target.framework`). On an 11-project
    monorepo whose only root-level config was `foundry.toml`, those two
    disagreed: the detected root was the repo root (foundry) while the caller
    said "hardhat", so `npx hardhat compile` ran where no `hardhat.config.*`
    exists, exited HHE3, and provenance.json recorded `buildStatus: "failed"` —
    a false integrity claim about a target that compiles. (#3707)
    """
    import subprocess

    (tmp_path / "foundry.toml").write_text("[profile.default]\nsrc = 'src'\n")
    (tmp_path / "lib").mkdir()
    # Present so the #3553 dependency gate passes for BOTH frameworks: without
    # it the pre-fix run is stopped by "no node_modules" and the wrong build
    # command is never reached, which would let this test pass for the wrong
    # reason.
    (tmp_path / "node_modules").mkdir()
    api = tmp_path / "api"
    api.mkdir()
    (api / "hardhat.config.ts").write_text("export default {};\n")
    (api / "package.json").write_text("{}\n")

    calls: list[tuple[list[str], Path]] = []

    def record(cmd: list[str], cwd: Path, timeout: int):
        calls.append((cmd, cwd))
        return subprocess.CompletedProcess(cmd, 0, stdout="ok", stderr="")

    with patch("audit_core.phases.p0_scoping.provenance_check.which", return_value=True):
        with patch("audit_core.phases.p0_scoping.provenance_check._run", record):
            reproducible, note = check_build_reproducible(tmp_path, "hardhat")

    assert len(calls) == 1
    cmd, cwd = calls[0]
    # the command matches the config that actually sits in the directory it ran in
    assert cmd[:2] == ["forge", "build"]
    assert cwd == tmp_path
    assert "hardhat" not in " ".join(cmd)
    assert reproducible is False
    assert "failed to compile" not in note
    assert "compiles" in note


def test_caller_framework_survives_when_detection_finds_nothing(
    tmp_path: Path,
) -> None:
    """Preferring the detected framework must not discard the caller's when
    there is nothing to detect — an empty tree still builds with whatever
    `scope.target.framework` says. (#3707)
    """
    import subprocess

    calls: list[list[str]] = []

    def record(cmd: list[str], cwd: Path, timeout: int):
        calls.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, stdout="ok", stderr="")

    with patch("audit_core.phases.p0_scoping.provenance_check.which", return_value=True):
        with patch("audit_core.phases.p0_scoping.provenance_check._run", record):
            check_build_reproducible(tmp_path, "hardhat")

    assert calls == [["npx", "hardhat", "compile"]]


# ── multi-root dependency discovery (#3742) ────────────────────────────────


def _multi_root_workspace(tmp_path: Path) -> Path:
    """A workspace of sibling Foundry projects, with no project at the root.

    `rootA` declares a submodule in its own `.gitmodules`; `rootB` carries a
    plain vendored tree that nothing pins at all.
    """
    _write(tmp_path / "rootA" / "foundry.toml", '[profile.default]\nsrc="src"\n')
    _write(tmp_path / "rootB" / "foundry.toml", '[profile.default]\nsrc="src"\n')
    _write(tmp_path / "rootA" / "src" / "A.sol", "contract A {}")
    _write(tmp_path / "rootB" / "src" / "B.sol", "contract B {}")
    _write(
        tmp_path / "rootA" / ".gitmodules",
        '[submodule "lib/pinned-dep"]\n'
        "\tpath = lib/pinned-dep\n"
        "\turl = https://example.com/pinned-dep\n",
    )
    (tmp_path / "rootA" / "lib" / "pinned-dep").mkdir(parents=True)
    (tmp_path / "rootB" / "lib" / "vendored-dep").mkdir(parents=True)
    return tmp_path


def test_vendored_deps_found_in_every_build_root(tmp_path: Path) -> None:
    """#3742: the walk probed `<repo>/lib` alone, so a workspace whose Solidity
    projects are one level down reported `vendoredDeps: []` — "there are none"
    for directories it never opened.
    """
    import subprocess

    repo = _multi_root_workspace(tmp_path)
    with patch("audit_core.phases.p0_scoping.provenance_check.run") as m:
        m.return_value = subprocess.CompletedProcess([], 0, stdout="", stderr="")
        failed: list[str] = []
        deps = check_vendored_deps(repo, degraded=failed)

    assert [d.path for d in deps] == [
        "rootA/lib/pinned-dep",
        "rootB/lib/vendored-dep",
    ]
    # Neither tree has a verifiable reference, which is the supply-chain
    # finding — it must never collapse to an empty list or to "clean".
    assert all("UNVERIFIABLE" in (d.diffSummary or "") for d in deps)
    assert len(failed) == 2


def test_submodule_declared_in_nested_gitmodules_is_reported_unpinned(
    tmp_path: Path,
) -> None:
    """#3742: a `.gitmodules` below the repo root was never read, and a
    declaration git holds no pin for must be distinguishable from "no
    submodules" — it is a dependency with no verifiable provenance at all.
    """
    import subprocess

    repo = _multi_root_workspace(tmp_path)
    with patch("audit_core.phases.p0_scoping.provenance_check.run") as m:
        m.return_value = subprocess.CompletedProcess([], 0, stdout="", stderr="")
        failed: list[str] = []
        entries = verify_submodules(repo, degraded=failed)

    assert len(entries) == 1
    assert entries[0].path == "rootA/lib/pinned-dep"
    assert entries[0].pinnedTo == ""
    assert entries[0].verified is False
    assert failed  # never a clean, complete result


def test_submodule_reported_by_git_is_not_duplicated_as_unpinned(
    tmp_path: Path,
) -> None:
    """A pinned submodule is re-anchored to the repo, not double-counted.

    `git submodule status` prints paths relative to the CWD, so asking each
    build root needs the root's prefix put back on before deduping. (#3742)
    """
    import subprocess

    repo = _multi_root_workspace(tmp_path)

    def fake_run(cmd: list[str], cwd: Path, timeout: int):
        if "submodule" in cmd and cwd == repo / "rootA":
            return subprocess.CompletedProcess(
                cmd, 0, stdout=" abc123 lib/pinned-dep (v1.0)\n", stderr="",
            )
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    with patch("audit_core.phases.p0_scoping.provenance_check.run", fake_run):
        failed: list[str] = []
        entries = verify_submodules(repo, degraded=failed)

    assert [e.path for e in entries] == ["rootA/lib/pinned-dep"]
    assert entries[0].pinnedTo == "abc123"
    assert entries[0].verified is True
    assert failed == []


def test_single_root_repo_paths_are_unchanged(tmp_path: Path) -> None:
    """The root-only layout must return exactly what it always did. (#3742)"""
    import subprocess

    (tmp_path / "lib" / "oz").mkdir(parents=True)
    with patch("audit_core.phases.p0_scoping.provenance_check.run") as m:
        m.return_value = subprocess.CompletedProcess([], 0, stdout="", stderr="")
        deps = check_vendored_deps(tmp_path)

    assert [d.path for d in deps] == ["lib/oz"]


# ── #3743: build artefacts live in EVERY build root, not just the repo root ──


_RUNTIME = "0x60806040523480156100"
# solc 0.5.x trailer: 9 marker bytes + a 32-byte hash = 0x29 bytes,
# then the 2-byte big-endian length. Only a self-consistent trailer is
# stripped, so the fixture has to be one.
_TRAILER_A = "a165627a7a72305820" + "aa" * 32 + "0029"
_TRAILER_B = "a165627a7a72305820" + "bb" * 32 + "0029"


def _artifact_workspace(tmp_path: Path) -> Path:
    """A three-root workspace whose compiled artefacts are one level down.

    Mirrors the layout that produced the defect: no Solidity project at the
    repo root, `out/` under each sibling project, and the deployed contracts
    compiled into the first of them.
    """
    for root in ("system-contracts", "token-bridge", "onchain-contracts"):
        _write(tmp_path / root / "foundry.toml", '[profile.default]\nsrc="src"\n')
        _write(tmp_path / root / "src" / "X.sol", "contract X {}")
    _write(
        tmp_path / "system-contracts" / "out" / "Bridge.sol" / "Bridge.json",
        '{"deployedBytecode": {"object": "' + _RUNTIME + _TRAILER_A + '"}}',
    )
    return tmp_path


def test_find_local_runtime_searches_every_build_root(tmp_path: Path) -> None:
    """#3743: the lookup probed `<repo>/out` and `<repo>/artifacts` alone, so a
    workspace of sibling Foundry projects found no artefact for any label and
    reported "no locally compiled runtime artifact ... run the build first" —
    advice about the user's input for a directory it never opened.
    """
    from audit_core.phases.p0_scoping.provenance_check import find_local_runtime

    found = find_local_runtime(_artifact_workspace(tmp_path), "Bridge")

    assert found.path == str(Path("system-contracts/out/Bridge.sol/Bridge.json"))
    assert found.runtime.endswith(_TRAILER_A)
    assert found.reason == ""


def test_find_local_runtime_sees_multi_compiler_artifact_names(tmp_path: Path) -> None:
    """#3743: a project building one contract under two solc profiles writes
    `<Name>.<solc>.json` / `<Name>.<solc>.via-ir.json` and NO `<Name>.json`, so
    globbing the bare name alone reported "no artifact named 'X.json'" beside a
    directory holding three of them. Every profile is a candidate, and the
    deployed object decides which profile was deployed.
    """
    from audit_core.phases.p0_scoping.provenance_check import (
        compare_against_candidates,
        find_local_runtime,
    )

    repo = _artifact_workspace(tmp_path)
    art = repo / "system-contracts" / "out" / "BitcoinLightClient.sol"
    deployed = "0x60016001556002"
    _write(
        art / "BitcoinLightClient.0.8.30.json",
        '{"deployedBytecode": {"object": "0x6003600355"}}',
    )
    _write(
        art / "BitcoinLightClient.0.8.30.via-ir.json",
        '{"deployedBytecode": {"object": "0x6004600455"}}',
    )
    _write(
        art / "BitcoinLightClient.0.8.35.json",
        '{"deployedBytecode": {"object": "' + deployed + '"}}',
    )

    found = find_local_runtime(repo, "BitcoinLightClient")
    assert found.reason == ""
    assert len(found.candidates) == 3

    outcome, path = compare_against_candidates(deployed, found)
    assert outcome.matched is True
    assert path.endswith("BitcoinLightClient.0.8.35.json")


def test_missing_artifact_reason_names_which_cause(tmp_path: Path) -> None:
    """#3743: "not compared" had one reason for three different causes."""
    from audit_core.phases.p0_scoping.provenance_check import find_local_runtime

    repo = _artifact_workspace(tmp_path)

    # (a) the build HAS run, but no artefact carries that label.
    label_miss = find_local_runtime(repo, "NoSuchContract").reason
    assert "no artifact named 'NoSuchContract.json'" in label_miss
    assert "forge build" not in label_miss

    # (b) an artefact of that name exists with no runtime object in it.
    _write(
        repo / "token-bridge" / "out" / "IThing.sol" / "IThing.json",
        '{"abi": []}',
    )
    assert "deployedBytecode object" in find_local_runtime(repo, "IThing").reason

    # (c) nothing has been built anywhere — the only case that earns the advice.
    bare = tmp_path / "bare"
    bare.mkdir()
    assert "forge build" in find_local_runtime(bare, "Bridge").reason


def test_metadata_only_difference_is_reported_as_such(tmp_path: Path) -> None:
    """#3743: a contract deployed by solc 0.5.17 against a 0.5.16 artefact has an
    identical code section and a different trailer. That must read as a
    metadata-only difference, never as a code difference (a false supply-chain
    alarm) and never as an unqualified byte-identical match.
    """
    from audit_core.phases.p0_scoping.provenance_check import compare_runtime_bytecode

    same = compare_runtime_bytecode(_RUNTIME + _TRAILER_A, _RUNTIME + _TRAILER_A)
    assert same.matched is True
    assert "metadata-only" not in same.reason

    meta = compare_runtime_bytecode(_RUNTIME + _TRAILER_A, _RUNTIME + _TRAILER_B)
    assert meta.matched is True
    assert "metadata-only difference" in meta.reason
    assert "MISMATCH" not in meta.reason

    code = compare_runtime_bytecode(_RUNTIME + "ff" + _TRAILER_A, _RUNTIME + _TRAILER_A)
    assert code.matched is False
    assert "IN THE CODE SECTION" in code.reason


def test_mismatch_needs_every_same_named_artifact_to_differ(tmp_path: Path) -> None:
    """#3743: several roots each compile their own `ProxyAdmin`; comparing only
    the first would report MISMATCH against a namesake that was never deployed.
    """
    from audit_core.phases.p0_scoping.provenance_check import (
        compare_against_candidates,
        find_local_runtime,
    )

    repo = _artifact_workspace(tmp_path)
    _write(
        repo / "onchain-contracts" / "out" / "ProxyAdmin.sol" / "ProxyAdmin.json",
        '{"deployedBytecode": {"object": "0x6001600155"}}',
    )
    deployed = "0x60ff60ff55"
    _write(
        repo / "token-bridge" / "out" / "ProxyAdmin.sol" / "ProxyAdmin.json",
        '{"deployedBytecode": {"object": "' + deployed + '"}}',
    )

    found = find_local_runtime(repo, "ProxyAdmin")
    assert len(found.candidates) == 2

    outcome, path = compare_against_candidates(deployed, found)
    assert outcome.matched is True
    assert path.endswith(str(Path("token-bridge/out/ProxyAdmin.sol/ProxyAdmin.json")))

    other, _ = compare_against_candidates("0x60aa60aa55", found)
    assert other.matched is False
    assert "MISMATCH" in other.reason
    assert "all 2 artifacts" in other.reason


def test_verify_deployed_bytecode_matches_from_a_nested_root(tmp_path: Path) -> None:
    """End to end: the same workspace, a live `cast code`, and a real match."""
    import subprocess

    repo = _artifact_workspace(tmp_path)
    scope = {
        "chains": [{
            "name": "citrea",
            "addresses": {"Bridge": "0x3200000000000000000000000000000000000002"},
            "rpcUrl": "https://rpc.example.com",
        }],
    }

    def fake_run(cmd: list[str], cwd: Path, timeout: int):
        if cmd[:2] == ["cast", "code"]:
            return subprocess.CompletedProcess(
                cmd, 0, stdout=_RUNTIME + _TRAILER_B + "\n", stderr="",
            )
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    with patch(
        "audit_core.phases.p0_scoping.provenance_check.which",
        lambda name: name == "cast",
    ):
        with patch("audit_core.phases.p0_scoping.provenance_check.run", fake_run):
            matched, notes = verify_deployed_bytecode(repo, scope, "foundry")

    assert matched is True
    assert "NOT compared" not in notes
    assert "system-contracts/out/Bridge.sol/Bridge.json" in notes
    assert "metadata-only difference" in notes
