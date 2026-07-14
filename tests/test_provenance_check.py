"""Tests for Phase 0.2 — Code Provenance Check."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

from audit_core.models import Provenance, SubmoduleEntry, VendoredDep
from audit_core.phases.p0_scoping.provenance_check import (
    _has_deployment_addresses,
    _is_git_worktree,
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
    import subprocess
    with patch("audit_core.phases.p0_scoping.provenance_check.run") as m:
        m.return_value = subprocess.CompletedProcess(
            [], 0, stdout="abc123def456789\n", stderr="",
        )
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
    import subprocess
    with patch("audit_core.phases.p0_scoping.provenance_check.run") as m:
        m.return_value = subprocess.CompletedProcess(
            [], 0, stdout="abc123\n", stderr="",
        )
        verified, actual = verify_commit(tmp_path, "")
    assert verified is True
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
    (tmp_path / "lib" / "oz").mkdir(parents=True)
    import subprocess
    with patch("audit_core.phases.p0_scoping.provenance_check.run") as m:
        m.return_value = subprocess.CompletedProcess([], 0, stdout="", stderr="")
        deps = check_vendored_deps(tmp_path)
    assert len(deps) == 1
    assert deps[0].path == "lib/oz"
    assert deps[0].locallyModified is False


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

    import subprocess
    with patch("audit_core.phases.p0_scoping.provenance_check.run") as m:
        m.return_value = subprocess.CompletedProcess(
            [], 0, stdout="abc123def456\n", stderr="",
        )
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
    assert "match not verified" in notes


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
