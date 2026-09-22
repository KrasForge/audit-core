"""Root-only build-artefact discovery: the shared helper, and its eight callers.

Every one of these producers spelled ``repo / "out"`` itself, which is correct
for exactly one layout — the Solidity project sitting AT the repo root. On a
workspace of sibling Foundry projects each probe opened a directory that does
not exist and returned an empty list, and none of them treats empty as an
error: a target with 40 in-scope contracts fingerprinted as zero selectors,
zero ABI entries, zero structural facts and zero metadata, which every
downstream phase reads as "small, simple target". (#3744)

The layout fixtured here is the one that produced the report: three build roots
one level down, nothing at the top, and artefacts named under more than one
compiler profile.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from audit_core.build_roots import (
    anchor_source_path,
    artifact_contract_name,
    build_output_dirs,
    build_roots,
    foundry_out_dirs,
    hardhat_artifact_dirs,
    hardhat_build_info_dirs,
    roots_searched_note,
    source_dirs,
)

FOUNDRY_TOML = 'name = "x"\n[profile.default]\nsrc = "src"\nevm_version = "cancun"\n'


def _artifact(name: str) -> str:
    """A minimal Foundry artefact with ABI, selectors, bytecode and metadata."""
    return json.dumps(
        {
            "abi": [
                {
                    "type": "function",
                    "name": "transfer",
                    "inputs": [
                        {"type": "address"},
                        {"type": "uint256"},
                    ],
                    "outputs": [],
                    "stateMutability": "nonpayable",
                },
            ],
            "bytecode": {"object": "0x60806040" + "00" * 64},
            "deployedBytecode": {"object": "0x60806040" + "11" * 64},
            "methodIdentifiers": {"transfer(address,uint256)": "a9059cbb"},
            "metadata": {
                "compiler": {"version": "0.8.30+commit.abcdef01"},
                "settings": {
                    "evmVersion": "cancun",
                    "optimizer": {"enabled": True, "runs": 200},
                    "compilationTarget": {f"src/{name}.sol": name},
                },
            },
        }
    )


@pytest.fixture()
def workspace(tmp_path: Path) -> Path:
    """Three sibling Foundry roots, no project at the repo root.

    ``system-contracts`` additionally builds under three compiler profiles and
    ships NO bare ``BitcoinLightClient.json`` — the naming a project gets from
    ``additional_compiler_profiles`` / ``compilation_restrictions``.
    """
    repo = tmp_path / "citrea-like"
    for member in ("system-contracts", "token-bridge", "onchain-contracts"):
        root = repo / member
        (root / "src").mkdir(parents=True)
        (root / "foundry.toml").write_text(FOUNDRY_TOML)
        (root / "src" / "Token.sol").write_text(
            "pragma solidity 0.8.30;\ncontract Token {}\n"
        )
        out = root / "out" / "Token.sol"
        out.mkdir(parents=True)
        (out / "Token.json").write_text(_artifact("Token"))

    multi = repo / "system-contracts" / "out" / "BitcoinLightClient.sol"
    multi.mkdir(parents=True)
    for profile in ("0.8.30", "0.8.30.via-ir", "0.8.35"):
        (multi / f"BitcoinLightClient.{profile}.json").write_text(
            _artifact("BitcoinLightClient")
        )
    return repo


# ── the shared helper ──────────────────────────────────────────────────────


def test_build_roots_includes_repo_and_every_member(workspace: Path):
    roots = build_roots(workspace)
    assert roots[0] == workspace, "the repo root is always searched"
    names = {r.name for r in roots}
    assert {"system-contracts", "token-bridge", "onchain-contracts"} <= names


def test_build_roots_on_a_root_level_project_is_unchanged(tmp_path: Path):
    # The single-project layout must return exactly what it always did, or the
    # fix trades one silent miss for a behaviour change on every other target.
    repo = tmp_path / "plain"
    (repo / "src").mkdir(parents=True)
    (repo / "foundry.toml").write_text(FOUNDRY_TOML)
    assert build_roots(repo) == [repo]


def test_build_roots_dedupes_the_repo_root(tmp_path: Path):
    repo = tmp_path / "plain"
    (repo / "src").mkdir(parents=True)
    (repo / "foundry.toml").write_text(FOUNDRY_TOML)
    assert build_roots(repo).count(repo) == 1


# ── anchoring a per-root path back to the repo (#3778) ─────────────────────


def test_anchor_prefixes_a_root_relative_path(workspace: Path):
    root = workspace / "token-bridge"
    assert anchor_source_path("src/Token.sol", workspace, root) == (
        "token-bridge/src/Token.sol"
    )


def test_anchor_is_idempotent(workspace: Path):
    # Prefixing an already-anchored path would be the SAME defect with the
    # prefix on the other side, so existence decides rather than a prefix test.
    root = workspace / "token-bridge"
    once = anchor_source_path("src/Token.sol", workspace, root)
    assert anchor_source_path(once, workspace, root) == once
    assert anchor_source_path(once, workspace, root) == "token-bridge/src/Token.sol"


def test_anchor_leaves_another_roots_anchored_path_alone(workspace: Path):
    # A run over token-bridge that already carries a system-contracts path (a
    # merged artefact re-read, say) must not acquire a second prefix.
    root = workspace / "token-bridge"
    assert anchor_source_path(
        "system-contracts/src/Token.sol", workspace, root,
    ) == "system-contracts/src/Token.sol"


def test_anchor_relativises_an_absolute_path(workspace: Path):
    root = workspace / "token-bridge"
    absolute = str(root / "src" / "Token.sol")
    assert anchor_source_path(absolute, workspace, root) == (
        "token-bridge/src/Token.sol"
    )


def test_anchor_on_a_single_root_repo_is_a_no_op(tmp_path: Path):
    repo = tmp_path / "plain"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "Token.sol").write_text("contract Token {}\n")
    assert anchor_source_path("src/Token.sol", repo, repo) == "src/Token.sol"


def test_anchor_keeps_an_empty_path_empty(workspace: Path):
    assert anchor_source_path("", workspace, workspace / "token-bridge") == ""


def test_out_dirs_found_one_level_down(workspace: Path):
    assert not (workspace / "out").exists()
    outs = foundry_out_dirs(workspace)
    assert len(outs) == 3
    assert all(d.name == "out" for d in outs)


def test_build_output_dirs_covers_out_and_artifacts(workspace: Path):
    arts = workspace / "token-bridge" / "artifacts"
    arts.mkdir()
    dirs = build_output_dirs(workspace)
    assert arts in dirs
    assert len([d for d in dirs if d.name == "out"]) == 3


def test_hardhat_dirs_prefer_contracts_subdir(tmp_path: Path):
    repo = tmp_path / "hh"
    pkg = repo / "packages" / "core"
    (pkg / "artifacts" / "contracts").mkdir(parents=True)
    (pkg / "artifacts" / "build-info").mkdir(parents=True)
    (pkg / "hardhat.config.ts").write_text("export default {};\n")
    assert hardhat_artifact_dirs(repo) == [pkg / "artifacts" / "contracts"]
    assert hardhat_build_info_dirs(repo) == [pkg / "artifacts" / "build-info"]


def test_source_dirs_found_one_level_down(workspace: Path):
    assert {d.parent.name for d in source_dirs(workspace)} == {
        "system-contracts",
        "token-bridge",
        "onchain-contracts",
    }


def test_roots_searched_note_names_what_was_opened(workspace: Path):
    note = roots_searched_note(workspace)
    assert "system-contracts/out" in note
    assert "3 build output directories" in note


def test_roots_searched_note_says_no_build_output(tmp_path: Path):
    # Empty must be able to say WHY. "built, and there is nothing of this kind
    # in it" and "the build output was never located" are the two states these
    # strings exist to separate.
    repo = tmp_path / "unbuilt"
    (repo / "src").mkdir(parents=True)
    (repo / "foundry.toml").write_text(FOUNDRY_TOML)
    note = roots_searched_note(repo)
    assert "no build output found" in note
    assert "Run the build first" in note


# ── multi-compiler-profile artefact naming ─────────────────────────────────


@pytest.mark.parametrize(
    ("filename", "expected"),
    [
        ("BitcoinLightClient.json", "BitcoinLightClient"),
        ("BitcoinLightClient.0.8.30.json", "BitcoinLightClient"),
        ("BitcoinLightClient.0.8.30.via-ir.json", "BitcoinLightClient"),
        # A digit in the contract's OWN name is not a profile suffix.
        ("WCBTC9.json", "WCBTC9"),
        ("ERC20V2.0.8.20.json", "ERC20V2"),
    ],
)
def test_artifact_contract_name_strips_only_the_profile(filename, expected):
    assert artifact_contract_name(Path(filename)) == expected


# ── the eight callers ──────────────────────────────────────────────────────


def test_abi_fingerprint_finds_artefacts_in_every_root(workspace: Path):
    from audit_core.phases.p1_fingerprinting import abi_fingerprint as m

    found = m._find_foundry_artifacts(workspace, {})
    assert len(found) == 6, found  # 3 Token + 3 BitcoinLightClient profiles


def test_selector_fingerprint_finds_artefacts_in_every_root(workspace: Path):
    from audit_core.phases.p1_fingerprinting import selector_fingerprint as m

    assert len(m._find_foundry_artifacts(workspace)) == 6


def test_structural_fingerprint_finds_artefacts_in_every_root(workspace: Path):
    from audit_core.phases.p1_fingerprinting import structural_fingerprint as m

    assert len(m._find_foundry_artifacts(workspace, {})) == 6


def test_metadata_fingerprint_finds_artefacts_in_every_root(workspace: Path):
    from audit_core.phases.p1_fingerprinting import metadata_fingerprint as m

    assert len(m._find_foundry_artifacts(workspace)) == 6


def test_similarity_fingerprint_finds_sources_and_artefacts(workspace: Path):
    from audit_core.phases.p1_fingerprinting import similarity_fingerprint as m

    assert len(m._find_solidity_sources(workspace, {})) == 3
    assert len(m._find_foundry_artifacts(workspace)) == 6


def test_similarity_registry_names_the_contract_not_the_profile(workspace: Path):
    # The registry's `contract` field is what `_find_similar_contracts` keys its
    # self-exclusion on, so a profile-suffixed stem would report one contract as
    # a clone of itself at selector-overlap 1.0. (#3744)
    from audit_core.phases.p1_fingerprinting import similarity_fingerprint as m

    registry = m._build_local_registry(workspace)
    names = {e["contract"] for e in registry}
    assert "BitcoinLightClient" in names
    assert not any("0.8.30" in n for n in names), names


def test_environment_setup_reads_every_root_config(workspace: Path):
    from audit_core.phases.p1_fingerprinting import environment_setup as m

    assert not (workspace / "foundry.toml").exists()
    assert m._evm_version_across_roots(workspace) == "cancun"
    assert len(m._evm_source_files(workspace, {})) == 3


def test_bytecode_evm_analysis_collects_from_every_root(workspace: Path):
    from audit_core.phases.p3_automated_triage import bytecode_evm_analysis as m

    targets = m._collect_bytecodes(workspace, {}, {}, skip_tools=True)
    labels = [t["label"] for t in targets if t["source"] == "artifact"]
    assert len(labels) == 6, labels
    assert "BitcoinLightClient" in labels
    assert not any("0.8.30" in lbl for lbl in labels), labels


def test_provenance_check_still_delegates_to_the_shared_rule(workspace: Path):
    # `_dependency_roots` is the p0 fix (#3742) that this module generalised;
    # it must keep answering the same question, from the one implementation.
    from audit_core.phases.p0_scoping.provenance_check import _dependency_roots

    assert _dependency_roots(workspace) == build_roots(workspace)


# ── empty must not read as clean ───────────────────────────────────────────


def test_coverage_stamp_names_the_artefact_search(workspace: Path):
    from audit_core.phases.p1_fingerprinting.metadata_fingerprint import (
        record_fingerprint_coverage,
    )

    fp: dict = {}
    record_fingerprint_coverage(fp, "abiFingerprints", [], {}, workspace)
    reason = fp["fingerprintCoverage"]["abiFingerprints"]
    assert "Empty is UNKNOWN, not clean" in reason
    assert "system-contracts/out" in reason, reason


def test_coverage_stamp_without_a_repo_is_unchanged():
    # The bare reason is what a caller that cannot say where it looked reports.
    from audit_core.phases.p1_fingerprinting.metadata_fingerprint import (
        _NO_BYTECODE_REASON,
        record_fingerprint_coverage,
    )

    fp: dict = {}
    record_fingerprint_coverage(fp, "abiFingerprints", [], {})
    assert fp["fingerprintCoverage"]["abiFingerprints"] == _NO_BYTECODE_REASON
