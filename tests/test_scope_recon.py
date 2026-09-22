"""Tests for Phase 0.1 — Scope Recon."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

from audit_core.models import (
    ChainEntry,
    EngagementMeta,
    ScopeActor,
    ScopeArtefact,
    ScopeDependency,
    SelectionCriteria,
    TargetProfile,
    TargetRepo,
)
from audit_core.phases.p0_scoping.scope_recon import (
    _detect_upgrade_model,
    detect_dependencies_cargo,
    detect_dependencies_foundry,
    detect_dependencies_npm,
    detect_framework,
    detect_previous_audits,
    detect_rust_source_files,
    detect_solidity_files,
    get_git_branch,
    get_git_commit,
    get_git_remote_url,
    is_npm_scope_dir,
    run_scope_recon,
    select_solidity_files,
)


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content)


# ── model tests ────────────────────────────────────────────────────────────


def test_scope_defaults() -> None:
    s = ScopeArtefact()
    assert s.inScope == []
    assert s.outOfScope == []
    assert s.chains == []
    assert s.actors == []
    assert s.dependencies == []
    assert s.upgradeModel == ""
    assert s.assumptions == []


def test_scope_to_dict() -> None:
    s = ScopeArtefact(upgradeModel="UUPS", assumptions=["no flash loans"])
    d = s.to_dict()
    assert d["upgradeModel"] == "UUPS"
    assert d["assumptions"] == ["no flash loans"]
    assert isinstance(d["engagement"], dict)
    assert isinstance(d["target"], dict)


def test_engagement_meta_defaults() -> None:
    e = EngagementMeta()
    assert e.client == ""
    assert e.type == ""
    assert e.platform == ""


def test_target_repo_defaults() -> None:
    t = TargetRepo()
    assert t.repository == ""
    assert t.commit == ""
    assert t.branch == ""
    assert t.framework == ""


def test_chain_entry_defaults() -> None:
    c = ChainEntry()
    assert c.name == ""
    assert c.chainId == 0
    assert c.addresses == {}


def test_scope_actor_defaults() -> None:
    a = ScopeActor(name="admin", trustLevel="high", powers=["pause"])
    assert a.name == "admin"
    assert a.trustLevel == "high"
    assert a.powers == ["pause"]


def test_scope_dependency_defaults() -> None:
    d = ScopeDependency(name="oz", version="4.9.0", type="npm")
    assert d.name == "oz"


def test_previous_audit_entry() -> None:
    from audit_core.models import PreviousAuditEntry
    pa = PreviousAuditEntry(auditor="Trail of Bits", date="2024-01")
    assert pa.url == ""


def test_target_profile_defaults() -> None:
    tp = TargetProfile()
    assert tp.protocolType == ""
    assert tp.priorityObjectives == []
    assert tp.competitiveEdge == []
    assert tp.notes == ""


def test_target_profile_to_dict() -> None:
    tp = TargetProfile(
        protocolType="lending",
        priorityObjectives=["fund theft", "oracle manipulation"],
    )
    d = tp.to_dict()
    assert d["protocolType"] == "lending"
    assert len(d["priorityObjectives"]) == 2
    assert isinstance(d["selection"], dict)


def test_selection_criteria_defaults() -> None:
    sc = SelectionCriteria()
    assert sc.zkOrMathHeavy is False
    assert sc.prizePool == 0
    assert sc.durationDays == 0
    assert sc.forkedFromKnown == ""


def test_scope_full_roundtrip() -> None:
    s = ScopeArtefact(
        engagement=EngagementMeta(client="ACME", type="competition"),
        target=TargetRepo(repository="https://github.com/acme/v2", commit="abc123"),
        inScope=["src/Vault.sol"],
        chains=[ChainEntry(name="Ethereum", chainId=1)],
        actors=[ScopeActor(name="owner", trustLevel="trusted")],
        dependencies=[ScopeDependency(name="oz", version="5.0", type="npm")],
        upgradeModel="UUPS",
        severityRubric="code4rena",
        assumptions=["no flash loans"],
    )
    d = s.to_dict()
    assert d["engagement"]["client"] == "ACME"
    assert d["target"]["commit"] == "abc123"
    assert d["inScope"] == ["src/Vault.sol"]
    assert d["chains"][0]["chainId"] == 1
    assert d["actors"][0]["name"] == "owner"
    assert d["dependencies"][0]["name"] == "oz"


# ── framework detection ────────────────────────────────────────────────────


def test_detect_foundry(tmp_path: Path) -> None:
    _write(tmp_path / "foundry.toml", "[profile.default]")
    assert detect_framework(tmp_path) == "foundry"


def test_detect_hardhat_ts(tmp_path: Path) -> None:
    _write(tmp_path / "hardhat.config.ts", "export default {}")
    assert detect_framework(tmp_path) == "hardhat"


def test_detect_hardhat_js(tmp_path: Path) -> None:
    _write(tmp_path / "hardhat.config.js", "module.exports = {}")
    assert detect_framework(tmp_path) == "hardhat"


def test_detect_truffle(tmp_path: Path) -> None:
    _write(tmp_path / "truffle-config.js", "module.exports = {}")
    assert detect_framework(tmp_path) == "truffle"


def test_detect_brownie(tmp_path: Path) -> None:
    _write(tmp_path / "brownie-config.yaml", "dotenv: .env")
    assert detect_framework(tmp_path) == "brownie"


def test_detect_ape(tmp_path: Path) -> None:
    _write(tmp_path / "ape-config.yaml", "name: myproject")
    assert detect_framework(tmp_path) == "ape"


def test_detect_no_framework(tmp_path: Path) -> None:
    assert detect_framework(tmp_path) == ""


def test_detect_foundry_takes_priority(tmp_path: Path) -> None:
    _write(tmp_path / "foundry.toml", "[profile.default]")
    _write(tmp_path / "hardhat.config.ts", "export default {}")
    assert detect_framework(tmp_path) == "foundry"


# ── Solidity file detection ────────────────────────────────────────────────


def test_detect_sol_files_src(tmp_path: Path) -> None:
    _write(tmp_path / "src" / "Vault.sol", "pragma solidity ^0.8.0;")
    _write(tmp_path / "src" / "Token.sol", "pragma solidity ^0.8.0;")
    files = detect_solidity_files(tmp_path)
    assert len(files) == 2
    assert "src/Token.sol" in files
    assert "src/Vault.sol" in files


def test_detect_sol_files_contracts(tmp_path: Path) -> None:
    _write(tmp_path / "contracts" / "V.sol", "pragma solidity ^0.8.0;")
    files = detect_solidity_files(tmp_path)
    assert files == ["contracts/V.sol"]


def test_detect_sol_files_nested(tmp_path: Path) -> None:
    _write(tmp_path / "src" / "core" / "Vault.sol", "pragma solidity ^0.8.0;")
    files = detect_solidity_files(tmp_path)
    assert files == ["src/core/Vault.sol"]


def test_detect_sol_files_empty(tmp_path: Path) -> None:
    files = detect_solidity_files(tmp_path)
    assert files == []


def test_detect_sol_files_excludes_lib_and_tests(tmp_path: Path) -> None:
    # #887: lib/ (vendored deps) and test/mock/script dirs are out of scope.
    _write(tmp_path / "src" / "A.sol", "// A")
    _write(tmp_path / "lib" / "oz" / "B.sol", "// B")
    _write(tmp_path / "src" / "test" / "A.t.sol", "// test")
    _write(tmp_path / "src" / "Testable.sol", "// not a test dir")
    files = detect_solidity_files(tmp_path)
    assert "src/A.sol" in files
    assert "src/Testable.sol" in files       # a component named test only
    assert "lib/oz/B.sol" not in files
    assert "src/test/A.t.sol" not in files


def test_detect_sol_files_keeps_first_party_src_lib(tmp_path: Path) -> None:
    """A nested `src/lib/` is ordinary first-party source, not root `lib/`."""
    _write(tmp_path / "foundry.toml", '[profile.default]\nsrc = "src"\n')
    _write(tmp_path / "src" / "Vault.sol", "contract Vault {}")
    _write(tmp_path / "src" / "lib" / "Math.sol", "library Math {}")
    _write(tmp_path / "lib" / "oz" / "ERC20.sol", "contract ERC20 {}")

    files = detect_solidity_files(tmp_path)
    assert "src/lib/Math.sol" in files
    assert "lib/oz/ERC20.sol" not in files


def test_detect_sol_files_excludes_npm_scope_dirs(tmp_path: Path) -> None:
    """#3697: an `@scope/` tree is vendored, exactly as `lib/` is.

    The shape every deployed-only / explorer-sourced engagement arrives in: solc
    standard-json unpacked under its own import paths, so OpenZeppelin lands in
    `@openzeppelin/` rather than `lib/`. It was reported in scope, which made
    ~27% of the target's `inScope` set stock upstream library code.
    """
    _write(tmp_path / "contracts" / "VenoNFT" / "VenoNFT.sol", "// first-party")
    _write(
        tmp_path / "contracts" / "VenoNFT" / "@openzeppelin"
        / "contracts-upgradeable" / "proxy" / "utils" / "Initializable.sol",
        "// vendored",
    )
    _write(tmp_path / "contracts" / "@uniswap" / "v3-core" / "Pool.sol", "// dep")
    # Not scopes: a bare `@`, and a *file* whose name merely starts with `@`.
    _write(tmp_path / "contracts" / "@" / "Odd.sol", "// still first-party")
    _write(tmp_path / "contracts" / "@Weird.sol", "// still first-party")
    in_scope, out_of_scope = select_solidity_files(tmp_path)
    assert "contracts/VenoNFT/VenoNFT.sol" in in_scope
    assert "contracts/@/Odd.sol" in in_scope
    assert "contracts/@Weird.sol" in in_scope
    vendored = [
        "contracts/VenoNFT/@openzeppelin/contracts-upgradeable/proxy/utils"
        "/Initializable.sol",
        "contracts/@uniswap/v3-core/Pool.sol",
    ]
    for rel in vendored:
        assert rel not in in_scope
        assert rel in out_of_scope


def test_npm_scope_excluded_on_the_relaxed_pass_too(tmp_path: Path) -> None:
    """#3697: no project keeps its own source under `@scope/`.

    The relaxed second pass exists for a project whose sources live under
    `test/`; it must not readmit a vendored scope tree just because the strict
    pass found nothing.
    """
    _write(tmp_path / "test" / "Vault.sol", "// audited source under test/")
    _write(tmp_path / "test" / "@openzeppelin" / "contracts" / "Ownable.sol", "// dep")
    in_scope, _ = select_solidity_files(tmp_path)
    assert in_scope == ["test/Vault.sol"]


def test_npm_scope_is_a_component_not_a_prefix() -> None:
    """#3697: only a full path component of the form `@name` is a scope."""
    assert is_npm_scope_dir("@openzeppelin")
    assert is_npm_scope_dir("@layerzerolabs")
    assert is_npm_scope_dir("@a")
    assert not is_npm_scope_dir("@")
    assert not is_npm_scope_dir("@@scope")
    assert not is_npm_scope_dir("@-leading-dash")
    assert not is_npm_scope_dir("contracts")
    assert not is_npm_scope_dir("lib")


def test_excluded_prefixes_records_a_top_level_npm_scope(tmp_path: Path) -> None:
    """#3697: a committed root-level `@openzeppelin/` needs a filter-path prefix.

    `select_solidity_files` never walks it, so without the prefix it reaches
    p3's slither `--filter-paths` as if it were audited source.
    """
    _write(tmp_path / "contracts" / "A.sol", "// A")
    _write(tmp_path / "@openzeppelin" / "contracts" / "Ownable.sol", "// dep")
    _, out_of_scope = select_solidity_files(tmp_path)
    assert "@openzeppelin/" in out_of_scope


# ── dependency detection ───────────────────────────────────────────────────


def test_detect_deps_foundry(tmp_path: Path) -> None:
    (tmp_path / "lib" / "openzeppelin-contracts").mkdir(parents=True)
    (tmp_path / "lib" / "solmate").mkdir(parents=True)
    deps = detect_dependencies_foundry(tmp_path)
    assert len(deps) == 2
    names = [d.name for d in deps]
    assert "openzeppelin-contracts" in names
    assert "solmate" in names
    assert all(d.type == "git-submodule" for d in deps)


def test_detect_deps_foundry_no_lib(tmp_path: Path) -> None:
    deps = detect_dependencies_foundry(tmp_path)
    assert deps == []


def test_detect_deps_foundry_ignores_hidden(tmp_path: Path) -> None:
    (tmp_path / "lib" / ".git").mkdir(parents=True)
    (tmp_path / "lib" / "real-dep").mkdir(parents=True)
    deps = detect_dependencies_foundry(tmp_path)
    assert len(deps) == 1
    assert deps[0].name == "real-dep"


def test_detect_deps_npm(tmp_path: Path) -> None:
    _write(tmp_path / "package.json", json.dumps({
        "dependencies": {
            "@openzeppelin/contracts": "^5.0.0",
        },
        "devDependencies": {
            "hardhat": "^2.19.0",
        },
    }))
    deps = detect_dependencies_npm(tmp_path)
    assert len(deps) == 2
    names = [d.name for d in deps]
    assert "@openzeppelin/contracts" in names
    assert "hardhat" in names
    assert all(d.type == "npm" for d in deps)


def test_detect_deps_npm_no_package(tmp_path: Path) -> None:
    deps = detect_dependencies_npm(tmp_path)
    assert deps == []


def test_detect_deps_npm_invalid_json(tmp_path: Path) -> None:
    _write(tmp_path / "package.json", "not json")
    deps = detect_dependencies_npm(tmp_path)
    assert deps == []


# ── git helpers (mocked) ──────────────────────────────────────────────────


def test_git_commit(tmp_path: Path) -> None:
    import subprocess
    with patch("audit_core.phases.p0_scoping.scope_recon.run") as m:
        m.return_value = subprocess.CompletedProcess(
            [], 0, stdout="abc123def456\n", stderr="",
        )
        assert get_git_commit(tmp_path) == "abc123def456"


def test_git_commit_no_git(tmp_path: Path) -> None:
    import subprocess
    with patch("audit_core.phases.p0_scoping.scope_recon.run") as m:
        m.return_value = subprocess.CompletedProcess([], 128, stdout="", stderr="")
        assert get_git_commit(tmp_path) == ""


def test_git_branch(tmp_path: Path) -> None:
    import subprocess
    with patch("audit_core.phases.p0_scoping.scope_recon.run") as m:
        m.return_value = subprocess.CompletedProcess(
            [], 0, stdout="main\n", stderr="",
        )
        assert get_git_branch(tmp_path) == "main"


def test_git_branch_no_git(tmp_path: Path) -> None:
    import subprocess
    with patch("audit_core.phases.p0_scoping.scope_recon.run") as m:
        m.return_value = subprocess.CompletedProcess([], 128, stdout="", stderr="")
        assert get_git_branch(tmp_path) == ""


def test_git_remote_url(tmp_path: Path) -> None:
    import subprocess
    with patch("audit_core.phases.p0_scoping.scope_recon.run") as m:
        m.return_value = subprocess.CompletedProcess(
            [], 0, stdout="https://github.com/acme/v2.git\n", stderr="",
        )
        assert get_git_remote_url(tmp_path) == "https://github.com/acme/v2.git"


def test_git_remote_no_remote(tmp_path: Path) -> None:
    import subprocess
    with patch("audit_core.phases.p0_scoping.scope_recon.run") as m:
        m.return_value = subprocess.CompletedProcess([], 2, stdout="", stderr="")
        assert get_git_remote_url(tmp_path) == ""


# ── upgrade model detection ────────────────────────────────────────────────


def test_detect_uups(tmp_path: Path) -> None:
    _write(
        tmp_path / "src" / "Vault.sol",
        "import {UUPSUpgradeable} from '@oz/proxy/utils/UUPSUpgradeable.sol';",
    )
    assert _detect_upgrade_model(tmp_path) == "UUPS"


def test_detect_transparent_proxy(tmp_path: Path) -> None:
    _write(
        tmp_path / "src" / "ProxyDeploy.sol",
        "new TransparentUpgradeableProxy(impl, admin, data);",
    )
    assert _detect_upgrade_model(tmp_path) == "TransparentProxy"


def test_detect_beacon(tmp_path: Path) -> None:
    _write(
        tmp_path / "src" / "Factory.sol",
        "BeaconProxy proxy = new BeaconProxy(beacon, data);",
    )
    assert _detect_upgrade_model(tmp_path) == "Beacon"


def test_detect_diamond(tmp_path: Path) -> None:
    _write(
        tmp_path / "src" / "Diamond.sol",
        "function diamondCut(IDiamondCut.FacetCut[] memory cuts) external {",
    )
    assert _detect_upgrade_model(tmp_path) == "Diamond"


def test_detect_no_upgrade(tmp_path: Path) -> None:
    _write(tmp_path / "src" / "Simple.sol", "contract Simple {}")
    assert _detect_upgrade_model(tmp_path) == ""


def test_detect_upgrade_no_src_dir(tmp_path: Path) -> None:
    assert _detect_upgrade_model(tmp_path) == ""


def test_detect_upgrade_model_scans_all_source_dirs(tmp_path: Path) -> None:
    # #894: a mixed Hardhat+Foundry repo keeps contracts under both src/ and
    # contracts/. The UUPS marker lives only in contracts/, so a scan that
    # stopped after the first existing dir (src/) would miss it.
    _write(tmp_path / "src" / "Plain.sol", "contract Plain {}")
    _write(tmp_path / "contracts" / "Proxy.sol",
           "contract P is UUPSUpgradeable { function _authorizeUpgrade(address) internal {} }")
    assert _detect_upgrade_model(tmp_path) == "UUPS"


def test_detect_upgrade_model_multiple_patterns_is_deterministic(
    tmp_path: Path, tmp_path_factory,
) -> None:
    # A repo carrying two upgrade families was left unpinned: with first-file-
    # wins the reported model was decided by which source dir a pattern happened
    # to live in, so swapping the two file bodies flipped the answer and the
    # second surface was dropped entirely. Phase 2 trust boundaries and the
    # phase 4 upgradeability lane route off `scope.upgradeModel`, so a dropped
    # UUPS `_authorizeUpgrade` never gets reviewed. Both models must be reported,
    # in a fixed order that does not depend on directory or filesystem order.
    # (#3126)
    diamond = "function diamondCut(IDiamondCut.FacetCut[] memory c) external {}"
    uups = "contract P is UUPSUpgradeable { }"

    _write(tmp_path / "src" / "S.sol", diamond)
    _write(tmp_path / "contracts" / "C.sol", uups)
    assert _detect_upgrade_model(tmp_path) == "UUPS, Diamond"

    # Same repo, the two bodies swapped between the dirs — same answer.
    other = tmp_path_factory.mktemp("swapped")
    _write(other / "src" / "S.sol", uups)
    _write(other / "contracts" / "C.sol", diamond)
    assert _detect_upgrade_model(other) == "UUPS, Diamond"


# ── orchestrator ────────────────────────────────────────────────────────────


def test_run_scope_recon_no_git(tmp_path: Path) -> None:
    _write(tmp_path / "foundry.toml", "[profile.default]")
    _write(tmp_path / "src" / "Vault.sol", "pragma solidity ^0.8.0;")
    (tmp_path / "lib" / "openzeppelin-contracts").mkdir(parents=True)

    result = run_scope_recon(tmp_path, output_dir=tmp_path / "out")
    assert isinstance(result, ScopeArtefact)
    assert result.target.framework == "foundry"
    assert "src/Vault.sol" in result.inScope
    assert any(d.name == "openzeppelin-contracts" for d in result.dependencies)


def test_run_scope_recon_with_git(tmp_path: Path) -> None:
    _write(tmp_path / "foundry.toml", "[profile.default]")
    _write(tmp_path / "src" / "Vault.sol", "pragma solidity ^0.8.0;")
    (tmp_path / ".git").mkdir()

    import subprocess
    with patch("audit_core.phases.p0_scoping.scope_recon.run") as m:
        m.return_value = subprocess.CompletedProcess(
            [], 0, stdout="abc123def456\n", stderr="",
        )
        result = run_scope_recon(tmp_path, output_dir=tmp_path / "out")

    assert result.target.commit == "abc123def456"
    assert result.target.framework == "foundry"


def test_run_scope_recon_to_dict(tmp_path: Path) -> None:
    _write(tmp_path / "src" / "A.sol", "pragma solidity ^0.8.0;")
    result = run_scope_recon(tmp_path, output_dir=tmp_path / "out")
    d = result.to_dict()
    assert isinstance(d, dict)
    assert "engagement" in d
    assert "target" in d
    assert "inScope" in d
    assert "dependencies" in d


def test_run_scope_recon_npm_deps(tmp_path: Path) -> None:
    _write(tmp_path / "contracts" / "V.sol", "pragma solidity ^0.8.0;")
    _write(tmp_path / "package.json", json.dumps({
        "dependencies": {"@openzeppelin/contracts": "^5.0.0"},
    }))
    _write(tmp_path / "hardhat.config.ts", "export default {}")
    result = run_scope_recon(tmp_path, output_dir=tmp_path / "out")
    assert result.target.framework == "hardhat"
    assert any(d.name == "@openzeppelin/contracts" for d in result.dependencies)


def test_run_scope_recon_upgrade_detection(tmp_path: Path) -> None:
    _write(
        tmp_path / "src" / "Vault.sol",
        "import {UUPSUpgradeable} from '@oz/proxy/utils/UUPSUpgradeable.sol';",
    )
    result = run_scope_recon(tmp_path, output_dir=tmp_path / "out")
    assert result.upgradeModel == "UUPS"


def test_run_scope_recon_empty_repo(tmp_path: Path) -> None:
    result = run_scope_recon(tmp_path, output_dir=tmp_path / "out")
    assert result.inScope == []
    assert result.dependencies == []
    assert result.upgradeModel == ""
    assert result.target.framework == ""


def test_run_scope_recon_skip_tools(tmp_path: Path) -> None:
    _write(tmp_path / "foundry.toml", "[profile.default]")
    result = run_scope_recon(tmp_path, output_dir=tmp_path / "out", skip_tools=True)
    assert isinstance(result, ScopeArtefact)


# ── Soroban / Stellar detection ────────────────────────────────────────────


def test_detect_soroban_framework(tmp_path: Path) -> None:
    _write(tmp_path / "contracts" / "token" / "Cargo.toml", """\
[package]
name = "token"

[dependencies]
soroban-sdk = "21.0.0"
""")
    assert detect_framework(tmp_path) == "soroban"


def test_detect_soroban_stellar_strkey(tmp_path: Path) -> None:
    _write(tmp_path / "Cargo.toml", """\
[dependencies]
stellar-strkey = "0.0.8"
""")
    assert detect_framework(tmp_path) == "soroban"


def test_detect_soroban_not_plain_rust(tmp_path: Path) -> None:
    """A plain Rust project without soroban-sdk is NOT detected as soroban."""
    _write(tmp_path / "Cargo.toml", """\
[package]
name = "my-tool"

[dependencies]
serde = "1.0"
""")
    assert detect_framework(tmp_path) == ""


def test_detect_soroban_ignores_target_dir(tmp_path: Path) -> None:
    """Cargo.toml inside target/ should be ignored."""
    _write(tmp_path / "target" / "release" / "build" / "soroban-sdk-xxx" / "Cargo.toml", """\
[dependencies]
soroban-sdk = "21.0.0"
""")
    assert detect_framework(tmp_path) == ""


def test_foundry_takes_priority_over_soroban(tmp_path: Path) -> None:
    """EVM frameworks still take priority when config files exist."""
    _write(tmp_path / "foundry.toml", "[profile.default]")
    _write(tmp_path / "contracts" / "Cargo.toml", """\
[dependencies]
soroban-sdk = "21.0.0"
""")
    assert detect_framework(tmp_path) == "foundry"


# ── Rust source file detection ─────────────────────────────────────────────


def test_detect_rust_files(tmp_path: Path) -> None:
    _write(tmp_path / "contracts" / "token" / "src" / "lib.rs", "pub fn init() {}")
    _write(tmp_path / "contracts" / "token" / "src" / "storage.rs", "pub mod s;")
    files = detect_rust_source_files(tmp_path)
    assert len(files) == 2
    assert any("lib.rs" in f for f in files)


def test_detect_rust_files_excludes_tests(tmp_path: Path) -> None:
    _write(tmp_path / "src" / "lib.rs", "pub fn init() {}")
    _write(tmp_path / "src" / "tests" / "test_lib.rs", "fn test_it() {}")
    files = detect_rust_source_files(tmp_path)
    assert len(files) == 1
    assert "lib.rs" in files[0]


def test_detect_rust_files_excludes_target(tmp_path: Path) -> None:
    _write(tmp_path / "src" / "lib.rs", "pub fn init() {}")
    _write(tmp_path / "src" / "target" / "release" / "build.rs", "fn main() {}")
    files = detect_rust_source_files(tmp_path)
    assert len(files) == 1


def test_detect_rust_files_empty(tmp_path: Path) -> None:
    files = detect_rust_source_files(tmp_path)
    assert files == []


# ── Cargo dependency detection ─────────────────────────────────────────────


def test_detect_deps_cargo(tmp_path: Path) -> None:
    _write(tmp_path / "Cargo.toml", """\
[package]
name = "myproject"

[dependencies]
soroban-sdk = "21.0.0"
soroban-token-sdk = "21.0.0"

[dev-dependencies]
soroban-test = "21.0.0"
""")
    deps = detect_dependencies_cargo(tmp_path)
    names = [d.name for d in deps]
    assert "soroban-sdk" in names
    assert "soroban-token-sdk" in names
    # dev-dependencies should be excluded
    assert "soroban-test" not in names
    assert all(d.type == "cargo" for d in deps)


def test_detect_deps_cargo_ignores_target(tmp_path: Path) -> None:
    _write(tmp_path / "target" / "debug" / "Cargo.toml", """\
[dependencies]
x = "1.0"
""")
    deps = detect_dependencies_cargo(tmp_path)
    assert deps == []


def test_detect_deps_cargo_empty(tmp_path: Path) -> None:
    deps = detect_dependencies_cargo(tmp_path)
    assert deps == []


# ── Soroban scope recon orchestration ──────────────────────────────────────


def test_run_scope_recon_soroban(tmp_path: Path) -> None:
    _write(tmp_path / "contracts" / "endpoint" / "Cargo.toml", """\
[package]
name = "endpoint"

[dependencies]
soroban-sdk = "21.0.0"
""")
    _write(tmp_path / "contracts" / "endpoint" / "src" / "lib.rs", "pub fn init() {}")
    _write(tmp_path / "contracts" / "endpoint" / "src" / "storage.rs", "pub mod s;")

    result = run_scope_recon(tmp_path, output_dir=tmp_path / "out")
    assert result.target.framework == "soroban"
    assert len(result.inScope) == 2
    assert any(".rs" in f for f in result.inScope)
    assert any(d.type == "cargo" for d in result.dependencies)


# ── #1748 Medium: npm manifest robustness ──────────────────────────────────


def test_detect_deps_npm_top_level_array(tmp_path: Path) -> None:
    # #1748: a valid-JSON array/scalar top level must degrade, not AttributeError.
    _write(tmp_path / "package.json", "[1, 2, 3]")
    assert detect_dependencies_npm(tmp_path) == []


def test_detect_deps_npm_null_and_string_sections(tmp_path: Path) -> None:
    # #1748: dependencies=null and devDependencies="x" (wrong shape) must not
    # crash on .items(); they are skipped.
    _write(tmp_path / "package.json", json.dumps({
        "dependencies": None,
        "devDependencies": "openzeppelin",
    }))
    assert detect_dependencies_npm(tmp_path) == []


def test_detect_deps_npm_mixed_valid_and_bad_section(tmp_path: Path) -> None:
    # A well-formed section still parses even when the other section is malformed.
    _write(tmp_path / "package.json", json.dumps({
        "dependencies": {"@openzeppelin/contracts": "^5.0.0"},
        "devDependencies": None,
    }))
    deps = detect_dependencies_npm(tmp_path)
    assert [d.name for d in deps] == ["@openzeppelin/contracts"]


def test_detect_deps_npm_non_utf8_does_not_crash(tmp_path: Path) -> None:
    # #1748: read_text() with no encoding raised UnicodeDecodeError (a ValueError,
    # not caught) on a non-UTF-8 package.json — crashing all of Phase 0.
    p = tmp_path / "package.json"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(b'{"dependencies": {"pkg": "1.0.0"}}\xff\xfe')
    deps = detect_dependencies_npm(tmp_path)  # must not raise
    assert isinstance(deps, list)


# ── #1748 Medium: cargo detailed [dependencies.<crate>] sub-tables ─────────


def test_detect_deps_cargo_detailed_subtable(tmp_path: Path) -> None:
    # #1748: [dependencies.<crate>] headers must yield the crate name, and the
    # field lines inside (version/features/git/branch) must NOT become phantom deps.
    _write(tmp_path / "Cargo.toml", """\
[package]
name = "myproject"

[dependencies.soroban-sdk]
version = "21.0.0"
features = ["testutils"]

[dependencies.stellar-strkey]
git = "https://github.com/stellar/rs-stellar-strkey"
branch = "main"

[dependencies]
serde = "1.0"
""")
    deps = detect_dependencies_cargo(tmp_path)
    names = [d.name for d in deps]
    assert "soroban-sdk" in names
    assert "stellar-strkey" in names
    assert "serde" in names
    # phantom field names must never appear
    for phantom in ("version", "features", "git", "branch"):
        assert phantom not in names
    # version is lifted out of the sub-table's version field
    sdk = next(d for d in deps if d.name == "soroban-sdk")
    assert sdk.version == "21.0.0"


def test_detect_deps_cargo_dev_subtable_excluded(tmp_path: Path) -> None:
    # A per-crate dev-dependencies sub-table is still excluded.
    _write(tmp_path / "Cargo.toml", """\
[dependencies.soroban-sdk]
version = "21.0.0"

[dev-dependencies.soroban-test]
version = "21.0.0"
""")
    names = [d.name for d in detect_dependencies_cargo(tmp_path)]
    assert "soroban-sdk" in names
    assert "soroban-test" not in names


# ── #1748 Low: component-precise dir exclusions ─────────────────────────────


def test_detect_deps_cargo_ignores_target_component_not_substring(
    tmp_path: Path,
) -> None:
    # #1748: substring "target/" wrongly matched "mytarget/"; a real crate dir
    # named "mytarget" must be scanned, not skipped.
    _write(tmp_path / "mytarget" / "Cargo.toml", """\
[dependencies]
soroban-sdk = "21.0.0"
""")
    names = [d.name for d in detect_dependencies_cargo(tmp_path)]
    assert "soroban-sdk" in names


def test_detect_rust_files_keeps_test_named_file(tmp_path: Path) -> None:
    # #1748: substring "/test" wrongly excluded a source file named test.rs.
    _write(tmp_path / "src" / "test.rs", "pub fn f() {}")
    _write(tmp_path / "src" / "lib.rs", "pub fn g() {}")
    files = detect_rust_source_files(tmp_path)
    assert any(f.endswith("test.rs") for f in files)
    assert any(f.endswith("lib.rs") for f in files)


def test_detect_soroban_scans_mytarget_dir(tmp_path: Path) -> None:
    # #1748: a crate dir named "mytarget" is not the build "target/" dir.
    _write(tmp_path / "mytarget" / "Cargo.toml", """\
[dependencies]
soroban-sdk = "21.0.0"
""")
    assert detect_framework(tmp_path) == "soroban"


# ── #1748 Low: upgrade-model scan excludes non-source dirs ──────────────────


def test_detect_upgrade_excludes_vendored_and_mock(tmp_path: Path) -> None:
    # #1748: a proxy pattern in a vendored lib/ or a mock dir must not yield a
    # false upgradeModel.
    _write(tmp_path / "lib" / "oz" / "UUPS.sol",
           "contract X is UUPSUpgradeable {}")
    _write(tmp_path / "src" / "mocks" / "MockProxy.sol",
           "contract M is UUPSUpgradeable {}")
    assert _detect_upgrade_model(tmp_path) == ""


def test_detect_upgrade_still_finds_real_source(tmp_path: Path) -> None:
    # A genuine in-scope proxy is still detected after the filter.
    _write(tmp_path / "src" / "core" / "Vault.sol",
           "contract V is UUPSUpgradeable {}")
    assert _detect_upgrade_model(tmp_path) == "UUPS"


# ── #1748 Low: auditor-hint false positive (c4 in erc4626) ──────────────────


def test_previous_audit_c4_not_matched_inside_erc4626(tmp_path: Path) -> None:
    # #1748: the "c4"→Code4rena hint must not fire on "erc4626" ("er<c4>626").
    _write(tmp_path / "audits" / "erc4626-review-2024.pdf", "x")
    entries = detect_previous_audits(tmp_path)
    assert len(entries) == 1
    assert entries[0].auditor == ""


def test_previous_audit_c4_matched_as_token(tmp_path: Path) -> None:
    # A genuine c4 report (hint flanked by separators/edges) is still detected.
    _write(tmp_path / "audits" / "c4-2024-report.pdf", "x")
    entries = detect_previous_audits(tmp_path)
    assert len(entries) == 1
    assert entries[0].auditor == "Code4rena"


def test_previous_audit_named_auditor_still_matched(tmp_path: Path) -> None:
    _write(tmp_path / "audits" / "spearbit-2024-report.pdf", "x")
    entries = detect_previous_audits(tmp_path)
    assert entries[0].auditor == "Spearbit"


# ── #1748 Low: skip_tools now suppresses git subprocess calls ──────────────


def test_run_scope_recon_skip_tools_suppresses_git(tmp_path: Path) -> None:
    # #1748: skip_tools was a dead param — git still ran. It must now suppress
    # the git subprocess calls while static detection keeps working.
    _write(tmp_path / "foundry.toml", "[profile.default]")
    (tmp_path / ".git").mkdir()
    import subprocess
    with patch("audit_core.phases.p0_scoping.scope_recon.run") as m:
        m.return_value = subprocess.CompletedProcess(
            [], 0, stdout="abc123def456\n", stderr="",
        )
        result = run_scope_recon(
            tmp_path, output_dir=tmp_path / "out", skip_tools=True,
        )
    m.assert_not_called()
    assert result.target.commit == ""
    assert result.target.repository == ""
    assert result.target.framework == "foundry"


# ── #1748 Low: git remote URL credentials are redacted ──────────────────────


def test_run_scope_recon_redacts_remote_credentials(tmp_path: Path) -> None:
    # #1748: a remote URL with embedded credentials must be scrubbed before it
    # reaches scope.target.repository and the raw git-metadata file.
    _write(tmp_path / "foundry.toml", "[profile.default]")
    (tmp_path / ".git").mkdir()
    import subprocess

    def fake_run(cmd, **kwargs):
        if "remote" in cmd:
            return subprocess.CompletedProcess(
                [], 0,
                stdout="https://alice:supersecrettoken@github.com/acme/v2.git\n",
                stderr="",
            )
        return subprocess.CompletedProcess([], 0, stdout="abc123\n", stderr="")

    with patch(
        "audit_core.phases.p0_scoping.scope_recon.run", side_effect=fake_run,
    ):
        result = run_scope_recon(tmp_path, output_dir=tmp_path / "out")

    repo_url = result.target.repository
    assert "supersecrettoken" not in repo_url
    assert "alice:" not in repo_url
    assert "[REDACTED]" in repo_url
    assert repo_url.endswith("@github.com/acme/v2.git")
    # The raw git-metadata artifact is redacted too.
    raw = (tmp_path / "out" / "raw" / "git-metadata.txt").read_text()
    assert "supersecrettoken" not in raw


# ── Phase 0 review: scope-recon regressions ────────────────────────────────

_SR = "audit_core.phases.p0_scoping.scope_recon"


def test_audit_report_dates_are_real_dates(tmp_path: Path) -> None:
    # The second alternative matched any 3-9 word characters rather than a month
    # and, being leftmost-matching, shadowed the correct numeric parse — so
    # `audit-2024-01.pdf` came out "2024-audit" and
    # `trailofbits-2023-final.pdf` "2023-ailofbits". `_render_scope` prints the
    # value verbatim in the client-facing Previous Audits table. (#2681)
    from audit_core.phases.p0_scoping.scope_recon import detect_previous_audits

    (tmp_path / "audits").mkdir()
    for name in ("audit-2024-01.pdf", "trailofbits-2023-final.pdf",
                 "halborn-jan-2024.pdf", "openzeppelin_2023_09.pdf"):
        (tmp_path / "audits" / name).write_text("x")
    dates = {e.reportPath.split("/")[-1]: e.date
             for e in detect_previous_audits(tmp_path)}
    assert dates["audit-2024-01.pdf"] == "2024-01"
    assert dates["halborn-jan-2024.pdf"] == "2024-01"
    assert dates["openzeppelin_2023_09.pdf"] == "2023-09"
    # no month to establish → the year alone, never a fabricated one
    assert dates["trailofbits-2023-final.pdf"] == "2023"


def test_custom_source_layout_is_discovered(tmp_path: Path) -> None:
    # Globbing four hard-coded top-level names left a monorepo with
    # `inScope: []` while the framework probe still succeeded, so the caller
    # believed recon had worked and every downstream `if in_scope:` silently
    # fell back to whole-repo behaviour. `upgradeModel` was empty for the same
    # reason. (#2687)
    from audit_core.phases.p0_scoping.scope_recon import run_scope_recon

    (tmp_path / "packages/core/contracts").mkdir(parents=True)
    (tmp_path / "foundry.toml").write_text(
        "[profile.default]\nsrc = 'packages/core/contracts'\n")
    (tmp_path / "packages/core/contracts/Vault.sol").write_text(
        "contract Vault is UUPSUpgradeable {}")
    scope = run_scope_recon(tmp_path, skip_tools=True)
    assert scope.inScope == ["packages/core/contracts/Vault.sol"]
    assert scope.upgradeModel == "UUPS"


def test_nested_layout_falls_back_to_a_whole_repo_walk(tmp_path: Path) -> None:
    # No configured and no conventional directory: discover rather than yield
    # an empty scope. (#2687)
    from audit_core.phases.p0_scoping.scope_recon import detect_solidity_files

    (tmp_path / "modules/vault").mkdir(parents=True)
    (tmp_path / "modules/vault/Vault.sol").write_text("contract V {}")
    assert detect_solidity_files(tmp_path) == ["modules/vault/Vault.sol"]


def test_prior_scope_json_with_invalid_utf8_is_a_no_op(tmp_path: Path) -> None:
    # `UnicodeDecodeError` is a ValueError — neither a json.JSONDecodeError nor
    # an OSError — so one non-UTF-8 byte in a hand-edited scope.json escaped the
    # guard and aborted the whole of Phase 0.1 after all the recon work,
    # producing no scope.json at all. (#2692)
    from audit_core.phases.p0_scoping.scope_recon import run_scope_recon

    (tmp_path / "src").mkdir()
    (tmp_path / "foundry.toml").write_text("[profile.default]")
    (tmp_path / "src/V.sol").write_text("contract V {}")
    out = tmp_path / "out"
    out.mkdir()
    (out / "scope.json").write_bytes(
        b'{"source": {"competitionUrl": "https://cantina.xyz/c/caf\xe9"}}')
    scope = run_scope_recon(tmp_path, output_dir=out, skip_tools=True)
    assert scope.inScope == ["src/V.sol"]


def test_generic_doc_dirs_need_the_audit_name_filter(tmp_path: Path) -> None:
    # The directory branch accepted every .pdf/.md/.html under `security/` and
    # `reports/`, so a design doc and build output were reported as prior audits
    # with empty auditor/date — straight into the client-facing scope.md. The
    # top-level branch always applied the filter. (#2702)
    from audit_core.phases.p0_scoping.scope_recon import detect_previous_audits

    (tmp_path / "docs/security").mkdir(parents=True)
    (tmp_path / "reports").mkdir()
    (tmp_path / "audits").mkdir()
    (tmp_path / "docs/security/threat-model.md").write_text("x")
    (tmp_path / "reports/coverage.html").write_text("x")
    (tmp_path / "audits/whatever.pdf").write_text("x")
    paths = {e.reportPath for e in detect_previous_audits(tmp_path)}
    assert paths == {"audits/whatever.pdf"}


def test_rust_scoping_covers_crates_and_excludes_mocks(tmp_path: Path) -> None:
    # `detect_rust_source_files` searched only src/contracts/protocol, so a
    # Soroban workspace under `crates/` got `inScope: []` — and p3's
    # `_RS_SOURCE_DIRS` already knew about that layout, so the two modules
    # disagreed. Its exclusion set also omitted mock/mocks, so `src/mocks/*.rs`
    # was in scope while `src/mocks/*.sol` was not. (#2707)
    from audit_core.phases.p0_scoping.scope_recon import detect_rust_source_files

    (tmp_path / "crates/token/src").mkdir(parents=True)
    (tmp_path / "src/mocks").mkdir(parents=True)
    (tmp_path / "crates/token/src/lib.rs").write_text("pub fn f() {}")
    (tmp_path / "src/mocks/fake.rs").write_text("pub fn m() {}")
    assert detect_rust_source_files(tmp_path) == ["crates/token/src/lib.rs"]


def test_cargo_workspace_inheritance_dependency_is_recorded(tmp_path: Path) -> None:
    # `^([\w-]+)\s*=` required `=` immediately after the crate name, so every
    # `crate.workspace = true` — the dominant style in multi-crate Soroban repos
    # — was dropped, and the artifact reported a Soroban target with no
    # soroban-sdk dependency. (#2961)
    from audit_core.phases.p0_scoping.scope_recon import detect_dependencies_cargo

    (tmp_path / "Cargo.toml").write_text(
        '[dependencies]\nsoroban-sdk.workspace = true\nserde = "1.0"\n')
    names = {d.name for d in detect_dependencies_cargo(tmp_path)}
    assert names == {"soroban-sdk", "serde"}


def test_cargo_git_and_path_deps_do_not_record_a_url_as_version(tmp_path) -> None:
    # Taking the first quoted string on the line recorded a git URL / a local
    # filesystem path in `version`, rendered verbatim in the outward-facing
    # scope.md dependency table. The sub-table branch already got this right.
    # (#3005)
    from audit_core.phases.p0_scoping.scope_recon import detect_dependencies_cargo

    (tmp_path / "Cargo.toml").write_text(
        '[dependencies]\n'
        'serde = { git = "https://github.com/serde-rs/serde", rev = "abc123" }\n'
        'localdep = { path = "../local" }\n'
        'pinned = { version = "1.2.3", features = ["x"] }\n'
        'plain = "0.4"\n'
    )
    versions = {d.name: d.version for d in detect_dependencies_cargo(tmp_path)}
    assert versions["serde"] == ""
    assert versions["localdep"] == ""
    assert versions["pinned"] == "1.2.3"
    assert versions["plain"] == "0.4"


def test_cargo_walk_skips_node_modules(tmp_path: Path) -> None:
    # `_is_soroban_project` excluded node_modules for the identical walk;
    # `detect_dependencies_cargo` did not, so a vendored Cargo.toml under
    # node_modules contributed phantom first-party dependencies to scope.json,
    # sbom.json and the client report. (#3011)
    from audit_core.phases.p0_scoping.scope_recon import detect_dependencies_cargo

    (tmp_path / "node_modules/@some/pkg").mkdir(parents=True)
    (tmp_path / "node_modules/@some/pkg/Cargo.toml").write_text(
        '[dependencies]\nwasm-bindgen = "0.2"\n')
    assert detect_dependencies_cargo(tmp_path) == []


def test_out_of_scope_is_recorded(tmp_path: Path) -> None:
    # `run_scope_recon` computed exactly which files it excluded and then
    # discarded that knowledge, so p3's slither `--filter-paths` was empty and
    # triage reported findings inside vendored OpenZeppelin and mock contracts
    # Phase 0 had already ruled out. (#2964)
    from audit_core.phases.p0_scoping.scope_recon import run_scope_recon

    (tmp_path / "foundry.toml").write_text("[profile.default]")
    (tmp_path / "src/test").mkdir(parents=True)
    (tmp_path / "src/mocks").mkdir()
    (tmp_path / "lib/oz").mkdir(parents=True)
    (tmp_path / "src/Vault.sol").write_text("contract V {}")
    (tmp_path / "src/test/Vault.t.sol").write_text("x")
    (tmp_path / "src/mocks/MockERC20.sol").write_text("x")
    (tmp_path / "lib/oz/ERC20.sol").write_text("x")
    scope = run_scope_recon(tmp_path, skip_tools=True)
    assert scope.inScope == ["src/Vault.sol"]
    assert "lib/" in scope.outOfScope
    assert "src/test/Vault.t.sol" in scope.outOfScope
    assert "src/mocks/MockERC20.sol" in scope.outOfScope


def test_missing_repo_path_does_not_raise(tmp_path: Path) -> None:
    # `repo.iterdir()` was unguarded, unlike every other detector in the module,
    # so `run_scope_recon` raised FileNotFoundError — and the MCP tool, unlike
    # the CLI, never validates the path. (#2997)
    from audit_core.phases.p0_scoping.scope_recon import run_scope_recon

    scope = run_scope_recon(tmp_path / "does-not-exist", skip_tools=True)
    assert scope.inScope == []
    a_file = tmp_path / "a-file"
    a_file.write_text("x")
    assert run_scope_recon(a_file, skip_tools=True).inScope == []


def test_upgrade_model_is_deterministic_and_complete(tmp_path: Path) -> None:
    # `rglob` is unsorted and the loop returned on the first hit, so a
    # Diamond-plus-UUPS repo — a very common layout — returned one or the other
    # roughly half the time each, and the same checkout produced a different
    # scope.json on a different machine. (#3001)
    from audit_core.phases.p0_scoping.scope_recon import _detect_upgrade_model

    (tmp_path / "src").mkdir()
    (tmp_path / "src/A.sol").write_text(
        "contract A { function d() public { LibDiamond.x(); } }")
    (tmp_path / "src/B.sol").write_text("contract B is UUPSUpgradeable {}")
    assert _detect_upgrade_model(tmp_path) == "UUPS, Diamond"
    assert _detect_upgrade_model(tmp_path) == _detect_upgrade_model(tmp_path)


def test_known_issue_ids_are_finding_labels_not_prose(tmp_path: Path) -> None:
    # `[HMLQI]\w*-\d+` let `[HMLQI]` match the leading letter of an ordinary
    # word and `\w*` swallow the rest, so `## Modifications-2024 to the vault`
    # and `- Issue-1234 was already reported upstream` became acknowledged
    # findings — and a genuine medium the auditor later files can then be
    # dismissed as pre-known. (#3008)
    from audit_core.phases.p0_scoping.scope_recon import detect_known_issues

    (tmp_path / "known-issues.md").write_text(
        "## Modifications-2024 to the vault\n"
        "- Issue-1234 was already reported upstream\n"
        "## M-01 Real medium finding\n"
        "- L-2: minor thing\n"
    )
    found = {(k.id, k.severity) for k in detect_known_issues(tmp_path)}
    assert found == {("M-01", "medium"), ("L-2", "low")}


# ── acknowledged known issues (#2659) ────────────────────────────────────────


def test_known_issues_capture_an_acknowledged_critical(tmp_path: Path) -> None:
    # The ID class was `[HMLQI]`, so `### [C-01] Critical thing` — the
    # Code4rena/Sherlock convention for a Critical — yielded nothing: the single
    # most consequential acknowledged finding was the one severity silently
    # dropped from scope.knownIssues, so `build_questionnaire` never listed it
    # and Phase 4/8 re-reported a Critical the client had already disclosed.
    # (#2659)
    from audit_core.phases.p0_scoping.scope_recon import detect_known_issues

    (tmp_path / "known-issues.md").write_text(
        "### [C-01] Critical thing\n"
        "- **[C-02]** — another critical\n"
    )
    found = {(k.id, k.severity) for k in detect_known_issues(tmp_path)}
    assert found == {("C-01", "critical"), ("C-02", "critical")}


def test_known_issues_parse_every_heading_and_bullet_form(tmp_path: Path) -> None:
    # The heading/bullet loop had no test at all, so the accepted punctuation —
    # brackets, `-`/`:`/em-dash separators, bold markers — was unpinned. (#2659)
    from audit_core.phases.p0_scoping.scope_recon import detect_known_issues

    (tmp_path / "known-issues.md").write_text(
        "## [H-01] - Heading with brackets\n"
        "## M-02: Heading with colon\n"
        "# Q-03 — Heading with em dash\n"
        "- **[L-04]** — Bold bracketed bullet\n"
        "* I-05: Star bullet\n"
        "- GAS-06 Gas note\n"
    )
    got = {k.id: (k.title, k.severity, k.status) for k in detect_known_issues(tmp_path)}
    assert got["H-01"] == ("Heading with brackets", "high", "acknowledged")
    assert got["M-02"] == ("Heading with colon", "medium", "acknowledged")
    assert got["Q-03"] == ("Heading with em dash", "informational", "acknowledged")
    assert got["L-04"] == ("Bold bracketed bullet", "low", "acknowledged")
    assert got["I-05"] == ("Star bullet", "informational", "acknowledged")
    assert got["GAS-06"][1] == ""  # no severity letter to infer from


def test_known_issues_dedupe_a_repeated_id_across_files(tmp_path: Path) -> None:
    # `seen_ids` spans every candidate file, so the same finding restated in
    # docs/ must not be acknowledged twice. It is also the discovery test for
    # the docs/ and audits/ search roots. (#2659)
    from audit_core.phases.p0_scoping.scope_recon import detect_known_issues

    (tmp_path / "known-issues.md").write_text("## [H-01] - From the root\n")
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs" / "known-issues.md").write_text("## [H-01] - Restated\n")
    (tmp_path / "audits").mkdir()
    (tmp_path / "audits" / "known-bot-report.md").write_text("## [M-09] - From audits\n")
    entries = detect_known_issues(tmp_path)
    assert [e.id for e in entries] == ["H-01", "M-09"]
    assert entries[0].title == "From the root"  # first wins
    assert entries[0].source == "known-issues.md"
    assert entries[1].source == "audits/known-bot-report.md"


def test_known_issues_degrade_on_an_unreadable_file(tmp_path: Path) -> None:
    # A binary/undecodable known-issues.md must not abort Phase 0.1. (#2659)
    from audit_core.phases.p0_scoping.scope_recon import detect_known_issues

    (tmp_path / "known-issues.md").write_bytes(b"\xff\xfe\n## [H-01] - Title\n")
    assert [e.id for e in detect_known_issues(tmp_path)] == ["H-01"]
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs" / "known-issues.md").mkdir()  # a *directory* by that name
    assert [e.id for e in detect_known_issues(tmp_path)] == ["H-01"]


def test_severity_from_id_covers_every_conventional_prefix() -> None:
    # `C` was absent, so an acknowledged Critical carried an empty severity and
    # sorted below an acknowledged QA note. (#2659)
    from audit_core.phases.p0_scoping.scope_recon import _severity_from_id

    assert _severity_from_id("C-01") == "critical"
    assert _severity_from_id("H-01") == "high"
    assert _severity_from_id("M-02") == "medium"
    assert _severity_from_id("L-03") == "low"
    assert _severity_from_id("Q-04") == "informational"
    assert _severity_from_id("I-05") == "informational"
    assert _severity_from_id("GAS-06") == ""
    assert _severity_from_id("") == ""


def test_critical_id_class_still_rejects_prose(tmp_path: Path) -> None:
    # Widening the class to `C` must not reopen #3008: the boundary guard has to
    # keep an ordinary `C…`-initial word out of knownIssues. (#2659)
    from audit_core.phases.p0_scoping.scope_recon import detect_known_issues

    (tmp_path / "known-issues.md").write_text(
        "## Changes-2024 to the vault\n"
        "- Compatibility-1234 was already reported upstream\n"
        "## C-01 Real critical finding\n"
    )
    assert [k.id for k in detect_known_issues(tmp_path)] == ["C-01"]


# ── #3406: the build config may not be at the repo root ────────────────────


def _contest_snapshot(root: Path) -> None:
    """The contest-snapshot layout: the hardhat project is one level down."""
    _write(root / "README.md", "# Kuiper\n")
    _write(root / "contracts" / "hardhat.config.ts", "export default {}")
    _write(root / "contracts" / "package.json", json.dumps(
        {"dependencies": {"@openzeppelin/contracts": "4.3.2"},
         "devDependencies": {"hardhat": "2.6.4"}}))
    _write(root / "contracts" / "contracts" / "Auction.sol", "contract Auction {}")
    _write(root / "contracts" / "contracts" / "Basket.sol", "contract Basket {}")


def test_framework_is_found_one_level_down(tmp_path: Path) -> None:
    # Probing the repo root alone returned "" for the single most common contest
    # layout, and `detect_solidity_files` globs recursively — so `inScope` looked
    # complete while framework and dependencies were empty. (#3406)
    _contest_snapshot(tmp_path)
    assert detect_framework(tmp_path) == "hardhat"


def test_the_discovered_project_root_is_recorded(tmp_path: Path) -> None:
    from audit_core.phases.p0_scoping.scope_recon import project_root_rel

    _contest_snapshot(tmp_path)
    assert project_root_rel(tmp_path) == "contracts"


def test_the_repo_root_records_an_empty_project_root(tmp_path: Path) -> None:
    from audit_core.phases.p0_scoping.scope_recon import project_root_rel

    _write(tmp_path / "foundry.toml", "[profile.default]")
    assert project_root_rel(tmp_path) == ""


def test_dependencies_resolve_against_the_nested_project(tmp_path: Path) -> None:
    # The other half of the same failure: 15 dependencies read as 0, so the SBOM
    # and every version-specific integration check ran blind. (#3406)
    _contest_snapshot(tmp_path)
    scope = run_scope_recon(tmp_path, skip_tools=True)
    assert scope.target.framework == "hardhat"
    assert scope.target.projectRoot == "contracts"
    assert {d.name for d in scope.dependencies} == {
        "@openzeppelin/contracts", "hardhat"}


def test_vendored_config_never_wins_the_shallowest_hit(tmp_path: Path) -> None:
    # A foundry `lib/` is full of dependencies that each ship a foundry.toml; a
    # naive shallowest-hit walk would resolve the project root into one of them.
    _write(tmp_path / "packages" / "core" / "foundry.toml", "[profile.default]")
    _write(tmp_path / "lib" / "forge-std" / "foundry.toml", "[profile.default]")
    _write(tmp_path / "node_modules" / "hardhat" / "hardhat.config.js", "{}")
    from audit_core.phases.p0_scoping.scope_recon import find_project_root

    root, framework = find_project_root(tmp_path)
    assert framework == "foundry"
    assert root == tmp_path / "packages" / "core"


def test_a_root_config_still_beats_a_nested_one(tmp_path: Path) -> None:
    _write(tmp_path / "foundry.toml", "[profile.default]")
    _write(tmp_path / "contracts" / "hardhat.config.ts", "export default {}")
    assert detect_framework(tmp_path) == "foundry"


def test_no_config_anywhere_is_still_empty(tmp_path: Path) -> None:
    _write(tmp_path / "src" / "Vault.sol", "contract Vault {}")
    assert detect_framework(tmp_path) == ""


def test_nested_hardhat_sources_setting_is_honoured(tmp_path: Path) -> None:
    # `sources` is declared in the nested config and is relative to it, so the
    # in-scope paths must be prefixed with the project root to resolve from the
    # repo the caller passed.
    _write(tmp_path / "contracts" / "hardhat.config.ts",
           "export default { paths: { sources: './protocol' } }")
    _write(tmp_path / "contracts" / "protocol" / "Basket.sol", "contract Basket {}")
    assert detect_solidity_files(tmp_path) == ["contracts/protocol/Basket.sol"]


def test_source_files_without_a_build_config_are_reported_as_degraded(
    tmp_path: Path,
) -> None:
    # The half-failure said out loud: populated inScope plus an empty framework
    # used to be indistinguishable from a clean recon. (#3406)
    _write(tmp_path / "src" / "Vault.sol", "contract Vault {}")
    scope = run_scope_recon(tmp_path, skip_tools=True)
    assert scope.inScope == ["src/Vault.sol"]
    assert scope.target.framework == ""
    assert scope.degraded is True
    assert scope.completeness < 1.0
    assert "no build config" in scope.notes


def test_a_resolved_framework_leaves_the_recon_clean(tmp_path: Path) -> None:
    _contest_snapshot(tmp_path)
    scope = run_scope_recon(tmp_path, skip_tools=True)
    assert scope.degraded is False
    assert scope.completeness == 1.0
    assert scope.notes == ""


# ── #3412: the upgrade-pattern set covers the space ─────────────────────────


_CLONE_FACTORY = """
import { Clones } from "@openzeppelin/contracts/proxy/Clones.sol";
contract Factory {
    address public auctionImpl;
    function createBasket() external returns (address) {
        IAuction newAuction = IAuction(Clones.clone(address(auctionImpl)));
        IBasket newBasket = IBasket(Clones.clone(address(basketImpl)));
        return address(newBasket);
    }
}
"""


def test_a_clone_factory_is_an_upgrade_model(tmp_path: Path) -> None:
    # EIP-1167 was in neither pattern set, so a clone-factory protocol reported
    # upgradeModel: "" — indistinguishable from "not upgradeable" — and the
    # upgradeability lane, p3 proxy_scan gating and storage_layout_viz all
    # stood down on a target whose implementations are permissionlessly
    # initializable. (#3412)
    from audit_core.phases.p0_scoping.scope_recon import _detect_upgrade_model

    _write(tmp_path / "contracts" / "Factory.sol", _CLONE_FACTORY)
    assert "MinimalProxy" in _detect_upgrade_model(tmp_path)


def test_the_initializer_surface_is_reported_alongside_the_family(
    tmp_path: Path,
) -> None:
    # Orthogonal to "which proxy family": it is what tells the lane there is
    # storage-init surface worth reading, and it is where the bug lives on both
    # a Clones target and a UUPS one.
    from audit_core.phases.p0_scoping.scope_recon import _detect_upgrade_model

    _write(tmp_path / "contracts" / "Factory.sol", _CLONE_FACTORY)
    _write(tmp_path / "contracts" / "Basket.sol", """
        contract Basket is ERC20Upgradeable {
            function initialize(Proposal memory p) public override {
                __ERC20_init(p.name, p.symbol);
            }
        }
    """)
    model = _detect_upgrade_model(tmp_path)
    assert "MinimalProxy" in model
    assert "InitializerBased" in model


def test_an_initializer_alone_is_not_an_upgrade_model(tmp_path: Path) -> None:
    # A one-shot constructor replacement is normal in a non-upgradeable
    # contract, so it must not manufacture an upgrade model on its own.
    from audit_core.phases.p0_scoping.scope_recon import _detect_upgrade_model

    _write(tmp_path / "contracts" / "T.sol",
           "contract T { function initialize() external initializer {} }")
    assert _detect_upgrade_model(tmp_path) == ""


def test_every_proxy_family_is_recognised(tmp_path: Path) -> None:
    from audit_core.phases.p0_scoping.scope_recon import _detect_upgrade_model

    cases = {
        "UUPS": "contract C { function _authorizeUpgrade(address) internal {} }",
        "TransparentProxy": "import {ProxyAdmin} from 'oz/ProxyAdmin.sol';",
        "Beacon": "import {UpgradeableBeacon} from 'oz/UpgradeableBeacon.sol';",
        "Diamond": "import {LibDiamond} from './LibDiamond.sol';",
        "MinimalProxy": "contract F { function f() external { Clones.clone(a); } }",
        "MetaProxy": "contract C { /* MetaProxy ERC3448 */ }",
        "ERC1967Storage": "contract C { bytes32 constant _IMPLEMENTATION_SLOT = 0x0; }",
        "NamespacedStorage": "/// @custom:storage-location erc7201:x.main",
        "MutableImplementation":
            "contract C { function setImplementation(address a) external {} }",
    }
    for expected, source in cases.items():
        repo = tmp_path / expected
        _write(repo / "contracts" / "C.sol", source)
        assert expected in _detect_upgrade_model(repo), expected


def test_none_found_is_distinguished_from_not_upgradeable(tmp_path: Path) -> None:
    # A pattern scan can claim "no upgrade surface found"; it cannot claim "not
    # upgradeable", and every consumer read the empty string as the latter.
    from audit_core.phases.p0_scoping.scope_recon import (
        UPGRADE_SURFACE_DETECTED,
        UPGRADE_SURFACE_NONE_FOUND,
        UPGRADE_SURFACE_UNKNOWN,
        scan_upgrade_patterns,
    )

    _write(tmp_path / "plain" / "contracts" / "T.sol", "contract T {}")
    assert scan_upgrade_patterns(tmp_path / "plain") == (
        "", UPGRADE_SURFACE_NONE_FOUND)

    (tmp_path / "empty").mkdir()
    assert scan_upgrade_patterns(tmp_path / "empty") == (
        "", UPGRADE_SURFACE_UNKNOWN)

    _write(tmp_path / "clone" / "contracts" / "F.sol", _CLONE_FACTORY)
    models, status = scan_upgrade_patterns(tmp_path / "clone")
    assert status == UPGRADE_SURFACE_DETECTED
    assert models


def test_the_surface_status_reaches_scope_json(tmp_path: Path) -> None:
    _write(tmp_path / "contracts" / "Factory.sol", _CLONE_FACTORY)
    scope = run_scope_recon(tmp_path, skip_tools=True)
    assert "MinimalProxy" in scope.upgradeModel
    assert scope.upgradeSurface == "detected"


def test_the_p1_pattern_set_agrees_with_p0(tmp_path: Path) -> None:
    # The two scanned for different things, so a clone factory matched neither
    # and both artefacts reported "".
    from audit_core.phases.p1_fingerprinting.surface_scan import UPGRADE_PATTERNS

    for source in (_CLONE_FACTORY,
                   "contract C { function _authorizeUpgrade(address) internal {} }",
                   "contract C { function setImplementation(address a) external {} }"):
        assert UPGRADE_PATTERNS.search(source), source


# ── a generated build/ copy is not the audited source (#3498) ──────────────

_A_SOL = """\
pragma solidity ^0.8.0;

contract A {
    function f() external {}
}
"""


class TestATestRootedProjectScopesToItsRealCode:
    """The Swivel contest keeps its 14 audited contracts under `gost/test/` and
    `cp`s them into `gost/build/` from its own Makefile. `inScope` came back as
    the generated staging directory and `outOfScope` as the entire audited
    codebase -- and because `inScope` was non-empty, the #2687 empty-scope guard
    never fired. (#3498)"""

    def test_the_reported_layout_selects_the_original(self, tmp_path: Path) -> None:
        from audit_core.phases.p0_scoping.scope_recon import select_solidity_files

        (tmp_path / "pkg" / "test" / "foo").mkdir(parents=True)
        (tmp_path / "pkg" / "build" / "foo").mkdir(parents=True)
        (tmp_path / "pkg" / "test" / "foo" / "A.sol").write_text(_A_SOL)
        (tmp_path / "pkg" / "build" / "foo" / "A.sol").write_text(_A_SOL)

        files, excluded = select_solidity_files(tmp_path)
        assert files == ["pkg/test/foo/A.sol"]
        assert "pkg/build/foo/A.sol" in excluded

    def test_build_is_a_build_output_directory(self, tmp_path: Path) -> None:
        # `build/` is the Truffle default and the conventional name for any
        # hand-rolled `solc` + `abigen` pipeline. It was missing from the set,
        # so generated Solidity was treated as first-class source.
        from audit_core.phases.p0_scoping.scope_recon import select_solidity_files

        (tmp_path / "src").mkdir()
        (tmp_path / "build").mkdir()
        (tmp_path / "src" / "A.sol").write_text(_A_SOL)
        (tmp_path / "build" / "Generated.sol").write_text("contract G {}\n")

        files, excluded = select_solidity_files(tmp_path)
        assert files == ["src/A.sol"]
        # Recorded as a prefix -- p3's slither `--filter-paths` consumes these,
        # so one entry covers every file beneath it.
        assert "build/" in excluded

    def test_the_relaxation_is_recorded_in_the_notes(self, tmp_path: Path) -> None:
        from audit_core.phases.p0_scoping.scope_recon import select_solidity_files

        (tmp_path / "test" / "foo").mkdir(parents=True)
        (tmp_path / "test" / "foo" / "A.sol").write_text(_A_SOL)
        notes: list[str] = []
        files, _ = select_solidity_files(tmp_path, notes)
        assert files == ["test/foo/A.sol"]
        assert notes and "unambiguous exclusions" in notes[0]

    def test_a_normal_layout_still_excludes_tests(self, tmp_path: Path) -> None:
        # The relaxation is a LAST resort, not a widening: with real source
        # present, `test/` stays out.
        from audit_core.phases.p0_scoping.scope_recon import select_solidity_files

        (tmp_path / "src").mkdir()
        (tmp_path / "test").mkdir()
        (tmp_path / "src" / "A.sol").write_text(_A_SOL)
        (tmp_path / "test" / "A.t.sol").write_text("contract T {}\n")

        files, excluded = select_solidity_files(tmp_path)
        assert files == ["src/A.sol"]
        assert "test/" in excluded

    def test_the_swap_never_runs_backwards(self, tmp_path: Path) -> None:
        # Getting the direction wrong is the same bug pointing the other way:
        # it would exclude the audited file in favour of the build artefact.
        from audit_core.phases.p0_scoping.scope_recon import select_solidity_files

        (tmp_path / "src").mkdir()
        (tmp_path / "build").mkdir()
        (tmp_path / "src" / "A.sol").write_text(_A_SOL)
        (tmp_path / "build" / "A.sol").write_text(_A_SOL)

        files, _ = select_solidity_files(tmp_path)
        assert files == ["src/A.sol"]

    def test_the_selection_provenance_reaches_scope_json(
        self, tmp_path: Path,
    ) -> None:
        from audit_core.phases.p0_scoping.scope_recon import run_scope_recon

        (tmp_path / "pkg" / "test" / "foo").mkdir(parents=True)
        (tmp_path / "pkg" / "build" / "foo").mkdir(parents=True)
        (tmp_path / "pkg" / "test" / "foo" / "A.sol").write_text(_A_SOL)
        (tmp_path / "pkg" / "build" / "foo" / "A.sol").write_text(_A_SOL)

        scope = run_scope_recon(tmp_path, skip_tools=True)
        assert scope.inScope == ["pkg/test/foo/A.sol"]
        assert "pkg/build/foo/A.sol" in scope.outOfScope
        # Both the relaxation and the missing build config are recorded; the
        # build-config branch used to ASSIGN notes and clobber the first.
        assert "unambiguous exclusions" in scope.notes
