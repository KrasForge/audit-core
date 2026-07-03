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
    detect_dependencies_foundry,
    detect_dependencies_npm,
    detect_framework,
    detect_solidity_files,
    get_git_branch,
    get_git_commit,
    get_git_remote_url,
    run_scope_recon,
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


def test_detect_sol_files_with_lib(tmp_path: Path) -> None:
    _write(tmp_path / "src" / "A.sol", "// A")
    _write(tmp_path / "lib" / "oz" / "B.sol", "// B")
    files = detect_solidity_files(tmp_path)
    assert "src/A.sol" in files
    assert "lib/oz/B.sol" in files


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
