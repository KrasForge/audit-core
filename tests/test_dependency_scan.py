"""Tests for Phase 1.2.4 — Dependency Scan."""

from __future__ import annotations

from subprocess import CompletedProcess

import pytest

import audit_core.phases.p1_fingerprinting.dependency_scan as depmod
from audit_core.models import Dependency
from audit_core.phases.p1_fingerprinting.dependency_scan import (
    _DEP_DEFS,
    _OZ_IMPORT_PATTERN,
    _build_dependencies,
    _collect_oz_imports,
    _collect_source_files,
    _FileScanResult,
    _parse_cargo_deps,
    _parse_semver,
    _rs_crate_references,
    _run_cargo_audit,
    _run_dep_audit,
    _scan_cargo_deps,
    _scan_file,
    _scan_lib_advisories,
    _scan_rs_source_deps,
    run_dependency_scan,
)

# ── pattern matching tests ──────────────────────────────────────────────────


class TestPatternMatching:
    def _find_def(self, name: str):
        return next(d for d in _DEP_DEFS if d.name == name)

    def test_chainlink_patterns(self):
        dep = self._find_def("Chainlink")
        assert dep.pattern.search("AggregatorV3Interface feed;")
        assert dep.pattern.search("latestRoundData()")
        assert dep.type == "oracle"

    def test_pyth_patterns(self):
        dep = self._find_def("Pyth")
        assert dep.pattern.search("IPyth pyth;")
        assert dep.pattern.search("getPriceNoOlderThan(id, age)")

    def test_uniswap_v2_patterns(self):
        dep = self._find_def("Uniswap V2")
        assert dep.pattern.search("IUniswapV2Router router;")
        assert dep.pattern.search("getAmountsOut(amountIn, path)")
        assert dep.type == "dex"

    def test_uniswap_v3_patterns(self):
        dep = self._find_def("Uniswap V3")
        assert dep.pattern.search("ISwapRouter router;")
        assert dep.pattern.search("exactInput(params)")
        assert dep.pattern.search("IUniswapV3Pool pool;")

    def test_balancer_patterns(self):
        dep = self._find_def("Balancer")
        assert dep.pattern.search("IBalancerVault vault;")

    def test_curve_patterns(self):
        dep = self._find_def("Curve")
        assert dep.pattern.search("ICurvePool pool;")
        assert dep.pattern.search("pool.get_dy(i, j, dx)")

    def test_aave_patterns(self):
        dep = self._find_def("Aave")
        assert dep.pattern.search("IAave aave;")
        assert dep.pattern.search("ILendingPool pool;")
        assert dep.type == "lending"
        # Rewritten: this test used to assert that a bare ``IPool pool;`` proves
        # an Aave dependency. Any protocol's own ``IPool`` interface matched, so
        # dependency-free contracts were handed Aave's bug families. (#2821)
        assert not dep.pattern.search("interface IPool { function swap() external; }")

    def test_compound_patterns(self):
        dep = self._find_def("Compound")
        assert dep.pattern.search("CToken cToken;")
        assert dep.pattern.search("CErc20 market;")

    def test_layerzero_patterns(self):
        dep = self._find_def("LayerZero")
        assert dep.pattern.search("lzReceive(origin, guid, message)")
        assert dep.pattern.search("ILayerZeroEndpoint endpoint;")
        assert dep.type == "bridge"

    def test_ccip_patterns(self):
        dep = self._find_def("Chainlink CCIP")
        assert dep.pattern.search("ccipReceive(message)")
        assert dep.pattern.search("IRouterClient router;")

    def test_wormhole_patterns(self):
        dep = self._find_def("Wormhole")
        assert dep.pattern.search("IWormhole wormhole;")
        assert dep.pattern.search("parseAndVerifyVM(encodedVM)")

    def test_erc4626_patterns(self):
        dep = self._find_def("ERC-4626")
        assert dep.pattern.search("contract Vault is ERC4626 {")
        assert dep.pattern.search("convertToShares(assets)")
        assert dep.type == "vault-standard"

    def test_uups_proxy_patterns(self):
        dep = self._find_def("Proxy (UUPS)")
        assert dep.pattern.search("UUPSUpgradeable")
        assert dep.pattern.search("_authorizeUpgrade(impl)")
        assert dep.type == "proxy"

    def test_transparent_proxy_patterns(self):
        dep = self._find_def("Proxy (Transparent)")
        assert dep.pattern.search("TransparentUpgradeableProxy")
        assert dep.pattern.search("ProxyAdmin admin;")

    def test_beacon_proxy_patterns(self):
        dep = self._find_def("Proxy (Beacon)")
        assert dep.pattern.search("BeaconProxy proxy;")
        assert dep.pattern.search("UpgradeableBeacon beacon;")

    def test_diamond_proxy_patterns(self):
        dep = self._find_def("Proxy (Diamond/EIP-2535)")
        assert dep.pattern.search("DiamondCut")
        assert dep.pattern.search("IDiamondCut.FacetCut[]")

    def test_eip712_permit_patterns(self):
        dep = self._find_def("EIP-712 / Permit")
        assert dep.pattern.search("ECDSA.recover(hash, sig)")
        assert dep.pattern.search("ecrecover(hash, v, r, s)")
        assert dep.pattern.search("DOMAIN_SEPARATOR")
        assert dep.pattern.search("ERC20Permit")
        assert dep.type == "signature"

    def test_merkle_proof_patterns(self):
        dep = self._find_def("MerkleProof")
        assert dep.pattern.search("MerkleProof.verify(proof, root, leaf)")

    def test_oz_access_control_pattern(self):
        dep = self._find_def("OpenZeppelin AccessControl")
        assert dep.pattern.search(
            'import "@openzeppelin/contracts/access/AccessControl.sol";'
        )
        assert dep.type == "access-control"

    def test_oz_reentrancy_guard_pattern(self):
        dep = self._find_def("OpenZeppelin ReentrancyGuard")
        assert dep.pattern.search(
            'import "@openzeppelin/contracts/utils/ReentrancyGuard.sol";'
        )

    def test_oz_import_pattern(self):
        m = _OZ_IMPORT_PATTERN.search(
            'import "@openzeppelin/contracts/token/ERC20/ERC20.sol";'
        )
        assert m and m.group(1) == "@openzeppelin/contracts/token/ERC20/ERC20.sol"


# ── per-file scan tests ────────────────────────────────────────────────────


def test_scan_file_vault_with_chainlink(tmp_path):
    sol = tmp_path / "Vault.sol"
    sol.write_text(
        """
pragma solidity ^0.8.0;

import "@openzeppelin/contracts/access/AccessControl.sol";
import "@openzeppelin/contracts/token/ERC20/extensions/ERC4626.sol";

contract Vault is ERC4626, AccessControl {
    AggregatorV3Interface public priceFeed;

    function getPrice() public view returns (uint256) {
        (, int256 price,,,) = priceFeed.latestRoundData();
        return uint256(price);
    }

    function deposit(uint256 assets) external {
        uint256 shares = convertToShares(assets);
    }
}
"""
    )
    result = _scan_file(sol, "Vault.sol")
    assert "Chainlink" in result.deps_found
    assert "ERC-4626" in result.deps_found
    assert "OpenZeppelin AccessControl" in result.deps_found
    assert any("@openzeppelin" in imp for imp in result.oz_imports)


def test_scan_file_bridge(tmp_path):
    sol = tmp_path / "Bridge.sol"
    sol.write_text(
        """
pragma solidity ^0.8.0;

import {ILayerZeroEndpoint} from "@layerzerolabs/contracts/interfaces/ILayerZeroEndpoint.sol";

contract Bridge {
    function lzReceive(uint16, bytes memory, uint64, bytes memory) external {
    }

    function _verify(bytes32[] memory proof, bytes32 root) internal {
        MerkleProof.verify(proof, root, leaf);
    }
}
"""
    )
    result = _scan_file(sol, "Bridge.sol")
    assert "LayerZero" in result.deps_found
    assert "MerkleProof" in result.deps_found


def test_scan_file_no_deps(tmp_path):
    sol = tmp_path / "Simple.sol"
    sol.write_text(
        """
pragma solidity ^0.8.0;

contract Simple {
    uint256 public value;
    function setValue(uint256 v) external { value = v; }
}
"""
    )
    result = _scan_file(sol, "Simple.sol")
    assert result.deps_found == []
    assert result.oz_imports == []


# ── builder tests ───────────────────────────────────────────────────────────


def test_build_dependencies_merges_files():
    results = [
        _FileScanResult(path="Vault.sol", deps_found=["Chainlink", "ERC-4626"]),
        _FileScanResult(path="Strategy.sol", deps_found=["Chainlink", "Aave"]),
    ]
    deps = _build_dependencies(results, [])
    names = [d.name for d in deps]
    assert "Chainlink" in names
    assert "ERC-4626" in names
    assert "Aave" in names

    chainlink = next(d for d in deps if d.name == "Chainlink")
    assert "Vault.sol" in chainlink.files
    assert "Strategy.sol" in chainlink.files
    assert chainlink.type == "oracle"
    assert len(chainlink.bugFamilies) > 0


def test_build_dependencies_merges_scope_seed():
    scope_deps = [
        {
            "name": "Custom Oracle",
            "type": "oracle",
            "bugFamilies": ["Custom staleness check"],
        }
    ]
    results = [
        _FileScanResult(path="Vault.sol", deps_found=["Chainlink"]),
    ]
    deps = _build_dependencies(results, scope_deps)
    names = [d.name for d in deps]
    assert "Custom Oracle" in names
    assert "Chainlink" in names


def test_collect_oz_imports():
    results = [
        _FileScanResult(
            path="A.sol",
            oz_imports=[
                "@openzeppelin/contracts/token/ERC20/ERC20.sol",
                "@openzeppelin/contracts/access/Ownable.sol",
            ],
        ),
        _FileScanResult(
            path="B.sol",
            oz_imports=[
                "@openzeppelin/contracts/token/ERC20/ERC20.sol",
                "@openzeppelin/contracts/utils/ReentrancyGuard.sol",
            ],
        ),
    ]
    imports = _collect_oz_imports(results)
    assert len(imports) == 3  # deduplicated
    assert "@openzeppelin/contracts/token/ERC20/ERC20.sol" in imports


# ── bug families test ───────────────────────────────────────────────────────


def test_all_deps_have_bug_families():
    """Every dependency definition must have at least one bug family."""
    for dep in _DEP_DEFS:
        assert len(dep.bugFamilies) > 0, f"{dep.name} has no bug families"


def test_all_deps_have_type():
    """Every dependency definition must have a type."""
    for dep in _DEP_DEFS:
        assert dep.type, f"{dep.name} has no type"


# ── full orchestration tests ────────────────────────────────────────────────


def test_run_dependency_scan_basic(tmp_path):
    """End-to-end with a vault using Chainlink + ERC4626 + UUPS."""
    src = tmp_path / "src"
    src.mkdir()
    (src / "Vault.sol").write_text(
        """
pragma solidity ^0.8.0;

import "@openzeppelin/contracts/token/ERC20/extensions/ERC4626.sol";
import "@openzeppelin/contracts/proxy/utils/UUPSUpgradeable.sol";

contract Vault is ERC4626, UUPSUpgradeable {
    AggregatorV3Interface public oracle;

    function getPrice() internal view returns (uint256) {
        (, int256 price,,,) = oracle.latestRoundData();
        return uint256(price);
    }

    function _authorizeUpgrade(address impl) internal override {}

    function deposit(uint256 assets) external {
        uint256 shares = convertToShares(assets);
    }
}
"""
    )

    deps = run_dependency_scan(
        tmp_path,
        scope={},
        fingerprint={},
        provenance={},
        skip_tools=True,
    )

    names = [d.name for d in deps]
    assert "Chainlink" in names
    assert "ERC-4626" in names
    assert "Proxy (UUPS)" in names

    # Check bug families are populated
    chainlink = next(d for d in deps if d.name == "Chainlink")
    assert any("staleness" in b.lower() for b in chainlink.bugFamilies)

    erc4626 = next(d for d in deps if d.name == "ERC-4626")
    assert any("inflation" in b.lower() for b in erc4626.bugFamilies)


def test_run_dependency_scan_defi_router(tmp_path):
    """DEX router with Uniswap + permit."""
    contracts = tmp_path / "contracts"
    contracts.mkdir()
    (contracts / "Router.sol").write_text(
        """
pragma solidity ^0.8.0;

import {ISwapRouter} from "@uniswap/v3-periphery/contracts/interfaces/ISwapRouter.sol";

contract Router {
    ISwapRouter public router;

    function swap(address tokenIn, uint256 amountIn) external {
        router.exactInput(ISwapRouter.ExactInputParams({
            tokenIn: tokenIn,
            amountIn: amountIn
        }));
    }

    function permitSwap(
        address token,
        uint256 amount,
        uint256 deadline,
        uint8 v, bytes32 r, bytes32 s
    ) external {
        IERC20Permit(token).permit(msg.sender, address(this), amount, deadline, v, r, s);
    }
}
"""
    )

    deps = run_dependency_scan(
        tmp_path,
        scope={},
        fingerprint={},
        provenance={},
        skip_tools=True,
    )

    names = [d.name for d in deps]
    assert "Uniswap V3" in names
    assert "EIP-712 / Permit" in names

    uni = next(d for d in deps if d.name == "Uniswap V3")
    assert any("sandwich" in b.lower() for b in uni.bugFamilies)


def test_run_dependency_scan_empty_repo(tmp_path):
    """Empty repo → no deps."""
    deps = run_dependency_scan(
        tmp_path,
        scope={},
        fingerprint={},
        provenance={},
        skip_tools=True,
    )
    assert deps == []


def test_run_dependency_scan_scope_seed(tmp_path):
    """Scope-seeded deps are included even without source matches."""
    src = tmp_path / "src"
    src.mkdir()
    (src / "Vault.sol").write_text(
        """
pragma solidity ^0.8.0;
contract Vault { uint256 public value; }
"""
    )

    deps = run_dependency_scan(
        tmp_path,
        scope={
            "dependencies": [
                {"name": "CustomDEX", "type": "dex", "bugFamilies": ["Price oracle"]},
            ]
        },
        fingerprint={},
        provenance={},
        skip_tools=True,
    )

    names = [d.name for d in deps]
    assert "CustomDEX" in names


def test_dependency_model_serialization():
    dep = Dependency(
        name="Chainlink",
        type="oracle",
        files=["Vault.sol"],
        bugFamilies=["Staleness check missing"],
    )
    from dataclasses import asdict
    d = asdict(dep)
    assert d["name"] == "Chainlink"
    assert d["type"] == "oracle"
    assert d["files"] == ["Vault.sol"]
    assert d["bugFamilies"] == ["Staleness check missing"]


# ── vendored lib/ submodule advisory tests (#919) ───────────────────────────


def _vendor_oz(repo, version: str, *, dir_name: str = "openzeppelin-contracts"):
    """Create a Foundry-style vendored OpenZeppelin submodule under lib/."""
    lib = repo / "lib" / dir_name
    lib.mkdir(parents=True)
    (lib / "package.json").write_text(
        f'{{"name": "@openzeppelin/contracts", "version": "{version}"}}'
    )


def test_parse_semver():
    assert _parse_semver("4.8.0") == (4, 8, 0)
    assert _parse_semver("v4.9.3") == (4, 9, 3)
    assert _parse_semver("5.0") == (5, 0)
    assert _parse_semver("") is None
    assert _parse_semver(None) is None
    assert _parse_semver("deadbeef") is None  # commit SHA → no version
    # ordering that gates the advisory
    assert _parse_semver("4.8.0") < (4, 9, 3)
    assert not _parse_semver("4.9.3") < (4, 9, 3)
    assert not _parse_semver("5.0.0") < (4, 9, 3)


def test_lib_advisory_vulnerable_oz(tmp_path):
    """Foundry repo (no package.json) with vendored OZ 4.8.0 → advisory."""
    _vendor_oz(tmp_path, "4.8.0")
    assert not (tmp_path / "package.json").exists()

    hits = _scan_lib_advisories(tmp_path)
    assert len(hits) == 1
    hit = hits[0]
    assert hit.package == "@openzeppelin/contracts"
    assert hit.version == "4.8.0"
    assert "4.9.3" in hit.advisory
    assert hit.path == "lib/openzeppelin-contracts"


def test_lib_advisory_safe_oz(tmp_path):
    """A patched OZ version (>= 4.9.3) surfaces no advisory."""
    _vendor_oz(tmp_path, "4.9.3")
    assert _scan_lib_advisories(tmp_path) == []

    # And a later major line is likewise clean.
    (tmp_path / "lib" / "openzeppelin-contracts" / "package.json").write_text(
        '{"name": "@openzeppelin/contracts", "version": "5.0.0"}'
    )
    assert _scan_lib_advisories(tmp_path) == []


def test_lib_advisory_no_lib_dir(tmp_path):
    """Degrades gracefully when there is no lib/ directory."""
    assert _scan_lib_advisories(tmp_path) == []


def test_lib_advisory_unknown_version_not_flagged(tmp_path):
    """A submodule pin exposing no parseable version is not false-flagged."""
    lib = tmp_path / "lib" / "openzeppelin-contracts"
    lib.mkdir(parents=True)
    # No package.json (bare submodule checkout) → version undetermined.
    assert _scan_lib_advisories(tmp_path) == []


def test_lib_advisory_solmate_version_independent(tmp_path):
    """Solmate SafeTransferLib caveat fires on presence (no version gate)."""
    lib = tmp_path / "lib" / "solmate"
    lib.mkdir(parents=True)
    (lib / "package.json").write_text('{"name": "solmate", "version": "6.8.0"}')

    hits = _scan_lib_advisories(tmp_path)
    assert len(hits) == 1
    assert "SafeTransferLib" in hits[0].advisory


def test_run_dependency_scan_foundry_lib_cve(tmp_path):
    """End-to-end: a Foundry repo (no package.json) with a vulnerable vendored
    OZ version surfaces a lib-advisories raw artifact; a safe one does not."""
    src = tmp_path / "src"
    src.mkdir()
    (src / "Token.sol").write_text(
        """
pragma solidity ^0.8.0;
contract Token { uint256 public total; }
"""
    )
    _vendor_oz(tmp_path, "4.8.0")
    out = tmp_path / "out"

    run_dependency_scan(
        tmp_path,
        scope={},
        fingerprint={},
        provenance={},
        output_dir=out,
        skip_tools=False,  # exercise the CVE audit path (offline lib scan)
    )

    advisory_file = out / "raw" / "lib-advisories.txt"
    assert advisory_file.exists()
    body = advisory_file.read_text()
    assert "@openzeppelin/contracts" in body
    assert "4.9.3" in body

    # Safe version → no advisory artifact written.
    (tmp_path / "lib" / "openzeppelin-contracts" / "package.json").write_text(
        '{"name": "@openzeppelin/contracts", "version": "4.9.3"}'
    )
    out2 = tmp_path / "out2"
    run_dependency_scan(
        tmp_path,
        scope={},
        fingerprint={},
        provenance={},
        output_dir=out2,
        skip_tools=False,
    )
    assert not (out2 / "raw" / "lib-advisories.txt").exists()


# ── Cargo.toml [dependencies.<name>] sub-table parsing (#1779 MEDIUM) ────────


def test_parse_cargo_deps_subtable_form():
    """``[dependencies.<name>]`` must record <name>, not its body keys."""
    text = (
        "[dependencies.soroban-sdk]\n"
        'version = "20.0"\n'
        'features = ["testutils"]\n'
    )
    deps = _parse_cargo_deps(text)
    assert deps == ["soroban-sdk"]
    # the sub-table body keys must NOT be harvested as dependency names
    assert "version" not in deps
    assert "features" not in deps


def test_parse_cargo_deps_table_form_still_harvests_keys():
    """The bare ``[dependencies]`` table form is unchanged: keys are deps."""
    text = (
        "[dependencies]\n"
        'soroban-sdk = "20.0"\n'
        'serde = { version = "1.0", features = ["derive"] }\n'
    )
    deps = _parse_cargo_deps(text)
    assert "soroban-sdk" in deps
    assert "serde" in deps
    # inline-table inner keys are not dependency names
    assert "version" not in deps
    assert "features" not in deps


def test_parse_cargo_deps_excludes_dev_and_build():
    """dev-/build-dependencies (table and sub-table forms) are excluded."""
    text = (
        "[dependencies]\n"
        'soroban-sdk = "20.0"\n'
        "[dev-dependencies]\n"
        'proptest = "1.0"\n'
        "[dev-dependencies.mockall]\n"
        'version = "0.11"\n'
        "[build-dependencies]\n"
        'cc = "1.0"\n'
    )
    assert _parse_cargo_deps(text) == ["soroban-sdk"]


def test_parse_cargo_deps_target_scoped_subtable():
    """A ``target.*``-scoped sub-table still records the dep name."""
    text = (
        "[target.'cfg(unix)'.dependencies.soroban-sdk]\n"
        'version = "20.0"\n'
    )
    assert _parse_cargo_deps(text) == ["soroban-sdk"]


def test_run_dependency_scan_soroban_subtable_dep(tmp_path):
    """End-to-end: a sub-table-declared Soroban dep is inventoried (not lost)."""
    (tmp_path / "Cargo.toml").write_text(
        "[dependencies.soroban-sdk]\n"
        'version = "20.0"\n'
        'features = ["testutils"]\n'
    )
    deps = run_dependency_scan(
        tmp_path,
        scope={"target": {"framework": "soroban"}},
        fingerprint={},
        provenance={},
        skip_tools=True,
    )
    names = [d.name for d in deps]
    assert "soroban-sdk" in names
    # the sub-table body keys must not surface as phantom dependencies
    assert "version" not in names
    assert "features" not in names


# ── null-target guard (#1779 LOW) ───────────────────────────────────────────


def test_run_dependency_scan_null_target(tmp_path):
    """A scope with an explicit null ``target`` must not raise AttributeError."""
    deps = run_dependency_scan(
        tmp_path,
        scope={"target": None},
        fingerprint={},
        provenance={},
        skip_tools=True,
    )
    assert deps == []


# ── .rs crate-reference gating (#1779 LOW) ──────────────────────────────────


def test_scan_rs_source_deps_ignores_bare_identifiers(tmp_path):
    """Bare local identifiers must not invent phantom crate dependencies."""
    (tmp_path / "lib.rs").write_text(
        "fn hash_it() {\n"
        "    let digest = compute();\n"
        "    let serde = 1;\n"
        "    let uint = 2;\n"
        "}\n"
    )
    assert _scan_rs_source_deps(tmp_path) == []


def test_scan_rs_source_deps_detects_real_use(tmp_path):
    """Genuine ``use`` / path-qualified crate references are still detected."""
    (tmp_path / "lib.rs").write_text(
        "use sha2::Sha256;\n"
        "use soroban_sdk::{contract, contractimpl};\n"
    )
    names = {e.split("|", 1)[0] for e in _scan_rs_source_deps(tmp_path)}
    assert "sha2 / sha3" in names
    assert "soroban-sdk" in names


def test_rs_crate_references_extracts_only_crate_evidence():
    text = (
        "// digest is a comment word\n"
        "use serde::Deserialize;\n"
        "fn f() { let uint = 3; ethnum::U256::new(); }\n"
    )
    refs = _rs_crate_references(text)
    assert "serde" in refs
    assert "ethnum" in refs  # path-qualified ethnum::U256
    # the bare local ``uint`` is not a crate reference
    assert "\nuint\n" not in "\n" + refs + "\n"


# ── pruned / symlink-safe traversal (#1779 LOW) ─────────────────────────────


def test_collect_source_files_symlink_cycle_no_hang(tmp_path):
    """A directory-symlink cycle must not hang or duplicate the scan."""
    src = tmp_path / "src"
    src.mkdir()
    (src / "A.sol").write_text("contract A { AggregatorV3Interface f; }")
    try:
        (src / "loop").symlink_to(src, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks not supported on this platform")

    files = _collect_source_files(tmp_path)
    rels = sorted(str(f.relative_to(tmp_path)) for f in files)
    assert rels == ["src/A.sol"]


def test_collect_source_files_prunes_nested_node_modules(tmp_path):
    """A nested ``node_modules`` tree is pruned from the .sol sweep."""
    src = tmp_path / "src"
    src.mkdir()
    (src / "Main.sol").write_text("contract Main {}")
    nested = tmp_path / "packages" / "foo" / "node_modules" / "dep"
    nested.mkdir(parents=True)
    (nested / "Dep.sol").write_text("contract Dep { IUniswapV2Router r; }")

    rels = {str(f.relative_to(tmp_path)) for f in _collect_source_files(tmp_path)}
    assert "src/Main.sol" in rels
    assert not any("node_modules" in r for r in rels)


def test_scan_cargo_deps_prunes_target(tmp_path):
    """A ``target/`` build tree is not swept for Cargo.toml."""
    (tmp_path / "Cargo.toml").write_text('[dependencies]\nsoroban-sdk = "20.0"\n')
    tgt = tmp_path / "target" / "debug"
    tgt.mkdir(parents=True)
    (tgt / "Cargo.toml").write_text('[dependencies]\nshould-not-appear = "1.0"\n')

    names = _scan_cargo_deps(tmp_path)
    assert "soroban-sdk" in names
    assert "should-not-appear" not in names


# ── audit-output redaction (#1779 LOW secret-hygiene) ───────────────────────


def test_npm_audit_output_redacted(tmp_path, monkeypatch):
    """A credential-bearing registry URL echoed by ``npm audit`` is redacted
    before it lands in the persisted artifact."""
    (tmp_path / "package.json").write_text('{"name": "x", "version": "1.0.0"}')
    secret_url = "https://myuser:supersecrettoken123@npm.internal.example.com/"
    fake = CompletedProcess(
        ["npm", "audit", "--json"], 1,
        stdout="{}",
        stderr=f"npm error 401 Unauthorized - {secret_url}",
    )
    monkeypatch.setattr(depmod, "which", lambda name: name == "npm")
    monkeypatch.setattr(depmod, "run", lambda *a, **k: fake)

    out = tmp_path / "out"
    _run_dep_audit(tmp_path, out)

    body = (out / "raw" / "npm-audit.txt").read_text()
    assert "supersecrettoken123" not in body
    assert "[REDACTED]" in body
    assert "npm.internal.example.com" in body  # host preserved, secret masked


def test_cargo_audit_output_redacted(tmp_path, monkeypatch):
    """The same secret-hygiene guard applies to ``cargo audit`` output."""
    secret_url = "https://ci:deploytoken9876543210@cargo.internal.example.com/"
    fake = CompletedProcess(
        ["cargo", "audit", "--json"], 1,
        stdout="",
        stderr=f"error: failed to authenticate to registry {secret_url}",
    )
    # Rewritten: the fake PATH used to expose ``cargo`` alone, which under the
    # old OR guard still ran the audit. cargo-audit must be installed for the
    # tool to run at all now. (#3025)
    monkeypatch.setattr(depmod, "which", lambda name: name in ("cargo", "cargo-audit"))
    monkeypatch.setattr(depmod, "run", lambda *a, **k: fake)

    out = tmp_path / "out"
    _run_cargo_audit(tmp_path, out)

    body = (out / "raw" / "cargo-audit.txt").read_text()
    assert "deploytoken9876543210" not in body
    assert "[REDACTED]" in body


def test_sol_sweep_does_not_prune_target_dir():
    """Regression (#1779 re-review): a developer `target/` dir may hold in-scope
    Solidity, so it must not be pruned from the .sol sweep (the .rs sweep keeps it)."""
    assert "target" not in depmod._SOL_PRUNE_DIRS
    assert "target" in depmod._ALWAYS_PRUNE_DIRS


def test_natspec_prose_does_not_register_a_dependency(tmp_path):
    # Patterns were matched against the raw file, comments included — unlike the
    # sibling p1 detectors — so ordinary NatSpec prose registered a dependency
    # the contract does not use. (#3010)
    from audit_core.phases.p1_fingerprinting.dependency_scan import _scan_file

    f = tmp_path / "Vault.sol"
    f.write_text(
        "// TODO: migrate off Uniswap and use the Chainlink oracle instead\n"
        "/* Aave-style accounting is described in the docs */\n"
        "contract Vault {\n"
        "    uint256 public total;\n"
        "}\n"
    )
    assert _scan_file(f, "Vault.sol").deps_found == []


def test_import_paths_are_still_detected(tmp_path):
    # The import PATH is a string literal and is the primary evidence for most
    # dependency patterns, so literals must survive the blanking. (#3010)
    from audit_core.phases.p1_fingerprinting.dependency_scan import _scan_file

    f = tmp_path / "Vault.sol"
    f.write_text(
        '// no real dependency named here\n'
        'import "@openzeppelin/contracts/access/AccessControl.sol";\n'
        "contract Vault is AccessControl {}\n"
    )
    res = _scan_file(f, "Vault.sol")
    assert "OpenZeppelin AccessControl" in res.deps_found
    assert res.oz_imports == ["@openzeppelin/contracts/access/AccessControl.sol"]


def test_comment_blanking_preserves_offsets():
    from audit_core.phases.p1_fingerprinting.dependency_scan import _blank_comments

    src = "// Uniswap\ncontract C { /* Aave */ uint x; }\n"
    out = _blank_comments(src)
    assert len(out) == len(src)
    assert out.count("\n") == src.count("\n")
    assert "Uniswap" not in out and "Aave" not in out
    assert "contract C" in out


# ── generic single-word patterns (#2821) ────────────────────────────────────


def test_generic_identifiers_do_not_invent_dependencies(tmp_path):
    # Bare common identifiers (verify / getPrice / exchange / IVault / IPool /
    # DataTypes / nonces) matched any self-contained contract, so a
    # dependency-free staking contract was reported as depending on Pyth, Curve,
    # MerkleProof, Aave and Balancer — Phase 2/4 then chased bug families like
    # "Read-only reentrancy (Vyper)" for code that touches none of them. (#2821)
    sol = tmp_path / "Staking.sol"
    sol.write_text(
        """
pragma solidity ^0.8.0;

interface IVault { function deposit() external; }
interface IPool { function swap() external; }

contract Staking {
    struct DataTypes { uint256 a; }
    uint256 public nonces;

    function verify(bytes32 leaf) internal pure returns (bool) {
        return leaf != bytes32(0);
    }

    function getPrice() public pure returns (uint256) { return 1e18; }

    function exchange(uint256 amount) external {}
}
"""
    )
    assert _scan_file(sol, "Staking.sol").deps_found == []


def test_real_dependency_tokens_still_detected(tmp_path):
    # The tightened patterns must still fire on the tokens that actually name
    # the dependency — withholding a weak signal must not cost a real one.
    # (#2821)
    sol = tmp_path / "Integrations.sol"
    sol.write_text(
        """
pragma solidity ^0.8.0;

contract Integrations {
    IPyth pyth;
    ICurvePool curve;
    IBalancerVault balancer;
    IPoolAddressesProvider aaveProvider;

    function claim(bytes32[] calldata proof) external {
        MerkleProof.verify(proof, root, leaf);
    }
}
"""
    )
    found = _scan_file(sol, "Integrations.sol").deps_found
    for name in ("Pyth", "Curve", "Balancer", "Aave", "MerkleProof"):
        assert name in found


# ── multi-line OpenZeppelin imports (#2826) ─────────────────────────────────


def test_wrapped_openzeppelin_import_is_detected(tmp_path):
    # `forge fmt` wraps a named import across lines, and the old line-bound
    # `import\s+.*openzeppelin` never matched it: the target read as
    # access-control-free and guard-free, and the openzeppelin-imports artifact
    # was silently never written. (#2826)
    sol = tmp_path / "Treasury.sol"
    sol.write_text(
        """
pragma solidity ^0.8.0;

import {
    AccessControl
} from "@openzeppelin/contracts/access/AccessControl.sol";
import {
    ReentrancyGuard
} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";

contract Treasury is AccessControl, ReentrancyGuard {}
"""
    )
    res = _scan_file(sol, "Treasury.sol")
    assert "OpenZeppelin AccessControl" in res.deps_found
    assert "OpenZeppelin ReentrancyGuard" in res.deps_found
    assert res.oz_imports == [
        "@openzeppelin/contracts/access/AccessControl.sol",
        "@openzeppelin/contracts/utils/ReentrancyGuard.sol",
    ]


def test_oz_import_pattern_does_not_span_statements(tmp_path):
    # The statement-scoped `[^;]*?` body must stop at the terminator, so a
    # preceding non-OZ import can never be credited with the next import's
    # OpenZeppelin path. (#2826)
    sol = tmp_path / "Mixed.sol"
    sol.write_text(
        'import "./Local.sol";\n'
        'import "@openzeppelin/contracts/utils/Pausable.sol";\n'
        "contract Mixed is Pausable {}\n"
    )
    res = _scan_file(sol, "Mixed.sol")
    assert res.oz_imports == ["@openzeppelin/contracts/utils/Pausable.sol"]
    assert "OpenZeppelin Pausable" in res.deps_found


# ── production contracts named Test* (#2828) ────────────────────────────────


def test_testnet_bridge_is_not_dropped_as_a_test_file(tmp_path):
    # `f.name.startswith("Test")` discarded production contracts such as
    # TestnetBridge.sol / TestableVault.sol, so the whole dependency scan
    # skipped them: the LayerZero bridge dependency and its five bug families
    # never reached the fingerprint and the bridge lane was never opened.
    # (#2828)
    src = tmp_path / "src"
    src.mkdir()
    (src / "TestnetBridge.sol").write_text(
        'import {ILayerZeroEndpoint} from "@layerzerolabs/ILayerZeroEndpoint.sol";\n'
        "contract TestnetBridge { function lzReceive() external {} }\n"
    )
    (src / "TestableVault.sol").write_text("contract TestableVault {}")
    # …while the real test-file suffixes stay excluded.
    (src / "VaultTest.sol").write_text("contract VaultTest {}")
    (src / "Vault.t.sol").write_text("contract VaultT {}")

    rels = {str(f.relative_to(tmp_path)) for f in _collect_source_files(tmp_path)}
    assert rels == {"src/TestnetBridge.sol", "src/TestableVault.sol"}

    deps = run_dependency_scan(
        tmp_path, scope={}, fingerprint={}, provenance={}, skip_tools=True,
    )
    assert "LayerZero" in [d.name for d in deps]


# ── Soldeer / nested vendored trees (#3013) ─────────────────────────────────


def test_soldeer_dependencies_tree_is_not_project_source(tmp_path):
    # Only root `lib/`+`node_modules/` counted as vendored, so Soldeer's
    # `dependencies/` install root was inventoried as project source: a plain
    # vault came back as UUPS-upgradeable on the evidence of a vendored
    # OpenZeppelin file alone. (#3013)
    src = tmp_path / "src"
    src.mkdir()
    (src / "Vault.sol").write_text("contract Vault { uint256 public total; }")
    vendored = tmp_path / "dependencies" / "@openzeppelin-contracts-5.0.2" / "proxy"
    vendored.mkdir(parents=True)
    (vendored / "UUPSUpgradeable.sol").write_text(
        "abstract contract UUPSUpgradeable { function _authorizeUpgrade() internal {} }"
    )

    rels = {str(f.relative_to(tmp_path)) for f in _collect_source_files(tmp_path)}
    assert rels == {"src/Vault.sol"}

    deps = run_dependency_scan(
        tmp_path, scope={}, fingerprint={}, provenance={}, skip_tools=True,
    )
    assert deps == []


def test_nested_monorepo_lib_is_not_project_source(tmp_path):
    # The same hole at depth: `packages/core/lib/…` was pruned at the repo root
    # only, so a monorepo's vendored Foundry submodules were scanned as project
    # source and swamped Dependency.files. (#3013)
    src = tmp_path / "packages" / "core" / "src"
    src.mkdir(parents=True)
    (src / "Main.sol").write_text("contract Main {}")
    vendored = tmp_path / "packages" / "core" / "lib" / "openzeppelin-contracts"
    vendored.mkdir(parents=True)
    (vendored / "ERC4626.sol").write_text("contract ERC4626 { }")

    rels = {str(f.relative_to(tmp_path)) for f in _collect_source_files(tmp_path)}
    assert rels == {"packages/core/src/Main.sol"}


# ── vendored advisory roots beyond lib/ (#3014) ─────────────────────────────


def test_soldeer_vendored_advisory_is_flagged(tmp_path):
    # The advisory cross-reference hard-coded `repo/"lib"`, so a Soldeer project
    # — which has no package.json either, hence no npm/yarn audit — got zero
    # dependency-CVE coverage and a known-vulnerable pinned OZ 4.8.0 read as
    # clean. (#3014)
    vendored = tmp_path / "dependencies" / "openzeppelin-contracts-4.8.0"
    vendored.mkdir(parents=True)
    (vendored / "package.json").write_text(
        '{"name": "@openzeppelin/contracts", "version": "4.8.0"}'
    )
    assert not (tmp_path / "package.json").exists()

    hits = _scan_lib_advisories(tmp_path)
    assert len(hits) == 1
    assert hits[0].package == "@openzeppelin/contracts"
    assert hits[0].path == "dependencies/openzeppelin-contracts-4.8.0"


def test_node_modules_scoped_vendored_advisory_is_flagged(tmp_path):
    # npm's scoped packages live one level below node_modules/. (#3014)
    vendored = tmp_path / "node_modules" / "@openzeppelin" / "contracts"
    vendored.mkdir(parents=True)
    (vendored / "package.json").write_text(
        '{"name": "@openzeppelin/contracts", "version": "4.8.0"}'
    )
    hits = _scan_lib_advisories(tmp_path)
    assert [h.path for h in hits] == ["node_modules/@openzeppelin/contracts"]


def test_vendored_advisory_version_unknown_still_degrades_clean(tmp_path):
    # The version-unknown degrade rule survives the extra roots. (#3014)
    (tmp_path / "dependencies" / "openzeppelin-contracts").mkdir(parents=True)
    assert _scan_lib_advisories(tmp_path) == []


# ── present-but-null scope.dependencies (#3017) ─────────────────────────────


def test_null_scope_dependencies_does_not_crash(tmp_path):
    # `scope.get("dependencies", [])` covers an ABSENT key only, so a
    # hand-edited scope.json with `"dependencies": null` raised TypeError and
    # aborted Phase 1.2.4 instead of degrading. (#3017)
    assert run_dependency_scan(
        tmp_path,
        scope={"dependencies": None},
        fingerprint={},
        provenance={},
        skip_tools=True,
    ) == []


def test_null_scope_dependencies_does_not_crash_soroban(tmp_path):
    # Same present-but-null crash on the Soroban branch. (#3017)
    (tmp_path / "Cargo.toml").write_text('[dependencies]\nsoroban-sdk = "20.0"\n')
    deps = run_dependency_scan(
        tmp_path,
        scope={"target": {"framework": "soroban"}, "dependencies": None},
        fingerprint={},
        provenance={},
        skip_tools=True,
    )
    assert [d.name for d in deps] == ["soroban-sdk"]


# ── Soroban scope-seeded bug families (#2831) ───────────────────────────────


def test_soroban_scope_seed_keeps_registry_bug_families(tmp_path):
    # The Soroban seed loop copied scope.json verbatim and the later merge guard
    # blocked enrichment, so a dependency shipped with an EMPTY bugFamilies list
    # precisely because the auditor listed it in scope — the EVM path documents
    # and fixes exactly this. (#2831)
    (tmp_path / "Cargo.toml").write_text('[dependencies]\nsoroban-sdk = "20.0"\n')
    deps = run_dependency_scan(
        tmp_path,
        scope={
            "target": {"framework": "soroban"},
            "dependencies": [{"name": "soroban-sdk", "type": "framework"}],
        },
        fingerprint={},
        provenance={},
        skip_tools=True,
    )
    sdk = next(d for d in deps if d.name == "soroban-sdk")
    assert any("require_auth" in b for b in sdk.bugFamilies)
    assert len(sdk.bugFamilies) == 4


def test_soroban_scope_seed_null_bug_families_does_not_crash(tmp_path):
    # `sd.get("bugFamilies", [])` let an explicit null through and raised
    # TypeError; the EVM path already uses the null-safe `or []`. (#2831)
    (tmp_path / "Cargo.toml").write_text('[dependencies]\nsoroban-sdk = "20.0"\n')
    deps = run_dependency_scan(
        tmp_path,
        scope={
            "target": {"framework": "soroban"},
            "dependencies": [{"name": "custom-crate", "bugFamilies": None}],
        },
        fingerprint={},
        provenance={},
        skip_tools=True,
    )
    custom = next(d for d in deps if d.name == "custom-crate")
    assert custom.bugFamilies == []


# ── Cargo.toml dotted / quoted keys (#3020) ─────────────────────────────────


def test_parse_cargo_deps_dotted_and_quoted_keys():
    # `dep.workspace = true` / `dep.version = "…"` / `"dep" = "…"` never matched
    # the name-directly-followed-by-`=` regex, so those dependencies vanished
    # from the inventory and from the cargo-dependencies artifact. (#3020)
    text = (
        "[dependencies]\n"
        "soroban-sdk.workspace = true\n"
        "serde = { workspace = true }\n"
        'ed25519-dalek.version = "2.0"\n'
        '"stellar-xdr" = "21.0"\n'
    )
    deps = _parse_cargo_deps(text)
    assert set(deps) == {"soroban-sdk", "serde", "ed25519-dalek", "stellar-xdr"}
    assert "workspace" not in deps
    assert "version" not in deps


def test_parse_cargo_deps_malformed_manifest_falls_back(tmp_path):
    # A manifest tomllib cannot parse must degrade to the line scanner, not to
    # "no dependencies". (#3020)
    text = (
        "[dependencies]\n"
        'soroban-sdk = "20.0"\n'
        "this line is not valid toml\n"
    )
    assert "soroban-sdk" in _parse_cargo_deps(text)


def test_soroban_dotted_workspace_dep_reaches_fingerprint(tmp_path):
    # End-to-end: a workspace-inherited dep and its bug families must reach
    # fingerprint.dependencies. (#3020)
    (tmp_path / "Cargo.toml").write_text(
        "[dependencies]\nsoroban-sdk.workspace = true\n"
    )
    deps = run_dependency_scan(
        tmp_path,
        scope={"target": {"framework": "soroban"}},
        fingerprint={},
        provenance={},
        skip_tools=True,
    )
    assert "soroban-sdk" in [d.name for d in deps]


# ── dev-only Rust code in the .rs sweep (#3023) ─────────────────────────────


def test_rs_sweep_skips_tests_and_benches(tmp_path):
    # The .rs sweep walked tests/ and benches/, so a crate used only by an
    # integration test — a dev-dependency the Cargo parsing deliberately
    # excludes — was inventoried as a production dependency with bug families no
    # shipped contract code can exhibit. (#3023)
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "lib.rs").write_text("use soroban_sdk::contract;\n")
    for d in ("tests", "benches", "examples", "fuzz"):
        (tmp_path / d).mkdir()
        (tmp_path / d / "sig.rs").write_text("use ed25519_dalek::Verifier;\n")

    names = {e.split("|", 1)[0] for e in _scan_rs_source_deps(tmp_path)}
    assert names == {"soroban-sdk"}


def test_rs_sweep_ignores_cfg_test_modules(tmp_path):
    # An in-crate `#[cfg(test)]` module is dev-only for the same reason. (#3023)
    (tmp_path / "lib.rs").write_text(
        "use soroban_sdk::contract;\n"
        "\n"
        "#[cfg(test)]\n"
        "mod tests {\n"
        "    use ed25519_dalek::Verifier;\n"
        "    fn t() { let _ = sha2::Sha256::new(); }\n"
        "}\n"
    )
    names = {e.split("|", 1)[0] for e in _scan_rs_source_deps(tmp_path)}
    assert names == {"soroban-sdk"}


def test_cfg_test_attribute_on_a_statement_keeps_following_code():
    # A statement-scoped `#[cfg(test)]` must consume only up to its `;` — not
    # the next block, which would silently delete production crate references.
    # (#3023)
    from audit_core.phases.p1_fingerprinting.dependency_scan import (
        _strip_cfg_test_items,
    )

    text = (
        "#[cfg(test)]\n"
        "use ed25519_dalek::Verifier;\n"
        "fn run() { let _ = soroban_sdk::Env::default(); }\n"
    )
    out = _strip_cfg_test_items(text)
    assert "ed25519_dalek" not in out
    assert "soroban_sdk" in out


# ── cargo-audit skip guard (#3025) ──────────────────────────────────────────


def test_cargo_audit_skipped_without_the_binary(tmp_path, monkeypatch):
    # The guard skipped only when BOTH cargo-audit and cargo were absent, so a
    # normal rustup toolchain ran `cargo audit` anyway and persisted cargo's
    # "no such command" error as the cargo-audit artifact — an empty result
    # reading as a completed CVE audit. (#3025)
    calls: list[list[str]] = []

    def _fake_run(cmd, **kwargs):
        calls.append(cmd)
        return CompletedProcess(cmd, 101, stdout="", stderr="")

    monkeypatch.setattr(depmod, "which", lambda name: name == "cargo")
    monkeypatch.setattr(depmod, "run", _fake_run)

    out = tmp_path / "out"
    _run_cargo_audit(tmp_path, out)

    assert calls == []
    assert not (out / "raw" / "cargo-audit.txt").exists()


def test_cargo_audit_no_such_command_output_is_not_persisted(tmp_path, monkeypatch):
    # Defence in depth: a stale ~/.cargo/bin entry leaves the binary on PATH but
    # cargo still cannot resolve the subcommand — that error text is not an
    # audit result. (#3025)
    fake = CompletedProcess(
        ["cargo", "audit", "--json"], 101,
        stdout="",
        stderr="error: no such command: `audit`\n",
    )
    monkeypatch.setattr(depmod, "which", lambda name: name in ("cargo", "cargo-audit"))
    monkeypatch.setattr(depmod, "run", lambda *a, **k: fake)

    out = tmp_path / "out"
    _run_cargo_audit(tmp_path, out)
    assert not (out / "raw" / "cargo-audit.txt").exists()

# ── hardcoded-address sweep: comment tails and code lines (#3227) ───────────


def test_documented_address_in_a_trailing_comment_is_not_hardcoded(tmp_path):
    # The sweep skipped only lines whose *stripped* form began with `//` or `*`,
    # so an address documented in a trailing `//` tail or on the opening `/*`
    # line was recorded in raw/hardcoded-addresses.txt as a chain-specific
    # assumption — an auditor chases a chain-portability risk in a file that
    # holds no address literal at all. (#3227)
    from audit_core.phases.p1_fingerprinting.dependency_scan import _scan_file

    f = tmp_path / "Feed.sol"
    f.write_text(
        "contract Feed {\n"
        "    address public feed; "
        "// mainnet was 0x5FbDB2315678afecb367f032d93F642f64180aa3\n"
        "    /* decommissioned: 0x1111111111111111111111111111111111111111 */\n"
        "}\n"
    )
    assert _scan_file(f, "Feed.sol").hardcoded_addresses == []


def test_hardcoded_address_on_a_continuation_line_is_reported(tmp_path):
    # The mirror of the same unsound filter: every line whose stripped form
    # starts with `*` was dropped wholesale, and a wrapped arithmetic expression
    # continues with exactly that — so a real address literal never reached
    # raw/hardcoded-addresses.txt and the chain-specific assumption read as
    # absent. (#3227)
    from audit_core.phases.p1_fingerprinting.dependency_scan import _scan_file

    f = tmp_path / "Rate.sol"
    f.write_text(
        "contract Rate {\n"
        "    uint256 public y = scale\n"
        "        * uint256(uint160(0x5FbDB2315678afecb367f032d93F642f64180aa3));\n"
        "}\n"
    )
    assert _scan_file(f, "Rate.sol").hardcoded_addresses == [
        "0x5FbDB2315678afecb367f032d93F642f64180aa3"
    ]


# ── the logged source root is the root actually scanned (#3229) ─────────────


def test_scan_is_confined_to_the_detected_source_root(tmp_path):
    # `_find_source_root` was computed and logged and then ignored:
    # `_collect_source_files(repo)` swept the whole repository, so a Hardhat repo
    # logged `source root: contracts` while an unrelated `examples/Legacy.sol`
    # was scanned anyway and its Uniswap V2 dependency (and four bug families)
    # merged into fingerprint.dependencies — the operator reading the log
    # believed the scan was confined to `contracts/`. (#3229)
    contracts = tmp_path / "contracts"
    contracts.mkdir()
    (contracts / "Vault.sol").write_text(
        "contract Vault { AggregatorV3Interface feed; }\n"
    )
    examples = tmp_path / "examples"
    examples.mkdir()
    (examples / "Legacy.sol").write_text("contract Legacy { IUniswapV2Router r; }\n")

    rels = {
        str(f.relative_to(tmp_path))
        for f in _collect_source_files(tmp_path, contracts)
    }
    assert rels == {"contracts/Vault.sol"}

    deps = run_dependency_scan(
        tmp_path, scope={}, fingerprint={}, provenance={}, skip_tools=True,
    )
    assert [d.name for d in deps] == ["Chainlink"]


def test_collect_source_files_without_a_source_root_still_sweeps_the_repo(tmp_path):
    # The `source_root` parameter defaults to the repo, so the callers that have
    # not resolved a root keep the repo-wide sweep they had. (#3229)
    (tmp_path / "Root.sol").write_text("contract Root {}")
    nested = tmp_path / "packages" / "core"
    nested.mkdir(parents=True)
    (nested / "Main.sol").write_text("contract Main {}")

    rels = {str(f.relative_to(tmp_path)) for f in _collect_source_files(tmp_path)}
    assert rels == {"Root.sol", "packages/core/Main.sol"}
