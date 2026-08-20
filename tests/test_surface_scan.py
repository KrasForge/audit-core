"""Tests for Phase 1.2.1 — Surface Scan."""

from __future__ import annotations

import json
from pathlib import Path

from audit_core.models import Fingerprint
from audit_core.phases.p1_fingerprinting.surface_scan import (
    _classify_rs_files,
    _classify_sol_files,
    _count_nsloc_native,
    _derive_system_class,
    _find_source_root,
    _scan_soroban_content,
    _scan_source_content,
    run_surface_scan,
)


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content)


# ── source root detection ──────────────────────────────────────────────────

def test_find_source_root_src(tmp_path: Path) -> None:
    _write(tmp_path / "src" / "Vault.sol", "pragma solidity ^0.8.0;")
    assert _find_source_root(tmp_path) == tmp_path / "src"


def test_find_source_root_contracts(tmp_path: Path) -> None:
    _write(tmp_path / "contracts" / "Token.sol", "pragma solidity ^0.8.0;")
    assert _find_source_root(tmp_path) == tmp_path / "contracts"


def test_find_source_root_fallback(tmp_path: Path) -> None:
    assert _find_source_root(tmp_path) == tmp_path


# ── file classification ────────────────────────────────────────────────────

def test_classify_sol_files(tmp_path: Path) -> None:
    _write(tmp_path / "src" / "Vault.sol", "contract Vault {}")
    _write(tmp_path / "src" / "Token.sol", "contract Token {}")
    _write(tmp_path / "test" / "Vault.t.sol", "contract VaultTest {}")
    _write(tmp_path / "lib" / "oz" / "ERC20.sol", "contract ERC20 {}")

    src, test, dep = _classify_sol_files(tmp_path, tmp_path / "src")
    assert len(src) == 2
    assert len(test) == 1
    assert len(dep) == 1


def test_classify_t_sol_as_test(tmp_path: Path) -> None:
    """Files ending in .t.sol are tests even outside test/."""
    _write(tmp_path / "src" / "Vault.t.sol", "contract VaultTest {}")
    _write(tmp_path / "src" / "Vault.sol", "contract Vault {}")
    src, test, _ = _classify_sol_files(tmp_path, tmp_path / "src")
    assert len(src) == 1
    assert len(test) == 1


# ── nSLOC counting ─────────────────────────────────────────────────────────

def test_count_nsloc_native(tmp_path: Path) -> None:
    sol = tmp_path / "Test.sol"
    sol.write_text(
        "// SPDX-License-Identifier: MIT\n"
        "pragma solidity ^0.8.0;\n"
        "\n"
        "/* multi\n"
        "   line\n"
        "   comment */\n"
        "contract Test {\n"
        "    uint256 public x;\n"
        "}\n"
    )
    assert _count_nsloc_native([sol]) == 4  # pragma, contract, uint, }


# ── content scan ────────────────────────────────────────────────────────────

def test_scan_detects_erc20(tmp_path: Path) -> None:
    sol = tmp_path / "Token.sol"
    sol.write_text(
        "contract Token {\n"
        "    function totalSupply() public view returns (uint256) {}\n"
        "    function balanceOf(address) public view returns (uint256) {}\n"
        "    function transfer(address, uint256) public returns (bool) {}\n"
        "}\n"
    )
    ercs = _scan_source_content([sol])[1]
    assert "ERC-20" in ercs


def test_scan_detects_assembly(tmp_path: Path) -> None:
    sol = tmp_path / "Lib.sol"
    sol.write_text(
        "library Lib {\n"
        "    function foo() internal pure {\n"
        "        assembly {\n"
        "            mstore(0, 1)\n"
        "        }\n"
        "    }\n"
        "}\n"
    )
    assembly = _scan_source_content([sol])[2]
    assert assembly is True


def test_scan_detects_vault_category(tmp_path: Path) -> None:
    sol = tmp_path / "Vault.sol"
    sol.write_text(
        "contract Vault {\n"
        "    function deposit(uint256 assets) external {}\n"
        "    function redeem(uint256 shares) external {}\n"
        "    function convertToShares(uint256 assets) public view returns (uint256) {}\n"
        "}\n"
    )
    categories = _scan_source_content([sol])[0]
    assert "vault-erc4626" in categories


def test_erc4337_wallet_not_mislabeled_as_vault_or_governance(tmp_path: Path) -> None:
    # #1963: an ERC-4337 smart wallet / paymaster shares generic verbs with
    # vaults (deposit), staking (claim) and governance (execute) but is none of
    # them. It must be tagged account-abstraction and NOT co-tagged
    # vault-erc4626 / staking-rewards / governance-timelock on those evidence-free
    # generic matches.
    sol = tmp_path / "MagicSpend.sol"
    sol.write_text(
        "import {UserOperation} from './IAccount.sol';\n"
        "contract MagicSpend is IPaymaster {\n"
        "    function validatePaymasterUserOp(UserOperation calldata userOp) external {}\n"
        "    function entryPoint() public view returns (address) {}\n"
        "    function deposit() external payable {}\n"     # generic vault-ish verb
        "    function execute(bytes calldata data) external {}\n"  # generic gov verb
        "    function claim() external {}\n"               # generic staking verb
        "}\n"
    )
    categories = _scan_source_content([sol])[0]
    assert "account-abstraction" in categories
    assert "vault-erc4626" not in categories
    assert "staking-rewards" not in categories
    assert "governance-timelock" not in categories


def test_generic_verbs_alone_do_not_assert_vault(tmp_path: Path) -> None:
    # #1963: deposit + redeem (both generic) without the ERC-4626 conversion
    # interface must NOT classify as a vault — the discriminating signal is
    # absent.
    sol = tmp_path / "Gift.sol"
    sol.write_text(
        "contract Gift {\n"
        "    function deposit(uint256 amount) external {}\n"
        "    function redeem(uint256 code) external {}\n"
        "}\n"
    )
    categories = _scan_source_content([sol])[0]
    assert "vault-erc4626" not in categories


def test_real_vault_still_detected_with_conversion_interface(tmp_path: Path) -> None:
    # #1963 (regression guard): a genuine ERC-4626 vault carries the discriminating
    # conversion interface and is still classified.
    sol = tmp_path / "Vault.sol"
    sol.write_text(
        "contract Vault {\n"
        "    function deposit(uint256 assets) external {}\n"
        "    function convertToShares(uint256 assets) public view returns (uint256) {}\n"
        "    function totalAssets() public view returns (uint256) {}\n"
        "}\n"
    )
    categories = _scan_source_content([sol])[0]
    assert "vault-erc4626" in categories


def test_derive_system_class_smart_account_wallet(tmp_path: Path) -> None:
    # #1966: a positive, code-derived system class from the interfaces/mixins the
    # target implements — the report can say what it IS (an ERC-4337 wallet), not
    # just the DeFi keyword buckets.
    sol = tmp_path / "CoinbaseSmartWallet.sol"
    sol.write_text(
        "import {UUPSUpgradeable} from 'openzeppelin/UUPSUpgradeable.sol';\n"
        "contract CoinbaseSmartWallet is MultiOwnable, UUPSUpgradeable, ERC1271 {\n"
        "    function validateUserOp(UserOperation calldata userOp) external {}\n"
        "    function isValidSignature(bytes32 h, bytes calldata s) external {}\n"
        "    function _authorizeUpgrade(address) internal override {}\n"
        "    function verifyWebAuthn() internal {}\n"
        "}\n"
    )
    # `_derive_system_class` now consumes the token set harvested by the single
    # `_scan_source_content` pass rather than re-reading the tree itself (#3195).
    label = _derive_system_class(_scan_source_content([sol])[4])
    assert label.startswith("ERC-4337 smart-account wallet")
    assert "MultiOwnable" in label
    assert "ERC-1271 signatures" in label
    assert "UUPS-upgradeable" in label
    assert "vault" not in label.lower()


def test_derive_system_class_empty_for_plain_contract(tmp_path: Path) -> None:
    sol = tmp_path / "Plain.sol"
    sol.write_text("contract Plain { function foo() external {} }\n")
    assert _derive_system_class(_scan_source_content([sol])[4]) == ""


def test_derive_system_class_populates_composition_model(tmp_path: Path) -> None:
    # end-to-end: run_surface_scan sets fp.compositionModel from the derivation.
    _write(
        tmp_path / "src" / "Wallet.sol",
        "contract Wallet is MultiOwnable {\n"
        "    function validateUserOp(UserOperation calldata op) external {}\n"
        "    function isValidSignature(bytes32 h, bytes calldata s) external {}\n"
        "}\n",
    )
    fp = run_surface_scan(tmp_path, {}, {}, skip_tools=True)
    assert "ERC-4337 smart-account wallet" in fp.compositionModel


def test_scan_detects_upgrade_patterns(tmp_path: Path) -> None:
    sol = tmp_path / "Proxy.sol"
    sol.write_text(
        "import {UUPSUpgradeable} from '@openzeppelin/contracts/proxy/utils/UUPSUpgradeable.sol';\n"
        "contract MyProxy is UUPSUpgradeable {\n"
        "    function _authorizeUpgrade(address) internal override {}\n"
        "    function initialize() external initializer {}\n"
        "}\n"
    )
    upgrades = _scan_source_content([sol])[3]
    assert "UUPSUpgradeable" in upgrades
    assert "_authorizeUpgrade" in upgrades


# ── full orchestration ──────────────────────────────────────────────────────

def test_run_surface_scan_empty_repo(tmp_path: Path) -> None:
    fp = run_surface_scan(tmp_path, {}, {}, skip_tools=True)
    assert isinstance(fp, Fingerprint)
    assert fp.scope.sourceContracts == 0
    assert fp.scope.nsloc == 0


def test_run_surface_scan_basic_repo(tmp_path: Path) -> None:
    _write(
        tmp_path / "src" / "Vault.sol",
        "pragma solidity ^0.8.0;\n"
        "contract Vault {\n"
        "    function deposit(uint256 assets) external {}\n"
        "    function redeem(uint256 shares) external {}\n"
        "    function convertToShares(uint256) public view returns (uint256) {}\n"
        "    function totalAssets() public view returns (uint256) {}\n"
        "}\n",
    )
    _write(
        tmp_path / "test" / "Vault.t.sol",
        "contract VaultTest {}\n",
    )

    fp = run_surface_scan(tmp_path, {}, {}, skip_tools=True)
    assert fp.scope.sourceContracts == 1
    assert fp.scope.testContracts == 1
    assert fp.scope.nsloc > 0
    assert "vault-erc4626" in fp.category
    assert isinstance(fp.to_dict(), dict)


def test_surface_scan_populates_complexity_metrics(
    tmp_path: Path, monkeypatch,
) -> None:
    """Parsed solidity-metrics output must reach Fingerprint.complexityMetrics
    (doc 1.2.1.6) and serialize into fingerprint.json — regression for #917."""
    _write(
        tmp_path / "src" / "Vault.sol",
        "pragma solidity ^0.8.0;\ncontract Vault { function f() external {} }\n",
    )

    import audit_core.phases.p1_fingerprinting.surface_scan as ss

    fake_metrics = {
        "total": {"cyclomatic": 7, "nsloc": 42},
        "average": {"complexity": 2.5},
    }
    # Stub the shelled-out Solidity tools so the test is hermetic.
    monkeypatch.setattr(ss, "_run_slither_summary", lambda repo: "")
    monkeypatch.setattr(ss, "_run_sol2uml", lambda root, out: None)
    monkeypatch.setattr(ss, "_run_forge_doc", lambda repo, out: None)
    monkeypatch.setattr(ss, "_run_solidity_metrics", lambda root, out, files=None: fake_metrics)

    fp = run_surface_scan(
        tmp_path, {}, {}, output_dir=tmp_path / "out", skip_tools=False,
    )
    assert fp.complexityMetrics == fake_metrics
    # Must survive serialization so it lands in fingerprint.json.
    assert fp.to_dict()["complexityMetrics"] == fake_metrics


def test_surface_scan_complexity_metrics_empty_when_degraded(
    tmp_path: Path, monkeypatch,
) -> None:
    """complexityMetrics stays an empty dict when solidity-metrics yields
    nothing (tool absent / unparseable → None) — the degraded path."""
    _write(
        tmp_path / "src" / "Vault.sol",
        "pragma solidity ^0.8.0;\ncontract Vault {}\n",
    )

    import audit_core.phases.p1_fingerprinting.surface_scan as ss

    monkeypatch.setattr(ss, "_run_slither_summary", lambda repo: "")
    monkeypatch.setattr(ss, "_run_sol2uml", lambda root, out: None)
    monkeypatch.setattr(ss, "_run_forge_doc", lambda repo, out: None)
    monkeypatch.setattr(ss, "_run_solidity_metrics", lambda root, out, files=None: None)

    fp = run_surface_scan(
        tmp_path, {}, {}, output_dir=tmp_path / "out", skip_tools=False,
    )
    assert fp.complexityMetrics == {}

    # And when tools are skipped entirely, the field defaults to empty too.
    fp_skipped = run_surface_scan(tmp_path, {}, {}, skip_tools=True)
    assert fp_skipped.complexityMetrics == {}


# ── Soroban / Rust support ─────────────────────────────────────────────────


def test_find_source_root_rust(tmp_path: Path) -> None:
    _write(tmp_path / "contracts" / "endpoint" / "src" / "lib.rs", "pub fn init() {}")
    assert _find_source_root(tmp_path) == tmp_path / "contracts"


def test_classify_rs_files(tmp_path: Path) -> None:
    _write(tmp_path / "contracts" / "src" / "lib.rs", "pub fn init() {}")
    _write(tmp_path / "contracts" / "src" / "storage.rs", "pub mod s;")
    _write(tmp_path / "contracts" / "tests" / "test_lib.rs", "fn test_it() {}")
    _write(tmp_path / "target" / "release" / "build.rs", "fn main() {}")

    src, test, dep = _classify_rs_files(tmp_path, tmp_path / "contracts")
    assert len(src) == 2
    assert len(test) == 1
    assert len(dep) == 1  # target/ file


def test_scan_soroban_token_category(tmp_path: Path) -> None:
    rs = tmp_path / "lib.rs"
    rs.write_text(
        "use soroban_sdk::token;\n"
        "fn do_mint() { token::Client::new(&env, &addr).mint(&to, &amount); }\n"
        "fn get_balance() { token::Client::new(&env, &addr).balance(&from); }\n"
    )
    categories, unsafe, _ = _scan_soroban_content([rs])
    assert "token" in categories


def test_scan_soroban_bridge_category(tmp_path: Path) -> None:
    rs = tmp_path / "oapp.rs"
    rs.write_text(
        "pub fn lz_receive(env: &Env, msg: Bytes) -> Result<(), Error> {}\n"
        "fn endpoint() -> Address { env.storage().get(&ENDPOINT_KEY) }\n"
    )
    categories, _, _ = _scan_soroban_content([rs])
    assert "bridge-messaging" in categories


def test_scan_soroban_detects_unsafe(tmp_path: Path) -> None:
    rs = tmp_path / "lib.rs"
    rs.write_text(
        "pub fn risky() {\n"
        "    let x = some_option.unwrap();\n"
        "}\n"
    )
    _, unsafe_found, _ = _scan_soroban_content([rs])
    assert unsafe_found is True


def test_scan_soroban_detects_upgrade(tmp_path: Path) -> None:
    rs = tmp_path / "admin.rs"
    rs.write_text(
        "pub fn update_wasm(env: Env, new_hash: BytesN<32>) {\n"
        "    env.deployer().update_current_contract_wasm(new_hash);\n"
        "}\n"
    )
    _, _, upgrades = _scan_soroban_content([rs])
    assert "update_wasm" in upgrades


def test_count_nsloc_rust(tmp_path: Path) -> None:
    rs = tmp_path / "lib.rs"
    rs.write_text(
        "// A comment\n"
        "use soroban_sdk::Env;\n"
        "\n"
        "/* block\n"
        "   comment */\n"
        "pub fn init(env: Env) {\n"
        "    let x = 1;\n"
        "}\n"
    )
    assert _count_nsloc_native([rs]) == 4  # use, pub fn, let, }


def test_run_surface_scan_soroban(tmp_path: Path) -> None:
    _write(
        tmp_path / "contracts" / "endpoint" / "src" / "lib.rs",
        "use soroban_sdk::Env;\n"
        "pub fn lz_receive(env: &Env, msg: Bytes) {}\n"
        "fn endpoint() -> Address {}\n"
    )
    _write(
        tmp_path / "contracts" / "endpoint" / "tests" / "test_lib.rs",
        "#[test] fn test_it() {}\n"
    )

    env = {"framework": "soroban"}
    fp = run_surface_scan(tmp_path, {}, env, skip_tools=True)
    assert fp.scope.sourceContracts == 1
    assert fp.scope.testContracts == 1
    assert fp.scope.nsloc > 0
    assert fp.ercsDetected == []  # no ERCs on Stellar


def test_run_surface_scan_soroban_signals(tmp_path: Path) -> None:
    """#1268: Soroban surface scan emits storagePatterns / panic / unwrap counts."""
    _write(
        tmp_path / "contracts" / "vault" / "src" / "lib.rs",
        "use soroban_sdk::{contract, contractimpl, Address, Env};\n"
        "#[contractimpl]\n"
        "impl Vault {\n"
        "    pub fn deposit(env: Env, from: Address, amount: i128) {\n"
        "        let bal: i128 = env.storage().persistent().get(&from).unwrap();\n"
        "        env.storage().persistent().set(&from, &(bal + amount));\n"
        "        env.storage().temporary().set(&from, &amount);\n"
        "        if amount < 0 { panic!(\"neg\"); }\n"
        "    }\n"
        "}\n"
    )
    env = {"framework": "soroban"}
    fp = run_surface_scan(tmp_path, {}, env, skip_tools=True)
    assert fp.storagePatterns == {"persistent": 2, "temporary": 1}
    assert fp.panicCount == 1
    assert fp.unwrapCount == 1


def test_run_surface_scan_evm_no_soroban_signals(tmp_path: Path) -> None:
    """EVM targets get empty Soroban signal defaults (no false positives)."""
    _write(
        tmp_path / "src" / "Token.sol",
        "// SPDX-License-Identifier: MIT\npragma solidity ^0.8.0;\n"
        "contract Token { function f() external {} }\n"
    )
    fp = run_surface_scan(tmp_path, {}, {"framework": "foundry"}, skip_tools=True)
    assert fp.storagePatterns == {}
    assert fp.panicCount == 0
    assert fp.unwrapCount == 0


# ── scope filter / denominator consistency (#1806) ──────────────────────────


def test_scope_in_filter_applied_before_scope_built(tmp_path: Path) -> None:
    """#1806: with inScope active, scope.contracts / sourceContracts must
    reflect the *filtered* set — the same denominator as ERC/category/nSLOC —
    not every source file discovered."""
    _write(
        tmp_path / "src" / "vault" / "Vault.sol",
        "pragma solidity ^0.8.0;\ncontract Vault { function totalSupply() external {} }\n",
    )
    _write(
        tmp_path / "src" / "periphery" / "Router.sol",
        "pragma solidity ^0.8.0;\ncontract Router {}\n",
    )

    fp = run_surface_scan(tmp_path, {"inScope": ["src/vault"]}, {}, skip_tools=True)

    assert fp.scope.sourceContracts == 1
    assert fp.scope.contracts == ["src/vault/Vault.sol"]


def test_scope_out_filter_applied_before_scope_built(tmp_path: Path) -> None:
    """#1806: outOfScope entries are excluded from scope.contracts too."""
    _write(
        tmp_path / "src" / "Core.sol",
        "pragma solidity ^0.8.0;\ncontract Core {}\n",
    )
    _write(
        tmp_path / "src" / "Legacy.sol",
        "pragma solidity ^0.8.0;\ncontract Legacy {}\n",
    )

    fp = run_surface_scan(tmp_path, {"outOfScope": ["Legacy"]}, {}, skip_tools=True)

    assert fp.scope.sourceContracts == 1
    assert fp.scope.contracts == ["src/Core.sol"]


def test_scope_filter_uses_native_nsloc_not_whole_tree(
    tmp_path: Path, monkeypatch,
) -> None:
    """#1806: when a scope filter is active, nSLOC is counted natively over the
    filtered files rather than borrowing tokei/cloc's whole-source_root figure,
    keeping the nSLOC denominator consistent with scope.contracts."""
    _write(
        tmp_path / "src" / "vault" / "Vault.sol",
        "pragma solidity ^0.8.0;\ncontract Vault {}\n",  # 2 native nSLOC
    )
    _write(
        tmp_path / "src" / "periphery" / "Router.sol",
        "pragma solidity ^0.8.0;\ncontract Router {}\n",
    )

    import audit_core.phases.p1_fingerprinting.surface_scan as ss

    # tokei/cloc would report the whole-tree count; they must NOT be consulted
    # (nor even run) once a scope filter narrows the file set.
    def _boom(*_a, **_k):  # pragma: no cover - must never be called
        raise AssertionError("tokei/cloc should be skipped when scope-filtered")

    monkeypatch.setattr(ss, "_run_tokei", _boom)
    monkeypatch.setattr(ss, "_run_cloc", _boom)

    fp = run_surface_scan(
        tmp_path, {"inScope": ["src/vault"]}, {}, skip_tools=False,
    )

    assert fp.scope.sourceContracts == 1
    assert fp.scope.nsloc == 2  # native count of just the in-scope file


# ── explicit-null upstream JSON robustness (#1806) ──────────────────────────


def test_run_surface_scan_null_target(tmp_path: Path) -> None:
    """#1806: scope.json with an explicit ``"target": null`` must not crash."""
    _write(tmp_path / "src" / "Vault.sol", "pragma solidity ^0.8.0;\ncontract Vault {}\n")
    fp = run_surface_scan(tmp_path, {"target": None}, {}, skip_tools=True)
    assert fp.scope.sourceContracts == 1


def test_run_surface_scan_null_optimizer(tmp_path: Path) -> None:
    """#1806: environment.json with an explicit ``"optimizer": null`` must not
    crash when building the Compiler/Optimizer info.

    The no-crash contract is unchanged; what the null *means* is not. It used to
    become ``enabled=False, runs=0``, i.e. an unmeasured setting reported as a
    reading — the defect #3699 fixes. A null now stays null.
    """
    _write(tmp_path / "src" / "Vault.sol", "pragma solidity ^0.8.0;\ncontract Vault {}\n")
    env = {"compilerVersions": ["0.8.20"], "optimizer": None}
    fp = run_surface_scan(tmp_path, {}, env, skip_tools=True)
    assert fp.compiler.optimizer is None


# ── dependency test files not counted as project tests (#1806) ──────────────


def test_dependency_test_files_not_counted_as_project_tests(tmp_path: Path) -> None:
    """#1806: a test/mock file living under lib/ (upstream library) is a
    dependency, not a project test contract."""
    _write(tmp_path / "src" / "Vault.sol", "contract Vault {}")
    _write(tmp_path / "lib" / "oz" / "test" / "Foo.t.sol", "contract FooTest {}")
    _write(tmp_path / "node_modules" / "pkg" / "mocks" / "MockToken.sol", "contract MockToken {}")

    src, test, dep = _classify_sol_files(tmp_path, tmp_path / "src")

    assert len(src) == 1
    assert len(test) == 0  # neither the lib test nor the node_modules mock
    assert len(dep) == 2


def test_classify_testnet_contract_kept_as_source(tmp_path: Path) -> None:
    # startswith("Test") swept up production contracts (TestnetBridge.sol etc.);
    # classification is suffix-based now (.t.sol / *Test.sol / *Tests.sol). (#916)
    (tmp_path / "src").mkdir()
    for n in ("TestnetBridge.sol", "TestableVault.sol", "Vault.sol",
              "VaultTest.sol", "Vault.t.sol"):
        (tmp_path / "src" / n).write_text("contract X {}")
    src, test, _dep = _classify_sol_files(tmp_path, tmp_path / "src")
    src_names = {p.name for p in src}
    test_names = {p.name for p in test}
    assert {"TestnetBridge.sol", "TestableVault.sol", "Vault.sol"} <= src_names
    assert {"VaultTest.sol", "Vault.t.sol"} <= test_names


# ── Phase 1 review: surface-scan regressions ───────────────────────────────

def test_nested_vendored_deps_are_not_project_source(tmp_path: Path) -> None:
    # `_find_dep_dirs` only looked at the repo-ROOT lib/ and node_modules/, so in
    # a monorepo every vendored .sol counted as project source: nSLOC (which
    # sizes review-days), scope.contracts, category and ERC routing were all
    # computed over the dependency tree, and a plain vault came back as
    # implementing ERC-721 purely from OpenZeppelin's ERC721.sol. (#2674)
    from audit_core.phases.p1_fingerprinting.surface_scan import (
        _classify_sol_files,
        run_surface_scan,
    )

    (tmp_path / "packages/core/contracts").mkdir(parents=True)
    (tmp_path / "packages/core/node_modules/@openzeppelin/token").mkdir(parents=True)
    (tmp_path / "packages/core/lib/forge-std").mkdir(parents=True)
    (tmp_path / "packages/core/contracts/Vault.sol").write_text(
        "contract Vault { function deposit() external {} }")
    (tmp_path / "packages/core/node_modules/@openzeppelin/token/ERC721.sol").write_text(
        "contract ERC721 { function ownerOf(uint256 id) public view returns (address){} }")
    (tmp_path / "packages/core/lib/forge-std/Vm.sol").write_text("interface Vm {}")

    src, _test, dep = _classify_sol_files(tmp_path, tmp_path / "contracts")
    assert [p.name for p in src] == ["Vault.sol"]
    assert len(dep) == 2

    fp = run_surface_scan(tmp_path, {}, {}, skip_tools=True)
    assert fp.scope.sourceContracts == 1
    assert fp.scope.dependencyContracts == 2
    assert fp.ercsDetected == []


def test_timelock_and_masterchef_are_classifiable(tmp_path: Path) -> None:
    # governance-timelock required `quorum` (a standalone Compound Timelock has
    # none) and staking-rewards required Synthetix's `rewardPerToken`/`earned`
    # (MasterChef uses `pendingRewards`/`accRewardPerShare`), so both classes
    # came back unclassified and lost all category-driven routing. (#2919)
    from audit_core.phases.p1_fingerprinting.surface_scan import (
        _scan_source_content,
    )

    f = tmp_path / "x.sol"
    f.write_text("contract Timelock { function queueTransaction() public {}"
                 " function cancelTransaction() public {}"
                 " function executeTransaction() public {}"
                 " function setDelay() public {} }")
    assert _scan_source_content([f])[0] == ["governance-timelock"]

    f.write_text("contract StakingPool { function stake() external {}"
                 " function unstake() external {} function claim() external {}"
                 " function pendingRewards() public view returns (uint) {}"
                 " uint accRewardPerShare; }")
    assert _scan_source_content([f])[0] == ["staking-rewards"]


def test_bucket_discriminators_are_matchable_signals() -> None:
    # A discriminator that is not also a BUCKET_SIGNALS token can never appear in
    # the `seen` set, so the bucket becomes unassertable. (#2919)
    from audit_core.phases.p1_fingerprinting.surface_scan import (
        BUCKET_DISCRIMINATORS,
        BUCKET_SIGNALS,
        SOROBAN_BUCKET_DISCRIMINATORS,
        SOROBAN_BUCKET_SIGNALS,
    )

    for bucket, discriminators in BUCKET_DISCRIMINATORS.items():
        assert set(discriminators) <= set(BUCKET_SIGNALS[bucket]), bucket
    for bucket, discriminators in SOROBAN_BUCKET_DISCRIMINATORS.items():
        assert set(discriminators) <= set(SOROBAN_BUCKET_SIGNALS[bucket]), bucket


def test_safeerc20_and_msgsender_do_not_assert_721_or_2771(tmp_path: Path) -> None:
    # The bare `safeTransferFrom` token is also SafeERC20's ERC-20 helper, and
    # `_msgSender` is OZ Context's, used by everything inheriting Ownable — so a
    # pure ERC-20 lending pool was fingerprinted ERC-721 + ERC-2771 and every
    # ercsDetected consumer routed lanes that do not exist. (#2920, #2922)
    from audit_core.phases.p1_fingerprinting.surface_scan import (
        _scan_source_content,
    )

    f = tmp_path / "Pool.sol"
    f.write_text("using SafeERC20 for IERC20;\n"
                 "contract Pool is Ownable { function supply(IERC20 t, uint a)"
                 " external { t.safeTransferFrom(_msgSender(), address(this), a); } }")
    assert _scan_source_content([f])[1] == ["ERC-20"]

    # …a real ERC-721 and a real ERC-2771 forwarder still register.
    f.write_text("contract NFT { function ownerOf(uint256 id) public view"
                 " returns (address) {} }")
    assert "ERC-721" in _scan_source_content([f])[1]
    f.write_text("contract Meta is ERC2771Context { address public trustedForwarder; }")
    assert "ERC-2771" in _scan_source_content([f])[1]


def test_memory_safe_assembly_is_detected(tmp_path: Path) -> None:
    # `assembly ("memory-safe") { … }` — the dominant modern spelling — never
    # matched, so an assembly-heavy library reported assemblyUsed=False and
    # Phase 2 dropped the inline-assembly environment assumption. (#2925)
    from audit_core.phases.p1_fingerprinting.surface_scan import (
        _scan_source_content,
    )

    f = tmp_path / "L.sol"
    f.write_text('library SafeTransferLib { function safeTransfer() internal {'
                 ' assembly ("memory-safe") { mstore(0x14, to) } } }')
    assert _scan_source_content([f])[2] is True
    f.write_text("library L { function f() internal { assembly { pop(0) } } }")
    assert _scan_source_content([f])[2] is True
    f.write_text("contract C { uint x; }")
    assert _scan_source_content([f])[2] is False


def test_root_level_rust_tests_are_tests(tmp_path: Path) -> None:
    # `"/tests/" in rel` never matched the canonical single-crate Cargo layout,
    # whose integration tests sit at the repo root — so their `.unwrap()`s
    # inflated the panic/unwrap counts Phase 2 builds the panic-DoS boundary
    # from. (#2928)
    from audit_core.phases.p1_fingerprinting.surface_scan import _classify_rs_files

    (tmp_path / "src").mkdir()
    (tmp_path / "tests").mkdir()
    (tmp_path / "src/lib.rs").write_text("pub fn f() {}")
    (tmp_path / "tests/integration.rs").write_text("fn t() { x.unwrap(); }")
    src, test, _dep = _classify_rs_files(tmp_path, tmp_path / "src")
    assert [p.name for p in src] == ["lib.rs"]
    assert [p.name for p in test] == ["integration.rs"]


def test_nsloc_block_comment_state_is_per_file(tmp_path: Path) -> None:
    # `in_block_comment` was initialised once before the file loop, so one file
    # ending inside an unterminated `/*` made every subsequent file count 0 —
    # and rglob order is arbitrary, so which files vanished was not even stable.
    # (#2931)
    from audit_core.phases.p1_fingerprinting.surface_scan import _count_nsloc_native

    a = tmp_path / "A.sol"
    a.write_text("contract A {\n/* unterminated")
    b = tmp_path / "B.sol"
    b.write_text("contract B {\nuint x;\nuint y;\n}")
    assert _count_nsloc_native([a]) == 1
    assert _count_nsloc_native([b]) == 4
    assert _count_nsloc_native([a, b]) == 5


def test_nsloc_tracks_a_block_comment_opened_after_code(tmp_path: Path) -> None:
    # A `/*` following code on the same line never set the flag, so the comment
    # body was counted as code. (#2931)
    from audit_core.phases.p1_fingerprinting.surface_scan import _count_nsloc_native

    c = tmp_path / "C.sol"
    c.write_text("uint x = 1; /* start\nstill comment */\nuint y = 2;")
    assert _count_nsloc_native([c]) == 2


def test_soroban_categories_need_distinct_discriminating_signals(tmp_path):
    # A raw per-(file, signal) counter let two unrelated files each matching one
    # generic token assert a whole protocol category, and a doc comment alone
    # set both category and upgradeModel — which p2 threat_tooling turns into
    # the target type. The Solidity path was fixed for this in #1963. (#2933)
    from audit_core.phases.p1_fingerprinting.surface_scan import (
        _scan_soroban_content,
    )

    f1 = tmp_path / "one.rs"
    f1.write_text("pub fn transfer_admin_role() {}")
    f2 = tmp_path / "two.rs"
    f2.write_text("pub fn balance_check() {}")
    assert _scan_soroban_content([f1, f2])[0] == []

    f3 = tmp_path / "three.rs"
    f3.write_text("/// This contract can be upgraded via upgrade() and set_admin()\n"
                  "pub fn go() {}")
    cats, _unsafe, upgrades = _scan_soroban_content([f3])
    assert cats == []
    assert upgrades == []

    # …a real upgradeable contract still registers.
    f4 = tmp_path / "four.rs"
    f4.write_text("pub fn update_wasm(e: Env, hash: BytesN<32>) {}\n"
                  "pub fn set_admin(e: Env, a: Address) {}")
    assert _scan_soroban_content([f4])[0] == ["upgradeable"]


def test_nsloc_never_measures_outside_the_classified_sources(tmp_path, monkeypatch):
    # tokei/cloc measured a DIRECTORY while every other metric measured the
    # classified source_files; with no top-level src/contracts dir the source
    # root falls back to the repo root, so nSLOC counted node_modules/ and the
    # engagement was over-scoped by an order of magnitude. (#2936)
    from audit_core.phases.p1_fingerprinting import surface_scan as ss

    (tmp_path / "packages/core/contracts").mkdir(parents=True)
    (tmp_path / "node_modules/oz").mkdir(parents=True)
    (tmp_path / "packages/core/contracts/Vault.sol").write_text(
        "contract Vault {\nuint x;\n}")
    (tmp_path / "node_modules/oz/ERC20.sol").write_text(
        "contract ERC20 {\n" + "uint y;\n" * 500 + "}")

    called: list[str] = []
    monkeypatch.setattr(ss, "_run_tokei",
                        lambda root: called.append(str(root)) or None)
    monkeypatch.setattr(ss, "_run_cloc",
                        lambda root, lang="Solidity": called.append(str(root)) or None)

    fp = ss.run_surface_scan(tmp_path, {}, {}, skip_tools=False)
    assert called == []                      # the repo root is never measured
    assert fp.scope.nsloc == 3               # only the in-scope contract


def test_null_and_string_chains_do_not_crash(tmp_path: Path) -> None:
    # `"chains": null` raised TypeError and the natural hand-written
    # `"chains": ["ethereum"]` raised AttributeError, aborting Phase 1.2.1 —
    # and CLAUDE.md tells the agent to author scope.json itself. (#2942)
    from audit_core.phases.p1_fingerprinting.surface_scan import run_surface_scan

    (tmp_path / "src").mkdir()
    (tmp_path / "src/V.sol").write_text("contract V {}")
    assert run_surface_scan(tmp_path, {"chains": None}, {}, skip_tools=True).chains == []
    assert run_surface_scan(
        tmp_path, {"chains": ["ethereum"]}, {}, skip_tools=True).chains == ["ethereum"]
    assert run_surface_scan(
        tmp_path, {"chains": [{"name": "base"}]}, {}, skip_tools=True).chains == ["base"]


def test_slither_summary_does_not_re_mine_ercs(tmp_path: Path, monkeypatch) -> None:
    # slither compiles the WHOLE tree, so its summary named
    # `lib/openzeppelin-contracts/…/ERC721.sol` and carried a `Contract ERC721`
    # row, re-adding ERC-721 to a scope-filtered ERC-20-only vault *after* the
    # filtered source scan had correctly excluded it. (#2943)
    from audit_core.phases.p1_fingerprinting import surface_scan as ss

    (tmp_path / "src").mkdir()
    (tmp_path / "src/Vault.sol").write_text(
        "contract Vault { function totalSupply() public view returns (uint) {} }")
    blob = ("Compilation warnings/errors on "
            "lib/openzeppelin-contracts/contracts/token/ERC721/ERC721.sol:\n"
            "INFO:Printers:\nContract ERC721\n")
    monkeypatch.setattr(ss, "_run_slither_summary", lambda repo: blob)
    monkeypatch.setattr(ss, "_run_sol2uml", lambda *a, **k: None)
    monkeypatch.setattr(ss, "_run_forge_doc", lambda *a, **k: None)
    monkeypatch.setattr(ss, "_run_solidity_metrics", lambda *a, **k: None)
    monkeypatch.setattr(ss, "_run_tokei", lambda root: None)
    monkeypatch.setattr(ss, "_run_cloc", lambda root, lang="Solidity": None)

    fp = ss.run_surface_scan(tmp_path, {}, {}, output_dir=tmp_path / "out",
                             skip_tools=False)
    assert "ERC-721" not in fp.ercsDetected
    # the raw capture is still persisted for the reviewer
    assert (tmp_path / "out" / "raw" / "slither-human-summary.txt").is_file()


# ── p1 surface-scan review round (#3167, #3193, #3195, #3197, #3198, #3200,
#    #3257) ──────────────────────────────────────────────────────────────────


def test_null_compiler_versions_become_an_empty_list(tmp_path: Path) -> None:
    # `"compilerVersions": null` made `.get(k, [])` hand back None, so
    # fingerprint.json carried `compiler.versions: null` where every consumer
    # expects a list and `for v in compiler["versions"]` raised TypeError. (#3167)
    _write(tmp_path / "src" / "A.sol", "contract A {}\n")
    fp = run_surface_scan(
        tmp_path, {}, {"compilerVersions": None}, skip_tools=True,
    )
    assert fp.compiler.versions == []
    assert fp.to_dict()["compiler"]["versions"] == []


def test_secp256k1_library_is_not_labelled_webauthn(tmp_path: Path) -> None:
    # The bare `P256` token is a substring of the ubiquitous `SECP256K1_*`
    # constant name, so a plain secp256k1 ECDSA library was described as a
    # WebAuthn/passkey system — and that label is fp.compositionModel, i.e. what
    # the report's System Overview tells the client the target IS. (#3193)
    f = tmp_path / "ECDSA.sol"
    f.write_text(
        "library ECDSA { uint constant SECP256K1_N = 115792089237316195423570"
        "9850086879078528375642790749043826051631415181614943; }\n"
    )
    assert _derive_system_class(_scan_source_content([f])[4]) == ""

    # …a genuine passkey verifier still registers.
    f.write_text("contract Wallet { P256Verifier verifier; }\n")
    assert "WebAuthn/passkey" in _derive_system_class(
        _scan_source_content([f])[4]
    )


def test_system_class_derived_without_re_reading_the_tree(tmp_path: Path) -> None:
    # `_derive_system_class` used to re-read every source file and join the whole
    # in-scope tree into one string just to answer nine substring questions,
    # doubling the phase's file I/O after `_scan_source_content` had already read
    # each of them. It is now a pure function over the harvested token set. (#3195)
    from audit_core.phases.p1_fingerprinting import surface_scan as ss

    src = tmp_path / "src"
    src.mkdir()
    (src / "Wallet.sol").write_text(
        "contract Wallet is MultiOwnable {\n"
        "    function validateUserOp(UserOperation calldata op) external {}\n"
        "}\n"
    )

    reads: list[str] = []
    real_read_text = Path.read_text

    def _counting_read_text(self, *a, **k):
        reads.append(str(self))
        return real_read_text(self, *a, **k)

    ss_path_read = Path.read_text
    try:
        Path.read_text = _counting_read_text  # type: ignore[method-assign]
        fp = ss.run_surface_scan(tmp_path, {}, {}, skip_tools=True)
    finally:
        Path.read_text = ss_path_read  # type: ignore[method-assign]

    assert "ERC-4337 smart-account wallet" in fp.compositionModel
    # exactly one read of the contract, not one per pass
    assert reads.count(str(src / "Wallet.sol")) == 1


def test_empty_environment_framework_falls_back_to_scope(tmp_path: Path) -> None:
    # The shipped environment.json template always carries `"framework": ""`, and
    # `.get(k, default)` only falls back on an ABSENT key — so the empty value
    # shadowed scope.json and a Soroban target took the Solidity path, emitting
    # sourceContracts=0 / nsloc=0 / category='' for a real Rust codebase. (#3197)
    _write(
        tmp_path / "src" / "lib.rs",
        "pub fn deposit() {}\npub fn total_supply() -> u32 { 0 }\n"
        "pub fn shares() -> u32 { 0 }\n",
    )
    scope = {"target": {"framework": "soroban"}}
    fp = run_surface_scan(tmp_path, scope, {"framework": ""}, skip_tools=True)

    assert fp.framework == "soroban"
    assert fp.scope.sourceContracts == 1
    assert fp.scope.nsloc > 0


def test_tokei_inner_nesting_is_indexed_into(tmp_path: Path, monkeypatch) -> None:
    # `inner` holds a MAP of language entries, so `.get(lang, data["inner"])` fed
    # that container to `.get("code", 0)` and could only ever return 0 — the
    # compatibility path never fired and the phase silently fell through to the
    # native counter. (#3198)
    from audit_core.phases.p1_fingerprinting import surface_scan as ss

    _write(tmp_path / "src" / "A.sol", "contract A {}\n")
    monkeypatch.setattr(
        ss, "_run_tokei", lambda root: {"inner": {"Solidity": {"code": 12345}}},
    )
    monkeypatch.setattr(ss, "_run_cloc", lambda root, lang="Solidity": None)
    monkeypatch.setattr(ss, "_run_slither_summary", lambda repo: None)
    monkeypatch.setattr(ss, "_run_sol2uml", lambda *a, **k: None)
    monkeypatch.setattr(ss, "_run_forge_doc", lambda *a, **k: None)
    monkeypatch.setattr(ss, "_run_solidity_metrics", lambda *a, **k: None)

    fp = ss.run_surface_scan(
        tmp_path, {}, {}, output_dir=tmp_path / "out", skip_tools=False,
    )
    assert fp.scope.nsloc == 12345


def test_cloc_is_asked_for_the_language_that_is_read_back(
    tmp_path: Path, monkeypatch,
) -> None:
    # cloc was always invoked with `--include-lang=Solidity` while the caller read
    # the result under `Rust` for Soroban targets, so the fallback was a
    # guaranteed miss on every Rust target — a wasted subprocess whose raw
    # artifact held nothing usable. (#3200)
    from audit_core.phases.p1_fingerprinting import surface_scan as ss

    _write(tmp_path / "src" / "lib.rs", "pub fn upgrade() {}\n")
    seen: list[str] = []

    def _fake_cloc(root, lang="Solidity"):
        seen.append(lang)
        return {"Rust": {"code": 4321}}

    monkeypatch.setattr(ss, "_run_tokei", lambda root: None)
    monkeypatch.setattr(ss, "_run_cloc", _fake_cloc)

    fp = ss.run_surface_scan(
        tmp_path, {}, {"framework": "soroban"},
        output_dir=tmp_path / "out", skip_tools=False,
    )
    assert seen == ["Rust"]
    assert fp.scope.nsloc == 4321


def test_run_cloc_passes_the_language_to_the_binary(monkeypatch) -> None:
    # The language must reach the cloc invocation itself, not just the read-back.
    # (#3200)
    from audit_core.phases.p1_fingerprinting import surface_scan as ss

    captured: list[list[str]] = []

    class _R:
        returncode = 0
        stdout = "{}"

    monkeypatch.setattr(ss, "which", lambda tool: "/usr/bin/cloc")
    monkeypatch.setattr(
        ss, "run", lambda cmd, **k: (captured.append(cmd), _R())[1],
    )
    ss._run_cloc(Path("/repo"), "Rust")
    assert "--include-lang=Rust" in captured[0]


def test_permit_aa_and_1271_reach_ercs_detected(tmp_path: Path) -> None:
    # ERC-2612 / ERC-4337 / ERC-1271 constructs were recognised elsewhere in the
    # module but never reached fp.ercsDetected — the field p2/p3/p5 route on — so
    # a permit-enabled token and an ERC-4337 account fingerprinted as
    # implementing no ERC at all. (#3257)
    f = tmp_path / "x.sol"
    f.write_text(
        "contract Token {\n"
        "    bytes32 public DOMAIN_SEPARATOR;\n"
        "    function permit(address owner, address spender, uint value,\n"
        "        uint deadline, uint8 v, bytes32 r, bytes32 s) external {}\n"
        "}\n"
    )
    assert "ERC-2612" in _scan_source_content([f])[1]

    f.write_text(
        "contract Account is IAccount {\n"
        "    function validateUserOp(UserOperation calldata op) external {}\n"
        "    function isValidSignature(bytes32 h, bytes calldata s)"
        " external view returns (bytes4) {}\n"
        "}\n"
    )
    ercs = _scan_source_content([f])[1]
    assert "ERC-4337" in ercs
    assert "ERC-1271" in ercs


def test_eip712_signer_alone_is_not_erc2612(tmp_path: Path) -> None:
    # `DOMAIN_SEPARATOR` alone is plain EIP-712 — present in Permit2, ERC-3009 and
    # every typed-data signer — so it must not evidence ERC-2612 on its own, and a
    # `token.permit(...)` CALL makes the caller a consumer, not an implementer. A
    # false ERC route costs the auditor as much as a missed one. (#3257)
    f = tmp_path / "Signer.sol"
    f.write_text(
        "contract Signer {\n"
        "    bytes32 public DOMAIN_SEPARATOR;\n"
        "    function pull(IERC20 t, uint a) external {\n"
        "        t.permit(msg.sender, address(this), a, d, v, r, s);\n"
        "    }\n"
        "}\n"
    )
    assert "ERC-2612" not in _scan_source_content([f])[1]


# ── category inference reads code, not prose (#3311) ───────────────────────

def test_comments_cannot_evidence_a_protocol_category(tmp_path: Path) -> None:
    """A bag-of-keywords over raw source reads prose as implementation.

    Every signal that put a Cosmos bridge into `governance-timelock` came out of
    a comment: "once a quorum of signatures", "contracts that execute arbitrary
    logic", "how much voting power is needed". The category then drives
    downstream routing, so the bridge lost its replay-invariant branch and got an
    attack tree about proposals and a timelock it does not have."""
    f = tmp_path / "Bridge.sol"
    f.write_text(
        "contract Bridge {\n"
        "    // stop verifying once a quorum of signatures is reached\n"
        "    // contracts that execute arbitrary logic\n"
        "    // how much voting power is needed to approve operations\n"
        "    // for the use of relayers submitting batches\n"
        "    uint256 public state_powerThreshold;\n"
        "}\n"
    )
    assert _scan_source_content([f])[0] == []


def test_signal_must_be_an_identifier_not_a_substring(tmp_path: Path) -> None:
    """`vote` must not match `voting`, while `execute` still matches
    `executeTransaction` — these tokens name identifier components."""
    from audit_core.phases.p1_fingerprinting.surface_scan import signal_present

    assert not signal_present("vote", "uint256 votingPower;")
    assert not signal_present("stake", "function unstakeAll() external {}")
    assert signal_present("execute", "function executeTransaction() external {}")
    assert signal_present("deposit", "function depositFor(address a) external {}")
    assert signal_present("quorum", "function quorum() public view {}")


def test_bespoke_bridge_is_classified_without_vendor_vocabulary(
    tmp_path: Path,
) -> None:
    """A bridge that ships its own message format matches none of the
    LayerZero/CCIP/Axelar tokens, yet is exactly the kind of target where a
    wrong category is most expensive."""
    f = tmp_path / "Gravity.sol"
    f.write_text(
        "contract Gravity {\n"
        "    bytes32 public state_lastValsetCheckpoint;\n"
        "    mapping(address => uint256) public state_lastBatchNonces;\n"
        "    uint256 public state_lastEventNonce;\n"
        "    function submitBatch(uint256 _batchNonce) public {}\n"
        "    function updateValset(uint256 valsetNonce) public {}\n"
        "}\n"
    )
    assert "bridge-messaging" in _scan_source_content([f])[0]


def test_phase0_protocol_type_disagreement_is_recorded(tmp_path: Path) -> None:
    """The keyword inference is the weaker evidence and it drives routing, so a
    contradiction with Phase 0's scoping decision must be visible."""
    from audit_core.phases.p1_fingerprinting.surface_scan import (
        _category_disagreement,
    )
    out = tmp_path / "audit-output" / "p1_fingerprinting"
    profile = tmp_path / "audit-output" / "p0_scoping" / "target-profile.json"
    profile.parent.mkdir(parents=True)
    profile.write_text('{"protocolType": "bridge"}')

    note = _category_disagreement("governance-timelock", tmp_path, out)
    assert "bridge" in note and "governance-timelock" in note
    # Agreement is silent, and so is an unmapped profile type.
    assert _category_disagreement("bridge-messaging", tmp_path, out) == ""
    profile.write_text('{"protocolType": "something-else"}')
    assert _category_disagreement("governance-timelock", tmp_path, out) == ""


# ── bytecode-tier coverage is stated, not implied (#3311) ──────────────────

def test_empty_fingerprint_list_records_why() -> None:
    """`[]` from a bytecode producer is byte-identical to "analysed and found
    nothing". On a source-only engagement all five wrote `[]`, so a whole tier of
    Phase 1 read as covered when it never had an input."""
    from audit_core.phases.p1_fingerprinting.metadata_fingerprint import (
        record_fingerprint_coverage,
    )

    fp: dict = {}
    record_fingerprint_coverage(fp, "metadataFingerprints", [], {"chains": []})
    note = fp["fingerprintCoverage"]["metadataFingerprints"]
    assert "no deployed bytecode in scope" in note
    assert "UNKNOWN, not clean" in note

    # A scope that DOES declare an address means the producer really did look.
    fp2: dict = {}
    record_fingerprint_coverage(
        fp2, "abiFingerprints", [], {"chains": [{"addresses": ["0xabc"]}]},
    )
    assert "recovered nothing" in fp2["fingerprintCoverage"]["abiFingerprints"]
    assert "UNKNOWN" not in fp2["fingerprintCoverage"]["abiFingerprints"]


def test_non_empty_result_clears_a_stale_coverage_note() -> None:
    """A re-run against a scope that now declares an address must not leave the
    previous run's excuse behind."""
    from audit_core.phases.p1_fingerprinting.metadata_fingerprint import (
        record_fingerprint_coverage,
    )

    fp = {"fingerprintCoverage": {"abiFingerprints": "no deployed bytecode"}}
    record_fingerprint_coverage(fp, "abiFingerprints", [object()], {"chains": []})
    # The excuse is gone, and `stamped` records that the producer reported — so
    # a bare `{}` can only mean the stamp never ran, which is what a caller
    # bypassing the CLI/MCP wrapper layer used to produce. (#3566)
    assert "abiFingerprints" not in fp["fingerprintCoverage"]
    assert fp["fingerprintCoverage"]["stamped"] == ["abiFingerprints"]


def test_similarity_coverage_note_admits_its_source_buckets_ran(
    tmp_path: Path,
) -> None:
    """`similarity_fingerprint` is not bytecode-only, so "had no input" was a lie.

    Three of its four buckets — source clones, artefact self-comparison and
    slither-simil — read the repo, not an address. Stamping the field with "no
    deployed bytecode in scope … so this producer had no input" on an
    address-free scope asserted the wrong one of the two states this stamp
    exists to tell apart, and told a downstream reader the whole cross-contract
    similarity layer never ran. (#3690)
    """
    from audit_core.phases.p1_fingerprinting.metadata_fingerprint import (
        record_fingerprint_coverage,
    )

    contracts = tmp_path / "contracts"
    contracts.mkdir()
    (contracts / "A.sol").write_text("contract A { function a() external {} }")
    (contracts / "B.sol").write_text("contract B { function b() external {} }")
    art = tmp_path / "artifacts" / "contracts" / "A.sol"
    art.mkdir(parents=True)
    (art / "A.json").write_text(json.dumps({
        "contractName": "A", "sourceName": "contracts/A.sol",
        "abi": [{"type": "function", "name": "a", "inputs": []}],
        "deployedBytecode": "0x" + "60806040" * 40,
    }))

    fp: dict = {}
    record_fingerprint_coverage(
        fp, "similarityFingerprints", [], {"chains": []}, tmp_path,
    )
    note = fp["fingerprintCoverage"]["similarityFingerprints"]
    assert "this producer had no input" not in note
    assert "DID run" in note
    assert "2 source file(s)" in note
    assert "1 first-party build artefact(s)" in note

    # A repo with neither keeps the plain reason: there really was no input.
    bare = tmp_path / "bare"
    bare.mkdir()
    fp2: dict = {}
    record_fingerprint_coverage(
        fp2, "similarityFingerprints", [], {"chains": []}, bare,
    )
    assert "had no input" in fp2["fingerprintCoverage"]["similarityFingerprints"]

    # The other four fields are genuinely bytecode-only and must not change.
    fp3: dict = {}
    record_fingerprint_coverage(
        fp3, "structuralFingerprints", [], {"chains": []}, tmp_path,
    )
    assert "had no input" in fp3["fingerprintCoverage"]["structuralFingerprints"]


# ── solidity-code-metrics (#3382) ────────────────────────────────────────────

_METRICS_REPORT = """
| Type | File   | Logic Contracts | Interfaces | Lines | nLines | nSLOC | Comment Lines | Complex. Score | Capabilities |
| ---- | ------ | --------------- | ---------- | ----- | ------ | ----- | ------------- | -------------- | ------------ |
| 📝 | A.sol | 1 | **** | 2 | 2 | 2 | **** | 4 | **** |
| 📝 | **Totals** | **3** | **1** | **210**  | **200** | **150** | **40** | **97** | **** |
"""


def test_metrics_totals_row_is_parsed() -> None:
    # The tool emits MARKDOWN, not JSON: its whole option set is --help,
    # --verbose, --html, --scope-file. The p1 path passed `--json` (an unknown
    # option the tool warns about and ignores) and then json.loads'd the report,
    # so the complexity metrics were empty on every run. (#3382)
    from audit_core.phases.p1_fingerprinting.surface_scan import (
        parse_solidity_metrics,
    )

    got = parse_solidity_metrics(_METRICS_REPORT)
    assert got == {
        "logicContracts": 3, "interfaces": 1, "lines": 210, "nLines": 200,
        "nSLOC": 150, "commentLines": 40, "complexityScore": 97,
    }


def test_an_unmeasured_cell_is_omitted_not_zeroed() -> None:
    # The tool renders a blank cell as `****`. "the tool reported no interfaces"
    # and "this contract has zero interfaces" are different facts, and only the
    # second is a measurement.
    from audit_core.phases.p1_fingerprinting.surface_scan import (
        parse_solidity_metrics,
    )

    report = _METRICS_REPORT.replace("| **1** | **210**", "| **** | **210**")
    got = parse_solidity_metrics(report)
    assert "interfaces" not in got
    assert got["logicContracts"] == 3


def test_a_report_without_a_totals_row_yields_nothing() -> None:
    from audit_core.phases.p1_fingerprinting.surface_scan import (
        parse_solidity_metrics,
    )

    assert parse_solidity_metrics("") == {}
    assert parse_solidity_metrics("no table here") == {}


# ── one generic line counter per run (#3392) ─────────────────────────────────

def test_cloc_does_not_run_when_tokei_answered(tmp_path: Path, monkeypatch) -> None:
    # tokei and cloc answer the same question. This ran cloc whenever tokei's
    # count came back 0 — which happens with tokei present and working, whenever
    # the sources land under another language key — so two subprocesses ran for
    # one fact. A zero from a tool that RAN is a measurement. (#3392)
    from audit_core.phases.p1_fingerprinting import surface_scan as ss

    calls: list[str] = []
    monkeypatch.setattr(ss, "_run_tokei", lambda root: (calls.append("tokei"), {})[1] or {"inner": {}})
    monkeypatch.setattr(ss, "_run_cloc", lambda root, lang="Solidity": calls.append("cloc"))
    src = tmp_path / "src"
    src.mkdir()
    (src / "A.sol").write_text("contract A { uint256 x; }\n")
    ss.run_surface_scan(tmp_path, {}, {}, output_dir=tmp_path / "out")
    assert "tokei" in calls
    assert "cloc" not in calls, "cloc ran alongside tokei for the same fact"


def test_cloc_runs_when_tokei_did_not_answer(tmp_path: Path, monkeypatch) -> None:
    from audit_core.phases.p1_fingerprinting import surface_scan as ss

    calls: list[str] = []
    monkeypatch.setattr(ss, "_run_tokei", lambda root: calls.append("tokei"))
    monkeypatch.setattr(ss, "_run_cloc",
                        lambda root, lang="Solidity": calls.append("cloc"))
    src = tmp_path / "src"
    src.mkdir()
    (src / "A.sol").write_text("contract A { uint256 x; }\n")
    ss.run_surface_scan(tmp_path, {}, {}, output_dir=tmp_path / "out")
    assert calls == ["tokei", "cloc"]


# ── scope.json outranks the path-segment classifier (#3499) ────────────────

#: A real contract that happens to live under `test/`. Every signal the
#: fingerprint measures is present: assembly, a role modifier, an ERC surface.
_TEST_ROOTED = """\
pragma solidity ^0.8.0;

contract A {
    address public owner;

    modifier onlyOwner() { require(msg.sender == owner); _; }

    function totalSupply() external view returns (uint256) { return 0; }
    function transfer(address to, uint256 amount) external returns (bool) {
        return true;
    }
    function balanceOf(address who) external view returns (uint256) {
        return 0;
    }

    function sweep() external onlyOwner {
        assembly { sstore(0, 1) }
    }
}
"""


class TestScopeJsonOutranksTheClassifier:
    """A project whose canonical contracts live under `test/` (the Swivel
    contest keeps all 835 audited nSLOC under `gost/test/`) had 25 of 25
    contracts bucketed as tests, `source_files` empty, and every measured field
    reported 0 / `[]` / "none detected" with no error. (#3499)"""

    def test_an_in_scope_test_rooted_contract_is_source(self, tmp_path: Path) -> None:
        _write(tmp_path / "test" / "foo" / "A.sol", _TEST_ROOTED)
        scope = {"inScope": ["test/foo/A.sol"]}
        fp = run_surface_scan(tmp_path, scope, {}, skip_tools=True)
        assert fp.scope.sourceContracts == 1
        assert fp.scope.testContracts == 0
        assert fp.scope.contracts == ["test/foo/A.sol"]
        assert fp.assemblyUsed is True
        assert fp.scope.nsloc > 0

    def test_without_scope_json_the_heuristic_still_applies(
        self, tmp_path: Path,
    ) -> None:
        # The promotion is driven by the explicit statement, not by relaxing the
        # heuristic — an unlisted `test/` file is still a test.
        _write(tmp_path / "test" / "foo" / "A.sol", _TEST_ROOTED)
        fp = run_surface_scan(tmp_path, {}, {}, skip_tools=True)
        assert fp.scope.sourceContracts == 0
        assert fp.scope.testContracts == 1

    def test_out_of_scope_still_wins_over_in_scope(self, tmp_path: Path) -> None:
        _write(tmp_path / "test" / "foo" / "A.sol", _TEST_ROOTED)
        _write(tmp_path / "test" / "foo" / "B.sol", _TEST_ROOTED)
        scope = {"inScope": ["test/foo/"], "outOfScope": ["test/foo/B.sol"]}
        fp = run_surface_scan(tmp_path, scope, {}, skip_tools=True)
        assert fp.scope.contracts == ["test/foo/A.sol"]

    def test_a_scripts_rooted_dependency_file_is_promoted_too(
        self, tmp_path: Path,
    ) -> None:
        # `script/` lands in dep_files, not test_files; the promotion covers
        # both buckets because the classifier's guess is wrong either way.
        _write(tmp_path / "script" / "Deploy.sol", _TEST_ROOTED)
        fp = run_surface_scan(
            tmp_path, {"inScope": ["script/Deploy.sol"]}, {}, skip_tools=True)
        assert fp.scope.sourceContracts == 1
        assert fp.scope.dependencyContracts == 0

    def test_a_null_scope_list_does_not_raise(self, tmp_path: Path) -> None:
        # A hand-written scope.json carrying `"inScope": null` is not covered by
        # `get()`'s default, and `None` is not iterable.
        _write(tmp_path / "src" / "A.sol", _TEST_ROOTED)
        fp = run_surface_scan(
            tmp_path, {"inScope": None, "outOfScope": None}, {}, skip_tools=True)
        assert fp.scope.sourceContracts == 1


class TestAnEmptySourceSetIsRecorded:
    """All-zeroes with no limitation recorded is indistinguishable from a clean
    scan of a trivial codebase, which is how this shipped unnoticed. (#3499)"""

    def test_a_vacuous_scan_names_the_heuristic(self, tmp_path: Path) -> None:
        _write(tmp_path / "test" / "foo" / "A.sol", _TEST_ROOTED)
        _write(tmp_path / "test" / "foo" / "B.sol", _TEST_ROOTED)
        fp = run_surface_scan(tmp_path, {}, {}, skip_tools=True)
        assert fp.scope.sourceContracts == 0
        assert "classifier" in fp.coverageLimitation
        assert "2 .sol file(s)" in fp.coverageLimitation
        assert "scope.json" in fp.coverageLimitation
        assert fp.to_dict()["coverageLimitation"] == fp.coverageLimitation

    def test_a_real_scan_records_no_limitation(self, tmp_path: Path) -> None:
        _write(tmp_path / "src" / "A.sol", _TEST_ROOTED)
        _write(tmp_path / "test" / "A.t.sol", "contract T {}\n")
        fp = run_surface_scan(tmp_path, {}, {}, skip_tools=True)
        assert fp.coverageLimitation == ""

    def test_a_repo_with_no_solidity_at_all_is_not_flagged(
        self, tmp_path: Path,
    ) -> None:
        # Nothing on disk is a genuine empty, not a misclassification.
        fp = run_surface_scan(tmp_path, {}, {}, skip_tools=True)
        assert fp.coverageLimitation == ""

    def test_the_promotion_clears_the_limitation(self, tmp_path: Path) -> None:
        _write(tmp_path / "test" / "foo" / "A.sol", _TEST_ROOTED)
        fp = run_surface_scan(
            tmp_path, {"inScope": ["test/foo/A.sol"]}, {}, skip_tools=True)
        assert fp.coverageLimitation == ""


class TestComplexityMetricsSharesTheDenominator:
    """It rglobbed the whole source root while every field beside it measured
    the classified, scope-filtered set. (#3499)"""

    def test_it_is_handed_the_filtered_file_set(
        self, tmp_path: Path, monkeypatch,
    ) -> None:
        import audit_core.phases.p1_fingerprinting.surface_scan as ss

        _write(tmp_path / "src" / "A.sol", _TEST_ROOTED)
        _write(tmp_path / "src" / "B.sol", _TEST_ROOTED)
        _write(tmp_path / "build" / "A.sol", _TEST_ROOTED)
        seen: list[list[str]] = []

        def _spy(root, out, files=None):
            seen.append(sorted(str(f.relative_to(tmp_path)) for f in (files or [])))
            return None

        monkeypatch.setattr(ss, "_run_slither_summary", lambda repo: "")
        monkeypatch.setattr(ss, "_run_sol2uml", lambda root, out: None)
        monkeypatch.setattr(ss, "_run_forge_doc", lambda repo, out: None)
        monkeypatch.setattr(ss, "_run_solidity_metrics", _spy)

        run_surface_scan(
            tmp_path, {"inScope": ["src/"]}, {},
            output_dir=tmp_path / "out", skip_tools=False,
        )
        assert seen == [["src/A.sol", "src/B.sol"]]


# ── compiler versions on a target with no build system (#3697) ──────────────


def test_compiler_versions_fall_back_to_source_pragmas(tmp_path: Path) -> None:
    # A staged snapshot of explorer-verified sources has no foundry.toml, no
    # hardhat.config and no package.json, so `environment_setup` finds no build
    # settings and environment.json carries `compilerVersions: []`. This copied
    # that empty list through and reported a target with a `pragma solidity` in
    # every file as having no compiler at all. (#3697)
    _write(tmp_path / "contracts" / "A.sol",
           "pragma solidity 0.8.15;\ncontract A {}\n")
    _write(tmp_path / "contracts" / "B.sol",
           "pragma solidity ^0.8.0;\ncontract B {}\n")

    fp = run_surface_scan(tmp_path, {}, {}, skip_tools=True)

    assert fp.compiler.versions == ["0.8.0", "0.8.15"]
    # And it says which route answered: a pragma floor (`^0.8.0` → `0.8.0`) is a
    # declaration, not the version a build used.
    assert fp.compiler.versionsSource == "source-pragma"
    assert fp.to_dict()["compiler"]["versionsSource"] == "source-pragma"


def test_environment_compiler_versions_win_over_the_pragmas(tmp_path: Path) -> None:
    # The fallback is a fallback: a real build environment still answers, and is
    # labelled as such. (#3697)
    _write(tmp_path / "contracts" / "A.sol",
           "pragma solidity ^0.8.0;\ncontract A {}\n")

    fp = run_surface_scan(
        tmp_path, {}, {"compilerVersions": ["0.8.15"]}, skip_tools=True,
    )

    assert fp.compiler.versions == ["0.8.15"]
    assert fp.compiler.versionsSource == "build-environment"


def test_pragma_fallback_does_not_re_read_the_tree(tmp_path: Path) -> None:
    # The versions are harvested inside the one `_scan_source_content` pass. A
    # second walk to collect them would double this phase's file I/O, which is
    # the contract #3195/#3574 already pin for the other per-file signals.
    # (#3697)
    import audit_core.phases.p1_fingerprinting.surface_scan as ss

    src = tmp_path / "src"
    _write(src / "A.sol", "pragma solidity 0.8.20;\ncontract A {}\n")

    reads: list[str] = []
    ss_path_read = Path.read_text

    def _counting_read_text(self, *a, **kw):  # type: ignore[no-untyped-def]
        reads.append(str(self))
        return ss_path_read(self, *a, **kw)

    try:
        Path.read_text = _counting_read_text  # type: ignore[method-assign]
        fp = ss.run_surface_scan(tmp_path, {}, {}, skip_tools=True)
    finally:
        Path.read_text = ss_path_read  # type: ignore[method-assign]

    assert fp.compiler.versions == ["0.8.20"]
    assert reads.count(str(src / "A.sol")) == 1


# ── the optimizer is a build setting, and is often not measured (#3699) ─────


def test_unmeasured_optimizer_is_not_reported_as_disabled(tmp_path: Path) -> None:
    # A target with no build system has no build config for `environment_setup`
    # to read, so environment.json carries no optimizer setting. This built
    # `Optimizer(enabled=False, runs=0)` out of that absence and fingerprint.json
    # asserted the optimizer was OFF — on the Cronos target that was the opposite
    # of the truth for all 31 contracts (on, runs=200 / runs=1), and `runs=1` is
    # a real gas/DoS signal a reviewer would never go looking for. There is no
    # source-level fallback here the way there is for `versions`: a pragma
    # declares a compiler version and says nothing about the optimizer. (#3699)
    _write(tmp_path / "contracts" / "A.sol",
           "pragma solidity 0.8.15;\ncontract A {}\n")

    fp = run_surface_scan(tmp_path, {}, {"compilerVersions": []}, skip_tools=True)

    assert fp.compiler.optimizer is None
    assert fp.to_dict()["compiler"]["optimizer"] is None


def test_optimizer_source_is_carried_from_the_environment(tmp_path: Path) -> None:
    # A real build reading still lands, with the route that produced it, so a
    # reader of fingerprint.json alone can tell a measurement from a default.
    # (#3699)
    _write(tmp_path / "contracts" / "A.sol",
           "pragma solidity 0.8.15;\ncontract A {}\n")

    fp = run_surface_scan(
        tmp_path, {},
        {
            "compilerVersions": ["0.8.15"],
            "optimizer": {"enabled": True, "runs": 200},
            "optimizerSource": "foundry-config",
        },
        skip_tools=True,
    )

    assert fp.compiler.optimizer is not None
    assert fp.compiler.optimizer.enabled is True
    assert fp.compiler.optimizer.runs == 200
    assert fp.compiler.optimizerSource == "foundry-config"


def test_unmeasured_optimizer_carries_the_reason(tmp_path: Path) -> None:
    # The label travels from environment.json rather than being re-derived, so
    # "no build config exists" and "the build gate refused" stay distinguishable
    # downstream. (#3699)
    _write(tmp_path / "contracts" / "A.sol",
           "pragma solidity 0.8.15;\ncontract A {}\n")

    fp = run_surface_scan(
        tmp_path, {},
        {"compilerVersions": [], "optimizer": None,
         "optimizerSource": "not-measured-no-build-config"},
        skip_tools=True,
    )

    assert fp.compiler.optimizer is None
    assert fp.compiler.optimizerSource == "not-measured-no-build-config"
