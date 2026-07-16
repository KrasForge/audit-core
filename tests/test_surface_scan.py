"""Tests for Phase 1.2.1 — Surface Scan."""

from __future__ import annotations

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
    _, ercs, _, _ = _scan_source_content([sol])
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
    _, _, assembly, _ = _scan_source_content([sol])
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
    categories, _, _, _ = _scan_source_content([sol])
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
    categories, _, _, _ = _scan_source_content([sol])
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
    categories, _, _, _ = _scan_source_content([sol])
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
    categories, _, _, _ = _scan_source_content([sol])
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
    label = _derive_system_class([sol])
    assert label.startswith("ERC-4337 smart-account wallet")
    assert "MultiOwnable" in label
    assert "ERC-1271 signatures" in label
    assert "UUPS-upgradeable" in label
    assert "vault" not in label.lower()


def test_derive_system_class_empty_for_plain_contract(tmp_path: Path) -> None:
    sol = tmp_path / "Plain.sol"
    sol.write_text("contract Plain { function foo() external {} }\n")
    assert _derive_system_class([sol]) == ""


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
    _, _, _, upgrades = _scan_source_content([sol])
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
    monkeypatch.setattr(ss, "_run_solidity_metrics", lambda root, out: fake_metrics)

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
    monkeypatch.setattr(ss, "_run_solidity_metrics", lambda root, out: None)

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
    crash when building the Compiler/Optimizer info."""
    _write(tmp_path / "src" / "Vault.sol", "pragma solidity ^0.8.0;\ncontract Vault {}\n")
    env = {"compilerVersions": ["0.8.20"], "optimizer": None}
    fp = run_surface_scan(tmp_path, {}, env, skip_tools=True)
    assert fp.compiler.optimizer.enabled is False
    assert fp.compiler.optimizer.runs == 0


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
