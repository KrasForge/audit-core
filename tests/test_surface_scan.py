"""Tests for Phase 1.2.1 — Surface Scan."""

from __future__ import annotations

from pathlib import Path

from audit_core.models import Fingerprint
from audit_core.phases.p1_fingerprinting.surface_scan import (
    _classify_sol_files,
    _count_nsloc_native,
    _find_source_root,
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
