"""Tests for Phase 1.2.3 — Value-Flow Scan."""

from __future__ import annotations

from pathlib import Path

import pytest

from audit_core.phases.p1_fingerprinting.value_flow_scan import (
    ACCOUNTING_VAR_PATTERN,
    BPS_CONSTANT_PATTERN,
    ETH_TRANSFER_PATTERN,
    ERC4626_PATTERN,
    FEE_ON_TRANSFER_PATTERN,
    FEE_PATTERN,
    MEV_FRONTRUN_PATTERN,
    MEV_SANDWICH_PATTERN,
    REBASING_PATTERN,
    SELF_BALANCE_PATTERN,
    SLIPPAGE_PATTERN,
    TOKEN_TRANSFER_PATTERN,
    VALUE_MOVE_PATTERN,
    _FileScanResult,
    _build_fee_extraction,
    _build_mev_exposure,
    _build_rounding_strategy,
    _build_token_surface,
    _build_value_custody,
    _detect_accounting_model,
    _scan_file,
    run_value_flow_scan,
)
from audit_core.models import ValueFlow


# ── regex tests ─────────────────────────────────────────────────────────────


def test_value_move_pattern():
    assert VALUE_MOVE_PATTERN.search("function deposit(uint256 amount) external {")
    assert VALUE_MOVE_PATTERN.search("function withdraw(uint256 shares) external {")
    assert VALUE_MOVE_PATTERN.search("function swap(bytes calldata data) external {")
    assert VALUE_MOVE_PATTERN.search("function liquidate(address user) external {")
    assert VALUE_MOVE_PATTERN.search("function flashLoan(uint256 amount) external {")
    assert not VALUE_MOVE_PATTERN.search("function configure(uint256 x) external {")


def test_token_transfer_pattern():
    assert TOKEN_TRANSFER_PATTERN.search("token.transfer(to, amount);")
    assert TOKEN_TRANSFER_PATTERN.search("token.transferFrom(from, to, amount);")
    assert TOKEN_TRANSFER_PATTERN.search("token.safeTransfer(to, amount);")
    assert TOKEN_TRANSFER_PATTERN.search("token.safeTransferFrom(from, to, amount);")


def test_eth_transfer_pattern():
    assert ETH_TRANSFER_PATTERN.search('payable(to).call{value: amount}("");')
    assert ETH_TRANSFER_PATTERN.search("payable(to).send(amount);")
    assert ETH_TRANSFER_PATTERN.search("payable(to).transfer(amount);")


def test_self_balance_pattern():
    assert SELF_BALANCE_PATTERN.search("token.balanceOf(address(this))")
    assert SELF_BALANCE_PATTERN.search("IERC20(asset).balanceOf( address(this) )")
    assert not SELF_BALANCE_PATTERN.search("token.balanceOf(msg.sender)")


def test_accounting_var_pattern():
    assert ACCOUNTING_VAR_PATTERN.search("uint256 public totalAssets;")
    assert ACCOUNTING_VAR_PATTERN.search("totalSupply += amount;")
    assert ACCOUNTING_VAR_PATTERN.search("rewardPerToken = newValue;")
    assert ACCOUNTING_VAR_PATTERN.search("convertToShares(amount)")


def test_fee_pattern():
    assert FEE_PATTERN.search("uint256 public feeRate;")
    assert FEE_PATTERN.search("uint256 protocolFee = amount * feeBps / 10000;")
    assert FEE_PATTERN.search("performanceFee = 200;")


def test_fee_on_transfer_pattern():
    assert FEE_ON_TRANSFER_PATTERN.search("// handles feeOnTransfer tokens")
    assert FEE_ON_TRANSFER_PATTERN.search("uint256 balanceBefore = token.balanceOf(this); ... uint256 balanceAfter")


def test_rebasing_pattern():
    assert REBASING_PATTERN.search("// supports stETH")
    assert REBASING_PATTERN.search("rebasingCreditsPerToken = newRate;")


def test_erc4626_pattern():
    assert ERC4626_PATTERN.search("contract Vault is ERC4626 {")
    assert ERC4626_PATTERN.search("IERC4626(vault).convertToShares(amount)")
    assert ERC4626_PATTERN.search("previewRedeem(shares)")


def test_mev_sandwich_pattern():
    assert MEV_SANDWICH_PATTERN.search("function swap(bytes data) external {")
    assert MEV_SANDWICH_PATTERN.search("router.exactInput(params);")
    assert MEV_SANDWICH_PATTERN.search("addLiquidity(tokenA, tokenB, amount);")


def test_mev_frontrun_pattern():
    assert MEV_FRONTRUN_PATTERN.search("function liquidate(address user) external {")
    assert MEV_FRONTRUN_PATTERN.search("claimReward(pool);")
    assert MEV_FRONTRUN_PATTERN.search("flashLoan(token, amount);")


def test_slippage_pattern():
    assert SLIPPAGE_PATTERN.search("uint256 minAmountOut = getMinOut();")
    assert SLIPPAGE_PATTERN.search("require(block.timestamp <= deadline);")
    assert SLIPPAGE_PATTERN.search("uint256 amountOutMin = calcMin();")


def test_bps_constant_pattern():
    assert BPS_CONSTANT_PATTERN.search("uint256 constant BPS = 10000;")
    assert BPS_CONSTANT_PATTERN.search("1e18")
    assert BPS_CONSTANT_PATTERN.search("uint256 PRECISION = 1e27;")


# ── per-file scan tests ────────────────────────────────────────────────────


def test_scan_file_vault(tmp_path):
    sol = tmp_path / "Vault.sol"
    sol.write_text(
        """
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";

contract Vault is ERC4626 {
    using SafeERC20 for IERC20;

    uint256 public totalAssets;
    uint256 public performanceFee = 200;  // 2%
    uint256 constant BPS = 10000;

    function deposit(uint256 amount) external {
        IERC20(asset).safeTransferFrom(msg.sender, address(this), amount);
        uint256 bal = IERC20(asset).balanceOf(address(this));
        totalAssets = bal;
    }

    function withdraw(uint256 shares) external {
        uint256 assets = convertToAssets(shares);
        IERC20(asset).safeTransfer(msg.sender, assets);
    }

    function harvest() external {
        uint256 profit = _getPendingProfit();
        uint256 fee = profit * performanceFee / BPS;
    }
}
"""
    )
    result = _scan_file(sol, "Vault.sol")
    assert "deposit" in result.value_functions
    assert "withdraw" in result.value_functions
    assert "safeTransferFrom" in result.token_transfers
    assert "safeTransfer" in result.token_transfers
    assert result.has_self_balance
    assert result.erc4626
    assert "totalAssets" in result.accounting_vars
    assert "performanceFee" in result.fee_vars
    assert "BPS" in result.bps_constants


def test_scan_file_eth_handling(tmp_path):
    sol = tmp_path / "WETH.sol"
    sol.write_text(
        """
pragma solidity ^0.8.0;

contract WETHGateway {
    receive() external payable {}

    function deposit() external payable {
        // wraps msg.value
    }

    function withdraw(uint256 amount) external {
        payable(msg.sender).call{value: amount}("");
    }
}
"""
    )
    result = _scan_file(sol, "WETH.sol")
    assert result.native_eth
    assert result.eth_transfers > 0


def test_scan_file_external_protocol(tmp_path):
    sol = tmp_path / "Strategy.sol"
    sol.write_text(
        """
pragma solidity ^0.8.0;

import {IPool} from "@aave/v3-core/contracts/interfaces/IPool.sol";

contract AaveStrategy {
    IPool public pool;

    function deposit(uint256 amount) external {
        pool.supply(asset, amount, address(this), 0);
    }
}
"""
    )
    result = _scan_file(sol, "Strategy.sol")
    assert "IPool" in result.external_protocols


def test_scan_file_mev_surface(tmp_path):
    sol = tmp_path / "Router.sol"
    sol.write_text(
        """
pragma solidity ^0.8.0;

contract Router {
    function swap(
        address tokenIn,
        address tokenOut,
        uint256 amountIn,
        uint256 minAmountOut,
        uint256 deadline
    ) external {
        require(block.timestamp <= deadline, "expired");
        uint256 amountOut = getAmountOut(amountIn, tokenIn, tokenOut);
        require(amountOut >= minAmountOut, "slippage");
    }

    function liquidate(address user) external {
        // liquidation logic
    }
}
"""
    )
    result = _scan_file(sol, "Router.sol")
    assert "swap" in result.sandwich_targets
    assert "liquidate" in result.frontrun_targets
    assert "minAmountOut" in result.slippage_params
    assert "deadline" in result.slippage_params


# ── builder tests ───────────────────────────────────────────────────────────


def test_build_value_custody():
    results = [
        _FileScanResult(
            path="Vault.sol",
            has_self_balance=True,
            token_transfers=["transfer"],
        ),
        _FileScanResult(
            path="Strategy.sol",
            external_protocols=["IPool"],
        ),
        _FileScanResult(
            path="Accounting.sol",
            accounting_vars=["totalAssets", "totalDebt"],
        ),
    ]
    custody = _build_value_custody(results)
    assert "Vault.sol" in custody.direct
    assert any("Strategy.sol" in e for e in custody.external)
    assert any("Accounting.sol" in e for e in custody.accountingOnly)


def test_build_fee_extraction():
    results = [
        _FileScanResult(path="Vault.sol", fee_vars=["performanceFee", "protocolFee"]),
        _FileScanResult(path="Router.sol", fee_vars=["swapFee"]),
    ]
    fees = _build_fee_extraction(results)
    assert len(fees) == 2
    assert any("performanceFee" in f for f in fees)
    assert any("swapFee" in f for f in fees)


def test_detect_accounting_model_erc4626():
    results = [_FileScanResult(erc4626=True, accounting_vars=["convertToShares"])]
    model = _detect_accounting_model(results)
    assert "ERC-4626" in model


def test_detect_accounting_model_share_and_debt():
    results = [
        _FileScanResult(accounting_vars=["totalShares", "totalDebt", "rewardPerToken"])
    ]
    model = _detect_accounting_model(results)
    assert "share-based" in model
    assert "debt-tracking" in model
    assert "reward-index" in model


def test_detect_accounting_model_none():
    results = [_FileScanResult()]
    assert "none detected" in _detect_accounting_model(results)


def test_build_token_surface():
    results = [
        _FileScanResult(
            path="Vault.sol",
            token_transfers=["transfer"],
            fee_on_transfer=True,
            erc4626=True,
            native_eth=True,
            approval_patterns=["permit", "DOMAIN_SEPARATOR"],
        ),
    ]
    ts = _build_token_surface(results, {"ercsDetected": ["ERC-721"]})
    assert ts.erc20s == ["Vault.sol"]
    assert ts.feeOnTransfer is True
    assert ts.erc4626 is True
    assert ts.erc721 is True
    assert ts.nativeEth is True
    assert "permit" in ts.approvalPattern


def test_build_mev_exposure():
    results = [
        _FileScanResult(
            path="Router.sol",
            sandwich_targets=["swap"],
            frontrun_targets=["liquidate"],
            slippage_params=["minAmountOut"],
        ),
    ]
    mev = _build_mev_exposure(results)
    assert len(mev.sandwichTargets) == 1
    assert len(mev.frontrunTargets) == 1
    assert len(mev.backrunTargets) == 1  # liquidate is also backrun target
    assert "present" in mev.slippageProtection


def test_build_mev_no_slippage_warning():
    results = [
        _FileScanResult(path="Swap.sol", sandwich_targets=["swap"]),
    ]
    mev = _build_mev_exposure(results)
    assert "NOT DETECTED" in mev.slippageProtection


def test_build_rounding_strategy():
    results = [
        _FileScanResult(
            path="Math.sol",
            rounding_sites=["mulDivRoundingUp", "divDown"],
        ),
    ]
    rs = _build_rounding_strategy(results)
    assert rs.direction == "mixed (up and down)"
    assert rs.consistent is False


def test_build_rounding_strategy_single_direction():
    results = [
        _FileScanResult(
            path="Vault.sol",
            rounding_sites=["ceilDiv"],
        ),
    ]
    rs = _build_rounding_strategy(results)
    assert rs.direction == "up (ceil)"
    assert rs.consistent is True


# ── full orchestration tests ────────────────────────────────────────────────


def test_run_value_flow_scan_basic(tmp_path):
    """End-to-end test with a minimal vault repo."""
    src = tmp_path / "src"
    src.mkdir()
    (src / "Vault.sol").write_text(
        """
pragma solidity ^0.8.0;

contract Vault is ERC4626 {
    uint256 public totalAssets;
    uint256 public performanceFee = 200;
    uint256 constant BPS = 10000;

    function deposit(uint256 amount) external {
        IERC20(asset).safeTransferFrom(msg.sender, address(this), amount);
        totalAssets = IERC20(asset).balanceOf(address(this));
    }

    function withdraw(uint256 shares) external {
        uint256 assets = convertToAssets(shares);
        IERC20(asset).safeTransfer(msg.sender, assets);
    }
}
"""
    )

    result = run_value_flow_scan(
        tmp_path,
        scope={},
        fingerprint={},
        environment={},
        skip_tools=True,
    )

    assert isinstance(result, ValueFlow)
    assert "src/Vault.sol" in result.valueCustody.direct
    assert result.tokenSurface.erc4626 is True
    assert result.accountingModel
    assert result.feeExtractionPoints

    # Serialization
    d = result.to_dict()
    assert "valueCustody" in d
    assert "tokenSurface" in d
    assert "mevExposure" in d


def test_run_value_flow_scan_defi_router(tmp_path):
    """Test with a DEX router contract."""
    contracts = tmp_path / "contracts"
    contracts.mkdir()
    (contracts / "Router.sol").write_text(
        """
pragma solidity ^0.8.0;

contract Router {
    function swap(
        address tokenIn,
        address tokenOut,
        uint256 amountIn,
        uint256 minAmountOut,
        uint256 deadline
    ) external {
        require(block.timestamp <= deadline, "expired");
        uint256 amountOut = getAmountOut(amountIn);
        require(amountOut >= minAmountOut, "slippage");
        IERC20(tokenIn).transferFrom(msg.sender, address(this), amountIn);
        IERC20(tokenOut).transfer(msg.sender, amountOut);
    }

    function liquidate(address user, uint256 amount) external {
        // liquidation
    }

    uint256 public swapFee = 30; // 0.3%
    uint256 constant FEE_DENOMINATOR = 10000;
}
"""
    )

    result = run_value_flow_scan(
        tmp_path,
        scope={},
        fingerprint={},
        environment={},
        skip_tools=True,
    )

    assert isinstance(result, ValueFlow)
    assert result.mevExposure.sandwichTargets
    assert result.mevExposure.frontrunTargets
    assert "present" in result.mevExposure.slippageProtection
    assert result.feeExtractionPoints


def test_run_value_flow_scan_empty_repo(tmp_path):
    """Empty repo should produce empty but valid output."""
    result = run_value_flow_scan(
        tmp_path,
        scope={},
        fingerprint={},
        environment={},
        skip_tools=True,
    )

    assert isinstance(result, ValueFlow)
    assert result.valueCustody.direct == []
    assert result.accountingModel == "none detected"
    d = result.to_dict()
    assert isinstance(d, dict)
