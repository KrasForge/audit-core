"""Tests for Phase 1.2.3 — Value-Flow Scan."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

from audit_core.models import (
    ApprovalExposureEntry,
    ReturnValueAssumption,
    TokenCompatibilityCheck,
    TokenCompatibilityEntry,
    ValueFlow,
)
from audit_core.phases.p1_fingerprinting.value_flow_scan import (
    ACCOUNTING_VAR_PATTERN,
    AGGREGATOR_DECL_PATTERN,
    ANSWERED_IN_ROUND_CHECK_PATTERN,
    BLOCK_SENSITIVE_TIMING_PATTERN,
    BLOCKLIST_PATTERN,
    BPS_CONSTANT_PATTERN,
    BRIDGE_CUSTODY_PATTERN,
    CALLBACK_TRIGGER_PATTERN,
    DECIMALS_CALL_PATTERN,
    DEVIATION_CHECK_PATTERN,
    DIVISION_ZERO_RISK_PATTERN,
    DOMAIN_SEP_CACHED_PATTERN,
    ERC4626_PATTERN,
    ETH_TRANSFER_PATTERN,
    FEE_ON_TRANSFER_PATTERN,
    FEE_PATTERN,
    FLASH_MINT_PATTERN,
    GRACE_PERIOD_PATTERN,
    HARDCODED_DECIMAL_PATTERN,
    LATEST_ROUND_DATA_PATTERN,
    LOW_LEVEL_CALL_PATTERN,
    MEV_FRONTRUN_PATTERN,
    MEV_SANDWICH_PATTERN,
    MULTI_ENTRY_POINT_PATTERN,
    PAUSABLE_TOKEN_PATTERN,
    PHANTOM_OVERFLOW_PATTERN,
    REBASING_PATTERN,
    SAFE_CAST_PATTERN,
    SELF_BALANCE_PATTERN,
    SLIPPAGE_PATTERN,
    SOROBAN_PANIC_VALUE_PATTERN,
    TOKEN_TRANSFER_PATTERN,
    TOTAL_SUPPLY_INVARIANT_PATTERN,
    TWAP_CALL_PATTERN,
    TWAP_SHORT_WINDOW_PATTERN,
    UNSAFE_CAST_PATTERN,
    UPGRADEABLE_TOKEN_PATTERN,
    USELESS_DEADLINE_PATTERN,
    VALUE_MOVE_PATTERN,
    _build_approval_exposure,
    _build_fee_extraction,
    _build_mev_exposure,
    _build_oracle_risks,
    _build_return_value_assumptions,
    _build_rounding_strategy,
    _build_signature_semantics,
    _build_token_compatibility_matrix,
    _build_token_surface,
    _build_value_custody,
    _build_value_entry_points,
    _collect_rs_source_files_vf,
    _collect_source_files,
    _detect_accounting_model,
    _FileScanResult,
    _latest_round_data_vars,
    _RsValueFlowResult,
    _run_slither_call_graph,
    _scan_approval_exposure,
    _scan_file,
    _scan_permit2_usage,
    _scan_return_value_assumptions,
    _scan_rs_value_flow,
    _scan_signature_semantics,
    _scan_token_compatibility,
    _strip_rs_test_modules,
    run_value_flow_scan,
)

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


def test_callback_trigger_pattern():
    assert CALLBACK_TRIGGER_PATTERN.search("_safeMint(to, tokenId);")
    assert CALLBACK_TRIGGER_PATTERN.search("_safeTransfer(from, to, tokenId, data);")
    assert CALLBACK_TRIGGER_PATTERN.search("safeBatchTransferFrom(from, to, ids, amounts, data);")
    assert CALLBACK_TRIGGER_PATTERN.search("safeTransferFrom(from, to, tokenId);")
    assert not CALLBACK_TRIGGER_PATTERN.search("_mint(to, tokenId);")


def test_eth_transfer_pattern():
    assert ETH_TRANSFER_PATTERN.search('payable(to).call{value: amount}("");')
    assert ETH_TRANSFER_PATTERN.search("payable(to).send(amount);")
    assert ETH_TRANSFER_PATTERN.search("payable(to).transfer(amount);")


def test_eth_transfer_pattern_ignores_erc20_transfer():
    # #921: a 2-arg ERC-20 transfer must NOT match the ETH-transfer pattern.
    assert not ETH_TRANSFER_PATTERN.search("token.transfer(to, amount);")
    assert not ETH_TRANSFER_PATTERN.search("IERC20(asset).transfer(recipient, 100);")
    # native 1-arg .transfer (including nested calls) still matches.
    assert ETH_TRANSFER_PATTERN.search("payable(to).transfer(amount);")
    assert ETH_TRANSFER_PATTERN.search("recipient.transfer(address(this).balance);")


def test_scan_file_erc20_only_not_native_eth(tmp_path):
    # #921: a pure-ERC20 protocol must not be flagged tokenSurface.nativeEth.
    sol = tmp_path / "Vault.sol"
    sol.write_text(
        """
pragma solidity ^0.8.0;
contract Vault {
    function withdraw(address to, uint256 amt) external {
        token.transferFrom(msg.sender, address(this), amt);
        token.transfer(to, amt);
    }
}
"""
    )
    result = _scan_file(sol, "Vault.sol")
    assert not result.native_eth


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


def test_build_token_surface_force_sent_eth_and_entry_points():
    # #914: force-sent-ETH / receive / fallback are computed per file and must
    # now be surfaced on the token surface (previously computed then dropped).
    results = [
        _FileScanResult(
            path="Vault.sol",
            force_sent_eth_risk=True,
            has_receive=True,
            has_fallback=False,
        ),
    ]
    ts = _build_token_surface(results, {})
    assert ts.hasReceive is True
    assert ts.hasFallback is False
    assert len(ts.forceSentEthRisks) == 1
    assert "Vault.sol" in ts.forceSentEthRisks[0]


def test_run_value_flow_scan_surfaces_force_sent_eth(tmp_path):
    # #914: end-to-end — the force-sent-ETH accounting risk reaches the output.
    (tmp_path / "Vault.sol").write_text(
        """
pragma solidity ^0.8.0;
contract Vault {
    uint256 public totalDeposits;
    receive() external payable {}
    function skim() external view returns (uint256) {
        return address(this).balance - totalDeposits;
    }
}
"""
    )
    result = run_value_flow_scan(
        tmp_path, scope={}, fingerprint={}, environment={}, skip_tools=True,
    )
    assert result.tokenSurface.forceSentEthRisks
    assert result.tokenSurface.hasReceive is True


def test_build_token_surface_callback_triggers():
    results = [
        _FileScanResult(
            path="NFTStaking.sol",
            callback_triggers=["_safeMint", "safeTransferFrom"],
        ),
    ]
    ts = _build_token_surface(results, {"ercsDetected": ["ERC-721"]})
    assert ts.erc721 is True
    assert "_safeMint" in ts.callbackTriggers
    assert "safeTransferFrom" in ts.callbackTriggers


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


# ── 3.4 unsafe casting tests ───────────────────────────────────────────────


def test_unsafe_cast_pattern():
    assert UNSAFE_CAST_PATTERN.search("uint128(amount)")
    assert UNSAFE_CAST_PATTERN.search("uint96(value)")
    assert UNSAFE_CAST_PATTERN.search("int128(delta)")
    assert not UNSAFE_CAST_PATTERN.search("uint256(amount)")  # no narrowing


def test_safe_cast_pattern():
    assert SAFE_CAST_PATTERN.search("SafeCast.toUint128(amount)")
    assert SAFE_CAST_PATTERN.search("toUint128(x)")
    assert not SAFE_CAST_PATTERN.search("uint128(amount)")


def test_scan_file_unsafe_cast(tmp_path):
    sol = tmp_path / "Pool.sol"
    sol.write_text(
        """
pragma solidity ^0.8.0;
contract Pool {
    function pack(uint256 amount) internal pure returns (uint128) {
        return uint128(amount);
    }
}
"""
    )
    result = _scan_file(sol, "Pool.sol")
    assert "uint128" in result.unsafe_casts
    assert result.has_safe_cast is False


def test_scan_file_safe_cast_used(tmp_path):
    sol = tmp_path / "Pool.sol"
    sol.write_text(
        """
pragma solidity ^0.8.0;
import {SafeCast} from "@openzeppelin/contracts/utils/math/SafeCast.sol";
contract Pool {
    function pack(uint256 amount) internal pure returns (uint128) {
        return SafeCast.toUint128(amount);
    }
}
"""
    )
    result = _scan_file(sol, "Pool.sol")
    assert result.has_safe_cast is True


def test_build_rounding_unsafe_casts():
    results = [
        _FileScanResult(path="Pool.sol", unsafe_casts=["uint128", "uint96"]),
    ]
    rs = _build_rounding_strategy(results)
    assert len(rs.unsafeCasts) == 1
    assert "Pool.sol" in rs.unsafeCasts[0]
    assert "uint128" in rs.unsafeCasts[0]


# ── 3.5 phantom overflow tests ─────────────────────────────────────────────


def test_phantom_overflow_pattern():
    assert PHANTOM_OVERFLOW_PATTERN.search("amount * price / PRECISION")
    assert PHANTOM_OVERFLOW_PATTERN.search("a * b / c")
    assert not PHANTOM_OVERFLOW_PATTERN.search("mulDiv(a, b, c)")


def test_scan_file_phantom_overflow(tmp_path):
    sol = tmp_path / "Math.sol"
    sol.write_text(
        """
pragma solidity ^0.8.0;
contract Math {
    function calc(uint256 a, uint256 b, uint256 c) internal pure returns (uint256) {
        return a * b / c;
    }
}
"""
    )
    result = _scan_file(sol, "Math.sol")
    assert len(result.phantom_overflow_sites) > 0


def test_scan_file_no_phantom_with_muldiv(tmp_path):
    sol = tmp_path / "Math.sol"
    sol.write_text(
        """
pragma solidity ^0.8.0;
import {FullMath} from "./FullMath.sol";
contract Math {
    function calc(uint256 a, uint256 b, uint256 c) internal pure returns (uint256) {
        return FullMath.mulDiv(a, b, c);
    }
}
"""
    )
    result = _scan_file(sol, "Math.sol")
    assert len(result.phantom_overflow_sites) == 0


def test_build_rounding_phantom_overflows():
    results = [
        _FileScanResult(path="Vault.sol", phantom_overflow_sites=["a * b / c"]),
    ]
    rs = _build_rounding_strategy(results)
    assert len(rs.phantomOverflowSites) == 1
    assert "Vault.sol" in rs.phantomOverflowSites[0]


# ── 3.6 division by zero tests ─────────────────────────────────────────────


def test_division_zero_risk_pattern():
    assert DIVISION_ZERO_RISK_PATTERN.search("amount / totalSupply")
    assert DIVISION_ZERO_RISK_PATTERN.search("reward / totalShares")
    assert DIVISION_ZERO_RISK_PATTERN.search("value / totalStaked")
    assert not DIVISION_ZERO_RISK_PATTERN.search("amount / PRECISION")


def test_scan_file_division_zero_risk(tmp_path):
    sol = tmp_path / "Staking.sol"
    sol.write_text(
        """
pragma solidity ^0.8.0;
contract Staking {
    uint256 public totalStaked;
    function rewardPerToken(uint256 reward) external view returns (uint256) {
        return reward / totalStaked;
    }
}
"""
    )
    result = _scan_file(sol, "Staking.sol")
    assert "totalStaked" in result.division_zero_risks


def test_build_rounding_division_zero():
    results = [
        _FileScanResult(path="Staking.sol", division_zero_risks=["totalStaked"]),
    ]
    rs = _build_rounding_strategy(results)
    assert len(rs.divisionZeroRisks) == 1
    assert "totalStaked" in rs.divisionZeroRisks[0]


# ── 4.4 multi-oracle inconsistency tests ───────────────────────────────────


def test_aggregator_decl_pattern():
    assert AGGREGATOR_DECL_PATTERN.search("AggregatorV3Interface public priceFeed;")
    assert AGGREGATOR_DECL_PATTERN.search("AggregatorV2V3Interface internal ethFeed;")
    assert not AGGREGATOR_DECL_PATTERN.search("interface ICustomOracle {")


def test_deviation_check_pattern():
    assert DEVIATION_CHECK_PATTERN.search("require(deviation < MAX_DEVIATION);")
    assert DEVIATION_CHECK_PATTERN.search("uint256 priceDiff = priceA - priceB;")
    assert not DEVIATION_CHECK_PATTERN.search("uint256 amount = 100;")


def test_scan_file_multi_oracle_no_deviation(tmp_path):
    sol = tmp_path / "OracleRouter.sol"
    sol.write_text(
        """
pragma solidity ^0.8.0;
import {AggregatorV3Interface} from "@chainlink/contracts/src/v0.8/interfaces/AggregatorV3Interface.sol";
contract OracleRouter {
    AggregatorV3Interface public ethFeed;
    AggregatorV3Interface public btcFeed;
    function getEthPrice() external view returns (int256) {
        (, int256 price,,,) = ethFeed.latestRoundData();
        return price;
    }
}
"""
    )
    result = _scan_file(sol, "OracleRouter.sol")
    assert result.aggregator_count >= 2
    assert result.has_deviation_check is False


def test_scan_file_multi_oracle_with_deviation(tmp_path):
    sol = tmp_path / "OracleRouter.sol"
    sol.write_text(
        """
pragma solidity ^0.8.0;
import {AggregatorV3Interface} from "@chainlink/contracts/src/v0.8/interfaces/AggregatorV3Interface.sol";
contract OracleRouter {
    AggregatorV3Interface public ethFeed;
    AggregatorV3Interface public fallbackFeed;
    uint256 public constant MAX_DEVIATION = 500;
    function getPrice() external view returns (int256) {
        (, int256 p1,,,) = ethFeed.latestRoundData();
        (, int256 p2,,,) = fallbackFeed.latestRoundData();
        require(uint256(p1 - p2) < MAX_DEVIATION, "deviation too high");
        return p1;
    }
}
"""
    )
    result = _scan_file(sol, "OracleRouter.sol")
    assert result.aggregator_count >= 2
    assert result.has_deviation_check is True


def test_build_oracle_risks_multi_oracle():
    results = [
        _FileScanResult(
            path="OracleRouter.sol",
            aggregator_count=2,
            has_deviation_check=False,
        ),
    ]
    risks = _build_oracle_risks(results)
    assert len(risks.multiOracleNoDeviation) == 1
    assert "OracleRouter.sol" in risks.multiOracleNoDeviation[0]


# ── 4.5 oracle decimal mismatch tests ──────────────────────────────────────


def test_latest_round_data_pattern():
    assert LATEST_ROUND_DATA_PATTERN.search("ethFeed.latestRoundData();")
    assert not LATEST_ROUND_DATA_PATTERN.search("getFeedData();")


def test_hardcoded_decimal_pattern():
    assert HARDCODED_DECIMAL_PATTERN.search("price * 1e18 / 1e8")
    assert HARDCODED_DECIMAL_PATTERN.search("answer * 10 ** 18")
    assert not HARDCODED_DECIMAL_PATTERN.search("price * decimals")


def test_decimals_call_pattern():
    assert DECIMALS_CALL_PATTERN.search("feed.decimals()")
    assert not DECIMALS_CALL_PATTERN.search("uint8 decimals = 18;")


def test_scan_file_decimal_mismatch(tmp_path):
    sol = tmp_path / "PriceConsumer.sol"
    sol.write_text(
        """
pragma solidity ^0.8.0;
import {AggregatorV3Interface} from "@chainlink/contracts/src/v0.8/interfaces/AggregatorV3Interface.sol";
contract PriceConsumer {
    AggregatorV3Interface public feed;
    function getPrice() external view returns (uint256) {
        (, int256 answer,,,) = feed.latestRoundData();
        return uint256(answer) * 1e18 / 1e8;
    }
}
"""
    )
    result = _scan_file(sol, "PriceConsumer.sol")
    assert result.oracle_decimal_mismatch is True


def test_scan_file_no_decimal_mismatch_with_decimals_call(tmp_path):
    sol = tmp_path / "PriceConsumer.sol"
    sol.write_text(
        """
pragma solidity ^0.8.0;
import {AggregatorV3Interface} from "@chainlink/contracts/src/v0.8/interfaces/AggregatorV3Interface.sol";
contract PriceConsumer {
    AggregatorV3Interface public feed;
    function getPrice() external view returns (uint256) {
        uint8 d = feed.decimals();
        (, int256 answer,,,) = feed.latestRoundData();
        return uint256(answer) * 10 ** (18 - d);
    }
}
"""
    )
    result = _scan_file(sol, "PriceConsumer.sol")
    assert result.oracle_decimal_mismatch is False


def test_scan_file_oracle_checks_bound_to_renamed_destructure(tmp_path):
    # #948: staleness/zero-price checks bound to the actual destructured tuple
    # (renamed vars) must be recognized — not require literal updatedAt/answer.
    sol = tmp_path / "Feed.sol"
    sol.write_text(
        """
pragma solidity ^0.8.0;
contract Feed {
    AggregatorV3Interface public feed;
    function price() external view returns (uint256) {
        (, int256 assetPrice, , uint256 lastUpdate, ) = feed.latestRoundData();
        require(assetPrice > 0, "bad price");
        require(block.timestamp - lastUpdate < 3600, "stale");
        return uint256(assetPrice);
    }
}
"""
    )
    result = _scan_file(sol, "Feed.sol")
    assert result.has_oracle_staleness_check is True
    assert result.has_oracle_zero_price_check is True


def test_scan_file_oracle_missing_checks_still_flagged(tmp_path):
    # #948: a genuinely unguarded feed (renamed vars, no comparisons) is still
    # missing its checks — presence of the vars alone must not satisfy them.
    sol = tmp_path / "Feed.sol"
    sol.write_text(
        """
pragma solidity ^0.8.0;
contract Feed {
    AggregatorV3Interface public feed;
    function price() external view returns (uint256) {
        (, int256 assetPrice, , uint256 lastUpdate, ) = feed.latestRoundData();
        return uint256(assetPrice);
    }
}
"""
    )
    result = _scan_file(sol, "Feed.sol")
    assert result.has_oracle_staleness_check is False
    assert result.has_oracle_zero_price_check is False


def test_build_oracle_risks_decimal_mismatch():
    results = [
        _FileScanResult(path="PriceConsumer.sol", oracle_decimal_mismatch=True),
    ]
    risks = _build_oracle_risks(results)
    assert len(risks.decimalMismatches) == 1
    assert "PriceConsumer.sol" in risks.decimalMismatches[0]


# ── 4.6 TWAP manipulation tests ────────────────────────────────────────────


def test_twap_call_pattern():
    assert TWAP_CALL_PATTERN.search("pool.observe(secondsAgos)")
    assert TWAP_CALL_PATTERN.search("oracle.consult(token, 600)")
    assert not TWAP_CALL_PATTERN.search("observer.start()")


def test_twap_short_window_pattern():
    m = TWAP_SHORT_WINDOW_PATTERN.search("pool.observe(600)")
    assert m is not None
    assert int(m.group(2)) == 600


def test_scan_file_twap_short_window(tmp_path):
    sol = tmp_path / "TWAPOracle.sol"
    sol.write_text(
        """
pragma solidity ^0.8.0;
contract TWAPOracle {
    function getPrice(address pool) external view returns (uint256) {
        uint32[] memory secondsAgos = new uint32[](2);
        secondsAgos[0] = 600;
        secondsAgos[1] = 0;
        (int56[] memory ticks,) = IUniswapV3Pool(pool).observe(600);
        return uint256(int256(ticks[1] - ticks[0]));
    }
}
"""
    )
    result = _scan_file(sol, "TWAPOracle.sol")
    assert len(result.twap_short_windows) > 0
    assert "600s" in result.twap_short_windows[0]


def test_scan_file_twap_safe_window(tmp_path):
    sol = tmp_path / "TWAPOracle.sol"
    sol.write_text(
        """
pragma solidity ^0.8.0;
contract TWAPOracle {
    function getPrice(address pool) external view returns (uint256) {
        (int56[] memory ticks,) = IUniswapV3Pool(pool).observe(1800);
        return uint256(int256(ticks[1] - ticks[0]));
    }
}
"""
    )
    result = _scan_file(sol, "TWAPOracle.sol")
    assert len(result.twap_short_windows) == 0


def test_build_oracle_risks_twap():
    results = [
        _FileScanResult(path="TWAPOracle.sol", twap_short_windows=["observe(600s)"]),
    ]
    risks = _build_oracle_risks(results)
    assert len(risks.twapShortWindows) == 1
    assert "TWAPOracle.sol" in risks.twapShortWindows[0]


# ── 4.7 round completeness tests ───────────────────────────────────────────


def test_answered_in_round_check_pattern():
    assert ANSWERED_IN_ROUND_CHECK_PATTERN.search("require(answeredInRound >= roundId);")
    assert ANSWERED_IN_ROUND_CHECK_PATTERN.search("if (roundId <= answeredInRound)")
    assert not ANSWERED_IN_ROUND_CHECK_PATTERN.search("answeredInRound = 0;")


def test_scan_file_round_completeness_gap(tmp_path):
    sol = tmp_path / "PriceFeed.sol"
    sol.write_text(
        """
pragma solidity ^0.8.0;
import {AggregatorV3Interface} from "@chainlink/contracts/src/v0.8/interfaces/AggregatorV3Interface.sol";
contract PriceFeed {
    AggregatorV3Interface public feed;
    function getPrice() external view returns (int256) {
        (, int256 price,, uint256 updatedAt,) = feed.latestRoundData();
        require(updatedAt > 0, "stale");
        return price;
    }
}
"""
    )
    result = _scan_file(sol, "PriceFeed.sol")
    assert result.has_latest_round_data is True
    assert result.has_round_completeness_check is False


def test_scan_file_round_completeness_present(tmp_path):
    sol = tmp_path / "PriceFeed.sol"
    sol.write_text(
        """
pragma solidity ^0.8.0;
import {AggregatorV3Interface} from "@chainlink/contracts/src/v0.8/interfaces/AggregatorV3Interface.sol";
contract PriceFeed {
    AggregatorV3Interface public feed;
    function getPrice() external view returns (int256) {
        (uint80 roundId, int256 price,, uint256 updatedAt, uint80 answeredInRound) = feed.latestRoundData();
        require(answeredInRound >= roundId, "stale round");
        require(updatedAt > 0, "stale");
        return price;
    }
}
"""
    )
    result = _scan_file(sol, "PriceFeed.sol")
    assert result.has_latest_round_data is True
    assert result.has_round_completeness_check is True


def test_build_oracle_risks_round_completeness():
    results = [
        _FileScanResult(
            path="PriceFeed.sol",
            has_latest_round_data=True,
            has_round_completeness_check=False,
        ),
    ]
    risks = _build_oracle_risks(results)
    assert len(risks.roundCompletenessGaps) == 1
    assert "PriceFeed.sol" in risks.roundCompletenessGaps[0]


# ── 5.4 useless deadline tests ─────────────────────────────────────────────


def test_useless_deadline_pattern_block_timestamp():
    assert USELESS_DEADLINE_PATTERN.search("deadline: block.timestamp")
    assert USELESS_DEADLINE_PATTERN.search("deadline = block.timestamp;")


def test_useless_deadline_pattern_type_max():
    assert USELESS_DEADLINE_PATTERN.search("deadline = type(uint256).max;")


def test_useless_deadline_pattern_no_match():
    assert not USELESS_DEADLINE_PATTERN.search("deadline = block.timestamp + 3600;")


def test_scan_file_useless_deadline(tmp_path):
    sol = tmp_path / "Router.sol"
    sol.write_text(
        """
pragma solidity ^0.8.0;
contract Router {
    function doSwap(uint256 amount) external {
        ISwapRouter.ExactInputSingleParams memory params = ISwapRouter.ExactInputSingleParams({
            tokenIn: token0,
            tokenOut: token1,
            amountIn: amount,
            amountOutMinimum: 0,
            deadline: block.timestamp
        });
        router.exactInputSingle(params);
    }
}
"""
    )
    result = _scan_file(sol, "Router.sol")
    assert len(result.useless_deadlines) > 0


def test_scan_file_useless_deadline_type_max(tmp_path):
    sol = tmp_path / "Router.sol"
    sol.write_text(
        """
pragma solidity ^0.8.0;
contract Router {
    function doSwap(uint256 amount) external {
        uint256 deadline = type(uint256).max;
        router.swap(amount, 0, deadline);
    }
}
"""
    )
    result = _scan_file(sol, "Router.sol")
    assert len(result.useless_deadlines) > 0


def test_scan_file_proper_deadline(tmp_path):
    sol = tmp_path / "Router.sol"
    sol.write_text(
        """
pragma solidity ^0.8.0;
contract Router {
    function doSwap(uint256 amount, uint256 deadline) external {
        require(deadline >= block.timestamp + 300, "expired");
        router.swap(amount, 0, deadline);
    }
}
"""
    )
    result = _scan_file(sol, "Router.sol")
    assert len(result.useless_deadlines) == 0


def test_useless_deadline_valid_expiry_not_flagged():
    # #949: `require(deadline >= block.timestamp)` is valid expiry enforcement,
    # not a useless deadline — the old `deadline.*block.timestamp` arm flagged it.
    assert not USELESS_DEADLINE_PATTERN.search(
        "require(deadline >= block.timestamp)")
    assert not USELESS_DEADLINE_PATTERN.search(
        'require(deadline >= block.timestamp, "expired")')


def test_scan_file_valid_expiry_deadline_not_flagged(tmp_path):
    # #949: valid expiry enforcement (no arithmetic slack) must not be flagged.
    sol = tmp_path / "Router.sol"
    sol.write_text(
        """
pragma solidity ^0.8.0;
contract Router {
    function doSwap(uint256 amount, uint256 deadline) external {
        require(deadline >= block.timestamp, "expired");
        router.swap(amount, 0, deadline);
    }
}
"""
    )
    result = _scan_file(sol, "Router.sol")
    assert len(result.useless_deadlines) == 0


def test_scan_file_oz_ecdsa_recover_not_flagged_high(tmp_path):
    # #905: OZ ECDSA.recover enforces the s-range/v malleability guard
    # internally — it is the recommended-safe API and must be recorded as info,
    # not as a high malleability risk (only raw ecrecover is high).
    sol = tmp_path / "Verifier.sol"
    sol.write_text(
        """
pragma solidity ^0.8.0;
import "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
contract Verifier {
    function check(bytes32 h, bytes memory sig) external pure returns (address) {
        return ECDSA.recover(h, sig);
    }
}
"""
    )
    result = _scan_file(sol, "Verifier.sol")
    high = [e for e in result.signature_entries
            if e.category == "ecrecover" and e.risk == "high"]
    assert not high
    lib = [e for e in result.signature_entries if e.category == "ecdsa-library"]
    assert lib and lib[0].risk == "info"


def test_scan_file_raw_ecrecover_still_flagged_high(tmp_path):
    # #905: raw builtin ecrecover with no s-value guard is still high.
    sol = tmp_path / "Raw.sol"
    sol.write_text(
        """
pragma solidity ^0.8.0;
contract Raw {
    function check(bytes32 h, uint8 v, bytes32 r, bytes32 s) external pure {
        address signer = ecrecover(h, v, r, s);
    }
}
"""
    )
    result = _scan_file(sol, "Raw.sol")
    high = [e for e in result.signature_entries
            if e.category == "ecrecover" and e.risk == "high"]
    assert high


def test_build_mev_useless_deadlines():
    results = [
        _FileScanResult(
            path="Router.sol",
            useless_deadlines=["deadline: block.timestamp"],
        ),
    ]
    mev = _build_mev_exposure(results)
    assert len(mev.uselessDeadlines) == 1
    assert "Router.sol" in mev.uselessDeadlines[0]


# ── 5.6 block stuffing tests ───────────────────────────────────────────────


def test_block_sensitive_timing_pattern():
    assert BLOCK_SENSITIVE_TIMING_PATTERN.search("uint256 public auctionEnd;")
    assert BLOCK_SENSITIVE_TIMING_PATTERN.search("require(block.number < endBlock);")
    assert BLOCK_SENSITIVE_TIMING_PATTERN.search(
        "require(block.timestamp < auctionDeadline);"
    )


def test_grace_period_pattern():
    assert GRACE_PERIOD_PATTERN.search("uint256 public gracePeriod = 1 hours;")
    assert GRACE_PERIOD_PATTERN.search("GRACE_PERIOD")
    assert GRACE_PERIOD_PATTERN.search("function extendAuction() external {")
    assert not GRACE_PERIOD_PATTERN.search("uint256 public delay;")


def test_scan_file_block_stuffing_risk(tmp_path):
    sol = tmp_path / "Auction.sol"
    sol.write_text(
        """
pragma solidity ^0.8.0;
contract Auction {
    uint256 public auctionEnd;
    function bid() external payable {
        require(block.timestamp < auctionEnd, "ended");
        // accept bid
    }
}
"""
    )
    result = _scan_file(sol, "Auction.sol")
    assert len(result.block_sensitive_timings) > 0
    assert result.has_grace_period is False


def test_scan_file_block_stuffing_with_grace(tmp_path):
    sol = tmp_path / "Auction.sol"
    sol.write_text(
        """
pragma solidity ^0.8.0;
contract Auction {
    uint256 public auctionEnd;
    uint256 public constant GRACE_PERIOD = 15 minutes;
    function bid() external payable {
        require(block.timestamp < auctionEnd, "ended");
        if (block.timestamp > auctionEnd - GRACE_PERIOD) {
            auctionEnd += GRACE_PERIOD;
        }
    }
}
"""
    )
    result = _scan_file(sol, "Auction.sol")
    assert result.has_grace_period is True


def test_build_mev_block_stuffing():
    results = [
        _FileScanResult(
            path="Auction.sol",
            block_sensitive_timings=["auctionEnd"],
            has_grace_period=False,
        ),
    ]
    mev = _build_mev_exposure(results)
    assert len(mev.blockStuffingRisks) == 1
    assert "Auction.sol" in mev.blockStuffingRisks[0]


def test_build_mev_block_stuffing_with_grace():
    results = [
        _FileScanResult(
            path="Auction.sol",
            block_sensitive_timings=["auctionEnd"],
            has_grace_period=True,
        ),
    ]
    mev = _build_mev_exposure(results)
    assert len(mev.blockStuffingRisks) == 0


# ── 6.7 pausable token tests ───────────────────────────────────────────────


def test_pausable_token_pattern():
    assert PAUSABLE_TOKEN_PATTERN.search("modifier whenNotPaused() {")
    assert PAUSABLE_TOKEN_PATTERN.search("require(!paused(), 'paused');")
    assert not PAUSABLE_TOKEN_PATTERN.search("function deposit() external {")


def test_scan_file_pausable_token_risk(tmp_path):
    sol = tmp_path / "Vault.sol"
    sol.write_text(
        """
pragma solidity ^0.8.0;
import {Pausable} from "@openzeppelin/contracts/security/Pausable.sol";
contract Vault is Pausable {
    function withdraw(uint256 amount) external whenNotPaused {
        IERC20(token).safeTransfer(msg.sender, amount);
    }
}
"""
    )
    result = _scan_file(sol, "Vault.sol")
    assert result.pausable_token is True
    assert result.has_transfer_try_catch is False


def test_scan_file_pausable_with_try_catch(tmp_path):
    sol = tmp_path / "Vault.sol"
    sol.write_text(
        """
pragma solidity ^0.8.0;
import {Pausable} from "@openzeppelin/contracts/security/Pausable.sol";
contract Vault is Pausable {
    function withdraw(uint256 amount) external {
        try IERC20(token).transfer(msg.sender, amount) {
        } catch {
            pendingWithdrawals[msg.sender] += amount;
        }
    }
}
"""
    )
    result = _scan_file(sol, "Vault.sol")
    assert result.pausable_token is True
    assert result.has_transfer_try_catch is True


def test_build_token_surface_pausable():
    results = [
        _FileScanResult(
            path="Vault.sol",
            pausable_token=True,
            token_transfers=["safeTransfer"],
            has_transfer_try_catch=False,
        ),
    ]
    ts = _build_token_surface(results, {})
    assert len(ts.pausableRisks) == 1
    assert "Vault.sol" in ts.pausableRisks[0]


# ── 6.8 blocklist token tests ──────────────────────────────────────────────


def test_blocklist_pattern():
    assert BLOCKLIST_PATTERN.search("mapping(address => bool) public isBlacklisted;")
    assert BLOCKLIST_PATTERN.search("require(!blocklist[sender]);")
    assert not BLOCKLIST_PATTERN.search("function transfer() external {")


def test_scan_file_blocklist_token(tmp_path):
    sol = tmp_path / "Pool.sol"
    sol.write_text(
        """
pragma solidity ^0.8.0;
contract Pool {
    mapping(address => bool) public isBlacklisted;
    function deposit(uint256 amount) external {
        require(!isBlacklisted[msg.sender], "blocked");
        IERC20(token).transferFrom(msg.sender, address(this), amount);
    }
}
"""
    )
    result = _scan_file(sol, "Pool.sol")
    assert result.blocklist_token is True


def test_build_token_surface_blocklist():
    results = [
        _FileScanResult(
            path="Pool.sol",
            blocklist_token=True,
            token_transfers=["transferFrom"],
        ),
    ]
    ts = _build_token_surface(results, {})
    assert len(ts.blocklistRisks) == 1
    assert "Pool.sol" in ts.blocklistRisks[0]


# ── 6.9 upgradeable token tests ────────────────────────────────────────────


def test_upgradeable_token_pattern():
    assert UPGRADEABLE_TOKEN_PATTERN.search("UUPSUpgradeable")
    assert UPGRADEABLE_TOKEN_PATTERN.search("TransparentUpgradeableProxy")
    assert not UPGRADEABLE_TOKEN_PATTERN.search("constructor() {")


def test_scan_file_upgradeable_token_immutable(tmp_path):
    sol = tmp_path / "Vault.sol"
    sol.write_text(
        """
pragma solidity ^0.8.0;
import {UUPSUpgradeable} from "@openzeppelin/contracts-upgradeable/proxy/utils/UUPSUpgradeable.sol";
contract Vault {
    address public immutable token;
    constructor(address _token) { token = _token; }
    function deposit(uint256 amount) external {
        IERC20(token).transferFrom(msg.sender, address(this), amount);
    }
}
"""
    )
    result = _scan_file(sol, "Vault.sol")
    assert result.upgradeable_token_refs is True
    assert result.immutable_token_addr is True


def test_build_token_surface_upgradeable():
    results = [
        _FileScanResult(
            path="Vault.sol",
            upgradeable_token_refs=True,
            immutable_token_addr=True,
            token_transfers=["transferFrom"],
        ),
    ]
    ts = _build_token_surface(results, {})
    assert len(ts.upgradeableTokenRisks) == 1
    assert "immutable" in ts.upgradeableTokenRisks[0]


# ── 6.10 multi-entry-point token tests ─────────────────────────────────────


def test_scan_file_multi_entry_point(tmp_path):
    sol = tmp_path / "Pool.sol"
    sol.write_text(
        """
pragma solidity ^0.8.0;
contract Pool {
    address public legacyToken;
    function deposit(uint256 amount) external {
        IERC20(legacyToken).transferFrom(msg.sender, address(this), amount);
    }
}
"""
    )
    result = _scan_file(sol, "Pool.sol")
    assert result.multi_entry_point_risk is True


def test_build_token_surface_multi_entry():
    results = [
        _FileScanResult(
            path="Pool.sol",
            multi_entry_point_risk=True,
            token_transfers=["transferFrom"],
        ),
    ]
    ts = _build_token_surface(results, {})
    assert len(ts.multiEntryPointRisks) == 1
    assert "Pool.sol" in ts.multiEntryPointRisks[0]


# ── 6.11 flash-mintable token tests ────────────────────────────────────────


def test_flash_mint_pattern():
    assert FLASH_MINT_PATTERN.search("contract Token is ERC3156FlashLender {")
    assert FLASH_MINT_PATTERN.search("function flashMint(uint256 amount) external {")
    assert not FLASH_MINT_PATTERN.search("function flashLoan() external {")


def test_total_supply_invariant_pattern():
    assert TOTAL_SUPPLY_INVARIANT_PATTERN.search("require(totalSupply() <= maxSupply);")
    assert TOTAL_SUPPLY_INVARIANT_PATTERN.search("assert(totalSupply() > 0);")
    assert not TOTAL_SUPPLY_INVARIANT_PATTERN.search("uint256 supply = totalSupply();")


def test_scan_file_flash_mint_with_invariant(tmp_path):
    sol = tmp_path / "Token.sol"
    sol.write_text(
        """
pragma solidity ^0.8.0;
import {ERC3156FlashLender} from "./ERC3156.sol";
contract Token is ERC3156FlashLender {
    function mint(address to, uint256 amount) external {
        _mint(to, amount);
        require(totalSupply() <= maxSupply, "cap");
    }
}
"""
    )
    result = _scan_file(sol, "Token.sol")
    assert result.flash_mintable is True
    assert result.total_supply_invariant is True


def test_build_token_surface_flash_mint():
    results = [
        _FileScanResult(
            path="Token.sol",
            flash_mintable=True,
            total_supply_invariant=True,
        ),
    ]
    ts = _build_token_surface(results, {})
    assert len(ts.flashMintRisks) == 1
    assert "totalSupply" in ts.flashMintRisks[0]


def test_build_token_surface_flash_mint_no_invariant():
    results = [
        _FileScanResult(
            path="Token.sol",
            flash_mintable=True,
            total_supply_invariant=False,
        ),
    ]
    ts = _build_token_surface(results, {})
    assert len(ts.flashMintRisks) == 1
    assert "flash-mintable" in ts.flashMintRisks[0]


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


# ── F1: Return Value Assumption Tests ──────────────────────────────────────


class TestScanReturnValueAssumptions:
    """Direct tests for _scan_return_value_assumptions()."""

    def test_discarded_transfer_return(self):
        """ERC-20 transfer() with no return check → discarded, high risk."""
        src = """
pragma solidity ^0.8.0;
contract Vault {
    function withdraw(uint256 amount) external {
        token.transfer(msg.sender, amount);
    }
}
"""
        results = _scan_return_value_assumptions(src, "src/Vault.sol")
        assert len(results) >= 1
        hit = next(r for r in results if r.returnHandling == "discarded")
        assert hit.risk == "high"
        assert "transfer" in hit.note
        assert hit.file == "src/Vault.sol"
        assert hit.line > 0

    def test_discarded_transferFrom_return(self):
        """transferFrom with no check → discarded."""
        src = """
contract Vault {
    function deposit(uint256 amount) external {
        token.transferFrom(msg.sender, address(this), amount);
    }
}
"""
        results = _scan_return_value_assumptions(src, "src/Vault.sol")
        discarded = [r for r in results if r.returnHandling == "discarded"]
        assert len(discarded) >= 1
        assert "transferFrom" in discarded[0].note

    def test_discarded_approve_return(self):
        """approve() with no check → discarded."""
        src = """
contract Strategy {
    function setApproval() external {
        token.approve(pool, type(uint256).max);
    }
}
"""
        results = _scan_return_value_assumptions(src, "src/Strategy.sol")
        discarded = [r for r in results if r.returnHandling == "discarded"]
        assert len(discarded) >= 1
        assert "approve" in discarded[0].note

    def test_checked_transfer_with_require(self):
        """require(token.transfer(...)) → safe, no finding."""
        src = """
contract Vault {
    function withdraw(uint256 amount) external {
        require(token.transfer(msg.sender, amount), "failed");
    }
}
"""
        results = _scan_return_value_assumptions(src, "src/Vault.sol")
        discarded = [r for r in results if r.returnHandling == "discarded"]
        assert len(discarded) == 0

    def test_checked_transfer_with_if(self):
        """if (!token.transfer(...)) revert → safe."""
        src = """
contract Vault {
    function withdraw(uint256 amount) external {
        if (!token.transfer(msg.sender, amount)) revert TransferFailed();
    }
}
"""
        results = _scan_return_value_assumptions(src, "src/Vault.sol")
        discarded = [r for r in results if r.returnHandling == "discarded"]
        assert len(discarded) == 0

    def test_safe_erc20_wrapper_skipped(self):
        """safeTransfer/safeTransferFrom → safe wrapper, skipped."""
        src = """
contract Vault {
    using SafeERC20 for IERC20;
    function withdraw(uint256 amount) external {
        token.safeTransfer(msg.sender, amount);
    }
}
"""
        results = _scan_return_value_assumptions(src, "src/Vault.sol")
        # Safe wrappers should not be flagged
        assert all(r.returnHandling != "discarded" for r in results)

    def test_raw_transfer_flagged_despite_file_safe_erc20(self):
        # #902: a raw token.transfer() that BYPASSES the SafeERC20 wrapper is the
        # actual bug — importing/using SafeERC20 elsewhere in the file must not
        # suppress it (the old file-wide has_safe_erc20 gate did).
        src = """
import {SafeERC20} from "openzeppelin/token/ERC20/utils/SafeERC20.sol";
contract Vault {
    using SafeERC20 for IERC20;
    function safeWithdraw(uint256 a) external { token.safeTransfer(msg.sender, a); }
    function rawWithdraw(uint256 amount) external {
        token.transfer(msg.sender, amount);
    }
}
"""
        results = _scan_return_value_assumptions(src, "src/Vault.sol")
        discarded = [r for r in results if r.returnHandling == "discarded"]
        assert len(discarded) == 1
        assert discarded[0].line == 7  # the raw transfer, not the safeTransfer

    def test_return_check_bound_to_call_not_nearby_require(self):
        # #903: a genuinely-unchecked transfer followed by an *unrelated* require
        # must still be flagged (proximity ≠ binding).
        src = """
contract Vault {
    function withdraw(uint256 amount) external {
        token.transfer(msg.sender, amount);
        require(amount > 0, "zero");
    }
}
"""
        results = _scan_return_value_assumptions(src, "src/Vault.sol")
        discarded = [r for r in results if r.returnHandling == "discarded"]
        assert len(discarded) == 1

    def test_return_check_inline_and_captured_not_flagged(self):
        # #903: legitimately-bound checks (inline wrap, captured-then-asserted)
        # must NOT be flagged.
        src = """
contract Vault {
    function a(uint256 x) external { require(token.transfer(msg.sender, x)); }
    function b(uint256 x) external {
        bool ok = token.transfer(msg.sender, x);
        require(ok, "transfer failed");
    }
}
"""
        results = _scan_return_value_assumptions(src, "src/Vault.sol")
        discarded = [r for r in results if r.returnHandling == "discarded"]
        assert len(discarded) == 0

    def test_arithmetic_use_convertToAssets(self):
        """vault.convertToAssets() stored in variable → arithmetic, medium."""
        src = """
contract Router {
    function check(uint256 shares) external view returns (uint256) {
        uint256 assets = vault.convertToAssets(shares);
        return assets / totalShares;
    }
}
"""
        results = _scan_return_value_assumptions(src, "src/Router.sol")
        arith = [r for r in results if r.returnHandling == "arithmetic"]
        assert len(arith) >= 1
        assert arith[0].risk == "medium"
        assert "convertToAssets" in arith[0].note

    def test_arithmetic_use_latestAnswer_high_risk(self):
        """oracle.latestAnswer() in arithmetic → high risk."""
        src = """
contract Liquidator {
    function getPrice() external view returns (uint256) {
        uint256 price = oracle.latestAnswer();
        return price * amount / 1e8;
    }
}
"""
        results = _scan_return_value_assumptions(src, "src/Liquidator.sol")
        arith = [r for r in results if r.returnHandling == "arithmetic"]
        assert len(arith) >= 1
        assert arith[0].risk == "high"

    def test_arithmetic_use_getReserves_high_risk(self):
        """pool.getReserves() in arithmetic → high risk."""
        src = """
contract PriceOracle {
    function getPrice() external view returns (uint256) {
        uint256 reserves = pool.getReserves();
        return reserves * 1e18 / totalSupply;
    }
}
"""
        results = _scan_return_value_assumptions(src, "src/PriceOracle.sol")
        arith = [r for r in results if r.returnHandling == "arithmetic"]
        assert len(arith) >= 1
        assert arith[0].risk == "high"

    def test_arithmetic_use_slot0_high_risk(self):
        """pool.slot0() in arithmetic → high risk (manipulable)."""
        src = """
contract Adapter {
    function getSpot() external view returns (uint256) {
        uint256 sqrtPriceX96 = pool.slot0();
        return sqrtPriceX96 * sqrtPriceX96;
    }
}
"""
        results = _scan_return_value_assumptions(src, "src/Adapter.sol")
        arith = [r for r in results if r.returnHandling == "arithmetic"]
        assert len(arith) >= 1
        assert arith[0].risk == "high"

    def test_control_flow_use(self):
        """oracle.latestAnswer() in if-condition → control-flow."""
        src = """
contract Liquidator {
    function canLiquidate(address user) external view returns (bool) {
        if (oracle.latestAnswer() > threshold) return true;
        return false;
    }
}
"""
        results = _scan_return_value_assumptions(src, "src/Liquidator.sol")
        cf = [r for r in results if r.returnHandling == "control-flow"]
        assert len(cf) >= 1
        assert cf[0].risk == "medium"

    def test_self_calls_skipped(self):
        """this.foo() and abi.encode() not flagged."""
        src = """
contract Foo {
    function bar() external {
        this.doSomething();
        abi.encode(1, 2);
        address(token).call(data);
    }
}
"""
        results = _scan_return_value_assumptions(src, "src/Foo.sol")
        # None of this/abi/address should generate findings
        assert all("this" not in r.externalCall and "abi" not in r.externalCall
                    for r in results)

    def test_comment_lines_skipped(self):
        """Lines starting with // or * should not generate findings."""
        src = """
contract Foo {
    // token.transfer(msg.sender, amount);
    * token.transfer(msg.sender, amount);
    /* token.transfer(msg.sender, amount); */
}
"""
        results = _scan_return_value_assumptions(src, "src/Foo.sol")
        discarded = [r for r in results if r.returnHandling == "discarded"]
        assert len(discarded) == 0

    def test_import_pragma_skipped(self):
        """Import and pragma lines should not generate findings."""
        src = """
pragma solidity ^0.8.0;
import {IERC20} from "openzeppelin/token/ERC20/IERC20.sol";
contract Foo {}
"""
        results = _scan_return_value_assumptions(src, "src/Foo.sol")
        assert len(results) == 0

    def test_empty_source(self):
        """Empty source produces no findings."""
        results = _scan_return_value_assumptions("", "src/Empty.sol")
        assert results == []

    def test_multiple_findings_same_file(self):
        """Multiple external calls in same file → multiple findings."""
        src = """
contract MultiCall {
    function bad() external {
        tokenA.transfer(msg.sender, 100);
        tokenB.approve(spender, type(uint256).max);
        uint256 price = oracle.latestAnswer();
    }
}
"""
        results = _scan_return_value_assumptions(src, "src/MultiCall.sol")
        assert len(results) >= 2  # at least transfer + approve discarded


class TestBuildReturnValueAssumptions:
    """Tests for the _build_return_value_assumptions aggregator."""

    def test_aggregates_across_files(self):
        a1 = ReturnValueAssumption(
            file="src/A.sol", line=10, externalCall="token.transfer(to, amt)",
            returnHandling="discarded", risk="high", note="unchecked",
        )
        a2 = ReturnValueAssumption(
            file="src/B.sol", line=20, externalCall="oracle.latestAnswer()",
            returnHandling="arithmetic", risk="high", note="manipulable",
        )
        r1 = _FileScanResult(path="src/A.sol", return_value_assumptions=[a1])
        r2 = _FileScanResult(path="src/B.sol", return_value_assumptions=[a2])
        result = _build_return_value_assumptions([r1, r2])
        assert len(result) == 2
        files = {r.file for r in result}
        assert files == {"src/A.sol", "src/B.sol"}

    def test_deduplicates_by_file_line(self):
        a1 = ReturnValueAssumption(
            file="src/A.sol", line=10, externalCall="token.transfer(to, amt)",
            returnHandling="discarded", risk="high", note="unchecked",
        )
        # Same file+line but different note — should be deduplicated
        a2 = ReturnValueAssumption(
            file="src/A.sol", line=10, externalCall="token.transfer(to, amt)",
            returnHandling="discarded", risk="high", note="different note",
        )
        r1 = _FileScanResult(path="src/A.sol", return_value_assumptions=[a1, a2])
        result = _build_return_value_assumptions([r1])
        assert len(result) == 1

    def test_caps_at_100(self):
        assumptions = [
            ReturnValueAssumption(
                file=f"src/File{i}.sol", line=i,
                externalCall=f"token.transfer(to, {i})",
                returnHandling="discarded", risk="high", note="unchecked",
            )
            for i in range(150)
        ]
        r = _FileScanResult(path="src/Big.sol", return_value_assumptions=assumptions)
        result = _build_return_value_assumptions([r])
        assert len(result) == 100

    def test_empty_input(self):
        result = _build_return_value_assumptions([])
        assert result == []

    def test_no_assumptions(self):
        r = _FileScanResult(path="src/Safe.sol")
        result = _build_return_value_assumptions([r])
        assert result == []


class TestReturnValueIntegration:
    """Integration tests: _scan_file and run_value_flow_scan pick up F1."""

    def test_scan_file_populates_assumptions(self, tmp_path):
        sol = tmp_path / "src" / "Vault.sol"
        sol.parent.mkdir(parents=True)
        sol.write_text("""
pragma solidity ^0.8.0;
contract Vault {
    function withdraw(uint256 amount) external {
        token.transfer(msg.sender, amount);
    }
    function getPrice() external view returns (uint256) {
        uint256 price = oracle.latestAnswer();
        return price;
    }
}
""")
        result = _scan_file(sol, "src/Vault.sol")
        assert len(result.return_value_assumptions) >= 1

    def test_run_value_flow_scan_includes_assumptions(self, tmp_path):
        src = tmp_path / "src"
        src.mkdir()
        (src / "Vault.sol").write_text("""
pragma solidity ^0.8.0;
contract Vault {
    function withdraw(uint256 amount) external {
        token.transfer(msg.sender, amount);
    }
}
""")
        result = run_value_flow_scan(
            tmp_path, scope={}, fingerprint={}, environment={},
            skip_tools=True,
        )
        assert isinstance(result.returnValueAssumptions, list)
        assert len(result.returnValueAssumptions) >= 1
        assert result.returnValueAssumptions[0].returnHandling == "discarded"

    def test_to_dict_includes_assumptions(self, tmp_path):
        src = tmp_path / "src"
        src.mkdir()
        (src / "Vault.sol").write_text("""
pragma solidity ^0.8.0;
contract Vault {
    function bad() external {
        token.approve(router, type(uint256).max);
    }
}
""")
        result = run_value_flow_scan(
            tmp_path, scope={}, fingerprint={}, environment={},
            skip_tools=True,
        )
        d = result.to_dict()
        assert "returnValueAssumptions" in d
        assert isinstance(d["returnValueAssumptions"], list)
        if d["returnValueAssumptions"]:
            entry = d["returnValueAssumptions"][0]
            assert "file" in entry
            assert "line" in entry
            assert "returnHandling" in entry
            assert "risk" in entry

    def test_empty_repo_has_empty_assumptions(self, tmp_path):
        result = run_value_flow_scan(
            tmp_path, scope={}, fingerprint={}, environment={},
            skip_tools=True,
        )
        assert result.returnValueAssumptions == []

    def test_safe_contract_no_assumptions(self, tmp_path):
        """Contract using only safe patterns produces no findings."""
        src = tmp_path / "src"
        src.mkdir()
        (src / "SafeVault.sol").write_text("""
pragma solidity ^0.8.0;
import {SafeERC20} from "openzeppelin/utils/SafeERC20.sol";
contract SafeVault {
    using SafeERC20 for IERC20;
    function withdraw(uint256 amount) external {
        token.safeTransfer(msg.sender, amount);
    }
}
""")
        result = run_value_flow_scan(
            tmp_path, scope={}, fingerprint={}, environment={},
            skip_tools=True,
        )
        discarded = [a for a in result.returnValueAssumptions
                     if a.returnHandling == "discarded"]
        assert len(discarded) == 0


# ── F3: Token Compatibility Matrix tests ────────────────────────────────────


class TestScanTokenCompatibility:
    """Unit tests for _scan_token_compatibility."""

    def test_detects_value_moving_function(self):
        src = """
contract Vault {
    function deposit(uint256 amount) external {
        token.transfer(address(this), amount);
    }
}
"""
        entries = _scan_token_compatibility(src, "src/Vault.sol")
        assert len(entries) == 1
        assert entries[0].function == "deposit"
        assert entries[0].file == "src/Vault.sol"

    def test_fee_on_transfer_safe(self):
        src = """
contract Vault {
    function deposit(uint256 amount) external {
        uint256 balanceBefore = token.balanceOf(address(this));
        token.safeTransferFrom(msg.sender, address(this), amount);
        uint256 balanceAfter = token.balanceOf(address(this));
        uint256 actual = balanceAfter - balanceBefore;
    }
}
"""
        entries = _scan_token_compatibility(src, "src/Vault.sol")
        assert len(entries) == 1
        assert entries[0].feeOnTransfer.safe is True
        assert entries[0].feeOnTransfer.pattern != ""

    def test_fee_on_transfer_unsafe(self):
        src = """
contract Vault {
    function deposit(uint256 amount) external {
        token.transferFrom(msg.sender, address(this), amount);
    }
}
"""
        entries = _scan_token_compatibility(src, "src/Vault.sol")
        assert len(entries) == 1
        assert entries[0].feeOnTransfer.safe is False

    def test_erc777_callback_safe_with_nonreentrant(self):
        src = """
contract Vault {
    function deposit(uint256 amount) external nonReentrant {
        token.transferFrom(msg.sender, address(this), amount);
    }
}
"""
        entries = _scan_token_compatibility(src, "src/Vault.sol")
        assert len(entries) == 1
        assert entries[0].erc777Callback.safe is True
        assert "nonReentrant" in entries[0].erc777Callback.pattern

    def test_erc777_callback_unsafe(self):
        src = """
contract Vault {
    function deposit(uint256 amount) external {
        token.transferFrom(msg.sender, address(this), amount);
    }
}
"""
        entries = _scan_token_compatibility(src, "src/Vault.sol")
        assert len(entries) == 1
        assert entries[0].erc777Callback.safe is False

    def test_no_return_transfer_safe_with_safe_erc20(self):
        src = """
contract Vault {
    function withdraw(uint256 amount) external {
        token.safeTransfer(msg.sender, amount);
    }
}
"""
        entries = _scan_token_compatibility(src, "src/Vault.sol")
        assert len(entries) == 1
        assert entries[0].noReturnTransfer.safe is True
        assert "safeTransfer" in entries[0].noReturnTransfer.pattern

    def test_no_return_transfer_unsafe(self):
        src = """
contract Vault {
    function withdraw(uint256 amount) external {
        token.transfer(msg.sender, amount);
    }
}
"""
        entries = _scan_token_compatibility(src, "src/Vault.sol")
        assert len(entries) == 1
        assert entries[0].noReturnTransfer.safe is False
        assert entries[0].noReturnTransfer.pattern != ""

    def test_zero_decimals_safe_with_decimals_call(self):
        src = """
contract Vault {
    function deposit(uint256 amount) external {
        uint8 decimals = token.decimals();
        uint256 normalized = amount * (10 ** decimals);
    }
}
"""
        entries = _scan_token_compatibility(src, "src/Vault.sol")
        assert len(entries) == 1
        assert entries[0].zeroDecimals.safe is True
        assert ".decimals()" in entries[0].zeroDecimals.pattern

    def test_zero_decimals_unsafe_with_hardcoded(self):
        src = """
contract Vault {
    function deposit(uint256 amount) external {
        uint256 normalized = amount * 1e18;
    }
}
"""
        entries = _scan_token_compatibility(src, "src/Vault.sol")
        assert len(entries) == 1
        assert entries[0].zeroDecimals.safe is False
        assert "hardcoded" in entries[0].zeroDecimals.pattern

    def test_pausable_safe_with_try_catch(self):
        src = """
contract Vault {
    function withdraw(uint256 amount) external {
        try IERC20(token).transfer(msg.sender, amount) {
        } catch {
            revert("transfer failed");
        }
    }
}
"""
        entries = _scan_token_compatibility(src, "src/Vault.sol")
        assert len(entries) == 1
        assert entries[0].pausable.safe is True
        assert entries[0].pausable.pattern == "try-catch"

    def test_pausable_when_not_paused_alone_not_safe(self):
        # #906: the protocol's own whenNotPaused pause is unrelated to surviving
        # a pausable *token's* failed transfer — only try/catch marks it safe.
        src = """
contract Vault {
    function withdraw(uint256 amount) external whenNotPaused {
        token.transfer(msg.sender, amount);
    }
}
"""
        entries = _scan_token_compatibility(src, "src/Vault.sol")
        assert len(entries) == 1
        assert entries[0].pausable.safe is False

    def test_blocklist_safe_with_check(self):
        src = """
contract Vault {
    function withdraw(uint256 amount) external {
        require(!blocklist.isBlocked(msg.sender), "blocked");
        token.transfer(msg.sender, amount);
    }
}
"""
        entries = _scan_token_compatibility(src, "src/Vault.sol")
        assert len(entries) == 1
        assert entries[0].blocklist.safe is True

    def test_ignores_non_value_functions(self):
        src = """
contract Vault {
    function setFee(uint256 newFee) external {
        fee = newFee;
    }
    function owner() external view returns (address) {
        return _owner;
    }
}
"""
        entries = _scan_token_compatibility(src, "src/Vault.sol")
        assert len(entries) == 0

    def test_multiple_functions(self):
        src = """
contract Vault {
    function deposit(uint256 amount) external nonReentrant {
        token.safeTransferFrom(msg.sender, address(this), amount);
    }
    function withdraw(uint256 amount) external nonReentrant {
        token.safeTransfer(msg.sender, amount);
    }
}
"""
        entries = _scan_token_compatibility(src, "src/Vault.sol")
        assert len(entries) == 2
        names = {e.function for e in entries}
        assert names == {"deposit", "withdraw"}

    def test_flash_prefixed_function(self):
        src = """
contract Vault {
    function flashLoan(uint256 amount) external {
        token.transfer(msg.sender, amount);
    }
}
"""
        entries = _scan_token_compatibility(src, "src/Vault.sol")
        assert len(entries) == 1
        assert entries[0].function == "flashLoan"


class TestBuildTokenCompatibilityMatrix:
    """Unit tests for _build_token_compatibility_matrix."""

    def test_aggregates_across_files(self):
        e1 = TokenCompatibilityEntry(function="deposit", file="src/A.sol")
        e2 = TokenCompatibilityEntry(function="withdraw", file="src/B.sol")
        r1 = _FileScanResult(path="src/A.sol", token_compatibility=[e1])
        r2 = _FileScanResult(path="src/B.sol", token_compatibility=[e2])
        result = _build_token_compatibility_matrix([r1, r2])
        assert len(result) == 2
        funcs = {e.function for e in result}
        assert funcs == {"deposit", "withdraw"}

    def test_deduplicates_by_file_function(self):
        e1 = TokenCompatibilityEntry(function="deposit", file="src/A.sol")
        e2 = TokenCompatibilityEntry(function="deposit", file="src/A.sol")
        r1 = _FileScanResult(path="src/A.sol", token_compatibility=[e1, e2])
        result = _build_token_compatibility_matrix([r1])
        assert len(result) == 1

    def test_caps_at_200(self):
        entries = [
            TokenCompatibilityEntry(function=f"func{i}", file=f"src/F{i}.sol")
            for i in range(250)
        ]
        r = _FileScanResult(path="src/Big.sol", token_compatibility=entries)
        result = _build_token_compatibility_matrix([r])
        assert len(result) == 200

    def test_empty_input(self):
        result = _build_token_compatibility_matrix([])
        assert result == []

    def test_no_entries(self):
        r = _FileScanResult(path="src/Safe.sol")
        result = _build_token_compatibility_matrix([r])
        assert result == []


class TestTokenCompatibilityIntegration:
    """Integration tests: _scan_file and run_value_flow_scan pick up F3."""

    def test_scan_file_populates_compatibility(self, tmp_path):
        sol = tmp_path / "src" / "Vault.sol"
        sol.parent.mkdir(parents=True)
        sol.write_text("""
pragma solidity ^0.8.0;
contract Vault {
    function deposit(uint256 amount) external nonReentrant {
        uint256 balanceBefore = token.balanceOf(address(this));
        token.safeTransferFrom(msg.sender, address(this), amount);
        uint256 balanceAfter = token.balanceOf(address(this));
    }
}
""")
        result = _scan_file(sol, "src/Vault.sol")
        assert len(result.token_compatibility) >= 1
        entry = result.token_compatibility[0]
        assert entry.function == "deposit"
        assert entry.feeOnTransfer.safe is True
        assert entry.erc777Callback.safe is True
        assert entry.noReturnTransfer.safe is True

    def test_run_value_flow_scan_includes_matrix(self, tmp_path):
        src = tmp_path / "src"
        src.mkdir()
        (src / "Vault.sol").write_text("""
pragma solidity ^0.8.0;
contract Vault {
    function withdraw(uint256 amount) external {
        token.transfer(msg.sender, amount);
    }
}
""")
        result = run_value_flow_scan(
            tmp_path, scope={}, fingerprint={}, environment={},
            skip_tools=True,
        )
        assert isinstance(result.tokenCompatibilityMatrix, list)
        assert len(result.tokenCompatibilityMatrix) >= 1
        entry = result.tokenCompatibilityMatrix[0]
        assert entry.function == "withdraw"

    def test_to_dict_includes_matrix(self, tmp_path):
        src = tmp_path / "src"
        src.mkdir()
        (src / "Vault.sol").write_text("""
pragma solidity ^0.8.0;
contract Vault {
    function deposit(uint256 amount) external {
        token.transferFrom(msg.sender, address(this), amount);
    }
}
""")
        result = run_value_flow_scan(
            tmp_path, scope={}, fingerprint={}, environment={},
            skip_tools=True,
        )
        d = result.to_dict()
        assert "tokenCompatibilityMatrix" in d
        assert isinstance(d["tokenCompatibilityMatrix"], list)
        if d["tokenCompatibilityMatrix"]:
            entry = d["tokenCompatibilityMatrix"][0]
            assert "function" in entry
            assert "file" in entry
            assert "feeOnTransfer" in entry
            assert "safe" in entry["feeOnTransfer"]

    def test_empty_repo_has_empty_matrix(self, tmp_path):
        result = run_value_flow_scan(
            tmp_path, scope={}, fingerprint={}, environment={},
            skip_tools=True,
        )
        assert result.tokenCompatibilityMatrix == []


# ── F4: Approval Exposure Graph tests ──────────────────────────────────────


class TestScanApprovalExposure:
    """Unit tests for _scan_approval_exposure."""

    def test_detects_basic_approve(self):
        src = """
contract Strategy {
    function initialize() external {
        asset.approve(lendingPool, type(uint256).max);
    }
}
"""
        entries = _scan_approval_exposure(src, "src/Strategy.sol")
        assert len(entries) == 1
        assert entries[0].token == "asset"
        assert entries[0].spender == "lendingPool"
        assert entries[0].amount == "type(uint256).max"

    def test_detects_safe_approve(self):
        src = """
contract Strategy {
    function initialize() external {
        asset.safeApprove(router, type(uint256).max);
    }
}
"""
        entries = _scan_approval_exposure(src, "src/Strategy.sol")
        assert len(entries) == 1
        assert entries[0].token == "asset"
        assert entries[0].spender == "router"

    def test_detects_force_approve(self):
        src = """
contract Strategy {
    function initialize() external {
        asset.forceApprove(router, type(uint256).max);
    }
}
"""
        entries = _scan_approval_exposure(src, "src/Strategy.sol")
        assert len(entries) == 1

    def test_detects_increase_allowance(self):
        src = """
contract Strategy {
    function prepare() external {
        asset.increaseAllowance(spender, amount);
    }
}
"""
        entries = _scan_approval_exposure(src, "src/Strategy.sol")
        assert len(entries) == 1
        assert entries[0].amount == "amount"

    def test_infinite_approval_detected(self):
        src = """
contract Strategy {
    function initialize() external {
        asset.approve(lendingPool, type(uint256).max);
    }
}
"""
        entries = _scan_approval_exposure(src, "src/Strategy.sol")
        assert len(entries) == 1
        assert entries[0].amount == "type(uint256).max"

    def test_bounded_approval(self):
        src = """
contract Strategy {
    function deposit(uint256 amount) external {
        asset.approve(pool, amount);
    }
}
"""
        entries = _scan_approval_exposure(src, "src/Strategy.sol")
        assert len(entries) == 1
        assert entries[0].amount == "amount"
        assert entries[0].risk == "low"

    def test_upgradeable_spender_critical(self):
        # Rewritten for #3207: the spender identifier — not the scanned file's
        # own proxy plumbing — is what makes an approval critical.
        src = """
contract Strategy {
    function initialize() external {
        asset.approve(upgradeableLendingPool, type(uint256).max);
    }
}
"""
        entries = _scan_approval_exposure(src, "src/Strategy.sol")
        assert len(entries) == 1
        assert entries[0].spenderUpgradeable is True
        assert entries[0].risk == "critical"

    def test_revocation_exists(self):
        src = """
contract Strategy {
    function initialize() external {
        asset.approve(pool, type(uint256).max);
    }
    function revoke() external {
        asset.approve(pool, 0);
    }
}
"""
        entries = _scan_approval_exposure(src, "src/Strategy.sol")
        assert len(entries) == 1
        assert entries[0].revocationExists is True
        assert entries[0].risk == "medium"

    def test_no_revocation_high_risk(self):
        src = """
contract Strategy {
    function initialize() external {
        asset.approve(pool, type(uint256).max);
    }
}
"""
        entries = _scan_approval_exposure(src, "src/Strategy.sol")
        assert len(entries) == 1
        assert entries[0].revocationExists is False
        assert entries[0].risk == "high"

    def test_skips_revocation_calls(self):
        src = """
contract Strategy {
    function revoke() external {
        asset.approve(pool, 0);
    }
}
"""
        entries = _scan_approval_exposure(src, "src/Strategy.sol")
        assert len(entries) == 0

    def test_revocation_bound_to_spender_not_proximity(self):
        # #904: an unrelated revocation of a DIFFERENT spender nearby must not
        # mark this infinite approval as revocable (proximity ≠ spender identity).
        src = """
contract Strategy {
    function setup() external {
        assetA.approve(spenderX, type(uint256).max);
        assetB.approve(spenderY, 0);
    }
}
"""
        entries = _scan_approval_exposure(src, "src/Strategy.sol")
        infinite = [e for e in entries if e.spender == "spenderX"]
        assert len(infinite) == 1
        assert infinite[0].revocationExists is False
        assert infinite[0].risk == "high"

    def test_multiple_approvals(self):
        src = """
contract Strategy {
    function initialize() external {
        asset.approve(poolA, type(uint256).max);
        asset.approve(poolB, type(uint256).max);
    }
}
"""
        entries = _scan_approval_exposure(src, "src/Strategy.sol")
        assert len(entries) == 2
        spenders = {e.spender for e in entries}
        assert spenders == {"poolA", "poolB"}

    def test_ignores_comments(self):
        src = """
contract Strategy {
    function initialize() external {
        // asset.approve(pool, type(uint256).max);
        /* asset.approve(pool2, type(uint256).max); */
    }
}
"""
        entries = _scan_approval_exposure(src, "src/Strategy.sol")
        assert len(entries) == 0

    def test_upgradeable_spender_name(self):
        src = """
contract Strategy {
    function initialize() external {
        asset.approve(upgradeableProxy, type(uint256).max);
    }
}
"""
        entries = _scan_approval_exposure(src, "src/Strategy.sol")
        assert len(entries) == 1
        assert entries[0].spenderUpgradeable is True


class TestBuildApprovalExposure:
    """Unit tests for _build_approval_exposure."""

    def test_aggregates_across_files(self):
        e1 = ApprovalExposureEntry(
            file="src/A.sol", line=10, token="asset", spender="pool",
        )
        e2 = ApprovalExposureEntry(
            file="src/B.sol", line=20, token="asset", spender="router",
        )
        r1 = _FileScanResult(path="src/A.sol", approval_exposure=[e1])
        r2 = _FileScanResult(path="src/B.sol", approval_exposure=[e2])
        result = _build_approval_exposure([r1, r2])
        assert len(result) == 2

    def test_deduplicates_by_file_line(self):
        e1 = ApprovalExposureEntry(file="src/A.sol", line=10)
        e2 = ApprovalExposureEntry(file="src/A.sol", line=10)
        r1 = _FileScanResult(path="src/A.sol", approval_exposure=[e1, e2])
        result = _build_approval_exposure([r1])
        assert len(result) == 1

    def test_caps_at_200(self):
        entries = [
            ApprovalExposureEntry(file=f"src/F{i}.sol", line=i)
            for i in range(250)
        ]
        r = _FileScanResult(path="src/Big.sol", approval_exposure=entries)
        result = _build_approval_exposure([r])
        assert len(result) == 200

    def test_empty_input(self):
        assert _build_approval_exposure([]) == []

    def test_no_entries(self):
        r = _FileScanResult(path="src/Safe.sol")
        assert _build_approval_exposure([r]) == []


class TestApprovalExposureIntegration:
    """Integration tests: _scan_file and run_value_flow_scan pick up F4."""

    def test_scan_file_populates_exposure(self, tmp_path):
        sol = tmp_path / "src" / "Strategy.sol"
        sol.parent.mkdir(parents=True)
        sol.write_text("""
pragma solidity ^0.8.0;
contract Strategy {
    function initialize() external {
        asset.approve(lendingPool, type(uint256).max);
    }
}
""")
        result = _scan_file(sol, "src/Strategy.sol")
        assert len(result.approval_exposure) >= 1
        entry = result.approval_exposure[0]
        assert entry.token == "asset"
        assert entry.spender == "lendingPool"

    def test_run_value_flow_scan_includes_exposure(self, tmp_path):
        src = tmp_path / "src"
        src.mkdir()
        (src / "Strategy.sol").write_text("""
pragma solidity ^0.8.0;
contract Strategy {
    function initialize() external {
        asset.approve(pool, type(uint256).max);
    }
}
""")
        result = run_value_flow_scan(
            tmp_path, scope={}, fingerprint={}, environment={},
            skip_tools=True,
        )
        assert isinstance(result.approvalExposure, list)
        assert len(result.approvalExposure) >= 1
        assert result.approvalExposure[0].token == "asset"

    def test_to_dict_includes_exposure(self, tmp_path):
        src = tmp_path / "src"
        src.mkdir()
        (src / "Strategy.sol").write_text("""
pragma solidity ^0.8.0;
contract Strategy {
    function setup() external {
        token.approve(router, type(uint256).max);
    }
}
""")
        result = run_value_flow_scan(
            tmp_path, scope={}, fingerprint={}, environment={},
            skip_tools=True,
        )
        d = result.to_dict()
        assert "approvalExposure" in d
        assert isinstance(d["approvalExposure"], list)
        if d["approvalExposure"]:
            entry = d["approvalExposure"][0]
            assert "file" in entry
            assert "token" in entry
            assert "spender" in entry
            assert "risk" in entry

    def test_empty_repo_has_empty_exposure(self, tmp_path):
        result = run_value_flow_scan(
            tmp_path, scope={}, fingerprint={}, environment={},
            skip_tools=True,
        )
        assert result.approvalExposure == []


# ── #1763 regression tests ─────────────────────────────────────────────────


def _redos_approval_worker(payload: str) -> None:
    """Module-level (picklable) worker: run the approval scan on *payload*."""
    from audit_core.phases.p1_fingerprinting.value_flow_scan import (
        _scan_approval_exposure,
    )
    _scan_approval_exposure(payload, "X.sol")


def test_approval_pattern_no_redos_on_unbalanced_amount():
    # #1763 HIGH: an unbalanced/unclosed approve( amount must not trigger
    # catastrophic-backtracking ReDoS that hangs the whole Phase-1 scan. Run in
    # a child process so a regression fails the assertion instead of hanging the
    # suite; the old `(?:[^()]+|\([^)]*\))+` amount group is exponential here.
    import multiprocessing

    payload = (
        "contract C { function f() external { token.approve(spender, "
        + "a" * 40 + "\n} }"  # NB: no closing ')' for the approve amount
    )
    ctx = multiprocessing.get_context("fork")
    proc = ctx.Process(target=_redos_approval_worker, args=(payload,))
    proc.start()
    proc.join(timeout=10)
    hung = proc.is_alive()
    if hung:
        proc.terminate()
        proc.join()
    assert not hung, "approval-exposure scan hung — catastrophic-backtracking ReDoS"


def test_approval_pattern_still_parses_wellformed_amount():
    # #1763 HIGH: the ReDoS-safe (unrolled) amount subpattern must keep parsing
    # well-formed approvals identically, including nested parens in the amount.
    entries = _scan_approval_exposure(
        "contract C { function f() external {\n"
        "    asset.approve(pool, type(uint256).max);\n"
        "    token.approve(router, computeAmount(x));\n"
        "} }",
        "X.sol",
    )
    by_spender = {e.spender: e for e in entries}
    assert by_spender["pool"].amount == "type(uint256).max"
    # single level of nesting in the amount is still captured intact
    assert by_spender["router"].amount == "computeAmount(x)"


def test_malleability_aggregate_not_flagged_for_oz_ecdsa(tmp_path):
    # #1763 MEDIUM: a contract using only OZ ECDSA.recover (safe API), with the
    # guard tokens out of scope, must NOT get a spurious HIGH malleabilityRisk in
    # the cross-file aggregate — only raw builtin ecrecover does (regression #905).
    sol = tmp_path / "Verifier.sol"
    sol.write_text(
        """
pragma solidity ^0.8.0;
import "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
contract Verifier {
    function check(bytes32 h, bytes memory sig) external pure returns (address) {
        return ECDSA.recover(h, sig);
    }
}
"""
    )
    result = _scan_file(sol, "Verifier.sol")
    assert result.has_ecrecover is True        # broad flag still set
    assert result.has_raw_ecrecover is False   # but no raw builtin ecrecover
    sig = _build_signature_semantics([result])
    assert sig.malleabilityRisks == []


def test_malleability_aggregate_flagged_for_raw_ecrecover(tmp_path):
    # #1763 MEDIUM: raw builtin ecrecover without a malleability guard is still
    # flagged HIGH in the cross-file aggregate.
    sol = tmp_path / "Raw.sol"
    sol.write_text(
        """
pragma solidity ^0.8.0;
contract Raw {
    function check(bytes32 h, uint8 v, bytes32 r, bytes32 s) external pure returns (address) {
        return ecrecover(h, v, r, s);
    }
}
"""
    )
    result = _scan_file(sol, "Raw.sol")
    assert result.has_raw_ecrecover is True
    sig = _build_signature_semantics([result])
    high = [e for e in sig.malleabilityRisks if e.risk == "high"]
    assert high


def test_scan_file_huge_magic_number_no_crash(tmp_path):
    # #1763 MEDIUM: a >= 4300-digit decimal literal must not raise ValueError
    # (int-str conversion limit) and abort the scan.
    sol = tmp_path / "Big.sol"
    sol.write_text(
        "pragma solidity ^0.8.0;\n"
        "contract Big {\n"
        "    uint256 constant HUGE = " + ("9" * 4500) + ";\n"
        "}\n"
    )
    result = _scan_file(sol, "Big.sol")  # must not raise
    assert isinstance(result, _FileScanResult)


def test_scan_file_huge_twap_window_no_crash(tmp_path):
    # #1763 MEDIUM: a huge literal inside observe(...) must not crash int().
    sol = tmp_path / "Twap.sol"
    sol.write_text(
        "pragma solidity ^0.8.0;\n"
        "contract Twap {\n"
        "    function p(address pool) external view {\n"
        "        IUniswapV3Pool(pool).observe(" + ("7" * 4500) + ");\n"
        "    }\n"
        "}\n"
    )
    result = _scan_file(sol, "Twap.sol")  # must not raise
    assert result.twap_short_windows == []  # a huge window is not "short"


def test_strip_rs_test_modules_keeps_trailing_production():
    # #1763 LOW: production code AFTER a #[cfg(test)] module must be retained —
    # the greedy DOTALL strip deleted from the first test module to EOF.
    src = (
        "pub fn deposit() {}\n"
        "#[cfg(test)]\n"
        "mod tests {\n"
        "    fn helper() { let _ = 1; }\n"
        "}\n"
        "pub fn withdraw() {}\n"
    )
    stripped = _strip_rs_test_modules(src)
    assert "deposit" in stripped
    assert "withdraw" in stripped     # trailing production retained
    assert "helper" not in stripped   # test body removed


def test_scan_rs_value_flow_keeps_trailing_production(tmp_path):
    # #1763 LOW: value functions defined after a test module must still be found.
    rs = tmp_path / "lib.rs"
    rs.write_text(
        "pub fn deposit() {}\n"
        "#[cfg(test)]\n"
        "mod tests {\n"
        "    fn t() { let _ = 1; }\n"
        "}\n"
        "pub fn withdraw() {}\n"
    )
    result = _scan_rs_value_flow(rs, "lib.rs")
    assert "deposit" in result.value_functions
    assert "withdraw" in result.value_functions


def test_scan_file_immutable_aggregators_counted(tmp_path):
    # #1763 LOW: `AggregatorV3Interface immutable X` must capture the var name,
    # not the `immutable` keyword — two immutable feeds → aggregator_count >= 2.
    sol = tmp_path / "Oracle.sol"
    sol.write_text(
        """
pragma solidity ^0.8.0;
contract Oracle {
    AggregatorV3Interface public immutable ethFeed;
    AggregatorV3Interface immutable btcFeed;
    function p() external view {
        ethFeed.latestRoundData();
        btcFeed.latestRoundData();
    }
}
"""
    )
    result = _scan_file(sol, "Oracle.sol")
    assert result.aggregator_count >= 2


def test_soroban_panic_value_pattern_matches():
    # #1763 LOW: the trailing \b made this never match; it must now catch
    # panic!/unwrap()/expect( so panic_count is no longer a dead metric.
    assert SOROBAN_PANIC_VALUE_PATTERN.search('panic!("boom")')
    assert SOROBAN_PANIC_VALUE_PATTERN.search("let x = opt.unwrap();")
    assert SOROBAN_PANIC_VALUE_PATTERN.search('let y = res.expect("msg");')


def test_scan_rs_value_flow_counts_panics(tmp_path):
    # #1763 LOW: panic_count must reflect real panic/unwrap/expect usage.
    rs = tmp_path / "lib.rs"
    rs.write_text(
        "pub fn withdraw() {\n"
        "    let a = opt.unwrap();\n"
        '    let b = res.expect("x");\n'
        '    panic!("boom");\n'
        "}\n"
    )
    result = _scan_rs_value_flow(rs, "lib.rs")
    assert result.panic_count >= 3


# ── regression (phase-1 review): the Interface(addr).method() cast idiom ──────

def test_return_value_cast_idiom_transfer_flagged() -> None:
    # IERC20(token).transfer(...) is the dominant token-egress form; the bare-
    # identifier receiver regex missed it entirely.
    src = (
        "contract C {\n"
        "  function f(address t, address to, uint256 a) external {\n"
        "    IERC20(t).transfer(to, a);\n"
        "  }\n"
        "}\n"
    )
    res = _scan_return_value_assumptions(src, "src/C.sol")
    assert any(r.returnHandling == "discarded" and "transfer" in r.note
               for r in res)


def test_return_value_payable_transfer_not_flagged() -> None:
    # payable(x).transfer(amt) is a native-ETH send that reverts on failure —
    # not an ERC-20 bool-return that could be dropped.
    src = (
        "contract C {\n"
        "  function f(address payable to, uint256 a) external {\n"
        "    to.transfer(a);\n"
        "    payable(to).transfer(a);\n"
        "  }\n"
        "}\n"
    )
    res = _scan_return_value_assumptions(src, "src/C.sol")
    assert all("payable" not in r.externalCall or r.returnHandling != "discarded"
               for r in res)


def test_approval_exposure_cast_idiom_infinite_flagged() -> None:
    src = (
        "contract C {\n"
        "  function f(address u, address router) external {\n"
        "    IERC20(u).forceApprove(router, type(uint256).max);\n"
        "  }\n"
        "}\n"
    )
    entries = _scan_approval_exposure(src, "src/C.sol")
    assert len(entries) >= 1


# ── regression (phase-1 review round 3) ─────────────────────────────────────


def test_approval_exposure_cast_spender_infinite_flagged() -> None:
    # `approve(address(router), type(uint256).max)` — the commonest way to grant
    # an unlimited allowance to a contract-typed spender — was parsed as
    # spender="address(router", amount="unknown", risk="low", so the approval
    # lane under-reported the exact drain vector it exists to find. (#2679)
    src = (
        "contract C {\n"
        "  function f(address token, address router) external {\n"
        "    IERC20(token).approve(address(router), type(uint256).max);\n"
        "  }\n"
        "}\n"
    )
    entries = _scan_approval_exposure(src, "src/C.sol")
    assert len(entries) == 1
    assert entries[0].spender == "address(router)"
    assert entries[0].amount == "type(uint256).max"
    assert entries[0].risk == "high"


def test_approval_exposure_cast_spender_revocation_bound() -> None:
    # Revocation identity must still bind when the spender is a cast: an
    # `approve(address(router), 0)` elsewhere makes that spender revocable
    # (risk medium), not the unrelated one. (#2679)
    src = (
        "contract C {\n"
        "  function open(address token, address router) external {\n"
        "    IERC20(token).approve(address(router), type(uint256).max);\n"
        "  }\n"
        "  function shut(address token, address router) external {\n"
        "    IERC20(token).approve(address(router), 0);\n"
        "  }\n"
        "}\n"
    )
    entries = _scan_approval_exposure(src, "src/C.sol")
    assert len(entries) == 1
    assert entries[0].revocationExists is True
    assert entries[0].risk == "medium"


def test_permit_forwarding_router_not_flagged_high() -> None:
    # A zap/router that forwards IERC20Permit(token).permit(...) got two HIGH
    # signature findings ("permit without nonce increment" + "signature use
    # without nonce or replay context"): for EIP-2612 the nonce lives in the
    # token, so the caller can never satisfy a local nonce check. (#2684)
    src = (
        "contract Zap {\n"
        "  function zap(address token, uint256 amount, uint256 deadline,\n"
        "               uint8 v, bytes32 r, bytes32 s) external {\n"
        "    IERC20Permit(token).permit(msg.sender, address(this), amount,\n"
        "                               deadline, v, r, s);\n"
        "    IERC20(token).transferFrom(msg.sender, address(this), amount);\n"
        "  }\n"
        "}\n"
    )
    entries = _scan_signature_semantics(src, "src/Zap.sol")
    assert [e for e in entries if e.category == "permit"]
    assert all(e.risk != "high" for e in entries)
    assert not [e for e in entries if e.category == "replay"]


def test_permit_implementation_without_nonce_still_flagged() -> None:
    # The true positive must survive: a contract that *implements* permit owns
    # the nonce, so a missing nonce increment is still a HIGH replay risk. (#2684)
    src = (
        "contract Token {\n"
        "  function permit(address owner, address spender, uint256 value,\n"
        "                  uint256 deadline, uint8 v, bytes32 r, bytes32 s)\n"
        "      external {\n"
        "    require(deadline >= block.timestamp, \"expired\");\n"
        "  }\n"
        "}\n"
    )
    entries = _scan_signature_semantics(src, "src/Token.sol")
    permits = [e for e in entries if e.category == "permit"]
    assert permits
    assert any(e.risk == "high" and "nonce" in e.note for e in permits)


def test_return_capture_cast_idiom_not_flagged() -> None:
    # `bool ok = IERC20(token).transfer(...); require(ok)` — the dominant
    # spelling — was reported as a discarded return (high) because the capture
    # regex only matched a bare-identifier receiver. (#2921)
    src = (
        "contract T {\n"
        "  function f(address token, address to, uint256 amt) external {\n"
        "    bool ok = IERC20(token).transfer(to, amt);\n"
        "    require(ok, \"transfer failed\");\n"
        "  }\n"
        "}\n"
    )
    results = _scan_return_value_assumptions(src, "src/T.sol")
    assert [r for r in results if r.returnHandling == "discarded"] == []


def test_native_eth_transfer_not_a_discarded_return() -> None:
    # `recipient.transfer(amt)` on an `address payable` returns nothing and
    # reverts on failure, but was reported as "ERC-20 transfer return value not
    # checked" (high); only the payable(...)/address(...) cast spellings were
    # excluded. The 2-arg ERC-20 transfer must still be flagged. (#2924)
    src = (
        "contract P {\n"
        "  function pay(address payable recipient, uint256 amt) external {\n"
        "    recipient.transfer(amt);\n"
        "    msg.sender.transfer(amt);\n"
        "  }\n"
        "  function move(address token, address to, uint256 amt) external {\n"
        "    IERC20(token).transfer(to, amt);\n"
        "  }\n"
        "}\n"
    )
    results = _scan_return_value_assumptions(src, "src/P.sol")
    discarded = [r for r in results if r.returnHandling == "discarded"]
    assert len(discarded) == 1
    assert "IERC20(token).transfer" in discarded[0].externalCall


def test_native_eth_only_contract_not_in_erc20_surface(tmp_path):
    # An ETH-only payout contract (`to.transfer(amt)`) was listed in
    # tokenSurface.erc20s and had its noReturnTransfer compatibility cell marked
    # unsafe with pattern "raw: .transfer(" — a phantom ERC-20 surface. (#2924)
    sol = tmp_path / "Payout.sol"
    sol.write_text(
        """
pragma solidity ^0.8.0;
contract Payout {
    function pay(address payable to, uint256 amt) external {
        to.transfer(amt);
    }
}
"""
    )
    result = _scan_file(sol, "Payout.sol")
    assert result.token_transfers == []
    assert _build_token_surface([result], {}).erc20s == []


def test_erc20_transfer_still_in_token_surface(tmp_path):
    # Counterpart to the arity fix: a real 2-arg ERC-20 transfer must still
    # populate token_transfers / tokenSurface.erc20s. (#2924)
    sol = tmp_path / "Vault.sol"
    sol.write_text(
        """
pragma solidity ^0.8.0;
contract Vault {
    function withdraw(address to, uint256 amt) external {
        token.transfer(to, amt);
    }
}
"""
    )
    result = _scan_file(sol, "Vault.sol")
    assert "transfer" in result.token_transfers
    assert _build_token_surface([result], {}).erc20s == ["Vault.sol"]


_NATSPEC_SRC = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

/**
 * @title Vault
 * @notice holds value
 * @dev more words
 */
contract Vault {
    function f(address t, address s, bytes32 h, uint8 v) external {
        IERC20(t).approve(s, type(uint256).max);
        address signer = ecrecover(h, v, bytes32(0), bytes32(0));
    }
}
"""


def test_approval_line_number_survives_block_comment() -> None:
    # Deleting a /* */ block collapsed its newlines, so every approval finding
    # after a NatSpec header cited a line holding unrelated code (real line 11
    # reported as 7). Every real Solidity file has NatSpec. (#2927)
    entries = _scan_approval_exposure(_NATSPEC_SRC, "src/Vault.sol")
    assert len(entries) == 1
    assert entries[0].line == 11


def test_signature_line_number_survives_block_comment() -> None:
    # Same collapse shifted signatureSemantics line numbers — the ecrecover on
    # real line 12 was reported at line 8. (#2927)
    entries = _scan_signature_semantics(_NATSPEC_SRC, "src/Vault.sol")
    ecrec = [e for e in entries if e.category == "ecrecover"]
    assert len(ecrec) == 1
    assert ecrec[0].line == 12


def test_aggregator_count_ignores_setter_parameter(tmp_path):
    # A single-feed contract with the near-universal admin setter counted its
    # `AggregatorV3Interface newFeed` parameter as a second feed, fabricating
    # oracleRisks.multiOracleNoDeviation = "2 feeds, no deviation check". (#2929)
    sol = tmp_path / "O.sol"
    sol.write_text(
        """
pragma solidity ^0.8.0;
contract O {
    AggregatorV3Interface public priceFeed;
    function setFeed(AggregatorV3Interface newFeed) external onlyOwner {
        priceFeed = newFeed;
    }
}
"""
    )
    result = _scan_file(sol, "O.sol")
    assert result.aggregator_count == 1
    assert _build_oracle_risks([result]).multiOracleNoDeviation == []


def test_collect_source_files_excludes_nested_dependencies(tmp_path):
    # The dep exclusion only checked repo/lib and repo/node_modules, so a
    # monorepo's vendored OpenZeppelin/forge-std was scanned as protocol code and
    # filled the artifact caps with dependency findings. (#2932)
    for rel in (
        "packages/core/src/App.sol",
        "packages/core/node_modules/@openzeppelin/contracts/ERC20.sol",
        "packages/core/lib/forge-std/src/Vm.sol",
    ):
        f = tmp_path / rel
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text("contract X {}")
    rels = {str(f.relative_to(tmp_path)) for f in _collect_source_files(tmp_path)}
    assert rels == {"packages/core/src/App.sol"}


def test_useless_deadline_ignores_event_block_timestamp(tmp_path):
    # The unanchored `, block.timestamp)` arm matched the last argument of *any*
    # call or event, so `emit Deposited(msg.sender, amount, block.timestamp);`
    # became an MEV/timing finding and filled the 20-entry cap. (#2968)
    sol = tmp_path / "E.sol"
    sol.write_text(
        """
pragma solidity ^0.8.0;
contract E {
    function deposit(uint256 amount) external {
        lastSeen[msg.sender] = block.timestamp;
        _record(msg.sender, block.timestamp);
        emit Deposited(msg.sender, amount, block.timestamp);
    }
}
"""
    )
    result = _scan_file(sol, "E.sol")
    assert result.useless_deadlines == []
    assert _build_mev_exposure([result]).uselessDeadlines == []


def test_useless_deadline_swap_call_records_full_fragment(tmp_path):
    # The genuine case must survive, and the recorded evidence must be the whole
    # call fragment — the bare ", block.timestamp)" string gave the reviewer no
    # way to tell a router deadline from an event. (#2968)
    sol = tmp_path / "S.sol"
    sol.write_text(
        """
pragma solidity ^0.8.0;
contract S {
    function go(uint256 amountIn) external {
        router.swapExactTokensForTokens(amountIn, 0, path, msg.sender, block.timestamp);
    }
}
"""
    )
    result = _scan_file(sol, "S.sol")
    assert len(result.useless_deadlines) == 1
    assert result.useless_deadlines[0].startswith("swapExactTokensForTokens(")
    assert "block.timestamp" in result.useless_deadlines[0]


def test_rounding_sites_ignore_import_paths(tmp_path):
    # Every `/` in an import path became a "rounding site"
    # (`openzeppelin/contracts`, `token/ERC20`, …), filling the 20-entry
    # sensitivePaths cap so the real division never reached the artifact. (#2971)
    sol = tmp_path / "R.sol"
    sol.write_text(
        """
pragma solidity ^0.8.0;
import "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import "@openzeppelin/contracts/access/Ownable.sol";
contract R {
    function share(uint256 a, uint256 b) external pure returns (uint256) {
        return a / b;
    }
}
"""
    )
    result = _scan_file(sol, "R.sol")
    assert result.rounding_sites == ["a / b"]


def test_rounding_direction_empty_without_division(tmp_path):
    # A contract with imports but no division at all reported
    # direction = "default (Solidity truncation)" instead of "". (#2971)
    sol = tmp_path / "N.sol"
    sol.write_text(
        """
pragma solidity ^0.8.0;
import "@openzeppelin/contracts/access/Ownable.sol";
contract N {
    uint256 public x;
}
"""
    )
    rs = _build_rounding_strategy([_scan_file(sol, "N.sol")])
    assert rs.direction == ""
    assert rs.sensitivePaths == []


def test_rounding_named_helpers_survive_the_cap():
    # Named rounding helpers carry the direction signal; the 20-entry cap used
    # to evict them behind incidental `a / b` sites. (#2971)
    results = [
        _FileScanResult(
            path="Math.sol",
            rounding_sites=[f"a{i} / b{i}" for i in range(25)]
            + ["mulDivRoundingUp"],
        ),
    ]
    rs = _build_rounding_strategy(results)
    assert any("mulDivRoundingUp" in s for s in rs.sensitivePaths)


def test_domain_separator_cached_not_flagged_for_unrelated_immutable() -> None:
    # The DOTALL `immutable\s+.*DOMAIN_SEPARATOR` arm spanned newlines, so any
    # contract with one `immutable` field that merely *reads* a token's
    # DOMAIN_SEPARATOR() was reported as caching one (medium, "not
    # fork-safe"). (#2974)
    src = (
        "contract Router {\n"
        "    address public immutable asset;\n"
        "    function depositWithPermit(address token, uint256 v) external {\n"
        "        bytes32 ds = IERC20Permit(token).DOMAIN_SEPARATOR();\n"
        "    }\n"
        "}\n"
    )
    assert not DOMAIN_SEP_CACHED_PATTERN.search(src)
    entries = _scan_signature_semantics(src, "src/Router.sol")
    assert [e for e in entries if e.category == "eip712" and e.risk == "medium"] == []


def test_domain_separator_cached_still_flagged_when_really_cached() -> None:
    # The true positive must survive: an immutable DOMAIN_SEPARATOR set in the
    # constructor is genuinely not fork-safe. (#2974)
    src = (
        "contract Token {\n"
        "    bytes32 public immutable DOMAIN_SEPARATOR;\n"
        "    constructor() {\n"
        "        DOMAIN_SEPARATOR = keccak256(abi.encode(NAME, block.chainid));\n"
        "    }\n"
        "}\n"
    )
    assert DOMAIN_SEP_CACHED_PATTERN.search(src)


def test_eth_transfer_call_value_tolerates_whitespace() -> None:
    # `to.call{ value: amt }("")` — a valid and used formatting — matched
    # neither the ETH-transfer nor the low-level-call pattern, so a payout
    # contract whose only ETH egress is written that way scanned with
    # eth_transfers = 0 and the whole native-ETH lane was skipped. (#3201)
    for src in (
        'to.call{value: amt}("");',
        'to.call{ value: amt }("");',
        'to.call{value : amt}("");',
        '(bool ok, ) = payable(to).call{ value: amt }("");',
    ):
        assert ETH_TRANSFER_PATTERN.search(src), src
        assert LOW_LEVEL_CALL_PATTERN.search(src), src
    # The ERC-20 exclusion from #921 must survive.
    assert not ETH_TRANSFER_PATTERN.search("token.transfer(to, amount);")


def test_low_level_call_pattern_matches_call_options() -> None:
    # `.call(` was required literally, so every value-carrying / gas-capped
    # low-level call — the ones that matter most for reentrancy — was missing
    # from low_level_calls. (#3201)
    assert LOW_LEVEL_CALL_PATTERN.search('to.call{value: amt}("");')
    assert LOW_LEVEL_CALL_PATTERN.search("impl.delegatecall{gas: g}(data);")
    assert LOW_LEVEL_CALL_PATTERN.search("target.staticcall(data);")
    assert not LOW_LEVEL_CALL_PATTERN.search("recall(data);")


def test_scan_file_native_eth_via_spaced_call_value(tmp_path) -> None:
    # tokenSurface.nativeEth stayed false for a payout contract whose only ETH
    # egress is `to.call{ value: amt }("")`, silently dropping the force-sent
    # ETH / receive-fallback / ETH-reentrancy lane. (#3201)
    sol = tmp_path / "Payout.sol"
    sol.write_text(
        """
pragma solidity ^0.8.0;
contract Payout {
    function pay(address to, uint256 amt) external {
        (bool ok, ) = to.call{ value: amt }("");
        require(ok, "fail");
    }
}
"""
    )
    result = _scan_file(sol, "Payout.sol")
    assert result.eth_transfers >= 1
    assert result.native_eth is True
    assert result.low_level_calls >= 1
    assert _build_token_surface([result], {}).nativeEth is True


def test_bridge_custody_nonce_increment_matches() -> None:
    # The `nonce++` alternative sat inside a `\b(...)\b` group, so it demanded a
    # word char right after `++`; real Solidity writes `nonce++;`/`nonce++)`, so
    # the arm never fired and a bridge whose only replay marker is `nonce++`
    # produced no custody signal. (#3202)
    for src in ("nonce++;", "nonce ++;", "processed[id] = nonce++;", "f(nonce++)"):
        assert BRIDGE_CUSTODY_PATTERN.search(src), src


def test_scan_file_bridge_custody_from_nonce_increment(tmp_path) -> None:
    # With `nonce++` as its only listed identifier the file recorded
    # bridge_custody_signals = [], so _build_value_custody never filed it under
    # valueCustody.direct as bridge custody. (#3202)
    sol = tmp_path / "Bridge.sol"
    sol.write_text(
        """
pragma solidity ^0.8.0;
contract Bridge {
    uint256 public nonce;
    function send(bytes calldata payload) external {
        emit Sent(nonce++, payload);
    }
}
"""
    )
    result = _scan_file(sol, "Bridge.sol")
    assert result.bridge_custody_signals == ["nonce++"]
    custody = _build_value_custody([result])
    assert any("bridge custody: nonce++" in d for d in custody.direct)


def test_latest_round_data_binding_handles_cast_receiver() -> None:
    # `AggregatorV3Interface(oracle).latestRoundData()` — the dominant Chainlink
    # idiom — has a receiver ending in `)`, which the destructure regex could not
    # match, so the renamed-variable binding from #948 never engaged. (#3203)
    src = (
        "(, int256 assetPrice, , uint256 lastUpdate, ) = "
        "AggregatorV3Interface(oracle).latestRoundData();"
    )
    price_vars, updated_vars = _latest_round_data_vars(src)
    assert price_vars == {"assetPrice"}
    assert updated_vars == {"lastUpdate"}


def test_oracle_staleness_not_flagged_for_cast_idiom(tmp_path) -> None:
    # A feed read through the cast idiom with a correct staleness guard was still
    # reported under oracleRisks.timeStalenessGaps — a false alarm on the most
    # common Chainlink integration there is. (#3203)
    sol = tmp_path / "O.sol"
    sol.write_text(
        """
pragma solidity ^0.8.0;
contract O {
    function price(address oracle) external view returns (int256) {
        (, int256 assetPrice, , uint256 lastUpdate, ) =
            AggregatorV3Interface(oracle).latestRoundData();
        require(block.timestamp - lastUpdate <= 3600, "stale");
        require(assetPrice > 0, "bad price");
        return assetPrice;
    }
}
"""
    )
    result = _scan_file(sol, "O.sol")
    assert result.has_oracle_staleness_check is True
    assert result.has_oracle_zero_price_check is True
    risks = _build_oracle_risks([result])
    assert risks.timeStalenessGaps == []
    assert risks.unvalidatedZeroPrice == []


def test_multi_entry_point_pattern_ignores_bare_target() -> None:
    # `target` is one of the commonest identifiers in Solidity, so a timelock or
    # executor that also moved tokens got a fabricated Sai-style dual-address
    # warning; `token[A-Z]` was neutralised by re.IGNORECASE. (#3204)
    assert not MULTI_ENTRY_POINT_PATTERN.search(
        "function execute(address target, bytes calldata data) external {"
    )
    assert not MULTI_ENTRY_POINT_PATTERN.search("// pick the target contract")
    assert not MULTI_ENTRY_POINT_PATTERN.search(
        "address tokenaddress; address tokenaddress2;"
    )
    # The real dual-address shapes must still fire.
    assert MULTI_ENTRY_POINT_PATTERN.search("address public legacyToken;")
    assert MULTI_ENTRY_POINT_PATTERN.search(
        "address public tokenA; address public tokenB;"
    )


def test_build_multi_entry_point_no_risk_for_timelock(tmp_path) -> None:
    # End-to-end: a timelock with an `address target` argument that also does an
    # ERC-20 transfer produced tokenSurface.multiEntryPointRisks entries out of
    # thin air. (#3204)
    sol = tmp_path / "T2.sol"
    sol.write_text(
        """
pragma solidity ^0.8.0;
contract T2 {
    function execute(address target, bytes calldata data, address token) external {
        IERC20(token).transfer(target, 1);
    }
}
"""
    )
    result = _scan_file(sol, "T2.sol")
    assert result.multi_entry_point_risk is False
    assert _build_token_surface([result], {}).multiEntryPointRisks == []


def test_token_compatibility_matrix_keeps_overloads() -> None:
    # Keying dedup on (file, function) collapsed Solidity overloads: a vault
    # with `deposit(uint256,address)` using safeTransfer and `deposit(uint256)`
    # using a raw transfer reported noReturnTransfer.safe = true for a file that
    # contains an unsafe raw transfer — a missed finding shown as a clean cell.
    # (#3205)
    safe_row = TokenCompatibilityEntry(
        function="deposit", file="Vault.sol",
        noReturnTransfer=TokenCompatibilityCheck(safe=True, pattern="safeTransfer"),
    )
    unsafe_row = TokenCompatibilityEntry(
        function="deposit", file="Vault.sol",
        noReturnTransfer=TokenCompatibilityCheck(
            safe=False, pattern="raw: .transfer(",
        ),
    )
    matrix = _build_token_compatibility_matrix([
        _FileScanResult(path="Vault.sol", token_compatibility=[safe_row, unsafe_row]),
    ])
    assert len(matrix) == 2
    assert any(not e.noReturnTransfer.safe for e in matrix)


def test_token_compatibility_matrix_still_dedupes_identical_rows() -> None:
    # An identical row seen twice (same file scanned through two results) must
    # still collapse to one — the overload fix must not turn into duplication.
    # (#3205)
    row = TokenCompatibilityEntry(
        function="withdraw", file="Vault.sol",
        noReturnTransfer=TokenCompatibilityCheck(safe=True, pattern="safeTransfer"),
    )
    matrix = _build_token_compatibility_matrix([
        _FileScanResult(path="Vault.sol", token_compatibility=[row]),
        _FileScanResult(path="Vault.sol", token_compatibility=[row]),
    ])
    assert len(matrix) == 1


def test_scan_token_compatibility_emits_both_overloads() -> None:
    # The scan already emits one entry per declaration; the aggregator was what
    # dropped the second. Both must survive end-to-end. (#3205)
    src = """
contract Vault {
    function deposit(uint256 assets, address receiver) external {
        IERC20(asset).safeTransferFrom(msg.sender, address(this), assets);
    }
    function deposit(uint256 assets) external {
        IERC20(asset).transferFrom(msg.sender, address(this), assets);
    }
}
"""
    entries = _scan_token_compatibility(src, "Vault.sol")
    assert len(entries) == 2
    matrix = _build_token_compatibility_matrix([
        _FileScanResult(path="Vault.sol", token_compatibility=entries),
    ])
    assert len(matrix) == 2
    assert any(not e.noReturnTransfer.safe for e in matrix)


def test_block_sensitive_require_arm_matches_normal_formatting() -> None:
    # The arm ended in `\b` right after a single operator char, so the ordinary
    # `require(block.timestamp <= x)` / `require(block.number < y)` spellings
    # never matched and the hard-deadline signal was invisible to the
    # block-stuffing lane. (#3206)
    for src in (
        "require(block.timestamp <= x);",
        "require(block.number < y);",
        "require(block.timestamp >= start);",
        "require(block.number == snapshot);",
    ):
        assert BLOCK_SENSITIVE_TIMING_PATTERN.search(src), src
    assert not BLOCK_SENSITIVE_TIMING_PATTERN.search("require(msg.sender == owner);")


def test_scan_file_block_sensitive_timing_from_require(tmp_path) -> None:
    # An auction whose only timing guard is `require(block.timestamp <= closeAt)`
    # recorded no block_sensitive_timings at all. (#3206)
    sol = tmp_path / "A.sol"
    sol.write_text(
        """
pragma solidity ^0.8.0;
contract A {
    uint256 public closeAt;
    function bid() external payable {
        require(block.timestamp <= closeAt, "closed");
    }
}
"""
    )
    result = _scan_file(sol, "A.sol")
    assert result.block_sensitive_timings


def test_approval_exposure_own_upgradeability_is_not_spender_risk() -> None:
    # A UUPS vault approving an immutable strategy was emitted as
    # risk="critical", spenderUpgradeable=True, "implementation change can
    # drain" — a fabricated critical, and upgradeable vaults are the norm.
    # (#3207)
    src = """
contract Vault is UUPSUpgradeable, OwnableUpgradeable {
    function invest(address token, address strategy, uint256 amt) external {
        IERC20(token).approve(strategy, type(uint256).max);
    }
}
"""
    entries = _scan_approval_exposure(src, "Vault.sol")
    assert len(entries) == 1
    assert entries[0].spenderUpgradeable is False
    assert entries[0].risk == "high"
    assert "upgradeable strategy" not in entries[0].note
    # The contract's own upgradeability is still surfaced, as context not risk.
    assert "granting contract is itself upgradeable" in entries[0].note


def test_approval_exposure_upgradeable_spender_still_critical() -> None:
    # The true positive must survive: an infinite approval to a spender that is
    # itself a proxy stays critical. (#3207)
    src = """
contract Vault {
    function invest(uint256 amt) external {
        IERC20(token).approve(strategyProxy, type(uint256).max);
    }
}
"""
    entries = _scan_approval_exposure(src, "Vault.sol")
    assert len(entries) == 1
    assert entries[0].spenderUpgradeable is True
    assert entries[0].risk == "critical"


def test_permit2_allowance_own_upgradeability_is_not_spender_risk() -> None:
    # Same file-level flag drove Permit2Entry risk: an upgradeable router
    # granting a bounded Permit2 allowance to a plain spender was escalated.
    # (#3207)
    src = """
contract Router is UUPSUpgradeable {
    function fund(address token, address spender) external {
        PERMIT2.approve(token, spender, type(uint160).max, expiry);
    }
}
"""
    entries = [e for e in _scan_permit2_usage(src, "Router.sol")
               if e.kind == "allowance-transfer"]
    assert len(entries) == 1
    assert entries[0].risk == "medium"
    assert "upgradeable spender" not in entries[0].note


def test_approve_permit2_matches_cast_and_full_amount() -> None:
    # `IERC20(token).approve(address(PERMIT2), type(uint256).max)` — the
    # canonical way to fund Permit2 — produced no approve-permit2 entry at all,
    # and the bare-receiver spelling recorded amount="type(uint256" because the
    # amount group stopped at the first `)`. (#3209)
    src = """
contract Router {
    function fund(address token) external {
        IERC20(token).approve(address(PERMIT2), type(uint256).max);
    }
}
"""
    entries = [e for e in _scan_permit2_usage(src, "Router.sol")
               if e.kind == "approve-permit2"]
    assert len(entries) == 1
    assert entries[0].amount == "type(uint256).max"

    bare = """
contract Router {
    function fund() external {
        token.approve(PERMIT2, type(uint256).max);
    }
}
"""
    bare_entries = [e for e in _scan_permit2_usage(bare, "Router.sol")
                    if e.kind == "approve-permit2"]
    assert len(bare_entries) == 1
    assert bare_entries[0].amount == "type(uint256).max"


def test_value_entry_points_reach_an_artifact(tmp_path):
    # `_scan_file` filled `value_functions` and counted `low_level_calls`, but
    # no EVM builder read either field, so a vault exposing deposit/withdraw/
    # redeem/harvest emitted no "where does value enter and leave" signal at
    # all — the Phase-2/Phase-4 lanes that consume the entry/exit surface got
    # nothing, while the Soroban branch surfaced its own value_functions.
    # (#3211)
    src = tmp_path / "src"
    src.mkdir()
    (src / "Vault.sol").write_text(
        """
pragma solidity ^0.8.0;

contract Vault {
    function deposit(uint256 amount) external {
        IERC20(asset).safeTransferFrom(msg.sender, address(this), amount);
    }

    function withdraw(uint256 shares) external {
        (bool ok, ) = msg.sender.call{value: shares}("");
        require(ok);
    }

    function harvest() external {
        strategy.delegatecall(abi.encodeWithSignature("harvest()"));
    }
}
"""
    )

    out = tmp_path / "audit-output"
    run_value_flow_scan(
        tmp_path,
        scope={},
        fingerprint={},
        environment={},
        output_dir=out,
        skip_tools=True,
    )

    summary = (out / "raw" / "evm-value-entry-points.txt").read_text()
    assert "deposit (src/Vault.sol)" in summary
    assert "withdraw (src/Vault.sol)" in summary
    assert "harvest (src/Vault.sol)" in summary
    # Two low-level call sites: the `call{value:}` payout and the delegatecall.
    assert "Low-level call sites: 2" in summary


def test_build_value_entry_points_dedupes_across_files():
    # The aggregator must not report the same `fn (file)` twice when a contract
    # declares an overload of a value-moving function. (#3211)
    a = _FileScanResult(path="src/A.sol", value_functions=["deposit", "withdraw"])
    b = _FileScanResult(path="src/B.sol", value_functions=["deposit"])
    assert _build_value_entry_points([a, b, a]) == [
        "deposit (src/A.sol)",
        "withdraw (src/A.sol)",
        "deposit (src/B.sol)",
    ]


def _reverse_rglob(monkeypatch):
    """Force `rglob` to yield reverse-sorted order.

    `os.scandir` order is not guaranteed on ext4/overlayfs, but on any one test
    box it usually *is* sorted — so the collectors have to be exercised against
    a hostile walk order for the determinism guarantee to mean anything.
    """
    from pathlib import Path

    real_rglob = Path.rglob
    monkeypatch.setattr(
        Path, "rglob", lambda self, pat: iter(sorted(real_rglob(self, pat), reverse=True))
    )


def test_collect_source_files_is_sorted(tmp_path, monkeypatch):
    # `_collect_source_files` returned `rglob` order, i.e. `os.scandir` order,
    # which ext4/overlayfs do not guarantee. Because every aggregator truncates
    # ([:200]/[:100]/[:50]/[:30]/[:20]), the same commit kept a different tail
    # of approvalExposure / roundingStrategy.sensitivePaths after a re-clone,
    # and the Phase-9 re-audit diff reported that churn as findings that had
    # appeared or disappeared. (#3213)
    src = tmp_path / "src"
    src.mkdir()
    for name in ("Zeta.sol", "Alpha.sol", "Mid.sol"):
        (src / name).write_text("contract C {}\n")
    (src / "nested").mkdir()
    (src / "nested" / "Beta.sol").write_text("contract D {}\n")

    _reverse_rglob(monkeypatch)
    collected = _collect_source_files(tmp_path)
    assert collected == sorted(collected)
    # Path order, so the nested `src/nested/Beta.sol` sorts after `src/Zeta.sol`.
    assert [f.name for f in collected] == ["Alpha.sol", "Mid.sol", "Zeta.sol", "Beta.sol"]


def test_collect_rs_source_files_vf_is_sorted(tmp_path, monkeypatch):
    # Same filesystem-order determinism defect on the Soroban collector, whose
    # aggregators cap too (`sensitivePaths[:20]`). (#3213)
    src = tmp_path / "src"
    src.mkdir()
    for name in ("zeta.rs", "alpha.rs", "mid.rs"):
        (src / name).write_text("pub fn f() {}\n")

    _reverse_rglob(monkeypatch)
    collected = _collect_rs_source_files_vf(tmp_path)
    assert collected == sorted(collected)
    assert [f.name for f in collected] == ["alpha.rs", "mid.rs", "zeta.rs"]


def test_scan_accumulators_carry_mutable_builder_marker():
    # AGENTS.md requires a genuinely-mutable accumulator to carry a
    # `# mutable builder: <why>` marker so a reader can tell an intentional
    # builder from a value object that was never migrated to
    # frozen/slots — neither per-file accumulator here had one. (#3258)
    import inspect

    for cls in (_FileScanResult, _RsValueFlowResult):
        decorator_line = inspect.getsource(cls).splitlines()[0]
        assert "# mutable builder:" in decorator_line, cls.__name__
        # Still a plain (mutable) dataclass — the marker documents that choice.
        assert not cls.__dataclass_params__.frozen


class TestDirectCustodyWithoutASelfBalanceRead:
    """#3437 — `has_self_balance` was the only direct-custody signal, so a
    protocol that pulls tokens into its own address and never reads that
    balance reported custodying nothing."""

    BASKET = """
pragma solidity ^0.8.0;
contract Basket {
    address[] public tokens;
    function pullUnderlying(uint256 amount) internal {
        for (uint256 i = 0; i < tokens.length; i++) {
            IERC20(tokens[i]).transferFrom(msg.sender, address(this), amount);
        }
    }
    function pushUnderlying(uint256 amount) internal {
        for (uint256 i = 0; i < tokens.length; i++) {
            IERC20(tokens[i]).transfer(msg.sender, amount);
        }
    }
}
"""

    def _custody(self, tmp_path, name, source):
        (tmp_path / name).write_text(source)
        result = run_value_flow_scan(
            tmp_path, scope={}, fingerprint={}, environment={}, skip_tools=True)
        return result.to_dict()["valueCustody"]

    def test_a_token_pull_into_this_is_direct_custody(self, tmp_path):
        direct = self._custody(tmp_path, "Basket.sol", self.BASKET)["direct"]
        assert direct, "a contract that pulls tokens into itself custodies them"
        assert any("Basket.sol" in entry for entry in direct)

    def test_a_pure_accounting_contract_is_still_not_direct_custody(self, tmp_path):
        # The signal has to stay specific: `address(this)` as a transfer party,
        # not any mention of transfers.
        book = ("pragma solidity ^0.8.0;\ncontract Book {\n"
                "    mapping(address => uint256) public credits;\n"
                "    function credit(address a, uint256 n) external "
                "{ credits[a] += n; }\n}\n")
        assert self._custody(tmp_path, "Book.sol", book)["direct"] == []


# ── the guard belongs to the function, not the file (#3501) ────────────────

_TWO_RECOVERIES = """\
pragma solidity ^0.8.0;

library Sig {
    /// @notice recovers with the bounds in place
    function recover(bytes32 h, uint8 v, bytes32 r, bytes32 s) internal pure returns (address) {
        require(uint256(s) <= 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0);
        require(v == 27 || v == 28, 'invalid v');
        return ecrecover(h, v, r, s);
    }

    /// @notice WARNING: performs no s or v bounds checking
    function splitAndRecover(bytes32 h, bytes memory sig) internal pure returns (address) {
        (uint8 v, bytes32 r, bytes32 s) = split(sig);
        return ecrecover(h, v, r, s);
    }
}
"""


class TestMalleabilityGuardIsPerFunction:
    """A false negative in the UNSAFE direction. "guard present" is the tool
    affirmatively vouching for a function, so an auditor triaging
    signatureSemantics for unguarded sites sees zero and moves on. (#3501)"""

    def _sites(self):
        from audit_core.phases.p1_fingerprinting.value_flow_scan import (
            _scan_signature_semantics,
        )
        return [e for e in _scan_signature_semantics(_TWO_RECOVERIES, "Sig.sol")
                if e.category == "ecrecover"]

    def test_the_guarded_function_is_reported_guarded(self):
        guarded = [e for e in self._sites() if "guard present" in e.note]
        assert len(guarded) == 1
        assert guarded[0].risk == "medium"

    def test_the_unguarded_function_beside_it_is_not(self):
        unguarded = [e for e in self._sites() if "without malleability" in e.note]
        assert len(unguarded) == 1
        assert unguarded[0].risk == "high"

    def test_the_two_verdicts_are_on_different_lines(self):
        assert len({e.line for e in self._sites()}) == 2

    def test_the_aggregate_no_longer_needs_a_guard_free_file(self, tmp_path):
        # The cross-file rollup gated on a FILE-wide guard flag, so one guarded
        # function suppressed the malleability risk for every unguarded one.
        from audit_core.phases.p1_fingerprinting.value_flow_scan import (
            _build_signature_semantics,
            _scan_file,
        )
        sol = tmp_path / "Sig.sol"
        sol.write_text(_TWO_RECOVERIES)
        sig = _build_signature_semantics([_scan_file(sol, "Sig.sol")])
        high = [e for e in sig.malleabilityRisks if e.risk == "high"]
        assert len(high) == 1
        assert high[0].line != 0, "the risk must anchor to the unguarded site"


# ── permit deadline: one predicate, matched on shape (#3502) ───────────────

_REVERSED_DEADLINE = """\
pragma solidity ^0.8.0;

contract Erc2612 {
    mapping(address => uint256) public nonces;

    function permit(address o, address s, uint256 a, uint256 d, uint8 v,
                    bytes32 r, bytes32 sg) external {
        require(d >= block.timestamp, 'erc2612 expired deadline');
        nonces[o]++;
    }
}
"""


class TestPermitDeadlineIsMatchedOnShape:
    """The check is the very first statement of the function. Both producers
    required the literal word `deadline` and the comparison written
    `block.timestamp > deadline`, so both asserted the same false claim -- at
    two different severities. (#3502)"""

    def _permit_sites(self, src):
        from audit_core.phases.p1_fingerprinting.value_flow_scan import (
            _scan_signature_semantics,
        )
        return [e for e in _scan_signature_semantics(src, "Erc2612.sol")
                if e.category == "permit"]

    def test_a_reversed_comparison_on_a_one_letter_param_counts(self):
        notes = " ".join(e.note for e in self._permit_sites(_REVERSED_DEADLINE))
        assert "without deadline enforcement" not in notes

    def test_deleting_the_check_still_fires(self):
        src = _REVERSED_DEADLINE.replace(
            "        require(d >= block.timestamp, 'erc2612 expired deadline');\n", "")
        notes = " ".join(e.note for e in self._permit_sites(src))
        assert "without deadline enforcement" in notes

    def test_both_producers_share_the_predicate(self):
        from audit_core.phases.p1_fingerprinting import erc_compliance, value_flow_scan
        from audit_core.phases.p1_fingerprinting.permit_semantics import (
            enforces_deadline,
        )
        assert erc_compliance.enforces_deadline is enforces_deadline
        assert value_flow_scan.enforces_deadline is enforces_deadline


class TestOneArtifactNeverStatesBothHalves:
    """`slippageProtection: "present: deadline"` and `permitSites: "permit
    without deadline enforcement"` shipped in the same file, with nothing
    marking either as low-confidence. (#3502)"""

    def test_the_confident_negative_is_demoted(self):
        from audit_core.models import (
            MevExposure,
            SignatureSemanticEntry,
            SignatureSemantics,
        )
        from audit_core.phases.p1_fingerprinting.value_flow_scan import (
            _NO_DEADLINE_NOTE,
            _reconcile_deadline_claims,
        )
        mev = MevExposure(slippageProtection="present: deadline, minAmountOut")
        entry = SignatureSemanticEntry(
            file="Erc2612.sol", line=9, category="permit",
            pattern="permit(", risk="medium", note=_NO_DEADLINE_NOTE)
        sig = SignatureSemantics(permitSites=[entry])
        _reconcile_deadline_claims(mev, sig)
        assert entry.risk == "info"
        assert "UNCERTAIN" in entry.note
        assert "slippageProtection" in entry.note

    def test_no_contradiction_leaves_the_claim_alone(self):
        from audit_core.models import (
            MevExposure,
            SignatureSemanticEntry,
            SignatureSemantics,
        )
        from audit_core.phases.p1_fingerprinting.value_flow_scan import (
            _NO_DEADLINE_NOTE,
            _reconcile_deadline_claims,
        )
        mev = MevExposure(slippageProtection="NOT DETECTED: review needed")
        entry = SignatureSemanticEntry(
            file="Erc2612.sol", line=9, category="permit",
            pattern="permit(", risk="medium", note=_NO_DEADLINE_NOTE)
        sig = SignatureSemantics(permitSites=[entry])
        _reconcile_deadline_claims(mev, sig)
        assert entry.risk == "medium"
        assert entry.note == _NO_DEADLINE_NOTE


class TestStructLedgerWhoseInterfaceIsOutOfScope:
    """The struct-NAME gather must reach past the scope filter. (#3767)

    #3766 made `extract_custody` resolve struct value types over the corpus, but
    the corpus `run_value_flow_scan` hands it is the SCOPE-FILTERED file set. The
    two halves of Solidity's standard idiom land on opposite sides of that
    filter: an engagement scopes `contracts/core/StakeManager.sol` and leaves
    `contracts/interfaces/IStakeManager.sol` out, so the gather supplied nothing
    and `mapping(address => DepositInfo) deposits` — the ERC-4337 EntryPoint's
    entire native-ETH ledger — stayed invisible on exactly the scoped runs the
    widening was written for. `valueCustody.ledgers` came back with only
    `nonceSequenceNumber`.
    """

    _IFACE = """
pragma solidity ^0.8.28;
interface IStakeManager {
    struct DepositInfo { uint256 deposit; uint112 stake; }
}
"""
    _MANAGER = """
pragma solidity ^0.8.28;
import "../interfaces/IStakeManager.sol";

abstract contract StakeManager is IStakeManager {
    mapping(address => DepositInfo) private deposits;

    function balanceOf(address account) public view returns (uint256) {
        return deposits[account].deposit;
    }

    function depositTo(address account) public payable {
        DepositInfo storage info = deposits[account];
        info.deposit = info.deposit + msg.value;
    }
}
"""

    def _repo(self, tmp_path):
        core = tmp_path / "contracts" / "core"
        iface = tmp_path / "contracts" / "interfaces"
        core.mkdir(parents=True)
        iface.mkdir(parents=True)
        (iface / "IStakeManager.sol").write_text(self._IFACE)
        (core / "StakeManager.sol").write_text(self._MANAGER)
        return tmp_path

    def test_ledger_survives_when_only_the_implementation_is_in_scope(
        self, tmp_path,
    ):
        repo = self._repo(tmp_path)
        result = run_value_flow_scan(
            repo,
            scope={
                "inScope": ["contracts/core/StakeManager.sol"],
                "outOfScope": ["contracts/interfaces/"],
            },
            fingerprint={},
            environment={},
            skip_tools=True,
        )
        led = {x["name"]: x for x in result.valueCustody.ledgers}
        assert "deposits" in led
        # The row comes from the IN-SCOPE file. Nothing is ever read out of the
        # out-of-scope interface except the type name.
        assert led["deposits"]["file"] == "contracts/core/StakeManager.sol"
        # And no out-of-scope declaration leaks in as a fact.
        assert all(
            x["file"] == "contracts/core/StakeManager.sol"
            for x in result.valueCustody.ledgers
        )

    def test_scoping_the_interface_in_does_not_change_the_answer(self, tmp_path):
        """The scope boundary must not decide what a TYPE means."""
        repo = self._repo(tmp_path)
        wide = run_value_flow_scan(
            repo, scope={}, fingerprint={}, environment={}, skip_tools=True,
        )
        assert "deposits" in {x["name"] for x in wide.valueCustody.ledgers}


class TestCallGraphDotsLeaveTheTargetTree:
    """#3812 — ``value_flow_scan``'s call-graph printer littered the target.

    ``slither --print call-graph`` writes ``.dot`` files into the directory it
    ran from, which the multi-root sweep makes a project root INSIDE the
    audited repo. This call site kept only ``sweep.text()``, so every run left
    one ``all_contracts.call-graph.dot`` plus one per contract behind in the
    target's working tree: 194 untracked files across a three-repo engagement,
    which makes ``git status`` unusable and pollutes the diff that p9's
    remediation tools and ``review_diff`` scope themselves by. #3789 fixed the
    same shape in ``source_level_arch_viz``; the fix could not reach this
    module, which runs its own sweep.
    """

    @staticmethod
    def _two_roots(tmp_path):
        for name, contract in (("repoA", "Vault"), ("repoB", "Bank")):
            root = tmp_path / name
            (root / "src").mkdir(parents=True)
            (root / "foundry.toml").write_text('[profile.default]\nsrc = "src"\n')
            (root / "src" / f"{contract}.sol").write_text(
                "// SPDX-License-Identifier: MIT\npragma solidity ^0.8.0;\n"
                f"contract {contract} {{ function f() external {{}} }}\n"
            )
        return tmp_path

    @staticmethod
    def _writes_dots(cmd, cwd, timeout, **kwargs):
        import subprocess

        # What slither actually does: deterministic names, in the cwd.
        (Path(cwd) / "all_contracts.call-graph.dot").write_text(
            f"digraph {{ {Path(cwd).name} }}"
        )
        (Path(cwd) / "C.call-graph.dot").write_text("digraph { C }")
        return subprocess.CompletedProcess(
            [], 0, stdout="printed\n. analyzed (1 contracts)", stderr="",
        )

    @patch("audit_core.slither_multiroot.run")
    @patch("audit_core.slither_multiroot.which", return_value=True)
    @patch("audit_core.phases.p1_fingerprinting.value_flow_scan.which",
           return_value=True)
    def test_dots_are_moved_into_the_deliverable(
        self, mock_which, mock_sweep_which, mock_run, tmp_path,
    ):
        repo = self._two_roots(tmp_path / "repo")
        out_dir = tmp_path / "out"
        mock_run.side_effect = self._writes_dots

        text = _run_slither_call_graph(repo, out_dir)
        assert text is not None

        # The audited tree is left as it was found.
        assert sorted(repo.rglob("*.dot")) == []
        # And the graphs reach the deliverable, one directory per project root,
        # because both roots write a file called all_contracts.call-graph.dot.
        cg = out_dir / "visualizations" / "call-graph" / "repo"
        assert (cg / "repoA" / "all_contracts.call-graph.dot").exists()
        assert (cg / "repoB" / "all_contracts.call-graph.dot").exists()
        assert "repoA" in (cg / "repoA" / "all_contracts.call-graph.dot").read_text()
        assert "repoB" in (cg / "repoB" / "all_contracts.call-graph.dot").read_text()

    @patch("audit_core.slither_multiroot.run")
    @patch("audit_core.slither_multiroot.which", return_value=True)
    @patch("audit_core.phases.p1_fingerprinting.value_flow_scan.which",
           return_value=True)
    def test_a_preexisting_dot_is_left_alone(
        self, mock_which, mock_sweep_which, mock_run, tmp_path,
    ):
        """A ``.dot`` the printer never wrote is the target's, not ours."""
        repo = self._two_roots(tmp_path / "repo")
        (repo / "repoA" / "checked-in.dot").write_text("digraph { THEIRS }")
        mock_run.side_effect = self._writes_dots

        _run_slither_call_graph(repo, tmp_path / "out")

        assert (repo / "repoA" / "checked-in.dot").read_text() == "digraph { THEIRS }"

    @patch("audit_core.slither_multiroot.run")
    @patch("audit_core.slither_multiroot.which", return_value=True)
    @patch("audit_core.phases.p1_fingerprinting.value_flow_scan.which",
           return_value=True)
    def test_no_output_dir_still_leaves_the_tree_clean(
        self, mock_which, mock_sweep_which, mock_run, tmp_path,
    ):
        """With nowhere to keep them, the dots are removed, never left behind."""
        repo = self._two_roots(tmp_path / "repo")
        mock_run.side_effect = self._writes_dots

        _run_slither_call_graph(repo, None)

        assert sorted(repo.rglob("*.dot")) == []

    @patch("audit_core.slither_multiroot.run")
    @patch("audit_core.slither_multiroot.which", return_value=True)
    @patch("audit_core.phases.p1_fingerprinting.value_flow_scan.which",
           return_value=True)
    def test_one_run_per_build_root_does_not_clobber(
        self, mock_which, mock_sweep_which, mock_run, tmp_path,
    ):
        """A target with no unified foundry.toml is audited root by root.

        Every compilation unit writes a file called
        ``all_contracts.call-graph.dot``, so three invocations sharing one
        output directory must not leave the last one looking like the whole
        engagement.
        """
        repo = self._two_roots(tmp_path / "repo")
        out_dir = tmp_path / "out"
        mock_run.side_effect = self._writes_dots

        _run_slither_call_graph(repo / "repoA", out_dir)
        _run_slither_call_graph(repo / "repoB", out_dir)

        cg = out_dir / "visualizations" / "call-graph"
        a = cg / "repoA" / "all_contracts.call-graph.dot"
        b = cg / "repoB" / "all_contracts.call-graph.dot"
        assert a.exists() and b.exists()
        assert a.read_text() != b.read_text()
        assert sorted(repo.rglob("*.dot")) == []
