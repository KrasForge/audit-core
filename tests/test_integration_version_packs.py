"""Tests for integration version packs + cross-block manipulability (#530)."""

from __future__ import annotations

from audit_core.phases.p1_fingerprinting.integration_version_packs import (
    _enclosing_function_body,
    detect_integrations,
    run_integration_packs_scan,
    scan_integration_hazards,
)
from audit_core.phases.p2_threat_modeling.environment_audit import (
    _classify_temporal,
    _has_multiblock_protection,
)

UNIV3_UNGUARDED_SOL = """\
pragma solidity ^0.8.0;
import "@uniswap/v3-core/contracts/interfaces/IUniswapV3Pool.sol";
contract Pricer {
    IUniswapV3Pool pool;
    function price() external view returns (uint160) {
        (uint160 sqrtPriceX96,,,,,,) = pool.slot0();
        return sqrtPriceX96;
    }
    function uniswapV3SwapCallback(int256 a, int256 b, bytes calldata data) external {
        // no caller check
    }
}
"""

UNIV3_GUARDED_SOL = """\
pragma solidity ^0.8.0;
import "@uniswap/v3-core/contracts/interfaces/IUniswapV3Pool.sol";
contract Pricer {
    IUniswapV3Pool pool;
    function price() external view returns (uint256) {
        uint32[] memory secondsAgos = new uint32[](2);
        (int56[] memory ticks,) = pool.observe(secondsAgos);
        return uint256(uint56(ticks[0]));
    }
}
"""

AAVE_FLASHLOAN_SOL = """\
pragma solidity ^0.8.0;
import {IPool} from "@aave/core-v3/contracts/interfaces/IPool.sol";
contract Borrower {
    function executeOperation(address a, uint256 amt, uint256 fee, address initiator, bytes calldata p)
        external returns (bool) {
        return true; // no msg.sender / initiator validation
    }
}
"""

# #1832: a bodiless interface declaration of the callback sits ABOVE the real,
# guarded implementation in the same file. Only the implementation is a hazard.
UNIV3_INTERFACE_PLUS_IMPL_SOL = """\
pragma solidity ^0.8.0;
import "@uniswap/v3-core/contracts/interfaces/IUniswapV3Pool.sol";

interface ISwapConsumer {
    function uniswapV3SwapCallback(int256 a, int256 b, bytes calldata data) external;
}

contract Router is ISwapConsumer {
    address pool;
    function uniswapV3SwapCallback(int256 a, int256 b, bytes calldata data) external {
        require(msg.sender == pool, "unauthorized");
    }
}
"""


class TestDetectIntegrations:
    def test_detects_univ3(self):
        assert ("uniswap", "v3") in detect_integrations(UNIV3_UNGUARDED_SOL)

    def test_detects_aave_v3(self):
        assert ("aave", "v3") in detect_integrations(AAVE_FLASHLOAN_SOL)

    def test_no_integration(self):
        assert detect_integrations("contract A {}") == []


class TestScanIntegrationHazards:
    def test_univ3_unguarded(self, tmp_path):
        (tmp_path / "src").mkdir()
        (tmp_path / "src" / "P.sol").write_text(UNIV3_UNGUARDED_SOL)
        hz = scan_integration_hazards(tmp_path, {})
        hazards = {h.hazard for h in hz}
        assert any("slot0" in h for h in hazards)
        assert any("uniswapV3SwapCallback" in h for h in hazards)
        callback = next(h for h in hz if "Callback" in h.hazard)
        assert callback.risk == "critical"
        assert callback.guardFound is False

    def test_univ3_guarded_downgrades(self, tmp_path):
        (tmp_path / "src").mkdir()
        (tmp_path / "src" / "P.sol").write_text(UNIV3_GUARDED_SOL)
        hz = scan_integration_hazards(tmp_path, {})
        # slot0 not used at all here → no slot0 hazard
        assert not any("slot0" in h.hazard for h in hz)

    def test_aave_flashloan(self, tmp_path):
        (tmp_path / "src").mkdir()
        (tmp_path / "src" / "B.sol").write_text(AAVE_FLASHLOAN_SOL)
        result = run_integration_packs_scan(tmp_path, {})
        assert result["summary"]["total"] >= 1
        assert "aave-v3" in result["summary"]["protocols"]
        assert result["summary"]["critical"] >= 1

    def test_callback_guard_scoped_to_function(self, tmp_path):
        # #898: an unrelated onlyOwner/require in an admin setter must NOT
        # downgrade the unguarded swap callback critical→low.
        src = """\
pragma solidity ^0.8.0;
import "@uniswap/v3-core/contracts/interfaces/IUniswapV3Pool.sol";
contract Router {
    address owner;
    function setFee(uint256 f) external onlyOwner {
        require(msg.sender == owner, "not owner");
        fee = f;
    }
    function uniswapV3SwapCallback(int256 a, int256 b, bytes calldata data) external {
        // no caller check on the callback itself
    }
}
"""
        (tmp_path / "src").mkdir()
        (tmp_path / "src" / "R.sol").write_text(src)
        hz = scan_integration_hazards(tmp_path, {})
        callback = next(h for h in hz if "Callback" in h.hazard)
        assert callback.guardFound is False
        assert callback.risk == "critical"

    def test_hazard_line_accurate_after_block_comment(self, tmp_path):
        # #950: a multi-line block comment must not shift the reported line.
        src = (
            "pragma solidity ^0.8.0;\n"                                          # 1
            'import "@uniswap/v3-core/contracts/interfaces/IUniswapV3Pool.sol";\n'  # 2
            "/*\n"                                                               # 3
            " * a long\n"                                                        # 4
            " * block comment\n"                                                 # 5
            " */\n"                                                              # 6
            "contract Pricer {\n"                                               # 7
            "    IUniswapV3Pool pool;\n"                                         # 8
            "    function uniswapV3SwapCallback(int256 a, int256 b, bytes calldata d) external {}\n"  # 9
            "}\n"                                                               # 10
        )
        (tmp_path / "src").mkdir()
        (tmp_path / "src" / "P.sol").write_text(src)
        hz = scan_integration_hazards(tmp_path, {})
        callback = next(h for h in hz if "Callback" in h.hazard)
        assert callback.line == 9

    def test_bodiless_interface_decl_not_flagged(self, tmp_path):
        # #1832: a bodiless `function uniswapV3SwapCallback(...) external;`
        # interface declaration is an ABI decl, not an implementation. Only the
        # real impl below must be flagged, and its guard must come from its OWN
        # body (guardFound=True → low), not be misattributed to the decl line.
        (tmp_path / "src").mkdir()
        (tmp_path / "src" / "R.sol").write_text(UNIV3_INTERFACE_PLUS_IMPL_SOL)
        hz = scan_integration_hazards(tmp_path, {})
        callbacks = [h for h in hz if "Callback" in h.hazard]
        # Exactly one hazard (the impl) — no spurious extra at the interface line.
        assert len(callbacks) == 1
        assert callbacks[0].line == 10  # the implementation, not the decl (line 5)
        assert callbacks[0].guardFound is True
        assert callbacks[0].risk == "low"

    def test_summary_reconciles_with_truncated_array(self, tmp_path):
        # #1832: with >_HAZARD_CAP hazards the array is capped but the summary
        # counts describe the full set — `returned`/`truncated` let a consumer
        # reconcile the two instead of reading len(array) < total as a bug.
        n = 250
        lines = [
            "pragma solidity ^0.8.0;",
            'import "@uniswap/v3-core/contracts/interfaces/IUniswapV3Pool.sol";',
            "contract Many {",
            "    IUniswapV3Pool pool;",
            "    function f() external {",
        ]
        lines += ["        pool.slot0();" for _ in range(n)]
        lines += ["    }", "}"]
        (tmp_path / "src").mkdir()
        (tmp_path / "src" / "M.sol").write_text("\n".join(lines) + "\n")

        result = run_integration_packs_scan(tmp_path, {})
        summary = result["summary"]
        assert summary["total"] == n
        assert len(result["integrationHazards"]) == 200
        assert summary["returned"] == 200
        assert summary["truncated"] is True
        # Counts are over the full set, not the truncated slice.
        assert summary["high"] == n

    def test_summary_not_truncated_for_small_result(self, tmp_path):
        (tmp_path / "src").mkdir()
        (tmp_path / "src" / "B.sol").write_text(AAVE_FLASHLOAN_SOL)
        summary = run_integration_packs_scan(tmp_path, {})["summary"]
        assert summary["truncated"] is False
        assert summary["returned"] == summary["total"]


class TestEnclosingFunctionBody:
    def test_declaration_falls_back_to_window(self):
        # #1832: a bodiless declaration must not brace-match into a LATER
        # function's body (which would import that function's guard).
        filler = "\n".join(f"    uint256 x{i};" for i in range(40))  # push >300 chars
        text = (
            "function cb(int256 a) external;\n"   # bodiless declaration at pos 0
            f"{filler}\n"
            "function admin() external {\n"
            "    require(msg.sender == owner);\n"
            "}\n"
        )
        pos = text.index("function")
        body = _enclosing_function_body(text, pos)
        assert "require(msg.sender == owner)" not in body

    def test_real_body_still_brace_matched(self):
        # A trigger inside a real body still returns that body (no regression).
        text = "function price() external {\n    pool.slot0();\n    doStuff();\n}\n"
        pos = text.index("pool.slot0")
        body = _enclosing_function_body(text, pos)
        assert body.startswith("{")
        assert "doStuff();" in body


class TestTemporalClassification:
    def test_in_tx(self):
        assert _classify_temporal("slot0", validated=False, multiblock=False) == "in-tx"

    def test_validated(self):
        assert _classify_temporal("slot0", validated=True, multiblock=False) == "validated"
        assert _classify_temporal("slot0", validated=False, multiblock=True) == "validated"

    def test_cross_block(self):
        assert _classify_temporal("getAddress", validated=False, multiblock=False) == "cross-block"

    def test_multiblock_detection(self):
        lines = ["a", "uint32[] secondsAgos;", "pool.observe(secondsAgos);", "b"]
        assert _has_multiblock_protection(lines, 2) is True
        assert _has_multiblock_protection(["x.slot0();"], 0) is False
