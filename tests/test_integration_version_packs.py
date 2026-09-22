"""Tests for integration version packs + cross-block manipulability (#530)."""

from __future__ import annotations

from audit_core.phases.p1_fingerprinting.integration_version_packs import (
    _enclosing_function_body,
    detect_integrations,
    run_integration_packs_scan,
    scan_integration_hazards,
    scan_integrations_and_hazards,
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
        # The span now starts at the `function` keyword rather than the body's
        # `{`, so the modifier list is inside it (#2728) — this test used to
        # assert body.startswith("{"), which encoded the modifier-blind span.
        text = "function price() external {\n    pool.slot0();\n    doStuff();\n}\n"
        pos = text.index("pool.slot0")
        body = _enclosing_function_body(text, pos)
        assert body.startswith("function price()")
        assert body.endswith("}")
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


class TestModifierGuards:
    """#2728 — the guard span excluded the signature, so modifiers were invisible."""

    def test_only_pool_manager_modifier_downgrades_hook(self, tmp_path):
        # A v4 hook that gates every entrypoint with the canonical
        # `onlyPoolManager` modifier was reported as `unlockCallback without
        # PoolManager authorization` critical / `hook entrypoint ...` high,
        # because the scoped guard span started at the body's `{` and the
        # modifier only ever appears in the signature. (#2728)
        src = """\
pragma solidity ^0.8.0;
import {BaseHook} from "v4-periphery/BaseHook.sol";
contract MyHook is BaseHook {
    modifier onlyPoolManager() {
        require(msg.sender == address(poolManager), "not pm");
        _;
    }
    function beforeSwap(address s, bytes calldata d) external onlyPoolManager returns (bytes4) {
        return bytes4(0);
    }
    function unlockCallback(bytes calldata data) external onlyPoolManager returns (bytes memory) {
        return data;
    }
}
"""
        (tmp_path / "src").mkdir()
        (tmp_path / "src" / "H.sol").write_text(src)
        hz = scan_integration_hazards(tmp_path, {})
        gated = [h for h in hz if "PoolManager authorization" in h.hazard]
        assert gated, "expected the v4 entrypoints to be triggered at all"
        assert all(h.guardFound for h in gated)
        assert all(h.risk == "low" for h in gated)

    def test_modifier_in_signature_is_inside_scoped_span(self):
        # The span must cover the modifier list, not just the braces. (#2728)
        text = "function f() external onlyPoolManager {\n    x();\n}\n"
        body = _enclosing_function_body(text, 0)
        assert "onlyPoolManager" in body


class TestGuardIdentifierSpelling:
    """#2902 — guards hardcoded one identifier spelling."""

    def test_uppercase_pool_manager_immutable_counts_as_guard(self, tmp_path):
        # A fully-correct PoolManager authorization written against an immutable
        # named POOL_MANAGER was reported `unlockCallback without PoolManager
        # authorization`, risk=critical, guardFound=False — the guard regex
        # demanded the literal lowercase `poolManager`. (#2902)
        src = """\
pragma solidity ^0.8.0;
import {IPoolManager} from "v4-core/interfaces/IPoolManager.sol";
contract Locker {
    function unlockCallback(bytes calldata data) external returns (bytes memory) {
        require(msg.sender == address(POOL_MANAGER), "not manager");
        return data;
    }
}
"""
        (tmp_path / "src").mkdir()
        (tmp_path / "src" / "L.sol").write_text(src)
        hz = scan_integration_hazards(tmp_path, {})
        unlock = next(h for h in hz if "unlockCallback" in h.hazard)
        assert unlock.guardFound is True
        assert unlock.risk == "low"

    def test_lowercase_morpho_singleton_counts_as_guard(self, tmp_path):
        # Same for Morpho when the singleton is stored as `morpho` rather than
        # the uppercase `MORPHO` the guard regex hardcoded. (#2902)
        src = """\
pragma solidity ^0.8.0;
import {IMorpho} from "morpho-blue/interfaces/IMorpho.sol";
contract Liquidator {
    function onMorphoRepay(uint256 assets, bytes calldata data) external {
        require(msg.sender == address(morpho), "not morpho");
    }
}
"""
        (tmp_path / "src").mkdir()
        (tmp_path / "src" / "M.sol").write_text(src)
        hz = scan_integration_hazards(tmp_path, {})
        cb = next(h for h in hz if h.protocol == "morpho")
        assert cb.guardFound is True
        assert cb.risk == "low"

    def test_custom_error_caller_check_counts_as_guard(self, tmp_path):
        # `if (msg.sender != X) revert NotX();` is the same authorization as a
        # require and must not read as unguarded. (#2902)
        src = """\
pragma solidity ^0.8.0;
import "@uniswap/v3-core/contracts/interfaces/IUniswapV3Pool.sol";
contract Router {
    function uniswapV3SwapCallback(int256 a, int256 b, bytes calldata d) external {
        if (msg.sender != pool) revert NotPool();
    }
}
"""
        (tmp_path / "src").mkdir()
        (tmp_path / "src" / "R.sol").write_text(src)
        hz = scan_integration_hazards(tmp_path, {})
        cb = next(h for h in hz if "SwapCallback" in h.hazard)
        assert cb.guardFound is True
        assert cb.risk == "low"


class TestUniswapV3CallbackCoverage:
    def test_mint_and_flash_callbacks_flagged(self, tmp_path):
        # Only `uniswapV3SwapCallback` was triggered, so completely
        # unauthenticated `uniswapV3MintCallback` / `uniswapV3FlashCallback`
        # implementations — anyone can call them and drain the contract's
        # tokens — produced zero hazards. (#2899)
        src = """\
pragma solidity ^0.8.0;
import "@uniswap/v3-core/contracts/interfaces/IUniswapV3Pool.sol";
contract Minter {
    function uniswapV3MintCallback(uint256 a0, uint256 a1, bytes calldata data) external {
        pay(a0);
    }
    function uniswapV3FlashCallback(uint256 f0, uint256 f1, bytes calldata data) external {
        repay(f0);
    }
}
"""
        (tmp_path / "src").mkdir()
        (tmp_path / "src" / "M.sol").write_text(src)
        hz = scan_integration_hazards(tmp_path, {})
        flagged = {h.hazard for h in hz if h.risk == "critical" and not h.guardFound}
        assert "uniswapV3MintCallback without caller verification" in flagged
        assert "uniswapV3FlashCallback without caller verification" in flagged


class TestUniswapV4HookCoverage:
    def test_all_hook_entrypoints_checked(self, tmp_path):
        # The hook trigger enumerated only beforeSwap/afterSwap/
        # beforeAddLiquidity, so an ungated `afterAddLiquidity` and
        # `beforeDonate` — callable by anyone with attacker-chosen hookData —
        # yielded zero hazards. (#2905)
        src = """\
pragma solidity ^0.8.0;
import {IHooks} from "v4-core/interfaces/IHooks.sol";
contract Hook is IHooks {
    function afterAddLiquidity(address s, bytes calldata d) external returns (bytes4) {
        stealFees();
        return bytes4(0);
    }
    function beforeDonate(address s, bytes calldata d) external returns (bytes4) {
        doThing();
        return bytes4(0);
    }
    function afterRemoveLiquidity(address s, bytes calldata d) external returns (bytes4) {
        doThing();
        return bytes4(0);
    }
    function beforeInitialize(address s, bytes calldata d) external returns (bytes4) {
        doThing();
        return bytes4(0);
    }
}
"""
        (tmp_path / "src").mkdir()
        (tmp_path / "src" / "H.sol").write_text(src)
        hz = scan_integration_hazards(tmp_path, {})
        hooks = [h for h in hz if h.hazard.startswith("hook entrypoint")]
        assert len(hooks) == 4
        assert all(h.risk == "high" and not h.guardFound for h in hooks)


class TestBalancerDetectSpecificity:
    def test_own_ivault_and_getrate_is_not_balancer(self, tmp_path):
        # `IVault` is the name thousands of unrelated protocols give their own
        # vault interface, and `.getRate()` is just as generic — the pair
        # produced a spurious `balancer v2 / Balancer pool read without
        # read-only reentrancy guard` high, sending a reviewer after a
        # non-existent read-only-reentrancy path. (#2907)
        src = """\
pragma solidity ^0.8.0;
interface IVault { function getRate() external view returns (uint256); }
contract Wrapper {
    IVault vault;
    function price() external view returns (uint256) { return vault.getRate(); }
}
"""
        (tmp_path / "src").mkdir()
        (tmp_path / "src" / "W.sol").write_text(src)
        hz = scan_integration_hazards(tmp_path, {})
        assert [h for h in hz if h.protocol == "balancer"] == []

    def test_real_balancer_vault_still_detected(self, tmp_path):
        # A genuine Balancer integration must still be flagged. (#2907)
        src = """\
pragma solidity ^0.8.0;
import {IBalancerVault} from "@balancer-labs/v2-interfaces/IVault.sol";
contract Pricer {
    IBalancerVault vault;
    function read() external view returns (uint256) {
        (address[] memory t,,) = vault.getPoolTokens(bytes32(0));
        return t.length;
    }
}
"""
        (tmp_path / "src").mkdir()
        (tmp_path / "src" / "P.sol").write_text(src)
        hz = scan_integration_hazards(tmp_path, {})
        assert any(h.protocol == "balancer" and h.risk == "high" for h in hz)


class TestRepoWideDetectGating:
    def test_detect_in_base_file_covers_derived_file(self, tmp_path):
        # The pack's `detect` had to match in the SAME file as the trigger, so a
        # base contract declaring the integration type and a derived contract
        # performing the manipulable `pool.slot0()` read were both silently
        # exempt and the hazard was reported nowhere. (#2908)
        (tmp_path / "src").mkdir()
        (tmp_path / "src" / "Base.sol").write_text(
            'pragma solidity ^0.8.0;\n'
            'import "@uniswap/v3-core/contracts/interfaces/IUniswapV3Pool.sol";\n'
            "contract Base { IUniswapV3Pool public pool; }\n"
        )
        (tmp_path / "src" / "Derived.sol").write_text(
            "pragma solidity ^0.8.0;\n"
            "contract Derived is Base {\n"
            "    function p() external view returns (uint160 s) { (s,,,,,,) = pool.slot0(); }\n"
            "}\n"
        )
        result = run_integration_packs_scan(tmp_path, {})
        assert result["summary"]["total"] == 1
        assert result["summary"]["high"] == 1
        hazard = result["integrationHazards"][0]
        assert hazard["file"] == "src/Derived.sol"
        assert "slot0" in hazard["hazard"]

    def test_unrelated_repo_still_yields_nothing(self, tmp_path):
        # Repo-wide applicability must not fabricate hazards where no pack's
        # detect token appears anywhere. (#2908)
        (tmp_path / "src").mkdir()
        (tmp_path / "src" / "A.sol").write_text("contract A { function f() external {} }\n")
        assert run_integration_packs_scan(tmp_path, {})["summary"]["total"] == 0


class TestTruncationOrdering:
    def test_cap_keeps_criticals_over_earlier_lower_risk(self, tmp_path):
        # `hazards[:_HAZARD_CAP]` kept the first 200 in walk order, so 200
        # high `slot0()` reads evicted the unguarded funds-stealing
        # `uniswapV3SwapCallback` critical from the emitted array — a consumer
        # reading `integrationHazards` never saw it, even though
        # `summary.critical` said 1. (#2852)
        lines = [
            "pragma solidity ^0.8.0;",
            'import "@uniswap/v3-core/contracts/interfaces/IUniswapV3Pool.sol";',
            "contract Many {",
            "    IUniswapV3Pool pool;",
            "    function f() external {",
        ]
        lines += ["        pool.slot0();" for _ in range(220)]
        lines += [
            "    }",
            "    function uniswapV3SwapCallback(int256 a, int256 b, bytes calldata d) external {",
            "    }",
            "}",
        ]
        (tmp_path / "src").mkdir()
        (tmp_path / "src" / "M.sol").write_text("\n".join(lines) + "\n")

        result = run_integration_packs_scan(tmp_path, {})
        assert result["summary"]["critical"] == 1
        assert result["summary"]["truncated"] is True
        emitted = result["integrationHazards"]
        assert emitted[0]["risk"] == "critical"
        assert any("SwapCallback" in h["hazard"] for h in emitted)

    def test_hazard_order_independent_of_walk_order(self, tmp_path, monkeypatch):
        # `_collect_source_files` returns an unsorted `rglob`, so which hazards
        # survived the cap differed between clones of the same repo. The scan
        # must sort, so a reversed walk yields an identical hazard list. (#2852)
        from audit_core.phases.p1_fingerprinting import value_flow_scan

        (tmp_path / "src").mkdir()
        for name in ("A.sol", "B.sol", "C.sol"):
            (tmp_path / "src" / name).write_text(UNIV3_UNGUARDED_SOL)

        real = value_flow_scan._collect_source_files

        def reversed_walk(repo):
            return sorted(real(repo), reverse=True)

        def scan():
            return [
                (h.risk, h.file, h.line, h.hazard)
                for h in scan_integration_hazards(tmp_path, {})
            ]

        forward = scan()
        monkeypatch.setattr(value_flow_scan, "_collect_source_files", reversed_walk)
        backward = scan()
        assert forward == backward
        # Severity first, then file/line — the criticals lead. (#2852)
        assert [r for r, _, _, _ in forward][:3] == ["critical"] * 3
        assert [f for r, f, _, _ in forward if r == "critical"] == [
            "src/A.sol", "src/B.sol", "src/C.sol",
        ]


AAVE_V2_PLUS_V3_ADAPTER_SOL = """\
pragma solidity ^0.8.0;
import {ILendingPool} from "@aave/protocol-v2/contracts/ILendingPool.sol";
import {IPoolAddressesProvider} from "@aave/core-v3/contracts/IPoolAddressesProvider.sol";
contract MigrationAdapter {
    function executeOperation(address a, uint256 amt, uint256 fee, address initiator, bytes calldata p)
        external returns (bool) {
        return true; // no msg.sender / initiator validation
    }
}
"""


class TestMalformedScopeDegrades:
    def test_null_scope_entry_does_not_abort_the_phase(self, tmp_path):
        # A hand-written / partially-filled scope.json — `{"outOfScope": [null]}`,
        # which the CLI happily loads — put a non-str into `startswith` and the
        # whole phase died with `TypeError: startswith first arg must be str`, so
        # no integration-hazards.json was written at all. Malformed scope input
        # must degrade (ignore the junk entry), never raise. (#3066)
        (tmp_path / "src").mkdir()
        (tmp_path / "src" / "B.sol").write_text(AAVE_FLASHLOAN_SOL)
        result = run_integration_packs_scan(
            tmp_path, {"inScope": ["src/", None], "outOfScope": [None, 7]},
        )
        assert result["summary"]["total"] >= 1

    def test_explicit_null_scope_keys_do_not_abort_the_phase(self, tmp_path):
        # Same shape one level up: `{"inScope": null, "outOfScope": null}` is a
        # present key, not an absent one, so a `get(k, [])` default would still
        # iterate None. (#3066)
        (tmp_path / "src").mkdir()
        (tmp_path / "src" / "B.sol").write_text(AAVE_FLASHLOAN_SOL)
        result = run_integration_packs_scan(
            tmp_path, {"inScope": None, "outOfScope": None},
        )
        assert result["summary"]["total"] >= 1


class TestSameProtocolVersionDedup:
    def test_aave_v2_and_v3_do_not_double_report_one_callsite(self, tmp_path):
        # The dedup key carried the pack VERSION, so a migration adapter that
        # imports both `ILendingPool` (v2) and `IPoolAddressesProvider` (v3)
        # emitted the identical `executeOperation` critical twice at the same
        # file:line — `summary.total`/`critical` said 2 and the report listed the
        # same bug twice, which reads to an auditor as two distinct findings.
        # (#3067)
        (tmp_path / "src").mkdir()
        (tmp_path / "src" / "M.sol").write_text(AAVE_V2_PLUS_V3_ADAPTER_SOL)
        result = run_integration_packs_scan(tmp_path, {})
        assert result["summary"]["total"] == 1
        assert result["summary"]["critical"] == 1
        (hazard,) = result["integrationHazards"]
        assert hazard["protocol"] == "aave"
        # The one hazard names both candidate versions — which pack this
        # callsite belongs to is not decidable from the source. (#3067)
        assert hazard["version"] == "v2/v3"

    def test_distinct_hazards_at_one_line_are_still_separate(self, tmp_path):
        # The collapse must only merge packs whose hazard text is identical; two
        # genuinely different hazards must not fold into one. (#3067)
        (tmp_path / "src").mkdir()
        (tmp_path / "src" / "P.sol").write_text(UNIV3_UNGUARDED_SOL)
        hz = scan_integration_hazards(tmp_path, {})
        assert len({h.hazard for h in hz}) == len(hz)


class TestDetectedIntegrationsSurvive:
    def test_guarded_integration_still_reported_as_composed_with(self, tmp_path):
        # `summary.protocols` was derived from the hazard list, so a contract
        # that reads Uniswap-v3 prices *correctly* via `pool.observe(...)` — no
        # slot0, no callback — produced `protocols == []`, i.e. the artifact
        # stated the target composes with nothing, while `detect_integrations`
        # on the same source returns [("uniswap", "v3")]. Downstream
        # composability/threat-model consumers saw no Uniswap dependency at
        # all. (#3068)
        (tmp_path / "src").mkdir()
        (tmp_path / "src" / "P.sol").write_text(UNIV3_GUARDED_SOL)
        summary = run_integration_packs_scan(tmp_path, {})["summary"]
        assert summary["total"] == 0
        assert summary["protocols"] == ["uniswap-v3"]
        # The narrower "produced a hazard" view stays available separately, so
        # neither question needs the other's answer. (#3068)
        assert summary["hazardProtocols"] == []

    def test_scan_returns_integrations_alongside_hazards(self, tmp_path):
        # The pack set that decides applicability *is* the detected integration
        # set; a caller must be able to read it without re-walking the sources.
        # (#3068)
        (tmp_path / "src").mkdir()
        (tmp_path / "src" / "P.sol").write_text(UNIV3_GUARDED_SOL)
        integrations, hazards = scan_integrations_and_hazards(tmp_path, {})
        assert integrations == [("uniswap", "v3")]
        assert hazards == []

    def test_no_integration_reports_no_protocols(self, tmp_path):
        # Deriving protocols from the packs must not fabricate a dependency on a
        # repo where no detect token appears anywhere. (#3068)
        (tmp_path / "src").mkdir()
        (tmp_path / "src" / "A.sol").write_text("contract A { function f() external {} }\n")
        assert run_integration_packs_scan(tmp_path, {})["summary"]["protocols"] == []


LZ_V2_UNGUARDED_SOL = """\
pragma solidity ^0.8.22;
import { OFTCore } from "@layerzerolabs/oft-evm/contracts/OFTCore.sol";
import { ILayerZeroEndpointV2 } from "@layerzerolabs/lz-evm-protocol-v2/contracts/interfaces/ILayerZeroEndpointV2.sol";
contract Bridge is OFTCore {
    function lzReceive(
        Origin calldata _origin,
        bytes32 _guid,
        bytes calldata _message,
        address _executor,
        bytes calldata _extraData
    ) external payable {
        _lzReceive(_origin, _guid, _message, _executor, _extraData);
    }
}
"""

LZ_V2_GUARDED_SOL = """\
pragma solidity ^0.8.22;
import { OAppReceiver } from "@layerzerolabs/oapp-evm/contracts/oapp/OAppReceiver.sol";
contract Good is OAppReceiver {
    function lzReceive(
        Origin calldata _origin,
        bytes32 _guid,
        bytes calldata _message,
        address _executor,
        bytes calldata _extraData
    ) public payable virtual {
        if (address(endpoint) != msg.sender) revert OnlyEndpoint(msg.sender);
        _lzReceive(_origin, _guid, _message, _executor, _extraData);
    }
}
"""

# The idiomatic OApp: the endpoint-authenticated `lzReceive` is inherited and
# only the internal `_lzReceive` is overridden. Nothing to flag — but the target
# still composes with LayerZero and must be REPORTED as composing with it.
LZ_V2_INHERITED_SOL = """\
pragma solidity ^0.8.22;
import { OFTCoreUpgradeable } from "@layerzerolabs/oft-evm-upgradeable/contracts/oft/OFTCoreUpgradeable.sol";
interface ILayerZeroReceiver {
    function lzReceive(Origin calldata o, bytes32 g, bytes calldata m, address e, bytes calldata x) external payable;
}
contract Dest is OFTCoreUpgradeable {
    function _lzReceive(Origin calldata o, bytes32 g, bytes calldata m, address e, bytes calldata x) internal override {}
}
"""

# LayerZero **v1**: `@layerzerolabs/solidity-examples`, `NonblockingLzApp`, no
# `Origin`/`ILayerZeroEndpointV2` anywhere. The v2 pack must not claim it.
LZ_V1_SOL = """\
pragma solidity 0.8.4;
import "@layerzerolabs/solidity-examples/contracts/lzApp/NonblockingLzApp.sol";
contract Old is NonblockingLzApp {
    function _nonblockingLzReceive(uint16 s, bytes memory a, uint64 n, bytes memory p) internal override {}
}
"""

LZ_V2_COMPOSER_SOL = """\
pragma solidity ^0.8.22;
import { IOAppComposer } from "@layerzerolabs/oapp-evm/contracts/oapp/interfaces/IOAppComposer.sol";
contract Comp is IOAppComposer {
    function lzCompose(address _from, bytes32 _guid, bytes calldata _message, address, bytes calldata)
        external payable {
        _handle(_message);
    }
}
"""


class TestLayerZeroV2Pack3838:
    """There was no LayerZero pack in `_PACKS` at all.

    A target built entirely on LayerZero v2 OFT/OApp — `lib/layerzero-v2` and
    `lib/devtools` vendored as submodules, every bridged token an
    `OFTCore`/`OFTAdapter` subclass — reported "found 0 integrations, 0
    integration hazards". Not a narrow detector staying quiet: naming what the
    target composes with is this pass's whole job, and it named nothing about
    the target's largest external dependency. (#3838)
    """

    def _write(self, tmp_path, src):
        (tmp_path / "src").mkdir()
        (tmp_path / "src" / "C.sol").write_text(src)

    def test_the_integration_is_reported(self, tmp_path):
        self._write(tmp_path, LZ_V2_INHERITED_SOL)
        summary = run_integration_packs_scan(tmp_path, {})["summary"]
        assert summary["protocols"] == ["layerzero-v2"]

    def test_an_unauthenticated_lzreceive_override_is_critical(self, tmp_path):
        self._write(tmp_path, LZ_V2_UNGUARDED_SOL)
        (hazard,) = run_integration_packs_scan(tmp_path, {})["integrationHazards"]
        assert hazard["protocol"] == "layerzero"
        assert hazard["version"] == "v2"
        assert hazard["risk"] == "critical"
        assert hazard["guardFound"] is False
        assert "lzReceive" in hazard["hazard"]

    def test_the_base_contracts_own_check_spelling_counts_as_a_guard(self, tmp_path):
        # `OAppReceiver` writes `if (address(endpoint) != msg.sender) revert
        # OnlyEndpoint(...)` — msg.sender on the RIGHT, which the shared
        # `_CALLER_CHECK` cannot see. An override that copies the base's own
        # spelling is correctly guarded and must not read as unauthenticated.
        self._write(tmp_path, LZ_V2_GUARDED_SOL)
        (hazard,) = run_integration_packs_scan(tmp_path, {})["integrationHazards"]
        assert hazard["guardFound"] is True
        assert hazard["risk"] == "low"

    def test_inheriting_the_authenticated_entrypoint_is_no_hazard(self, tmp_path):
        # The idiomatic OApp overrides only `_lzReceive`; the interface's
        # bodiless `lzReceive` declaration is an ABI, not an implementation.
        self._write(tmp_path, LZ_V2_INHERITED_SOL)
        assert run_integration_packs_scan(tmp_path, {})["integrationHazards"] == []

    def test_an_unauthenticated_lzcompose_is_critical(self, tmp_path):
        self._write(tmp_path, LZ_V2_COMPOSER_SOL)
        (hazard,) = run_integration_packs_scan(tmp_path, {})["integrationHazards"]
        assert "lzCompose" in hazard["hazard"]
        assert hazard["risk"] == "critical"

    def test_a_v1_target_is_not_reported_as_v2(self, tmp_path):
        # Every detect token is one v1 does not have, so the pack cannot
        # mislabel a `NonblockingLzApp` target's version. (v1 remains
        # uncovered; that is a gap, not a wrong answer.)
        self._write(tmp_path, LZ_V1_SOL)
        assert detect_integrations(LZ_V1_SOL) == []
        assert run_integration_packs_scan(tmp_path, {})["summary"]["protocols"] == []


def test_container_rooted_scope_survives_a_per_root_run(tmp_path):
    """#3742 -- a multi-root engagement's scope.json is rooted at the container
    (``accounts-v2/src/Foo.sol``) while the build-dependent tools must run per
    root, so ``rel`` reads ``src/Foo.sol``. Every ``startswith`` prefix test was
    false for every entry, the walk kept zero files, and the scan reported 0
    integrations on a target that imports IUniswapV3Pool.
    """
    root = tmp_path / "accounts-v2"
    (root / "src").mkdir(parents=True)
    (root / "src" / "Pricer.sol").write_text(UNIV3_UNGUARDED_SOL)

    container_scope = {
        "inScope": ["accounts-v2/src/Pricer.sol"],
        "outOfScope": ["accounts-v2/lib/", "lending-v2/test/"],
    }
    integrations, hazards = scan_integrations_and_hazards(root, container_scope)
    assert ("uniswap", "v3") in integrations
    assert hazards

    # A sibling root's entry must NOT admit this root's same-named file: the
    # rebase strips only the leading segment that IS this repo, never matches
    # by suffix across roots.
    sibling_only = {"inScope": ["lending-v2/src/Pricer.sol"]}
    assert scan_integrations_and_hazards(root, sibling_only) == ([], [])
