"""Token-compatibility matrix: behavioural selection + a four-state verdict. (#3302)

The matrix used to select functions by a sixteen-name allowlist, so a protocol
whose value-moving functions are named anything else reported
``functionsAnalysed: 0`` — every unsafe count zero *by construction*, read
downstream as "no token-compatibility risk". Measured over the 102 Web3Bugs
targets that emptied the matrix on 10 of them outright and halved the median
function count (6 → 30.5) on the rest.

The reference shape here is Connext NXTP, whose entire purpose is custodying
arbitrary ERC20s through `addLiquidity` / `prepare` / `fulfill` with the actual
transfers hidden behind `LibAsset` / `LibERC20` helpers.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from audit_core.phases.p1_fingerprinting.composability_detectors import (
    _token_compat_summary,
    find_token_compatibility_gaps,
)
from audit_core.phases.p1_fingerprinting.value_flow_scan import (
    _scan_token_compatibility,
    _value_movement,
)

CONNEXT = """
contract TransactionManager {
  function addLiquidity(uint256 amount, address assetId) external payable {
    require(amount > 0, "#AL:001");
    LibAsset.transferFromERC20(assetId, msg.sender, address(this), amount);
    routerBalances[msg.sender][assetId] += amount;
  }

  function prepare(PrepareArgs calldata args) external payable returns (bytes32) {
    LibAsset.transferFromERC20(
      args.invariantData.sendingAssetId, msg.sender, address(this), args.amount
    );
    return keccak256(abi.encode(args));
  }

  function fulfill(FulfillArgs calldata args) external returns (bytes32) {
    LibAsset.transferAsset(
      args.txData.receivingAssetId, payable(args.txData.receiving), toSend
    );
    return args.txData.transactionId;
  }

  function setRouterStatus(address router, bool approved) external onlyOwner {
    approvedRouters[router] = approved;
  }

  function transferOwnership(address newOwner) external onlyOwner {
    owner = newOwner;
  }
}
"""


def _by_name(entries: list) -> dict:
    return {e.function: e for e in entries}


class TestBehaviouralSelection:
    def test_connext_shaped_functions_are_analysed(self) -> None:
        """The acceptance case: functionsAnalysed > 0 on a target whose
        value-moving functions match none of the old sixteen names."""
        entries = _scan_token_compatibility(CONNEXT, "contracts/TransactionManager.sol")
        assert len(entries) == 3
        assert set(_by_name(entries)) == {"addLiquidity", "prepare", "fulfill"}

    def test_non_value_functions_stay_out(self) -> None:
        """Widening selection must not enrol every function: an admin setter has
        no value movement, and `transferOwnership` only *reads* like one."""
        names = set(_by_name(_scan_token_compatibility(CONNEXT, "x.sol")))
        assert "setRouterStatus" not in names
        assert "transferOwnership" not in names

    def test_old_name_allowlist_still_selects(self) -> None:
        """A `deposit` that delegates everything is still surfaced — as
        undetermined, which is the point, rather than dropped."""
        src = """
        contract V {
          function deposit(uint256 a) external { _accountFor(a); }
        }
        """
        entries = _scan_token_compatibility(src, "V.sol")
        assert [e.function for e in entries] == ["deposit"]
        assert entries[0].selectedBy == "name"

    def test_direct_erc20_call_selects(self) -> None:
        src = """
        contract P {
          function settleRound(address t, uint256 a) external {
            IERC20(t).transfer(msg.sender, a);
          }
        }
        """
        entries = _scan_token_compatibility(src, "P.sol")
        assert [e.function for e in entries] == ["settleRound"]
        assert entries[0].selectedBy == "movesValue"


class TestFourStateVerdict:
    def test_fee_on_transfer_flagged_on_the_inbound_pull(self) -> None:
        """Connext M-01: `addLiquidity` / sending-side `prepare` credit the
        nominal amount after a pull with no balance delta."""
        e = _by_name(_scan_token_compatibility(CONNEXT, "x.sol"))
        assert e["addLiquidity"].feeOnTransfer.status == "unsafe"
        assert e["prepare"].feeOnTransfer.status == "unsafe"

    def test_no_return_is_undetermined_behind_the_helper(self) -> None:
        """Connext M-03: whether the return value is honoured is decided inside
        `LibERC20.wrapCall`, not here — that is `unknown`, not `safe`."""
        e = _by_name(_scan_token_compatibility(CONNEXT, "x.sol"))
        check = e["fulfill"].noReturnTransfer
        assert check.status == "unknown"
        assert check.safe is False
        assert "LibAsset.transferAsset" in check.pattern

    def test_indirect_calls_are_named(self) -> None:
        e = _by_name(_scan_token_compatibility(CONNEXT, "x.sol"))
        assert e["addLiquidity"].indirectCalls == ["LibAsset.transferFromERC20"]

    def test_absent_hazard_is_not_applicable_not_safe(self) -> None:
        """A function that scales no decimals has not *handled* zero-decimal
        tokens; the dimension simply does not apply."""
        src = """
        contract P {
          function settleRound(address t, uint256 a) external {
            IERC20(t).transfer(msg.sender, a);
          }
        }
        """
        entry = _scan_token_compatibility(src, "P.sol")[0]
        assert entry.zeroDecimals.status == "notApplicable"
        assert entry.zeroDecimals.safe is False

    def test_handled_hazard_is_safe(self) -> None:
        src = """
        contract P {
          function settleRound(address t, uint256 a) external nonReentrant {
            uint256 balanceBefore = IERC20(t).balanceOf(address(this));
            IERC20(t).safeTransferFrom(msg.sender, address(this), a);
            uint256 balanceAfter = IERC20(t).balanceOf(address(this));
          }
        }
        """
        entry = _scan_token_compatibility(src, "P.sol")[0]
        assert entry.feeOnTransfer.status == "safe"
        assert entry.feeOnTransfer.safe is True
        assert entry.noReturnTransfer.status == "safe"
        assert entry.erc777Callback.status == "safe"


class TestSummaryDistinguishesEmptyFromClean:
    def test_empty_matrix_says_nothing_was_examined(self) -> None:
        summary = _token_compat_summary([])
        assert summary["examined"] is False
        assert "nothing was examined" in summary["coverage"]
        assert summary["undetermined"] == 0

    def test_populated_matrix_reports_examined(self) -> None:
        entries = _scan_token_compatibility(CONNEXT, "x.sol")
        summary = _token_compat_summary(entries)
        assert summary["examined"] is True
        assert summary["undetermined"] == 3
        assert summary["unsafeCounts"]["feeOnTransfer"] == 2
        assert summary["unknownCounts"]["noReturnTransfer"] == 3

    def test_unknown_is_not_counted_as_unsafe(self) -> None:
        """The two must not be conflated in either direction: an undecidable
        dimension is neither a finding nor a clean bill."""
        entries = _scan_token_compatibility(CONNEXT, "x.sol")
        s = _token_compat_summary(entries)
        for check in s["unsafeCounts"]:
            total = (
                s["safeCounts"][check] + s["unsafeCounts"][check]
                + s["unknownCounts"][check] + s["notApplicableCounts"][check]
            )
            assert total == len(entries), check


class TestGapCorrelation:
    def test_undetermined_reported_separately_from_dangerous(self) -> None:
        entries = _scan_token_compatibility(CONNEXT, "contracts/TM.sol")
        matrix = {
            "tokenCompatibilityMatrix": [
                {
                    "function": e.function,
                    "file": e.file,
                    "feeOnTransfer": {
                        "safe": e.feeOnTransfer.safe,
                        "status": e.feeOnTransfer.status,
                    },
                    "rebasing": {
                        "safe": e.rebasing.safe, "status": e.rebasing.status,
                    },
                    "erc777Callback": {
                        "safe": e.erc777Callback.safe,
                        "status": e.erc777Callback.status,
                    },
                }
                for e in entries
            ]
        }
        gaps = {g["function"]: g for g in find_token_compatibility_gaps(matrix, {})}
        assert "feeOnTransfer" in gaps["addLiquidity"]["dangerousProperties"]
        assert "feeOnTransfer" in gaps["fulfill"]["undeterminedProperties"]
        assert "feeOnTransfer" not in gaps["fulfill"]["dangerousProperties"]

    def test_legacy_rows_without_status_still_score(self) -> None:
        """A pre-#3302 artifact carries only `safe`; `safe=False` keeps meaning
        `unsafe`, the one thing the bool could express."""
        matrix = {
            "tokenCompatibilityMatrix": [
                {
                    "function": "deposit", "file": "V.sol",
                    "feeOnTransfer": {"safe": False},
                    "rebasing": {"safe": True},
                    "erc777Callback": {"safe": True},
                }
            ]
        }
        gaps = find_token_compatibility_gaps(matrix, {})
        assert gaps[0]["dangerousProperties"] == ["feeOnTransfer"]
        assert gaps[0]["undeterminedProperties"] == []


class TestValueMovementClassifier:
    def test_ownership_transfer_is_not_value_movement(self) -> None:
        assert _value_movement("owner = newOwner; emit OwnershipTransferred();").any is False
        assert _value_movement("_transferOwnership(newOwner);").any is False

    def test_native_send_counts(self) -> None:
        m = _value_movement('(bool ok, ) = payable(to).call{value: amt}("");')
        assert m.native is True
        assert m.sends_out is True

    def test_pull_detected_through_a_helper(self) -> None:
        m = _value_movement("LibAsset.transferFromERC20(t, msg.sender, address(this), a);")
        assert m.pulls_in is True
        assert m.indirect == ("LibAsset.transferFromERC20",)


class TestMixedRawAndWrappedTransfer:
    """A body holding both a raw and a SafeERC20 transfer is not safe. (#3707)

    The `noReturnTransfer` verdict was decided by "does a safe wrapper appear
    anywhere in this body", checked before the raw-transfer arm, so the
    `if (useTransfer) token.transfer(...) else token.safeTransfer(...)` two-way
    branch scored `safe` on the wrapper in the else arm while the taken arm
    discarded the boolean. Whitechain Bridge's `_executeTokenTransfer` /
    `_executeTokenTransferFrom` are that shape, and every caller defers the whole
    dimension to them, so the raw arm read as clean through the indirection.
    """

    BRANCHED = """
    contract Bridge {
      function _executeTokenTransfer(bool useTransfer, bytes32 t, address to, uint256 amount) private {
        if (useTransfer) {
          IERC20Upgradeable(address(uint160(uint256(t)))).transfer({ to: to, amount: amount });
        } else {
          IERC20Upgradeable(address(uint160(uint256(t)))).safeTransfer({ to: to, value: amount });
        }
      }

      function _executeTokenTransferFrom(bool useTransfer, bytes32 t, address from, address to, uint256 amount) private {
        if (useTransfer) {
          IERC20Upgradeable(address(uint160(uint256(t)))).transferFrom({ from: from, to: to, amount: amount });
        } else {
          IERC20Upgradeable(address(uint160(uint256(t)))).safeTransferFrom({ from: from, to: to, value: amount });
        }
      }

      function payOut(address t, address to, uint256 amount) external {
        IERC20(t).safeTransfer(to, amount);
      }
    }
    """

    def _rows(self) -> dict:
        return {e.function: e for e in _scan_token_compatibility(self.BRANCHED, "Bridge.sol")}

    def test_raw_arm_decides_the_verdict(self) -> None:
        rows = self._rows()
        for name in ("_executeTokenTransfer", "_executeTokenTransferFrom"):
            check = rows[name].noReturnTransfer
            assert check.status == "unsafe", name
            assert check.safe is False, name
            assert "raw" in check.pattern, name

    def test_wrapper_only_function_stays_safe(self) -> None:
        """The fix must not turn every `safeTransfer` into a finding."""
        check = self._rows()["payOut"].noReturnTransfer
        assert check.status == "safe"
        assert check.safe is True

    def test_counts_follow_the_verdicts(self) -> None:
        entries = _scan_token_compatibility(self.BRANCHED, "Bridge.sol")
        summary = _token_compat_summary(entries)
        assert summary["unsafeCounts"]["noReturnTransfer"] == 2
        assert summary["safeCounts"]["noReturnTransfer"] == 1
