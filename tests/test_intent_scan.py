"""Golden fixtures and wiring tests for the ERC-7683 intent-scan pass (#751)."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

from audit_core.cli import main
from audit_core.phases.p3_automated_triage.intent_scan import find_intent_issues

# Bad: fill consumes filler-supplied originData/fillerData with no order
# validation, never enforces the modelled fillDeadline, and pays out to a
# filler-decoded address; settle trusts an oracle with no replay binding.
BAD = """
struct OrderData {
    address settlementToken;
    uint256 amount;
    uint32 fillDeadline;
}

contract BadSettler is IDestinationSettler {
    IOracle public oracle;
    mapping(bytes32 => bool) public filled;

    function fill(bytes32 orderId, bytes calldata originData, bytes calldata fillerData)
        external
    {
        OrderData memory o = abi.decode(originData, (OrderData));
        address repaymentAddress = abi.decode(fillerData, (address));
        IERC20(o.settlementToken).transfer(repaymentAddress, o.amount);
    }

    function settle(bytes32 orderId, bytes calldata attestation) external {
        oracle.verify(attestation);
        _release(orderId);
    }

    function _release(bytes32 orderId) internal {}
}
"""

# Good: fill binds filler bytes to the resolved order, enforces the deadline,
# guards replay, and pays the resolved-order recipient; settle binds replay.
GOOD = """
contract GoodSettler is IDestinationSettler {
    IOracle public settlementOracle;
    mapping(bytes32 => bool) public filled;

    function fill(bytes32 orderId, bytes calldata originData, bytes calldata fillerData)
        external
    {
        ResolvedCrossChainOrder memory order = _resolveOrder(orderId, originData);
        require(keccak256(originData) == order.originDataHash, "order mismatch");
        require(block.timestamp <= order.fillDeadline, "fill deadline passed");
        require(!filled[orderId], "already filled");
        filled[orderId] = true;
        IERC20(order.settlementToken).safeTransfer(order.recipient, order.amount);
    }

    function settle(bytes32 orderId, bytes calldata attestation) external {
        require(!filled[orderId], "replayed");
        require(settlementOracle.verify(orderId, attestation), "bad attestation");
        filled[orderId] = true;
        _release(orderId);
    }

    function _resolveOrder(bytes32 orderId, bytes calldata originData)
        internal
        view
        returns (ResolvedCrossChainOrder memory)
    {}

    function _release(bytes32 orderId) internal {}
}
"""

# Bad: the fill carries an unrelated require and a keccak, but never binds the
# filler bytes to the resolved order (no resolve / orderId / order.* ). Those must
# not be mistaken for order validation. (#1070)
UNRELATED_GUARD = """
contract Settler is IDestinationSettler {
    function fill(bytes32 orderId, bytes calldata originData, bytes calldata fillerData)
        external
    {
        require(msg.sender == tx.origin, "no contracts");
        bytes32 h = keccak256(fillerData);
        OrderData memory o = abi.decode(originData, (OrderData));
        IERC20(o.settlementToken).transfer(o.recipient, o.amount);
    }
}
"""

# Not an intent/settlement contract at all.
NOT_INTENT = """
contract Token {
    function transfer(address to, uint256 a) external { bal[to] += a; }
}
"""


def _shapes(src: str) -> set[str]:
    return {i.shape for i in find_intent_issues([("S.sol", src)])}


def test_unvalidated_filler_data_flagged():
    assert "unvalidated-filler-data" in _shapes(BAD)


def test_unbound_settlement_oracle_flagged():
    assert "unbound-settlement-oracle" in _shapes(BAD)


def test_missing_deadline_enforcement_flagged():
    assert "missing-deadline-enforcement" in _shapes(BAD)


def test_filler_controlled_repayment_flagged():
    assert "filler-controlled-repayment" in _shapes(BAD)


def test_good_settler_quiet():
    assert _shapes(GOOD) == set()


def test_unrelated_require_keccak_not_order_binding():
    # #1070: an unrelated require / keccak is not order validation; both the
    # filler-data and repayment findings must still fire.
    shapes = _shapes(UNRELATED_GUARD)
    assert "unvalidated-filler-data" in shapes
    assert "filler-controlled-repayment" in shapes


def test_non_intent_ignored():
    assert _shapes(NOT_INTENT) == set()


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "Settler.sol").write_text(BAD)
    return repo


def test_cli_writes_static_analysis(tmp_path, monkeypatch):
    repo = _repo(tmp_path)
    out = tmp_path / "out"
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "intent-scan", str(repo), "--output-dir", str(out)])
    main()
    sa = json.loads(
        (out / "p3_automated_triage" / "static-analysis.json").read_text())
    run = next(r for r in sa["runs"] if r["tool"] == "intent-scan")
    assert any(f["detector"] == "unvalidated-filler-data" for f in run["findings"])


def test_mcp_tool_folds(tmp_path):
    from audit_core.mcp_server import intent_scan

    repo = _repo(tmp_path)
    out = tmp_path / "out"
    payload = asyncio.run(intent_scan(str(repo), str(out)))
    assert any(r["tool"] == "intent-scan" for r in payload["runs"])
