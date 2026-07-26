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


# --- #1909: comment suppression, helper indirection, dead is_open branch ---

# Bad: the fill's ONLY order-binding reference (resolveOrder / order.recipient)
# lives in a comment; the live body never binds the filler bytes. The comment
# must not read as real order validation and suppress the finding.
COMMENT_ORDER_BINDING = """
contract CommentSettler is IDestinationSettler {
    mapping(bytes32 => bytes) public stored;
    function fill(bytes32 orderId, bytes calldata originData, bytes calldata fillerData)
        external
    {
        // real code should call resolveOrder(orderId) and check order.recipient
        stored[orderId] = fillerData;
    }
}
"""

# Bad: the deadline check lives only in a comment; the live body never enforces
# expiry. The commented block.timestamp / fillDeadline must not fake enforcement.
COMMENT_DEADLINE = """
struct OrderData { address token; uint32 fillDeadline; }
contract DeadlineSettler is IDestinationSettler {
    mapping(bytes32 => bytes) public stored;
    function fill(bytes32 orderId, bytes calldata originData, bytes calldata fillerData)
        external
    {
        // TODO enforce require(block.timestamp <= fillDeadline, "expired");
        stored[orderId] = fillerData;
    }
}
"""

# Good: order binding routed through a helper (`_bindToOrder`) with no literal
# order token at the call site, and repayment paid after binding — the helper
# indirection must not read as unvalidated / filler-controlled.
HELPER_ORDER_BINDING = """
contract HelperSettler is IDestinationSettler {
    function fill(bytes32 orderId, bytes calldata originData, bytes calldata fillerData)
        external
    {
        _bindToOrder(orderId, originData, fillerData);
        address to = abi.decode(fillerData, (address));
        IERC20(token).safeTransfer(to, amount);
    }
    function _bindToOrder(bytes32 id, bytes calldata a, bytes calldata b) internal {}
}
"""

# Good: expiry enforced through a helper (`_notExpired`) — no literal deadline /
# block.timestamp token in the body — must not read as a missing-deadline hazard.
HELPER_DEADLINE = """
struct OrderData { uint32 fillDeadline; }
contract ExpirySettler is IDestinationSettler {
    mapping(bytes32 => bytes) public stored;
    function fill(bytes32 orderId, bytes calldata originData, bytes calldata fillerData)
        external
    {
        require(_notExpired(orderId), "expired");
        _bindToOrder(orderId, originData);
        stored[orderId] = fillerData;
    }
    function _bindToOrder(bytes32 id, bytes calldata d) internal {}
    function _notExpired(bytes32 id) internal view returns (bool) {}
}
"""

# An open/resolve flow that references originData in its body but enforces no
# deadline: detector 3 is scoped to fill only, so this must stay quiet (the old
# `is_open` disjunct is gone).
OPEN_WITH_ORIGIN_DATA = """
struct OrderData { uint32 openDeadline; }
contract OpenSettler is IOriginSettler {
    mapping(bytes32 => bytes) public stored;
    function resolve(bytes32 orderId, bytes calldata originData) external {
        stored[orderId] = originData;
    }
}
"""


def test_comment_only_order_binding_does_not_suppress_filler_data():
    # #1909: order-binding tokens inside a comment must not suppress the finding.
    assert "unvalidated-filler-data" in _shapes(COMMENT_ORDER_BINDING)


def test_comment_only_deadline_does_not_suppress_missing_deadline():
    # #1909: a deadline check that exists only in a comment is not enforcement.
    assert "missing-deadline-enforcement" in _shapes(COMMENT_DEADLINE)


def test_helper_order_binding_not_flagged():
    # #1909: order binding via a helper call is real validation — no FP.
    assert _shapes(HELPER_ORDER_BINDING) == set()


def test_helper_deadline_enforcement_not_flagged():
    # #1909: expiry via a helper (`_notExpired`) is enforcement — no deadline FP.
    assert "missing-deadline-enforcement" not in _shapes(HELPER_DEADLINE)


def test_open_flow_with_origin_data_not_flagged_for_deadline():
    # #1909: detector 3 is scoped to fill; an open/resolve body with originData
    # but no deadline must not raise missing-deadline-enforcement.
    assert "missing-deadline-enforcement" not in _shapes(OPEN_WITH_ORIGIN_DATA)


# --- #2605: real consumed-order map names, and a checked orderId ---

# Good: settle is replay-guarded by a consumed-order map named `settledOrders`
# (not the bare `settled` the old literal alternatives required) via an
# `if (...) revert` rather than `require(!...)`.
NAMED_CONSUMED_MAP = """
contract NamedMapSettler is IDestinationSettler {
    mapping(bytes32 => bool) public settledOrders;

    function settle(bytes32 orderId, bytes calldata attestation) external {
        if (settledOrders[orderId]) revert AlreadySettled();
        settledOrders[orderId] = true;
        oracle.verify(orderId, attestation);
        _release(orderId);
    }

    function _release(bytes32 orderId) internal {}
}
"""

# Good: same shape with a `usedOrders` map on a `finalizeOrder` settlement.
USED_ORDERS_MAP = """
contract UsedMapSettler is IDestinationSettler {
    mapping(bytes32 => bool) public usedOrders;

    function finalizeOrder(bytes32 orderId, bytes calldata proof) external {
        if (usedOrders[orderId]) revert Replayed();
        usedOrders[orderId] = true;
        attestationVerifier.verify(orderId, proof);
    }
}
"""

# Good: the settlement binds the attestation to the order by comparing ids.
ORDER_ID_COMPARED = """
contract BoundSettler is IDestinationSettler {
    function settle(bytes32 orderId, bytes32 attestedId, bytes calldata proof)
        external
    {
        require(orderId == attestedId, "wrong order");
        oracle.verify(proof);
    }
}
"""


def test_named_consumed_order_map_is_replay_binding():
    # #2605: a consumed-order map named `settledOrders` (guarded with
    # `if (...) revert`, not `require(!...)`) is real replay protection, but the
    # literal `settled[` alternative missed it and the settler was still flagged
    # unbound-settlement-oracle at HIGH — a HIGH false alarm on correct code.
    assert "unbound-settlement-oracle" not in _shapes(NAMED_CONSUMED_MAP)


def test_used_orders_map_is_replay_binding():
    # #2605: same miss for `usedOrders[orderId]` on a finalizeOrder settlement.
    assert "unbound-settlement-oracle" not in _shapes(USED_ORDERS_MAP)


def test_compared_order_id_is_replay_binding():
    # #2605: `orderId` is named by the rationale as one of the bindings, but the
    # regex never recognised it; an attestation compared against the order id is
    # bound to that order and must not be reported as unbound.
    assert "unbound-settlement-oracle" not in _shapes(ORDER_ID_COMPARED)


def test_bare_order_id_mention_is_not_replay_binding():
    # #2605: recognising `orderId` must stay a *check* — the BAD settler only
    # passes it along (`_release(orderId)`) with no guard at all, so widening the
    # binding set must not turn a real HIGH into a false negative.
    assert "unbound-settlement-oracle" in _shapes(BAD)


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


def test_data_write_keyed_by_order_id_is_not_replay_binding():
    """Storing something under the order id is a data write, not a guard.

    Widening the replay-binding rule to a bare `[orderId]` (#2605) also matched
    `orderData[orderId] = attestation`, silencing the labeled
    `intent_settle_oracle` benchmark case — which is precisely the bug this
    detector exists for: the attestation is verified but never bound to the
    order, so an attestation for order A settles order B. Only a map whose
    *name* carries the consumed-order sense, or an explicit comparison, counts.
    """
    src = """
contract OS is IOriginSettler {
    mapping(bytes32 => bytes) public orderData;
    function settle(bytes32 orderId, bytes calldata attestation) external {
        settlementOracle.verify(attestation);
        orderData[orderId] = attestation;
    }
}
"""
    assert "unbound-settlement-oracle" in _shapes(src)


def test_named_consumed_order_map_still_silences():
    """The control for the #2605 widening: a real settler's replay guard."""
    src = """
contract OS is IOriginSettler {
    mapping(bytes32 => bool) public settledOrders;
    function settle(bytes32 orderId, bytes calldata attestation) external {
        if (settledOrders[orderId]) revert AlreadySettled();
        settledOrders[orderId] = true;
        settlementOracle.verify(attestation);
    }
}
"""
    assert "unbound-settlement-oracle" not in _shapes(src)
