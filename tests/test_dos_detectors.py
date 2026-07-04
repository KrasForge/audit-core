"""Golden fixtures for the DoS / griefing detectors (#340)."""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.dos_scan import find_dos_issues

UNBOUNDED = """
contract Airdrop {
    address[] public recipients;
    mapping(address => uint256) public owed;

    function payout() external {
        for (uint256 i = 0; i < recipients.length; i++) {
            owed[recipients[i]] += 1;
        }
    }
}
"""

CALL_IN_LOOP = """
contract Distributor {
    address[] public winners;

    function distribute() external {
        for (uint256 i = 0; i < winners.length; i++) {
            payable(winners[i]).transfer(1 ether);
        }
    }
}
"""

LOWLEVEL_CALL_IN_LOOP = """
contract Batch {
    address[] internal targets;

    function ping() external {
        for (uint256 i = 0; i < targets.length; i++) {
            targets[i].call{value: 1}("");
        }
    }
}
"""

# Bounded loop over a calldata array the caller supplies each call: cost is
# paid by the caller, not a griefable shared array.
BOUNDED_CALLDATA = """
contract Safe {
    function sum(uint256[] calldata xs) external pure returns (uint256 s) {
        for (uint256 i = 0; i < xs.length; i++) {
            s += xs[i];
        }
    }
}
"""

# Pull-payment: no external call inside a loop, no state-array loop.
PULL_PAYMENT = """
contract Escrow {
    mapping(address => uint256) public credit;

    function withdraw() external {
        uint256 amount = credit[msg.sender];
        credit[msg.sender] = 0;
        payable(msg.sender).transfer(amount);
    }
}
"""


def _shapes(src: str) -> set[str]:
    return {i.shape for i in find_dos_issues([("C.sol", src)])}


def test_unbounded_state_loop_flagged():
    issues = find_dos_issues([("C.sol", UNBOUNDED)])
    assert any(i.shape == "unbounded-loop" for i in issues)
    hit = next(i for i in issues if i.shape == "unbounded-loop")
    assert "recipients" in hit.snippet


def test_transfer_in_loop_flagged():
    shapes = _shapes(CALL_IN_LOOP)
    assert "call-in-loop" in shapes
    # the loop is also unbounded over a state array
    assert "unbounded-loop" in shapes


def test_lowlevel_call_in_loop_flagged():
    assert "call-in-loop" in _shapes(LOWLEVEL_CALL_IN_LOOP)


def test_calldata_loop_not_flagged():
    # xs is a calldata parameter, not a growable state array
    assert "unbounded-loop" not in _shapes(BOUNDED_CALLDATA)


def test_pull_payment_clean():
    assert _shapes(PULL_PAYMENT) == set()


def test_call_in_loop_reported_once_when_nested():
    src = """
    contract Nested {
        address[] public a;
        address[] public b;
        function f() external {
            for (uint256 i = 0; i < a.length; i++) {
                for (uint256 j = 0; j < b.length; j++) {
                    payable(a[i]).transfer(1);
                }
            }
        }
    }
    """
    calls = [i for i in find_dos_issues([("N.sol", src)]) if i.shape == "call-in-loop"]
    assert len(calls) == 1
