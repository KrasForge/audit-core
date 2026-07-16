"""Golden good/bad tests for the stuck-value ("sink with no drain") detector. (#1980)"""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.stuck_value_scan import (
    fold_into_static_analysis,
    scan_findings,
)

# ── BAD: credited value with no reachable outflow (must flag) ────────────────

BAD_MAPPING = """\
// LEND H-2: protocolReward accrues but no withdrawal function exists.
contract Fees {
    mapping(address => uint256) public protocolReward;

    function takeFee(address token, uint256 amount) external {
        uint256 fee = amount / 100;
        protocolReward[token] += fee;
    }
    // no function ever reads protocolReward to pay it out
}
"""

BAD_SCALAR = """\
contract Vault {
    uint256 public accumulatedFees;

    function charge(uint256 amt) external {
        accumulatedFees += amt;
    }
}
"""

BAD_MANUAL_INCREMENT = """\
contract Rewards {
    mapping(address => uint256) internal owedTo;

    function credit(address u, uint256 x) external {
        owedTo[u] = owedTo[u] + x;
    }
}
"""

# ── GOOD: an egress exists somewhere — must stay quiet ───────────────────────

GOOD_RESET_AND_TRANSFER = """\
contract Payouts {
    mapping(address => uint256) public rewards;

    function accrue(address u, uint256 x) external { rewards[u] += x; }

    function claim() external {
        uint256 amt = rewards[msg.sender];
        rewards[msg.sender] = 0;             // reset drain
        payable(msg.sender).transfer(amt);
    }
}
"""

GOOD_DECREMENT = """\
contract Escrow {
    mapping(address => uint256) public escrowed;
    function deposit(address u, uint256 x) external { escrowed[u] += x; }
    function release(address u, uint256 x) external { escrowed[u] -= x; }
}
"""

GOOD_DELETE = """\
contract Refunds {
    mapping(address => uint256) public refundOwed;
    function add(address u, uint256 x) external { refundOwed[u] += x; }
    function withdraw(address u) external {
        uint256 a = refundOwed[u];
        delete refundOwed[u];
        payable(u).transfer(a);
    }
}
"""

GOOD_TRANSFERRED_INLINE = """\
contract Direct {
    mapping(address => uint256) public feeOwed;
    function accrue(address u, uint256 x) external { feeOwed[u] += x; }
    // paid out in one statement that references feeOwed -> treated as a drain
    function pay(address u) external { token.transfer(u, feeOwed[u]); }
}
"""

GOOD_ACCUMULATOR = """\
contract MasterChef {
    // a per-share accumulator is monotonic by design, not a recoverable balance
    uint256 public accRewardPerShare;
    function update(uint256 x) external { accRewardPerShare += x; }
}
"""

GOOD_NON_VALUE_NAME = """\
contract Nonces {
    mapping(address => uint256) public nonces;   // not value-holding
    function bump(address u) external { nonces[u] += 1; }
}
"""

GOOD_NO_INFLOW = """\
contract ReadOnly {
    mapping(address => uint256) public rewards;   // never incremented
    function view_(address u) external view returns (uint256) { return rewards[u]; }
}
"""


def _flags(src: str) -> int:
    return len(scan_findings([("T.sol", src)]))


def test_bad_fixture_flags():
    assert _flags(BAD_MAPPING) >= 1
    assert _flags(BAD_SCALAR) >= 1
    assert _flags(BAD_MANUAL_INCREMENT) >= 1


def test_good_fixtures_quiet():
    for src in (
        GOOD_RESET_AND_TRANSFER, GOOD_DECREMENT, GOOD_DELETE,
        GOOD_TRANSFERRED_INLINE, GOOD_ACCUMULATOR, GOOD_NON_VALUE_NAME,
        GOOD_NO_INFLOW,
    ):
        assert _flags(src) == 0, src


def test_finding_shape_and_tag():
    findings = scan_findings([("Fees.sol", BAD_MAPPING)])
    f = findings[0]
    assert f.detector == "value-sink-no-drain"
    assert f.description.startswith("[stuck-value]")
    assert "protocolReward" in f.description
    assert f.confidence == "low"
    assert f.file == "Fees.sol"


def test_folds_into_static_analysis():
    findings = scan_findings([("Fees.sol", BAD_MAPPING)])
    data = fold_into_static_analysis(None, findings)
    assert data["runs"][-1]["tool"] == "stuck-value-scan"
    assert len(data["runs"][-1]["findings"]) >= 1


def test_malformed_input_does_not_crash():
    assert scan_findings(None) == []                      # type: ignore[arg-type]
    assert scan_findings([("only-one-element",)]) == []   # type: ignore[list-item]
    assert scan_findings([("T.sol", None)]) == []         # type: ignore[list-item]
    assert fold_into_static_analysis(None, [])["runs"][-1]["findings"] == []
    assert fold_into_static_analysis({"not": "runs"}, [])["runs"][-1]["tool"] == "stuck-value-scan"
