"""Golden fixtures for the L2 / rollup-semantics detector (l2-scan, #1715).

Each detector is gated on an L2-specific token, so the pass must fire on the
rollup-native bug and stay silent on both the safe variant and ordinary L1
Solidity (the zero-false-positive floor enforced by tests/test_evm_precision.py).
"""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.l2_scan import (
    find_l2_issues,
    scan_findings,
)


def _shapes(src: str) -> set[str]:
    return {i.shape for i in find_l2_issues([("T.sol", src)])}


# 1. Arbitrum L1->L2 aliasing: authenticates the L1 owner against raw msg.sender.
ALIAS_MISSING = """
contract L2Receiver {
    address public l1Owner;
    function setConfig(uint256 v) external {
        require(msg.sender == l1Owner, "not owner");
    }
}
"""
# Safe: the contract un-aliases before comparing.
ALIAS_HANDLED = """
import {AddressAliasHelper} from "./AddressAliasHelper.sol";
contract L2Receiver {
    address public l1Owner;
    function setConfig(uint256 v) external {
        require(AddressAliasHelper.undoL1ToL2Alias(msg.sender) == l1Owner);
    }
}
"""

# 2. OP-Stack: reads xDomainMessageSender with no messenger caller guard.
XDOMAIN_UNVALIDATED = """
contract L2Bridge {
    function finalizeDeposit(address to, uint256 amt) external {
        address from = ICrossDomainMessenger(msg.sender).xDomainMessageSender();
        _credit(from, to, amt);
    }
    function _credit(address a, address b, uint256 c) internal {}
}
"""
# Safe: requires the caller is the messenger first.
XDOMAIN_GUARDED = """
contract L2Bridge {
    address messenger;
    function finalizeDeposit(address to, uint256 amt) external {
        require(msg.sender == messenger, "not messenger");
        address from = ICrossDomainMessenger(messenger).xDomainMessageSender();
        _credit(from, to, amt);
    }
    function _credit(address a, address b, uint256 c) internal {}
}
"""
# Safe: guarded against an all-caps immutable MESSENGER (the common convention);
# the guard operand is matched case-insensitively so this is not false-flagged.
XDOMAIN_GUARDED_ALLCAPS = """
contract L2Bridge {
    ICrossDomainMessenger public immutable MESSENGER;
    function finalizeDeposit(address to, uint256 amt) external {
        require(msg.sender == address(MESSENGER), "not messenger");
        address from = MESSENGER.xDomainMessageSender();
        _credit(from, to, amt);
    }
    function _credit(address a, address b, uint256 c) internal {}
}
"""
# Safe: the `if (msg.sender != messenger) revert` custom-error idiom — as valid
# a caller guard as the require(==) form, so it must not be false-flagged.
XDOMAIN_GUARDED_NEQ = """
contract L2Bridge {
    address messenger;
    error NotMessenger();
    function finalizeDeposit(address to, uint256 amt) external {
        if (msg.sender != address(messenger)) revert NotMessenger();
        address from = ICrossDomainMessenger(messenger).xDomainMessageSender();
        _credit(from, to, amt);
    }
    function _credit(address a, address b, uint256 c) internal {}
}
"""
# Safe: guarded against the OP-Stack predeploy constant (dotted, all-caps).
XDOMAIN_GUARDED_PREDEPLOY = """
contract L2Bridge {
    function finalizeDeposit(address to, uint256 amt) external {
        require(msg.sender == Predeploys.L2_CROSS_DOMAIN_MESSENGER, "not messenger");
        address from =
            ICrossDomainMessenger(Predeploys.L2_CROSS_DOMAIN_MESSENGER).xDomainMessageSender();
        _credit(from, to, amt);
    }
    function _credit(address a, address b, uint256 c) internal {}
}
"""

# 3. Arbitrum unsafe retryable ticket.
RETRYABLE_UNSAFE = """
contract Sender {
    function send(address inbox, bytes calldata data) external {
        IInbox(inbox).unsafeCreateRetryableTicket(target, 0, 0, a, b, 0, 0, data);
    }
}
"""
# Safe: the checked variant.
RETRYABLE_SAFE = """
contract Sender {
    function send(address inbox, bytes calldata data) external payable {
        IInbox(inbox).createRetryableTicket{value: msg.value}(
            target, 0, maxSubmission, a, b, gasLimit, maxFee, data);
    }
}
"""

# 4. block.number as timing inside an L2-aware file (has an ArbSys/L1Block marker).
BLOCKNUM_TIMING = """
interface IArbSys { function arbBlockNumber() external view returns (uint256); }
contract Vesting {
    uint256 start;
    function elapsed() external view returns (uint256) { return block.number - start; }
}
"""
# Safe: same L2 file but timing uses block.timestamp.
BLOCKNUM_TIMESTAMP_OK = """
interface IArbSys { function arbBlockNumber() external view returns (uint256); }
contract Vesting {
    uint256 start;
    function elapsed() external view returns (uint256) { return block.timestamp - start; }
}
"""

# An ordinary L1 contract: block.number timing with NO L2 marker, and a plain
# owner check — nothing here is rollup-specific, so the pass must be silent.
PLAIN_L1 = """
contract Vault {
    address owner;
    uint256 lastBlock;
    function admin() external { require(msg.sender == owner); }
    function since() external view returns (uint256) { return block.number - lastBlock; }
}
"""


class TestFires:
    def test_alias_missing(self):
        assert "l2-alias-check-missing" in _shapes(ALIAS_MISSING)

    def test_xdomain_unvalidated(self):
        assert "l2-xdomain-sender-unvalidated" in _shapes(XDOMAIN_UNVALIDATED)

    def test_retryable_unsafe(self):
        assert "l2-retryable-unsafe" in _shapes(RETRYABLE_UNSAFE)

    def test_block_number_timing(self):
        assert "l2-block-number-timing" in _shapes(BLOCKNUM_TIMING)


class TestQuiet:
    def test_alias_handled(self):
        assert "l2-alias-check-missing" not in _shapes(ALIAS_HANDLED)

    def test_xdomain_guarded(self):
        assert "l2-xdomain-sender-unvalidated" not in _shapes(XDOMAIN_GUARDED)

    def test_xdomain_guarded_allcaps_immutable(self):
        # msg.sender == address(MESSENGER) is a real guard (all-caps convention).
        assert "l2-xdomain-sender-unvalidated" not in _shapes(XDOMAIN_GUARDED_ALLCAPS)

    def test_xdomain_guarded_predeploy_constant(self):
        # msg.sender == Predeploys.L2_CROSS_DOMAIN_MESSENGER is a real guard.
        assert "l2-xdomain-sender-unvalidated" not in _shapes(XDOMAIN_GUARDED_PREDEPLOY)

    def test_xdomain_guarded_neq_revert(self):
        # `if (msg.sender != messenger) revert` is a real guard, same as `==`.
        assert "l2-xdomain-sender-unvalidated" not in _shapes(XDOMAIN_GUARDED_NEQ)

    def test_retryable_safe(self):
        assert "l2-retryable-unsafe" not in _shapes(RETRYABLE_SAFE)

    def test_block_timestamp_ok(self):
        assert "l2-block-number-timing" not in _shapes(BLOCKNUM_TIMESTAMP_OK)

    def test_plain_l1_is_silent(self):
        # No L2 marker anywhere -> the whole pass stays quiet.
        assert _shapes(PLAIN_L1) == set()


class TestWiring:
    def test_scan_findings_severity_and_tag(self):
        findings = scan_findings([("T.sol", ALIAS_MISSING)])
        f = next(f for f in findings if f.detector == "l2-alias-check-missing")
        assert f.severity == "high"
        assert f.description.startswith("[l2-semantics]")
        assert f.file == "T.sol" and f.line > 0

    def test_comment_only_match_ignored(self):
        # The L2 token appears only in a comment -> stripped before matching.
        src = "// uses unsafeCreateRetryableTicket somewhere\ncontract C {}\n"
        assert scan_findings([("T.sol", src)]) == []
