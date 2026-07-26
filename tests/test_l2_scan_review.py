"""Phase 3 l2-scan review regressions (#2604)."""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.l2_scan import (
    find_l2_issues,
    scan_findings,
)

# The vendored OP-Stack interface, verbatim: declarations only, no bodies.
XDOMAIN_INTERFACE = """
interface ICrossDomainMessenger {
    function xDomainMessageSender() external view returns (address);
}
"""
# The same name declared with a body — the messenger itself implementing the
# getter. Still a header, still not a consumption of the cross-domain sender.
XDOMAIN_IMPLEMENTED = """
contract L2CrossDomainMessenger {
    address internal _sender;
    function xDomainMessageSender() external view returns (address) {
        return _sender;
    }
}
"""
# An interface declaration *and* a real unguarded call in the same file.
XDOMAIN_IFACE_PLUS_CALL = """
interface ICrossDomainMessenger {
    function xDomainMessageSender() external view returns (address);
}
contract L2Bridge {
    function finalizeDeposit(address to, uint256 amt) external {
        address from = ICrossDomainMessenger(msg.sender).xDomainMessageSender();
        _credit(from, to, amt);
    }
    function _credit(address a, address b, uint256 c) internal {}
}
"""

# The vendored Arbitrum inbox interface: declares the unsafe creator, never uses it.
RETRYABLE_INTERFACE = """
interface IInbox {
    function unsafeCreateRetryableTicket(
        address to, uint256 l2CallValue, uint256 maxSubmissionCost,
        address excessFeeRefundAddress, address callValueRefundAddress,
        uint256 gasLimit, uint256 maxFeePerGas, bytes calldata data
    ) external payable returns (uint256);
}
"""
# The same interface plus a caller that actually invokes the unsafe creator.
RETRYABLE_IFACE_PLUS_CALL = RETRYABLE_INTERFACE + """
contract Sender {
    function send(address inbox, bytes calldata data) external {
        IInbox(inbox).unsafeCreateRetryableTicket(target, 0, 0, a, b, 0, 0, data);
    }
}
"""


def _shapes(src: str) -> set[str]:
    return {i.shape for i in find_l2_issues([("T.sol", src)])}


def test_bare_xdomain_interface_declaration_is_not_a_read():
    # `_XDOMAIN_READ` matched a function DECLARATION as well as a call, so a bare
    # vendored ICrossDomainMessenger interface — which by construction cannot
    # contain a msg.sender guard — produced a HIGH l2-xdomain-sender-unvalidated
    # finding whose snippet was literally the declaration. (#2604)
    assert find_l2_issues([("ICrossDomainMessenger.sol", XDOMAIN_INTERFACE)]) == []


def test_xdomain_getter_definition_is_not_a_read():
    # The messenger implementing its own getter is a header too, not a
    # consumption of the cross-domain sender for authentication. (#2604)
    assert "l2-xdomain-sender-unvalidated" not in _shapes(XDOMAIN_IMPLEMENTED)


def test_xdomain_call_still_fires_next_to_its_declaration():
    # Skipping declarations must not silence the real bug: the unguarded call in
    # the same file is still reported, anchored to the call line. (#2604)
    issues = [i for i in find_l2_issues([("T.sol", XDOMAIN_IFACE_PLUS_CALL)])
              if i.shape == "l2-xdomain-sender-unvalidated"]
    assert len(issues) == 1
    assert "ICrossDomainMessenger(msg.sender)" in issues[0].snippet


def test_bare_inbox_interface_declaration_is_not_a_use():
    # Same declaration-vs-call confusion in the retryable-ticket detector: the
    # vendored IInbox interface merely declares unsafeCreateRetryableTicket, so
    # flagging it reports a bug in code the target never calls. (#2604)
    assert find_l2_issues([("IInbox.sol", RETRYABLE_INTERFACE)]) == []


def test_unsafe_retryable_call_still_fires_next_to_its_declaration():
    # The call site is still reported once — the declaration is dropped, the use
    # is not. (#2604)
    findings = [f for f in scan_findings([("T.sol", RETRYABLE_IFACE_PLUS_CALL)])
                if f.detector == "l2-retryable-unsafe"]
    assert len(findings) == 1
    assert findings[0].severity == "medium"
