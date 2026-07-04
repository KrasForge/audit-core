"""Golden fixtures for the cross-chain / bridge detectors (#388)."""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.bridge_scan import find_bridge_issues

UNTRUSTED = """
contract App is OApp {
    function _lzReceive(Origin calldata origin, bytes calldata message) internal override {
        (address to, uint256 amount) = abi.decode(message, (address, uint256));
        _mint(to, amount);
    }
}
"""

TRUSTED = """
contract App is OApp {
    function _lzReceive(Origin calldata origin, bytes calldata message) internal override {
        _getPeerOrRevert(origin.srcEid);
        (address to, uint256 amount) = abi.decode(message, (address, uint256));
        try this.process(to, amount) {} catch {}
    }
}
"""

BLOCKING = """
contract App is OApp {
    function lzReceive(uint16 srcChainId, bytes calldata path, bytes calldata payload) external {
        require(trustedRemote[srcChainId].length != 0, "untrusted");
        (address to, uint256 amount) = abi.decode(payload, (address, uint256));
        _mint(to, amount);
    }
}
"""

# Not a cross-chain file.
NOT_XCHAIN = """
contract Token {
    function transfer(address to, uint256 amount) external { balances[to] += amount; }
}
"""


def _shapes(src: str) -> set[str]:
    return {i.shape for i in find_bridge_issues([("B.sol", src)])}


def test_untrusted_remote_flagged():
    assert "untrusted-remote" in _shapes(UNTRUSTED)


def test_trusted_remote_quiet():
    shapes = _shapes(TRUSTED)
    assert "untrusted-remote" not in shapes
    # TRUSTED uses try/catch, so it is not a blocking receive either
    assert "blocking-receive" not in shapes


def test_blocking_receive_flagged():
    # BLOCKING checks the remote but has no failure isolation
    shapes = _shapes(BLOCKING)
    assert "blocking-receive" in shapes
    assert "untrusted-remote" not in shapes


def test_non_xchain_ignored():
    assert _shapes(NOT_XCHAIN) == set()
