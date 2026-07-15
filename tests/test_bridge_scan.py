"""Regression tests for bridge_scan comment/string stripping (issue #1910).

The cross-chain auth detectors scan raw source. Without stripping comments and
string literals first, a check token parked in a comment
("// TODO: add trustedRemote check") satisfies the auth regexes and suppresses
the High findings, a try/nonblocking token in a comment defeats the file-wide
isolation check, and a token inside a require error string mints/suppresses a
detection. These tests fail before `strip_noncode` is applied and pass after.
"""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.bridge_scan import (
    find_bridge_issues,
    scan_findings,
)


def _shapes(src: str) -> set[str]:
    return {i.shape for i in find_bridge_issues([("B.sol", src)])}


# -- comment tokens must not satisfy the auth checks -------------------------

# A trusted-remote token lives only in a comment; there is no real check.
UNTRUSTED_COMMENTED_CHECK = """
contract App is OApp {
    function _lzReceive(Origin calldata origin, bytes calldata message) internal override {
        // TODO: add trustedRemote check before minting
        (address to, uint256 amount) = abi.decode(message, (address, uint256));
        _mint(to, amount);
    }
}
"""

# origin.sender / onlyPeer only mentioned in a comment.
LZ_V2_COMMENTED_PEER = """
contract OApp2 {
    uint32 expectedEid;
    function _lzReceive(Origin calldata origin, bytes32 guid, bytes calldata message,
                        address executor, bytes calldata extraData) internal {
        require(origin.srcEid == expectedEid, "bad eid");
        // should also verify origin.sender / onlyPeer binding here
        (address to, uint256 amount) = abi.decode(message, (address, uint256));
        _mint(to, amount);
    }
}
"""

# CCIP allowlist token only in a comment.
CCIP_COMMENTED_ALLOWLIST = """
contract CcipApp {
    function _ccipReceive(Client.Any2EVMMessage memory message) internal {
        // FIXME: allowlist message.sourceChainSelector and sender
        (address to, uint256 amount) = abi.decode(message.data, (address, uint256));
        _mint(to, amount);
    }
}
"""

# Hyperlane onlyMailbox token only in a comment.
HYPERLANE_COMMENTED_AUTH = """
contract Recipient is IMessageRecipient {
    function handle(uint32 origin, bytes32 sender, bytes calldata body) external {
        // NOTE: onlyMailbox modifier + routers[origin] check still to do
        (address to, uint256 amount) = abi.decode(body, (address, uint256));
        _mint(to, amount);
    }
}
"""

# Wormhole emitter + replay tokens only in comments; the real body has none.
WORMHOLE_COMMENTED_GUARDS = """
contract WormholeApp {
    IWormhole wormhole;
    function receiveMessage(bytes memory encodedVM) external {
        (IWormhole.VM memory vm, bool valid, ) = wormhole.parseAndVerifyVM(encodedVM);
        require(valid, "invalid VAA");
        // TODO: check emitterChainId and emitterAddress, record consumedVAAs
        (address to, uint256 amount) = abi.decode(vm.payload, (address, uint256));
        _mint(to, amount);
    }
}
"""

# A blocking receive that checks the remote but has no isolation; a stray
# try/nonblocking token in a comment must not flip the file-wide isolation flag.
BLOCKING_COMMENTED_ISOLATION = """
contract App is OApp {
    // FIXME: migrate to a nonblocking queue with try/catch failure isolation
    function lzReceive(uint16 srcChainId, bytes calldata path, bytes calldata payload) external {
        require(trustedRemote[srcChainId].length != 0, "untrusted");
        (address to, uint256 amount) = abi.decode(payload, (address, uint256));
        _mint(to, amount);
    }
}
"""


def test_untrusted_remote_not_suppressed_by_comment():
    assert "untrusted-remote" in _shapes(UNTRUSTED_COMMENTED_CHECK)


def test_layerzero_peer_not_suppressed_by_comment():
    shapes = _shapes(LZ_V2_COMMENTED_PEER)
    assert "layerzero-unverified-peer" in shapes


def test_ccip_source_not_suppressed_by_comment():
    assert "ccip-unverified-source" in _shapes(CCIP_COMMENTED_ALLOWLIST)


def test_hyperlane_origin_not_suppressed_by_comment():
    assert "hyperlane-unverified-origin" in _shapes(HYPERLANE_COMMENTED_AUTH)


def test_wormhole_emitter_and_replay_not_suppressed_by_comment():
    shapes = _shapes(WORMHOLE_COMMENTED_GUARDS)
    assert "wormhole-unverified-emitter" in shapes
    assert "wormhole-vaa-replay" in shapes


def test_blocking_receive_not_suppressed_by_comment_isolation():
    shapes = _shapes(BLOCKING_COMMENTED_ISOLATION)
    assert "blocking-receive" in shapes
    # the require() is a real remote check, so untrusted-remote stays quiet
    assert "untrusted-remote" not in shapes


# -- string-literal tokens must not count as a real check --------------------

# The word trustedRemote appears only inside a require error message string.
UNTRUSTED_STRING_ONLY_TOKEN = """
contract App is OApp {
    function _lzReceive(Origin calldata origin, bytes calldata message) internal override {
        require(msg.sender != address(0), "trustedRemote not configured");
        (address to, uint256 amount) = abi.decode(message, (address, uint256));
        _mint(to, amount);
    }
}
"""


def test_untrusted_remote_not_suppressed_by_string_literal():
    assert "untrusted-remote" in _shapes(UNTRUSTED_STRING_ONLY_TOKEN)


# -- well-formed input is unchanged by the stripping -------------------------

# A real _getPeerOrRevert + try/catch stays quiet (behaviour preserved).
TRUSTED_REAL_CHECK = """
contract App is OApp {
    function _lzReceive(Origin calldata origin, bytes calldata message) internal override {
        _getPeerOrRevert(origin.srcEid);
        (address to, uint256 amount) = abi.decode(message, (address, uint256));
        try this.process(to, amount) {} catch {}
    }
}
"""


def test_real_check_still_quiet():
    assert _shapes(TRUSTED_REAL_CHECK) == set()


def test_line_numbers_preserved_after_stripping():
    # strip_noncode keeps offsets, so the reported line is the function line.
    issues = find_bridge_issues([("B.sol", UNTRUSTED_COMMENTED_CHECK)])
    remote = [i for i in issues if i.shape == "untrusted-remote"]
    assert remote and remote[0].line == 3


def test_scan_findings_severity_mapping_intact():
    findings = scan_findings([("B.sol", UNTRUSTED_COMMENTED_CHECK)])
    remote = [f for f in findings if f.detector == "untrusted-remote"]
    assert remote and remote[0].severity == "high"
    assert remote[0].description.startswith("[cross-chain]")
