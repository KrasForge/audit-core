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


# -- per-provider message-authentication (11.13-11.15, 11.22-11.23) ----------

# LayerZero v2: an Origin-struct receive that checks only origin.srcEid and
# never binds the sender / peer — the sender is forgeable.
LZ_V2_BAD = """
contract OApp2 {
    uint32 expectedEid;
    function _lzReceive(Origin calldata origin, bytes32 guid, bytes calldata message,
                        address executor, bytes calldata extraData) internal {
        require(origin.srcEid == expectedEid, "bad eid");
        (address to, uint256 amount) = abi.decode(message, (address, uint256));
        _mint(to, amount);
    }
}
"""

# LayerZero v2 done right: _getPeerOrRevert binds the (srcEid, sender) peer.
LZ_V2_GOOD = """
contract OApp2Safe {
    function _lzReceive(Origin calldata origin, bytes32 guid, bytes calldata message,
                        address executor, bytes calldata extraData) internal {
        _getPeerOrRevert(origin.srcEid);
        (address to, uint256 amount) = abi.decode(message, (address, uint256));
        try this.process(to, amount) {} catch {}
    }
}
"""

# Chainlink CCIP: a receiver that decodes and acts with no allowlist.
CCIP_BAD = """
contract CcipApp {
    function _ccipReceive(Client.Any2EVMMessage memory message) internal {
        (address to, uint256 amount) = abi.decode(message.data, (address, uint256));
        _mint(to, amount);
    }
}
"""

# CCIP done right: allowlists both the source chain selector and the sender.
CCIP_GOOD = """
contract CcipAppSafe {
    mapping(uint64 => bool) public allowlistedSourceChains;
    mapping(address => bool) public allowlistedSenders;
    function _ccipReceive(Client.Any2EVMMessage memory message) internal {
        require(allowlistedSourceChains[message.sourceChainSelector], "bad chain");
        address sender = abi.decode(message.sender, (address));
        require(allowlistedSenders[sender], "bad sender");
        (address to, uint256 amount) = abi.decode(message.data, (address, uint256));
        _mint(to, amount);
    }
}
"""

# Wormhole: a VAA consumer that verifies the signature but never allowlists the
# emitter and never consumes the VAA hash.
WORMHOLE_BAD = """
contract WormholeApp {
    IWormhole wormhole;
    function receiveMessage(bytes memory encodedVM) external {
        (IWormhole.VM memory vm, bool valid, ) = wormhole.parseAndVerifyVM(encodedVM);
        require(valid, "invalid VAA");
        (address to, uint256 amount) = abi.decode(vm.payload, (address, uint256));
        _mint(to, amount);
    }
}
"""

# Wormhole done right: allowlists the emitter and consumes the VAA hash.
WORMHOLE_GOOD = """
contract WormholeAppSafe {
    IWormhole wormhole;
    uint16 sourceChain;
    bytes32 trustedEmitter;
    mapping(bytes32 => bool) public consumedVAAs;
    function receiveMessage(bytes memory encodedVM) external {
        (IWormhole.VM memory vm, bool valid, ) = wormhole.parseAndVerifyVM(encodedVM);
        require(valid, "invalid VAA");
        require(vm.emitterChainId == sourceChain, "wrong chain");
        require(vm.emitterAddress == trustedEmitter, "wrong emitter");
        require(!consumedVAAs[vm.hash], "replay");
        consumedVAAs[vm.hash] = true;
        (address to, uint256 amount) = abi.decode(vm.payload, (address, uint256));
        _mint(to, amount);
    }
}
"""

# Hyperlane: a handle(origin, sender, body) with no origin/sender validation and
# no mailbox gating.
HYPERLANE_BAD = """
contract Recipient is IMessageRecipient {
    function handle(uint32 origin, bytes32 sender, bytes calldata body) external {
        (address to, uint256 amount) = abi.decode(body, (address, uint256));
        _mint(to, amount);
    }
}
"""

# Hyperlane done right: gated to the mailbox and allowlists the remote router.
HYPERLANE_GOOD = """
contract RecipientSafe is IMessageRecipient {
    address public mailbox;
    mapping(uint32 => bytes32) public routers;
    modifier onlyMailbox() { require(msg.sender == mailbox, "not mailbox"); _; }
    function handle(uint32 origin, bytes32 sender, bytes calldata body)
        external onlyMailbox {
        require(routers[origin] == sender, "unauthorized router");
        (address to, uint256 amount) = abi.decode(body, (address, uint256));
        _mint(to, amount);
    }
}
"""


def test_layerzero_v2_unverified_peer_flagged():
    # srcEid alone satisfies the generic remote check but leaves the sender
    # unbound — the v2-specific detector catches it.
    shapes = _shapes(LZ_V2_BAD)
    assert "layerzero-unverified-peer" in shapes
    assert "untrusted-remote" not in shapes


def test_layerzero_v2_peer_bound_quiet():
    assert _shapes(LZ_V2_GOOD) == set()


def test_ccip_unverified_source_flagged():
    assert "ccip-unverified-source" in _shapes(CCIP_BAD)


def test_ccip_allowlisted_quiet():
    assert _shapes(CCIP_GOOD) == set()


def test_wormhole_unverified_emitter_and_replay_flagged():
    shapes = _shapes(WORMHOLE_BAD)
    assert "wormhole-unverified-emitter" in shapes
    assert "wormhole-vaa-replay" in shapes


def test_wormhole_gated_quiet():
    assert _shapes(WORMHOLE_GOOD) == set()


def test_hyperlane_unverified_origin_flagged():
    assert "hyperlane-unverified-origin" in _shapes(HYPERLANE_BAD)


def test_hyperlane_gated_quiet():
    assert _shapes(HYPERLANE_GOOD) == set()
