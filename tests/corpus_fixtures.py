"""One Solidity smell fixture per corpus pattern, for localisation coverage.

Each entry is a source line that the pattern's smell regex must localise to,
proving every shipped smell is exercised (``test_corpus_fixtures.py``).
"""

from __future__ import annotations

FIXTURES: dict[str, str] = {
    "first-depositor-inflation": "if (totalSupply == 0) { shares = assets; }",
    "vault-share-rounding": "uint s = convertToShares(assets);",
    "vault-donation-attack": "uint t = token.balanceOf(address(this));",
    "fee-on-transfer-accounting": "token.transferFrom(msg.sender, address(this), amount);",
    "missing-return-value": "token.transfer(to, amount);",
    "rebasing-balance-assumption": "uint b = token.balanceOf(user);",
    "eip712-missing-chainid": "bytes32 d = keccak256(abi.encode(PERMIT_TYPEHASH, owner));",
    "signature-missing-nonce": "address signer = ecrecover(digest, v, r, s);",
    "spot-price-manipulation": "(uint r0, uint r1,) = pair.getReserves();",
    "stale-oracle-answer": "(, int price,,,) = feed.latestRoundData();",
    # access-control
    "ac-unprotected-initializer": "function initialize(address owner) external { _owner = owner; }",
    "ac-tx-origin-auth": "require(tx.origin == owner, \"not owner\");",
    "ac-reachable-selfdestruct": "selfdestruct(payable(msg.sender));",
    "ac-missing-two-step-ownership": "transferOwnership(newOwner);",
    # proxy
    "px-uninitialized-implementation": "function initialize() external initializer { __Ownable_init(); }",
    "px-arbitrary-delegatecall": "(bool ok,) = target.delegatecall(data);",
    "px-storage-collision": "contract Vault is Initializable, OwnableUpgradeable {",
    "px-unsafe-upgrade-auth": "function _authorizeUpgrade(address) internal override {}",
    # arithmetic
    "arith-unsafe-downcast": "uint128 small = uint128(bigValue);",
    "arith-unchecked-block": "unchecked { balance -= amount; }",
    "arith-divide-before-multiply": "uint r = amount / total * reward;",
    "arith-precision-loss": "uint scaled = amount * 1e18 / price;",
    "arith-modulo-bias": "uint idx = seed % 100;",
    # reentrancy
    "reent-eth-send": "(bool ok,) = msg.sender.call{value: amount}(\"\");",
    "reent-erc721-hook": "nft.safeTransferFrom(address(this), to, tokenId);",
    "reent-erc777-hook": "function tokensReceived(address o, address f, address t, uint a, bytes calldata u, bytes calldata d) external {",
    # dos
    "dos-unbounded-loop": "for (uint i; i < recipients.length; i++) payable(recipients[i]).transfer(1);",
    "dos-push-payment": "payable(winners[i]).transfer(prize);",
    "dos-array-shift": "queue.pop();",
    # mev
    "mev-missing-slippage": "router.swapExactTokensForTokens(amountIn, 0, path, to, block.timestamp);",
    "mev-deadline-now": "swap(amountIn, minOut, path, deadline);",
    "mev-liquidation-order": "liquidate(user, collateral, debt);",
    # low-level-calls
    "ll-unchecked-call": "to.call{value: amount}(\"\");",
    "ll-unchecked-send": "payable(to).send(amount);",
    "ll-arbitrary-call": "(bool ok,) = target.call(data);",
    "ll-return-bomb": "returndatacopy(0, 0, returndatasize())",
    # randomness
    "rng-block-entropy": "uint r = uint(block.prevrandao) % n;",
    "rng-blockhash": "uint r = uint(blockhash(block.number - 1)) % n;",
    "rng-timestamp-random": "uint r = block.timestamp % 6;",
    "rng-blocknumber-clock": "uint deadlineBlock = block.number * 12;",
    # governance
    "gov-live-balance-vote": "uint256 weight = token.balanceOf(msg.sender);",
    "gov-double-execution": "Proposal storage p = proposals[proposalId];",
    "gov-quorum-manipulation": "require(forVotes >= quorum(snapshot), \"quorum\");",
    # cross-chain
    "xc-untrusted-remote": "function _lzReceive(Origin calldata origin, bytes calldata message) internal override {",
    "xc-blocking-receive": "function _blockingLzReceive(uint16 c, bytes memory payload) internal {",
    "xc-message-replay": "usedNonces[nonce] = true;",
    "xc-decimals-mismatch": "uint8 sd = sharedDecimals();",
    # token-integration depth
    "token-approve-race": "token.approve(spender, amount);",
    "token-erc777-reentrancy": "IERC777 t = IERC777(token);",
    "token-hardcoded-decimals": "uint s = amount * 10 ** 18 / price;",
    # oracle depth
    "oracle-l2-sequencer": "(, int up,,,) = sequencerUptimeFeed.latestRoundData();",
    "oracle-decimals-mismatch": "uint8 d = feed.decimals();",
    "oracle-single-source": "AggregatorV3Interface feed = AggregatorV3Interface(f);",
    # signature depth
    "sig-ecdsa-malleability": "address signer = ecrecover(digest, v, r, s);",
    "sig-cached-domain-separator": "bytes32 public immutable DOMAIN_SEPARATOR;",
    "sig-eip1271": "bytes4 magic = IERC1271(signer).isValidSignature(hash, sig);",
    # defi-vault depth
    "vault-inflation-attack": "shares = assets * totalSupply() / totalAssets();",
    "vault-preview-direction": "function previewMint(uint256 shares) public view returns (uint256) {",
}

# A representative fingerprint per category.
CATEGORY_FINGERPRINTS: dict[str, dict] = {
    "defi-vault": {"category": "defi-vault", "ercsDetected": ["ERC4626"]},
    "token-integration": {"category": "token-integration", "ercsDetected": ["ERC20"]},
    "oracle": {"category": "oracle"},
    "signature": {"category": "signature", "ercsDetected": ["EIP-712"]},
    "access-control": {"category": "access-control"},
    "proxy": {"category": "proxy"},
    "arithmetic": {"category": "arithmetic"},
    "reentrancy": {"category": "reentrancy"},
    "dos": {"category": "dos"},
    "mev": {"category": "mev"},
    "low-level-calls": {"category": "low-level-calls"},
    "randomness": {"category": "randomness"},
    "governance": {"category": "governance"},
    "cross-chain": {"category": "cross-chain"},
}
