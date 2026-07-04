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
}

# A representative fingerprint per category.
CATEGORY_FINGERPRINTS: dict[str, dict] = {
    "defi-vault": {"category": "defi-vault", "ercsDetected": ["ERC4626"]},
    "token-integration": {"ercsDetected": ["ERC20"]},
    "oracle": {"category": "oracle"},
    "signature": {"ercsDetected": ["EIP-712"]},
}
