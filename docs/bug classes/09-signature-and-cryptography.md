# 9. Signature & Cryptography

Canonical bug class IDs: `signature-replay`

Rule categories: `signature`

| # | Bug Class | Description | Status | Pipeline Reference |
|---|---|---|---|---|
| 9.1 | Signature replay (missing nonce) | Same signature valid multiple times — no nonce consumed | ✅ | `signature-replay` (SWC-117) |
| 9.2 | Cross-chain signature replay | Missing `chainId` in EIP-712 domain separator — valid on forked chain | ✅ | `signature` rule category |
| 9.3 | Signature malleability | ECDSA `s`-value in upper half → second valid signature for same message | ✅ | `signature-replay` (SWC-117) |
| 9.4 | Missing deadline on permit | Permit signature valid forever if `deadline` is `type(uint256).max` or not checked | ✅ | `signature` rule category |
| 9.5 | `ecrecover` returns `address(0)` | Invalid signature → `ecrecover` returns zero address → passes `require(signer == address(0))` check if signer slot is unset | ✅ | Partially covered via `signature-replay` SWC mapping |
| 9.6 | Hash collision with `abi.encodePacked` | Dynamic types packed without length prefix → attacker crafts different inputs with same hash (SWC-133) | ✅ | Pattern scan: `abi.encodePacked` with multiple dynamic types (SWC-133) |
| 9.7 | Weak randomness | `block.timestamp`, `block.prevrandao`, `blockhash` used as randomness source | ✅ | `temporal-manipulation` (SWC-116) |

## Detection Approach for Gaps

**9.6 — `abi.encodePacked` collision:** Now detected via pattern scan for `abi.encodePacked` calls with multiple dynamic-type arguments (e.g., `string`, `bytes`, `T[]`). Suggest replacing with `abi.encode` for safety (SWC-133).
