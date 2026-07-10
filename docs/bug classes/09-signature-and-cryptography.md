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
| 9.8 | Merkle proof / tree verification | Second-preimage (leaf vs internal-node) confusion from unprefixed hashing, sorted-pair vs positional assumptions, missing per-leaf nullifier → proof replay, `processMultiProof` flag/leaf forgery, and stale / not-yet-active / expired-root acceptance | ✅ | Pattern scan (`custom_pattern_matching.py` "Merkle leaf collision"), `encoding_scan.py`; deeper checks in the `4.19` cryptographic-primitives review lane |
| 9.9 | EIP-1271 contract-signature validation | `isValidSignature` must return the magic value `0x1626ba7e` only for valid signatures; bugs include no replay/nonce binding, trusting a signer the wallet can mutate mid-flight, mishandling ERC-2098 compact sigs, and mixing EOA `ecrecover` with the ERC-1271 path so a contract signs as another account | ✅ | Review `4.18 signature and replay review`; `account-compat-scan` (`account-compatibility.md`); crypto-primitives lane `4.19` |
| 9.10 | Permit2 signature-transfer replay / nonce | `permitTransferFrom` (SignatureTransfer) fails to consume its unordered nonce, or the signed spender / amount / deadline isn't enforced → a Permit2 signature is replayed or applied to a different transfer | ❌ | Manual — review `4.18` / `4.20` |
| 9.11 | Permit2 allowance expiration | AllowanceTransfer `permit` allowance consumed without honoring `expiration` / `nonce`, or an unlimited allowance left standing → a stale or over-broad approval is reused | ❌ | Manual — review `4.18` |
| 9.12 | Permit2 witness binding | A protocol using `permitWitnessTransferFrom` doesn't bind the `witness` type/data to the intended action → the permit authorizes an unintended transfer | ❌ | Manual — review `4.18` / `4.20` |
| 9.13 | EIP-712 typehash / struct-hash mismatch | The `TYPEHASH` string doesn't match the struct it hashes (field order, name, or type differs), or a struct field is omitted from `encodeData` → a signature the user approved for one message is accepted for a different one | ❌ | Manual — review `4.18` / `4.19`; `encoding-scan` partial |
| 9.14 | EIP-712 nested / dynamic / array member encoding | `string` / `bytes` members not `keccak256`-hashed before encoding, nested structs not recursively hashed, or array members not element-hashed → malleable or forgeable digests (two inputs share a `structHash`) | ❌ | Manual — review `4.18` / `4.19`; `encoding-scan` partial |
| 9.15 | Cached domain separator not rebuilt on fork | `DOMAIN_SEPARATOR` computed once at construction and cached, never rebuilt when `block.chainid` changes → after a fork the contract verifies against the wrong domain (or a pre-fork signature replays). The OZ mitigation caches *and* falls back to a fresh separator when `chainid` moves; a hand-rolled cache usually doesn't | ❌ | Manual — review `4.18`; complements 9.2 (missing `chainId`) |
| 9.16 | VRF fulfiller not gated | `rawFulfillRandomWords` / `fulfillRandomWords` isn't restricted to the VRF coordinator, or the returned `requestId` isn't matched to a live request → an attacker forges the randomness callback | ✅ | Review `4.22 randomness and vrf review`; `access-scan` (caller gate) |
| 9.17 | VRF request→fulfill async-gap | State the outcome depends on (entrants, stake, price, balances) can change between the request and the callback, or the winning value is derivable at request time → the "random" result is influenced or predicted | ✅ | Review `4.22 randomness and vrf review` |
| 9.18 | VRF re-request / re-roll & funding grief | An unfavourable fulfilment can be discarded and re-requested (no one-request-per-round commitment), or subscription/LINK funding can be starved to stall fulfilment and freeze the dependent flow | ✅ | Review `4.22 randomness and vrf review` |

## Detection Approach for Gaps

**9.6 — `abi.encodePacked` collision:** Now detected via pattern scan for `abi.encodePacked` calls with multiple dynamic-type arguments (e.g., `string`, `bytes`, `T[]`). Suggest replacing with `abi.encode` for safety (SWC-133).

**9.8 — Merkle proof verification:** `custom_pattern_matching.py` flags leaf/internal-node hash-domain collisions ("Merkle leaf collision"). The remaining shapes — sorted-pair vs positional construction mismatch, a proof reusable because no per-leaf nullifier is consumed, and `processMultiProof` forgery via attacker-chosen flags/leaves — are auditor/LLM-driven in the `4.19` cryptographic-primitives lane. Prefer domain-separated leaf hashing (`keccak256(bytes.concat(keccak256(abi.encode(leaf))))`) and a consumed nullifier per claim.

**9.9 — EIP-1271 contract-signature validation:** Review-driven (`4.18` + the `4.19` crypto-primitives lane), with `account-compat-scan` catching EOA-only assumptions that break smart-contract signers. Verify `isValidSignature` returns `0x1626ba7e` strictly for valid signatures, consumes a nonce / binds a domain to block replay, and does not trust a signer address the wallet can rotate between validation and use.

**9.10–9.12 — Permit2 (Uniswap):** No dedicated detector — reviewed in `4.18` / `4.20`. Confirm SignatureTransfer consumes its unordered nonce and binds spender / amount / deadline, AllowanceTransfer honors `expiration` / `nonce` and avoids standing unlimited allowances, and any `witness` is bound to the intended action. Distinct from EIP-2612 permit (9.4): Permit2 is a separate singleton contract with its own nonce and allowance model.

**9.13–9.15 — EIP-712 encoding:** These are *encoding* bugs, distinct from replay (9.1) and packed-collision (9.6). `encoding-scan` gives a partial static lead; the semantic check is auditor-driven in `4.18` / `4.19`. Reconstruct the `TYPEHASH` from the struct and diff it against the constant; confirm every field is in `encodeData` in declaration order, that `string` / `bytes` members are hashed with `keccak256` and dynamic arrays are element-hashed, that nested structs are hashed recursively, and that `DOMAIN_SEPARATOR` is rebuilt (not just cached) when `block.chainid` changes. A single wrong or missing field makes a signature valid for a message the signer never saw.

**9.16–9.18 — VRF / async randomness:** Reviewed in the `4.22` randomness / VRF lane; `randomness-scan` covers the weak-PRNG half (9.7). Confirm the fulfilment entry point is gated to the coordinator and bound to a live `requestId`, that no outcome-determining state can move between request and callback (snapshot entrants/stake at request time), and that a request cannot be re-rolled or its fulfilment griefed by starving the subscription. Treat the request→fulfil window as an adversarial gap, not an atomic call.
