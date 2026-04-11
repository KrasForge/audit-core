# 15. Information Disclosure

Canonical bug class IDs: `information-leak`

| # | Bug Class | Description | Status | Pipeline Reference |
|---|---|---|---|---|
| 15.1 | On-chain private data | `private` storage variables readable via `eth_getStorageAt` — passwords, keys, seeds stored in state | ✅ | `information-leak` impact classification |
| 15.2 | Commit-reveal scheme broken | Commitment hash predictable (no salt) or revealable before reveal phase ends | ✅ | `build_info_disclosure_risks` — commit-reveal without salt/nonce detection |
| 15.3 | Mempool-visible sensitive parameters | Secret values passed as calldata in pending transactions — front-runnable | ✅ | `build_info_disclosure_risks` — sensitive params without private submission |

## Detection Approach for Gaps

**15.2 — Broken commit-reveal:** Detect commit-reveal patterns (`commit(bytes32)` + `reveal(...)`) and check if the commitment includes a user-specific salt/nonce. If `keccak256(abi.encode(value))` without salt, it's predictable.

**15.3 — Mempool-visible parameters:** Detect functions where the calldata contains values that could benefit the caller if known in advance (bid amounts, trade parameters, reveal values). Flag when these are not encrypted or submitted via private mempool.
