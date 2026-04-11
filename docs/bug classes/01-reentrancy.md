# 1. Reentrancy

Canonical bug class IDs: `reentrancy`, `read-only-reentrancy`, `transient-storage-misuse`

| # | Bug Class | Description | Status | Pipeline Reference |
|---|---|---|---|---|
| 1.1 | Same-function reentrancy | Re-enter the same function via external call before state is settled | ✅ | `reentrancy` in SWC mapping, Slither `reentrancy-eth` / `reentrancy-no-eth` |
| 1.2 | Cross-function reentrancy | Re-enter a different function on the same contract that shares state | ✅ | `reentrancy` — same key; graph analysis `crossContractChains` helps identify paths |
| 1.3 | Cross-contract reentrancy | Re-enter via Contract B back into Contract A through a different external path | ✅ | `read-only-reentrancy` rule category; graph analysis cross-contract chains |
| 1.4 | Read-only reentrancy | View function returns stale state during callback; composing protocol reads it | ✅ | `read-only-reentrancy` SWC mapping + rule category |
| 1.5 | Transient storage reentrancy | `TSTORE`-based lock bypassed via `try/catch` revert or cross-tx edge case | ✅ | `transient-storage-misuse`; trust boundaries detects `tload`/`tstore` |
| 1.6 | ERC-777 / ERC-1363 callback reentrancy | Token hook grants execution control before transfer completes | ✅ | Trust boundaries (2.1.1) creates boundary for ERC-777/1363; boundary analysis maps to `reentrancy` |
| 1.7 | ERC-721 / ERC-1155 callback reentrancy | `onERC721Received` / `onERC1155Received` grants execution to receiver during mint/transfer | ✅ | Trust boundaries (2.1.1) creates boundary for ERC-721/1155; value-flow scan detects `_safeMint`, `safeTransferFrom`, `safeBatchTransferFrom` trigger sites; boundary analysis maps to `reentrancy` |

## Detection Approach for Gaps

No open detection gaps remain in this bug class.
