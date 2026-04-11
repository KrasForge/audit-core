# 11. Cross-Chain / Bridge

Canonical bug class IDs: `replay`, `liveness`

Rule categories: `bridge`, `cross-chain`

| # | Bug Class | Description | Status | Pipeline Reference |
|---|---|---|---|---|
| 11.1 | Message replay | Same bridge message executed multiple times or on multiple chains | ✅ | `bridge` + `replay`; boundary analysis detects bridge boundaries |
| 11.2 | Message ordering dependence | Messages arrive out of order, breaking state assumptions | ✅ | `bridge` rule category |
| 11.3 | Source chain spoofing | Receiver doesn't verify source chain ID or sender address | ✅ | `build_bridge_risks` — receiver without source chain/sender verification detection |
| 11.4 | Relayer censorship / liveness | Relayer doesn't relay message, no fallback escalation path | ✅ | `liveness`; trust boundaries detects relayer actor |
| 11.5 | Nonce gap / message dropping | Gap in nonce sequence causes stuck state on destination chain | ✅ | `build_bridge_risks` — sequential nonce without retry/non-blocking detection |
| 11.6 | Chain-specific EVM divergence | `PUSH0` unavailable, different gas costs, missing opcodes across L2s | ✅ | Trust boundaries `push0Risk`, `gasModelRisks`, `targetChains` |

## Detection Approach for Gaps

**11.3 — Source chain spoofing:** Detect bridge receiver contracts (`_lzReceive`, `_nonblockingLzReceive`, `onMessageReceived`, `handleReceiveMessage`). Check if they validate `srcChainId` and `srcAddress`/`sender` parameters.

**11.5 — Nonce gap:** Detect bridge implementations that use sequential nonces (`nonce++`) and check if the receiver enforces nonce ordering. If gap → stuck state, flag.
