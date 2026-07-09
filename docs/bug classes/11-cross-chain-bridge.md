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
| 11.7 | Deposit credited before source finality | Destination (or L1) credits a deposit / mints before the source chain finalizes; a reorg reverts the source deposit while the credit stands → double-spend / unbacked mint | ✅ | `build_bridge_risks` / trust boundaries; review `4.6 lifecycle state review`; assumption audit (2.1.3) |
| 11.8 | Reorg-sensitive state assumptions | Logic keyed on `blockhash` / `block.number` / recent-block ordering, or deposit↔withdraw ordering, that a chain or sequencer reorg can invert with no finality (confirmation-depth) gate | ✅ | Trust boundaries reorg/finality; review `4.6`; assumption audit (2.1.3) |
| 11.9 | Intent filler-data validation (ERC-7683) | Filler-supplied `fillDeadline` / `originData` used without validating against the resolved order → the filler dictates settlement terms | ✅ | `intent-scan` (`erc7683-intents.md`) |
| 11.10 | Intent settlement attestation binding | Settlement trusts a cross-chain oracle / attestation with no source or replay binding (nonce, orderId, chainId) → forged or replayed fill | ✅ | `intent-scan` — settlement source/replay binding |
| 11.11 | Missing intent deadline enforcement | `fillDeadline` / `openDeadline` expiry not enforced → a stale order is filled or a fill is accepted after expiry | ✅ | `intent-scan` — deadline enforcement |
| 11.12 | Intent repayment address unchecked | Repayment / settlement address taken from filler input with no check → funds routed to an attacker | ✅ | `intent-scan` — repayment address validation |
| 11.13 | LayerZero-v2 DVN / executor trust | The OApp endpoint config trusts the default or a single DVN/executor with no required-DVN threshold, or `_lzReceive` doesn't verify the configured security stack → a compromised DVN forges a message | ❌ | Manual; `bridge-scan` covers OFT message-handling |
| 11.14 | lzCompose reentrancy / ordering | A `lzCompose` composed-message path re-enters the receiver or assumes ordered composition delivery → state corruption | ❌ | Manual — review `4.16` reentrancy |
| 11.15 | CCIP config / sender allowlist | A CCIP receiver ignores the rate-limiter / risk-management-network config, or trusts `any2EvmMessage.sender` / `sourceChainSelector` without an allowlist → an unauthorized or unthrottled cross-chain call | ❌ | Manual; `bridge-scan` (partial) |

## Detection Approach for Gaps

**11.3 — Source chain spoofing:** Detect bridge receiver contracts (`_lzReceive`, `_nonblockingLzReceive`, `onMessageReceived`, `handleReceiveMessage`). Check if they validate `srcChainId` and `srcAddress`/`sender` parameters.

**11.5 — Nonce gap:** Detect bridge implementations that use sequential nonces (`nonce++`) and check if the receiver enforces nonce ordering. If gap → stuck state, flag.

**11.7 — Deposit before finality:** Enumerated in the 2.1.3 assumption audit (finality / reorg-depth) and reviewed in 4.6. Flag paths that credit or mint on a source event without waiting a safe confirmation depth — a source reorg then reverts the deposit while the credit persists.

**11.8 — Reorg-sensitive state:** Flag logic keyed on `blockhash` / `block.number`, recent-block ordering, or deposit↔withdraw ordering with no finality gate. On an L2 / sequencer or L1 reorg the ordering can invert; model it as a first-class assumption in 2.1.3.

**11.9–11.12 — ERC-7683 intents (`intent-scan`):** Flags filler-supplied order data used without validation against the resolved order, settlement that trusts a cross-chain attestation with no source/replay binding, missing fill/open deadline enforcement, and repayment addresses taken from filler input.

**11.13–11.15 — LayerZero-v2 / CCIP messaging stacks:** `bridge-scan` covers generic OFT message-handling; the stack-specific trust config is manual. For LayerZero v2, confirm the OApp sets a required-DVN threshold (not just the default DVN) and that `lzCompose` can't re-enter. For CCIP, confirm the receiver enforces a sender / `sourceChainSelector` allowlist and honors the rate limiter / risk-management network.
