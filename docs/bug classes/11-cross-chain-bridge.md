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
| 11.16 | L1→L2 address aliasing | An L1 contract's `msg.sender` seen on L2 is offset by `0x1111…1111` (Arbitrum/Optimism aliasing). A receiver that checks the *un-aliased* L1 address (or that applies the alias to an EOA) mis-authorizes the cross-domain caller — an access-control bypass or a message credited to the wrong sender | ✅ | Trust boundaries `targetChains`; assumption audit (2.1.3); review `4.6` |
| 11.17 | L2 block-value semantics | `block.number` on Arbitrum is the *L1* block number, `block.timestamp` has L2-specific bounds/lag, and the sequencer controls ordering — using either as a clock, deadline, TWAP window, or randomness source breaks in ways an L1-tested contract never sees | ✅ | Trust boundaries `targetChains` / `gasModelRisks`; assumption audit (2.1.3); review `4.6` |
| 11.18 | Retryable-ticket / cross-domain failure & refund | An L1→L2 retryable whose auto-redeem fails with no manual-redeem path (funds stuck), an unset or attacker-set `refundAddress` / `excessFeeRefundAddress`, or a front-runnable redeem → the cross-domain message strands funds or is misrouted | ✅ | Trust boundaries; review `4.6 lifecycle state review`; assumption audit (2.1.3) |
| 11.19 | xERC20 bridge mint with no rate limit | An ERC-7281 (xERC20) `mint` / `burn` reachable by a bridge without consuming a per-bridge rate limit (`mintingCurrentLimitOf` / `_useMinterLimits`) → one compromised or misconfigured bridge mints unbounded, unbacked supply | ✅ | `xerc20-scan` (`xerc20.md`) — `xerc20-mint-no-rate-limit` |
| 11.20 | ERC-7802 crosschain mint/burn authorization | A `crosschainMint` / `crosschainBurn` (Superchain interop) not gated to the authorised token bridge / crosschain messenger → anyone mints or burns the token | ✅ | `xerc20-scan` — `erc7802-crosschain-unauthorized` |
| 11.21 | Native-AA chain divergence (zkSync Era) | A contract ported to a chain with *native* account abstraction (zkSync Era): every account can be a smart account, so `tx.origin` / is-EOA assumptions break (18.x-style); `CREATE` / `CREATE2` address derivation uses a different formula, so precomputing a deployment address from an initcode keccak is wrong (it hashes the known bytecode instead); and some precompiles / opcodes differ → a factory / CREATE2 address mismatch, a broken is-EOA gate, or a precompile that behaves differently | ✅ | Trust boundaries `targetChains`; assumption audit (2.1.3); review `4.6` (cross-ref 11.6 / 13.5 / 19.3) |

## Detection Approach for Gaps

**11.3 — Source chain spoofing:** Detect bridge receiver contracts (`_lzReceive`, `_nonblockingLzReceive`, `onMessageReceived`, `handleReceiveMessage`). Check if they validate `srcChainId` and `srcAddress`/`sender` parameters.

**11.5 — Nonce gap:** Detect bridge implementations that use sequential nonces (`nonce++`) and check if the receiver enforces nonce ordering. If gap → stuck state, flag.

**11.7 — Deposit before finality:** Enumerated in the 2.1.3 assumption audit (finality / reorg-depth) and reviewed in 4.6. Flag paths that credit or mint on a source event without waiting a safe confirmation depth — a source reorg then reverts the deposit while the credit persists.

**11.8 — Reorg-sensitive state:** Flag logic keyed on `blockhash` / `block.number`, recent-block ordering, or deposit↔withdraw ordering with no finality gate. On an L2 / sequencer or L1 reorg the ordering can invert; model it as a first-class assumption in 2.1.3.

**11.9–11.12 — ERC-7683 intents (`intent-scan`):** Flags filler-supplied order data used without validation against the resolved order, settlement that trusts a cross-chain attestation with no source/replay binding, missing fill/open deadline enforcement, and repayment addresses taken from filler input.

**11.13–11.15 — LayerZero-v2 / CCIP messaging stacks:** `bridge-scan` covers generic OFT message-handling; the stack-specific trust config is manual. For LayerZero v2, confirm the OApp sets a required-DVN threshold (not just the default DVN) and that `lzCompose` can't re-enter. For CCIP, confirm the receiver enforces a sender / `sourceChainSelector` allowlist and honors the rate limiter / risk-management network.

**11.16–11.18 — L2 / cross-domain messaging semantics:** These live in the 2.1.3 assumption audit (which chains, which finality, which aliasing rule) and the 4.6 lifecycle review, with trust-boundaries recording `targetChains`. For **aliasing**, confirm an L1→L2 receiver un-aliases with `AddressAliasHelper.undoL1ToL2Alias` before comparing to the expected L1 sender (and never aliases an EOA). For **block values**, flag any use of `block.number` as a clock on Arbitrum (it's the L1 block) and any `block.timestamp` deadline/TWAP/randomness that assumes L1 block cadence. For **retryables**, confirm a failed auto-redeem has a manual-redeem path and the refund addresses are set to a contract-controlled address, not left attacker-settable.

**11.21 — Native-AA chain divergence (zkSync Era):** Lives in the 2.1.3 assumption audit (which target chains) and the 4.6 review, with trust-boundaries recording `targetChains`. On a native-AA chain confirm no path assumes `tx.origin` / `msg.sender` is an EOA (18.x), that any precomputed `CREATE2` address uses the chain's derivation (not `keccak(initcode)`) — a factory or counterfactual address will otherwise mismatch — and that the contract doesn't rely on a precompile / opcode that differs (cross-ref 11.6 EVM divergence, 13.5 extcodesize gate, 19.3 evmVersion).
