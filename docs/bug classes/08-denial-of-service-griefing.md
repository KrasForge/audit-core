# 8. Denial of Service / Griefing

Canonical bug class IDs: `dos-griefing`, `liveness`

Rule categories: `dos-griefing`

| # | Bug Class | Description | Status | Pipeline Reference |
|---|---|---|---|---|
| 8.1 | Unbounded loop over user-controlled array | Array grows unboundedly → function exceeds block gas limit | ✅ | `dos-griefing`; Slither `costly-loop` |
| 8.2 | Reverting external call in loop | One failing `transfer` in batch blocks entire operation | ✅ | `liveness` (SWC-113); Slither `calls-loop` |
| 8.3 | Return bomb | Returning huge `bytes` from external call → `returndatacopy` consumes caller's gas | ✅ | `dos-griefing` rule category |
| 8.4 | Gas griefing (63/64 rule) | Caller provides just enough gas for external call to succeed but not enough for post-call logic | ✅ | Pattern scan: `.call{gas: gasleft() * 63 / 64}` |
| 8.5 | Dust spam / micro-deposit griefing | Attacker creates many tiny positions exhausting storage or loop iterations | ✅ | `accumulation` + `dos-griefing` categories |
| 8.6 | Self-destruct ETH forcing | Sending ETH via `selfdestruct` to break `address(this).balance`-based accounting | ✅ | Value-flow `force_sent_eth_risk` |
| 8.7 | Storage slot griefing | Filling mappings/arrays to increase gas costs for legitimate users | ✅ | Pattern scan: public mapping/array with user-controlled keys |
| 8.8 | Block gas limit DoS | Transaction permanently exceeds block gas limit (unbounded loop + large state) | ✅ | `dos-griefing` |
| 8.9 | Swallowed / unhandled external-call failure | A `try/catch` whose `catch` ignores a critical failure, or an unchecked low-level `.call`, so the flow proceeds as if the call succeeded — a payout booked that never landed, a state transition on a reverted effect | ✅ | `lowlevel-scan` (`lowlevel-call-safety.md`); review `4.16 reentrancy and external-call review` |
| 8.10 | Griefable `try/catch` via gas / returndata | The 63/64 gas rule (8.4) or a returndata bomb (8.3) makes the sub-call fail while the outer `try` continues, or exhausts the caller's remaining gas mid-`catch` — the callee grief-controls whether the outer flow observes success | ✅ | `dos-griefing` + `gas-scan` (`gas-griefing.md`); cross-ref 8.3 / 8.4 |
| 8.11 | Locked ETH / no withdrawal path | A contract accepts ETH (`payable` / `receive` / `fallback`) but exposes no reachable path to send it back out → funds permanently frozen | ✅ | `ethvalue-scan` (`eth-accounting.md`) — locked-ether detection |
| 8.12 | Keeper / automation liveness dependency | A time-critical action (liquidation, rebalance, oracle push, epoch roll, funding settle) is delegated to an off-chain keeper / automation (Chainlink Automation, Gelato, a bot); if the upkeep is unfunded, grief-reverted, or its trigger condition is mis-specified, the action never fires → stale state, missed liquidations, bad debt. The protocol exposes no permissionless fallback to perform the action itself | ✅ | Review `4.11 off-chain operator review` + `4.13`; cross-ref 22.1 / 24.3 |

## Detection Approach for Gaps

**8.4 — Gas griefing (63/64 rule):** Now detected via pattern scan for `.call{gas: gasleft() * 63 / 64}` in the codebase.

**8.7 — Storage slot griefing:** Now detected via pattern scan for public mappings/arrays with user-controlled keys (e.g., `mapping(address => ...) public`).

**8.9 — Swallowed failure:** Flag a `try` whose `catch` neither reverts, records the failure, nor unwinds the effect it guarded, and a bare low-level `.call` whose boolean is discarded — `lowlevel-scan` catches the unchecked-call half; the `try/catch`-that-swallows case is confirmed in the `4.16` lane. The tell is state written or value booked on the success path with no compensating action on the failure path.

**8.10 — Griefable `try/catch`:** A callee can force the sub-call to fail (return bomb, or by consuming the forwarded 63/64) while the outer `try` proceeds, or drain the caller's remaining 1/64 so post-`catch` logic reverts. Bound the forwarded gas, cap copied returndata (`ExcessivelySafeCall`), and treat a caught failure as a real failure — cross-ref 8.3 / 8.4.

**8.11 — Locked ETH:** `ethvalue-scan` flags a contract that can receive ETH but exposes no `payable` withdrawal / sweep / refund path reachable by any actor, so credited ether is stranded.

**8.12 — Keeper / automation dependency:** Enumerate every action the protocol relies on an off-chain keeper / automation to perform on time (liquidation, rebalance, oracle push, epoch / period roll, funding settlement). For each, ask what breaks if the keeper stalls, is unfunded, or is grief-reverted, and confirm a permissionless fallback exists so any actor can perform the action when the keeper doesn't (cross-ref the off-chain operator review 4.11, rational non-participation 22.1, liquidation-blocked 24.3).
