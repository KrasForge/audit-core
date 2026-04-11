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

## Detection Approach for Gaps

**8.4 — Gas griefing (63/64 rule):** Now detected via pattern scan for `.call{gas: gasleft() * 63 / 64}` in the codebase.

**8.7 — Storage slot griefing:** Now detected via pattern scan for public mappings/arrays with user-controlled keys (e.g., `mapping(address => ...) public`).
