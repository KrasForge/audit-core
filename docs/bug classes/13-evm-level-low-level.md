# 13. EVM-Level / Low-Level

Canonical bug class IDs: `composability`, `metamorphic-deploy`, `transient-storage-misuse`

Rule categories: `evm-edge`

| # | Bug Class | Description | Status | Pipeline Reference |
|---|---|---|---|---|
| 13.1 | `delegatecall` to untrusted callee | Callee writes to caller's storage arbitrarily | ✅ | `composability` (SWC-112) |
| 13.2 | `CREATE2` address collision / front-running | Pre-compute deployment address → deploy before legitimate factory → steal contract address | ✅ | `metamorphic-deploy` |
| 13.3 | Transient storage persistence within tx | `TSTORE` values persist across internal calls within same tx — unexpected state leakage | ✅ | `transient-storage-misuse` |
| 13.4 | `SELFDESTRUCT` deprecation (EIP-6780) | Post-Dencun: `SELFDESTRUCT` only sends ETH but doesn't destroy code (unless same-tx deployment). Code relying on destruction semantics breaks | ✅ | `build_evm_risks` — selfdestruct usage detection |
| 13.5 | Empty contract check bypass | `extcodesize == 0` in constructor → deploying attacker contract bypasses EOA-only check | ✅ | `build_evm_risks` — extcodesize/code.length/isContract check detection |
| 13.6 | `msg.value` reuse in loops | `msg.value` checked per-iteration in a loop → same ETH counted multiple times | ✅ | `build_evm_risks` — msg.value inside for/while loop detection |

## Detection Approach for Gaps

**13.4 — `SELFDESTRUCT` post-EIP-6780:** Detect `selfdestruct` usage. If the contract is not deployed and self-destructed in the same transaction, `selfdestruct` only transfers ETH — code and storage persist. Flag if protocol logic depends on contract being destroyed.

**13.5 — Empty contract check bypass:** Detect `extcodesize(addr) == 0` or `addr.code.length == 0` used as an "is EOA" check. Flag as bypassable during construction.

**13.6 — `msg.value` reuse:** Detect loops (for/while) containing `msg.value` reads or comparisons. If `msg.value` is used per-iteration without pro-rata division, same ETH is counted multiple times. Strong Semgrep candidate.
