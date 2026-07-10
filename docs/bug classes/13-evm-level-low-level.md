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
| 13.7 | Payable multicall / delegatecall `msg.value` reuse | A `payable multicall(bytes[])` that `delegatecall`s each entry: every sub-call observes the full `msg.value`, so a single ETH deposit is credited N times — no loop over `msg.value`, so 13.6's loop heuristic misses it. Self-multicall also lets one signed `permit` / action be replayed within the batch | ❌ | Manual — extend `ethvalue-scan` to flag `payable` + `multicall`/`delegatecall`; review `4.16` |
| 13.8 | Uninitialized storage pointer | A struct-typed `storage` local declared with no initializer aliases slot 0, so writes through it corrupt whatever lives at the start of storage | ✅ | `storage-scan` (`storage-safety.md`) |
| 13.9 | `delete` on a mapping is a no-op | `delete someMapping` (or `delete struct` containing a mapping) silently leaves every entry in place — the "reset" never happens | ✅ | `storage-scan` (`storage-safety.md`) |
| 13.10 | `gasleft()`-gated control flow | A branch or require gated on a `gasleft()` reading is caller-controlled — the caller sets the supplied gas precisely, so the guarded path is attacker-selectable (interacts with the 63/64 forwarding rule) | ✅ | `gasparam-scan` (`gas-parameter-safety.md`) |
| 13.11 | Assembly memory-safety violation | An inline `assembly` block writes past the free memory pointer, overlaps already-allocated memory, or is wrongly annotated `assembly ("memory-safe")` — so the `viaIR` optimizer's memory assumptions break and produce silent corruption that only appears under optimization | ✅ | `storage-scan` (`storage-safety.md`) — storage & memory-safety hazards; `encoding-scan` |
| 13.12 | Unbounded returndata / calldata copy in assembly | `returndatacopy` / `calldatacopy` with an attacker-controlled size copied into memory → out-of-gas or memory corruption (the low-level form of the return-bomb 8.3) | ✅ | `storage-scan`; `encoding-scan`; cross-ref 8.3 |
| 13.13 | Transient reentrancy-guard not cleared (revert / cross-call) | A `TSTORE`-based reentrancy lock (or flash-accounting lock) that isn't reset on the inner-call revert path, or is checked/set across a nested call frame that the design assumed was flat, leaves the guard either stuck (bricking later calls in the tx) or bypassable within the same tx — the transient-storage form of 1.x, distinct from the generic persistence row 13.3 | ❌ | Manual — review `4.16` reentrancy; extends `transient-storage-misuse` (13.3) |
| 13.14 | Transient approval / auth surviving intra-tx | A transient (`TSTORE`) allowance, callback authorization, or "unlocked" flag set for one call and *read by a later call in the same tx* (or a bundled `multicall`) that the design assumed was isolated → same-tx cross-contract authorization leakage; the transient value must be cleared at the end of the operation that set it, not left for the rest of the transaction (cross-ref 13.7 payable-multicall, 9.1 replay) | ❌ | Manual — review `4.16`; extends `transient-storage-misuse` (13.3) |

## Detection Approach for Gaps

**13.4 — `SELFDESTRUCT` post-EIP-6780:** Detect `selfdestruct` usage. If the contract is not deployed and self-destructed in the same transaction, `selfdestruct` only transfers ETH — code and storage persist. Flag if protocol logic depends on contract being destroyed.

**13.5 — Empty contract check bypass:** Detect `extcodesize(addr) == 0` or `addr.code.length == 0` used as an "is EOA" check. Flag as bypassable during construction.

**13.6 — `msg.value` reuse:** Detect loops (for/while) containing `msg.value` reads or comparisons. If `msg.value` is used per-iteration without pro-rata division, same ETH is counted multiple times. Strong Semgrep candidate.

**13.7 — Payable multicall `msg.value` reuse:** Flag a `payable` function that `delegatecall`s a caller-supplied array of calldata (the `multicall` / `Multicall`-base pattern) where any reachable sub-call reads `msg.value`. Because each `delegatecall` frame sees the full `msg.value`, one deposit is credited on every entry — the same bug as 13.6 but with no loop for the loop heuristic to catch. Recommend making the multicall non-`payable`, or tracking value consumed across sub-calls. The same self-`delegatecall` surface also enables replay of a signed `permit`/action within one batch — cross-ref 9.1.

**13.8 — Uninitialized storage pointer:** `storage-scan` flags a local of a struct/array/mapping storage type declared without an initializer; it defaults to slot 0 and writes corrupt state. Solidity ≥0.5 errors on the clearest cases, but assembly and some patterns still reach it.

**13.9 — `delete` on a mapping:** `storage-scan` flags `delete` applied to a mapping (or a struct containing one) — it is a silent no-op, so a "clear positions" / "reset" routine leaves every entry live. Enumerate and delete keys explicitly.

**13.10 — `gasleft()`-gated control flow:** `gasparam-scan` flags a `gasleft()` reading used in a comparison that gates control flow. The caller controls the gas supplied, so the branch is attacker-selectable; combined with the 63/64 forwarding rule this is exploitable for griefing or logic bypass.

**13.11–13.12 — Assembly memory safety:** `storage-scan` / `encoding-scan` surface inline-assembly memory hazards. Confirm any `assembly ("memory-safe")` annotation is actually true — the block must only touch scratch space (`0x00`–`0x3f`), memory it allocated by advancing the free memory pointer (`0x40`), or the zero slot — because `viaIR` relies on it. Flag `returndatacopy` / `calldatacopy` / `mstore` with a length the caller controls and no bound, and free-memory-pointer arithmetic that can overlap live memory. These bugs are optimizer-sensitive, so exercise them under `--via-ir` in Phase 5.

**13.13–13.14 — Transient-storage (EIP-1153) failure modes:** The generic persistence hazard is 13.3 (`transient-storage-misuse`); these two are the specific shapes that recur as adoption grows (v4 flash accounting, transient reentrancy guards, transient-approval tokens). For **13.13**, confirm every `TSTORE` lock is cleared on *all* exit paths of the operation that set it — including the revert path of an inner call — and that the guard's read/write can't be re-entered across a nested frame; review in 4.16 alongside the 1.x reentrancy surface. For **13.14**, treat any transient allowance / auth / "unlocked" flag as live for the *whole transaction* unless it is explicitly zeroed at the end of its operation: flag a transient value set in one external call and readable by a later call (or a bundled `multicall`) that the caller controls, which leaks authorization across the batch (cross-ref 13.7, 9.1).
