# 19. Compiler & Pragma Safety

Canonical bug class IDs: `compiler-pragma`

Toolchain-level bugs: the contract may be correct in source but miscompiled,
compiled with an unexpected version, or emit opcodes the target chain lacks.
Backed by the `pragma-scan` detector (see [compiler-safety.md](../compiler-safety.md)).

| # | Bug Class | Description | Status | Pipeline Reference |
|---|---|---|---|---|
| 19.1 | Floating / unpinned pragma | `pragma solidity ^0.8.x` (or a range) lets the contract compile with an unexpected compiler → deployed behaviour differs from what was audited | ✅ | `pragma-scan` (`compiler-safety.md`) — floating pragma |
| 19.2 | Known-buggy compiler version | The pinned solc version carries a known codegen bug (ABIEncoderV2 head-overflow, storage-array cleanup, inline-assembly optimizer bugs, `keccak` caching, etc.) | ✅ | `pragma-scan` — known-bad-version advisories |
| 19.3 | `evmVersion` mismatch vs target chain | The compiled EVM version emits opcodes the target chain lacks (PUSH0, MCOPY, transient storage) or assumes gas semantics it doesn't have | ✅ | `pragma-scan`; trust boundaries `push0Risk` (see 11.6) |
| 19.4 | Optimizer / `viaIR` behavioural reliance | Behaviour that depends on optimizer runs or `viaIR` — or breaks under them — e.g. code relying on a specific stack layout, or a check the optimizer elides | ✅ | `pragma-scan` — optimizer-settings review |
| 19.5 | Vyper toolchain / known-bad-version advisory | A Vyper-compiled contract pinned to a version carrying a known codegen bug — most notably the `@nonreentrant` reentrancy-guard miscompilation in Vyper 0.2.15–0.3.0 that enabled the July 2023 Curve/Vyper exploit, and later Vyper advisories → source-correct code (a reentrancy guard, a default-function ordering) is silently miscompiled. `pragma-scan` targets solc, so Vyper version/advisory checking is manual until a Vyper detector ships | ✅ | `vyper-scan` (`vyper-known-bad-version` / `vyper-floating-version`); review confirms guards hold under the emitted bytecode (cross-ref class 1) |

## Detection Approach for Gaps

**19.1–19.4 — Compiler & pragma (`pragma-scan`):** Flags floating / unpinned pragmas, pinned versions with known codegen advisories, `evmVersion` vs target-chain opcode mismatch, and reliance on optimizer / `viaIR` settings. Pin an exact, advisory-clean solc version and set `evmVersion` to one every target chain supports; re-review any inline assembly under the chosen optimizer settings.

**19.5 — Vyper toolchain advisory:** `pragma-scan` is solc-specific, so a Vyper target is checked manually against the published Vyper advisories. The load-bearing case is the `@nonreentrant(...)` guard miscompilation across the 0.2.15–0.3.0 line (multiple Curve pools drained in July 2023): the guard compiled but did not actually lock, so a source-level reentrancy protection was absent in bytecode. Confirm the pinned Vyper version is clear of published advisories and, for any reentrancy-sensitive path, that the guard holds under the emitted bytecode rather than trusting the decorator. A dedicated Vyper version-advisory detector is a follow-up to `pragma-scan`.
