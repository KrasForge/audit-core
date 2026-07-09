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

## Detection Approach for Gaps

**19.1–19.4 — Compiler & pragma (`pragma-scan`):** Flags floating / unpinned pragmas, pinned versions with known codegen advisories, `evmVersion` vs target-chain opcode mismatch, and reliance on optimizer / `viaIR` settings. Pin an exact, advisory-clean solc version and set `evmVersion` to one every target chain supports; re-review any inline assembly under the chosen optimizer settings.
