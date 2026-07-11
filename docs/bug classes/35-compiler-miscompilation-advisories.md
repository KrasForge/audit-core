# 35. Compiler Miscompilation Advisories (SOL-ID)

> **Status: UNIMPLEMENTED.** No dedicated audit-core detector backs this class yet.
> Every row below is a gap (`❌`) in [`bug-class-taxonomy.md`](bug-class-taxonomy.md).
> `pragma-scan` today flags only the *family* (class 19.2, "known-buggy compiler
> version"), not the per-SOL-ID source pattern intersected with its forbidden compiler
> range. This file is a catalog-completeness entry added for parity with EEA EthTrust
> v3, which is the only one of SCWE / EthTrust / OWASP that systematically enumerates
> compiler-introduced bugs.

Version-specific `solc` codegen bugs: source that is **correct** at the language level
but is miscompiled under a named compiler-version range. Canonical bug class ID
(reserved): `compiler-miscompilation`, with the SOL-ID as the sub-key. Expands
class 19.2. Findings here are rare in contest data but appear in incident
post-mortems.

## Advisory matrix

| SOL-ID | Pattern | Forbidden `solc` range |
|---|---|---|
| SOL-2023-3 | Yul `verbatim` + block deduplicator miscompilation | 0.8.5 – 0.8.22 |
| SOL-2023-1 | `.selector` in a compound expression with side effects requires viaIR | 0.6.2 – 0.8.20 |
| SOL-2022-7 | Storage writes lost before inline-assembly `return()` / `stop()` | 0.8.13 – 0.8.16 |
| SOL-2022-6 | ABIEncoderV2 calldata tuple-tail corruption | 0.5.8 – 0.8.15 |
| SOL-2022-5 | Non-32-byte-multiple `bytes` copy corrupted via `.push()` or assembly read | < 0.8.15 |
| SOL-2022-4 | Yul optimizer discarding memory writes across assembly blocks | 0.8.13 – 0.8.14 |
| SOL-2022-3 / -2 / -1 | Memory/calldata pointer-inheritance, nested-array encoding, literal `abi.encodeCall()` bugs | see individual advisories |
| SOL-2021-1 … -4 | keccak optimizer bug, ABI-decode memory bug, immutable signed-int assembly reads, short custom value types | see individual advisories |
| SOL-2016 … SOL-2020 series | Long tail of historical codegen / encoder bugs, storage-declaration defaults, zero-ether send, constructor-payment checks, `ecrecover` input validation (via EthTrust v1/v2 overriding requirements) | see individual advisories |
| Compiler floors | (blanket) no `solc` < 0.8.0 without meeting legacy overriding requirements; no `solc` < 0.3 ever | < 0.8.0 / < 0.3 |

## Detection approach (planned)

Extend `pragma-scan` from a family-level advisory into a data-driven matrix. For each
SOL-ID, encode two predicates and emit a finding only when **both** hold:

1. **Source pattern** — e.g. `verbatim` usage, `.selector` inside a side-effecting
   expression, a non-32-multiple `bytes` `.push()`, inline-assembly `return`/`stop`
   after storage writes, ABIEncoderV2 calldata tuples, immutable signed-int assembly
   reads.
2. **Version intersection** — the pinned / resolved compiler version falls inside the
   advisory's forbidden range.

Treat the whole class as one label family (`compiler-miscompilation`) keyed by SOL-ID.
Remediation is uniform: pin an exact, advisory-clean `solc` version (and, where the
advisory requires it, `viaIR`), then confirm the load-bearing pattern holds under the
emitted bytecode.
