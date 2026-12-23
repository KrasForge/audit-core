# ADR-003: Rust analysis kernel (audit-core-kernel)

Status: **Accepted**. Relates to: #2052 (epic), #2053-#2058 (children)

## Context

The detectors reconstruct the same structural facts (which contracts exist,
their functions, visibility and mutability, state variables, assembly blocks)
with ad-hoc regex per pass over raw text. A `pragma` inside a comment or a
`selfdestruct` inside a string can therefore be a false positive, and a re-audit
re-parses the whole tree even when one file changed. A real AST and incremental
engine fixes both, but it must not become a hard dependency, because the
framework's contract is *"no-op or fall back with a reason, never crash"*.

ADR-001 already framed the decision: the native kernel is an **optional precision
accelerator**, embedded via PyO3, with a pure-Python fallback for every
capability, so a machine without the compiled wheel keeps working.

## What landed

| # | Piece | Fallback |
|---|---|---|
| #2053 | `audit-core-kernel` Rust crate + PyO3/maturin embedding as `audit_core._kernel`, driven by the `audit_core.kernel` shim; `doctor`/`tools_report` report native-vs-fallback | regex / `_solparse` lexer |
| #2054 | `audit_core.frontend`: a typed AST (`SourceUnit` containing `ContractNode` containing `FunctionNode`/`StateVarNode`) + normalized IR (`to_dict`) | pure-Python structural parser |
| #2055 | `logic/fact_extraction`: Datalog taint facts from the AST, lighting up `taint.dl` without Slither | AST-based extractor is itself the fallback |
| #2056 | Precision-critical passes migrated to run over the lexed IR (comment/string-stripped), not raw text (exemplar: `pragma_scan`) | same code path, kernel-accelerated lexing |
| #2057 | `audit_core.incremental`: salsa-style memoize-by-input-hash, recompute only the dirty file subset | pure-Python content-hash memo |
| #2058 | `frontend.render_skeleton`: the p1 skeleton over the real AST (normalized, formatting-independent) | text skeletonizer (also covers packs) |

## Consequences

Every kernel capability ships today on the pure-Python path and accelerates
transparently when the crate is built (`cd kernel && maturin develop`). The AST
frontend gives detectors one structural vocabulary instead of per-pass regex. The
lexed-IR migration removes a class of comment and string false positives.
Incremental re-derivation makes a re-audit proportional to the diff. And the fact
extractor lets the Datalog layer run without an external toolchain.

## Boundary with the native crate

The Rust crate currently provides the lexer seam (`strip_noncode`) and the
version probe. The precise Solidity/Yul AST over `solc`'s own output, the `salsa`
wiring, and the per-detector migrations land against the same shim as the crate
grows. Nothing downstream imports `_kernel` directly (only `audit_core.kernel`
does), so the fallback boundary stays in one place.

## Removed since

`logic/fact_extraction` (#2055) and `audit_core.incremental` (#2057) were built and tested, but nothing in the pipeline ever called them. They were deleted in December 2026.
The git history has them.
