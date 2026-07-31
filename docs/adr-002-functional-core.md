# ADR-002 — Functional-programming techniques across the Python core

Status: **Accepted** · Relates to: #2043 (epic), #2044–#2051 (children)

## Context

audit-core is already about 70% functional: the detectors are pure `find_*`
producers that take source text and return `@dataclass(frozen=True)` value
objects under a thin I/O wrapper. The remaining gaps were *conventions left
implicit*. The type system did not encode them, so nothing stopped a
stringly-typed field taking a typo, a "skip vs fail vs produce" being confused, a
value object being mutated under an alias, or an un-redacted string reaching an
outward channel.

The larger *language*-level bets are tracked separately: a Rust AST and
incremental-diff kernel (#2052), and expanding the Datalog/ASP layer
(#1984/#2061). This epic covered the techniques we could adopt inside the
**current Python**, incrementally, **with no artifact or schema drift** — every
change is byte-identical on disk.

## Decisions

| # | Technique | What landed |
|---|---|---|
| #2044 | **Algebraic data types** | `StrEnum` ADTs for the highest-traffic sum-type fields — `rounding_scan` (`Op`/`Direction`/`Credits`), `reentrancy_pass` (`ReentrancyKind`). `StrEnum` serialises to its value, so JSON is unchanged. |
| #2045 | **Outcome/Result type** | `audit_core.outcome` — `Produced | Skipped | Failed` names the `skippedReason` contract once; `as_artifact` serialises back to the existing dict shape. |
| #2046 | **Enforced immutability** | Value-object dataclasses are `frozen=True, slots=True`; mutable builders carry a `# mutable builder` marker; a guard test pins the migrated set. |
| #2047 | **Exhaustiveness & totality** | `assert_never` at the ADT `match` sites; stricter mypy (`strict_equality`, `no_implicit_optional`, `warn_redundant_casts` globally; `disallow_untyped_defs` + `warn_unreachable` per-module on the migrated cores). |
| #2048 | **Effect-typed redaction** | `Redacted` / `RedactedMapping` newtypes — only constructible via `redact()` / `redact_mapping()`; the SARIF and report writers accept only a redacted value, so a missed `redact()` is a *type* error. |
| #2049 | **Property-based tests** | Hypothesis over the pure cores — `strip_noncode` length/newline preservation, `line_of` offset math, ADT round-trips, metamorphic detector tests. |
| #2050 | **Functional core / imperative shell** | The convention documented in AGENTS.md with `rounding_scan` as the reference exemplar, and a purity guard test (patch `open`/`subprocess` → core still works). |
| #2051 | **Why-provenance on findings** | The Datalog proof tree (rules + base facts) threaded onto logic-derived findings and into the p8 report / p7 dispute lane. |

## Design constraints (held for every child)

- **No artifact/schema drift.** `StrEnum` serialises to its value, `Outcome`
  serialises to the existing `skippedReason` shape, and `NewType` is a runtime
  no-op, so on-disk JSON, terse-return digests and schemas stay byte-identical.
- **Incremental, module-by-module.** Every child landed independently and none
  required a flag-day. The migrations name their remaining sites, so later PRs
  continue them mechanically.
- **Graceful degradation strengthened, not replaced.** The "no-op with a reason,
  never crash" contract is now a named type (`Outcome`) rather than 145
  conventions.

## Consequences

Typos in sum-type fields become type errors. "Skip vs fail vs produce" is one
auditable type. Value objects are hashable and alias-safe. A missed redaction on
an outward path is a compile-time error. The pure cores are property-tested, and
logic-derived findings show their work. The base install gains no runtime
dependency, because Hypothesis is dev-only.

## Out of scope (deferred, tracked separately)

The Rust `audit-core-kernel` (#2052), and any expansion of the Datalog/Soufflé or
ASP/clingo engines beyond what #2051 consumes (#2061).
