# 34. Code Hygiene & Linting

> **Status: UNIMPLEMENTED.** No dedicated audit-core detector, classification, or
> review lane backs this class yet. Every row below is a gap (`❌`) in
> [`bug-class-taxonomy.md`](bug-class-taxonomy.md). Some rows are partially surfaced
> by the wrapped Slither / Solhint / Aderyn passes normalized in Phase 3.1, but none
> has first-class audit-core coverage. This file is a catalog-completeness entry added
> for parity with OWASP SCWE and EEA EthTrust v3.

Low-severity individually, but audit-relevant and heavily represented in real audit
reports. Canonical bug class ID (reserved): `code-hygiene`.

| # | Bug Class | SCWE | EthTrust v3 | Wrapped-tool backing (partial) |
|---|---|---|---|---|
| 34.1 | Misused custom errors | 152 | [Q] Code Linting | Solhint (style) |
| 34.2 | Insecure / missing event emission | 063 | [Q] State Changes Trigger Events | Slither `events-access`, `events-maths` |
| 34.3 | Evaluation-order-dependent statements | — | [M] Explicitly Disambiguate Evaluation Order | none |
| 34.4 | Dead / unreachable code / unused variables | 062, 007 | [Q] Code Linting | Slither `dead-code`, `unused-state`, `unused-return` |
| 34.5 | Unnamed function parameters | 093 | [Q] Code Linting | Solhint |
| 34.6 | Hardcoded constants / magic numbers | 008 | [M] manual review | none |
| 34.7 | Deprecated constructs (`suicide`, `throw`, …) | 009, 072 | [S]/[M] banned-construct requirements | Slither `deprecated-standards` |
| 34.8 | Assert on a reachable condition | 067 | [Q] Code Linting | Slither, SMTChecker (`assert` targets) |

## Notes per row

- **34.1 — Misused custom errors.** A custom error that carries misleading data, leaks
  information, or replaces a `require` where different revert semantics were intended.
  No detector; Solhint style rules catch some naming issues only.
- **34.2 — Insecure / missing event emission.** State-changing or privileged actions
  (owner change, parameter update, upgrade, mint) that emit no event, or emit
  spoofable / wrong values, blind off-chain monitoring and incident response.
- **34.3 — Evaluation-order-dependent statements.** Reliance on the unspecified
  evaluation order of side-effecting sub-expressions in a single statement
  (function-argument evaluation, `a() + b()`, tuple assignment). EthTrust-unique;
  no wrapped-tool detector exists.
- **34.4 — Dead / unreachable code / unused variables.** Hidden intent and misleading
  review surface; partially covered by Slither.
- **34.5 — Unnamed function parameters.** Legibility / intent-masking; Solhint only.
- **34.6 — Hardcoded constants / magic numbers.** Addresses, thresholds, and magic
  numbers inlined with no named constant — brittle and un-auditable. No detector.
- **34.7 — Deprecated constructs.** `suicide`, `throw`, `sha3`, `callcode`, `var`,
  `years`, `block.blockhash` — compile failure on modern solc or surprising semantics.
- **34.8 — Assert on a reachable condition.** `assert()` guarding a caller-triggerable
  condition burns gas on a Panic and mis-signals a "should-never-happen" invariant.

## Detection approach (planned)

Normalize the relevant wrapped-tool detectors (Slither `dead-code`, `unused-state`,
`unused-return`, `events-access`, `events-maths`, `deprecated-standards`; Solhint
style / naming; SMTChecker `assert` targets) into a `code-hygiene` rule category so
these surface as audit-core findings, and add dedicated pattern-matches for the two
rows with no wrapped-tool backing — evaluation-order dependence (34.3) and
magic-number / hardcoded-address inlining (34.6).
