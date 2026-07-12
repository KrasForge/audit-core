# 34. Code Hygiene & Linting

> **Status: IMPLEMENTED (`code-hygiene` rule category).** All 8 rows are now backed
> by audit-core. Six rows (34.1, 34.2, 34.4, 34.5, 34.7, 34.8) are **normalized**
> from the wrapped Slither / Solhint / SMTChecker lints already produced in Phase
> 3.1 — routed and deduplicated into a single LOW-severity `code-hygiene` view
> inside `standard_static_analyzers.run_standard_static_analyzers` rather than
> re-implemented. The two rows with no wrapped-tool backing — 34.3
> (evaluation-order) and 34.6 (magic numbers / hardcoded addresses) — are backed by
> a dedicated pattern pass (`code_hygiene_scan.py`, CLI `code-hygiene-scan`, MCP
> `code_hygiene_scan`). Everything here is deliberately LOW severity so it stays out
> of the critical / high triage lanes. (#1592)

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

## Detection approach (implemented)

`code_hygiene_scan.py` provides both halves of the `code-hygiene` rule category:

* **Normalization (34.1, 34.2, 34.4, 34.5, 34.7, 34.8).** `normalize_findings()`
  routes the wrapped-tool findings already produced in Phase 3.1 — Slither
  `dead-code` / `unused-state` / `unused-return` / `events-access` / `events-maths`
  / `deprecated-standards` / `assert-state-change`, Solhint style / naming
  (`custom-errors`, `no-unused-vars`, `func-param-name-mixedcase`, …), and
  SMTChecker `assert` targets (matched by description) — onto the class-34 rows,
  emitting one LOW-severity finding per `(row, file, line)` so the same site
  reported by two tools is not double-counted. `run_standard_static_analyzers`
  appends this as a single `code-hygiene` run alongside the raw tool runs. No
  wrapped detector is re-run or re-implemented.
* **Dedicated pattern-matches (34.3, 34.6).** `find_eval_order_issues()` flags a
  statement that mutates a variable via `++` / `--` and either mutates it again or
  reads it again in the same statement (`a[i++] = a[i++]`, `f(i, i++)`,
  `x = i++ + i++`); an ordinary `for (...; ...; i++)` counter is out of scope
  because each loop clause is its own statement. `find_magic_number_issues()` flags
  inline 20-byte addresses and magic decimal / scientific literals that sit outside
  a named `constant` / `immutable`. Both are LOW severity and surface through the
  `code-hygiene-scan` CLI / MCP entry point (they are intentionally **not** part of
  the `scan-all` cross-pass precision corpus, which requires idiomatic contracts to
  trip nothing).
