# Mutation Testing (Phase 5.10)

`audit-core mutation-test <repo>` (alias `mt`) measures **test-suite adequacy**.
Coverage tells you which lines a test *touched*; mutation testing tells you
whether the tests would actually *catch a bug* there. It seeds small faults
("mutants") into the contract source and — when a mutation engine is available —
runs the suite against each. A mutant the suite fails to kill is a **survivor**:
a concrete, localised place where an injected bug goes undetected. The
**mutation score** (`killed / (killed + survived)`) is a single adequacy number.

## What it does

The pass is **offline-first**. It always produces the **mutation plan** — the
set of candidate mutants a proper engine would generate — by a light structural
scan of the in-scope Solidity, so you see exactly where the suite must have
assertions even with no tool installed. Mutation operators:

| Operator | Mutation |
|---|---|
| `AOR` | arithmetic-operator replacement (`+`↔`-`, `*`↔`/`) |
| `ROR` | relational-operator replacement (`>`↔`<`, `==`↔`!=`, `>=`↔`<=`) |
| `LOR` | logical-operator replacement (`&&`↔`||`) |
| `guard-removal` | deletion of a `require(...)` / `assert(...)` guard |
| `literal-flip` | boolean-literal flip (`true`↔`false`) |

Per-file generation is capped (default 40, `--max-per-file`) and any dropped
count is reported in `truncatedFiles` — never a silent truncation.

## Scoring with an engine

When a mutation engine — `vertigo` / `vertigo-rs`, `gambit`, or
`universalmutator` — is on `PATH` and `--skip-tools` is not set, the pass invokes
it and folds any per-mutant verdicts into a real score. Verdicts are read from a
`p5_dynamic_analysis/mutation-verdicts.json` interchange file:

```json
{ "verdicts": [ { "id": "M0001", "status": "killed" },
                { "file": "src/Vault.sol", "line": 88, "operator": "ROR",
                  "status": "survived" } ] }
```

`status` is one of `killed | survived | timeout | uncovered`; a mutant is
addressed by its `id` or by `file:line:operator`. The `operator` is required for
location addressing — several mutants can share one line (e.g. ROR + BOR on a
single relation), so a bare `file:line` would fold onto every mutant there and
corrupt the score (issue #1133). Absent an engine the plan stands on its own and
the score is left unset (`status: "planned"`).

## Output

`p5_dynamic_analysis/mutation-results.json` (`MutationResults`): `engine`,
`status`, `filesAnalyzed`, `totalMutants`, `killed`/`survived`/`timeout`/
`uncovered`, `mutationScore`, the full `mutants[]` plan, the `survivors[]`
(test-adequacy gaps), a per-file `byFile[]` breakdown, and `truncatedFiles[]`.
Surviving mutants feed Phase 4 manual review and Phase 5 handler generation.

## CLI / MCP

- CLI: `audit-core mutation-test <repo>` (alias `mt`), `--skip-tools`,
  `--max-per-file`, `--scope`, `--markdown`, `--output-dir`.
- MCP tool: `mutation_test`.
