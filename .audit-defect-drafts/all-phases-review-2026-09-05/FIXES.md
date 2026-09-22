# Repairs for the all-phase review

All seven findings in [README.md](README.md) are addressed in the working tree. Existing unrelated work was preserved. [repairs.patch](repairs.patch) isolates these changes from the pre-existing working-tree edits; [changed-files.json](changed-files.json) lists the touched code and test files.

| Finding | Repair |
|---|---|
| AP-01: malformed required input passes gate | Required-input checks validate the on-disk JSON object before calling optional-input readers that can swallow parse errors. Both CLI and MCP readers are covered. Absent/unreadable/invalid required inputs remain unmet; optional readers retain graceful degradation. |
| AP-02: crashed PoC becomes neutralised | A pure result classifier requires a recognized Forge text/JSON outcome for the selected test. Signal exits, killed processes, empty output, zero tests, unrelated test failures and inconsistent outcomes remain `not-runnable`. A completed, selected failing test can still establish neutralisation. |
| AP-03: unverified fix automatically accepted | Fixes and mitigations lacking a neutralised PoC or passing regression suite become `unverified`, with a reason and no automatic acceptance. Explicit auditor overrides remain supported. Regression success itself now requires evidence that tests executed. Unverified records remain in residual risks. |
| AP-04: shared-output merge loses provenance | A write that consumed its prior artifact inherits the original input-hash snapshots, including conflicting hashes when the new producer rereads a changed input. Missing/mismatched prior receipts remain unverified. Repeated writes within one invocation preserve lineage. A full rebuild that does not consume the old artifact starts fresh provenance. |
| AP-05: excluded sources enter shared corpus | Shared enumeration loads the full engagement scope and applies the existing scope matcher, including exclusions and explicit allowlists. Explicit directories outside conventional source roots are enumerated. Heuristic overrides, nested roots and generated-output exclusion remain covered. |
| AP-06: gas price depends on chain ordering | Gas price and provenance resolve per candidate chain alongside its native-token price. Unattributed live quotes cannot cross chains; Ethereum quotes can match the Ethereum registry identity. Ambiguous candidates stay unknown. Per-row notes state the applied gas quote. Scientific notation preserves small gas prices. |
| AP-07: compiler range marked pinned | Both config and pragma paths require a complete exact version expression for pinning. Disjunctions, intervals, inequalities and caret constraints remain unpinned. |

## Reproductions and regression coverage

[probe-results-after-fixes.json](probe-results-after-fixes.json) reruns the original seven review probes. Before/after differences include:

- Invalid report-prep JSON: gate accepted → gate refused.
- Crashed PoC: exploit-neutralised → not-runnable.
- Unexecuted verification: fixed/accept → unverified/no acceptance.
- Changed inherited input: no stale artifact → static-analysis artifact stale.
- Explicitly excluded source: included → excluded.
- Avalanche gas cost with Ethereum first: $2.00 → $0.02, unchanged by chain order.
- Compiler disjunction: pinned → unpinned.

The new `tests/test_all_phase_review_fixes.py` covers the reproducers plus controls for valid input, genuine executed PoCs, explicit manual overrides, full rebuilds, conflicting inherited snapshots, same-run repeat writes, legacy receipts, mixed-suite outcomes and tiny live gas quotes. Existing acceptance fixtures now supply actual verification evidence; the source-enumeration fixture now expects explicit scope to act as an allowlist.

## Validation

- **601 passed, 1 skipped** across the final targeted checks: [main targeted run](fix-final-targeted.txt) (545 passed, 1 skipped) and [remediation gates](fix-p9-gates.txt) (56 passed). This includes **47 new regression cases**.
- [Full suite](full-suite-fixes.txt): **22,950 passed, 9 failed, 19 skipped** in 562.65 seconds. Eight failures exactly match the previously reproduced baseline failures. The ninth was an outdated mitigation fixture using the unsupported `exploit-refuted` spelling; it now uses the producer's `exploit-neutralised` spelling and passes in the remediation-gate rerun. Two small production follow-ups made during the full run (numeric gas parsing and repeated writes within one provenance run) are covered by the final targeted run.
- [Failure comparison](failure-comparison.json) records the eight remaining baseline cases: installed-solc path expectations (2), pre-existing CLI/MCP parity drift, reviewer capability expectations, emitted-glyph guard, p3 documentation drift (2), and an external-tool availability mock mismatch. See the [earlier baseline reproduction](../root-cause-analysis-2026-09-05/baseline-failures.txt).
- [Lint](lint-fixes.txt): clean for all changed code/test files.
- [Type checking](typecheck-fixes.txt): 915 source files pass. As in the preceding repair, the temporary mypy configuration skips the installed NumPy stubs whose syntax is incompatible with the project's Python 3.11 target; repository configuration is unchanged.
- [Patch check](patch-check.txt): the repair-only patch applies cleanly to the saved pre-fix files.

## Operational boundaries

- Provenance inheritance is conservative at the whole-artifact level: a producer that consumes old output may retain its dependencies even if it recomputes some rows. This prevents false freshness; per-contribution lineage would allow finer invalidation. Reading an old artifact must pass through the tracked reader to inherit its receipt. Direct uninstrumented I/O remains outside the existing receipt mechanism.
- PoC automatic verdicts support Forge text and JSON. Unsupported or ambiguous result formats remain unverified and can be handled through an explicit auditor decision.
- Compiler pinning describes an exact declared version, not a verified installed compiler binary.
- Existing audit artifacts are not rewritten by these repairs. Rerun affected phases to regenerate them. A running MCP server must reload the changed Python code before it serves repaired behavior.
