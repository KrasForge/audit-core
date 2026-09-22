# Repairs following the audit-run defect investigation

The source fixes address the residual mechanisms confirmed in the investigation. Existing repairs already present in the working tree were preserved. Historical audit output under `/home/ik/audit-targets/` was not rewritten or treated as fresh execution evidence.

| Mechanism | Resulting behavior | Main source |
|---|---|---|
| Stale artifacts accepted because files exist | CLI/MCP JSON reads and atomic phase writes record run identity, producer, output hash and consumed input hashes. Validation detects changed inputs, modified outputs and transitive downstream staleness. Invalidated legacy artifacts are checked against the defect timestamp; missing timestamps remain explicitly unverified. | `artifact_provenance.py`, `artifact_io.py`, `tool_defects.py` |
| Confirmed diagnosis requires an already applied fix | `repairStatus` separates `reported`, `deferred` and `fixed`; completing a repair preserves the original diagnosis and fills repair evidence. Deferred coverage remains visible in validation and reports. CLI and MCP accept the status. | `tool_defects.py`, `cli.py`, `mcp_server.py` |
| Errored tools look identical to tools never attempted | Closure includes `attempted`, `errored` and `neverRun`. Failed analysis still leaves its phase open. | `phase_closure.py` |
| Scope is applied only to one queue intake | Planning filters entry points and late DoS additions; allocation filters before budgeting. Paths are retained in queue records. The shared source selector now retains directory-allowlist meaning after normalizing `src/`. | `sol_scope.py`, `review_planning.py`, `review_allocation.py` |
| Direct and aliased storage receive different analysis | One pure storage-reference resolver handles explicit storage bindings, alias chains, member/index paths, scope visibility and ambiguous rebindings. DoS, negative-space and chain-substrate analyses reuse it. | `solidity_references.py`, `dos_scan.py`, `negative_space_family.py`, `chain_substrate.py` |
| Storage gap detection depends on identifier spelling | Underscore-prefixed and suffixed gap reservations are recognized; function-local names cannot pretend to reserve contract storage. | `proxy_scan.py` |
| Effect analysis ignores receiver/callee information | Known interface `view`/`pure` calls do not acquire a mutable interaction effect. Explicit local interface receivers and address `functionCall` wrappers are recognized. IR instructions retain complete source text for analysis. | `effect_scan.py`, `logic/typed_ir.py` |
| Unsupported labels become negligible economics | Unrecognized classifications remain undetermined. Candidate gas measurements override the documented 500,000-unit estimate; USD costs use the selected chain's native denomination. A missing native quote or ambiguous multi-chain attribution remains unknown. | `economic_modeling.py` |
| Lane labels manufacture independent corroboration | Discovery IDs are required for independent corroboration. Shared discovery IDs, lane origins or brief IDs join into one origin group. Promotion and finding annotations use independent discovery counts; descriptive lane agreement remains available. CLI/MCP finding recording accepts `discoveryId` and `briefId`. | `lane_convergence.py`, `manual_findings.py`, `models.py` |
| Markdown splitting destroys public transaction references | Redaction keeps the complete narrative while suppressing assignment heuristics inside code spans. Transaction hash lists may carry numeric block annotations; unrelated prose cannot pass public-reference status to a later secret. | `redact.py` |
| Previously prepared prose follows a reused display ID | Report-writeup application checks the prepared/explicit stable `sourceId` against the current finding and refuses a mismatched identity. | `report_proposals.py` |
| Nested Foundry projects cannot execute invariant campaigns | Harness paths identify the owning Foundry project; the isolated workspace retains the container layout and runs the campaign inside that project. Ambiguous roots are reported explicitly. | `build_roots.py`, `invariant_kill_rate.py` |
| Compiler imports follow symlinks outside allowed roots | Solc receives resolved remapping destinations and uses the common bounded subprocess runner, including a timeout and 2 GiB memory ceiling. | `build_roots.py`, `smtchecker.py`, `runner.py` |
| A skipped Halmos run still writes target harnesses | `skip_tools` returns before harness generation. Explicit `generate_only` / `--generate-only` prepares without execution, available through Python, CLI and MCP. | `halmos_harness.py`, `cli.py`, `mcp_server.py` |

Source paths above are relative to `src/audit_core/`; phase module names live in their existing phase directories.

## Verification

All 38 new regressions pass. They are collected in `tests/test_audit_root_cause_regressions.py`, with existing economic, lane, lifecycle and Halmos fixtures updated for the explicit new contracts. They cover positive controls as well as rejected/unknown cases, input changes with preserved timestamps, transitive invalidation, concurrent run isolation, CLI receipt integration, scope intake/budgeting, stable report identity and bounded compiler invocation.

- Ruff: clean for all source and test files changed by these repairs.
- Compilation: `python -m compileall -q src` passed.
- Mypy: 915 source files passed with a temporary override excluding the installed NumPy stubs. The ordinary configured invocation stops because the Python 3.14 environment's NumPy stubs contain Python 3.12 syntax while this project's target is Python 3.11. Repository configuration was not changed.
- Full suite: **22,906 passed, 13 failed, 19 skipped** in 710.05 seconds. Five failures were subsequently addressed (economic fixture chain attribution, queue template/schema expectations, declared scope input, and Markdown redaction). The final follow-up covering those changes passed **927 tests, 1 skipped**. The remaining **8 failures** were independently reproduced in the pre-fix tree. See `verification-fixes.txt`.

Eight remaining failures were reproduced in a scratch tree restored from HEAD plus the pre-fix working-tree patch and the existing untracked source files:

1. Two Certora tests expect `solc8.19`, while the installed compiler resolves to an absolute solc-select path.
2. The preexisting `deploy-audit` command has no MCP peer in the parity test.
3. The account-abstraction reviewer grants Bash/Blockscout tools beyond its test allowlist.
4. An emitted-string glyph guard rejects two preexisting exploit harness strings.
5. Two documentation drift guards find stale tool counts.
6. A visualization test patches the module's availability probe but the shared skip-reason helper sees the installed tools through a different probe.

These remaining failures were not introduced by the repair set. Their restored-baseline output is saved in `baseline-failures.txt`.

## Boundaries

Receipts cover observed artifact reads and writes through the shared boundaries. They do not retroactively attest legacy artifacts, every raw source-file read, loaded Python module revisions, or live blockchain state. Declared dependency edges supplement observed input edges; undeclared/unobserved dependencies cannot be inferred as evidence. Old engagement artifacts still require rerunning their affected producers. Use a fresh CLI interpreter or restart an existing MCP server so it loads the repaired modules.

The Solidity analysis remains a lightweight frontend, not complete compiler-level alias or call resolution. Unknown bindings and overload ambiguity are conservative. A discovery ID records asserted provenance; it does not prove investigators never communicated. Native-token quotes are supplied evidence and the remaining unmeasured gas estimate stays labeled as assumed.

No full external solver, fuzzing or engagement audit campaign was executed. Process invocation, harness routing and lifecycle behavior were exercised with scratch trees and mocked external runners.
