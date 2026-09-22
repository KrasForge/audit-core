# All-phase framework review — 2026-09-05

**Repair update:** All seven findings below are addressed. See [FIXES.md](FIXES.md) for changes, validation, and operational boundaries. The observations below describe the pre-fix tree.

Seven additional defects reproduced against the current working tree. This is a risk-focused pass across all 11 phases, covering source selection, artifact boundaries, evidence states, economics, reporting, remediation and monitoring. It is not an exhaustive line-by-line audit of every detector or a live execution of external tools. Production files were not changed during this review.

Reproduction: `python .audit-defect-drafts/all-phases-review-2026-09-05/reproduce.py`. The script creates only temporary target/artifact files. It mocks external process results for the PoC checks. Exact observations are in [probe-results.json](probe-results.json). Existing-test results are in [verification.txt](verification.txt). [phase-inventory.json](phase-inventory.json) inventories modules, not a claim that each module was individually reviewed.

## Confirmed findings

### AP-01 — Required malformed artifacts pass the report gate (high priority)

Locations: [phase_inputs.py:1587](/home/ik/audit-core/src/audit_core/phase_inputs.py:1587), [mcp_server.py:100](/home/ik/audit-core/src/audit_core/mcp_server.py:100), [cli.py:479](/home/ik/audit-core/src/audit_core/cli.py:479).

`check_preconditions` treats any readable artifact without an incompleteness stamp as sufficient. Its actual CLI/MCP readers catch JSON errors and return `{}`, discarding the failure signal before the gate sees it. A required `report-prep.json` containing `{ invalid` therefore passes the `report_write` refusal gate. The same fixture fails with a strict JSON reader. A warning from an optional-input loader is not enforcement of a required-input contract.

Impact: authoritative reporting can proceed on unusable upstream evidence. The shared reader/gate composition also applies to other declared phase preconditions. Repair direction: preserve parse/read failure as a distinct outcome at required boundaries; use a strict reader for gates and keep graceful optional-input behavior separate. Test malformed JSON and non-object payloads through both entrypoints.

### AP-02 — Crashed PoC processes are labeled exploit-neutralised (high priority)

Location: [automated_remediation.py:285](/home/ik/audit-core/src/audit_core/phases/p9_remediation/automated_remediation.py:285).

`reexecute_poc` interprets every nonzero result as neutralisation unless it matches a finite setup-error string list or the special timeout code 124. It never requires evidence that the intended test ran and failed. Results 137 / `Killed`, -11 / empty output, and 1 / empty output all return `exploit-neutralised`. Controls for compilation failure and timeout correctly return `not-runnable`.

Impact: resource failures and process crashes become positive evidence of a security fix. Repair direction: classify infrastructure failures separately and require target-test execution plus an interpretable failure result; unsupported or ambiguous output remains unverified. Exit status alone cannot establish exploit neutralisation.

### AP-03 — Remediation automatically accepts fixes with no runnable verification (high priority)

Locations: [manual_remediation.py:335](/home/ik/audit-core/src/audit_core/phases/p9_remediation/manual_remediation.py:335), [automated_remediation.py:499](/home/ik/audit-core/src/audit_core/phases/p9_remediation/automated_remediation.py:499).

A record with `status=fix-identified`, `rootCauseAddressed=true`, `pocResult=not-runnable`, and `regressionResult=not-run` becomes `status=fixed`, `verdict=accept`, with no qualification. The decision only blocks positive refutations; missing verification falls through to acceptance. Upstream `rootCauseAddressed` can itself mean merely that a substantive diff covers the finding's line, rather than a demonstrated semantic repair.

This is independent of AP-02: even a correctly classified unavailable PoC can be accepted. Repair direction: require affirmative verification for automatic acceptance, retain an unverified state when execution is unavailable, and preserve explicit auditor overrides as accountable decisions. A line-overlap heuristic should not independently establish that the root cause is fixed.

### AP-04 — Merged artifacts forget earlier producers' input provenance (high priority)

Locations: [artifact_provenance.py:66](/home/ik/audit-core/src/audit_core/artifact_provenance.py:66), [_sa_merge.py:156](/home/ik/audit-core/src/audit_core/phases/p3_automated_triage/_sa_merge.py:156).

Producer A writes a static-analysis row based on input A. Producer B reads that artifact, retains A's row and adds B's row based on input B. The write receipt replaces A's receipt and deliberately excludes the artifact's own read hash, so only B's input survives. Changing input A then produces an empty stale-receipt result, although A's stale row remains in the output. Changing B's input is correctly detected.

This is a gap in the provenance repair added in the preceding task, not an unrelated historical defect. Shared-output merge semantics need corresponding provenance semantics. Repair direction: retain the dependencies of carried-forward contributions, preferably per producer/contribution; only replace lineage for data actually recomputed. Do not rehash old inputs at merge time and thereby bless stale data as fresh.

### AP-05 — Shared source enumeration ignores scope exclusions (medium priority)

Location: [fork_delta.py:1512](/home/ik/audit-core/src/audit_core/phases/p1_fingerprinting/fork_delta.py:1512).

With `inScope=[src/Included.sol]` and `outOfScope=[src/Excluded.sol]`, `gather_sources` returns both files. `iter_source_paths` reads only `inScope`, uses it to override heuristic skipped directories, and applies neither the allowlist nor explicit exclusions. Many p1–p3 producers consume this enumerator; for example, arithmetic and access scans pass its corpus directly into analysis.

Impact: upstream facts and scan workload include excluded code. Later scope filters on findings/review queues can limit some downstream effects, but do not make the underlying corpus in-scope. Repair direction: use the shared scope matcher for the analysis corpus and represent any dependency-context corpus separately. Preserve explicit inclusion of otherwise skipped paths and nested-project support.

### AP-06 — Candidate gas costs depend on scope chain ordering (medium priority)

Location: [economic_modeling.py:510](/home/ik/audit-core/src/audit_core/phases/p6_exploit_development/economic_modeling.py:510).

Gas price is selected once from the first chain declaring a price, while native-token denomination is selected per candidate. For an Avalanche candidate using 1,000,000 gas at AVAX $20, with Ethereum 100 gwei listed first and Avalanche 1 gwei second, gas cost is $2.00. Reversing those same chain records produces the correct $0.02. The candidate has an explicit chain ID throughout.

Impact: gas costs and, where value is known, profitability calculations can be materially wrong. The probe isolates gas cost and leaves unknown TVL explicitly undetermined. Repair direction: resolve gas price, denomination and provenance together for each candidate's chain, including live/default prices; record ambiguity when a chain cannot be attributed.

### AP-07 — A multi-version compiler pragma is reported pinned (medium priority)

Location: [sbom_ingestion.py:803](/home/ik/audit-core/src/audit_core/phases/p0_scoping/sbom_ingestion.py:803).

A source containing `pragma solidity 0.8.20 || 0.8.21;` yields `('0.8.20 || 0.8.21', true)` from `detect_compiler`. The parser labels any pragma beginning with a digit as exact and decides pinning by the number of distinct strings, rather than whether that string denotes one exact version.

Impact: p0's compiler pinning assertion is false and the range can also reach version-oriented consumers as if it were a concrete version. Repair direction: recognize a complete exact-version expression, not just its first character; preserve disjunctions/ranges as unpinned constraints. Cover config-derived values as well as pragmas.

## Validation

Focused existing tests: **1161 passed, 1 skipped in 212.92 seconds**. The seven probes separately reproduce the uncovered behaviors; a passing regression suite does not cover these cases.

Command:

```sh
python -m pytest -q tests/test_sbom_ingestion.py tests/test_fork_delta.py tests/test_review_planning.py tests/test_sa_merge.py tests/test_lane_convergence.py tests/test_formal_verify.py tests/test_invariant_discharge_gate.py tests/test_economic_modeling.py tests/test_manual_severity_judgment.py tests/test_manual_report_writing.py tests/test_automated_remediation.py tests/test_manual_remediation.py tests/test_monitoring_setup.py tests/test_monitor_compile_wiring.py tests/test_phase_inputs.py
```

## Phase coverage

| Phase | Paths reviewed / checks | Outcome |
|---|---|---|
| p0 Scoping | SBOM project/compiler aggregation and compiler pragma resolution | AP-07; SBOM tests |
| p1 Fingerprinting | Shared source roots, scope discovery and corpus enumeration | AP-05; fork-delta tests |
| p2 Threat modeling | Review planning intake/DoS injection and allocation filtering before budget caps | No additional confirmed local defect; upstream AP-05 applies; planning tests |
| p3 Automated triage | Shared run merge and detector corpus consumers | AP-04 and AP-05; merge tests |
| p4 Manual review | Discovery grouping, shared brief/lane identity and convergence promotion | No additional confirmed local defect; convergence tests |
| p5 Dynamic analysis | Formal-verification degradation/fallback, invariant discharge assumptions, result parsing and untested-property reconciliation | No additional confirmed defect in inspected paths; formal/discharge tests |
| p6 Exploit development | Per-candidate economics and chain/price provenance | AP-06; economics tests |
| p7 Severity | Property polarity, explicit ungraded records, source-ID dedup and auditor severity prior | No additional confirmed defect; severity judgment tests; policy concern below |
| p8 Reporting | Required-input gate, report rebuild/merge, identity and coverage propagation | AP-01; report writing and gate tests |
| p9 Remediation | PoC execution, diff evidence, derived acceptance/status | AP-02 and AP-03; automated/manual remediation tests |
| p10 Monitoring | Invariant-to-monitor coverage, trace closure and backend compile targeting | No additional confirmed defect; setup/compile wiring tests |

## Investigated but not counted as confirmed defects

- p7 explicitly defaults ambiguous property records to violations. That deserves a policy decision about unsupported findings, but this pass did not reproduce a normal producer-to-consumer flow bypassing p7's `notGraded` guard. It is not included in the seven confirmed defects.
- p10 coverage pairs invariants and monitors by position. In the inspected setup flow both are freshly derived from the same filtered ordering, so reversing a synthetic input list would not demonstrate a production defect.
- p10 Defender compilation deliberately shares the helper that selects one chain and its addresses. The Forta path receives chain IDs through different backend options; a presumed shared-address mismatch was not established.
- p8 keeps existing-only report findings by design to preserve authored material. Retention alone is insufficient evidence of incorrect withdrawal handling.

No live chain calls, deployments, external prover runs or target-repository modifications were made for this pass. Existing tests provide regression context; they do not invalidate the separately reproduced defects.
