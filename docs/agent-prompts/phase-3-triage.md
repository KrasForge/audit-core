# Phase 3 — Automated Triage

Paste the prompt below into VS Code Agent mode to run automated triage on a target repository. Fill in the repo path on the first line.

> **System prompt:** For deeper triage logic including classification rules, protocol-specific routing, and cross-referencing matrices, load [triage-agent.md](triage-agent.md) as the system prompt.

---

## Prompt

```
Target repo: /path/to/target

Run audit-core Phase 3 (Automated Triage) on the repo above.

### Step 1: Static Analysis
Run standard_static_analyzers.
Read audit://static-analysis.json. This runs:
- Slither detectors (all severity levels)
- Aderyn analysis
- Custom pattern matching (audit-core bug class patterns)
- Bytecode analysis (if compiled artifacts exist)
- Visualization-based structural analysis

Use llm=True if LLM_BACKEND is configured — this enhances pattern classification.

Summarize raw findings count by severity and detector source.

### Step 2: Triage Workflow
Run triage_workflow.
Read audit://triage.json. This pipeline:
1. Sorts findings by severity and confidence
2. Deduplicates across detector sources
3. Cross-references against threat-model risk clusters
4. Runs FP classification to filter likely false positives
5. Produces a triaged finding set: confirmed / suspicious / dismissed

Use llm=True if LLM_BACKEND is configured — improves FP classification accuracy.

For each finding, verify:
- Is the risk cluster assignment correct?
- Does the FP classification make sense? (Check the "never auto-dismiss" list below)
- Are high-risk cluster findings promoted appropriately?

### Step 3: Coverage Analysis
Run coverage_analysis.
Read audit://coverage-analysis.json. Extract:
- Line/branch/function coverage per contract
- Zero-coverage contracts (highest risk — no tests protect this code)
- Critical-path coverage gaps (core accounting, auth, token transfer functions with low coverage)

Cross-reference coverage gaps against triage results:
- Findings in zero-coverage contracts → promote to "confirmed" if currently "suspicious"
- Findings in >80% coverage contracts with no related test failures → higher confidence in the finding (the test didn't catch it despite exercising the code)

### Summary
Present the triage results:
1. **Finding Distribution:** N confirmed, N suspicious, N dismissed (with source breakdown)
2. **Risk Cluster Mapping:** Which risk clusters have the most findings?
3. **Coverage Gaps:** Which critical contracts have <30% coverage?
4. **Promoted Findings:** Any findings promoted due to coverage gaps or risk cluster overlap
5. **Top 10 Findings:** Ranked by severity × confidence × risk cluster priority

Recommend proceeding to Phase 4 (Manual Review). Highlight which findings and contracts need the most manual attention.
```

---

## Tools

| Tool | Sub-Phase | Purpose | Output |
|------|-----------|---------|--------|
| `standard_static_analyzers` | 3.1 | Slither + Aderyn + custom patterns + bytecode + visualization | `static-analysis.json` |
| `triage_workflow` | 3.2 | Sort → dedup → cross-reference → FP classify → output | `triage.json` |
| `coverage_analysis` | 3.3 | Line/branch/function coverage gap analysis | `coverage-analysis.json` |

---

## Input Artifacts

| Artifact | Source | Used By |
|----------|--------|---------|
| `audit://scope.json` | Phase 0 | Scope filter for static analysis |
| `audit://fingerprint.json` | Phase 1 | Protocol category for pattern routing |
| `audit://threat-model.json` | Phase 2 | Risk clusters for cross-referencing |
| `audit://invariants.json` | Phase 2 | Invariant violations boost finding confidence |

---

## Output Artifacts

| Artifact | Description |
|----------|-------------|
| `audit://static-analysis.json` | Raw static analysis results from all detectors |
| `audit://triage.json` | Triaged findings: confirmed / suspicious / dismissed |
| `audit://coverage-analysis.json` | Coverage gaps per contract and function |

---

## Never Auto-Dismiss

These finding types must always be reviewed manually, even if the FP classifier flags them:

- Reentrancy in any function that transfers tokens or updates balances
- Access control issues on state-changing functions
- Oracle price staleness or manipulation vectors
- Integer overflow/underflow in accounting or share price math
- Uninitialized storage in upgradeable contracts
- `delegatecall` to user-controlled addresses
- Missing return value checks on external calls
- `tx.origin` used for authentication

---

## Triage Classification Criteria

| Classification | Criteria |
|----------------|---------|
| **Confirmed** | Finding matches a known vulnerability pattern with high confidence AND maps to an active risk cluster AND has supporting evidence (code path, state requirement) |
| **Suspicious** | Finding matches a pattern but confidence is medium, OR the risk cluster mapping is uncertain, OR the code path hasn't been fully traced |
| **Dismissed** | Finding is flagged by a detector but has a clear mitigation in the code (e.g., reentrancy guard present, access control exists), OR it's a known false positive pattern for this detector |

---

## Coverage-Adjusted Triage

| Finding Location Coverage | Triage Adjustment |
|--------------------------|-------------------|
| 0% line coverage | Promote one level (suspicious → confirmed) |
| <30% line coverage | Flag as "under-tested — verify manually" |
| >80% line coverage | Higher confidence in the finding (tests exercise this code but miss the bug) |
| 100% branch coverage | If finding exists despite full branch coverage, it's likely a logic error not a missing-path issue |
