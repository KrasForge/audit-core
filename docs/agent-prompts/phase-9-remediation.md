# Phase 9 — Remediation

Paste the prompt below into VS Code Agent mode to verify fixes on a target repository. Fill in the repo path, fix branch, and base branch on the first lines.

---

## Prompt

```
Target repo: /path/to/target
Fix branch: fix/audit-findings
Base branch: main

Run audit-core Phase 9 (Remediation) on the repo above.

### Step 1: Run Remediation Check
Run remediation_check with the fix branch and base branch specified above.
Read audit://remediation.json. This verifies:

**Per-Finding Fix Verification:**
- Was the fix applied? (code diff matches the finding's target file/line)
- Does the fix address the root cause? (not just the symptom)
- Does the fix introduce new issues? (regressions, new attack vectors)
- Do existing tests still pass after the fix?

**Deployment Readiness:**
- Storage layout compatibility (for upgradeable contracts): no slot collisions between old and new
- Initializer safety: new state variables properly initialized
- Constructor/initializer parameter changes documented
- Migration steps required (if any)

**Operational Readiness:**
- Are new admin functions properly access-controlled?
- Do new features require monitoring or alerting changes?
- Are timelock delays appropriate for new privileged operations?

### Step 2: Review Results
For each original finding, present the remediation status:

| Status | Meaning |
|--------|---------|
| **Fixed** | Root cause addressed, fix verified, no regressions |
| **Partially Fixed** | Fix applied but incomplete — residual risk remains |
| **Not Fixed** | No changes addressing this finding |
| **Acknowledged** | Team accepts the risk, documented reasoning |
| **Disputed** | Team disagrees with the finding |
| **New Issue** | Fix introduced a new vulnerability |

### Summary
1. **Fix Coverage:** N/N findings addressed
2. **Fix Quality:** N fully fixed, N partially fixed, N not fixed, N acknowledged
3. **Regressions:** Any new issues introduced by fixes
4. **Deployment Blockers:** Storage collisions, missing initializers, migration gaps
5. **Operational Changes:** New admin functions, monitoring requirements, parameter changes

If all findings are addressed and no regressions exist, the audit is complete.
If regressions or partial fixes remain, recommend another review cycle.
```

---

## Tools

| Tool | Sub-Phase | Purpose | Output |
|------|-----------|---------|--------|
| `remediation_check` | 9A | Fix verification, deployment readiness, operational readiness | `remediation.json` |

---

## Parameters

| Parameter | Required | Description |
|-----------|----------|-------------|
| `repo` | Yes | Repository path |
| `fix_branch` | No | Branch containing fixes (default: current branch) |
| `base_branch` | No | Original audited branch for diff comparison |
| `output_dir` | No | Custom output directory |
| `deployment_info` | No | JSON string with deployment addresses for on-chain verification |
| `skip_tools` | No | Skip external tool execution |

---

## Input Artifacts

| Artifact | Source | Used By |
|----------|--------|---------|
| `audit://findings.json` | Phase 4 | Original finding set |
| `audit://triaged-findings.json` | Phase 7 | Severity-assigned findings (fallback) |
| `audit://test-results.json` | Phase 5 | Test suite baseline for regression detection |

---

## Output Artifacts

| Artifact | Description |
|----------|-------------|
| `audit://remediation.json` | Per-finding fix status, deployment readiness, operational readiness |

---

## Upgrade Safety Checks

For upgradeable contracts, remediation must verify:

| Check | Risk if Failed |
|-------|---------------|
| **Storage layout preserved** | Silent data corruption after upgrade |
| **New variables appended (not inserted)** | Existing slot values shift → broken state |
| **No `selfdestruct` in new implementation** | Destroys proxy permanently |
| **Initializer for new state** | New variables uninitialized → zero values in production |
| **`_authorizeUpgrade` still protected** | Unauthorized upgrade path introduced |
| **Beacon/diamond facet compatibility** | Cross-facet storage collision |

---

## Regression Detection

A fix is a regression if it:

1. **Breaks an existing test** — the fix changed behavior that a test depends on
2. **Introduces a new vulnerability** — the fix opens a different attack vector
3. **Widens the attack surface** — the fix adds new external functions or callbacks
4. **Changes trust assumptions** — the fix adds a new admin role or removes a timelock
5. **Modifies accounting** — the fix changes how values are calculated in a way that affects other functions

---

## When To Re-Run Earlier Phases

| Situation | Re-Run Phase |
|-----------|-------------|
| Fix adds new contracts or significant new code | Phase 1 (Fingerprinting) + Phase 3 (Triage) |
| Fix changes upgrade model or proxy pattern | Phase 1 (Fingerprinting) — storage layout |
| Fix modifies token flow paths or fee calculations | Phase 2 (Threat Modeling) — value flow |
| Fix introduces new external dependencies | Phase 1 (Dependency Scan) |
| Fix changes access control model | Phase 2 (Trust Boundaries) |
| Multiple fixes interact with each other | Phase 5 (Dynamic Analysis) — integration testing |
