# Phase 9 — Root-Cause Fix-Verdict Proposals (MCP prepare/apply)

**Artifacts:** `p9_remediation/rootcause-verdict-tasks.json`, `rootcause-verdicts.json`
**Engine:** `audit_core.phases.p9_remediation.fix_verdict_proposals`
**CLI:** `rootcause-verdicts-prepare` (`rvp`), `rootcause-verdicts-apply` (`rcva`)
**MCP:** `prepare_rootcause_verdicts`, `apply_rootcause_verdicts`

## Why — and why MCP instead of an LLM API

Whether a fix addresses the **root cause** or only masks the **symptom** is a judgment call; today it is approximated by a line-distance proxy (`rootCauseAddressed`). Phase 9 had no LLM assist at all. This pass lets the **connected MCP client's model** judge each fix — the framework never calls an LLM API (posture B).

## Handshake
1. **`prepare_rootcause_verdict_tasks`** → one task per fixed finding (`fix-identified` / `fix-referenced`) carrying the fix **diff** (`git show` of the fix commit), the finding's `rootCause` (from `triaged-findings.json`), and the **PoC re-run result** (`exploit-still-works` / `exploit-neutralised` / `not-runnable`). No LLM call; offline → diffs omitted, degrades cleanly.
2. The agent judges each fix.
3. **`apply_rootcause_verdicts`** → records `{rootCauseVerdict ∈ {fixed-root-cause, symptom-only, new-issue}, rootCauseRationale}` per finding in a **durable `rootcause-verdicts.json` overlay**, **never overwriting an existing verdict**, and rejecting invalid verdict values.

## It is evidence, not a decision
The verdict overlay is *corroborating evidence* the auditor uses when finalising remediation statuses (e.g. informing `status-overrides.json`). It never auto-accepts a fix — the accountable accept/reject on a contested fix stays with the auditor, and the tuned 9C status-derivation logic is left untouched.

## Data model
`RootCauseVerdictTask` / `RootCauseVerdictTasks` / `RootCauseVerdictApplyResult`.
