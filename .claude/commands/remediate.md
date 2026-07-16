---
description: Phase 9 — verify that fixes on a fix-branch resolve the audited findings via audit-core
argument-hint: <path-to-target-repo> [fix-branch]
---

Run Phase 9 remediation verification for the target using the **audit-core** MCP tools, delegating the fix verification to the `remediation-verifier` subagent.

**Target repo:** $ARGUMENTS (ask if empty). Output: `audit-output/p9_remediation/`. Consumes the report/findings from Phase 8 (`report.json`) and the triaged findings from Phase 7.

0. `set_phase("p9")` — narrow the tool surface to this phase. Then **load this phase's checklist** — invoke the `p9-remediate` skill (or read `.claude/skills/p9-remediate/checklist.md`), the exhaustive generated list of this phase's tools + external binaries; run against it and reconcile **run / N/A / skipped**.
1. `remediation_check` — diff the fix-branch against the audited baseline, verify each finding's **root cause** is actually fixed (not just the symptom), check deployment/upgrade safety, and detect regressions. Pass `fix_branch` and `base_branch` (defaults to the audited commit).
2. `remediation_review` — per-finding review of whether the fix is adequate and complete.
3. `remediation_finalize` — per-finding sign-off → terminal `remediation.json`.

Read `remediation.json`. Report each finding's status — **fixed / partial / mitigated / acknowledged / disputed** (the vocabulary `remediation.json` emits; `partial` covers an incomplete or regressed fix, `mitigated` a compensating control, `acknowledged` a fix not found / accepted as-is, `disputed` a contested finding) — with the commit/diff evidence, plus any upgrade-safety concerns the fix introduces. If the target is deployed, recommend `/monitor`.
