# Phase 4C — Finding Proposals (MCP prepare/apply)

**Artifacts:** `p4_manual_review/finding-proposal-tasks.json`, `finding-proposals-applied.json`
**Engine:** `audit_core.phases.p4_manual_review.finding_proposals`
**CLI:** `audit-core finding-proposals-prepare <repo>` (alias `fpp`), `audit-core finding-proposals-apply <repo> --proposals <file>` (alias `fpa`)
**MCP:** `prepare_finding_proposals`, `apply_finding_proposals`

## Why — and why MCP instead of an LLM API

Manual review (Phase 4) is **40–60% of an audit** and, uniquely, had *no* generative assist: the 4A tier builds a risk-ordered review work-queue (`review-prep.synthesisLeads`) and the 4B tier a 12-objective attack checklist (`review-workspace.attackChecklist`) — but every finding cell is left empty for the auditor to fill by reading code. This is the single largest blank-page cost in the pipeline.

This pass turns that into review-and-confirm under **posture B: the framework never calls an LLM API.** The reasoning lives in the **connected MCP client's model** (Claude, Copilot, a custom agent) already driving the pipeline; audit-core only prepares the work-list and applies the answers — no API keys, no model routing.

## The handshake

```
prepare_finding_proposals ─▶ finding-proposal-tasks.json ─▶ (agent reads source, reasons) ─▶ apply_finding_proposals ─▶ findings.json (status="proposed") + audit trail
```

1. **Prepare** (`prepare_finding_proposal_tasks`) — deterministic, no LLM call. Turns each 4A work-queue lead and each *relevant* 4B attack-checklist cell into an ordered **task** carrying the code target (entry point / contract), the objective, the 4A/4B context, and a `schemaHint` for the `Finding` shape to return. Highest-priority leads first, capped at `--max-tasks` (default 40). It does **not** embed source — the agent reads the repo itself.

2. **The agent** works each task: reads the source for the objective and returns a proposed finding, a `kind="suspicious-site"` lead, or nothing if the code is safe on that axis. The instructions require every claim to be grounded in the source.

3. **Apply** (`apply_finding_proposals`) — writes each proposal into `findings.json` with **`status="proposed"`** (or into `suspicious-sites.json` for a site), idempotently by `(file, line, title)`, and **never overwrites a finding the auditor has already confirmed** at that site (any status other than `proposed`). `finding-proposals-applied.json` records what was added vs skipped, so *proposed ≠ confirmed* stays auditable.

## Data model

`FindingProposalTask` (`{taskId, kind, target, objective, priority, context, instructions}`) rows compose `FindingProposalTasks` (`{tasks, taskCount, schemaHint, notes}`). Apply returns `FindingProposalApplyResult` (`{findingsAdded, sitesAdded, skipped, addedCount, notes}`).

## What stays human

The confirm/reject judgment on each proposal, and genuine novel-bug discovery that no upstream signal (transfer site, gas pattern, spec drift, checklist cell) points at. Proposals raise recall and kill blank-page time; the accountable decision that a hypothesis is a *real* bug remains the auditor's — every proposal lands as `status="proposed"` for exactly that review.

## Example

```bash
# 1. prepare the review work-list for the connected agent
audit-core finding-proposals-prepare ./target

# 2. (the agent reads finding-proposal-tasks.json, reads the source for each
#     lead, and writes proposals.json)

# 3. apply the proposals as status="proposed" findings (never clobbers confirmed)
audit-core finding-proposals-apply ./target --proposals proposals.json
```

Via MCP the agent calls `prepare_finding_proposals`, reasons over the source in its loop, then calls `apply_finding_proposals` — no intermediate file needed. The auditor then confirms or rejects each `status="proposed"` finding through the normal 4C `add_finding` flow.

## Pattern

This is the second application of the posture-B `*_prepare` / `apply_*` reference (see `docs/6. exploit-development/author-field-proposals.md`): a prepare tool that emits a task bundle + schema, and an apply tool that merges the agent's answer as *proposed*, fill-empty / never-clobber-confirmed, audited. The same shape extends to 7C severity, 8C writeups, and the 9 fix-review verdict.
