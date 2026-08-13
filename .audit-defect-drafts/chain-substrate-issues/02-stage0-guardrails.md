**Stage 0 of #EPIC.** Cheap guardrails that change no semantics.

### Problem
The chain pool is everything, so noise dominates. Of 180 findings: 82 carry a blank classification, and all 250 enabler-role steps came from findings with `status="investigation"`, `poc.verified=false` and **empty preconditions**.

### Change
1. **Restrict the pool** to findings that are poc-verified or state a precondition (41 of 180 here).
2. **Rank, never emit.** Output candidate groupings carrying the linking evidence, not graded chains.

### Acceptance
- No chain graded above its max member without a verified transition. (Already holds after the #3762 escalation floor: `escalated` is 0 of 68.)
- A finding with no precondition and no verified PoC never occupies an enabler slot.

### Files
`src/audit_core/phases/p6_exploit_development/chained_exploit.py`

Effort: S. Safe to land immediately; no artifact invalidation.
