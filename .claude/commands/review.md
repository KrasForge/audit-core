---
description: Phase 4 — build the manual-review plan (lanes, invariants, focus areas) via audit-core
argument-hint: <path-to-target-repo>
---

Prepare the Phase 4 manual review for the target using the **audit-core** MCP tools.

**Target repo:** $ARGUMENTS (ask if empty). Output: `audit-output/p4_manual_review/`.

0. `skeleton` — build the signature-level source skeleton and **read `audit-output/p1_fingerprinting/skeleton.md` first**. It shows every contract/module, its declarations, and every function/modifier signature with bodies elided to `{ /* N lines */ }` — the whole control surface at a fraction of the tokens. Orient on it, then open the *full* body of a specific function from the real source only when a lane sends you there. (Solidity + the Rust/Cairo/Move/Sway/Aiken/TON-FunC/Tact packs are supported.)
1. `review_planning` — build review lanes from the fingerprint + threat model + triage output (control-plane, value-flow, oracle, upgradeability, composability, …).
2. `review_prep`, then the lane reviews (`business_logic_review`, `lifecycle_review`) — per-lane checklists, the invariants to verify by hand, and the specific functions/loci to inspect.

Read the artifacts. Then **actually perform the review**: for each high-priority lane, open the cited contracts/functions, check the listed invariants, and record confirmed issues. Use the `severity-analyst` subagent to calibrate anything you confirm. Report confirmed findings with file:line references and which invariant each one breaks.
