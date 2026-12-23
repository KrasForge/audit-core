---
name: p4-review
description: Phase 4 manual review of a smart-contract audit target — perform the human-in-the-loop review lanes, check each threat-model invariant by hand, hunt business-logic and composition bugs, and record confirmed findings. Use when doing the manual review, or when you need the exhaustive Phase-4 lane/tool checklist. Dispatches every review lane whose surface the target has, not just the top-ranked one.
---

# Phase 4 — Manual review

The human-in-the-loop phase: read the prioritised loci, verify each invariant by hand,
hunt the bugs no generic detector catches, and record confirmed findings.

## Run

1. `set_phase("p4")`.
2. **Orient first:** read `p1_fingerprinting/skeleton.md` and the review lanes from
   `p2_threat_modeling/threat-model.json` (built by `review_planning`).
3. `review_prep`, `surface_sweep` (enumerate every consequence per attacker-controlled /
   privileged entrypoint — work the whole surface, not the first finding),
   `review_workspace`, then the lane tools (`business_logic_review`, `lifecycle_review`,
   `async_composition`).
4. **Actually perform the review:** open the cited contracts/functions, check the listed
   invariants, and record with `add_finding` / `add_suspicious_site` /
   `promote_to_exploit_candidate` / `add_untested_invariant`. When one call by a stranger
   triggers the bug, state its `bugCondition` in the promotion: `exploit_prep` then
   searches for the input with Halmos.
5. Delegate to the **`manual-reviewer`** lead, which fans out to its ten lane
   specialists; `/review` drives this flow.

## Completeness

Dispatch **every** review lane whose surface the target has — `business-logic` always;
`spec-conformance` whenever `p2_threat_modeling/expected-policies.json` reconstructed any
policy (usually every target with docs/NatSpec); `account-abstraction` whenever the target
has an ERC-4337 / ERC-6900 / ERC-7579 / EIP-7702 / Safe-module surface; the others
(access-control, accounting, oracle/pricing, reentrancy/composition, upgradeability,
cross-chain, MEV/ordering) whenever their surface is present. See
[`checklist.md`](checklist.md) for the exhaustive p4 tool list. Skip a lane only when its
surface is genuinely absent (record which and why) so no bug class silently sits out.

`lane-briefing.json` is what makes that reconciliation checkable: `summary.lanesRoutable`
names every lane it can address, and a lane with `leadCount: 0` carries the `reason` its
entry is empty. An empty entry is a derived N/A; a **missing** entry is a wiring hole and
must not be recorded as "no surface". Full playbook:
[`../../../openwiki/pipeline/phases.md`](../../../openwiki/pipeline/phases.md).

## Phases run in order

One phase at a time, and each finishes before the next begins. The phase-order
gate enforces this at the tool boundary, but only against *skipping* a phase —
it has no notion of a phase being IN PROGRESS in another session, so nothing
stops a later phase opening alongside a running one. Do not recommend or start a
later phase "in parallel" with this one; the parallelism this pipeline wants is
fanning out lanes and specialists WITHIN a phase.

The cost is not theoretical. A p6 that starts before p5 finishes does not fail:
`exploit_prep` declares p5's `test-results.json` with `gate: "degrade"`, so it
self-stamps `degraded`, `degraded` is accounted for, and the phase closes on a
run that never saw p5's counterexamples.

And a waiver is never the way past a phase that has not finished. It is for a
tool that does not apply to this target. Waiving another session's open tools
closes out its in-flight work, and it is not told. (#3590)
