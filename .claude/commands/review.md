---
description: Phase 4 — perform the manual review (lanes, invariants, focus areas) via audit-core
argument-hint: <path-to-target-repo>
---

Perform the Phase 4 manual review for the target using the **audit-core** MCP tools, delegating the review itself to the `manual-reviewer` subagent (and severity calibration to `severity-analyst`).

**Target repo:** $ARGUMENTS (ask if empty). Output: `audit-output/p4_manual_review/`.

0. `set_phase("p4")` — narrow the tool surface to this phase. Then **load this phase's checklist** — invoke the `p4-review` skill (or read `.claude/skills/p4-review/checklist.md`), the exhaustive generated list of this phase's tools + external binaries; run against it and reconcile **run / N/A / skipped**.
1. **Orient before reading source.** Read `audit-output/p1_fingerprinting/skeleton.md` (produced in Phase 1 — run `/fingerprint` first if absent): every contract/module and every function/modifier signature with bodies elided to `{ /* N lines */ }`, the whole control surface at a fraction of the tokens. Open a function's *full* body from the real source only when a lane sends you there. Also read the **review lanes** from Phase 2's `p2_threat_modeling/threat-model.json` (built by `review_planning`; run `/threat-model` first if absent).
2. `review_prep` — transfer sites, auth surface, dependency CVEs, upgrade-safety and gas checks.
3. `review_workspace` — accounting equations, cross-contract accounting, MEV surface, fuzz scaffolds.
4. Lane reviews as the plan dictates: `business_logic_review`, `lifecycle_review`, `async_composition` — per-lane checklists, the invariants to verify by hand, and the specific loci to inspect. **Cover every review lane that applies** to the target, not just the top one — the `manual-reviewer` lead fans out to its nine lane specialists (access-control, accounting, oracle-pricing, reentrancy-composition, upgradeability, cross-chain, mev-ordering, business-logic, spec-conformance — the last whenever `p2_threat_modeling/expected-policies.json` reconstructed any policy); a lane is skipped only when its surface is genuinely absent from the target (record which and why).

Read the artifacts, then **actually perform the review**: for each high-priority lane, open the cited contracts/functions, check the listed invariants, and record what you find with `add_finding` / `add_suspicious_site` / `promote_to_exploit_candidate` / `add_untested_invariant`. Use the `severity-analyst` subagent to calibrate anything you confirm. Report confirmed findings with `file:line` references and which invariant each one breaks. **Every finding you record here must be demonstrable** — promote each with `promote_to_exploit_candidate` so Phase 6 can build its runnable PoC; a finding that can't be demonstrated (and isn't a genuine informational / centralization / design N/A) is a suspicion to keep digging on, not yet a reportable bug. Recommend `/dynamic` (fuzz the invariants) or `/exploit` (build PoCs — every bug ships with one).

**If the lanes run in separate containers**, pass each recorder call `lane_shard="<lane>"` and run `merge_lane_shards` once after they join. The recorders' `artifact_lock` is a per-host kernel primitive, so it serialises parallel lanes on one machine (#3300) and nothing at all across containers, where the appends would drop findings silently. Sharded, each lane writes only its own file and the merge is the single writer that allocates every id; promote by the shard-local key the recorder returned (`L-002`), never a guessed `F-00N` (#3330). On one host, change nothing.
