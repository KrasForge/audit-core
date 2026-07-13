---
description: "The bug lives in the diff" — identify a forked codebase's upstream base and prioritise the modified code (audit-core fork_delta)
argument-hint: <path-to-target-repo>
---

Run fork-delta analysis on the target using the **audit-core** MCP tools.

**Target repo:** $ARGUMENTS (ask if empty). Output: `audit-output/p1_fingerprinting/fork-delta.json`.

Contest and audit codebases are overwhelmingly forks of battle-tested protocols (Uniswap v2/v3, Compound, Aave, Solmate/OpenZeppelin, Solidly, Morpho, …) with custom modifications — and the great majority of real findings live in the **modifications**, not the audited-to-death base. Reviewing the delta first wins on time.

0. `set_phase("p1")` — narrow the tool surface to this phase.
1. If a fork base hasn't been detected yet, run `surface_scan` / `similarity_fingerprint` to identify it.
2. `fork_delta` — match in-scope contracts to a canonical upstream, diff comment/whitespace-insensitively, classify each changed hunk (added / removed / modified-logic / modified-constant), and rank hunks by risk (value transfer, access control, math, external calls).

Read `fork-delta.json`. Present the **prioritised review queue** (`reviewOrder`) — `file:startLine-endLine` per changed hunk, highest-risk first — and review those loci before anything else. Feed the queue into `/review`.
