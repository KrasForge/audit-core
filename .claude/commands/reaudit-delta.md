---
description: "The new bug lives in the diff vs what you already audited" — incremental re-audit against the audited baseline, bucket findings, classify each change → re-scope decision (audit-core reaudit_delta)
argument-hint: <path-to-target-repo>
---

Run an incremental re-audit of the target against its audited baseline using the **audit-core** MCP tools.

**Target repo:** $ARGUMENTS (ask if empty). Also ask for the **audited baseline** (the `scope.json` commit from the original engagement, or its `validated-findings.json` / `report.json`) and the **deployed/current commit** to diff against. Output: `audit-output/p10_monitoring/reaudit-delta.json`.

The structural twin of `/fork-delta`: where fork-delta says "the bug lives in the diff vs an upstream base," re-audit-delta says "the *new* bug lives in the diff vs the version you already audited." Between the audited commit and what's live on-chain, code drifts — upgrades ship, deps bump, hotfixes land. Reviewing only that drift (plus whatever imports it) keeps an audited protocol audited without re-running the whole pipeline.

0. `set_phase("p10")` — narrow the tool surface to this phase.
1. Establish the two ends: the audited commit recorded in `scope.json` vs the current/deployed commit.
2. `reaudit_delta` — pass `baseline` = the prior engagement's findings/report set and `since`/`until` = the audited-commit..current-commit range. It diffs the two, scopes the review to the changed Solidity **and its reverse-dependency closure** (every contract that imports a changed file), and buckets findings as **new / changed / still-open / newly-fixed**, classifying each change into a re-scope decision: **no-op** / **targeted diff-audit** / **full re-scope**.
3. Watch the **governance/timelock queue, not just executed upgrades** — a `full re-scope` change sitting behind a timelock is a re-audit trigger *before* it lands, not after.

Read `reaudit-delta.json`. Present the delta buckets, then the per-change re-scope decision, highest-impact first: **full re-scope** (a value-flow or upgrade-model change re-enters Phase 0) → **targeted diff-audit** (feed the changed loci into `/review-diff` or `/review`) → **no-op**. **Phase 10 is a loop, not a terminus** — re-run this on every upgrade and every governance action.
