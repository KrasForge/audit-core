---
description: PR-native diff review — run the curated detectors over a diff's changed Solidity (+ its reverse-import closure) and hunk-anchor the findings to changed lines (audit-core review_diff)
argument-hint: <path-to-target-repo> <base-ref> [head-ref]
---

Run a **diff-scoped** review on the target using the **audit-core** `review_diff` MCP tool.

**Args:** `$ARGUMENTS` — `<repo> <base> [head]` (ask if the repo/base is empty; `head` defaults to the working tree). Output: `audit-output/review-diff.json`.

This is the per-PR guardrail, not a full engagement: instead of auditing the whole tree, it scans only the `.sol` files the diff touched — widened to their **reverse-import closure**, because a change can break a file that imports it, not just the file that moved — and runs the curated, zero-false-positive `scan_all` detector set over them.

1. `review_diff(repo, base, head)` — scans the changed set, then tags each finding:
   - **`onChangedLine`** — the finding sits inside an added/changed hunk (the ones a CI bot can post as inline review comments);
   - **`dependent`** — the finding is in a caller pulled in by the closure, not a file the PR edited.
   Findings are filtered to `severity_min` (default `low`), redacted, and returned with a projected `inlineComments` list (`{path, line, body}`).

2. Read `review-diff.json`. Lead with the **`onChangedLine`** findings, highest-severity first — those are what the PR introduced. Then review the `dependent` findings as second-order risk (the change may have broken a caller's assumption).

`reaudit_delta` prints this command with its arguments when a deployed target changed in a small way.

The same flow ships as a GitHub Action (`.github/workflows/pr-review.yml` + `scripts/pr_review_comment.py`) that posts the changed-line findings as deduped, severity-gated inline review comments on the PR.
