---
name: diff-security-review
description: Use to security-review a pull request or a diff of changed Solidity — runs audit-core's curated zero-false-positive detectors over only the changed .sol files (plus their reverse-import closure) and hunk-anchors findings to the changed lines. Invoke when a user asks to security-review a PR/diff, find vulnerabilities introduced by changed contract code, or review the security of a base..head range. For a whole-tree engagement use the full audit pipeline instead.
---

# Diff-scoped security review

The per-PR guardrail: instead of auditing the whole tree, scan only the Solidity a
diff touched and report findings *on the changed lines*. This specializes the generic
security review to audit-core's `review_diff` (MCP `mcp__audit-core__review_diff`, CLI
`audit-core review-diff`), the same engine behind the `/review-diff` command
(`../../commands/review-diff.md`) and the shipped `pr-review` GitHub Action.

Reach for a **full audit** instead (see `../../../openwiki/pipeline/phases.md`) when you need a
complete engagement — whole-tree coverage, threat model, dynamic analysis, exploit
PoCs, calibrated severities, a client report. This skill is the fast pre-merge check,
not that.

## Procedure

### 1. Run the diff review

```
review_diff(repo, base, head)          # MCP; head defaults to the working tree
# or:  audit-core review-diff <repo> <base> [head] [--severity-min LEVEL]
```

Signature: `review_diff(repo, base, head=None, output_dir=None, include_dependents=True,
severity_min="low")`. It computes the `.sol` files changed across `base..head`, widens
that set to its **reverse-import closure** — because a change can break a file that
*imports* it, not just the file that moved — and runs the curated, zero-false-positive
`scan_all` detector set (the curated zero-false-positive passes; see `../../../openwiki/pipeline/detectors.md`)
over the scoped sources. It writes `audit-output/review-diff.json` and returns the
artifact. (Terse mode is on in this repo, so the tool returns a digest + an
`audit://review-diff` resource URI; read that resource for finding-level detail.)

### 2. Read `review-diff.json`, lead with `onChangedLine`

Each finding carries `detector`, `severity`, `confidence`, `file`, `line`, `description`,
and two tags:

- **`onChangedLine`** — the finding sits inside an added/changed hunk. This is what the
  PR *introduced* and what a CI bot can post inline. Lead here, highest-severity first.
- **`dependent`** — the finding is in a caller pulled in by the closure, not a file the
  PR edited. Review these second, as second-order risk: the change may have broken a
  caller's assumption even though the caller's own lines didn't move.

The top-level artifact also has `base`, `head`, `changedFiles`, `dependents`, and a
`counts` block (`total`, `onChangedLine`, `dependent`, `changedFiles`). Findings are
sorted severity-desc, `onChangedLine` first.

### 3. Note the gating and redaction

Findings are **severity-gated** by `severity_min` (default `low`; the shipped Action
raises it to `medium` to keep the bot quiet) and every string is run through the
`audit_core.redact` guard (see `../../../openwiki/pipeline/reporting.md`) before it leaves the module,
since review comments are outward-facing. The tool return also includes a projected
**`inlineComments`** list — `{path, line, body}` payloads for the `onChangedLine`
findings only (GitHub inline comments must sit on a line that is part of the diff).

### 4. The automated PR flow

The same review ships as a GitHub Action, `../../../.github/workflows/pr-review.yml`: on
each `pull_request` it runs `review-diff` over `base..head` with `--severity-min medium
--comments`, then `../../../scripts/pr_review_comment.py` posts the changed-line findings
as a single batched, **deduped** PR review (a `[audit-core] <detector>` marker on the
same `path`+`line` is not reposted on re-pushes). The same flow is available on demand as
the `/review-diff` command.

### 5. When to escalate

If the diff touches trust boundaries, upgrade/proxy wiring, oracle/pricing, or
cross-chain messaging in a way this changed-lines scope can't fully reason about — or the
PR is large enough to warrant an engagement — hand off to the full pipeline
(`../../../openwiki/pipeline/phases.md`), which layers manual review, dynamic analysis, and exploit
development on top of these detectors.

## See also

- `../../commands/review-diff.md` — the `/review-diff` command (same `review_diff` engine)
- `../../../openwiki/pipeline/detectors.md` — what the curated `scan_all` set finds
- `../../../openwiki/pipeline/reporting.md` — the redaction guard for outward-facing output
- `../../../openwiki/pipeline/phases.md` — the full 11-phase pipeline, for a complete audit
- `../../../src/audit_core/review_diff.py` — the implementation
