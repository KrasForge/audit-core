# Phase 4 Review Lanes — Lifecycle (4.6) & Business-Logic (4.15)

Two automated Phase 4 review lanes that turn upstream signals into concrete,
ranked review workspaces (siblings of the [async-composition lane](async-composition.md)).
Both are heuristic surfacing tools — they tell an auditor *where to look and what
to confirm*, not a verdict.

## Lifecycle-state review — `lifecycle-review` (`lcr`) · 4.6

Reads the fingerprinted lifecycle states (`attack-surface.json` `lifecycle[]`,
each with entry/exit functions) and emits, per state, its hazard:

| Hazard | Meaning | Severity |
|---|---|---|
| `no-exit` | a state that can be entered but has no exit function — a caller/asset can get permanently stuck | high |
| `unreachable-state` | a state with exits but no entry — dead exit logic or a misconfiguration | medium |
| `transition-guard` | entry and exit both exist — confirm each transition checks the pre-state and caller authority | medium |

Each item carries the invariant that must hold in that state (a matching
`attack-surface.json` invariant when one overlaps, else a hazard default) and a
reviewer prompt. Output: `p4_manual_review/lifecycle-review.json`
(`LifecycleReview`).

## Business-logic / spec-conformance review — `business-logic-review` (`blr`) · 4.15

Maps every documented invariant (`invariants.json` accounting / authorization /
lifecycle / economic) and every spec-vs-code drift signal (`recon.json`
`specDrift[]`) to the review action that confirms the code upholds it:

- **invariant items** — `status: unknown`, with the code sites (`related`) to
  confirm enforcement.
- **spec-drift items** — `status: drift`, the doc claim vs. the code's actual
  behaviour, ranked first (these are real gaps).

Output: `p4_manual_review/business-logic-review.json` (`BusinessLogicReview`)
with `invariantCount` and `driftCount`. Spec-drift is best populated by running
`doc-recon --llm` / `spec-reconstruction` upstream.

## CLI / MCP

- `audit-core lifecycle-review <repo>` (`lcr`) — MCP `lifecycle_review`.
- `audit-core business-logic-review <repo>` (`blr`) — MCP `business_logic_review`.
- Both accept `--markdown` and `--output-dir`; inputs (`--attack-surface`,
  `--invariants`, `--recon`) default to the standard artefact locations.
