# Async-Composition Review Lane (Phase 4.8)

`audit-core async-composition <repo>` (alias `ac`) turns the pipeline's upstream
async signals into a **manual-review lane** — the concrete cross-message
boundaries an auditor must inspect, ranked and annotated. Async / cross-message
composition bugs (request→claim races, callback reentrancy across protocols,
out-of-order delivery, reads of unsettled state) are a high-yield class, but the
signals are computed in Phase 1/2 and never surfaced as a place to *work*.

## What it produces

It reads `attack-surface.json` (async boundaries + lifecycle + invariants) and,
for each boundary, emits a review item:

- **lifecyclePhase** — request / pending / claim / settle / callback
- **hazard** — the composition failure the boundary invites:
  - `reentrancy` — a callback/hook re-enters mid-update (**high**)
  - `double-claim` — a request can be claimed more than once, or claim/request pricing diverges (**high**)
  - `ordering` — the outcome depends on message/action delivery order
  - `stale-read` — a value read across the gap reflects pending, not settled, state
- **invariant** — what must hold across the async gap (a matching upstream
  invariant when one overlaps the boundary, else a hazard-specific default)
- **reviewerPrompt** — a concrete question to answer at that site

Items are ranked most-severe first. `threat-model.json` is accepted for context.

## Output

`p4_manual_review/async-composition.json` (`AsyncCompositionReview`): a ranked
`items[]` list (`AsyncReviewItem`: site, files, lifecyclePhase, hazard,
invariant, reviewerPrompt, severity) plus `boundaryCount`. Feeds the manual
findings collection (`add-finding`) and Phase 5 handler generation.

## CLI / MCP

- CLI: `audit-core async-composition <repo>` (alias `ac`), `--attack-surface`,
  `--threat-model`, `--markdown`, `--output-dir`.
- MCP tool: `async_composition`.
