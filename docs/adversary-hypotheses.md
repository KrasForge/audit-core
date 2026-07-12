# Adversary-Hypothesis Elicitation (Phase 2.1.7)

Decision-support / hypothesis-generation, **not a verdict**. Closes the "did we
even think of this attack" gap for the class-22 rows that resist a closed-form
inequality and would otherwise fall into a blank review lane with no concrete
"check this":

| Row | Lens | What it surfaces |
| --- | --- | --- |
| 22.3 | collusion / cartel | a coalition of ≥2 acting parties coordinating to beat honest independent play |
| 22.6 | sybil | one entity spinning up many cheap identities to game a per-identity payout |
| 22.8 | principal-agent | a privileged agent extracting rent from the principals it serves |

Row **22.9** (auction / mechanism gaming) is intentionally **out of scope** here
— it is owned by the equilibrium solver — and the pass never emits a 22.9
hypothesis.

## How it works

Off the Phase-2.1.7 adversary taxonomy, `adversary_hypotheses.py` reads the
extracted actors / roles / payoffs (`actors.json`, `threat-model.json`,
`fingerprint.json`, `value-flow.json`), classifies each actor (agent vs.
permissionless identity vs. coalition party), enumerates candidate deviation
strategies per applicable lens, ranks them by `plausibility × estProfit`, and
emits the top-k as structured hypotheses in
`p2_threat_modeling/adversary-hypotheses.json`.

Each entry carries `{id, lens, bugClass, actors, strategy, preconditions,
estProfit, plausibility, score, reviewRef, rationale, confidence, source}`.

- **Routing.** `reviewRef` points into the 4.5 economic / game-theoretic manual
  review lane (`P4C:<lane>/<id>`). Where the profit estimate is quantifiable
  (high `estProfit`), the pointer additionally tags the hand-off to the
  profitability ledger / incentive-simulation harness — a reviewer knows the
  hypothesis can be *priced*, not only argued.
- **Applicability gating (input-sensitive).** Collusion needs a genuine
  multi-party surface (≥2 acting parties); sybil needs a permissionless / open
  identity; principal-agent needs a privileged agent plus principals. A protocol
  with a single trusted actor correctly surfaces nothing for collusion and sybil.

## `--llm` gating

The LLM enrichment step (2.1.4 style) is gated behind the `--llm` flag. With no
LLM configured the pass degrades to a **deterministic taxonomy-driven checklist
skeleton** — one hypothesis stub per applicable lens/actor, never empty — so the
full suite runs green with no API. With `--llm`, the deterministic skeleton is
handed to the model, which adds concrete, protocol-specific hypotheses (tagged
`source="llm"`) that are merged and re-ranked; on any failure the skeleton
stands alone.

## Wiring

- CLI: `audit-core adversary-hypotheses <repo> [--top-k N] [--llm]`
  (alias `adv-hyp`), in the Phase-2 extended-analysis sweep of `run`.
- MCP: `adversary_hypotheses(repo, output_dir, top_k, llm)`.
- Model: `AdversaryHypotheses` / `AdversaryHypothesis` (`models.py`) with a
  golden template under `json/p2_threat_modeling/adversary-hypotheses.json` and
  a Markdown renderer.

Coverage here = a surfaced hypothesis plus a review pointer, never a green proof.
