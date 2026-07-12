# Incentive / Agent-Strategy Simulation (Phase 5D)

The offline analogue of the hosted 4.5 economic tooling — the only Phase-5 tier
that reaches bug class 22 (economic / game-theoretic), where the "violation" is a
*profit*, not an assertion failure. It surfaces candidate class-22 strategies and
now wraps two further postures around each one.

## Three postures

- **Posture A — abstract search** (`incentive_simulation.py`). Parameterized
  templates model the class-22 rows — `rational-deviation` (22.1),
  `first-mover-exit` (22.4), `reflexive-collateral` (22.5), `corruption-budget`
  (22.7), `auction-gaming` (22.9), `reward-gaming` (22.10),
  `tokenomics-solvency` (22.11) — and a bounded best-response search surfaces any
  strategy where honest participation is *not* dominant. Purely abstract: it
  never runs against the real contracts. Input-sensitive **when a signal is
  supplied** — a well-backed / well-secured target correctly surfaces nothing.

### Honest gating: default-assumption vs candidate (#1679)

No upstream phase currently emits the scalar payoff signals (`backingRatio`,
`securityBudgetRatio`, `rewardIntensity`, `yieldCoverage`, `reflexivity`,
`snipeAdvantage`, `collusionGain`, `priceShock`, `inflowDecay`), so on the
**default path** a template runs on the adversarial-plausible `_DEFAULTS`, all
tuned so the adversarial strategy dominates. To avoid advertising an
input-sensitivity the default path does not have, `_signals` now also returns the
set of keys that were *actually supplied* by a real source (fingerprint /
value-flow / invariants / threat-model / `actors.json` / `--params`) rather than
defaulted, and the engine marks each surfaced strategy accordingly via its
`confidence` field:

- **`candidate`** — at least one of the row's payoff-driving signals (its
  `param_keys`) came from a real source. This is a genuine, evidence-backed
  candidate for the 4.5 lane.
- **`default-assumption`** — every payoff-driving signal fell back to `_DEFAULTS`
  (no economic signal was provided for that row). The positive profit delta is an
  artefact of the hardcoded default, so the row is surfaced as a *category-level
  hypothesis to verify*, **not** a measured finding. Supplying the signal
  (upstream artefact or `--params`) promotes the same row to `candidate`.

The row is still surfaced, folded into `test-results.json`, and carries its
`fidelityModel` — it is only *marked*, so the 4.5 lane sees the hypothesis and
knows whether it rests on measured inputs or on defaults. `deviationGain` (22.1)
stays genuinely gated: it defaults to 0 (honest dominant), so `rational-deviation`
only surfaces once a real signal makes it fire and is therefore never a
default-assumption row. The engine `notes` summarize how many surfaced rows rest
on defaults. This is the honest-gating fix — the by-default input-sensitivity
claim now holds because default-only rows are explicitly downgraded, not presented
as evidence-driven.

## Deeper-fidelity models (#1649)

The four **dynamic** rows raise a surfaced candidate from an abstract
best-response payoff to a concrete parameterized scenario, attached to the
strategy as `fidelityModel`. Deterministic, offline, bounded-iteration, no new
dependency; additive metadata that never changes whether a strategy surfaces
(still driven by `profitDelta > 0`). Each answers the question the abstract
payoff cannot — *how bad, and does it actually run away?*

- **22.4 — withdrawal-queue solvency** (`first-mover-exit`). Processes N unit
  claims against reserves `backingRatio × N` in exit order and reports the
  first-mover overpayment, the last-out shortfall, the queue position at which it
  turns insolvent, and the exit-order redemption vector.
- **22.5 — reflexivity / death-spiral** (`reflexive-collateral`). Iterates the
  liquidation/mint feedback from an initial `priceShock`, each round a factor
  `reflexivity` of the previous drop. Reports `converges` vs `spirals`, the
  terminal price (closed form `1 − shock/(1 − r)` when damped, the 0 floor when
  not), and the bounded price path.
- **22.10 — reward / fee gaming** (`reward-gaming`). Runs a wash-trade / JIT /
  reward-splitting agent against an emissions-per-activity mechanism and reports
  `extractedValue`, `realValueAdded`, their ratio, and the
  `extractionDominatesValue` flag when extraction ≫ real value.
- **22.11 — unsustainable tokenomics** (`tokenomics-solvency`). Solves the token
  sink/source steady state (real revenue vs promised yield), then walks the
  decaying new-cohort inflow (`inflowDecay`) that funds the shortfall to a
  `runwayPeriods` count and the `lastCohortLoss` left holding it.

The two new signals `priceShock` (22.5) and `inflowDecay` (22.11) default to
adversarial-plausible values and are tunable via `--params` / upstream artefacts
like every other payoff signal. The rows stay ✅ in the taxonomy — this raises the
fidelity of the candidate handed to the 4.5 lane, it does not change coverage.

**Higher-resolution sweep (6D.8, implemented):** the deterministic 22.11 runway
is a single-point estimate; the **6D.8 token sink/source sweep**
(`p6_exploit_development/token_sink_source.py`) is its higher-resolution
complement. It scaffolds a runnable sink/source model for two agent-based
token-economics engines — **cadCAD** and **TokenSPICE** — and sweeps the
emission / reward / fee / inflow-decay grid to find the insolvency cliff
(minimum reward-pool runway across scenarios). It follows the exact 6D.7 radCAD
posture: a script per backend is always scaffolded; a backend is only *executed*
(and its summary ingested) when it is importable; absent → scaffold-only, never a
fabricated result. Output rides in `economic-modeling.json` as `tokenSinkSource`.

## Equilibrium solver (22.1 / 22.9)

`equilibrium.py` is a self-contained, deterministic, dependency-free normal-form
solver. Given a small payoff matrix for the modelled actor (rows = the actor's
strategies, one being *honest*; columns = the field / opponent response) it
decides whether honest is a dominant / Nash-stable choice via **iterated
elimination of strictly dominated (pure) strategies** plus a **pure-strategy
Nash** check, and returns the best profitable unilateral deviation (or `None`
when honest is a best response). If `nashpy` is importable it enriches the
result with a mixed-equilibria count (import-guarded); the pure-Python verdict is
identical with or without it, so the full suite stays green with no extra
dependency.

Two general templates consume it. `rational-deviation` (22.1) builds the small
game the mechanism *assumed* — honest participation vs the best deviation the
design assumed away, parameterized by `deviationGain` — and surfaces when a
unilateral deviation strictly beats honest (the mechanism is incentive-compatible
exactly at `deviationGain <= 0`, its default, so it does not flag every economic
protocol). `auction-gaming` (22.9) models a bidder choosing honest sealed bidding
vs last-look **bid-sniping** (`snipeAdvantage`) or **collusive ring** bidding
(`collusionGain`) for auction / dutch / batch / mechanism / settlement protocols;
a sealed-bid / commit-reveal / sealed-batch mechanism drives both edges to 0 and
honest bidding stays dominant. Cross-ref the MEV class 5 for the on-chain
transaction-ordering variant of the same timing edge. Each hit reports
`(actor, assumed action → deviation, profitDelta, regime)` and flows through the
same posture C scaffold + gated posture B fork-validation as the other rows.

- **Posture C — scaffold** (`sim_harness.py`). For every surfaced strategy it
  emits a self-contained, runnable Foundry harness under
  `<output>/p5_dynamic_analysis/sim-harnesses/<strategy-id>.t.sol` encoding
  *that* strategy's economic race (a bank-run redemption race for 22.4, a
  `short -> trigger-liquidation` race for 22.5, a wash-farm race for 22.10, …).
  The invariant HOLDS when honest is dominant and is VIOLATED exactly when the
  adversarial race reproduces a profit. Scaffolds are minimal but
  compilable-shaped and TODO-marked where target-specific wiring is needed
  (mirrors 6D.6's `_write_erc_harness`). The emitted path is recorded on the
  strategy as `harnessPath`. For token-flow strategies, 6D.7's radCAD sweep is
  the complementary economic model.

- **Posture B — gated run + ingest** (`sim_harness.py`). *Only* when the
  toolchain is present (`forge` + `anvil`, or `echidna`) the emitted harness is
  executed against the repo and its output parsed. A failed invariant / test
  means the adversarial race reproduces. The verdict is recorded as
  `forkValidation ∈ {reproduced, not-reproduced, unknown}`. When the toolchain
  is **absent**, or the run errors / times out / is unparseable, the strategy is
  marked `forkValidation="unknown"` with `degraded=true` — **never**
  `reproduced`/`clean` without evidence. B only *upgrades* the abstract
  candidate with fork evidence; the candidate still stands on its own (the
  "degraded → unknown, never clean" pattern used across the tool).

## radCAD parameter sweep (6D.7)

`scaffold_radcad_simulation` always writes a radCAD sweep scaffold
(`radcad_simulation/radcad_simulation.py`). When `radcad` is importable the
sweep is executed and a compact summary (`rows`, `invariant violations`) is
ingested into `economic-modeling.json`; otherwise the report stays
scaffold-only. `parse_radcad_summary` ingests a captured stdout without running
the sweep.

## Gating

Everything is gated on `shutil.which` / an importable `radcad`, so the full
suite runs green in a sandbox that has neither `forge`/`anvil`/`echidna` nor
`radcad`. Parsers (`parse_validation_output`, `parse_radcad_summary`) are
covered directly against captured fixtures, so a seeded reproduction is caught
without the toolchain present.

## Wiring

`run_incentive_simulation(..., output_dir=…)` runs posture A, then (when
`output_dir` is threaded) posture C + B via
`scaffold_and_validate_strategies`. The CLI `incentive-sim` command and the MCP
`incentive_sim` tool both thread `output_dir`, so `harnessPath` /
`forkValidation` land in `incentive-simulation.json` and its rendered section.
