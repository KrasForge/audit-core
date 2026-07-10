# 22. Economic / Game-Theoretic

Canonical bug class IDs: `incentive-misalignment`, `game-theoretic`

Bugs where the *code is correct* but the *incentives are wrong*: a rational actor
profits by deviating from the behaviour the protocol assumes. These are
mechanism-design failures, not implementation bugs, so no static detector fires —
they are found by reasoning about incentives and by the simulation tooling in the
Phase-4 [economic / game-theoretic review](../4.%20manual-review/4C/4.5%20economic%20game-theoretic%20review.md)
(Gauntlet, Chaos Labs, cadCAD, TokenSPICE, Machinations), the Phase-6
[incentive-to-exploit check](../6.%20exploit-development/6C/6.3%20incentive-to-exploit%20check.md),
and the Phase-2 [adversary-capability taxonomy](../2.%20threat-modeling/2.1.7%20adversary-capability%20taxonomy.md).
Some of the largest DeFi losses (Terra death spiral, Mango governance attack,
lending-market bank runs) live here, not in the code-correctness classes.

The `Status` column is `❌` for the whole class by nature: an incentive bug is not
statically decidable. These rows are the review checklist, not detector output.

| # | Bug Class | Description | Status | Pipeline Reference |
|---|---|---|---|---|
| 22.1 | Incentive misalignment / rational deviation | The protocol assumes an actor does X (liquidate, report, participate, refill), but a rational actor profits by not doing it — honest behaviour is not the dominant strategy | ❌ | Model — review `4.5`; incentive check `6.3` |
| 22.2 | Bribery / vote-buying | A briber pays less than the value extracted to buy votes, gauge weight, or an operator action (gauge-bribe markets, governance bribery) — cross-ref governance (10) | ❌ | Model — review `4.5`; adversary taxonomy `2.1.7` |
| 22.3 | Collusion / cartel | Parties the mechanism assumes are independent (validators, operators, LPs, oracle reporters, sequencers) collude to extract value, censor, or force an outcome | ❌ | Model — review `4.5`; adversary taxonomy `2.1.7` |
| 22.4 | Bank run / first-mover exit | Under illiquidity or partial backing, the rational move is to exit first; the withdrawal queue / last-out is left insolvent (lending withdrawal races, stablecoin runs) | ❌ | Model — review `4.5`; Certora liveness/liquidity properties |
| 22.5 | Reflexivity / death spiral | The protocol's own token backs or collateralizes it, so a price drop triggers liquidations / mints that drive the price further down (self-referential collateral, algorithmic stables) — cross-ref oracle (4), restaking (21.5) | ❌ | Model — review `4.5` (depeg / cascade simulation) |
| 22.6 | Sybil incentive gaming | Per-address rewards, airdrops, quadratic funding, or vote weight are split across many identities to capture more than one actor should | ❌ | Model — review `4.5`; adversary taxonomy `2.1.7` |
| 22.7 | Cost-of-corruption < profit-from-corruption | The cost to corrupt the trusted set (bribe validators / DVNs, acquire quorum, rent hash power) is less than the profit — the security budget is smaller than the value it guards (bridges, oracles, governance) | ❌ | Model — review `4.5`; adversary taxonomy `2.1.7` |
| 22.8 | Principal-agent extraction | An operator / strategist / manager can act against the delegators or LPs whose funds they steward (restaking operators, vault strategists, staking pools) — cross-ref restaking (21) | ❌ | Model — review `4.5`; incentive check `6.3` |
| 22.9 | Auction / mechanism gaming | Bid sniping, last-look, cornered or collusive auctions, Dutch-auction manipulation, MEV-auction gaming — cross-ref MEV (5) | ❌ | Model — review `4.5`; MEV review `4.12` |
| 22.10 | Reward / fee gaming | Wash-trading for emissions, self-dealing to farm rewards, JIT liquidity capturing fees without real depth, gauge-weight / points farming | ❌ | Model — review `4.5` (emissions / rewards simulation) |
| 22.11 | Unsustainable tokenomics (ponzi) | Rewards funded by new deposits rather than real yield; an APY that requires perpetual inflows; insufficient exit liquidity for the last cohort | ❌ | Model — review `4.5` (Machinations token sinks/sources) |

## Detection Approach for Gaps

**22.1–22.11 — Economic / game-theoretic:** None are statically detectable — they require reasoning about what a *rational, self-interested* actor does, not what the code permits. The workflow:

1. **Enumerate the actors and their payoff** (Phase 2.1.7): for each role, what maximizes its profit? Where does that diverge from the behaviour the protocol needs?
2. **Model the divergence** with the Phase-4.5 tooling — Gauntlet / Chaos Labs for liquidation and solvency cascades, cadCAD / TokenSPICE for custom mechanisms and emissions, Machinations for token sink/source sustainability, Certora for "no bad debt / withdrawals always possible" liveness properties. The offline, in-tree analogue is the [Phase-5D incentive / agent-strategy simulation](../5.%20dynamic-analysis/5D/5D.%20incentive%20and%20agent-strategy%20simulation.md) lane, which fuzzes *actor strategies* (rather than inputs) to surface a strategy where honest participation isn't dominant — templated for the recurring 22.4 / 22.5 / 22.7 / 22.10 / 22.11 shapes.
3. **Price the attack** (Phase 6.3): does profit-from-corruption exceed cost-of-corruption, accounting for capital cost, slippage, and bribe cost? An incentive finding's severity is that spread.
4. **Reproduce** the concrete path on a fork (Foundry / Tenderly) where the mechanism allows it.

Prefer designs where honest behaviour is the dominant strategy (skin-in-the-game, slashing, commit-reveal, bonding, time-locks that outlast a bribe) so the review confirms an equilibrium rather than hoping for altruism.
