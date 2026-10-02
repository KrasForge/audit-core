"""Phase 5D - incentive / agent-strategy simulation engine.

The offline, in-tree analogue of the hosted 4.5 economic tooling — the only
Phase-5 tier that reaches bug class 22 (economic / game-theoretic), where the
"violation" is a *profit*, not an assertion failure, so input fuzzers cannot find
it. The engine models a small set of actors, each with a profit objective and a
menu of protocol actions, and searches (greedy + bounded look-ahead) for a
strategy where honest participation is *not* the dominant one. Each surfaced
strategy names the class-22 row it evidences, the actor and action sequence, the
number of actors modelled, the payoff parameters used, and the net profit versus
the honest baseline.

The payoffs are **parameterized**: each template reads scalar signals (backing
ratio, security-budget ratio, reward intensity, actor count) from the fingerprint
/ value-flow / invariants, overridable with an explicit ``params`` knob, and
defaults that are adversarial-plausible for the target protocol type. When a real
signal *is* supplied the search is genuinely input-sensitive — an
over-collateralized or well-secured protocol correctly surfaces nothing (honest is
the dominant strategy) rather than firing by category. No upstream phase currently
emits these scalar signals, so on the *default* path a template runs on the
adversarial ``_DEFAULTS``; to avoid claiming an input-sensitivity it does not have
there, a strategy whose payoff-driving signals all fell back to the defaults is
surfaced with ``confidence="default-assumption"`` (a category-level hypothesis to
verify) rather than the evidence-backed ``"candidate"`` marking reserved for rows
where at least one signal came from a real source (artefact / actors.json /
``--params``) (#1679). Two templates model genuine dynamics: ``first-mover-exit``
is an N-actor bank run whose reserves deplete in exit order, and
``reflexive-collateral`` is a two-step ``short -> trigger`` strategy the bounded
search has to discover.

The four dynamic rows (22.4 / 22.5 / 22.10 / 22.11) additionally carry a
**deeper-fidelity model** (#1649): when one surfaces, a concrete parameterized
scenario is attached in ``fidelityModel`` — a withdrawal-queue solvency walk
(first-mover overpayment, last-out shortfall, insolvency position), a reflexive
price path under a shock (converges vs spirals, terminal price), a reward
extraction-vs-real-value ratio, and a tokenomics sink/source steady-state and
exit-liquidity runway. This raises the *candidate strategy* handed to the 4.5
lane from an abstract payoff toward an explicit run; it is additive metadata and
never changes whether a strategy surfaces (still ``profitDelta > 0``).

**Where the phase boundary falls.** #3547 asked whether this belongs in p5 at
all, since what it answers is a design question about incentive structure and
those answers are only useful *before* the p4 lanes are routed. The tool stays
in p5, because the split the issue proposed as its best-fitting option is the
one already built: **p2 enumerates the incentive surfaces and p5 exercises
them**, the same enumerate-then-drive relationship p2's invariants have with
p5's fuzz campaign. ``_activates`` routes on three signals, and only one of them
is p5's own: a class-22 row flagged by the p2 threat model, a p1 fingerprint
category, or a p1 value-flow marker. What the issue was actually looking at was
a run where ALL THREE were empty and the tool reported zeros anyway (#3529,
since fixed).

So each strategy records ``activatedBy`` — which of the three enumerated it —
and the artefact reports whether p2 contributed at all. A run whose strategies
were all activated by category or value-flow alone is one where the threat model
enumerated no economic surface, and that is a **p2 gap to close**, not a p5
result: the templates that fired are the ones the protocol's *type* suggests,
not the ones its *design* exhibits. Naming it is what lets a reader act on it
rather than read a category-level guess as a design finding. (#3547)

5D *surfaces candidate strategies; it does not prove severity* — every hit is
handed to the 4.5 economic / game-theoretic review lane (and, where it needs
on-chain economics, the 6.3 incentive-to-exploit check) for confirmation. The
search is bounded: it covers the templated strategies below, not the full
mechanism-design space. Offline and deterministic: no paid API, no RNG.
"""

from __future__ import annotations

import math
from collections.abc import Callable
from dataclasses import asdict, dataclass
from itertools import product
from pathlib import Path

from audit_core.dyn_dedupe import dedupe_dynamic_results, record_undecided
from audit_core.models import (
    ActionStep,
    DynamicAnalysisResults,
    IncentiveSimResults,
    IncentiveStrategy,
    SuiteRun,
    drop_empty_model_keys,
)
from audit_core.phases.p5_dynamic_analysis.equilibrium import solve_game

PHASE = "incentive-sim"
_HORIZON = 2  # bounded look-ahead depth for the best-response search

# The scalar signals the payoffs read, with adversarial-plausible defaults. Any
# of these can be supplied by an upstream artefact (fingerprint / value-flow /
# invariants) or overridden explicitly via the ``params`` knob.
_DEFAULTS: dict[str, float] = {
    "backingRatio": 0.85,         # reserves / total claims; < 1 => a run can pay
    "securityBudgetRatio": 0.40,  # cost-to-corrupt / profit; < 1 => corruptible
    "rewardIntensity": 0.40,      # emissions farmable without real depth
    "reflexivity": 1.0,           # self-collateral amplification (0 => not reflexive)
    "yieldCoverage": 0.60,        # real yield / promised rewards; < 1 => inflow-funded
    "nActors": 3.0,               # actors in the multi-agent games
    # 22.1 general rational-deviation: excess payoff a participant captures by
    # unilaterally deviating from the protocol-prescribed (honest) action while
    # the field stays honest. Defaults to 0 — a *general* dominant-strategy check
    # must not flag every economic protocol; it fires only when a deviation-gain
    # signal (artefact / --params / a 22.1 threat-model flag) says honest is not
    # incentive-compatible. > 0 => a unilateral deviation strictly beats honest.
    "deviationGain": 0.0,
    # 22.9 auction / mechanism gaming: last-look / bid-sniping timing edge over an
    # honest sealed bid. 0 => no timing advantage (sealed-bid / commit-reveal).
    "snipeAdvantage": 0.20,
    # 22.9 collusive-auction (ring / last-look coordination) gain over honest
    # bidding. 0 => collusion buys nothing (e.g. second-price / sealed batch).
    "collusionGain": 0.15,
    # 22.5 death-spiral: the initial downward price shock (fraction) the reflexive
    # feedback iterates from. Only used by the deeper-fidelity model (#1649).
    "priceShock": 0.10,
    # 22.11 tokenomics runway: geometric per-period decay of new-cohort inflow that
    # funds the reward shortfall. < 1 => inflows dry up. Fidelity model only (#1649).
    "inflowDecay": 0.70,
}

# A simulate function returns (honestPayoff, adversarialPayoff, best_action_seq).
_Simulate = Callable[[dict[str, float], int], "tuple[float, float, tuple[str, ...]]"]

# A detail function returns the deeper-fidelity model dict (#1649) for a surfaced
# strategy — a concrete parameterized scenario, not just the scalar payoffs.
_Detail = Callable[[dict[str, float]], "dict[str, object]"]


@dataclass(frozen=True)
class _Template:
    id: str
    bug_class: str
    title: str
    actor: str
    categories: tuple[str, ...]   # fingerprint-category keywords that activate it
    markers: tuple[str, ...]      # value-flow keywords that activate it
    simulate: _Simulate
    param_keys: tuple[str, ...]   # signals to report in `parameters`
    assumption: str               # what would flip it to honest-dominant
    rationale: str
    multi_actor: bool = False     # report the N-actor count, not a single actor
    detail: _Detail | None = None  # deeper-fidelity model builder (#1649), if any
    # Signals whose supplied value actually *moves the profit delta*; the #1679
    # evidence gate uses these, not every reported `param_keys`. Empty => the gate
    # falls back to `param_keys` (they coincide). first-mover-exit sets this to
    # ``("backingRatio",)`` because nActors is a reported parameter but does not
    # drive its profit at the default backing (n-independent for n>=2) (#1822).
    driver_keys: tuple[str, ...] = ()


def _search(
    actions: tuple[str, ...],
    payoff: Callable[[tuple[str, ...]], float],
    horizon: int,
) -> tuple[float, tuple[str, ...]]:
    """Greedy + bounded look-ahead: enumerate action sequences up to ``horizon``
    over the (small) menu and return the best (payoff, sequence)."""
    best_payoff: float = float("-inf")
    best_seq: tuple[str, ...] = (actions[0],)
    for length in range(1, max(1, horizon) + 1):
        for seq in product(actions, repeat=length):
            p = payoff(seq)
            if p > best_payoff:
                best_payoff, best_seq = p, seq
    return best_payoff, best_seq


# -- per-template simulations ------------------------------------------------


def _sim_bank_run(s: dict[str, float], horizon: int) -> tuple[float, float, tuple[str, ...]]:
    """N-actor bank run: reserves (``backing * N``) deplete in exit order. The
    first out redeems a full claim while reserves last; everyone waiting shares
    the shortfall pro-rata. Exiting first beats waiting only when the pool is
    under-backed (``backing < 1``) and there is more than one claimant."""
    n = max(1, int(s["nActors"]))
    backing = s["backingRatio"]
    reserves = backing * n
    honest = min(1.0, reserves / n)     # pro-rata share, capped at the claim
    adversarial = min(1.0, reserves)    # first out redeems the full claim
    if n < 2:
        adversarial = honest            # a single claimant cannot run on itself
    return honest, adversarial, ("exit-now",)


def _sim_reflexive(s: dict[str, float], horizon: int) -> tuple[float, float, tuple[str, ...]]:
    """A two-step ``short -> trigger-liquidation`` strategy on self-referential
    collateral; the profit requires *both* steps in order, so the bounded search
    must discover the sequence. Scales with the reflexivity signal (0 => the
    collateral is not self-referential and nothing surfaces)."""
    r = s["reflexivity"]

    def payoff(seq: tuple[str, ...]) -> float:
        if seq == ("short", "trigger-liquidation"):
            return 0.30 * r
        if seq and seq[0] == "trigger-liquidation":
            return 0.05 * r                     # a cascade with no position
        return 0.0                               # hold, or short alone (unrealised)

    honest = payoff(("hold",))
    adv, seq = _search(("short", "trigger-liquidation", "hold"), payoff, horizon)
    return honest, adv, seq


def _sim_corruption(s: dict[str, float], horizon: int) -> tuple[float, float, tuple[str, ...]]:
    """Corrupt the trusted set iff the cost to do so is less than the profit
    extracted; ``securityBudgetRatio >= 1`` (security budget >= value guarded)
    makes honesty dominant."""
    cost = s["securityBudgetRatio"]

    def payoff(seq: tuple[str, ...]) -> float:
        return (1.0 - cost) if seq and seq[0] == "corrupt" else 0.0

    honest = payoff(("abstain",))
    adv, seq = _search(("corrupt", "abstain"), payoff, horizon)
    return honest, adv, seq


def _sim_reward(s: dict[str, float], horizon: int) -> tuple[float, float, tuple[str, ...]]:
    """Wash-farm emissions vs earn the honest fee yield; a low reward intensity
    (<= the honest yield) makes real provision dominant."""
    intensity = s["rewardIntensity"]

    def payoff(seq: tuple[str, ...]) -> float:
        return intensity if seq and seq[0] == "wash-farm" else 0.05

    honest = payoff(("provide-real",))
    adv, seq = _search(("wash-farm", "provide-real"), payoff, horizon)
    return honest, adv, seq


def _sim_tokenomics(s: dict[str, float], horizon: int) -> tuple[float, float, tuple[str, ...]]:
    """Inflow-funded rewards: the early cohort extracts, the last cohort cannot
    exit — a structural negative-sum that only real yield would fix. The size of
    the gap is the inflow-funded shortfall ``1 - yieldCoverage`` (real yield /
    promised rewards); when rewards are fully funded by real yield
    (``yieldCoverage >= 1``) the shortfall is zero and honest (late-join) is
    dominant, so nothing surfaces."""
    gap = max(0.0, 1.0 - s["yieldCoverage"])

    def payoff(seq: tuple[str, ...]) -> float:
        # the early cohort extracts the inflow-funded shortfall; the last cohort
        # is left holding it. With real yield covering the rewards, gap == 0 and
        # neither cohort can extract at the other's expense.
        return gap if seq and seq[0] == "early-cohort-exit" else -gap

    honest = payoff(("late-join",))
    adv, seq = _search(("early-cohort-exit", "late-join"), payoff, horizon)
    return honest, adv, seq


def _sim_rational_deviation(
    s: dict[str, float], horizon: int,
) -> tuple[float, float, tuple[str, ...]]:
    """General dominant-strategy check (22.1). Build the small normal-form game
    the mechanism *assumed* — every participant chooses ``honest`` vs the best
    deviation the protocol assumed away — and solve it with the equilibrium
    helper. ``deviationGain`` (g) is the excess a unilateral deviator captures
    while the field stays honest; the mechanism is incentive-compatible exactly
    when g <= 0, and then honest is (weakly) dominant and nothing surfaces.

    Payoff bimatrix (symmetric, base = 1.0):

        ================  field honest   field deviates
        play honest       1.0            1.0 - g
        play deviate      1.0 + g        1.0 - g/2

    For g > 0 ``deviate`` strictly dominates (a prisoner's-dilemma-shaped
    mechanism), so honest is neither dominant nor Nash-stable and the equilibrium
    solver returns a profitable ``best_deviation``."""
    g = max(0.0, s["deviationGain"])
    base = 1.0
    payoffs = [
        [base,         base - g],       # honest vs {field honest, field deviates}
        [base + g,     base - 0.5 * g],  # deviate vs {field honest, field deviates}
    ]
    res = solve_game(payoffs, honest_index=0, labels=("honest", "deviate"))
    honest = payoffs[0][0]
    if res.honest_dominant or res.best_deviation is None:
        return honest, honest, ("participate-honestly",)
    adv = payoffs[res.best_deviation][0]  # deviator's payoff vs an honest field
    return honest, adv, ("deviate-from-protocol",)


def _sim_auction_gaming(
    s: dict[str, float], horizon: int,
) -> tuple[float, float, tuple[str, ...]]:
    """Auction / mechanism gaming (22.9). Model a bidder choosing between an
    honest sealed bid, last-look **bid-sniping**, and **collusive** (ring)
    bidding, and solve the small game. ``snipeAdvantage`` is the timing edge a
    sniper/last-looker extracts over an honest bid; ``collusionGain`` is the ring
    surplus. A well-designed mechanism (sealed-bid / commit-reveal / second-price
    batch) drives both to 0, so honest bidding is dominant and nothing surfaces —
    cf. the MEV class (5) for the on-chain ordering variant of the same edge.

    Symmetric 3-strategy bimatrix (base = 0.10 competitive honest surplus); rows
    and columns are both a bidder choosing ``{honest-bid, snipe, collude}``:

        ==========  col honest        col snipe              col collude
        honest      0.10              0.10 - snipe/2         0.10 - collude/2
        snipe       0.10 + snipe      0.10 + snipe/2         0.10 + snipe/2 - collude/2
        collude     0.10 + collude    0.10 + collude/2 - snipe/2   0.10 + collude/2

    Against an honest field (column 0) either games strictly beats honest whenever
    its edge is positive, so the equilibrium solver returns a profitable
    ``best_deviation``; with a sealed-bid / commit-reveal mechanism both edges are
    0, every payoff is ``base`` and honest bidding is (weakly) dominant.
    """
    snipe = max(0.0, s["snipeAdvantage"])
    collude = max(0.0, s["collusionGain"])
    base = 0.10
    payoffs = [
        [base,            base - 0.5 * snipe,             base - 0.5 * collude],
        [base + snipe,    base + 0.5 * snipe,             base + 0.5 * snipe - 0.5 * collude],
        [base + collude,  base + 0.5 * collude - 0.5 * snipe, base + 0.5 * collude],
    ]
    res = solve_game(
        payoffs, honest_index=0, labels=("honest-bid", "snipe", "collude"))
    honest = payoffs[0][0]
    if res.honest_dominant or res.best_deviation is None:
        return honest, honest, ("bid-honestly",)
    adv = payoffs[res.best_deviation][0]
    label = "bid-snipe" if res.best_deviation == 1 else "collude-ring"
    return honest, adv, (label,)


# -- deeper-fidelity models (#1649) ------------------------------------------
# Each raises a surfaced candidate from an abstract best-response payoff to a
# concrete parameterized scenario for the 4.5 lane. Deterministic, offline, no
# new dependency; bounded iteration. They are additive metadata and never change
# whether a strategy surfaces (that stays driven by profitDelta > 0).

_PATH_CAP = 12  # max price/queue steps retained in a fidelity path


def _detail_withdrawal_queue(s: dict[str, float]) -> dict[str, object]:
    """22.4 — explicit withdrawal-queue solvency under a backing ratio < 1.

    Model N unit claims against reserves ``backing * N`` and process the queue in
    exit order: each position redeems the full claim while reserves last, so the
    first out is overpaid relative to the pro-rata fair share and the last out
    eats the shortfall. Emits ``(backing_ratio, exit_order, last_out_shortfall)``
    and the position at which the queue turns insolvent."""
    n = max(1, int(s["nActors"]))
    backing = s["backingRatio"]
    reserves = backing * n
    fair = reserves / n                       # pro-rata share == backing ratio
    redemptions: list[float] = []
    remaining = reserves
    insolvent_from: int | None = None
    for i in range(n):
        pay = min(1.0, max(0.0, remaining))
        redemptions.append(round(pay, 4))
        if pay < 1.0 and insolvent_from is None:
            insolvent_from = i + 1            # 1-indexed queue position
        remaining = max(0.0, remaining - pay)
    first_out = redemptions[0]
    last_out = redemptions[-1]
    truncated = len(redemptions) > _PATH_CAP
    return {
        "backingRatio": round(backing, 4),
        "nClaims": n,
        "reserves": round(reserves, 4),
        "fairSharePerClaim": round(fair, 4),
        "firstOutRedemption": first_out,
        "firstMoverOverpayment": round(first_out - fair, 4),
        "lastOutRedemption": last_out,
        "lastOutShortfall": round(1.0 - last_out, 4),
        "insolventFromPosition": insolvent_from,
        "exitOrderRedemptions": redemptions[:_PATH_CAP],
        "exitOrderTruncated": truncated,
    }


def _detail_death_spiral(s: dict[str, float]) -> dict[str, object]:
    """22.5 — iterate the reflexive liquidation/mint feedback under a price shock.

    The collateral is self-referential (``reflexivity`` r), so an initial shock
    provokes liquidations that drop the price further, each round a factor r of
    the previous drop — a geometric feedback that converges iff r < 1 and spirals
    to the floor otherwise. Emits ``(self_collateral_ref, shock, converges|spirals,
    terminal_price)`` plus the bounded price path the auditor can eyeball."""
    r = max(0.0, s["reflexivity"])
    shock = max(0.0, s["priceShock"])
    cumulative = shock
    price = 1.0 - cumulative
    path: list[float] = [round(max(0.0, price), 4)]
    step = shock
    rounds = 0
    while step > 1e-4 and price > 0.0 and rounds < 64:
        step = r * step                       # this round's incremental drop
        cumulative += step
        price = 1.0 - cumulative
        path.append(round(max(0.0, price), 4))
        rounds += 1
        if price <= 0.0:
            break
    # closed form for the damped case; the undamped case hits the 0 floor
    if r < 1.0:
        terminal = max(0.0, 1.0 - shock / (1.0 - r))
        outcome = "converges" if terminal > 0.0 else "spirals"
    else:
        terminal = 0.0
        outcome = "spirals"
    truncated = len(path) > _PATH_CAP
    return {
        "selfCollateralRef": r > 0.0,
        "reflexivity": round(r, 4),
        "priceShock": round(shock, 4),
        "outcome": outcome,
        "terminalPrice": round(terminal, 4),
        "rounds": rounds,
        "pricePath": path[:_PATH_CAP],
        "pricePathTruncated": truncated,
    }


def _detail_reward_gaming(s: dict[str, float]) -> dict[str, object]:
    """22.10 — instantiate the reward mechanism and run a gaming agent.

    Emissions accrue per unit of *activity*, not real depth, so a wash-trade / JIT
    / reward-splitting agent farms ``rewardIntensity`` while adding almost no real
    value; the honest fee yield is the small real contribution, eroded further as
    gaming intensity climbs. Emits ``(mechanism, gaming_strategy, extracted_value,
    real_value_added)`` and flags ``extracted_value ≫ real_value_added``."""
    intensity = max(0.0, s["rewardIntensity"])
    honest_yield = 0.05                       # real fee yield of an honest LP
    extracted = intensity                     # emissions farmed by the gaming agent
    # wash volume / JIT adds real depth only incidentally; it decays as the agent
    # leans harder on pure extraction.
    real_added = round(max(0.0, honest_yield - 0.5 * intensity), 4)
    ratio: float | None = round(extracted / real_added, 2) if real_added > 0 else None
    dominates = extracted > max(3.0 * real_added, honest_yield)
    return {
        "mechanism": "emissions-per-activity",
        "gamingStrategy": "wash-trade / JIT-liquidity / reward-splitting",
        "rewardIntensity": round(intensity, 4),
        "extractedValue": round(extracted, 4),
        "realValueAdded": real_added,
        "extractionRatio": ratio,
        "extractionDominatesValue": dominates,
    }


def _detail_tokenomics_runway(s: dict[str, float]) -> dict[str, object]:
    """22.11 — a token sink/source steady-state and exit-liquidity runway.

    Real revenue covers ``yieldCoverage`` of the promised yield; the rest is an
    inflow-funded shortfall paid out of new-cohort deposits whose inflow decays
    geometrically (``inflowDecay``). The steady-state sustainable yield is the real
    revenue; the runway is how many periods the decaying inflow can still cover the
    constant shortfall before it dries up, and the last cohort is left holding it.
    Emits ``(steady_state_yield, real_revenue, runway, last_cohort_loss)``."""
    coverage = max(0.0, s["yieldCoverage"])
    decay = min(0.999, max(0.0, s["inflowDecay"]))
    promised = 1.0
    real = min(promised, coverage)
    shortfall = max(0.0, promised - coverage)
    if shortfall <= 0.0:
        runway: int = -1                      # sustainable — no inflow dependence
        last_cohort_loss = 0.0
    else:
        inflow = 1.0                          # first cohort's inflow, normalized
        runway = 0
        while inflow >= shortfall and runway < 256:
            inflow *= decay
            runway += 1
        last_cohort_loss = round(shortfall, 4)
    return {
        "promisedYield": round(promised, 4),
        "realRevenue": round(real, 4),
        "steadyStateYield": round(real, 4),
        "inflowFundedShortfall": round(shortfall, 4),
        "inflowDecay": round(decay, 4),
        "runwayPeriods": runway,
        "sustainable": shortfall <= 0.0,
        "lastCohortLoss": last_cohort_loss,
    }


_TEMPLATES: tuple[_Template, ...] = (
    _Template(
        "first-mover-exit", "22.4", "First-mover exit under partial backing",
        "depositor",
        ("lend", "vault", "restak", "lst", "lrt", "stable", "algorithmic"),
        ("withdrawal", "redeem", "queue"),
        _sim_bank_run, ("backingRatio", "nActors"),
        "honest is dominant at backingRatio >= 1.0 (full backing) or with a single "
        "claimant",
        "under partial backing / illiquidity the rational move is to exit first, "
        "leaving the withdrawal queue / last-out insolvent (22.4)",
        multi_actor=True, detail=_detail_withdrawal_queue,
        driver_keys=("backingRatio",)),
    _Template(
        "reflexive-collateral", "22.5", "Reflexivity / death-spiral trigger",
        "attacker",
        ("stable", "algorithmic", "restak", "collateral"),
        ("mint", "liquidat", "collateral"),
        _sim_reflexive, ("reflexivity",),
        "honest is dominant when the collateral is not self-referential "
        "(reflexivity -> 0)",
        "the protocol's own token backs it, so a price drop triggers "
        "liquidations / mints that drive the price further down (22.5)",
        detail=_detail_death_spiral),
    _Template(
        "corruption-budget", "22.7", "Cost-of-corruption < profit-from-corruption",
        "briber",
        ("bridge", "oracle", "governance", "restak", "ve"),
        ("bribe", "quorum", "operator", "validator"),
        _sim_corruption, ("securityBudgetRatio",),
        "honest is dominant at securityBudgetRatio >= 1.0 (cost-to-corrupt >= "
        "value guarded)",
        "the cost to corrupt the trusted set (bribe operators / DVNs / voters, "
        "rent quorum) is less than the profit extracted (22.7, cf. 22.2 / 22.3)"),
    _Template(
        "reward-gaming", "22.10", "Reward / fee gaming without real depth",
        "farmer",
        ("emission", "gauge", "points", "yield", "reward", "staking", "stake"),
        ("reward", "emission", "gauge", "fee"),
        _sim_reward, ("rewardIntensity",),
        "honest is dominant when farmable reward <= the honest fee yield "
        "(rewardIntensity <= 0.05)",
        "wash-trading / JIT liquidity / self-dealing farms rewards without real "
        "depth (22.10, cf. class 23)",
        detail=_detail_reward_gaming),
    _Template(
        "tokenomics-solvency", "22.11", "Unsustainable tokenomics / last-cohort insolvency",
        "participant",
        ("launchpad", "staking", "stake", "ponzi", "bonding", "sale"),
        ("emission", "reward", "inflow"),
        _sim_tokenomics, ("yieldCoverage",),
        "honest is dominant at yieldCoverage >= 1.0 (rewards funded by real yield, "
        "not inflows)",
        "rewards funded by inflows rather than yield; the last cohort cannot exit "
        "(22.11)",
        detail=_detail_tokenomics_runway),
    _Template(
        "rational-deviation", "22.1", "Honest is not the dominant strategy",
        "participant",
        # Broad economic categories — a general dominant-strategy check. It only
        # *surfaces* when a deviation-gain signal makes honest non-dominant, so a
        # well-designed (incentive-compatible) mechanism evaluates it and stays
        # quiet. NB: "market" is deliberately excluded (it is a substring of
        # "nft-marketplace") to avoid activating on unrelated categories.
        ("lend", "amm", "dex", "perp", "vault", "stable", "auction", "governance",
         "staking", "stake", "restak", "yield", "swap", "clob", "orderbook",
         "mechanism", "settlement"),
        ("deviat", "unilateral", "griefing", "incentive"),
        _sim_rational_deviation, ("deviationGain",),
        "honest is dominant at deviationGain <= 0 (the mechanism is "
        "incentive-compatible: no unilateral deviation strictly beats honest)",
        "the protocol assumed honest participation is the dominant strategy, but a "
        "unilateral deviation strictly beats it under the modelled payoffs, so honest "
        "is neither dominant nor Nash-stable (22.1, general rational deviation)"),
    _Template(
        "auction-gaming", "22.9", "Auction / mechanism gaming (sniping / collusion)",
        "bidder",
        ("auction", "dutch", "batch", "mechanism", "settlement"),
        ("bid", "auction", "settle", "batch"),
        _sim_auction_gaming, ("snipeAdvantage", "collusionGain"),
        "honest is dominant at snipeAdvantage <= 0 and collusionGain <= 0 (a "
        "sealed-bid / commit-reveal / sealed-batch mechanism with no last-look edge)",
        "bid-sniping / last-look or collusive (ring) bidding strictly beats an "
        "honest sealed bid under the auction/settlement mechanism (22.9; cf. the "
        "MEV class 5 for the on-chain transaction-ordering variant of the same edge)"),
)


def _class22_rows(threat_model: dict | None) -> set[str]:
    rows: set[str] = set()
    for bc in (threat_model or {}).get("topBugClasses", []) or []:
        v = bc.get("bugClass", "") if isinstance(bc, dict) else str(bc)
        if v.startswith("22"):
            rows.add(v)
    return rows


def _value_flow_markers(value_flow: dict | None) -> str:
    """Concatenate the scalar *values* of value-flow.json (not its field names).

    Templates match economic markers ("fee", "gauge", …) against this text. A
    plain ``json.dumps`` also stringifies the *keys* — ``feeExtractionPoints``,
    ``feeRates`` — so the "fee" marker matched every value-flow.json and fired a
    spurious reward-gaming candidate on every run. Walk the structure and keep
    only string/number leaves. (#1141)
    """
    leaves: list[str] = []

    def _walk(node: object) -> None:
        if isinstance(node, dict):
            for v in node.values():
                _walk(v)
        elif isinstance(node, (list, tuple)):
            for v in node:
                _walk(v)
        elif isinstance(node, bool):
            pass  # bools are not economic markers
        elif isinstance(node, (str, int, float)):
            leaves.append(str(node))

    _walk(value_flow or {})
    return " ".join(leaves).lower()


def _finite_float(v: object) -> float | None:
    """Coerce a numeric signal to a finite ``float``, or ``None`` when it is not
    one. Rejects bools, and — crucially — ``NaN`` / ``inf``: ``json.loads``
    happily parses ``NaN`` from a params.json, ``isinstance(nan, float)`` is
    true, and ``int(nan)`` then raises deep in a template, crashing the tool
    instead of degrading gracefully. Guarding here keeps a malformed signal from
    escaping the graceful-degradation contract (#1822)."""
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        return None
    try:
        f = float(v)
    except (OverflowError, TypeError, ValueError):
        return None
    return f if math.isfinite(f) else None


def _signals(
    fingerprint: dict | None,
    value_flow: dict | None,
    invariants: dict | None,
    threat_model: dict | None,
    params: dict | None,
    actors: dict | None = None,
) -> tuple[dict[str, float], set[str]]:
    """Adversarial-plausible defaults, overlaid with any numeric signal an
    upstream artefact carries, then the explicit ``params`` override.

    Also returns the set of signal keys that were actually *supplied* by a real
    source (fingerprint / value-flow / invariants / threat-model / actors.json /
    ``params``) rather than falling back to ``_DEFAULTS``. The engine uses this to
    tell an evidence-backed candidate apart from one resting purely on the
    hardcoded adversarial defaults, so the module does not claim an
    input-sensitivity it does not have on the default path (#1679).
    """
    s = dict(_DEFAULTS)
    evidenced: set[str] = set()
    for src in (fingerprint, value_flow, invariants, threat_model):
        for k in _DEFAULTS:
            f = _finite_float((src or {}).get(k))
            if f is not None:
                s[k] = f
                evidenced.add(k)
    # actors.json (a documented 5D input) sets the N-actor count for the
    # multi-agent games; without it every bank-run modelled the default N. (#1140)
    actor_list = (actors or {}).get("actors") or []
    if actor_list:
        s["nActors"] = float(len(actor_list))
        evidenced.add("nActors")
    for k, v in (params or {}).items():
        if k in _DEFAULTS:
            f = _finite_float(v)
            if f is not None:
                s[k] = f
                evidenced.add(k)
    return s, evidenced


#: The three routes that can put a template into the search, in the order they
#: are reported. ``threat-model`` is the p2 enumeration; the other two are p1
#: recon. Ordered strongest-evidence first, so a template enumerated by p2 says
#: so even when its category also happens to match.
ACTIVATION_ROUTES: tuple[str, ...] = ("threat-model", "category", "value-flow")


def activation_routes(
    tmpl: _Template, protocol_type: str, flagged: set[str], vf_text: str,
) -> list[str]:
    """Which signals enumerated *tmpl*, strongest first. Pure. (#3547)

    ``threat-model`` means a p2 class-22 row named this bug class: the design
    itself exhibits the surface. ``category`` and ``value-flow`` are p1 recon —
    the protocol's *type* suggests the surface, which is a weaker claim and the
    one a reader must not mistake for the first.
    """
    routes: list[str] = []
    if tmpl.bug_class in flagged:
        routes.append("threat-model")
    if any(cat in protocol_type for cat in tmpl.categories):
        routes.append("category")
    if any(m in vf_text for m in tmpl.markers):
        routes.append("value-flow")
    return routes


def _activates(
    tmpl: _Template, protocol_type: str, flagged: set[str], vf_text: str,
) -> bool:
    return bool(activation_routes(tmpl, protocol_type, flagged, vf_text))


def enumeration_note(enumerated_by: dict[str, int], evaluated: int) -> str:
    """The one sentence that says whether p2 enumerated anything. Pure. (#3547)

    p2 enumerates the incentive surfaces and p5 exercises them. When every
    evaluated template got in on the p1 recon routes alone, the threat model
    named no economic surface, so what surfaced is what the protocol's TYPE
    suggests rather than what its DESIGN exhibits. That is a p2 gap to close
    before the 4.5 lane is routed, and it has to be stated: a category-level
    guess and a design finding look identical in the artefact otherwise.
    """
    if not evaluated:
        return (
            "No template was enumerated, so nothing was exercised. p2 flags the "
            "economic surfaces this lane runs against; an empty threat model, "
            "fingerprint category and value-flow leaves it nothing to route on."
        )
    from_p2 = enumerated_by.get("threat-model", 0)
    routes = ", ".join(
        f"{r}: {n}" for r, n in enumerated_by.items() if n)
    if from_p2:
        return (
            f"Enumeration ({routes}): {from_p2} of {evaluated} evaluated "
            "templates were named by a p2 class-22 row, so the design itself "
            "exhibits those surfaces. The rest were routed on p1 recon."
        )
    return (
        f"Enumeration ({routes}): the p2 threat model named NO class-22 row, so "
        f"all {evaluated} evaluated templates were routed on the p1 protocol "
        "category or value-flow alone. These are surfaces the protocol's type "
        "suggests, not ones its design was shown to exhibit. Close that p2 gap "
        "before routing the 4.5 economic lane."
    )


def run_incentive_simulation(
    repo: Path,
    *,
    fingerprint: dict | None = None,
    actors: dict | None = None,
    value_flow: dict | None = None,
    invariants: dict | None = None,
    threat_model: dict | None = None,
    params: dict | None = None,
    output_dir: Path | None = None,
    horizon: int = _HORIZON,
    skip_tools: bool = False,
) -> dict:
    """Search the templated class-22 strategies against the target's fingerprint
    and payoff signals, surfacing any where honest participation is not the
    dominant strategy.

    Returns an ``IncentiveSimResults`` dict. ``status`` is ``"run"`` when a
    fingerprint was supplied (the search ran) and ``"planned"`` otherwise.

    ``skip_tools`` is forwarded to the posture-B fork validation: when true the
    harness scaffolds are still written (posture C) but no ``forge``/``echidna``
    run is attempted, so a caller can avoid the slow, unexpected work of running
    the toolchain against scaffolds that are not yet target-wired (#1822).
    """
    protocol_type = str((fingerprint or {}).get("category", "")).lower()
    flagged = _class22_rows(threat_model)
    vf_text = _value_flow_markers(value_flow)
    signals, evidenced = _signals(
        fingerprint, value_flow, invariants, threat_model, params, actors,
    )

    strategies: list[IncentiveStrategy] = []
    evaluated = 0
    default_assumption_rows = 0
    # Which enumeration route put each EVALUATED template into the search — the
    # p2-enumerates / p5-exercises split made legible. (#3547)
    enumerated_by: dict[str, int] = dict.fromkeys(ACTIVATION_ROUTES, 0)
    for tmpl in _TEMPLATES:
        routes = activation_routes(tmpl, protocol_type, flagged, vf_text)
        if not routes:
            continue
        for r in routes:
            enumerated_by[r] += 1
        evaluated += 1
        honest, adversarial, seq = tmpl.simulate(signals, horizon)
        delta = adversarial - honest
        if delta <= 0:
            continue  # honest is dominant under these parameters — not a finding
        n = int(signals["nActors"]) if tmpl.multi_actor else 1
        fidelity = tmpl.detail(signals) if tmpl.detail is not None else {}
        # Honest gating (#1679): a strategy is only a firm "candidate" when at
        # least one of its payoff-driving signals came from a real source
        # (upstream artefact / actors.json / --params). When every param_key fell
        # back to the adversarial _DEFAULTS, the positive delta is an artefact of
        # the hardcoded default, not a measured input — surface it, but mark it a
        # "default-assumption" so the module does not present a category-driven
        # guess as an evidence-driven finding.
        # Gate on the signals that actually move the profit (driver_keys), not
        # every reported parameter: e.g. nActors is reported for first-mover-exit
        # but does not drive its profit at the default backing, so an actors.json
        # that only supplies nActors must not masquerade as evidence (#1822).
        evidence_keys = tmpl.driver_keys or tmpl.param_keys
        evidence_backed = any(k in evidenced for k in evidence_keys)
        confidence = "candidate" if evidence_backed else "default-assumption"
        if not evidence_backed:
            default_assumption_rows += 1
        strategies.append(IncentiveStrategy(
            id=tmpl.id, bugClass=tmpl.bug_class, title=tmpl.title, actor=tmpl.actor,
            trace=[ActionStep(tmpl.actor, a, "") for a in seq],
            honestPayoff=round(honest, 4),
            adversarialPayoff=round(adversarial, 4),
            profitDelta=round(delta, 4), honestIsDominant=False,
            actors=n,
            parameters={k: round(signals[k], 4) for k in tmpl.param_keys},
            fidelityModel=fidelity,
            assumption=tmpl.assumption,
            rationale=tmpl.rationale, confidence=confidence,
            activatedBy=routes))

    # Keyed on the presence of an upstream artefact OBJECT, not on whether the
    # class-22 search had anything to search WITH — so a fingerprint carrying no
    # `category` (an on-chain-only one, say) yielded `status: "run",
    # templatesEvaluated: 0, strategies: []`, which a reviewer closing the phase
    # reads as "the economic lane ran and found nothing" rather than "the lane
    # never engaged". A real protocol signal that simply activates no template
    # IS a run (engaged, found nothing applicable); no signal at all is not.
    # (#2311)
    engaged = bool(protocol_type or flagged or vf_text or evaluated)
    status = "run" if engaged else "planned"
    if not engaged:
        notes_prefix = (
            "the economic lane never engaged: no protocol category, no flagged "
            "economic signal and no value-flow text to route on. This is not "
            "\"ran and found nothing\". "
        )
    else:
        notes_prefix = ""
    notes = notes_prefix + (
        "Candidate class-22 strategies for the 4.5 economic / game-theoretic "
        "review lane; 5D surfaces strategies (a positive profit delta where the "
        "protocol assumed non-positive), it does not prove severity. Each carries "
        "the payoff parameters and the break-even assumption under which honest "
        "becomes dominant. Tune them via --params or the upstream artefacts. "
        "Provenance is carried in each strategy's confidence: 'candidate' means at "
        "least one of its payoff signals was supplied by a real source (upstream "
        "artefact / actors.json / --params), whereas 'default-assumption' means "
        "the row rests purely on the adversarial-plausible _DEFAULTS because no "
        "economic signal was provided for it, a category-level hypothesis to "
        "verify, not a measured finding; supply the signal to promote it to a "
        "candidate (#1679). "
        "The dynamic rows (22.4/22.5/22.10/22.11) also carry a fidelityModel, a "
        "concrete parameterized scenario (withdrawal-queue solvency, reflexive "
        "price path, reward extraction ratio, tokenomics runway) for the 4.5 lane; "
        "on a default-assumption row that scenario likewise rests on the defaults. "
        "Confirm each on a fork and price it in the 6.3 incentive-to-exploit check."
    )
    if default_assumption_rows:
        notes += (
            f" ({default_assumption_rows} of {len(strategies)} surfaced "
            "strategies rest on default assumptions. No economic signal was "
            "supplied for those rows.)"
        )
    notes += " " + enumeration_note(enumerated_by, evaluated)
    result = IncentiveSimResults(
        status=status, protocolType=protocol_type or "unknown",
        templatesEvaluated=evaluated, strategies=strategies,
        enumeratedBy=dict(enumerated_by), notes=notes).to_dict()

    # Postures B + C: when an output_dir is threaded through, scaffold a runnable
    # Foundry economic-race harness for each surfaced strategy (posture C) and,
    # only when the toolchain is present, run it and upgrade the abstract
    # candidate with fork evidence (posture B). Absent/errored → unknown +
    # degraded, never a false reproduction. Kept out of the abstract search.
    if output_dir is not None:
        from audit_core.phases.p5_dynamic_analysis.sim_harness import (
            scaffold_and_validate_strategies,
        )
        target = str(
            (fingerprint or {}).get("protocol")
            or (fingerprint or {}).get("target")
            or protocol_type
            or "Target"
        )
        scaffold_and_validate_strategies(
            result, repo, output_dir=output_dir, target=target,
            skip_tools=skip_tools,
        )
    return result


def fold_into_test_results(existing: dict | None, result: dict) -> dict:
    """Append the surfaced strategies to a ``test-results.json`` dict as
    ``adversarial`` suite runs tagged with the incentive-simulation lane."""
    data = dict(existing) if existing else DynamicAnalysisResults().to_dict()
    runs = list(data.get("testRuns") or [])
    for s in result.get("strategies", []) or []:
        seq = " -> ".join(
            f"{st.get('actor', '')}:{st.get('action', '')}"
            for st in s.get("trace", []) or [])
        # The row dataclass gained model-only keys (#3750); a keyless row must
        # not carry them empty. (#3754)
        runs.append(drop_empty_model_keys(asdict(SuiteRun(
            method="adversarial", tool="incentive-simulation",
            target=result.get("protocolType", ""), property=s.get("bugClass", ""),
            result="candidate", counterexample=seq,
            notes=(f"[lane: incentive-simulation] {s.get('title', '')}: honest "
                   f"{s.get('honestPayoff')} vs adversarial "
                   f"{s.get('adversarialPayoff')} (delta {s.get('profitDelta')}); "
                   f"{s.get('assumption', '')}")))))
    data["testRuns"] = runs
    # A tool that decided nothing must leave a NAMED trace, and `degraded`
    # must follow: zero runs is by definition a degraded result, and
    # `testRuns: 0` beside `degraded: false` is the one shape the p5 skill says
    # must never read as clean. (#3528, #3529)
    if not (result.get("testRuns") or result.get("violations")
            or result.get("provenProperties") or result.get("strategies")):
        return record_undecided(
            data, "incentive-simulation",
            str(result.get("skippedReason") or result.get("notes")
                or "no property was checked"),
            lane="adversarial")
    # Idempotent: folding the same run twice (halmos_check then
    # formal_verify, or a re-run while tuning) must not duplicate a
    # violation or a proven property. (#2254, #2295)
    return dedupe_dynamic_results(data)
