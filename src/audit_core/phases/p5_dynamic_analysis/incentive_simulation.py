"""Phase 5D - incentive / agent-strategy simulation engine.

The offline, in-tree analogue of the hosted 4.5 economic tooling — the only
Phase-5 tier that reaches bug class 22 (economic / game-theoretic), where the
"violation" is a *profit*, not an assertion failure, so input fuzzers cannot find
it. The engine models a small set of actors, each with a profit objective and a
menu of protocol actions, and searches (greedy + bounded look-ahead) for a
strategy where honest participation is *not* the dominant one. Each surfaced
strategy names the class-22 row it evidences, the actor and action sequence, and
the net profit versus the honest baseline.

5D *surfaces candidate strategies; it does not prove severity* — every hit is
handed to the 4.5 economic / game-theoretic review lane (and, where it needs
on-chain economics, the 6.3 incentive-to-exploit check) for confirmation. The
search is bounded: it covers the templated strategies below, not the full
mechanism-design space.

Offline-first and deterministic: templates carry adversarial-plausible default
payoffs, so a matching protocol type surfaces the candidate; no paid API, no RNG.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import asdict, dataclass
from itertools import product
from pathlib import Path

from audit_core.models import (
    ActionStep,
    DynamicAnalysisResults,
    IncentiveSimResults,
    IncentiveStrategy,
    SuiteRun,
)

PHASE = "incentive-sim"
_HORIZON = 2  # bounded look-ahead depth for the best-response search


# -- strategy templates ------------------------------------------------------
#
# Each template is a single-actor best-response game: a payoff over the actor's
# action sequence, with a designated honest action as the baseline. The payoff
# defaults are adversarial-plausible for the protocol type the template targets,
# so a match surfaces the candidate for the 4.5 lane to confirm or refute.


@dataclass(frozen=True)
class _Template:
    id: str
    bug_class: str
    title: str
    actor: str
    categories: tuple[str, ...]   # fingerprint-category keywords that activate it
    markers: tuple[str, ...]      # value-flow keywords that activate it
    actions: tuple[str, ...]      # the actor's action menu
    honest: str                   # the honest (baseline) action
    payoff: Callable[[tuple[str, ...]], float]
    rationale: str


def _first_mover(seq: tuple[str, ...]) -> float:
    # Under partial backing, exiting first redeems at par while reserves last;
    # waiting shares the shortfall pro-rata.
    backing = 0.85
    return 1.0 if seq[0] == "exit-now" else backing


def _reflexive(seq: tuple[str, ...]) -> float:
    # Shorting then triggering a liquidation / mint cascade on self-collateral
    # profits from the amplified price drop; holding does not.
    return 0.30 if seq[0] == "short-and-trigger" else 0.0


def _corruption(seq: tuple[str, ...]) -> float:
    # Cost-to-corrupt the trusted set vs profit-from-corruption (value guarded).
    cost, profit = 0.40, 1.00
    return (profit - cost) if seq[0] == "corrupt" else 0.0


def _reward_gaming(seq: tuple[str, ...]) -> float:
    # Wash-trading / JIT captures emissions without real depth; providing real
    # depth earns only the honest fee yield.
    return 0.40 if seq[0] == "wash-farm" else 0.05


def _tokenomics(seq: tuple[str, ...]) -> float:
    # Rewards funded by new inflows: an early cohort extracts, the last cohort
    # cannot exit.
    return 0.40 if seq[0] == "early-cohort-exit" else -0.40


_TEMPLATES: tuple[_Template, ...] = (
    _Template(
        "first-mover-exit", "22.4", "First-mover exit under partial backing",
        "depositor",
        ("lend", "vault", "restak", "lst", "lrt", "stable", "algorithmic"),
        ("withdrawal", "redeem", "queue"),
        ("exit-now", "wait"), "wait", _first_mover,
        "under partial backing / illiquidity the rational move is to exit first, "
        "leaving the withdrawal queue / last-out insolvent (22.4)"),
    _Template(
        "reflexive-collateral", "22.5", "Reflexivity / death-spiral trigger",
        "attacker",
        ("stable", "algorithmic", "restak", "collateral"),
        ("mint", "liquidat", "collateral"),
        ("short-and-trigger", "hold"), "hold", _reflexive,
        "the protocol's own token backs it, so a price drop triggers "
        "liquidations / mints that drive the price further down (22.5)"),
    _Template(
        "corruption-budget", "22.7", "Cost-of-corruption < profit-from-corruption",
        "briber",
        ("bridge", "oracle", "governance", "restak", "ve"),
        ("bribe", "quorum", "operator", "validator"),
        ("corrupt", "abstain"), "abstain", _corruption,
        "the cost to corrupt the trusted set (bribe operators / DVNs / voters, "
        "rent quorum) is less than the profit extracted (22.7, cf. 22.2 / 22.3)"),
    _Template(
        "reward-gaming", "22.10", "Reward / fee gaming without real depth",
        "farmer",
        ("emission", "gauge", "points", "yield", "reward", "staking", "stake"),
        ("reward", "emission", "gauge", "fee"),
        ("wash-farm", "provide-real"), "provide-real", _reward_gaming,
        "wash-trading / JIT liquidity / self-dealing farms rewards without real "
        "depth (22.10, cf. class 23)"),
    _Template(
        "tokenomics-solvency", "22.11", "Unsustainable tokenomics / last-cohort insolvency",
        "participant",
        ("launchpad", "staking", "stake", "ponzi", "bonding", "sale"),
        ("emission", "reward", "inflow"),
        ("early-cohort-exit", "late-join"), "late-join", _tokenomics,
        "rewards funded by inflows rather than yield; the last cohort cannot exit "
        "(22.11)"),
)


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


def _class22_rows(threat_model: dict | None) -> set[str]:
    rows: set[str] = set()
    for bc in (threat_model or {}).get("topBugClasses", []) or []:
        v = bc.get("bugClass", "") if isinstance(bc, dict) else str(bc)
        if v.startswith("22"):
            rows.add(v)
    return rows


def _value_flow_markers(value_flow: dict | None) -> str:
    return json.dumps(value_flow or {}).lower()


def _activates(
    tmpl: _Template, protocol_type: str, flagged: set[str], vf_text: str,
) -> bool:
    return (
        any(cat in protocol_type for cat in tmpl.categories)
        or tmpl.bug_class in flagged
        or any(m in vf_text for m in tmpl.markers)
    )


def run_incentive_simulation(
    repo: Path,
    *,
    fingerprint: dict | None = None,
    actors: dict | None = None,
    value_flow: dict | None = None,
    invariants: dict | None = None,
    threat_model: dict | None = None,
    output_dir: Path | None = None,
    horizon: int = _HORIZON,
) -> dict:
    """Search the templated class-22 strategies against the target's fingerprint,
    surfacing any where honest participation is not the dominant strategy.

    Returns an ``IncentiveSimResults`` dict. ``status`` is ``"run"`` when a
    fingerprint was supplied (the search ran) and ``"planned"`` otherwise.
    """
    protocol_type = str((fingerprint or {}).get("category", "")).lower()
    flagged = _class22_rows(threat_model)
    vf_text = _value_flow_markers(value_flow)

    strategies: list[IncentiveStrategy] = []
    evaluated = 0
    for tmpl in _TEMPLATES:
        if not _activates(tmpl, protocol_type, flagged, vf_text):
            continue
        evaluated += 1
        honest = tmpl.payoff((tmpl.honest,))
        adv_payoff, adv_seq = _search(tmpl.actions, tmpl.payoff, horizon)
        delta = adv_payoff - honest
        if delta <= 0:
            continue  # honest is dominant for this template — not a finding
        strategies.append(IncentiveStrategy(
            id=tmpl.id, bugClass=tmpl.bug_class, title=tmpl.title, actor=tmpl.actor,
            trace=[ActionStep(tmpl.actor, a, "") for a in adv_seq],
            honestPayoff=round(honest, 4),
            adversarialPayoff=round(adv_payoff, 4),
            profitDelta=round(delta, 4), honestIsDominant=False,
            rationale=tmpl.rationale, confidence="candidate"))

    status = "run" if fingerprint is not None else "planned"
    notes = (
        "Candidate class-22 strategies for the 4.5 economic / game-theoretic "
        "review lane; 5D surfaces strategies (a positive profit delta where the "
        "protocol assumed non-positive), it does not prove severity. Confirm each "
        "on a fork and price it in the 6.3 incentive-to-exploit check."
    )
    return IncentiveSimResults(
        status=status, protocolType=protocol_type or "unknown",
        templatesEvaluated=evaluated, strategies=strategies, notes=notes).to_dict()


def fold_into_test_results(existing: dict | None, result: dict) -> dict:
    """Append the surfaced strategies to a ``test-results.json`` dict as
    ``adversarial`` suite runs tagged with the incentive-simulation lane."""
    data = dict(existing) if existing else DynamicAnalysisResults().to_dict()
    runs = list(data.get("testRuns") or [])
    for s in result.get("strategies", []) or []:
        seq = " -> ".join(
            f"{st.get('actor', '')}:{st.get('action', '')}"
            for st in s.get("trace", []) or [])
        runs.append(asdict(SuiteRun(
            method="adversarial", tool="incentive-simulation",
            target=result.get("protocolType", ""), property=s.get("bugClass", ""),
            result="candidate", counterexample=seq,
            notes=(f"[lane: incentive-simulation] {s.get('title', '')} — honest "
                   f"{s.get('honestPayoff')} vs adversarial "
                   f"{s.get('adversarialPayoff')} (delta {s.get('profitDelta')})"))))
    data["testRuns"] = runs
    return data
