"""Dynamic invariant mining over observed states — not a relational domain (#3083).

This module was named and documented as a relational abstract domain ("Karr /
polyhedra / difference-bounds ... a sound over-approximation relative to the
sampled fixpoint"). It is not one: there is no lattice, no join, no widening, no
transfer function and no fixpoint here, and nothing in it ever touches
``engine.py``. What it does is test fixed predicate shapes — conservation
(``a + b == k``), ordering, bounds, monotonicity — over a list of *concrete*
observed states. That is Daikon-style dynamic mining, and the old wording claimed
a soundness the code cannot deliver: a mined-but-false invariant that reads as
"established" becomes a false-green harness assertion, exactly what
``invariant_discharge`` (#2014) exists to prevent. (The zone domain #3099 reads
*relations off the same samples* — it is sound about what the samples entail,
which is still a statement about the samples, not about every reachable state.)

The real guarantee, stated plainly: **an invariant here held on every state that
was observed, and the observed states are whatever was sampled.** Every emitted
seed is a candidate, never a proof — hence ``verified: False`` on all of them.
Run the pool through the K8 Houdini inductiveness filter
(:func:`discharged_seeds`) before any of it becomes a harness assertion; mining ∪
templates → inductiveness filter → proven/unknown split is the sequence that
makes the pipeline sound. The genuine relational *fixpoint* domains (Karr, and
the zone domain applied to a transition system rather than to a sample set) are
separate work and do belong under ``logic/absint/``.

Two guards follow from that framing. Mining is only attempted from at least
:data:`_MIN_DISTINCT_STATES` *distinct* observed states, and it reports why it
declined rather than returning an empty list that reads like "nothing holds
here". And :func:`samples_from_forge_json` / :func:`samples_from_decoded_logs`
turn a p5 fuzz lane's logged state dumps into the ``list[dict]`` shape the miner
expects — before #3083 the ``samples`` parameter had no supplier anywhere in the
pipeline, so the module could not run on a real target at all. (#2104)
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from itertools import combinations
from math import inf

from audit_core.logic.absint.houdini import (
    REFUTED,
    Store,
    Transition,
    filter_candidates,
)
from audit_core.logic.absint.interval import IntervalDomain
from audit_core.logic.absint.sign import SignDomain
from audit_core.logic.absint.zone import ZoneDomain, format_bound

#: Mining needs at least this many *distinct* observed states. Over a single
#: state every pair sums to a constant, every variable equals its own value and
#: every pair is ordered — the "invariant" is an artifact of the sample set, not
#: a property of the protocol. A generated false candidate costs an auditor as
#: much as a missed bug, so below the threshold nothing is mined. (#3083)
_MIN_DISTINCT_STATES = 2

_UNDERSAMPLED = (
    "fewer than {n} distinct observed states: every pair sums to a constant and "
    "every variable is constant in a single state, so anything mined here would be "
    "an artifact of the sample set rather than a property of the protocol")

#: A logged state cell: ``name: 123`` / ``name = 0x1f``, as Foundry renders a
#: ``console.log("name", value)`` pair in a test's decoded logs.
_LOG_CELL_RE = re.compile(
    r"^\s*([A-Za-z_][A-Za-z0-9_.]*)\s*[:=]\s*(0x[0-9a-fA-F]+|-?\d+(?:\.\d+)?)\s*$")


@dataclass(frozen=True, slots=True)
class Invariant:
    """A mined candidate invariant — it held on the observed states, nothing more."""

    kind: str  # conservation | ordering | equality | bound | monotonic | difference
    predicate: str

    def to_seed(self) -> dict:
        """A derive_invariants / SpecIR / p5 seed, tagged as the candidate it is.

        ``verified``/``confidence`` mirror the model-check seeds
        (:mod:`audit_core.modelcheck.invariant_mining`), which carry
        ``verified: True`` / ``confidence: "high"`` because a checker established
        them. A dynamically mined predicate has no such backing, and a consumer
        that cannot tell the two apart will assert a mined guess in a harness.
        (#3083)
        """
        return {
            "invariant": self.predicate,
            "kind": self.kind,
            "source": "invariant-synthesis",
            "verified": False,
            "confidence": "low",
        }


def _numeric_vars(samples: list[dict]) -> list[str]:
    if not samples:
        return []
    common = set(samples[0])
    for s in samples[1:]:
        common &= set(s)
    return sorted(v for v in common if all(isinstance(s[v], (int, float)) for s in samples))


def _distinct_states(samples: list[dict]) -> int:
    """How many *different* states were observed, over the minable variables.

    Repeating one state is one observation however many times it was recorded —
    counting the samples instead would let ``[s, s]`` clear the threshold. (#3083)
    """
    names = _numeric_vars(samples)
    if not names:
        return 0
    return len({tuple(s[v] for v in names) for s in samples})


def _undersampled(samples: list[dict]) -> bool:
    return _distinct_states(samples) < _MIN_DISTINCT_STATES


#: The distinct-state guard, public for the sample SUPPLIERS. A supplier that
#: fetched states off-chain has to be able to say "nothing moved across the
#: sampled range" itself: the miner already declines below the threshold, but it
#: declines about a sample set it was handed, and the supplier is the only thing
#: that knows the range those samples came from. (#3354)
MIN_DISTINCT_STATES = _MIN_DISTINCT_STATES


def distinct_states(samples: list[dict]) -> int:
    """How many *different* states a sample set holds (#3354)."""
    return _distinct_states(samples)


def conservation(samples: list[dict]) -> list[Invariant]:
    """Pairs whose sum is constant across all observed states: ``a + b == k``."""
    if _undersampled(samples):
        return []
    out: list[Invariant] = []
    for a, b in combinations(_numeric_vars(samples), 2):
        sums = {s[a] + s[b] for s in samples}
        if len(sums) == 1:
            out.append(Invariant("conservation", f"{a} + {b} == {sums.pop()}"))
    return out


def orderings(samples: list[dict]) -> list[Invariant]:
    """Pairs with a consistent order across all samples: ``a <= b`` / ``a == b``.

    Read off the closed zone (difference-bound matrix) of the samples rather
    than re-scanning the raw pairs: "``a`` is ordered below ``b``" is exactly the
    matrix entry ``a - b <= 0``, so the ad-hoc pairwise test and the relational
    domain can no longer disagree about what ordered means — and the same zone
    carries the relations this pass could never express, which
    :func:`differences` reads off. (#3099)
    """
    if _undersampled(samples):
        return []
    names = _numeric_vars(samples)
    dom = ZoneDomain(names)
    zone = dom.from_samples(samples)
    if zone.is_empty:
        return []  # no sampled state — nothing is established, so claim nothing
    out: list[Invariant] = []
    for a, b in combinations(names, 2):
        below, above = dom.entails(zone, a, b), dom.entails(zone, b, a)
        if below and above:
            out.append(Invariant("equality", f"{a} == {b}"))
        elif below:
            out.append(Invariant("ordering", f"{a} <= {b}"))
        elif above:
            out.append(Invariant("ordering", f"{b} <= {a}"))
    return out


def differences(samples: list[dict]) -> list[Invariant]:
    """Pairs whose *difference* is a non-zero constant: ``a - b == k`` (#3099).

    The zone domain pins ``a - b`` from both sides, so a pair whose sum moves
    (invisible to :func:`conservation`) and whose order never flips (which
    :func:`orderings` can only call "ordered") comes out as the exact accounting
    relation — ``totalShares - userShares == 40``. Withheld below two samples:
    every difference is constant across a single state and :func:`bounds`
    already reports each variable's value there, so it would be redundant noise
    rather than a relation.
    """
    if _undersampled(samples):
        return []
    names = _numeric_vars(samples)
    dom = ZoneDomain(names)
    zone = dom.from_samples(samples)
    if zone.is_empty:
        return []
    out: list[Invariant] = []
    for a, b in combinations(names, 2):
        above, below = dom.bound(zone, a, b), dom.bound(zone, b, a)
        # max(a - b) == min(a - b) — the two bounds meet — is a constant gap;
        # an unbounded side means the pair was never jointly sampled.
        if inf in (above, below) or above != -below or above == 0:
            continue
        if above > 0:
            out.append(Invariant("difference", f"{a} - {b} == {format_bound(above)}"))
        else:
            out.append(Invariant("difference", f"{b} - {a} == {format_bound(-above)}"))
    return out


def bounds(samples: list[dict]) -> list[Invariant]:
    """Single-variable bounds: a constant value / a sign bound.

    The sign bound is decided by the F1 :class:`SignDomain` abstraction rather
    than an ad-hoc ``>= 0`` comparison, so the two sound passes agree on what a
    variable's sign is — and the symmetric non-positive bound is emitted too: a
    variable that is negative in every sample used to yield no bound at all,
    which read as "nothing holds here" rather than "``v <= 0`` holds". (#3079)
    """
    if _undersampled(samples):
        return []
    out: list[Invariant] = []
    for v in _numeric_vars(samples):
        values = {s[v] for s in samples}
        if len(values) == 1:
            out.append(Invariant("bound", f"{v} == {values.pop()}"))
            continue
        signs = {SignDomain.of(s[v]) for s in samples}
        if signs <= {"zero", "pos"}:
            out.append(Invariant("bound", f"{v} >= 0"))
        elif signs <= {"zero", "neg"}:
            out.append(Invariant("bound", f"{v} <= 0"))
    return out


def monotonic(ordered_samples: list[dict]) -> list[Invariant]:
    """Variables that only increase across the *ordered* trace (a step sequence)."""
    out: list[Invariant] = []
    for v in _numeric_vars(ordered_samples):
        seq = [s[v] for s in ordered_samples]
        if len(seq) >= 2 and all(seq[i] <= seq[i + 1] for i in range(len(seq) - 1)) and seq[0] < seq[-1]:
            out.append(Invariant("monotonic", f"{v} is non-decreasing"))
    return out


@dataclass(frozen=True, slots=True)
class MinedInvariants:
    """What a mining run found and — when it found nothing — why. (#3083)

    An empty ``invariants`` with ``status == "skipped"`` is a run that never
    happened; an empty one with ``status == "mined"`` is a run that found
    nothing. Collapsing the two would let an under-sampled trace read as a clean
    one, and "empty ≠ clean" holds for a miner exactly as it does for a scanner.
    """

    invariants: tuple[Invariant, ...] = ()
    samples: int = 0
    distinctStates: int = 0
    ordered: bool = False
    status: str = "mined"  # mined | skipped
    skippedReason: str = ""

    def seeds(self) -> list[dict]:
        return [inv.to_seed() for inv in self.invariants]

    @property
    def notes(self) -> str:
        if self.status != "mined":
            return f"dynamic invariant mining not run: {self.skippedReason}"
        return (
            f"mined {len(self.invariants)} candidate(s) from {self.distinctStates} "
            f"distinct state(s) of {self.samples} sample(s); each held on the observed "
            "states only, so discharge them before asserting any in a harness")

    def to_dict(self) -> dict:
        out = {
            "status": self.status,
            "samples": self.samples,
            "distinctStates": self.distinctStates,
            "ordered": self.ordered,
            "candidates": self.seeds(),
            "notes": self.notes,
        }
        if self.skippedReason:
            out["skippedReason"] = self.skippedReason
        return out


def mine(samples: list[dict], *, ordered: bool = False) -> MinedInvariants:
    """Every candidate predicate that held across *samples*, with the run's status.

    ``ordered`` treats the samples as a step sequence and additionally mines
    monotonicity. The result is deduplicated and stable. A sample set with fewer
    than :data:`_MIN_DISTINCT_STATES` distinct states is not mined at all — the
    run comes back ``skipped`` with the reason attached rather than emitting
    predicates that only reflect how little was observed. (#3083)
    """
    states = _distinct_states(samples)
    if states < _MIN_DISTINCT_STATES:
        return MinedInvariants(
            samples=len(samples), distinctStates=states, ordered=ordered,
            status="skipped",
            skippedReason=_UNDERSAMPLED.format(n=_MIN_DISTINCT_STATES))
    invs = (bounds(samples) + orderings(samples) + conservation(samples)
            + differences(samples))
    if ordered:
        invs += monotonic(samples)
    seen: set[tuple[str, str]] = set()
    out: list[Invariant] = []
    for inv in invs:
        key = (inv.kind, inv.predicate)
        if key not in seen:
            seen.add(key)
            out.append(inv)
    return MinedInvariants(
        invariants=tuple(out), samples=len(samples), distinctStates=states,
        ordered=ordered)


def synthesize(samples: list[dict], *, ordered: bool = False) -> list[Invariant]:
    """The mined candidates alone — use :func:`mine` when the run's status matters."""
    return list(mine(samples, ordered=ordered).invariants)


def synthesized_seeds(samples: list[dict], *, ordered: bool = False) -> list[dict]:
    """The mined candidates as seed dicts for derive_invariants / SpecIR / p5."""
    return mine(samples, ordered=ordered).seeds()


# ── The sample producer: a p5 fuzz lane's logged states → minable samples ────


def samples_from_decoded_logs(logs: str | Iterable[str]) -> list[dict]:
    """State dumps in a fuzz lane's decoded logs, as one dict per observed state.

    A harness that logs its storage cells (``console.log("totalAssets", x)``)
    renders one ``name: value`` line per cell in Foundry's decoded logs; the
    Echidna/Medusa event logs read the same way. A cell name that repeats starts
    the next state, which is what separates the run's steps without a marker the
    harness does not emit. Anything that is not a ``name: number`` line — a
    revert string, a trace, an address — is skipped rather than guessed at, so a
    step that logged nothing numeric contributes no state at all rather than an
    empty one that would still count towards the distinct-state threshold.
    (#3083)
    """
    lines = logs.splitlines() if isinstance(logs, str) else list(logs)
    out: list[dict] = []
    current: dict = {}
    for raw in lines:
        match = _LOG_CELL_RE.match(str(raw))
        if match is None:
            continue
        name, text = match.group(1), match.group(2)
        if name in current:
            out.append(current)
            current = {}
        current[name] = _parse_number(text)
    if current:
        out.append(current)
    return out


def _parse_number(text: str) -> int | float:
    if text.startswith("0x"):
        return int(text, 16)
    return float(text) if "." in text else int(text)


def samples_from_forge_json(raw: str) -> list[dict]:
    """``forge test --json`` decoded logs → minable state samples (#3083).

    Reads the same single-nested shape ``parse_forge_test_results`` does —
    ``{"path:Contract": {"test_results": {name: {"decoded_logs": [...]}}}}`` —
    and mines the logs of every test in the run. Output that is not that shape,
    or not JSON at all, degrades to no samples (the miner then reports a skipped
    run) instead of raising into the p5 lane.
    """
    if not raw or not raw.strip():
        return []
    try:
        data = json.loads(raw)
    except (json.JSONDecodeError, TypeError, ValueError):
        return []
    if not isinstance(data, dict):
        return []
    out: list[dict] = []
    for suite in data.values():
        if not isinstance(suite, dict):
            continue
        # `or {}` not `.get(k, {})`: an explicit null test_results is a suite
        # that ran and logged nothing, and would otherwise be indexed as None.
        results = suite.get("test_results") or {}
        if isinstance(results, dict):
            tests: list = list(results.values())
        elif isinstance(results, list):
            tests = list(results)
        else:
            continue
        for test in tests:
            if not isinstance(test, dict):
                continue
            logs = test.get("decoded_logs") or []
            if isinstance(logs, str):
                logs = [logs]
            if not isinstance(logs, list):
                continue
            out.extend(samples_from_decoded_logs([str(entry) for entry in logs]))
    return out


# ── The discharge gate: mined candidates go through Houdini, not into a harness ──


def discharged_seeds(
    mined: MinedInvariants,
    transitions: Sequence[Transition],
    *,
    domain: IntervalDomain | None = None,
    init: Store | None = None,
) -> list[dict]:
    """Mined candidates that survived the K8 Houdini filter, each with its verdict.

    This is the gate the mined pool must pass before ``invariant_suite`` turns any
    of it into an assertion. A refuted candidate is dropped here: the abstract
    post-image escapes it, so seeding it would put a predicate the code
    contradicts into a harness as a check that fails for the wrong reason.
    Everything else keeps its verdict — ``proven`` (inductive relative to the
    survivors) or ``unknown`` (the domain could not decide, i.e. the fuzz queue)
    — and stays ``verified: False`` either way: inductive under an
    over-approximating domain is not the same as established by a checker, and
    without an *init* state it is not even established from deployment. When
    Houdini cannot run at all (no transition abstraction supplied) every
    candidate comes back ``unknown``, so a filter that did not run never reads as
    a discharged pool. (#3083)
    """
    seeds = mined.seeds()
    result = filter_candidates(seeds, transitions, domain=domain, init=init)
    out: list[dict] = []
    for seed, verdict in zip(seeds, result.verdicts, strict=False):
        if verdict.verdict == REFUTED:
            continue
        out.append({**seed, "dischargeVerdict": verdict.verdict,
                    "dischargeReason": verdict.reason})
    return out
