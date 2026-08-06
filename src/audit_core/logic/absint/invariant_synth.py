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

What the miner reaches, and why it was widened
----------------------------------------------

Everything below was added because the miner could only ever see *pairs of
top-level numeric cells*, which put whole invariant families out of reach at any
sample count.

- **Derived variables (#3384).** Daikon's power is not its templates, it is that
  it invents variables to mine over. ``totalSupply == Σ balances`` was
  unmineable here because the term ``Σ balances`` never appeared in a sample.
  :func:`derive_samples` adds aggregate columns (``sum(x)``, ``count(x)``,
  ``length(x)``) over collection-valued cells and clock differences
  (``block.timestamp - lastUpdate``), and the derivation list is *targeted* by
  ``custody_structure``'s ledgers (#3323) rather than being a cross-product over
  every field. A contract-level fact such as ``balanceOf(this)`` cannot be
  derived at all — this module never calls a chain — so it must arrive in the
  sample; what changed is that a call-shaped cell name now survives
  :data:`_LOG_CELL_RE` instead of being silently dropped, which is what makes a
  solvency relation (``sum(deposits) <= balanceOf(this)``) expressible.
- **N-ary affine relations (#3385).** Every relational template iterated
  ``combinations(names, 2)``, so ``reserve0 + reserve1 + fees == k`` was
  invisible. :func:`affine_relations` reads the equalities off Karr's affine hull
  (#3098) over exact rationals, which also gives coefficients other than 1.
  ``conservation`` is kept as the pairwise case but is now *decided by the same
  domain*, so the ad-hoc scan and the hull can no longer disagree.
- **Non-numeric state and implications (#3386).** Booleans, addresses and
  bytes32 were filtered out before mining, which also made splitting impossible:
  you cannot mine "when ``paused``, ``totalDeposits`` is constant" if the
  ``paused`` column never reaches the miner. :func:`categorical` mines equality
  and disequality over them; :func:`implications` partitions on a
  low-cardinality column and re-runs the numeric templates per partition.
- **Graded confidence (#3387).** Every seed used to be a flat ``"low"``, so a
  relation that survived 5 fuzz states and one that survived 50,000 fork-history
  states were labelled identically and nothing downstream could rank them. The
  confidence now scales with the *distinct* state count that supported the
  relation, and the count itself travels on the seed.
- **Redundancy suppression (#3388).** The templates emit independently, so
  ``v == 5`` / ``w == 3`` also produced ``v - w == 2`` and ``v + w == 8``.
  Houdini does not fix this: a redundant invariant is perfectly inductive, so it
  survives the filter and bloats the suite. :func:`_suppress_implied` drops any
  candidate the retained (stronger) ones already entail, using Karr as the
  entailment oracle, and reports the suppressed *count* so an aggressively
  deduplicated result stays distinguishable from a sparse one.
- **Per-function pre/post-conditions (#3389).** Every template took a flat
  sample list, so nothing could say "before ``withdraw``: ``balance >= amount``"
  or "``withdraw`` decreases ``totalSupply`` by exactly ``amount``" — the
  properties a fuzz harness or a CVL rule is actually shaped like, and the one
  idea worth taking from InvCon+. :class:`CallTransition` labels a sample pair
  with the call that produced it, and :func:`mine` then mines the pre-states, the
  post-states and the pre/post *deltas* per function. Each partition carries its
  own :data:`_MIN_DISTINCT_STATES` guard, reported in
  :attr:`MinedInvariants.scopes`, so a rarely-called function yields a recorded
  reason rather than an artifact built from two observations.

None of it changes the contract: every predicate here is a candidate,
``verified: False``, and must flow through Houdini before it can be asserted.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from fractions import Fraction
from itertools import combinations
from math import inf

from audit_core.logic.absint.houdini import (
    REFUTED,
    Store,
    Transition,
    filter_candidates,
)
from audit_core.logic.absint.interval import IntervalDomain
from audit_core.logic.absint.karr import KarrDomain, exact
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

#: Distinct-state counts at which the evidence behind a mined relation stops
#: being anecdotal. The miner used to label everything ``"low"``, which made a
#: 5-state fuzz trace and a 50,000-state fork replay indistinguishable to
#: anything that wanted to rank what to harness first. (#3387)
_MEDIUM_STATES = 10
_HIGH_STATES = 1000
_CONFIDENCE = ("low", "medium", "high")

#: The order in which a candidate gets to claim a fact before the others are
#: tested for redundancy. Lower is kept. Equalities outrank inequalities and
#: fewer variables outrank more, which is what "prefer the stronger, more
#: informative form" means concretely: ``v == 5`` beats ``v >= 0``, and the exact
#: ``a - b == k`` beats ``a <= b``. (#3388)
_TEMPLATE_RANK = {
    "bound": 0, "difference": 1, "equality": 2, "conservation": 3,
    "ordering": 4, "monotonic": 5, "implication": 6,
}

#: A logged state cell: ``name: 123`` / ``name = 0x1f``, as Foundry renders a
#: ``console.log("name", value)`` pair in a test's decoded logs. The name may be
#: call-shaped (``balanceOf(this)``, ``token.balanceOf(this)``): a harness that
#: logs the contract's own token balance is emitting exactly the cell a solvency
#: relation needs, and the old identifier-only pattern dropped that whole line
#: rather than the value it could not name. (#3384)
_LOG_CELL_RE = re.compile(
    r"^\s*([A-Za-z_][A-Za-z0-9_.]*(?:\([A-Za-z0-9_.,\s]*\))?)\s*[:=]\s*"
    r"(0x[0-9a-fA-F]+|-?\d+(?:\.\d+)?|true|false)\s*$")

#: The one cell whose value may be a bare identifier. A harness that logs
#: ``console.log("function", "withdraw")`` beside its storage cells is naming the
#: call that produced the state, which is the label per-function mining needs
#: (#3389) and the only thing an unlabelled sample list cannot supply. Kept to a
#: single reserved name on purpose: accepting a bare word as *any* cell's value
#: would turn every "Error: reverted" line in a decoded log into a state cell.
_LABEL_KEYS = frozenset({"function"})
_LOG_LABEL_RE = re.compile(
    r"^\s*(function)\s*[:=]\s*([A-Za-z_][A-Za-z0-9_]*)\s*$")

#: Hex widths Foundry renders for an address and a bytes32. A cell that wide is
#: an identity, not a quantity: reading it as an integer put a 20-byte address
#: into the numeric templates, where "owner <= oracle" is a meaningless ordering
#: over two account numbers. (#3386)
_ADDRESS_HEX = 40
_WORD_HEX = 64

#: Cells a derived clock difference may be measured against.
_CLOCK_CELLS = ("block.timestamp", "blockTimestamp", "timestamp", "now")
_STALE_PREFIX_RE = re.compile(r"^(?:last|prev|previous|updated)", re.IGNORECASE)
_STALE_SUFFIX_RE = re.compile(r"(?:Timestamp|Time|At|Update)$")

#: Ceiling on how many columns a derivation may add. The point of deriving from
#: ``custody_structure`` rather than from every field is that sample width stays
#: manageable; a cap makes that a guarantee rather than an intention. (#3384)
_MAX_DERIVED_TERMS = 12

#: Ledger classifications worth aggregating, strongest first. Same rationale as
#: the octagon's variable pack (#3351): a ledger that is credited *and* debited
#: demonstrably moves value, and a counter or config knob is frequently the
#: other half of an accounting relation. A ledger nothing writes holds no
#: relation to be wrong about.
_LEDGER_RANK = ("value-ledger", "counter-or-config")

#: Splitting bounds. A column with many values manufactures partitions of one
#: state each, which is the under-sampling artifact this module exists to
#: refuse; a small observed value set is what makes a split a state distinction
#: rather than a slice. (#3386)
_MAX_SPLIT_COLUMNS = 3
_MAX_SPLIT_VALUES = 4
_ENUM_MAX = 15


# ── Value objects ───────────────────────────────────────────────────────────


@dataclass(frozen=True, slots=True)
class AffineForm:
    """The structural reading of a mined predicate: ``Σ terms·v <relation> constant``.

    Carried alongside the rendered string so redundancy can be decided by a
    domain query rather than by re-parsing the text a template just formatted
    (#3388). ``relation`` is ``"=="`` or ``"<="``; a ``>=`` bound is normalised
    to ``<=`` by negating the coefficients, so there is one shape to test.
    ``None`` on an :class:`Invariant` means "not an affine fact" — a
    monotonicity claim, an address disequality, an implication — and such a
    candidate is never suppressed and never suppresses anything.
    """

    terms: tuple[tuple[str, Fraction], ...] = ()
    constant: Fraction = Fraction(0)
    relation: str = "=="

    def mapping(self) -> dict[str, Fraction]:
        return dict(self.terms)


@dataclass(frozen=True, slots=True)
class Invariant:
    """A mined candidate invariant — it held on the observed states, nothing more."""

    #: conservation | ordering | equality | bound | monotonic | difference |
    #: implication. An n-ary affine row is a ``conservation`` (a ``bound`` when
    #: it pins one variable) rather than a kind of its own: it is the same class
    #: of fact the pairwise pass reports, and a new kind would have split
    #: ``synthesized-<kind>`` in the p5 artefact for no reader's benefit.
    kind: str
    predicate: str
    #: ``global``, ``function:<name>:<pre|post|delta>`` or ``when:<col>==<value>``.
    #: A per-function relation is *not* a global one and must not be read as one.
    scope: str = "global"
    #: Distinct observed states the relation survived, in its own scope (#3387).
    distinctStates: int = 0
    confidence: str = "low"
    form: AffineForm | None = None

    def to_seed(self) -> dict:
        """A derive_invariants / SpecIR / p5 seed, tagged as the candidate it is.

        ``verified`` mirrors the model-check seeds
        (:mod:`audit_core.modelcheck.invariant_mining`), which carry
        ``verified: True`` because a checker established them. A dynamically
        mined predicate has no such backing, and a consumer that cannot tell the
        two apart will assert a mined guess in a harness. (#3083)

        ``confidence`` is no longer a constant: it grades the *evidence*, and
        ``distinctStates`` ships the number so the bucket is auditable rather
        than opaque. It is still evidence strength and never proof — a
        high-confidence mined invariant is a candidate until Houdini or
        ``invariant_discharge`` says otherwise. (#3387)
        """
        seed = {
            "invariant": self.predicate,
            "kind": self.kind,
            "source": "invariant-synthesis",
            "verified": False,
            "confidence": self.confidence,
            "distinctStates": self.distinctStates,
            "context": _context(self.scope),
        }
        if self.scope and self.scope != "global":
            seed["scope"] = self.scope
            function = _scope_function(self.scope)
            if function:
                seed["function"] = function
        return seed


@dataclass(frozen=True, slots=True)
class ScopeMining:
    """What one mining scope did, so a scope that never ran is not read as clean.

    The module's "empty ≠ clean" discipline used to hold for the run as a whole
    only. Once mining is partitioned — per function (#3389), per split value
    (#3386) — a *partition* that fell below the distinct-state floor is exactly
    the case that must not silently look like "this function has no
    preconditions".
    """

    scope: str = "global"
    function: str = ""
    samples: int = 0
    distinctStates: int = 0
    mined: int = 0
    status: str = "mined"  # mined | skipped
    skippedReason: str = ""

    def to_dict(self) -> dict:
        out = {
            "scope": self.scope,
            "samples": self.samples,
            "distinctStates": self.distinctStates,
            "mined": self.mined,
            "status": self.status,
        }
        if self.function:
            out["function"] = self.function
        if self.skippedReason:
            out["skippedReason"] = self.skippedReason
        return out


@dataclass(frozen=True, slots=True)
class DerivationSpec:
    """Which derived terms to add to every sample, and what was left out (#3384).

    Deliberately a *plan* rather than a computation: the plan is what
    ``custody_structure`` gets to shape, and ``dropped`` is what makes the
    targeting visible instead of leaving a reader to guess why a ledger has no
    ``sum()`` column.
    """

    #: ``(cell, "mapping" | "array")`` for each collection to aggregate.
    aggregates: tuple[tuple[str, str], ...] = ()
    #: ``(clock cell, staleness cell)`` for each difference against a clock.
    clocks: tuple[tuple[str, str], ...] = ()
    dropped: tuple[str, ...] = ()

    @property
    def columns(self) -> tuple[str, ...]:
        """The column names this plan adds, in the order it adds them."""
        out: list[str] = []
        for name, container in self.aggregates:
            out.append(f"sum({name})")
            out.append(f"count({name})" if container == "mapping" else f"length({name})")
        for clock, stale in self.clocks:
            out.append(f"{clock} - {stale}")
        return tuple(out)

    @property
    def notes(self) -> str:
        if not self.columns:
            return ("no derived term applied: no collection-valued cell and no "
                    "clock pair was present in the samples")
        return (f"{len(self.columns)} derived term(s) added over "
                f"{len(self.aggregates)} collection(s) and {len(self.clocks)} "
                f"clock pair(s); {len(self.dropped)} candidate(s) left out")

    def to_dict(self) -> dict:
        return {
            "columns": list(self.columns),
            "aggregates": [list(pair) for pair in self.aggregates],
            "clocks": [list(pair) for pair in self.clocks],
            "dropped": list(self.dropped),
            "notes": self.notes,
        }


@dataclass(frozen=True, slots=True)
class CallTransition:
    """One observed call: the state before it, the state after it, its arguments.

    This is the label a flat sample list cannot carry. Without it every template
    sees one undifferentiated pool of states and can only state what is true of
    *all* of them, which is why a precondition ("before ``withdraw``:
    ``balance >= amount``") and an effect ("``withdraw`` decreases
    ``totalSupply`` by exactly ``amount``") were unreachable. (#3389)

    ``args`` are the call's decoded arguments. They are merged into the pre and
    post sample rows so a relation may mention them; a storage cell of the same
    name wins the merge, because the state is what the invariant is about.
    """

    function: str = ""
    pre: Mapping = field(default_factory=dict)
    post: Mapping = field(default_factory=dict)
    args: Mapping = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class MinedInvariants:
    """What a mining run found and — when it found nothing — why. (#3083)

    An empty ``invariants`` with ``status == "skipped"`` is a run that never
    happened; an empty one with ``status == "mined"`` is a run that found
    nothing. Collapsing the two would let an under-sampled trace read as a clean
    one, and "empty ≠ clean" holds for a miner exactly as it does for a scanner.

    ``suppressed`` is the same discipline one level down: a small result set can
    now mean "few relations hold" or "many relations hold and most were implied
    by the rest", and only the count separates them. (#3388)
    """

    invariants: tuple[Invariant, ...] = ()
    samples: int = 0
    distinctStates: int = 0
    ordered: bool = False
    status: str = "mined"  # mined | skipped
    skippedReason: str = ""
    #: Candidates dropped because the retained ones already entail them (#3388).
    suppressed: int = 0
    #: Derived columns that actually became minable in this run (#3384).
    derived: tuple[str, ...] = ()
    scopes: tuple[ScopeMining, ...] = ()

    def seeds(self) -> list[dict]:
        return [inv.to_seed() for inv in self.invariants]

    @property
    def notes(self) -> str:
        if self.status != "mined":
            return f"dynamic invariant mining not run: {self.skippedReason}"
        ran = [s for s in self.scopes if s.status == "mined"]
        withheld = [s for s in self.scopes if s.status != "mined"]
        head = f"mined {len(self.invariants)} candidate(s) across {len(ran)} scope(s)"
        whole = next((s for s in self.scopes if s.scope == "global"), None)
        if whole is None or whole.status == "mined":
            # `samples`/`distinctStates` describe the GLOBAL sample set. Quoting
            # them for a call-only run would read "mined 19 candidates from 0
            # distinct states of 0 samples", which is true of the global scope
            # and nonsense about the run. (#3389)
            head += (f" from {self.distinctStates} distinct state(s) of "
                     f"{self.samples} sample(s)")
        else:
            head += "; global state mining was withheld as under-sampled"
        parts = [head]
        if self.derived:
            parts.append(f"{len(self.derived)} derived term(s) mined alongside the "
                         "raw state cells")
        if self.suppressed:
            parts.append(f"{self.suppressed} candidate(s) suppressed as implied by "
                         "the retained ones")
        if withheld:
            parts.append(f"{len(withheld)} scope(s) withheld as under-sampled")
        parts.append("each held on the observed states only, so discharge them "
                     "before asserting any in a harness")
        return "; ".join(parts)

    def to_dict(self) -> dict:
        out = {
            "status": self.status,
            "samples": self.samples,
            "distinctStates": self.distinctStates,
            "ordered": self.ordered,
            "suppressed": self.suppressed,
            "derived": list(self.derived),
            "scopes": [s.to_dict() for s in self.scopes],
            "candidates": self.seeds(),
            "notes": self.notes,
        }
        if self.skippedReason:
            out["skippedReason"] = self.skippedReason
        return out


# ── Column typing ───────────────────────────────────────────────────────────


def _is_number(value: object) -> bool:
    """A numeric cell. ``bool`` is excluded deliberately.

    ``isinstance(True, int)`` is True in Python, so a ``paused`` column used to
    be mined as the quantity 0/1: it got sign bounds, orderings against unrelated
    counters, and a place in the affine hull, none of which mean anything. It is
    a state flag, and :func:`categorical` is where it belongs. (#3386)
    """
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _common_keys(samples: list[dict]) -> list[str]:
    """Cells present in every sample, minus the reserved labels.

    ``function`` names the call that produced the state, not part of the state:
    mining it would report "the trace called withdraw" as an invariant and would
    make two identical states look different because different calls reached
    them. (#3389)
    """
    if not samples:
        return []
    common = set(samples[0])
    for s in samples[1:]:
        common &= set(s)
    return sorted(common - _LABEL_KEYS)


def _numeric_vars(samples: list[dict]) -> list[str]:
    return [v for v in _common_keys(samples) if all(_is_number(s[v]) for s in samples)]


def _categorical_vars(samples: list[dict]) -> list[str]:
    """Cells that are a bool / address / bytes32 in every sample (#3386).

    Address equality and disequality is load-bearing in access-control and
    integration bugs (``owner == admin``, ``oracle != address(0)``), and the
    numeric-only filter made it invisible to the miner at any sample count.
    """
    return [v for v in _common_keys(samples)
            if all(isinstance(s[v], (bool, str)) for s in samples)]


def _minable_vars(samples: list[dict]) -> list[str]:
    return _numeric_vars(samples) + _categorical_vars(samples)


def _distinct_states(samples: list[dict]) -> int:
    """How many *different* states were observed, over the minable variables.

    Repeating one state is one observation however many times it was recorded —
    counting the samples instead would let ``[s, s]`` clear the threshold. (#3083)
    Counted over the categorical columns too, since #3386: a trace whose only
    moving cell is ``paused`` observed two genuinely different states, and
    counting numeric columns alone reported one and withheld the whole run.
    """
    names = _minable_vars(samples)
    if not names:
        return 0
    return len({tuple(s[v] for v in names) for s in samples})


def _undersampled(samples: list[dict]) -> bool:
    return _distinct_states(samples) < _MIN_DISTINCT_STATES


def _exact(value: object) -> Fraction:
    """*value* as the rational Karr uses, or zero when it is not a quantity.

    Must agree with :func:`audit_core.logic.absint.karr.exact` exactly: a
    coefficient coerced one way here and another way there would make an
    entailment query miss a relation that does hold, and the suppression pass
    would then keep a redundant candidate rather than crash. (#3385)
    """
    out = exact(value)
    return Fraction(0) if out is None else out


def _quantity(value: Fraction) -> str:
    return str(value.numerator) if value.denominator == 1 else str(value)


def _confidence(states: int, kind: str) -> str:
    """The evidence bucket for a relation that survived *states* distinct states.

    Scaled on *distinct* states rather than the raw sample count, which is the
    same reason :data:`_MIN_DISTINCT_STATES` counts that way: a fuzz run that
    logged one state a thousand times supplied one observation.

    A single-variable ``bound`` is discounted one step. Three distinct values of
    one variable is weaker evidence than an ordering that survived three distinct
    *joint* states, and flattening the two would let the cheapest template
    outrank the informative ones in the queue. (#3387)
    """
    rank = 2 if states >= _HIGH_STATES else 1 if states >= _MEDIUM_STATES else 0
    if kind == "bound":
        rank = max(0, rank - 1)
    return _CONFIDENCE[rank]


def _confidence_rank(confidence: str) -> int:
    return _CONFIDENCE.index(confidence) if confidence in _CONFIDENCE else 0


def _context(scope: str) -> str:
    """A readable statement of where a scoped relation attaches.

    The predicate itself stays bare so Houdini can still parse it; without a
    context string a per-function precondition and a global relation reach a
    report as the same sentence. (#3389)
    """
    if scope.startswith("function:") and scope.count(":") >= 2:
        _, function, phase = scope.split(":", 2)
        if phase == "pre":
            return f"holds before {function}"
        if phase == "post":
            return f"holds after {function}"
        if phase == "delta":
            return f"describes the change {function} makes"
    if scope.startswith("when:"):
        return f"holds while {scope[len('when:'):]}"
    return "holds in every observed state"


def _scope_function(scope: str) -> str:
    if scope.startswith("function:") and scope.count(":") >= 2:
        return scope.split(":", 2)[1]
    return ""


def _inv(kind: str, predicate: str, states: int, *,
         terms: Mapping[str, object] | None = None,
         constant: object = 0, relation: str = "==") -> Invariant:
    form = None
    if terms:
        form = AffineForm(
            tuple(sorted((name, _exact(coeff)) for name, coeff in terms.items())),
            _exact(constant), relation)
    return Invariant(kind=kind, predicate=predicate, distinctStates=states,
                     confidence=_confidence(states, kind), form=form)


# ── Derived variables: the terms Daikon would have invented (#3384) ──────────


def _container(value: object) -> str:
    """``"mapping"`` / ``"array"`` / ``""`` — classification only, no arithmetic.

    Separate from :func:`_aggregate` because planning only needs to know *which*
    cells are collections, and summing a ten-thousand-entry ledger once per
    sample just to learn that it is a mapping is the kind of cost that turns a
    fork-history sample set into a stall.
    """
    if isinstance(value, Mapping):
        return "mapping"
    if isinstance(value, (list, tuple)) and not isinstance(value, (str, bytes)):
        return "array"
    return ""


def _aggregate(value: object) -> tuple[object, int | None, str]:
    """``(sum, count, container)`` for a collection cell, else ``(None, None, "")``.

    The sum is withheld when any entry is non-numeric — a ledger row holding a
    string is malformed, and adding it up would invent a quantity — while the
    count survives, because "how many holders" is still a fact about it.
    """
    container = _container(value)
    if not container:
        return None, None, ""
    # `_container` already decided the shape; mypy cannot see that through the
    # `object` parameter, so the narrowing is spelled out rather than asserted.
    if container == "mapping":
        entries = list(value.values()) if isinstance(value, dict) else []
    else:
        entries = list(value) if isinstance(value, (list, tuple, set)) else []
    total = sum(entries) if all(_is_number(v) for v in entries) else None
    return total, len(entries), container


def _collection_cells(samples: list[dict]) -> list[tuple[str, str]]:
    """Cells that are the same kind of collection in every sample."""
    out: list[tuple[str, str]] = []
    for name in _common_keys(samples):
        kinds = {_container(s[name]) for s in samples}
        if len(kinds) == 1 and kinds != {""}:
            out.append((name, kinds.pop()))
    return out


#: The distinct-state guard, public for the sample SUPPLIERS. A supplier that
#: fetched states off-chain has to be able to say "nothing moved across the
#: sampled range" itself: the miner already declines below the threshold, but it
#: declines about a sample set it was handed, and the supplier is the only thing
#: that knows the range those samples came from. (#3354)
MIN_DISTINCT_STATES = _MIN_DISTINCT_STATES


def distinct_states(samples: list[dict]) -> int:
    """How many *different* states a sample set holds (#3354)."""
    return _distinct_states(samples)


def _is_staleness(name: str) -> bool:
    return bool(_STALE_PREFIX_RE.match(name) or _STALE_SUFFIX_RE.search(name))


def _clock_pairs(samples: list[dict]) -> list[tuple[str, str]]:
    """``(clock, field)`` pairs whose difference is a staleness measure."""
    numeric = set(_numeric_vars(samples))
    clocks = [c for c in _CLOCK_CELLS if c in numeric]
    stale = [v for v in sorted(numeric) if v not in _CLOCK_CELLS and _is_staleness(v)]
    return [(clock, v) for clock in clocks for v in stale]


def _capped(aggregates: list[tuple[str, str]], clocks: list[tuple[str, str]],
            dropped: list[str], limit: int) -> DerivationSpec:
    """Trim the plan to *limit* columns, recording what did not fit."""
    kept_aggregates: list[tuple[str, str]] = []
    kept_clocks: list[tuple[str, str]] = []
    dropped = list(dropped)
    width = 0
    for entry in aggregates:
        if width + 2 > limit:
            dropped.append(f"{entry[0]} (over the {limit} derived term cap)")
            continue
        kept_aggregates.append(entry)
        width += 2
    for clock, stale in clocks:
        if width + 1 > limit:
            dropped.append(f"{clock} - {stale} (over the {limit} derived term cap)")
            continue
        kept_clocks.append((clock, stale))
        width += 1
    return DerivationSpec(tuple(kept_aggregates), tuple(kept_clocks), tuple(dropped))


def default_derivation(samples: list[dict], *,
                       limit: int = _MAX_DERIVED_TERMS) -> DerivationSpec:
    """Aggregate every collection cell, and difference every clock pair (#3384).

    The fallback plan for a caller with no p1 custody artefact. It is bounded by
    construction — a collection cell yields two columns and nothing else does —
    so it cannot become the cross-product over every field that the targeted plan
    exists to avoid, but it is still untargeted and :func:`derivation_from_custody`
    is the one to prefer.
    """
    return _capped(_collection_cells(samples), _clock_pairs(samples), [],
                   max(0, limit))


def derivation_from_custody(custody: Mapping | None, samples: list[dict], *,
                            limit: int = _MAX_DERIVED_TERMS) -> DerivationSpec:
    """The derivation plan named by ``custody_structure``'s ledgers (#3323, #3384).

    *custody* is the ``valueCustody`` block ``value-flow.json`` carries. Its
    value-ledgers are aggregated first: those are the slots value demonstrably
    moves through, so ``sum(<ledger>)`` is the term the supply law is about.
    Counters and config knobs fill whatever capacity is left, because a
    supply-like slot frequently classifies as one and is the other half of the
    relation.

    A malformed or absent block does not raise and does not silently mine
    nothing: it falls back to :func:`default_derivation` with the reason
    recorded, because "p1 was never run" must not read as "this target has no
    ledgers worth aggregating".
    """
    block = custody if isinstance(custody, Mapping) else {}
    raw = block.get("ledgers")
    rows = list(raw) if isinstance(raw, (list, tuple)) else []
    collections = dict(_collection_cells(samples))
    dropped: list[str] = []
    ranked: list[tuple[int, str]] = []
    seen: set[str] = set()
    for entry in rows:
        if not isinstance(entry, Mapping):
            continue
        name = str(entry.get("name") or "").strip()
        if not name or name in seen:
            continue
        seen.add(name)
        classification = str(entry.get("classification") or "")
        if classification not in _LEDGER_RANK:
            dropped.append(f"{name} (never written, so it carries no relation)")
            continue
        if name not in collections:
            dropped.append(f"{name} (no collection-valued cell in the samples)")
            continue
        ranked.append((_LEDGER_RANK.index(classification), name))
    if not ranked:
        spec = default_derivation(samples, limit=limit)
        reason = ("no custody ledger matched a collection-valued cell, so every "
                  "collection cell was aggregated instead")
        return replace(spec, dropped=(*spec.dropped, *dropped, reason))
    ordered = [name for _, name in sorted(ranked, key=lambda item: item[0])]
    aggregates = [(name, collections[name]) for name in ordered]
    return _capped(aggregates, _clock_pairs(samples), dropped, max(0, limit))


def derive_samples(samples: list[dict], spec: DerivationSpec) -> list[dict]:
    """*samples* widened with the plan's derived columns. Pure.

    A derived term is just another sample column, so everything downstream is
    unchanged: the same templates run over the union, the same distinct-state
    guard applies to the widened set, and every result is still a candidate.
    """
    if not spec.aggregates and not spec.clocks:
        return [dict(s) for s in samples]
    out: list[dict] = []
    for sample in samples:
        row = dict(sample)
        for name, container in spec.aggregates:
            total, count, kind = _aggregate(sample.get(name))
            if not kind:
                continue  # not a collection in this state: no column, not a zero
            if total is not None:
                row[f"sum({name})"] = total
            key = f"count({name})" if container == "mapping" else f"length({name})"
            row[key] = count
        for clock, stale in spec.clocks:
            now, then = sample.get(clock), sample.get(stale)
            if isinstance(now, (int, float)) and isinstance(then, (int, float)):
                row[f"{clock} - {stale}"] = now - then
        out.append(row)
    return out


# ── Templates ───────────────────────────────────────────────────────────────


def _affine_facts(samples: list[dict]) -> tuple[list[Invariant], list[Invariant]]:
    """The pairwise sums and the n-ary rows, off *one* Karr hull.

    Both readings answer questions about the same affine hull, and building it
    is the expensive part of the run (a null-space computation per sample). They
    share it here so :func:`conservation` and :func:`affine_relations` stay the
    two independent templates they read as, without the miner paying for the
    hull twice on every scope.
    """
    if _undersampled(samples):
        return [], []
    names = _numeric_vars(samples)
    if not names:
        return [], []
    dom = KarrDomain(names)
    hull = dom.from_samples(samples)
    if hull.is_empty:
        return [], []
    states = _distinct_states(samples)
    pairs: list[Invariant] = []
    for a, b in combinations(names, 2):
        total = _exact(samples[0][a]) + _exact(samples[0][b])
        if dom.entails(hull, {a: 1, b: 1}, total):
            pairs.append(_inv("conservation", f"{a} + {b} == {_quantity(total)}",
                              states, terms={a: 1, b: 1}, constant=total))
    rows: list[Invariant] = []
    for row, predicate in zip(hull.rows or (), hull.constraints(), strict=True):
        terms = {name: row[i] for i, name in enumerate(dom.variables) if row[i] != 0}
        if not terms or states < max(_MIN_DISTINCT_STATES, len(terms) + 1):
            continue
        kind = "bound" if len(terms) == 1 else "conservation"
        rows.append(_inv(kind, predicate, states, terms=terms,
                         constant=row[len(dom.variables)]))
    return pairs, rows


def conservation(samples: list[dict]) -> list[Invariant]:
    """Pairs whose sum is constant across all observed states: ``a + b == k``.

    Decided by Karr's affine hull rather than by an ad-hoc sum scan (#3385). The
    two agree exactly — an affine relation that holds at every sampled point
    holds on their affine hull, and conversely — so nothing is gained or lost in
    what is reported, but the pairwise pass and the n-ary
    :func:`affine_relations` reading can no longer disagree about what "conserved"
    means. The pairwise case keeps the module's original two-state floor, which
    is why it is still here rather than folded into the hull reading: retiring it
    would silently raise the bar on results this miner has always produced.
    """
    return _affine_facts(samples)[0]


def affine_relations(samples: list[dict]) -> list[Invariant]:
    """N-ary affine equalities read off the Karr hull: ``Σ cᵢ·vᵢ == k`` (#3385).

    Everything relational in this module was ``combinations(names, 2)``, so
    ``reserve0 + reserve1 + fees == k``, ``totalAssets == deposits - withdrawals
    + yield`` and ``Σ userShares + pendingShares == totalShares`` were invisible
    at any sample count, even though violating one of them *is* the bug in a
    large class of findings. Karr computes exactly those, over exact rationals,
    so a relation is never lost to floating point and a coefficient other than 1
    is expressible.

    A row over *m* variables is only emitted from more than *m* distinct states.
    The affine hull of *k* points has dimension at most *k - 1*, so with fewer
    states than variables the hull is *forced* to entail equalities that say
    nothing about the protocol: two observations of five variables would yield
    four "relations" describing how little was sampled. That is the same trap
    :data:`_MIN_DISTINCT_STATES` guards one dimension down.
    """
    return _affine_facts(samples)[1]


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
    states = _distinct_states(samples)
    out: list[Invariant] = []
    for a, b in combinations(names, 2):
        below, above = dom.entails(zone, a, b), dom.entails(zone, b, a)
        if below and above:
            out.append(_inv("equality", f"{a} == {b}", states,
                            terms={a: 1, b: -1}, constant=0))
        elif below:
            out.append(_inv("ordering", f"{a} <= {b}", states,
                            terms={a: 1, b: -1}, constant=0, relation="<="))
        elif above:
            out.append(_inv("ordering", f"{b} <= {a}", states,
                            terms={b: 1, a: -1}, constant=0, relation="<="))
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
    states = _distinct_states(samples)
    out: list[Invariant] = []
    for a, b in combinations(names, 2):
        above, below = dom.bound(zone, a, b), dom.bound(zone, b, a)
        # max(a - b) == min(a - b) — the two bounds meet — is a constant gap;
        # an unbounded side means the pair was never jointly sampled.
        if inf in (above, below) or above != -below or above == 0:
            continue
        if above > 0:
            out.append(_inv("difference", f"{a} - {b} == {format_bound(above)}", states,
                            terms={a: 1, b: -1}, constant=above))
        else:
            out.append(_inv("difference", f"{b} - {a} == {format_bound(-above)}", states,
                            terms={b: 1, a: -1}, constant=-above))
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
    states = _distinct_states(samples)
    out: list[Invariant] = []
    for v in _numeric_vars(samples):
        values = {s[v] for s in samples}
        if len(values) == 1:
            pinned = values.pop()
            out.append(_inv("bound", f"{v} == {pinned}", states,
                            terms={v: 1}, constant=pinned))
            continue
        signs = {SignDomain.of(s[v]) for s in samples}
        if signs <= {"zero", "pos"}:
            out.append(_inv("bound", f"{v} >= 0", states,
                            terms={v: -1}, constant=0, relation="<="))
        elif signs <= {"zero", "neg"}:
            out.append(_inv("bound", f"{v} <= 0", states,
                            terms={v: 1}, constant=0, relation="<="))
    return out


def monotonic(ordered_samples: list[dict]) -> list[Invariant]:
    """Variables that only increase across the *ordered* trace (a step sequence).

    ``seq[0] < seq[-1]`` is required on purpose: a variable that never moved in
    the sampled window is trivially non-decreasing, and reporting that would
    restate what :func:`bounds` already says as ``v == c`` while claiming a
    direction the window never demonstrated. The cost is real and is the reason
    this is documented rather than assumed — a nonce or index that happened to
    stay flat in the window is silently unmined here, and only a wider window
    fixes that. (#3388)
    """
    states = _distinct_states(ordered_samples)
    out: list[Invariant] = []
    for v in _numeric_vars(ordered_samples):
        seq = [s[v] for s in ordered_samples]
        if len(seq) >= 2 and all(seq[i] <= seq[i + 1] for i in range(len(seq) - 1)) and seq[0] < seq[-1]:
            out.append(_inv("monotonic", f"{v} is non-decreasing", states))
    return out


# ── Non-numeric state: bool / address / bytes32 (#3386) ─────────────────────


def _is_zero_word(text: str) -> bool:
    return text.startswith("0x") and len(text) > 2 and set(text[2:]) <= {"0"}


def _zero_literal(text: str) -> str:
    """How the zero of *text*'s width reads in Solidity, or ``""`` if unknown.

    Only the two widths Foundry renders are named. Guessing at a third would put
    a wrong type into a predicate an auditor is meant to trust.
    """
    digits = len(text) - 2 if text.startswith("0x") else 0
    if digits == _ADDRESS_HEX:
        return "address(0)"
    if digits == _WORD_HEX:
        return "bytes32(0)"
    return ""


def _literal(value: object) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def categorical(samples: list[dict]) -> list[Invariant]:
    """Equality and disequality over bool / address / bytes32 cells (#3386).

    Three shapes, all of which the numeric-only filter made unreachable:
    a constant flag (``paused == false``), two cells that are always the same
    account (``owner == admin``), and a cell that is never the zero value
    (``oracle != address(0)``). Pairwise *disequality* is deliberately not mined:
    "these two addresses were never equal" holds for almost every pair of
    unrelated cells and would bury the two shapes above in noise.

    An address or bytes32 column reports its *disequality* and never its
    observed constant, even though the constant is the stronger fact about the
    samples. "The oracle stayed 0xab..." is a fact about the sampling window,
    not about the protocol: the fuzz run simply never rotated it. Seeded as a
    candidate it becomes a harness assertion pinning a deployment address, which
    fails on the next environment for entirely the wrong reason, while
    ``oracle != address(0)`` is the property the code is actually meant to hold.
    A bool or a string enum keeps its constant, where the observed value *is* the
    state being reported.

    Emissions carry no :class:`AffineForm` — they are not affine facts, so the
    redundancy pass neither suppresses them nor lets them suppress anything.
    """
    if _undersampled(samples):
        return []
    names = _categorical_vars(samples)
    states = _distinct_states(samples)
    out: list[Invariant] = []
    for v in names:
        texts = [s[v] for s in samples if isinstance(s[v], str)]
        zero = _zero_literal(texts[0]) if len(texts) == len(samples) else ""
        if zero and all(_zero_literal(t) == zero for t in texts):
            if not any(_is_zero_word(t) for t in texts):
                out.append(_inv("bound", f"{v} != {zero}", states))
            continue
        values = {s[v] for s in samples}
        if len(values) == 1:
            out.append(_inv("bound", f"{v} == {_literal(values.pop())}", states))
    for a, b in combinations(names, 2):
        if all(s[a] == s[b] for s in samples):
            out.append(_inv("equality", f"{a} == {b}", states))
    return out


# ── Conditional (implication) invariants (#3386) ────────────────────────────


def _split_columns(samples: list[dict]) -> list[str]:
    """Low-cardinality *state* columns worth partitioning on, strongest first.

    Bools first, then small string enums, then enum-like small integers — a
    protocol's ``status`` field is the highest-signal column there is, and
    ``state_machine_analysis`` (#3309, #3355) discovers exactly that variable.

    Two exclusions, both there because the partition has to be a *state
    distinction* rather than a slice. An address column is refused even at two
    observed values: two oracles is not two protocol states, and splitting on it
    yields correlations ("while the oracle was A the vault was paused") that read
    like invariants and are coincidences of the trace. An integer column is an
    enum candidate only when its observed values are ``0..k-1``, which is how
    Solidity numbers an enum; ``{7, 9, 11, 13}`` is a counter that happened to
    stay small, and splitting on a counter partitions the trace into single
    states. Anything with many observed values is refused for the same reason.
    """
    picks: list[tuple[int, int, str]] = []
    for v in _categorical_vars(samples):
        values = {s[v] for s in samples}
        if not 2 <= len(values) <= _MAX_SPLIT_VALUES:
            continue
        if all(isinstance(x, bool) for x in values):
            picks.append((0, len(values), v))
        elif not any(isinstance(x, str) and _zero_literal(x) for x in values):
            picks.append((1, len(values), v))
    for v in _numeric_vars(samples):
        values = {s[v] for s in samples}
        if (2 <= len(values) <= _MAX_SPLIT_VALUES
                and all(isinstance(x, int) and 0 <= x <= _ENUM_MAX for x in values)
                and values == set(range(len(values)))):
            picks.append((2, len(values), v))
    picks.sort()
    return [v for _, _, v in picks[:_MAX_SPLIT_COLUMNS]]


def _split_mine(samples: list[dict],
                established: frozenset[str]) -> tuple[list[Invariant], list[ScopeMining]]:
    """Per-partition mining, as implications plus one scope report per partition.

    A relation that already holds unconditionally is not re-emitted as a
    conditional one: ``paused == true ==> x >= 0`` where ``x >= 0`` holds
    everywhere is the same fact wearing a hat, and the pool is long enough
    already.

    A column whose every partition fell below the distinct-state floor reports
    *once*, for the column, rather than once per value. The split was attempted
    and yielded nothing, which is worth saying; saying it four times for one
    counter buries the scopes that did run.
    """
    out: list[Invariant] = []
    scopes: list[ScopeMining] = []
    for column in _split_columns(samples):
        ran: list[ScopeMining] = []
        for value in sorted({s[column] for s in samples}, key=_literal):
            partition = [{k: v for k, v in s.items() if k != column}
                         for s in samples if s[column] == value]
            scope = f"when:{column}=={_literal(value)}"
            states = _distinct_states(partition)
            if states < _MIN_DISTINCT_STATES:
                continue
            found, _ = _suppress_implied(_templates(partition), partition)
            conditional = [
                Invariant(kind="implication",
                          predicate=f"{column} == {_literal(value)} ==> {inv.predicate}",
                          scope=scope, distinctStates=inv.distinctStates,
                          confidence=inv.confidence)
                for inv in found if inv.predicate not in established]
            out.extend(conditional)
            ran.append(ScopeMining(scope=scope, samples=len(partition),
                                   distinctStates=states, mined=len(conditional)))
        if ran:
            scopes.extend(ran)
        else:
            scopes.append(ScopeMining(
                scope=f"when:{column}", samples=len(samples), distinctStates=0,
                status="skipped",
                skippedReason=(
                    f"every partition of {column} held "
                    f"{_UNDERSAMPLED.format(n=_MIN_DISTINCT_STATES)}")))
    return out, scopes


def implications(samples: list[dict], *,
                 established: Iterable[str] = ()) -> list[Invariant]:
    """Relations that hold on one partition of the samples but not on all (#3386).

    *established* names predicates already mined unconditionally, so a global
    fact is not restated as a conditional one.
    """
    return _split_mine(samples, frozenset(established))[0]


# ── Redundancy suppression (#3388) ──────────────────────────────────────────


def _strength(inv: Invariant) -> tuple:
    """Sort key deciding which of two mutually-entailed forms is retained.

    Equalities before inequalities, fewer variables before more, then the
    template order. That is "prefer the stronger, more informative form" made
    concrete, and it is what keeps ``v == 5`` over ``v >= 0`` and the exact
    ``a - b == k`` over ``a <= b``. The predicate breaks the last tie so the
    retained set does not depend on dict iteration order.
    """
    form = inv.form
    rank = _TEMPLATE_RANK.get(inv.kind, len(_TEMPLATE_RANK))
    if form is None:
        return (2, 0, rank, inv.predicate)
    return (0 if form.relation == "==" else 1, len(form.terms), rank, inv.predicate)


def _linear_value(terms: Mapping[str, Fraction], sample: Mapping) -> Fraction | None:
    total = Fraction(0)
    for name, coeff in terms.items():
        value = exact(sample.get(name))
        if value is None:
            return None
        total += coeff * value
    return total


def _suppress_implied(invs: list[Invariant],
                      samples: list[dict]) -> tuple[list[Invariant], int]:
    """Drop every candidate the retained, stronger ones already entail (#3388).

    Houdini will not do this. ``houdini.py`` (#3093) splits candidates by
    *inductiveness*, and a redundant invariant is perfectly inductive: it
    survives the filter and lands in the harness. Redundancy and
    non-inductiveness are different properties and only one of them was handled.

    The check is a domain query rather than bespoke logic: the retained
    equalities are accumulated into a Karr state, and a candidate is dropped when
    that state entails it. An inequality is dropped when the retained equalities
    *pin* its linear form to a constant, which is the case where an exact
    equality already says strictly more than the bound does. Nothing is dropped
    on a guess: Karr answers over exact rationals and answers False when it
    cannot decide.
    """
    forms = [i for i in invs if i.form is not None]
    if not forms or not samples:
        return list(invs), 0
    names = sorted({
        name for i in forms if i.form is not None for name, _ in i.form.terms
    })
    dom = KarrDomain(names)
    state = dom.top()
    kept: list[Invariant] = []
    dropped = 0
    for inv in sorted(invs, key=_strength):
        form = inv.form
        if form is None:
            kept.append(inv)
            continue
        terms = form.mapping()
        if form.relation == "==":
            if dom.entails(state, terms, form.constant):
                dropped += 1
                continue
            kept.append(inv)
            state = dom.constrain(state, terms, form.constant)
            continue
        pinned = _linear_value(terms, samples[0])
        if pinned is not None and dom.entails(state, terms, pinned):
            dropped += 1
            continue
        kept.append(inv)
    return kept, dropped


# ── Scope mining ────────────────────────────────────────────────────────────


def _templates(samples: list[dict], *, ordered: bool = False) -> list[Invariant]:
    """Every unconditional template over one sample set, deduplicated.

    Deduplication is by ``(scope, kind, predicate)`` and is not the same job as
    :func:`_suppress_implied`: two templates that render the *identical* string
    are one fact written once, while two that render different strings for the
    same underlying fact need the entailment check.
    """
    pairs, rows = _affine_facts(samples)
    invs = (bounds(samples) + differences(samples) + orderings(samples)
            + pairs + rows + categorical(samples))
    if ordered:
        invs += monotonic(samples)
    seen: set[tuple[str, str, str]] = set()
    out: list[Invariant] = []
    for inv in invs:
        key = (inv.scope, inv.kind, inv.predicate)
        if key not in seen:
            seen.add(key)
            out.append(inv)
    return out


def _mine_scope(samples: list[dict], *, scope: str = "global", ordered: bool = False,
                split: bool = True) -> tuple[list[Invariant], int, list[ScopeMining]]:
    """One sample set through every template, suppressed and re-scoped."""
    base = _templates(samples, ordered=ordered)
    kept, suppressed = _suppress_implied(base, samples)
    scopes: list[ScopeMining] = []
    if split:
        conditional, scopes = _split_mine(samples, frozenset(i.predicate for i in base))
        kept = kept + conditional
    if scope != "global":
        kept = [replace(inv, scope=scope) if inv.scope == "global" else inv
                for inv in kept]
    return kept, suppressed, scopes


# ── Per-function mining: pre-conditions, post-conditions, effects (#3389) ───


def call_transitions(records: Iterable[Mapping | CallTransition]) -> list[CallTransition]:
    """``{"function", "pre", "post", "args"}`` records as transitions.

    A malformed row is skipped rather than raised on: the records come from a
    replay or a trace decode, and one unreadable entry must not take the p5 lane
    down. A row with no function label is skipped too, since the whole point of
    the scope is knowing which call produced the transition.
    """
    out: list[CallTransition] = []
    for record in records or []:
        if isinstance(record, CallTransition):
            if record.function:
                out.append(record)
            continue
        if not isinstance(record, Mapping):
            continue
        function = str(record.get("function") or "").strip()
        pre, post = record.get("pre"), record.get("post")
        args = record.get("args")
        if not function or not isinstance(pre, Mapping) or not isinstance(post, Mapping):
            continue
        out.append(CallTransition(
            function=function, pre=dict(pre), post=dict(post),
            args=dict(args) if isinstance(args, Mapping) else {}))
    return out


def call_transitions_from_states(samples: list[dict], *,
                                 label: str = "function") -> list[CallTransition]:
    """A labelled *ordered* trace as (pre, post) transitions (#3389).

    Each state carries the name of the call that produced it, so consecutive
    states pair into one transition: state *i* is the pre-state, state *i + 1*
    is the post-state, and *i + 1*'s label names the call between them. That is
    the standard reading of a step trace and it is what turns the sample sources
    this module already has into per-function evidence — a Foundry harness that
    logs ``console.log("function", "withdraw")`` beside its storage cells is
    labelling its trace, and :func:`samples_from_decoded_logs` now carries the
    label through.

    An unlabelled step is dropped rather than attributed to the previous call:
    a transition credited to the wrong function produces a precondition for a
    function that never had it, which is worse than one fewer scope. Arguments
    are not recoverable this way; a caller that has them builds
    :class:`CallTransition` through :func:`call_transitions` instead.
    """
    out: list[CallTransition] = []
    for before, after in zip(samples, samples[1:], strict=False):
        function = str(after.get(label) or "").strip()
        if not function:
            continue
        out.append(CallTransition(
            function=function,
            pre={k: v for k, v in before.items() if k != label},
            post={k: v for k, v in after.items() if k != label}))
    return out


def _mine_calls(calls: Sequence[CallTransition], *, spec: DerivationSpec | None,
                ) -> tuple[list[Invariant], int, list[ScopeMining]]:
    """Per-function pre-state, post-state and delta mining (#3389).

    Three scopes per function. The pre-states give preconditions, the post-states
    give postconditions, and the pairwise deltas give the *effect* invariants a
    harness assertion or a CVL rule is shaped like: ``delta(totalSupply) + amount
    == 0`` is "withdraw burns exactly what it was asked to".

    Arguments are merged into the pre and post rows so a relation may mention
    them, which is what makes ``balance >= amount`` expressible at all; the
    delta rows carry the arguments unchanged rather than as a delta, since an
    argument does not move across its own call.
    """
    grouped: dict[str, list[CallTransition]] = {}
    for call in calls:
        grouped.setdefault(call.function, []).append(call)
    out: list[Invariant] = []
    scopes: list[ScopeMining] = []
    suppressed = 0
    for function in sorted(grouped):
        group = grouped[function]
        argsets = [dict(call.args) for call in group]
        pre_state = [dict(call.pre) for call in group]
        post_state = [dict(call.post) for call in group]
        if spec is not None:
            pre_state = derive_samples(pre_state, spec)
            post_state = derive_samples(post_state, spec)
        moving = sorted(set(_numeric_vars(pre_state)) & set(_numeric_vars(post_state)))
        deltas = [
            {**{f"delta({v})": after[v] - before[v] for v in moving}, **args}
            for before, after, args in zip(pre_state, post_state, argsets, strict=True)]
        rows = (
            ("pre", [{**args, **state} for args, state in zip(argsets, pre_state, strict=True)]),
            ("post", [{**args, **state} for args, state in zip(argsets, post_state, strict=True)]),
            ("delta", deltas),
        )
        for phase, records in rows:
            scope = f"function:{function}:{phase}"
            states = _distinct_states(records)
            if states < _MIN_DISTINCT_STATES:
                scopes.append(ScopeMining(
                    scope=scope, function=function, samples=len(records),
                    distinctStates=states, status="skipped",
                    skippedReason=_UNDERSAMPLED.format(n=_MIN_DISTINCT_STATES)))
                continue
            found, dropped, _ = _mine_scope(records, scope=scope, split=False)
            out.extend(found)
            suppressed += dropped
            scopes.append(ScopeMining(
                scope=scope, function=function, samples=len(records),
                distinctStates=states, mined=len(found)))
    return out, suppressed, scopes


# ── The run ─────────────────────────────────────────────────────────────────


def _plan(samples: list[dict], custody: Mapping | None, spec: DerivationSpec | None,
          derive: bool) -> DerivationSpec:
    if not derive:
        return DerivationSpec()
    if spec is not None:
        return spec
    if custody is not None:
        return derivation_from_custody(custody, samples)
    return default_derivation(samples)


def mine(samples: list[dict], *, ordered: bool = False,
         calls: Iterable[Mapping | CallTransition] | None = None,
         custody: Mapping | None = None, spec: DerivationSpec | None = None,
         derive: bool = True, split: bool = True) -> MinedInvariants:
    """Every candidate predicate that held across *samples*, with the run's status.

    ``ordered`` treats the samples as a step sequence and additionally mines
    monotonicity. A sample set with fewer than :data:`_MIN_DISTINCT_STATES`
    distinct states is not mined at all — the global scope comes back ``skipped``
    with the reason attached rather than emitting predicates that only reflect
    how little was observed. (#3083)

    ``calls`` adds the per-function scopes (#3389): each labelled transition's
    pre-state, post-state and delta, mined separately and guarded separately.
    Supplying it does not change global mining, it adds a scope beside it.

    The same predicate can come back under more than one scope, and that is not
    a duplicate to be collapsed. Redundancy suppression runs *within* a scope
    because entailment is a statement about one set of observed states: "held in
    every sampled state" and "held before every observed ``withdraw``" are two
    claims over two sample sets, and the second does not follow from the first
    unless the pre-states happen to be drawn from the same pool. Merging them
    would assert something neither scope established. The ``scope`` and
    ``context`` on each seed are what tell them apart.

    ``custody``/``spec`` steer the derived terms (#3384) and ``derive=False``
    turns them off; ``split=False`` turns off the conditional partitioning
    (#3386). The result is ordered by confidence, strongest evidence first, so a
    consumer that takes the head of the list takes the best-supported candidates
    rather than whichever template happened to run first (#3387).
    """
    raw = [dict(s) for s in (samples or [])]
    transitions = call_transitions(calls or [])
    # The plan is read off whatever states this run actually has. A call-only
    # run (`mine([], calls=...)`) has none at global scope, and planning from
    # the empty list would leave the per-function scopes with no derived terms
    # at all — the ledger aggregate is exactly as useful before `withdraw` as it
    # is globally. (#3384 / #3389)
    plan = _plan(raw or [dict(t.pre) for t in transitions], custody, spec, derive)
    widened = derive_samples(raw, plan) if plan.columns else raw
    derived = tuple(sorted(set(_numeric_vars(widened)) - set(_numeric_vars(raw))))
    states = _distinct_states(widened)
    invariants: list[Invariant] = []
    scopes: list[ScopeMining] = []
    suppressed = 0
    if states < _MIN_DISTINCT_STATES:
        scopes.append(ScopeMining(
            scope="global", samples=len(raw), distinctStates=states,
            status="skipped",
            skippedReason=_UNDERSAMPLED.format(n=_MIN_DISTINCT_STATES)))
    else:
        found, dropped, split_scopes = _mine_scope(
            widened, scope="global", ordered=ordered, split=split)
        invariants += found
        suppressed += dropped
        scopes.append(ScopeMining(
            scope="global", samples=len(raw), distinctStates=states,
            mined=len(found)))
        scopes.extend(split_scopes)
    if transitions:
        found, dropped, call_scopes = _mine_calls(
            transitions, spec=plan if derive else None)
        invariants += found
        suppressed += dropped
        scopes.extend(call_scopes)
    ran = [s for s in scopes if s.status == "mined"]
    if not ran:
        reason = next((s.skippedReason for s in scopes if s.skippedReason),
                      _UNDERSAMPLED.format(n=_MIN_DISTINCT_STATES))
        return MinedInvariants(
            samples=len(raw), distinctStates=states, ordered=ordered,
            status="skipped", skippedReason=reason, derived=derived,
            scopes=tuple(scopes))
    invariants.sort(key=lambda i: (-_confidence_rank(i.confidence), -i.distinctStates,
                                   i.scope, i.kind, i.predicate))
    return MinedInvariants(
        invariants=tuple(invariants), samples=len(raw), distinctStates=states,
        ordered=ordered, suppressed=suppressed, derived=derived,
        scopes=tuple(scopes))


def synthesize(samples: list[dict], **kwargs) -> list[Invariant]:
    """The mined candidates alone — use :func:`mine` when the run's status matters."""
    return list(mine(samples, **kwargs).invariants)


def synthesized_seeds(samples: list[dict], **kwargs) -> list[dict]:
    """The mined candidates as seed dicts for derive_invariants / SpecIR / p5."""
    return mine(samples, **kwargs).seeds()


# ── The sample producer: a p5 fuzz lane's logged states → minable samples ────


def samples_from_decoded_logs(logs: str | Iterable[str]) -> list[dict]:
    """State dumps in a fuzz lane's decoded logs, as one dict per observed state.

    A harness that logs its storage cells (``console.log("totalAssets", x)``)
    renders one ``name: value`` line per cell in Foundry's decoded logs; the
    Echidna/Medusa event logs read the same way. A cell name that repeats starts
    the next state, which is what separates the run's steps without a marker the
    harness does not emit. Anything that is not a ``name: value`` line — a
    revert string, a trace — is skipped rather than guessed at, so a step that
    logged nothing contributes no state at all rather than an empty one that
    would still count towards the distinct-state threshold. (#3083)

    Three cell shapes reach the miner rather than one. A call-shaped name
    (``balanceOf(this)``) is kept, because a harness logging the contract's own
    balance is supplying the exact cell a solvency relation needs and the old
    pattern dropped the line (#3384). A ``true``/``false`` literal is kept as a
    bool, and a 20-byte or 32-byte hex word is kept as *text* rather than parsed
    into an integer: an address is an identity, and reading it as a quantity put
    it into the numeric templates where the orderings it produced meant nothing
    (#3386).
    """
    lines = logs.splitlines() if isinstance(logs, str) else list(logs)
    out: list[dict] = []
    current: dict = {}
    for raw in lines:
        line = str(raw)
        match = _LOG_CELL_RE.match(line)
        label = None if match else _LOG_LABEL_RE.match(line)
        if match is None and label is None:
            continue
        hit = match or label
        if hit is None:            # unreachable: the guard above proves one hit
            continue
        name, text = hit.group(1), hit.group(2)
        if name in current:
            out.append(current)
            current = {}
        current[name] = text if label else _parse_cell(text)
    if current:
        out.append(current)
    return out


def _parse_cell(text: str) -> int | float | bool | str:
    lowered = text.lower()
    if lowered in ("true", "false"):
        return lowered == "true"
    if text.startswith("0x"):
        if len(text) - 2 in (_ADDRESS_HEX, _WORD_HEX):
            return text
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

    Confidence orders what arrives here; it never substitutes for the filter. A
    high-confidence mined relation is still only well-supported by observation,
    and observation is not inductiveness. (#3387)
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
