"""Phase 1 — Negative-space detection as declarative closed-world rules (#1990).

A declarative re-expression of the ``value_flow_completeness`` (#1980) templates —
sink-no-drain, lock-never-cleared, write-only-mapping — whose defect is the
*absence* of a mechanism. "No draining function exists" is exactly Datalog's
negation-as-failure (``not has_drain(N)``), so the templates move from imperative
``if not …: continue`` control flow into the editable
``logic/rules/negative_space.dl`` ruleset. Adding a missing-mechanism template
(e.g. required-post-condition-not-performed) becomes adding a rule.

**No pipeline caller. This is a pilot, not a second producer.**
``derive_negative_space`` takes hand-built :class:`NegativeSpaceFacts`, and
nothing in ``src/`` constructs them — the shipped path is
``value_flow_completeness``, which queries four of the ruleset's heads directly.
So the four predicates surfaced here beyond that set (``read_never_written``,
``unguarded_sink``, ``oracle_no_staleness``, ``unpausable_mutation``) do not run
on any target, and the module makes the analysis surface look wider than it is.
It is kept because it is the table-driven shape the shipped producer should grow
into, and its tests pin the rule semantics; it is documented as unwired so
nobody reads ``_SURFACED``'s eight entries as eight live checks.
``value_flow_completeness.COVERAGE_LIMITATION`` states the same thing in the
artefact a reader actually sees. (#3560)

Facts come from the value-flow graph; the intent signal (#1979) suppresses
deliberate sinks. Output reuses the #1980 :class:`NegativeSpaceFinding` shape, so
this is a drop-in alternative producer, and each finding carries the sites that
credited it (why-provenance, #1989).

Both halves of the driver are table-driven so that promise holds literally
(#3072): fact loading walks the dataclass fields (field name = predicate name)
and surfacing walks :data:`_SURFACED`. They used to be seven hand-written
``add_fact`` lines and four hard-coded query blocks, so the four rules the
ruleset grew in #2071 — ``read_never_written``, ``unguarded_sink``,
``oracle_no_staleness``, ``unpausable_mutation`` — were derived into the model
and then dropped on the floor. ``read_never_written`` even fired from facts this
module already fed, so an uninitialized / mis-keyed storage read was computed and
discarded; the other three had no fact fields to fire from at all.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, fields

from audit_core.logic import Datalog
from audit_core.logic.rules import load as load_ruleset
from audit_core.models import NegativeSpaceFinding

RULESET = "negative_space"


@dataclass(frozen=True, slots=True)
class _Surfaced:
    """How one derived predicate of the ruleset becomes a finding."""

    template: str
    severity: str
    confidence: str
    rationale: Callable[[str, list[str]], str]
    intent_suppressed: bool = False
    inflow_provenance: bool = False   # only the sink templates carry inflow sites


# Derived predicate → the finding it surfaces, one row per rule. This table is
# the p1 counterpart of ``logic/negative_space.py::_FAMILY`` and is what makes
# "adding a missing-mechanism template is adding a rule" actually true (#3072):
# surfacing a new rule is a row here, not a fifth hard-coded query block.
_SURFACED: dict[str, _Surfaced] = {
    "sink_no_drain": _Surfaced(
        template="sink-no-drain", severity="high", confidence="low",
        inflow_provenance=True,
        rationale=lambda n, credits: (
            f"'{n}' is credited by {credits} but no site anywhere in scope "
            f"drains it (no decrement, reset, delete, or transfer). If the "
            f"value is meant to be recoverable this is a permanent fund lock; "
            f"confirm recoverability."),
    ),
    "suppressed_sink": _Surfaced(
        template="sink-no-drain", severity="high", confidence="low",
        intent_suppressed=True, inflow_provenance=True,
        rationale=lambda n, credits: (
            f"'{n}' has no drain, but a documented policy marks it an "
            f"intentional sink (burn/donation/protocol-owned). It is surfaced as "
            f"suppressed, confirm the policy is authoritative."),
    ),
    "lock_never_cleared": _Surfaced(
        template="lock-never-cleared", severity="high", confidence="low",
        rationale=lambda n, credits: (
            f"toggle flag '{n}' is set but never reset/deleted anywhere in "
            f"scope. A path that sets it and reverts/returns before clearing "
            f"leaves it stuck, a permanent lock/freeze. Confirm every set has a "
            f"matching clear."),
    ),
    "write_only_mapping": _Surfaced(
        template="write-only-mapping", severity="medium", confidence="low",
        rationale=lambda n, credits: (
            f"mapping '{n}' is written but never read on any key anywhere in "
            f"scope, a dead write and often a mis-keyed accounting bug. Confirm "
            f"the intended reader exists and uses the same key."),
    ),
    # ── the #2071 family extension: derived by the ruleset all along, surfaced
    # here since #3072. Severities stay at the family's structural-signal level
    # (confidence "low"): these are absence-of-mechanism hints for a reviewer,
    # not confirmed bugs.
    "read_never_written": _Surfaced(
        template="uninitialized-read", severity="medium", confidence="low",
        rationale=lambda n, credits: (
            f"mapping '{n}' is read but never written on any key anywhere in "
            f"scope. Every read returns the zero default. Either the writer is "
            f"missing or reader and writer disagree on the key."),
    ),
    "unguarded_sink": _Surfaced(
        template="unguarded-sink", severity="high", confidence="low",
        rationale=lambda n, credits: (
            f"'{n}' is a sensitive sink (external call / value transfer) with no "
            f"dominating access or reentrancy guard. Confirm the caller is "
            f"authorised on some other path, or the egress is open."),
    ),
    "oracle_no_staleness": _Surfaced(
        template="missing-staleness-check", severity="medium", confidence="low",
        rationale=lambda n, credits: (
            f"'{n}' reads an oracle price without checking its staleness or "
            f"round. A halted or lagging feed keeps pricing at the last answer. "
            f"Confirm updatedAt / answeredInRound are validated."),
    ),
    "unpausable_mutation": _Surfaced(
        template="missing-pause-coverage", severity="low", confidence="low",
        rationale=lambda n, credits: (
            f"'{n}' mutates state from an externally-reachable entry with no "
            f"pause gate. It cannot be halted during an incident. Confirm the "
            f"pause surface is meant to exclude it."),
    ),
}

# Ruleset heads that are *projections*, not defects: they exist only to make the
# negation range over a fully-bound predicate (a safe, stratified rule), so they
# are deliberately not surfaced. Together with `_SURFACED` these must cover every
# head in ``negative_space.dl`` — the guard in the tests is what stops a newly
# added rule from going silently dead the way the #2071 four did (#3072).
_PROJECTIONS = frozenset({
    "has_drain", "has_clear", "is_read", "is_written",
    "guarded_site", "has_staleness", "pause_gated",
})


@dataclass(frozen=True, slots=True)
class NegativeSpaceFacts:
    """The value-flow facts the rules reason over (each row is a fact tuple).

    A value object — constructed then only read — so it is frozen/slotted per the
    #2046 convention (#3247). It was a plain dataclass over lists, which left the
    caller's list aliased into it: ``facts.inflow.append(…)`` silently changed
    what an already-analysed run was built from. Rows are copied to tuples in
    ``__post_init__``, so passing lists stays convenient without reopening that
    hole and the facts stay hashable for set-based dedup.

    The field *name* is the ruleset's predicate name, so adding a fact family to
    ``negative_space.dl`` is adding a field here — nothing else to wire (#3072).
    """

    inflow: tuple[tuple[str, str], ...] = ()        # (node, site)
    outflow: tuple[tuple[str, str], ...] = ()       # (node, site)
    intentional_sink: tuple[str, ...] = ()          # node
    sets_lock: tuple[tuple[str, str], ...] = ()     # (site, lock)
    clears_lock: tuple[tuple[str, str], ...] = ()   # (site, lock)
    writes: tuple[tuple[str, str], ...] = ()        # (site, mapping)
    reads: tuple[tuple[str, str], ...] = ()         # (site, mapping)
    # ── facts for the #2071 family extension (#3072). Without these fields the
    # four rules that ruleset block adds could never fire through this producer.
    sensitive_sink: tuple[str, ...] = ()            # site: external call / transfer
    has_guard: tuple[str, ...] = ()                 # site dominated by a guard
    oracle_read: tuple[str, ...] = ()               # site reading an oracle price
    staleness_check: tuple[str, ...] = ()           # site checking staleness / round
    mutating_entry: tuple[str, ...] = ()            # externally-reachable mutator
    has_pause_gate: tuple[str, ...] = ()            # fn gated by a pause check

    def __post_init__(self) -> None:
        # Frozen, so assign through object.__setattr__. Copying each family to a
        # tuple of tuples is what actually closes the aliasing hole: a caller's
        # list is snapshotted rather than shared. Unary families are bare strings
        # and stay strings. (#3247)
        for f in fields(self):
            rows = getattr(self, f.name)
            object.__setattr__(self, f.name, tuple(
                row if isinstance(row, str) else tuple(row) for row in rows))


def _engine(facts: NegativeSpaceFacts) -> Datalog:
    """Load every fact family into the engine — one dataclass field, one predicate.

    Driven off ``dataclasses.fields`` rather than a hand-written ``add_fact`` line
    per family (#3072), so a family added for a new rule is fed the moment its
    field exists. Unary families are written as bare strings and re-wrapped into
    1-tuples here.
    """
    eng = Datalog().add_rules(load_ruleset(RULESET))
    for f in fields(facts):
        for row in getattr(facts, f.name):
            eng.add_fact(f.name, (row,) if isinstance(row, str) else tuple(row))
    return eng


def derive_negative_space(facts: NegativeSpaceFacts) -> list[NegativeSpaceFinding]:
    """Derive the negative-space findings for *facts*, declaratively.

    Returns findings (and, with ``intentSuppressed=True``, the deliberate sinks a
    policy marks) in the #1980 shape. Each ``sink-no-drain`` finding lists the
    inflow sites that credited the node — its provenance. The loop walks
    :data:`_SURFACED`, so every defect the ruleset derives is reported instead of
    only the four the old hard-coded blocks happened to query (#3072).
    """
    model = _engine(facts).run()
    inflow_sites: dict[str, list[str]] = {}
    for node, site in facts.inflow:
        inflow_sites.setdefault(node, []).append(site)

    findings: list[NegativeSpaceFinding] = []
    for pred, spec in _SURFACED.items():
        for row in model.query(pred):
            node = str(row[0]) if row else ""
            credits = sorted(set(inflow_sites.get(node, [])))
            findings.append(NegativeSpaceFinding(
                template=spec.template, node=node,
                inflows=credits if spec.inflow_provenance else [], outflows=[],
                severity=spec.severity, confidence=spec.confidence,
                intentSuppressed=spec.intent_suppressed,
                rationale=spec.rationale(node, credits),
            ))

    findings.sort(key=lambda f: (f.template, f.node))
    return findings
