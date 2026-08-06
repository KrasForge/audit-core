"""Phase 5 — lower the design-level temporal properties onto the code (#3355).

#3355 was filed as "p2 computes state machines and expected policies and lowers
them to *risks*, not invariants". At the **design** level that turned out to be
wrong: ``audit_core.modelcheck`` already lowers the p2 artifacts into a temporal
model and ships an LTL property library. It was simply unreachable, which #3362
fixes. So the issue re-scoped to the half that is genuinely still open, the
**design vs code gap**:

* the model-checking track asks whether the *design* satisfies a temporal
  property, on the abstract model;
* this module asks whether the *implementation* satisfies the same property, by
  turning it into something the p5 harness can actually run.

A property that holds in the model and fails on the code is the high-value
finding that gap exists to surface, so the vocabulary is deliberately **not**
re-invented: every candidate here names the ``modelcheck.properties`` property it
came from and carries its design-level verdict.

The hard part is that these are multi-transaction properties, not single-state
snapshots, and the assertion backends take ground predicates. Three lowerings,
matching what each fragment can actually take:

``assertion``  a safety property whose predicate binds entirely to public
               accessors becomes a ground Solidity expression asserted every
               step. This is the only route that yields a machine-checkable
               expression, and it only fires when every identifier in the
               predicate is a real accessor, because an expression that does not
               bind breaks ``forge build`` for the whole repository (#3301).
``fuzz``       a liveness / reachability / deadlock property becomes a
               **handler-maintained aggregate**: a ghost counter the handler
               updates, asserted against a bounded horizon. That is the same
               workaround ``invariant_families`` uses, for the same reason: the
               temporal operator cannot go inline.
``review``     a property whose predicate is prose (an expected-policy statement)
               or whose guard is not modelled. It is carried, never dropped, and
               it is honest that no expression exists rather than fabricating
               one from prose.

Nothing here is ever marked verified. The design-level checker established a
property **on the model**; whether the code satisfies it is exactly the open
question, so ``designStatus`` records what the model said and the code-level
verdict stays absent until a harness runs.
"""

from __future__ import annotations

import dataclasses
import re
from dataclasses import dataclass
from pathlib import Path

from audit_core.models import TemporalInvariant, TemporalInvariants
from audit_core.runner import log

PHASE = "5T"

#: How many handler steps a bounded-eventually aggregate allows before the
#: liveness property is considered violated. A horizon, not a proof: a fuzz
#: campaign cannot decide unbounded eventually, and saying so is the point.
DEFAULT_HORIZON = 32

#: The design-level evidence tiers this producer emits, mirrored into
#: ``invariant_consolidation.EVIDENCE_RANK``.
MODEL_VERIFIED = "model-verified"
DESIGN_STATED = "design-stated"

#: `[](P)` / `always(P)` / `<>(P)` / `eventually(P)` at the head of a formula.
_ALWAYS_RE = re.compile(r"^\s*(?:\[\]|always)\s*\((.*)\)\s*$", re.DOTALL)
_EVENTUALLY_RE = re.compile(r"^\s*(?:<>|eventually)\s*\((.*)\)\s*$", re.DOTALL)
#: `A implies eventually(B)` inside an `always(...)`.
_IMPLIES_EVENTUALLY_RE = re.compile(
    r"^\s*(.*?)\s+implies\s+(?:<>|eventually)\s*\((.*)\)\s*$", re.DOTALL)
#: A bare identifier in a predicate, used to decide whether it binds.
_IDENT_RE = re.compile(r"[A-Za-z_]\w*")
#: Word-shaped logical operators and literals. Quint writes ``and`` / ``not``
#: where Solidity writes ``&&`` / ``!``, so a predicate containing one cannot be
#: emitted verbatim as an assertion body: it would break the harness build.
#: Rewriting them would mean guessing at precedence, so a predicate carrying one
#: takes the review route instead.
_PREDICATE_KEYWORDS = frozenset({"not", "and", "or", "true", "false", "implies"})


def _log(msg: str) -> None:
    log(PHASE, msg)


def _ident(name: str) -> str:
    ident = re.sub(r"\W+", "_", str(name).strip()).strip("_")
    if not ident:
        ident = "prop"
    if ident[0].isdigit():
        ident = "p_" + ident
    return ident


# ---------------------------------------------------------------------------
# Pure core
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Accessors:
    """The public accessors a design-level state variable may bind to.

    Built from the model's own ``stateVars``, which ``design_model_check`` derived
    from ``target.<member>()`` terms in the p2 invariant expressions. So a name
    that binds here is one the target really exposes, not one this module hoped
    for.
    """

    names: frozenset[str] = frozenset()

    def binds(self, predicate: str) -> bool:
        """Whether *predicate* lowers to Solidity as written.

        Two conditions, and both are about the harness building rather than about
        the property being interesting. Every identifier must be a real accessor,
        and the predicate must carry no word-shaped logical operator: Quint spells
        conjunction ``and`` and negation ``not``, Solidity spells them ``&&`` and
        ``!``, so a predicate containing one would be emitted verbatim and break
        ``forge build`` for the whole repository (the #3301 failure mode). A
        rejected predicate is carried without an expression, never rewritten on a
        guess about operator precedence.
        """
        found = _IDENT_RE.findall(predicate)
        if any(i.lower() in _PREDICATE_KEYWORDS for i in found):
            return False
        return bool(found) and all(i in self.names for i in found)

    def to_solidity(self, predicate: str) -> str:
        """*predicate* with each accessor rewritten as ``target.<name>()``."""
        def sub(m: re.Match[str]) -> str:
            name = m.group(0)
            if name in self.names:
                return f"target.{name}()"
            return name
        return _IDENT_RE.sub(sub, predicate).strip()


def accessors_from_model(model: object) -> Accessors:
    """The int-typed state variables of the extracted model, as accessor names.

    String-typed vars are the state-machine enum variable: it is a lifecycle
    state, not a numeric accessor, and asserting on it needs the enum type the
    model does not carry. Excluding it is what keeps a generated expression
    compilable.
    """
    if not isinstance(model, dict):
        return Accessors()
    names = {
        str(v.get("name") or "")
        for v in (model.get("stateVars") or [])
        if isinstance(v, dict) and str(v.get("type") or "") == "Int"
    }
    return Accessors(frozenset(n for n in names if n))


def design_status(results: object, verified: object = None) -> dict[str, str]:
    """Property name to what the design-level checker said: holds/violated/skipped.

    *verified* is the artifact's own ``verifiedInvariants`` block, which
    ``invariant_mining.mine_verified`` filters to the invariants that HELD. It is
    read as well as ``results`` so the #2087 hand-off block is a consumed edge
    rather than a rendered view of information nobody re-reads. The two are
    derived from the same verdicts, so they agree; where the block names a
    property the results list does not, the block wins, because it exists exactly
    to state "a checker established this".
    """
    out: dict[str, str] = {}
    if isinstance(results, list):
        for r in results:
            if not isinstance(r, dict):
                continue
            name = str(r.get("invariant") or "")
            if name:
                out[name] = str(r.get("status") or "skipped")
    if isinstance(verified, list):
        for v in verified:
            if not isinstance(v, dict) or not v.get("verified"):
                continue
            name = str(v.get("invariant") or "")
            if name:
                out[name] = "holds"
    return out


def bounded_eventually_aggregate(name: str, antecedent: str, consequent: str) -> str:
    """The handler-maintained aggregate a bounded liveness check needs.

    Written as a recipe rather than as Solidity because the ghost has to live in
    the target's own handler, which ``invariant_harness`` generates: the harness
    owns the handler, this owns what the handler must maintain.
    """
    ghost = f"stepsSince_{_ident(name)}"
    return (
        f"ghost uint256 {ghost}; the handler increments it on every call while "
        f"({antecedent}) holds and resets it to 0 whenever ({consequent}) holds; "
        f"the invariant asserts {ghost} <= {DEFAULT_HORIZON}. A horizon is a "
        f"bound, not a proof: passing means no violation within "
        f"{DEFAULT_HORIZON} steps, not that the property holds"
    )


def lower_property(
    prop: object,
    *,
    accessors: Accessors,
    statuses: dict[str, str],
    index: int,
) -> TemporalInvariant | None:
    """One design-level temporal property, lowered to a code-level candidate."""
    if not isinstance(prop, dict):
        return None
    name = str(prop.get("name") or "")
    formula = str(prop.get("formula") or "")
    if not name or not formula:
        return None
    kind = str(prop.get("kind") or "safety")
    description = str(prop.get("description") or "")
    status = statuses.get(name, "skipped")
    evidence = MODEL_VERIFIED if status == "holds" else DESIGN_STATED

    base = TemporalInvariant(
        id=f"TINV-{index:03d}",
        designProperty=name,
        kind=kind,
        designFormula=formula,
        designStatus=status,
        description=description or name,
        evidence=evidence,
    )

    always = _ALWAYS_RE.match(formula)
    if always:
        inner = always.group(1).strip()
        implies = _IMPLIES_EVENTUALLY_RE.match(inner)
        if implies:
            antecedent, consequent = implies.group(1).strip(), implies.group(2).strip()
            return _replace(
                base,
                route="fuzz",
                aggregate=bounded_eventually_aggregate(name, antecedent, consequent),
                notes=(
                    "unbounded eventually is not expressible inline, so this is "
                    "checked to a bounded horizon over a handler counter"
                ),
            )
        if kind == "deadlock":
            return _replace(
                base,
                route="fuzz",
                aggregate=(
                    "ghost bool anyCallSucceeded, set by the handler whenever a "
                    "target call does not revert; the invariant asserts it is "
                    "true after every step, so a state where every action "
                    "reverts is a violation"
                ),
                notes="deadlock freedom is a per-step aggregate, not a state predicate",
            )
        if accessors.binds(inner):
            return _replace(
                base,
                route="assertion",
                expression=accessors.to_solidity(inner),
                notes=(
                    "every identifier in the design predicate binds to a public "
                    "accessor, so the safety property lowers to a ground assertion"
                ),
            )
        return _replace(
            base,
            route="review",
            notes=(
                "the design predicate does not bind to the target's public "
                "accessors, so no expression is emitted; an expression that does "
                "not bind breaks the harness build for the whole repository"
            ),
        )

    eventually = _EVENTUALLY_RE.match(formula)
    if eventually:
        target = eventually.group(1).strip()
        return _replace(
            base,
            route="fuzz",
            aggregate=(
                f"ghost bool reached_{_ident(name)}, set by the handler when "
                f"({target}) first holds; the campaign fails if it is still "
                f"false after {DEFAULT_HORIZON} steps"
            ),
            notes="a reachability goal is a bounded-horizon fuzz target",
        )

    return _replace(
        base,
        route="review",
        notes="the formula shape was not recognised, so it is carried for a reviewer",
    )


def lower_permanent_locks(leads: object) -> list[TemporalInvariant]:
    """The CTL permanent-lock leads (#3363), lowered to code-level checks.

    Deduplicated by ``(machine, state)``: ``no_permanent_lock`` and
    ``funds_recoverable`` both quantify over the same state set, so an
    inescapable state is reported by both and lowering each separately would put
    two identical checks in the pool for one underlying fact. The properties that
    flagged it travel in ``designProperty`` instead.

    The FSM pass proved the state cannot be left **in the abstraction**. On the
    code the open question is whether the escape guard is genuinely
    unsatisfiable, which is a symbolic question, so this routes to the formal
    lane rather than claiming a result.
    """
    if not isinstance(leads, list):
        return []
    grouped: dict[tuple[str, str], dict] = {}
    order: list[tuple[str, str]] = []
    for lead in leads:
        if not isinstance(lead, dict):
            continue
        state = str(lead.get("state") or "")
        if not state:
            continue
        machine = str(lead.get("machine") or "")
        key = (machine, state)
        entry = grouped.get(key)
        if entry is None:
            grouped[key] = {
                "properties": [str(lead.get("property") or "no_permanent_lock")],
                "formulas": [str(lead.get("formula") or "")],
                "ltlWouldPass": bool(lead.get("ltlWouldPass")),
            }
            order.append(key)
            continue
        prop = str(lead.get("property") or "")
        if prop and prop not in entry["properties"]:
            entry["properties"].append(prop)
        formula = str(lead.get("formula") or "")
        if formula and formula not in entry["formulas"]:
            entry["formulas"].append(formula)
        entry["ltlWouldPass"] = entry["ltlWouldPass"] or bool(lead.get("ltlWouldPass"))

    out: list[TemporalInvariant] = []
    for i, key in enumerate(order, start=1):
        machine, state = key
        entry = grouped[key]
        notes = (
            "the design-level reachability pass found no path out of this state; "
            "confirm on the code whether the escape guard is unsatisfiable or "
            "merely unmodelled"
        )
        if entry["ltlWouldPass"]:
            notes += (
                ". An escape-shaped action is enabled here, so the LTL liveness "
                "form passes under a fairness assumption and would have missed it"
            )
        out.append(TemporalInvariant(
            id=f"TINV-L{i:03d}",
            designProperty=", ".join(entry["properties"]),
            kind="escape",
            designFormula=" ; ".join(f for f in entry["formulas"] if f),
            designStatus="violated",
            description=(
                f"state {state} of {machine or 'the lifecycle'} must be "
                f"escapable: some reachable transition must leave it"
            ),
            evidence=DESIGN_STATED,
            route="formal",
            machine=machine,
            state=state,
            notes=notes,
        ))
    return out


def lower_policy(policy: object, *, index: int) -> TemporalInvariant | None:
    """A value-affecting expected policy, carried as a conformance candidate.

    No expression is synthesised. The statements are the authors' prose, and
    turning "reward accrues on stake, not balance" into Solidity is guessing,
    which is the one thing a candidate pool must not do: a fabricated expression
    would be asserted, pass, and be read as coverage.
    """
    if not isinstance(policy, dict) or not policy.get("valueAffecting"):
        return None
    statement = str(policy.get("statement") or "").strip()
    if not statement:
        return None
    pid = str(policy.get("id") or "")
    hint = str(policy.get("checkHint") or "").strip()
    return TemporalInvariant(
        id=f"TINV-P{index:03d}",
        designProperty=f"policy_{_ident(pid or statement[:24])}",
        kind="conformance",
        designFormula="",
        designStatus="skipped",
        description=statement,
        evidence=DESIGN_STATED,
        route="review",
        notes=(
            hint or
            "a value-affecting policy the implementation must realise; author "
            "an expression before the fuzz lane can assert it"
        ),
    )


def _replace(base: TemporalInvariant, **changes: object) -> TemporalInvariant:
    """A copy of *base* with *changes* applied, so each lowering stays a fresh record."""
    return dataclasses.replace(base, **changes)  # type: ignore[arg-type]


def build(
    design: object,
    *,
    expected_policies: object = None,
) -> TemporalInvariants:
    """The pure core: the p2 design-model-check artifact in, the p5 candidates out."""
    if not isinstance(design, dict) or not design:
        return TemporalInvariants(
            status="skipped",
            skippedReason=(
                "p2_threat_modeling/design-model-check.json is absent, so there "
                "are no design-level temporal properties to lower. Run "
                "`audit-core design-model-check <repo>` first. No candidates is "
                "UNKNOWN here, not clean"
            ),
        )

    accessors = accessors_from_model(design.get("model"))
    statuses = design_status(
        design.get("results"), design.get("verifiedInvariants"))
    entries: list[TemporalInvariant] = []
    for i, prop in enumerate(design.get("properties") or [], start=1):
        lowered = lower_property(prop, accessors=accessors, statuses=statuses, index=i)
        if lowered is not None:
            entries.append(lowered)
    entries.extend(lower_permanent_locks(design.get("permanentLockLeads")))

    # The p2 producer already restates every value-affecting policy as a design
    # property, so emitting one here unconditionally put the same statement in the
    # pool twice. Only a policy the design model did not carry is added, which
    # covers the case where design_model_check ran before expected-policies.json
    # existed.
    seen_properties = {e.designProperty for e in entries}
    policies: list = []
    if isinstance(expected_policies, dict):
        policies = expected_policies.get("policies") or []
    index = 0
    for policy in policies:
        lowered = lower_policy(policy, index=index + 1)
        if lowered is None or lowered.designProperty in seen_properties:
            continue
        index += 1
        lowered.id = f"TINV-P{index:03d}"
        seen_properties.add(lowered.designProperty)
        entries.append(lowered)

    by_route: dict[str, int] = {}
    for e in entries:
        by_route[e.route] = by_route.get(e.route, 0) + 1
    checkable = sum(1 for e in entries if e.expression)
    model_verified = sum(1 for e in entries if e.evidence == MODEL_VERIFIED)

    notes = ""
    if entries and not checkable:
        notes = (
            f"none of the {len(entries)} lowered propert(ies) carries a ground "
            f"expression, so the harness asserts nothing from this source yet. "
            f"{by_route.get('fuzz', 0)} need a handler-maintained aggregate and "
            f"{by_route.get('review', 0)} need an authored predicate. An absence "
            f"of violations from this source is UNKNOWN, not clean"
        )
    return TemporalInvariants(
        status="run",
        invariants=entries,
        totalProperties=len(design.get("properties") or []),
        byRoute=by_route,
        machineCheckableClaimed=checkable,
        modelVerified=model_verified,
        notes=notes,
    )


# ---------------------------------------------------------------------------
# Shell
# ---------------------------------------------------------------------------


def run_temporal_invariants(
    repo: Path,
    *,
    design_model_check: dict | None = None,
    expected_policies: dict | None = None,
    output_dir: Path | None = None,
) -> TemporalInvariants:
    """Phase 5 orchestrator — lower the design-level properties onto the code.

    *repo* and *output_dir* are accepted for signature parity with the other p5
    orchestrators (``run_consolidate_invariants`` does the same); the lowering is
    a pure function of the upstream artifacts, and the entrypoint writes the
    artifact rather than the orchestrator.
    """
    result = build(design_model_check, expected_policies=expected_policies)
    if result.status == "skipped":
        _log(f"skipped: {result.skippedReason}")
        return result
    _log(
        f"lowered {len(result.invariants)} temporal candidate(s) from "
        f"{result.totalProperties} design propert(ies); "
        f"{result.machineCheckableClaimed} with a ground expression, "
        f"{result.modelVerified} model-verified"
    )
    return result
