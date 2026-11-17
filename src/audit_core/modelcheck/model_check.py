"""model_check — temporal-property library + checker runner, counterexample → p6 scenario (#2108).

Design-level bugs — insolvency under some action order, funds-locked-by-design, a
permanent pause, ordering/MEV — live in the *protocol*, independent of code, and
no code-level tool finds them. A model checker explores all interleavings of the
H1 model (#2102) against temporal properties.

This is H2: it assembles a **reusable temporal-property library** (safety /
liveness / pause-reachability / ordering-under-adversary), runs the checker over a
model + property set through the one graceful-degradation seam in
:mod:`audit_core.modelcheck.driver` (TLC / Apalache / Quint, no-op with a reason
when none is present), and parses each counterexample trace into a **structured
exploit scenario** handed to p6.

The scenario is the intermediate the p6 exploit lane and the p10 detection-pattern
lowering (#2116) consume — distinct from :mod:`audit_core.modelcheck.counterexample`,
which renders the *Foundry* PoC skeleton; here we keep the actor/action sequence as
data so both p6 and p10 can consume it.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from audit_core.modelcheck.driver import ModelCheckResult, run_check
from audit_core.modelcheck.model_extract import ProtocolModel
from audit_core.modelcheck.properties import (
    TemporalProperty,
    no_deadlock,
    no_permanent_lock,
)

# ---------------------------------------------------------------------------
# The temporal-property library — the safety / reachability / ordering families
# that complement the liveness/deadlock ones in modelcheck.properties.
# ---------------------------------------------------------------------------


def safety_always(name: str, predicate: str, *, description: str = "") -> TemporalProperty:
    """A state invariant that must hold in *every* reachable state: ``□(predicate)``."""
    return TemporalProperty(
        name=name,
        kind="safety",
        formula=f"[]({predicate})",
        description=description or f"Invariant always holds: {predicate}",
    )


def solvency(assets: str, liabilities: str) -> TemporalProperty:
    """The protocol is always solvent: ``□(assets ≥ liabilities)``."""
    return safety_always(
        "solvency", f"{assets} >= {liabilities}",
        description="Assets always cover liabilities (no design-level insolvency).",
    )


def conservation(expr: str, constant: str) -> TemporalProperty:
    """A conserved quantity: ``□(expr == constant)`` (e.g. supply == Σ balances)."""
    return safety_always(
        "conservation", f"{expr} == {constant}",
        description=f"Conserved quantity: {expr} == {constant}.",
    )


def pause_reachable(is_paused: str = "paused") -> TemporalProperty:
    """The paused state is reachable — the emergency brake actually works."""
    return TemporalProperty(
        name="pause_reachable",
        kind="reachability",
        formula=f"<>({is_paused})",
        description="An emergency pause is reachable.",
    )


def unpause_reachable(is_paused: str = "paused") -> TemporalProperty:
    """Unpause is always eventually reachable — pause is never permanent."""
    return no_permanent_lock(is_paused, f"~{is_paused}")


def ordering_independent(observable: str) -> TemporalProperty:
    """The observable does not depend on adversarial action order (MEV surface).

    Its counterexample under the H1 adversary is a concrete front-run / sandwich
    sequence — the ordering bug expressed as a temporal property.
    """
    # `[]` is TLA syntax; Quint spells it `always(...)`, which every other
    # property in the same emitted file already does. Because Quint aborts on
    # the first parse error, this ONE line returned `error` for all 19
    # properties in the module. (#3641)
    #
    # Fixing the operator is not enough on its own: `OrderingIndependent` is
    # never defined in the emitted spec either, so the line would then fail
    # `QNT404`. Order-independence over an abstract state machine is not
    # something this can define from what it has, so the property is carried as
    # a named, visible, UNCHECKED one rather than as a def that breaks the file.
    return TemporalProperty(
        name="ordering_independent",
        kind="safety",
        formula=f"always(OrderingIndependent({observable}))",
        description=f"{observable} is invariant under adversarial transaction ordering.",
        uncheckable=(
            "`OrderingIndependent` is not defined in the emitted spec, and "
            "order-independence is not expressible over this abstraction. The "
            "MEV surface it names is real; check it in p4's mev-ordering lane "
            "rather than here"
        ),
    )


# Predicate substrings that mark a state var as an amount / balance / liability.
_ASSET_HINTS = ("asset", "balance", "collateral", "reserve", "totalassets")
_LIAB_HINTS = ("liab", "debt", "borrow", "owed", "totalsupply")
_PAUSE_HINTS = ("paused", "frozen", "halted", "locked")


def property_library(
    model: ProtocolModel, *, declared_actions: set[str] | None = None,
) -> list[TemporalProperty]:
    """A curated default property set for *model*, keyed off its state vars.

    Emits solvency when an asset/liability pair is present, pause-reachability
    when a pause flag exists, ordering-independence when the adversary can move
    an observable, and always no-deadlock over the action set.
    """
    names = {v.name.lower(): v.name for v in model.state_vars}
    props: list[TemporalProperty] = []

    asset = next((names[k] for k in names if any(h in k for h in _ASSET_HINTS)), None)
    liab = next((names[k] for k in names if any(h in k for h in _LIAB_HINTS)), None)
    if asset and liab and asset != liab:
        props.append(solvency(asset, liab))

    pause = next((names[k] for k in names if any(h in k for h in _PAUSE_HINTS)), None)
    if pause:
        props.append(pause_reachable(pause))
        props.append(unpause_reachable(pause))

    obs = model.adversary.oracle_var
    if obs:
        props.append(ordering_independent(obs))

    action_names = [a.name for a in model.actions]
    if action_names:
        # `declared` is filled in by the caller that knows what the emitted
        # spec contains; with it unset the disjunction keeps its old shape.
        props.append(no_deadlock(action_names, declared=declared_actions))
    return props


# ---------------------------------------------------------------------------
# Counterexample → structured exploit scenario (the p6 hand-off)
# ---------------------------------------------------------------------------

_ACTION_KEYS = ("action", "_action", "step", "event", "tx")
_ACTOR_KEYS = ("actor", "sender", "caller", "from")


@dataclass(frozen=True, slots=True)
class ScenarioStep:
    """One step of a design-level exploit: an actor invoking an action."""

    actor: str
    action: str
    state: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        d: dict = {"actor": self.actor, "action": self.action}
        detail = {k: v for k, v in self.state.items()
                  if k not in _ACTION_KEYS and k not in _ACTOR_KEYS}
        if detail:
            d["state"] = detail
        return d


@dataclass(frozen=True, slots=True)
class ExploitScenario:
    """A structured exploit scenario derived from a model-check counterexample.

    The bridge to p6 (``exploit_chains`` seeds its PoC from ``steps``) and to p10
    (#2116 lowers ``steps`` to a CEP detection pattern). Provenance travels on
    ``violated_property`` so the monitor / PoC cites the property it came from.
    """

    title: str
    violated_property: str
    steps: tuple[ScenarioStep, ...]
    source: str = "model-check"

    def to_dict(self) -> dict:
        return {
            "title": self.title,
            "violatedProperty": self.violated_property,
            "source": self.source,
            "steps": [s.to_dict() for s in self.steps],
        }


def _field_of(state: dict, keys: tuple[str, ...], default: str) -> str:
    for k in keys:
        if k in state and state[k] not in (None, ""):
            return str(state[k]).strip().strip('"')
    return default


def scenario_from_result(
    result: ModelCheckResult, *, title: str | None = None
) -> ExploitScenario | None:
    """Turn a *violated* model-check result into a structured scenario (else ``None``)."""
    if not result.violated:
        return None
    steps = tuple(
        ScenarioStep(
            actor=_field_of(s, _ACTOR_KEYS, "attacker"),
            action=_field_of(s, _ACTION_KEYS, f"step{i}"),
            state=dict(s),
        )
        for i, s in enumerate(result.counterexample)
    )
    return ExploitScenario(
        title=title or f"Violation of {result.invariant}",
        violated_property=result.invariant,
        steps=steps,
    )


# ---------------------------------------------------------------------------
# The runner — over a property set, through the one degradation seam
# ---------------------------------------------------------------------------


def check_properties(
    spec_path: str,
    properties: list[TemporalProperty],
    *,
    skip_tools: bool = False,
    timeout: int = 300,
) -> list[ModelCheckResult]:
    """Run the checker on *spec_path* for each property, degrading gracefully.

    Each property is checked by name via the single :func:`run_check` seam, so
    "is a checker installed?" stays a one-place decision.

    An `uncheckable` property is not sent to the checker at all: its formula
    names a predicate the spec does not define, so the only outcome available
    is a `QNT404`, and an error is not an answer. It is reported `skipped` with
    the reason, which is the honest result and keeps the summary's arithmetic
    meaningful. (#3641)
    """
    out: list[ModelCheckResult] = []
    for p in properties:
        if p.uncheckable:
            out.append(ModelCheckResult(
                tool="", status="skipped", invariant=p.name,
                skipped_reason=p.uncheckable,
            ))
            continue
        out.append(
            run_check(spec_path, p.name, skip_tools=skip_tools, timeout=timeout))
    return out


def model_check(
    model: ProtocolModel,
    *,
    spec_path: str | None = None,
    properties: list[TemporalProperty] | None = None,
    skip_tools: bool = False,
) -> dict:
    """Producer: check *model* against its property library, collect scenarios.

    Returns the artifact dict — the property set, the per-property results, and a
    structured exploit scenario for every violation (the p6 / p10 hand-off). When
    no checker is installed every result is ``skipped`` and the artifact records
    the reason rather than failing.
    """
    props = properties if properties is not None else property_library(model)
    results = (
        check_properties(spec_path, props, skip_tools=skip_tools)
        if spec_path is not None
        else [
            ModelCheckResult("none", "skipped", p.name,
                             skipped_reason="no spec written (spec_path not provided)")
            for p in props
        ]
    )
    scenarios = [s for r in results if (s := scenario_from_result(r)) is not None]
    return {
        "model": model.name,
        "properties": [p.to_dict() for p in props],
        "results": [r.to_dict() for r in results],
        "scenarios": [s.to_dict() for s in scenarios],
        "summary": _summarise(results),
    }


def _summarise(results: list[ModelCheckResult]) -> dict:
    """The result counts, with a denominator for `error`. (#3641)

    There was no `errors` key, so a run where the checker errored on every
    single property reported `{checked: 19, violated: 0, holds: 0, skipped: 0}`
    — 19 checked and 0 accounted for, arithmetically indistinguishable from a
    clean sheet. `unaccounted` is the backstop: any status this does not name
    still has to show up somewhere, so a new one cannot silently reopen the
    same hole.
    """
    violated = sum(1 for r in results if r.violated)
    holds = sum(1 for r in results if r.holds)
    # `holds` from a bounded checker is "no violation within N steps". It is
    # still counted in `holds` (it is the checker's verdict), but broken out so
    # the headline can say how many of those are bounded, and to what depth.
    bounded = [r for r in results if r.bounded]
    skipped = sum(1 for r in results if r.status == "skipped")
    errors = sum(1 for r in results if r.status == "error")
    return {
        "checked": len(results),
        "violated": violated,
        "holds": holds,
        "holdsBounded": len(bounded),
        "maxSteps": max((r.max_steps for r in bounded), default=0),
        "skipped": skipped,
        "errors": errors,
        "unaccounted": max(
            len(results) - violated - holds - skipped - errors, 0),
    }
