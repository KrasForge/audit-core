"""Phase 2 — design-level model checking: extract a protocol model and check it (#3362).

The whole ``audit_core.modelcheck`` track (#2081 to #2108) was built and tested
and then never reached the pipeline: across ``src/`` the only importer outside the
package was a type reference in ``logic/absint/invariant_synth.py``. No MCP tool,
no CLI subcommand and no phase called it, so an LTL property library, an automatic
TLA+/Alloy extractor with an adversary baked into ``Next``, a Quint scaffolder, a
checker runner and the counterexample-to-PoC hand-off all sat there as dead
output. This module is the missing consumer: one p2 orchestrator that runs
``model_extract`` then ``model_check`` and routes the results to the phases that
were always meant to read them.

The pieces it connects, and where each output goes:

* ``model_extract`` builds the transition system from the p2 artifacts (the
  threat model parameterizes the adversary, ``state-machine-analysis`` supplies
  the state variable and its lifecycle, ``attack-surface`` supplies the honest
  actions, ``invariants`` supplies the accessor terms). Pure text generation, so
  the model always ships.
* ``scaffold`` renders the Quint complement from each reconstructed machine, and
  the property library is appended to it, which is what makes the invariant names
  the checker is asked about actually resolve in the spec.
* ``interleaving`` renders the multi-actor ordering model (design-level MEV) when
  the target has an adversarially movable observable.
* ``model_check`` and ``driver`` run Quint / Apalache / TLC through the one
  degradation seam. No binary on PATH is the normal case: every result is
  ``skipped`` with a reason, and the model, the properties and the reachability
  verdicts still ship.
* ``ctl`` (#3363) adds the fairness-independent ``AG(EF exit)`` reachability
  verdict, which needs no binary at all, beside the LTL liveness properties.
* ``counterexample`` turns each violated result into a p6 PoC seed, and
  ``invariant_mining`` turns each held one into a p5 seed tagged
  ``model-verified``.

Functional core / imperative shell: everything above ``run_design_model_check``
is pure (artifacts in, value objects out); the orchestrator is the only function
that touches the filesystem.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from audit_core.artifact_io import write_text
from audit_core.modelcheck import ctl
from audit_core.modelcheck.counterexample import seed_from_result, trace_to_foundry
from audit_core.modelcheck.driver import (
    ModelCheckResult,
    available_checker,
    run_check,
)
from audit_core.modelcheck.interleaving import interleaving_spec
from audit_core.modelcheck.invariant_mining import verified_seeds, violated_invariants
from audit_core.modelcheck.model_check import model_check, property_library
from audit_core.modelcheck.model_extract import (
    ProtocolModel,
    StateVar,
    adversary_from_threat,
    model_from_artifacts,
    render,
)
from audit_core.modelcheck.properties import (
    TemporalProperty,
    as_quint_defs,
    funds_recoverable,
    no_permanent_lock,
)
from audit_core.modelcheck.scaffold import (
    declared_action_names,
    scaffold_from_artifact,
)
from audit_core.models import DesignModelCheck
from audit_core.phase_inputs import audit_root
from audit_core.phases.p2_threat_modeling.target_surface import target_members
from audit_core.runner import log

PHASE = "2.13"

#: The spec files the producer writes beside its JSON artifact. Named here so
#: both the artifact and the tests refer to one spelling.
TLA_SPEC = "design-model.tla"
QUINT_SPEC = "design-model.qnt"
INTERLEAVING_SPEC = "design-interleaving.qnt"

#: A `target.member()` accessor inside a p2 invariant expression. The expressions
#: are the one p2 artifact that names real state in a machine-readable way, so
#: they are the honest source of model state variables; guessing names off prose
#: would put variables in the model the target does not have.
_ACCESSOR_RE = re.compile(r"\btarget\s*\.\s*([A-Za-z_]\w*)\s*\(")

#: State-variable name fragments the property library keys off. Mirrors
#: `model_check._PAUSE_HINTS` / `_ASSET_HINTS` rather than re-deriving them.
_PAUSE_HINTS = ("paused", "frozen", "halted", "locked")
_BALANCE_HINTS = ("balance", "asset", "reserve", "collateral", "deposit")


def _log(msg: str) -> None:
    log(PHASE, msg)


# ---------------------------------------------------------------------------
# Pure core: the artifacts become a model
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ModelSources:
    """Where each part of the extracted model came from.

    Recorded on the artifact so "the model has three actions" is readable against
    which upstream producer actually ran: an empty action set because
    ``attack-surface.json`` is absent is a different fact from a target with no
    external functions, and only this distinguishes them.
    """

    actions: tuple[str, ...] = ()
    state_vars: tuple[str, ...] = ()
    missing: tuple[str, ...] = ()
    #: Actions carrying a real guard or effect, over the total. A model whose
    #: every action is a labelled no-op decides nothing, and used to say so
    #: nowhere. (#3408)
    decisive_actions: int = 0
    #: State variables dropped for naming a member the target does not have.
    rejected_state_vars: tuple[str, ...] = ()

    def to_dict(self) -> dict:
        return {
            "actions": list(self.actions),
            "stateVars": list(self.state_vars),
            "missingUpstream": list(self.missing),
            "decisiveActions": self.decisive_actions,
            "rejectedStateVars": list(self.rejected_state_vars),
        }


def actions_from_attack_surface(attack_surface: object) -> list[dict]:
    """Externally reachable functions from ``attack-surface.json``, as ABI-ish dicts.

    ``attackSurface[].entryFunctions`` is the one p1 artifact that lists function
    names rather than file paths (#3311), which is exactly what
    ``model_extract.actions_from_abi`` needs.
    """
    out: list[dict] = []
    seen: set[str] = set()
    if not isinstance(attack_surface, dict):
        return out
    for entry in attack_surface.get("attackSurface") or []:
        if not isinstance(entry, dict):
            continue
        for fn in entry.get("entryFunctions") or []:
            name = str(fn or "").split("(", 1)[0].strip()
            if not name or name in seen:
                continue
            seen.add(name)
            out.append({"name": name})
    return out


def actions_from_state_machine(state_machine: object) -> list[dict]:
    """The transition functions of every reconstructed machine, as model actions.

    Each carries the ``guard`` and ``effect`` its transition states, because a
    name alone is a labelled no-op. A model whose every action has ``guard:
    "TRUE"`` and ``effect: []`` is a transition system in which nothing changes
    state and nothing is ever disabled, so ``no_deadlock`` holds trivially, every
    safety property is trivially satisfied, and ``0 violated`` is guaranteed a
    priori — evidence of nothing. The state machine is the one upstream artifact
    that knows what a function *does*, and it was being read for names only.
    (#3408)
    """
    out: list[dict] = []
    seen: set[str] = set()
    if not isinstance(state_machine, dict):
        return out
    for machine in state_machine.get("machines") or []:
        if not isinstance(machine, dict):
            continue
        var = _ident(str(machine.get("stateVariable") or ""))
        for t in machine.get("transitions") or []:
            if not isinstance(t, dict):
                continue
            name = str(t.get("function") or "").strip()
            if not name or name in seen:
                continue
            seen.add(name)
            action: dict = {"name": name}
            to_state = str(t.get("toState") or "").strip()
            from_state = str(t.get("fromState") or "").strip()
            if var and to_state:
                action["effect"] = [f'{var}\' = "{_ident(to_state)}"']
            if var and from_state:
                action["guard"] = f'{var} = "{_ident(from_state)}"'
            out.append(action)
    return out


def state_vars_from_state_machine(state_machine: object) -> list[StateVar]:
    """One string-typed state variable per reconstructed machine, at its entry state."""
    out: list[StateVar] = []
    seen: set[str] = set()
    if not isinstance(state_machine, dict):
        return out
    for machine in state_machine.get("machines") or []:
        if not isinstance(machine, dict):
            continue
        name = str(machine.get("stateVariable") or "").strip()
        if not name or name in seen:
            continue
        seen.add(name)
        out.append(StateVar(name=name, typ="Str",
                            init=str(machine.get("entryState") or "")))
    return out


def state_vars_from_invariants(
    invariants: object, *, members: set[str] | None = None,
) -> list[StateVar]:
    """Integer state variables named by the accessors in p2 invariant expressions.

    A state variable naming a function the target does not have is a defect, not
    a modelling choice. `spec_reconstruction` emitted ERC-4626 boilerplate for a
    target that is not a vault, one entry carrying a pre-populated
    ``target.convertToAssets(target.totalSupply()) <= target.totalAssets()``, and
    this function harvested `convertToAssets` and `totalAssets` straight into the
    model — so the emitted safety property was ``[](convertToAssets >=
    totalSupply)``, a formula over two symbols with no referent in the target.
    Checking here catches the same contamination whatever produced it. (#3408)

    *members* empty means the member set is unknown, so nothing is dropped.
    """
    out: list[StateVar] = []
    seen: set[str] = set()
    if not isinstance(invariants, dict):
        return out
    for family in ("accounting", "authorization", "lifecycle", "economic"):
        entries = invariants.get(family)
        if not isinstance(entries, list):
            continue
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            for member in _ACCESSOR_RE.findall(str(entry.get("expression") or "")):
                if member in seen:
                    continue
                if members and member not in members:
                    continue
                seen.add(member)
                out.append(StateVar(name=member, typ="Int", init="0"))
    return out


def build_model(
    name: str,
    *,
    threat_model: object = None,
    invariants: object = None,
    state_machine: object = None,
    attack_surface: object = None,
    fingerprint: object = None,
) -> tuple[ProtocolModel, ModelSources]:
    """Assemble the transition system from the p2/p1 artifacts.

    Every ingredient is optional: a missing artifact narrows the model rather
    than failing the phase, and what was missing is recorded so a thin model is
    readable as "the upstream producer did not run" instead of "the target has
    no surface".
    """
    # The state machine goes first now. It is the only source that knows a
    # function's guard and effect, and the attack surface — which knows names
    # only — used to win the merge, so a function present in both lost its
    # semantics to a bare `{"name": …}`. (#3408)
    functions = actions_from_state_machine(state_machine)
    known = {f["name"] for f in functions}
    functions += [f for f in actions_from_attack_surface(attack_surface)
                  if f["name"] not in known]

    state_vars = state_vars_from_state_machine(state_machine)
    declared = {v.name for v in state_vars}
    members = target_members(fingerprint, attack_surface)
    from_invariants = state_vars_from_invariants(invariants, members=members)
    rejected = tuple(
        v.name for v in state_vars_from_invariants(invariants)
        if v.name not in declared
        and v.name not in {x.name for x in from_invariants}
    )
    state_vars += [v for v in from_invariants if v.name not in declared]
    if rejected:
        _log(
            f"dropped {len(rejected)} state var(s) naming members the target "
            f"does not have: {', '.join(rejected)}"
        )

    missing: list[str] = []
    if not isinstance(attack_surface, dict) or not attack_surface:
        missing.append("p1_fingerprinting/attack-surface.json")
    if not isinstance(state_machine, dict) or not state_machine:
        missing.append("p2_threat_modeling/state-machine-analysis.json")
    if not isinstance(invariants, dict) or not invariants:
        missing.append("p2_threat_modeling/invariants.json")
    if not isinstance(threat_model, dict) or not threat_model:
        missing.append("p2_threat_modeling/threat-model.json")

    model = model_from_artifacts(
        name,
        state_vars=state_vars,
        functions=functions,
        threat=threat_model if isinstance(threat_model, dict) else {},
    )
    sources = ModelSources(
        actions=tuple(a.name for a in model.actions),
        state_vars=tuple(v.name for v in model.state_vars),
        missing=tuple(missing),
        decisive_actions=sum(
            1 for a in model.actions
            if a.effect or (a.guard and a.guard.strip().upper() != "TRUE")
        ),
        rejected_state_vars=rejected,
    )
    return model, sources


def liveness_properties(model: ProtocolModel) -> list[TemporalProperty]:
    """The #2084 liveness pair, keyed off the model's own state variables.

    ``property_library`` covers safety / pause-reachability / ordering /
    deadlock; ``funds_recoverable`` and ``no_permanent_lock`` are the two the
    library does not emit, and they are the ones #3363's reachability pass is the
    fairness-independent complement to. Emitting both is the point: they answer
    "will it escape" and the reachability pass answers "can it escape".
    """
    names = {v.name.lower(): v.name for v in model.state_vars}
    props: list[TemporalProperty] = []
    balance = next(
        (names[k] for k in names if any(h in k for h in _BALANCE_HINTS)), None)
    if balance:
        props.append(funds_recoverable(balance, f"can_withdraw({balance})"))
    pause = next(
        (names[k] for k in names if any(h in k for h in _PAUSE_HINTS)), None)
    if pause:
        props.append(no_permanent_lock(pause, f"not {pause}"))
    return props


def policy_properties(expected_policies: object) -> list[TemporalProperty]:
    """Value-affecting expected policies, restated as safety properties.

    ``expected_policies`` reconstructs the *intended* policy and diffs it against
    the code, which is a review worklist. A value-affecting entry also states
    something the design must always satisfy, so it is emitted here as a safety
    property carrying the authors' own words. The predicate is deliberately left
    as the policy text rather than invented: a checker cannot evaluate it, and
    pretending otherwise would manufacture a property nobody wrote.
    """
    props: list[TemporalProperty] = []
    if not isinstance(expected_policies, dict):
        return props
    seen: set[str] = set()
    for policy in expected_policies.get("policies") or []:
        if not isinstance(policy, dict) or not policy.get("valueAffecting"):
            continue
        statement = str(policy.get("statement") or "").strip()
        pid = str(policy.get("id") or "").strip()
        if not statement or statement.lower() in seen:
            continue
        seen.add(statement.lower())
        props.append(TemporalProperty(
            name=f"policy_{_ident(pid or statement[:24])}",
            kind="conformance",
            formula=f"always(Policy_{_ident(pid or statement[:24])})",
            description=statement,
            # The docstring above says a checker cannot evaluate this, and the
            # property was written into the spec and handed to the checker by
            # name anyway: `Policy_EP_001` is undefined, so 17 of one run's 19
            # results were this `QNT404`. Saying it here is what makes the
            # reasoning and the behaviour agree. (#3641)
            uncheckable=(
                "the predicate is the policy text, deliberately not invented: "
                "a checker cannot evaluate it, and pretending otherwise would "
                "manufacture a property nobody wrote. Check it by hand in p4's "
                "spec-conformance lane"
            ),
        ))
    return props


def dedup_properties(props: list[TemporalProperty]) -> list[TemporalProperty]:
    """The property set with one entry per name, first occurrence winning.

    ``property_library`` emits ``unpause_reachable``, which is
    ``no_permanent_lock(paused, not paused)`` and therefore carries the *name*
    ``no_permanent_lock``; :func:`liveness_properties` emits the same property
    directly when the model has a pause-shaped variable. Left as-is that put two
    ``temporal no_permanent_lock = ...`` definitions in one Quint module, which
    is not a valid spec, and asked the checker the same question twice.
    """
    seen: set[str] = set()
    out: list[TemporalProperty] = []
    for p in props:
        if p.name in seen:
            continue
        seen.add(p.name)
        out.append(p)
    return out


def _ident(name: str) -> str:
    ident = re.sub(r"\W+", "_", str(name).strip()).strip("_")
    if not ident:
        ident = "p"
    if ident[0].isdigit():
        ident = "p_" + ident
    return ident


def quint_spec(
    state_machine: object,
    properties: list[TemporalProperty],
    reports: tuple[ctl.ReachabilityReport, ...],
    *,
    name: str = "Protocol",
) -> str:
    """The Quint scaffold with the property definitions folded in.

    ``scaffold`` emits the machine and ``properties.as_quint_defs`` emits the
    temporal defs, but nothing joined them: the checker is invoked as
    ``verify --invariant <name>``, so a spec that does not define ``<name>``
    cannot answer. Inserting the defs before the module's closing brace is what
    makes the invariant names the runner asks about resolvable.

    Only the *first* machine is scaffolded, because ``scaffold_spec`` models one
    ``state`` variable per module. The reachability pass covers every machine
    (it needs no spec), so the artifact records the gap in ``notes`` rather than
    letting a partial spec read as full coverage.
    """
    machines = []
    if isinstance(state_machine, dict):
        machines = [m for m in (state_machine.get("machines") or [])
                    if isinstance(m, dict)]
    artifact = machines[0] if machines else {}
    body = scaffold_from_artifact(
        {**artifact, "name": artifact.get("enumName") or name}, name=name)
    defs = as_quint_defs(properties) + ctl.as_quint_reachability_defs(reports)
    if not defs.strip():
        return body
    idx = body.rstrip().rfind("}")
    if idx == -1:
        return body + defs
    return body[:idx] + defs + body[idx:]


def corroborate_reachability(
    reports: tuple[ctl.ReachabilityReport, ...],
    spec_path: str | None,
    *,
    skip_tools: bool = False,
) -> list[ModelCheckResult]:
    """Ask an installed checker to corroborate each permanent-lock verdict.

    The pure FSM pass is exact over the extracted machine but the machine is an
    abstraction, so a bounded run against the spec is the higher-assurance second
    opinion the issue asks for. With no checker on PATH every entry is ``skipped``
    with a reason and the FSM verdict stands on its own, which is the normal case.
    """
    names = ctl.reachability_invariant_names(reports)
    if not names:
        return []
    if spec_path is None:
        return [
            ModelCheckResult("none", "skipped", n,
                             skipped_reason="no spec written (spec_path not provided)")
            for n in names
        ]
    return [run_check(spec_path, n, skip_tools=skip_tools) for n in names]


def poc_seeds(results: list[ModelCheckResult], *, contract: str = "Target") -> list[dict]:
    """Every violated result as a p6 PoC seed plus its Foundry skeleton (#2088)."""
    seeds: list[dict] = []
    for result in results:
        seed = seed_from_result(result)
        if seed is None:
            continue
        entry = seed.to_dict()
        entry["source"] = "design-model-check"
        entry["scaffold"] = trace_to_foundry(seed, contract=contract)
        seeds.append(entry)
    return seeds


# ---------------------------------------------------------------------------
# Shell
# ---------------------------------------------------------------------------


def run_design_model_check(
    repo: Path,
    *,
    threat_model: dict | None = None,
    invariants: dict | None = None,
    expected_policies: dict | None = None,
    state_machine: dict | None = None,
    attack_surface: dict | None = None,
    fingerprint: dict | None = None,
    output_dir: Path | None = None,
    skip_tools: bool = False,
) -> DesignModelCheck:
    """Phase 2 orchestrator — extract the design model, check it, route the results.

    Writes ``design-model.tla`` / ``design-model.qnt`` (and the interleaving spec
    when the adversary can move an observable) beside the JSON artifact, then runs
    the checker through the single seam. Never raises on a missing binary or a
    malformed upstream artifact: the model and the reachability verdicts are pure
    text and always ship.
    """
    name = str(
        (fingerprint or {}).get("projectName")
        or (fingerprint or {}).get("name")
        or Path(repo).name
        or "Protocol"
    )
    model, sources = build_model(
        name,
        threat_model=threat_model,
        invariants=invariants,
        state_machine=state_machine,
        attack_surface=attack_surface,
        fingerprint=fingerprint,
    )
    # The action names the emitted spec will actually declare, so `no_deadlock`
    # cannot be built over `enabled(<undefined>)`. Only the first machine is
    # scaffolded (see `quint_spec`), so that is the one to read. (#3641)
    _machines = [m for m in ((state_machine or {}).get("machines") or [])
                 if isinstance(m, dict)] if isinstance(state_machine, dict) else []
    declared = declared_action_names(_machines[0] if _machines else {})
    properties = dedup_properties(
        property_library(model, declared_actions=declared)
        + liveness_properties(model)
        + policy_properties(expected_policies)
    )
    reports = ctl.check_state_machines(state_machine)
    _log(
        f"extracted {len(model.state_vars)} state var(s), {len(model.actions)} "
        f"action(s); {len(properties)} temporal propert(ies), "
        f"{len(reports)} reachability quer(ies)"
    )

    tla_text = render(model, "tla")
    quint_text = quint_spec(state_machine, properties, reports, name=name)
    adversary = adversary_from_threat(threat_model or {})
    interleaving_text = ""
    if adversary.oracle_var:
        interleaving_text = interleaving_spec(
            _ident(name),
            ["victim", "attacker"],
            [a.name for a in model.actions][:8],
            observable=adversary.oracle_var,
        ).spec

    specs: dict[str, str] = {}
    spec_path: str | None = None
    if output_dir is not None:
        out = Path(output_dir)
        out.mkdir(parents=True, exist_ok=True)
        # Recorded relative to the audit-output root, not absolute: the artifact
        # is client-facing and an absolute path carries the auditor's home
        # directory and container layout into the report for no benefit. The
        # checker still gets the absolute `spec_path`.
        root = audit_root(out)

        def _record(filename: str, text: str) -> None:
            path = out / filename
            write_text(path, text)
            try:
                specs[filename] = str(path.relative_to(root))
            except ValueError:  # pragma: no cover - out is always under root
                specs[filename] = filename

        _record(TLA_SPEC, tla_text)
        _record(QUINT_SPEC, quint_text)
        if interleaving_text:
            _record(INTERLEAVING_SPEC, interleaving_text)
        spec_path = str(out / QUINT_SPEC)

    checked = model_check(
        model, spec_path=spec_path, properties=properties, skip_tools=skip_tools,
    )
    # `model_check` returns the results already serialised, and the two hand-offs
    # (`counterexample.seed_from_result`, `invariant_mining.mine_verified`) both
    # take the value object. Rebuilding it here keeps the single runner call
    # rather than duplicating the "was a spec written / is a binary present"
    # branching a second time to obtain the same results twice.
    results = [
        ModelCheckResult(
            tool=str(r.get("tool") or "none"),
            status=str(r.get("status") or "skipped"),
            invariant=str(r.get("invariant") or ""),
            counterexample=tuple(r.get("counterexample") or ()),
            skipped_reason=str(r.get("skippedReason") or ""),
        )
        for r in checked["results"]
    ]
    corroboration = corroborate_reachability(
        reports, spec_path, skip_tools=skip_tools)

    leads = ctl.permanent_lock_leads(reports)
    reach_run = sum(1 for r in reports if r.status == "run")
    # `permanentLockLeads: 0` was a count over ZERO decided queries: all 8
    # `no_permanent_lock` queries skipped while all 8 `funds_recoverable` ones
    # ran, and the summary integer and the report headline rendered both cases
    # identically. `AG(EF exit)` is the fairness-independent half that needs no
    # binary, so on a box with no model checker it is the only half that produces
    # anything — and it is what an auditor reads. On the Mochi target a headline
    # `0` would have argued against four real permanent locks. (#3572)
    lock_reports = [r for r in reports
                    if str(getattr(r, "property_name", "") or "")
                    == "no_permanent_lock"]
    lock_decided = sum(1 for r in lock_reports if r.status == "run")

    # The reason is composed from what actually happened, not hard-coded.
    #
    # The old string promised "the model, the temporal properties and the keyless
    # reachability verdicts were produced" whenever the binary was absent — while
    # the same artifact carried `reachability: []` and `reachabilityQueries: 0`.
    # The reachability half needs no binary, which is the whole reason the string
    # claimed it; it had simply not run, because there were no machines to run it
    # on. A reader who trusts the string concludes the AG(EF exit) question was
    # asked and came back clean. It was never asked, and a `skippedReason` that
    # over-claims is worse than none: it is the one field an operator reads under
    # pressure to decide whether a phase ran. (#3408)
    tool = available_checker()
    status = "run"
    reasons: list[str] = []
    # Nothing was extracted, so nothing was checked, so `run` is a vacuous pass.
    #
    # On a repo whose upstream artifacts are all absent the extraction yields no
    # state variable, no action and no temporal property, and this reported
    # `status="run"` with `violated: 0` — the reader's summary line for "the
    # design model check ran and found nothing wrong". It asked no question. The
    # only reason this was not visible is that it was masked by the
    # no-checker-on-PATH branch above, which fires on a bare CI container and
    # not on a machine with quint installed, so the same repo got `skipped` in CI
    # and `run` on an audit box. Same class as the not-decisive check below:
    # an honest refusal beats a vacuous pass. (#3408)
    if not model.state_vars and not model.actions:
        status = "skipped"
        reasons.append(
            "the extraction produced no model: 0 state variable(s) and 0 "
            "action(s), so no temporal property could be checked and no "
            "'violated: 0' from this run is evidence about the target"
            + (
                "; missing upstream artifact(s): " + ", ".join(sources.missing)
                if sources.missing else ""
            )
        )
    if skip_tools:
        status = "skipped"
        reasons.append("checker run skipped (--skip-tools)")
    elif tool is None:
        status = "skipped"
        reasons.append(
            "no model checker (quint / apalache-mc / tlc) on PATH: the checker "
            "run did not happen. Install quint with "
            "`npm install -g @informalsystems/quint`"
        )
    reasons.append(
        f"the model ({len(model.state_vars)} state var(s), "
        f"{len(model.actions)} action(s)) and {len(properties)} temporal "
        f"propert(ies) were produced"
    )
    reasons.append(
        f"{reach_run} of {len(reports)} keyless reachability quer(ies) ran"
        if reports else
        "no keyless reachability query ran: the state-machine extraction "
        "produced no machine to ask AG(EF exit) about, so that question is "
        "unasked, not answered"
    )

    # A model whose actions carry no guard and no effect decides nothing.
    #
    # Every action always enabled means `no_deadlock` holds trivially; no action
    # writing a state var means every safety property is trivially satisfied. So
    # `0 violated` is guaranteed a priori and is not evidence. An honest refusal
    # beats a vacuous pass, which is the same class as the p5 tools that report
    # success while deciding nothing. (#3408)
    if model.actions and not sources.decisive_actions:
        status = "degraded"
        reasons.insert(0, (
            f"the extracted model is not decisive: all {len(model.actions)} "
            f"action(s) have guard TRUE and no effect, so no action can be "
            f"disabled and none writes a state variable. Any 'violated: 0' from "
            f"it is a property of the model, not of the target. The state "
            f"machine is what supplies guards and effects, and none reached "
            f"this run"
        ))
    if sources.rejected_state_vars:
        reasons.append(
            "dropped state var(s) naming members the target does not have: "
            + ", ".join(sources.rejected_state_vars)
        )
    skipped_reason = "; ".join(reasons) if (
        status != "run" or sources.rejected_state_vars or not reach_run
    ) else ""
    contract = str((fingerprint or {}).get("primaryContract") or "Target")
    # `scaffold_spec` models one `state` variable per module, so a target with
    # several machines gets a spec covering the first one. The reachability pass
    # covers all of them because it needs no spec, and saying so is the point: a
    # spec that models one of four machines must not read as full coverage.
    machine_count = len(
        [m for m in ((state_machine or {}).get("machines") or [])
         if isinstance(m, dict)]
    )
    notes = ""
    if machine_count > 1:
        notes = (
            f"the generated Quint spec models 1 of {machine_count} state "
            f"machine(s): the scaffold carries one state variable per module. "
            f"The reachability verdicts cover all {machine_count}, because that "
            f"pass runs on the extracted graph and needs no spec"
        )
    # ...but that second clause was FALSE for the lock property whenever its
    # queries skipped, which is the shape that made the headline zero look like
    # a decision. State the per-property split rather than the aggregate. (#3572)
    if lock_reports and lock_decided < len(lock_reports):
        notes += (
            (". " if notes else "")
            + f"{lock_decided} of {len(lock_reports)} no_permanent_lock quer(ies) "
            f"were decided, so permanentLockLeads is UNDECIDED rather than 0. "
            f"Only funds_recoverable ran on every machine"
        )
    artifact = DesignModelCheck(
        status=status,
        skippedReason=skipped_reason,
        checker=tool or "",
        model=model.to_dict(),
        modelSources=sources.to_dict(),
        specs=specs,
        properties=checked["properties"],
        results=checked["results"],
        scenarios=checked["scenarios"],
        reachability=[r.to_dict() for r in reports],
        permanentLockLeads=leads,
        reachabilityCorroboration=[r.to_dict() for r in corroboration],
        pocSeeds=poc_seeds(results, contract=contract),
        verifiedInvariants=verified_seeds(results),
        violatedInvariants=violated_invariants(results),
        summary={
            **checked["summary"],
            "reachabilityQueries": len(reports),
            "reachabilityRun": reach_run,
            # Counted, not assumed: an artifact that reports as many decisive
            # actions as actions is one whose `0 violated` means something.
            "decisiveActions": sources.decisive_actions,
            "actions": len(model.actions),
            # `null` when nothing was decided: an integer here reads as a
            # measurement, and "0 leads from 0 of 8 decided" and "0 leads from
            # 8 of 8 decided" must not render the same. (#3572)
            "permanentLockLeads": len(leads) if lock_decided else None,
            "permanentLockDecided": lock_decided,
            "permanentLockQueries": len(lock_reports),
            "stateMachines": machine_count,
        },
        notes=notes,
    )
    _log(
        f"design model check {status}: {len(leads)} permanent-lock lead(s), "
        f"{len(artifact.verifiedInvariants)} model-verified seed(s), "
        f"{len(artifact.pocSeeds)} PoC seed(s)"
    )
    return artifact
