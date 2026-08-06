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
from audit_core.modelcheck.scaffold import scaffold_from_artifact
from audit_core.models import DesignModelCheck
from audit_core.phase_inputs import audit_root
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

    def to_dict(self) -> dict:
        return {
            "actions": list(self.actions),
            "stateVars": list(self.state_vars),
            "missingUpstream": list(self.missing),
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
    """The transition functions of every reconstructed machine, as model actions."""
    out: list[dict] = []
    seen: set[str] = set()
    if not isinstance(state_machine, dict):
        return out
    for machine in state_machine.get("machines") or []:
        if not isinstance(machine, dict):
            continue
        for t in machine.get("transitions") or []:
            if not isinstance(t, dict):
                continue
            name = str(t.get("function") or "").strip()
            if not name or name in seen:
                continue
            seen.add(name)
            out.append({"name": name})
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


def state_vars_from_invariants(invariants: object) -> list[StateVar]:
    """Integer state variables named by the accessors in p2 invariant expressions."""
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
) -> tuple[ProtocolModel, ModelSources]:
    """Assemble the transition system from the p2/p1 artifacts.

    Every ingredient is optional: a missing artifact narrows the model rather
    than failing the phase, and what was missing is recorded so a thin model is
    readable as "the upstream producer did not run" instead of "the target has
    no surface".
    """
    functions = actions_from_attack_surface(attack_surface)
    known = {f["name"] for f in functions}
    functions += [f for f in actions_from_state_machine(state_machine)
                  if f["name"] not in known]
    state_vars = state_vars_from_state_machine(state_machine)
    declared = {v.name for v in state_vars}
    state_vars += [v for v in state_vars_from_invariants(invariants)
                   if v.name not in declared]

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
    )
    properties = dedup_properties(
        property_library(model)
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
            path.write_text(text)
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

    tool = available_checker()
    status = "run"
    skipped_reason = ""
    if skip_tools:
        status = "skipped"
        skipped_reason = "checker run skipped (--skip-tools)"
    elif tool is None:
        status = "skipped"
        skipped_reason = (
            "no model checker (quint / apalache-mc / tlc) on PATH: the model, "
            "the temporal properties and the keyless reachability verdicts were "
            "produced, the checker run was not. Absent verdicts are UNKNOWN, "
            "not clean. Install quint with `npm install -g @informalsystems/quint`"
        )

    leads = ctl.permanent_lock_leads(reports)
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
            "reachabilityRun": sum(1 for r in reports if r.status == "run"),
            "permanentLockLeads": len(leads),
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
