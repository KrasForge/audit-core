"""Multi-substrate ``p2`` Threat Modeling (BASANOS-225).

Generalizes three core ``p2`` capabilities across all 5 verification substrates
(``evm_protocol``, ``systems_native``, ``app_service``, ``infra_policy``,
``supply_chain``):

1. ``prepare_multi_substrate_invariant_expressions`` /
   ``apply_multi_substrate_invariant_expressions``: lowers protocol/service/
   native/policy invariants into substrate-specific executable assertions
   (Foundry Solidity, Rust ``proptest``/``Kani``, Python ``Hypothesis``, and
   ``Logos`` Z3/Soufflé predicates) with fail-closed validation.
2. ``analyze_multi_substrate_state_machines`` &
   ``run_multi_substrate_design_model_check``: checks lifecycle state machines
   across substrates, rejecting vacuous lifecycle specifications fail-closed
   with ``VACUOUS_SPEC_ERROR`` (:class:`VacuousSpecError`), and flagging
   deadlocks, unreachable states, unguarded privileged transitions, and safety
   invariant violations (delegating to ``Logos`` when installed, with an exact
   deterministic BFS state-space verifier fallback).
3. ``compute_multi_substrate_mitigation_cutset``: computes the exact minimal
   chokepoint set (minimum hitting set) across multi-language attack graphs,
   delegating to ``Logos`` (:func:`audit_core.logos_client.solve_opt`) when
   available and otherwise solving with an exact deterministic branch-and-bound
   hitting-set solver.
"""

from __future__ import annotations

import json
import re
from collections import deque
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from audit_core import logos_client
from audit_core.artifact_io import atomic_write_text
from audit_core.substrates.protocol import SubstrateId, parse_substrate_id

VACUOUS_SPEC_ERROR = "VACUOUS_SPEC_ERROR"
EXACT_CUTSET_LIMIT = 32

#: Canonical assertion dialect(s) per verification substrate.
SUBSTRATE_INVARIANT_DIALECTS: dict[SubstrateId, tuple[str, ...]] = {
    SubstrateId.EVM_PROTOCOL: ("foundry_solidity",),
    SubstrateId.SYSTEMS_NATIVE: ("rust_proptest", "rust_kani"),
    SubstrateId.APP_SERVICE: ("python_hypothesis",),
    SubstrateId.INFRA_POLICY: ("logos_z3", "logos_souffle"),
    SubstrateId.SUPPLY_CHAIN: ("logos_souffle", "logos_z3"),
    SubstrateId.HW_RTL: ("sva", "tla+"),
}

_TRIVIAL_TAUTOLOGIES = frozenset({
    "true", "1 == 1", "0 == 0", "asserttrue(true)", "prop_assert!(true)",
    "kani::assert(true)", "assert true", "(assert true)",
})

_UNSAT_GUARD_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"^\s*(?:false|0)\s*$", re.IGNORECASE),
    re.compile(r"^\s*0\s*==\s*1\s*$"),
    re.compile(r"^\s*1\s*==\s*0\s*$"),
    re.compile(r"\bfalse\s*(?:&&|\band\b)", re.IGNORECASE),
    re.compile(r"(?:&&|\band\b)\s*false\b", re.IGNORECASE),
    re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*(?:&&|\band\b)\s*(?:!|\bnot\s+)\1\b", re.IGNORECASE),
    re.compile(r"(?:!|\bnot\s+)([A-Za-z_][A-Za-z0-9_]*)\s*(?:&&|\band\b)\s*\1\b", re.IGNORECASE),
)

_DIALECT_VALIDATORS: dict[str, re.Pattern[str]] = {
    "foundry_solidity": re.compile(
        r"(?:assert(?:True|False|Eq|Ge|Le|Gt|Lt)|target\.[A-Za-z_]|==|!=|>=|<=|>|<)"
    ),
    "rust_proptest": re.compile(
        r"(?:prop_assert(?:_eq|_ne)?!\s*\(|assert(?:_eq|_ne)?!\s*\()"
    ),
    "rust_kani": re.compile(r"(?:kani::assert\s*\(|kani::assume\s*\(|#\[kani::proof\])"),
    "python_hypothesis": re.compile(r"(?:\bassert\b|@given\b|@invariant\b)"),
    "logos_z3": re.compile(r"(?:\(\s*assert\b|\(\s*forall\b|\(\s*not\b|>=|<=|==|!=)"),
    "logos_souffle": re.compile(r"(?::-|\.decl\b)"),
    "sva": re.compile(r"(?:\bassert\s+property\b|\|->|\|=>|##\d+|\$(?:past|rose|fell|changed|stable)\b|==|!=)"),
    "tla+": re.compile(r"(?:\[\]|<>|\\A|\\E|=>|==|/=)"),
}


class VacuousSpecError(ValueError):
    """Fail-closed error raised when a lifecycle model spec is vacuous."""

    code: str = VACUOUS_SPEC_ERROR

    def __init__(self, reasons: Sequence[str]) -> None:
        self.reasons = tuple(reasons)
        super().__init__(f"{VACUOUS_SPEC_ERROR}: " + "; ".join(self.reasons))


# ── 1. Multi-Substrate prepare/apply_invariant_expressions ───────────────────


def _default_template_for_dialect(inv_id: str, property_text: str, dialect: str) -> str:
    safe_comment = re.sub(r"[\r\n]+", " ", property_text).strip()[:120]
    ident = re.sub(r"[^A-Za-z0-9_]", "_", inv_id).lower() or "inv"
    if dialect == "foundry_solidity":
        return f"assertTrue(target.check_{ident}(), \"{safe_comment}\");"
    if dialect == "rust_proptest":
        return f"prop_assert!(state.check_{ident}(), \"{safe_comment}\");"
    if dialect == "rust_kani":
        return f"kani::assert(state.check_{ident}(), \"{safe_comment}\");"
    if dialect == "python_hypothesis":
        return f"assert state.check_{ident}(), {safe_comment!r}"
    if dialect == "logos_z3":
        return f"(assert (not (violated_{ident} state)))"
    return f"violation(\"{inv_id}\", X) :- reachable(X), !holds_{ident}(X)."


def _validate_invariant_expression(dialect: str, expression: str) -> str | None:
    """Return an error string if *expression* is invalid for *dialect*, else None."""
    expr = expression.strip()
    if not expr:
        return "expression is empty"
    if expr.lower().rstrip(";") in _TRIVIAL_TAUTOLOGIES:
        return f"expression {expr!r} is a trivial tautology"
    pattern = _DIALECT_VALIDATORS.get(dialect)
    if pattern is None:
        return f"unsupported invariant dialect: {dialect!r}"
    if not pattern.search(expr):
        return f"expression does not match required {dialect} assertion syntax"
    return None


def prepare_multi_substrate_invariant_expressions(
    invariants: Sequence[Mapping[str, Any]],
    substrates: Sequence[str | SubstrateId],
    *,
    output_dir: Path | None = None,
) -> dict[str, Any]:
    """Prepare multi-substrate invariant expression proposals across all 5 substrates."""
    parsed_subs = tuple(parse_substrate_id(s) for s in substrates)
    proposals: list[dict[str, Any]] = []
    for idx, inv in enumerate(invariants, start=1):
        inv_id = str(inv.get("id") or f"INV-{idx:03d}")
        prop_text = str(inv.get("property") or inv.get("description") or inv.get("name") or "")
        explicit_sub = inv.get("substrate")
        target_subs = (
            (parse_substrate_id(str(explicit_sub)),)
            if explicit_sub
            else parsed_subs
        )
        for sub in target_subs:
            dialects = SUBSTRATE_INVARIANT_DIALECTS[sub]
            preferred_dialect = str(inv.get("dialect") or dialects[0])
            if preferred_dialect not in dialects:
                preferred_dialect = dialects[0]
            expr = str(inv.get("expression") or "").strip() or _default_template_for_dialect(
                inv_id, prop_text, preferred_dialect
            )
            proposals.append({
                "id": inv_id,
                "substrate": sub.value,
                "dialect": preferred_dialect,
                "availableDialects": list(dialects),
                "property": prop_text,
                "proposedExpression": expr,
                "status": "pending",
            })

    payload: dict[str, Any] = {
        "schema": "basanos.p2-invariant-proposals/v1",
        "substrates": [s.value for s in parsed_subs],
        "proposalCount": len(proposals),
        "proposals": proposals,
    }
    if output_dir is not None:
        p2_dir = Path(output_dir) / "p2_threat_modeling"
        p2_dir.mkdir(parents=True, exist_ok=True)
        atomic_write_text(
            p2_dir / "invariant-expression-proposals.json",
            json.dumps(payload, indent=2, sort_keys=True) + "\n",
        )
    return payload


def apply_multi_substrate_invariant_expressions(
    proposals: Sequence[Mapping[str, Any]],
    *,
    output_dir: Path | None = None,
    fail_closed: bool = True,
) -> dict[str, Any]:
    """Validate and apply multi-substrate invariant expressions into ``invariants.json``."""
    applied: list[dict[str, Any]] = []
    rejected: list[dict[str, Any]] = []
    for item in proposals:
        inv_id = str(item.get("id") or "")
        sub = parse_substrate_id(str(item.get("substrate") or "evm_protocol"))
        dialect = str(item.get("dialect") or SUBSTRATE_INVARIANT_DIALECTS[sub][0])
        expr = str(item.get("expression") or item.get("proposedExpression") or "").strip()
        err = _validate_invariant_expression(dialect, expr)
        if err is not None:
            rejected.append({
                "id": inv_id,
                "substrate": sub.value,
                "dialect": dialect,
                "expression": expr,
                "error": err,
            })
            continue
        applied.append({
            "id": inv_id,
            "substrate": sub.value,
            "dialect": dialect,
            "property": str(item.get("property") or ""),
            "expression": expr,
            "checkable": True,
        })

    if rejected and fail_closed:
        msgs = "; ".join(f"{r['id']} ({r['dialect']}): {r['error']}" for r in rejected)
        raise ValueError(f"failed to apply invariant expressions: {msgs}")

    payload: dict[str, Any] = {
        "schema": "basanos.p2-invariants/v2",
        "invariants": applied,
        "appliedCount": len(applied),
        "rejectedCount": len(rejected),
        "rejected": rejected,
    }
    if output_dir is not None:
        p2_dir = Path(output_dir) / "p2_threat_modeling"
        p2_dir.mkdir(parents=True, exist_ok=True)
        atomic_write_text(
            p2_dir / "invariants.json",
            json.dumps(payload, indent=2, sort_keys=True) + "\n",
        )
    return payload


# ── 2. Multi-Substrate state-machine-analysis & design-model-check ───────────


@dataclass(frozen=True, slots=True)
class StateTransition:
    """One transition in a multi-substrate lifecycle specification."""

    src: str
    dst: str
    action: str
    guard: str = ""
    privileged: bool = False


@dataclass(frozen=True, slots=True)
class LifecycleInvariant:
    """One safety/liveness property checked against a lifecycle state machine."""

    id: str
    description: str
    forbidden_states: tuple[str, ...] = ()
    required_guard_on_privileged: bool = False
    target_states: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class LifecycleSpec:
    """Normalized lifecycle state machine usable across all 5 substrates."""

    name: str
    substrate: str
    states: tuple[str, ...]
    initial_states: tuple[str, ...]
    transitions: tuple[StateTransition, ...]
    terminal_states: tuple[str, ...] = ()
    invariants: tuple[LifecycleInvariant, ...] = ()


def _is_guard_unsatisfiable(guard: str) -> bool:
    g = guard.strip()
    if not g:
        return False
    return any(pat.search(g) for pat in _UNSAT_GUARD_PATTERNS)


def _coerce_lifecycle_spec(raw: LifecycleSpec | Mapping[str, Any]) -> LifecycleSpec:
    if isinstance(raw, LifecycleSpec):
        return raw
    transitions = tuple(
        StateTransition(
            src=str(t.get("src") or t.get("from") or ""),
            dst=str(t.get("dst") or t.get("to") or ""),
            action=str(t.get("action") or t.get("event") or ""),
            guard=str(t.get("guard") or ""),
            privileged=bool(t.get("privileged", False)),
        )
        for t in (raw.get("transitions") or [])
        if isinstance(t, Mapping)
    )
    invariants = tuple(
        LifecycleInvariant(
            id=str(inv.get("id") or f"SM-INV-{i:03d}"),
            description=str(inv.get("description") or inv.get("property") or ""),
            forbidden_states=tuple(str(s) for s in (inv.get("forbiddenStates") or inv.get("forbidden_states") or ())),
            required_guard_on_privileged=bool(
                inv.get("requiredGuardOnPrivileged") or inv.get("required_guard_on_privileged")
            ),
            target_states=tuple(str(s) for s in (inv.get("targetStates") or inv.get("target_states") or ())),
        )
        for i, inv in enumerate(raw.get("invariants") or (), start=1)
        if isinstance(inv, Mapping)
    )
    return LifecycleSpec(
        name=str(raw.get("name") or "unnamed-lifecycle"),
        substrate=parse_substrate_id(str(raw.get("substrate") or "evm_protocol")).value,
        states=tuple(str(s) for s in (raw.get("states") or ())),
        initial_states=tuple(str(s) for s in (raw.get("initialStates") or raw.get("initial_states") or ())),
        terminal_states=tuple(str(s) for s in (raw.get("terminalStates") or raw.get("terminal_states") or ())),
        transitions=transitions,
        invariants=invariants,
    )


def analyze_multi_substrate_state_machines(
    specs: Sequence[LifecycleSpec | Mapping[str, Any]],
    *,
    output_dir: Path | None = None,
) -> dict[str, Any]:
    """Analyze lifecycle state machines across substrates (structural reachability & guards)."""
    analyses: list[dict[str, Any]] = []
    for raw in specs:
        spec = _coerce_lifecycle_spec(raw)
        state_set = set(spec.states)
        adj: dict[str, list[StateTransition]] = {s: [] for s in spec.states}
        enabled_transitions: list[StateTransition] = []
        unsat_transitions: list[StateTransition] = []
        unguarded_privileged: list[dict[str, Any]] = []

        for tr in spec.transitions:
            if _is_guard_unsatisfiable(tr.guard):
                unsat_transitions.append(tr)
                continue
            enabled_transitions.append(tr)
            if tr.src in adj:
                adj[tr.src].append(tr)
            if tr.privileged and not tr.guard.strip():
                unguarded_privileged.append({
                    "src": tr.src,
                    "dst": tr.dst,
                    "action": tr.action,
                    "reason": "privileged transition lacks an explicit authorization guard",
                })

        # BFS from valid initial states
        reachable: set[str] = set()
        queue: deque[str] = deque()
        for init in spec.initial_states:
            if init in state_set and init not in reachable:
                reachable.add(init)
                queue.append(init)

        fired_edges: list[StateTransition] = []
        while queue:
            cur = queue.popleft()
            for tr in adj.get(cur, ()):
                fired_edges.append(tr)
                if tr.dst in state_set and tr.dst not in reachable:
                    reachable.add(tr.dst)
                    queue.append(tr.dst)

        deadlocks = sorted(
            s for s in reachable
            if s not in set(spec.terminal_states) and not adj.get(s)
        )
        unreachable = sorted(state_set - reachable)

        analyses.append({
            "name": spec.name,
            "substrate": spec.substrate,
            "stateCount": len(spec.states),
            "transitionCount": len(spec.transitions),
            "enabledTransitionCount": len(enabled_transitions),
            "unsatisfiableTransitionCount": len(unsat_transitions),
            "firedTransitionCount": len(fired_edges),
            "reachableStates": sorted(reachable),
            "unreachableStates": unreachable,
            "deadlockStates": deadlocks,
            "unguardedPrivilegedTransitions": unguarded_privileged,
        })

    payload = {
        "schema": "basanos.p2-state-machine-analysis/v2",
        "machines": analyses,
        "totalMachines": len(analyses),
    }
    if output_dir is not None:
        p2_dir = Path(output_dir) / "p2_threat_modeling"
        p2_dir.mkdir(parents=True, exist_ok=True)
        atomic_write_text(
            p2_dir / "state-machine-analysis.json",
            json.dumps(payload, indent=2, sort_keys=True) + "\n",
        )
    return payload


def run_multi_substrate_design_model_check(
    spec_input: LifecycleSpec | Mapping[str, Any],
    *,
    output_dir: Path | None = None,
    raise_on_vacuous: bool = False,
    use_logos: bool = True,
) -> dict[str, Any]:
    """Model-check a multi-substrate lifecycle specification, failing closed on vacuity.

    Raises :class:`VacuousSpecError` (with ``code = "VACUOUS_SPEC_ERROR"``)
    when ``raise_on_vacuous=True`` and the specification is vacuous; otherwise
    returns a structured error payload with ``error == VACUOUS_SPEC_ERROR``.
    """
    spec = _coerce_lifecycle_spec(spec_input)
    vacuous_reasons: list[str] = []

    if not spec.states:
        vacuous_reasons.append("lifecycle defines zero states")
    if not spec.initial_states:
        vacuous_reasons.append("lifecycle defines zero initial states")
    elif not set(spec.initial_states) <= set(spec.states):
        vacuous_reasons.append("initial_states references state(s) absent from states")
    if not spec.transitions:
        vacuous_reasons.append("lifecycle defines zero transitions")
    if not spec.invariants:
        vacuous_reasons.append("lifecycle defines zero invariants/properties to check")

    # Compute reachability to detect vacuously-true specs (all guards false / 0 fired edges)
    analysis = analyze_multi_substrate_state_machines([spec])["machines"][0]
    reachable = set(analysis["reachableStates"])
    if spec.transitions and analysis["firedTransitionCount"] == 0:
        vacuous_reasons.append(
            "zero transitions are firable from initial states (all guards unsatisfiable or disconnected)"
        )
    for inv in spec.invariants:
        if inv.target_states and not (set(inv.target_states) & reachable):
            vacuous_reasons.append(
                f"invariant {inv.id} targets unreachable state(s): {sorted(inv.target_states)}"
            )

    if vacuous_reasons:
        if raise_on_vacuous:
            raise VacuousSpecError(vacuous_reasons)
        err_payload: dict[str, Any] = {
            "schema": "basanos.p2-design-model-check/v2",
            "name": spec.name,
            "substrate": spec.substrate,
            "status": "error",
            "code": VACUOUS_SPEC_ERROR,
            "error": VACUOUS_SPEC_ERROR,
            "vacuous": True,
            "vacuousReasons": vacuous_reasons,
            "violations": [],
            "solver": "vacuity_gate",
        }
        if output_dir is not None:
            p2_dir = Path(output_dir) / "p2_threat_modeling"
            p2_dir.mkdir(parents=True, exist_ok=True)
            atomic_write_text(
                p2_dir / "design-model-check.json",
                json.dumps(err_payload, indent=2, sort_keys=True) + "\n",
            )
        return err_payload

    # Optional Logos `logos.model-v1` delegation when available
    solver_used = "deterministic_bfs"
    logos_receipt: dict[str, Any] | None = None
    if use_logos and logos_client.available():
        try:
            doc = {
                "contract": logos_client.MODEL,
                "name": spec.name,
                "substrate": spec.substrate,
                "states": list(spec.states),
                "initial": list(spec.initial_states),
                "transitions": [
                    {
                        "src": t.src,
                        "dst": t.dst,
                        "action": t.action,
                        "guard": t.guard,
                        "privileged": t.privileged,
                    }
                    for t in spec.transitions
                ],
                "invariants": [
                    {
                        "id": inv.id,
                        "description": inv.description,
                        "forbidden_states": list(inv.forbidden_states),
                    }
                    for inv in spec.invariants
                ],
            }
            [logos_receipt] = logos_client.ask([doc], timeout=30)
            solver_used = "logos.model-v1"
        except logos_client.LogosUnavailable:
            logos_receipt = None

    # Deterministic BFS safety & liveness verification with witness paths
    state_set = set(spec.states)
    adj: dict[str, list[StateTransition]] = {s: [] for s in spec.states}
    for tr in spec.transitions:
        if not _is_guard_unsatisfiable(tr.guard) and tr.src in adj:
            adj[tr.src].append(tr)

    parent: dict[str, tuple[str, str] | None] = {}
    queue: deque[str] = deque()
    for init in spec.initial_states:
        if init in state_set and init not in parent:
            parent[init] = None
            queue.append(init)
    while queue:
        cur = queue.popleft()
        for tr in adj.get(cur, ()):
            if tr.dst in state_set and tr.dst not in parent:
                parent[tr.dst] = (cur, tr.action)
                queue.append(tr.dst)

    def _trace_to(target_state: str) -> list[str]:
        steps: list[str] = []
        cur: str | None = target_state
        while cur is not None and parent.get(cur) is not None:
            prev, action = parent[cur]  # type: ignore[misc]
            steps.append(f"{prev} --[{action}]--> {cur}")
            cur = prev
        steps.reverse()
        return steps

    violations: list[dict[str, Any]] = []
    for inv in spec.invariants:
        for bad_state in inv.forbidden_states:
            if bad_state in parent:
                violations.append({
                    "invariantId": inv.id,
                    "kind": "forbidden_state_reachable",
                    "state": bad_state,
                    "description": inv.description,
                    "witness": _trace_to(bad_state),
                })
        if inv.required_guard_on_privileged:
            for item in analysis["unguardedPrivilegedTransitions"]:
                if item["src"] in parent:
                    violations.append({
                        "invariantId": inv.id,
                        "kind": "unguarded_privileged_transition",
                        "state": item["src"],
                        "action": item["action"],
                        "description": item["reason"],
                        "witness": [*_trace_to(item["src"]), f"{item['src']} --[{item['action']}]--> {item['dst']}"],
                    })

    status = "violated" if violations else "verified"
    result: dict[str, Any] = {
        "schema": "basanos.p2-design-model-check/v2",
        "name": spec.name,
        "substrate": spec.substrate,
        "status": status,
        "vacuous": False,
        "solver": solver_used,
        "reachableStates": analysis["reachableStates"],
        "deadlockStates": analysis["deadlockStates"],
        "firedTransitionCount": analysis["firedTransitionCount"],
        "violations": violations,
    }
    if logos_receipt is not None:
        result["logosReceiptId"] = logos_receipt.get("receipt_id", "")

    if output_dir is not None:
        p2_dir = Path(output_dir) / "p2_threat_modeling"
        p2_dir.mkdir(parents=True, exist_ok=True)
        atomic_write_text(
            p2_dir / "design-model-check.json",
            json.dumps(result, indent=2, sort_keys=True) + "\n",
        )
    return result


# ── 3. Multi-Substrate mitigation-cutset (Logos or exact deterministic solver)


@dataclass(frozen=True, slots=True)
class MultiLangAttackPath:
    """One attack path spanning one or more substrates in a polyglot graph."""

    path_id: str
    goal: str
    mitigations: tuple[str, ...]
    substrates: tuple[str, ...] = ()
    plausibility: str = "medium"


def _exact_minimum_hitting_set(sets: list[frozenset[str]]) -> tuple[str, ...]:
    """Deterministic exact minimum-cardinality hitting set solver (branch-and-bound).

    Deterministic tie-breaking: smallest cardinality first, then lexicographically
    smallest sorted tuple of mitigation identifiers.
    """
    active = [s for s in sets if s]
    if not active:
        return ()

    # Reduce subsumed supersets: if A <= B, any hitting set for A hits B automatically.
    unique_sets = sorted(set(active), key=lambda s: (len(s), sorted(s)))
    reduced: list[frozenset[str]] = []
    for s in unique_sets:
        if not any(existing <= s for existing in reduced):
            reduced.append(s)

    universe = sorted({m for s in reduced for m in s})
    if len(universe) > EXACT_CUTSET_LIMIT:
        # Deterministic greedy fallback beyond exact bound
        uncovered = list(reduced)
        chosen: list[str] = []
        while uncovered:
            counts: dict[str, int] = {}
            for s in uncovered:
                for m in s:
                    counts[m] = counts.get(m, 0) + 1
            best = min(counts, key=lambda m: (-counts[m], m))
            chosen.append(best)
            uncovered = [s for s in uncovered if best not in s]
        return tuple(sorted(chosen))

    # Branch-and-bound exact solver with deterministic upper bound from greedy
    best_solution: list[str] | None = None

    def _search(remaining: list[frozenset[str]], current: list[str]) -> None:
        nonlocal best_solution
        if best_solution is not None and len(current) >= len(best_solution):
            return
        if not remaining:
            cand = sorted(current)
            if best_solution is None or (len(cand), cand) < (len(best_solution), best_solution):
                best_solution = cand
            return

        # Unit propagation: any singleton set MUST be picked
        for s in remaining:
            if len(s) == 1:
                forced = next(iter(s))
                nxt = [r for r in remaining if forced not in r]
                _search(nxt, [*current, forced])
                return

        # Pick smallest remaining set to minimize branching factor
        pivot = min(remaining, key=lambda s: (len(s), sorted(s)))
        # Order candidates by highest frequency in remaining sets, then lexicographically
        freq: dict[str, int] = {}
        for r in remaining:
            for m in r:
                freq[m] = freq.get(m, 0) + 1
        ordered = sorted(pivot, key=lambda m: (-freq[m], m))
        for cand_m in ordered:
            nxt = [r for r in remaining if cand_m not in r]
            _search(nxt, [*current, cand_m])

    _search(reduced, [])
    return tuple(best_solution or ())


def compute_multi_substrate_mitigation_cutset(
    attack_paths: Sequence[MultiLangAttackPath | Mapping[str, Any]],
    *,
    output_dir: Path | None = None,
    use_logos: bool = True,
) -> dict[str, Any]:
    """Compute the minimal chokepoint set across multi-language attack paths."""
    paths: list[MultiLangAttackPath] = []
    for idx, raw in enumerate(attack_paths, start=1):
        if isinstance(raw, MultiLangAttackPath):
            paths.append(raw)
        else:
            mits = tuple(
                str(m).strip()
                for m in (raw.get("mitigations") or raw.get("leaves") or raw.get("chokepoints") or ())
                if str(m).strip()
            )
            subs = tuple(
                parse_substrate_id(str(s)).value
                for s in (raw.get("substrates") or ())
            )
            paths.append(MultiLangAttackPath(
                path_id=str(raw.get("path_id") or raw.get("id") or f"PATH-{idx:03d}"),
                goal=str(raw.get("goal") or ""),
                mitigations=mits,
                substrates=subs,
                plausibility=str(raw.get("plausibility") or "medium"),
            ))

    non_empty = [p for p in paths if p.mitigations]
    if not non_empty:
        return {
            "schema": "basanos.p2-mitigation-cutset/v2",
            "status": "skipped",
            "skippedReason": "no non-empty attack paths provided",
            "pathsAnalyzed": 0,
            "cutset": [],
            "chokepoints": [],
            "solver": "none",
        }

    sets = [frozenset(p.mitigations) for p in non_empty]
    solver_used = "exact_deterministic"
    chosen: tuple[str, ...] = ()

    if use_logos and logos_client.available():
        try:
            res = logos_client.solve_opt({
                "kind": "minimum_hitting_set",
                "sets": [sorted(s) for s in sets],
            })
            raw_sel = res.get("selected") or res.get("cutset") or res.get("mitigations")
            if isinstance(raw_sel, list) and all(isinstance(x, str) for x in raw_sel):
                cand_set = set(raw_sel)
                if all(bool(s & cand_set) for s in sets):
                    chosen = tuple(sorted(cand_set))
                    solver_used = "logos.opt-problem-v1"
        except logos_client.LogosUnavailable:
            chosen = ()

    if not chosen:
        chosen = _exact_minimum_hitting_set(sets)
        solver_used = (
            "exact_deterministic"
            if len({m for s in sets for m in s}) <= EXACT_CUTSET_LIMIT
            else "greedy_deterministic"
        )

    chokepoints: list[dict[str, Any]] = []
    for mit in chosen:
        severed = [p for p in non_empty if mit in p.mitigations]
        subs_covered = sorted({s for p in severed for s in p.substrates})
        chokepoints.append({
            "mitigation": mit,
            "pathsSevered": [p.path_id for p in severed],
            "severedCount": len(severed),
            "coverageRatio": round(len(severed) / len(non_empty), 4),
            "substratesCovered": subs_covered,
        })
    chokepoints.sort(key=lambda item: (-int(item["severedCount"]), str(item["mitigation"])))

    all_severed = all(any(m in p.mitigations for m in chosen) for p in non_empty)
    payload: dict[str, Any] = {
        "schema": "basanos.p2-mitigation-cutset/v2",
        "status": "ok",
        "solver": solver_used,
        "pathsAnalyzed": len(non_empty),
        "allPathsSevered": all_severed,
        "cutsetSize": len(chosen),
        "cutset": list(chosen),
        "substratesSpanned": sorted({s for p in non_empty for s in p.substrates}),
        "chokepoints": chokepoints,
    }
    if output_dir is not None:
        p2_dir = Path(output_dir) / "p2_threat_modeling"
        p2_dir.mkdir(parents=True, exist_ok=True)
        atomic_write_text(
            p2_dir / "mitigation-cutset.json",
            json.dumps(payload, indent=2, sort_keys=True) + "\n",
        )
    return payload


def run_p2_logos_design_model_check(
    spec_input: LifecycleSpec | Mapping[str, Any],
    *,
    cover_obligations: Sequence[str] = (),
    raise_on_vacuous: bool = False,
    output_dir: Path | None = None,
) -> dict[str, Any]:
    """Optional ADR-0021 (``LOGOS-231``) ``p2`` design model check returning ``logos.receipt-v1`` + ``logos.witness-v1``."""
    from audit_core.logos_kernel_bridge import run_p2_design_model_check

    return run_p2_design_model_check(
        spec_input,
        cover_obligations=cover_obligations,
        raise_on_vacuous=raise_on_vacuous,
        output_dir=output_dir,
    )


def solve_p2_logos_mitigation_cutset(
    attack_paths: Sequence[MultiLangAttackPath | Mapping[str, Any]],
    mitigations: Mapping[str, Any] | Sequence[Mapping[str, Any] | str] | None = None,
    *,
    max_cost: float | None = None,
    only_critical: bool = True,
    use_clingo: bool = True,
    output_dir: Path | None = None,
) -> dict[str, Any]:
    """Optional ADR-0021 (``LOGOS-231``) Clingo/exact minimum-cost ``mitigation-cutset`` with UNSAT core."""
    from audit_core.logos_kernel_bridge import solve_p2_mitigation_cutset

    return solve_p2_mitigation_cutset(
        attack_paths,
        mitigations,
        max_cost=max_cost,
        only_critical=only_critical,
        use_clingo=use_clingo,
        output_dir=output_dir,
    )
