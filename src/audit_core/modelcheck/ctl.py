"""CTL reachability — AG(EF exit) for the permanent-lock / funds-recoverable class (#3363).

``modelcheck.properties`` states no-permanent-lock and funds-recoverable as **LTL
liveness**::

    no_permanent_lock:  always(is_locked implies eventually(can_unlock))
    funds_recoverable:  always((balance > 0) implies eventually(can_withdraw))

``eventually`` is only meaningful under a **fairness assumption** — that the
unlock/withdraw action eventually gets scheduled. On-chain, whether anybody calls
it depends on an off-chain actor, so pure LTL liveness folds an environment
assumption into what should be a code property. The bug that hides behind it is a
state whose escape guard is **permanently unsatisfiable**: the action is enabled
in the sense that it exists, fairness says it is "eventually taken", and the
checker never notices that the state it leads to is the *same* state.

The fairness-independent form is CTL reachability: ``AG(is_locked implies EF
can_unlock)``, meaning "from every reachable locked state, a path to unlock
*exists*". That separates *it will happen* (needs fairness) from *it can happen*
(pure reachability, a property of the code). TLA+ and Quint are linear-time and
cannot express ``EF`` at all, so this is not something the checker-backed track
can answer even when a binary is installed.

It does not need one. ``logic.reachability`` (#2096) asks Logos to explore a graph
exhaustively and returns a **witness path when reachable or
a proof of unreachability when no path exists**. Pointing it at the state machine
``state_machine_analysis`` already extracts — instead of at a call/capability
graph — is the whole of the ``EF`` half, and the ``AG`` half is quantifying it
over every reachable state. So this pass needs no checker binary, only the Logos
package: the cheap complement to the tool-gated LTL liveness, emitted **beside** it
rather than instead of it, because the two answer different questions.

Two conservative choices keep it from crying wolf:

* A transition the extractor recorded with no ``fromState`` fires from anywhere,
  so it is modelled as an edge out of *every* member state. That adds escape
  routes, never removes them, so it can only suppress a permanent-lock report.
* When no escape target can be named at all, the pass reports ``skipped`` with a
  reason rather than flagging every state. "empty != clean" cuts both ways: a
  machine we could not orient is UNKNOWN, not locked.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from audit_core.logic.logos import LogosUnavailable
from audit_core.logic.reachability import is_reachable

#: Name fragments that mark a state as a *legitimate end or escape* of the
#: lifecycle: value is released, or the machine has completed. Checked BEFORE the
#: lock hints, which is what keeps "Unlocked" (which contains "lock") an exit.
EXIT_HINTS: tuple[str, ...] = (
    "withdraw", "complet", "settl", "fulfil", "close", "resolv", "refund",
    "cancel", "finali", "unlock", "releas", "redeem", "claim", "exit",
    "execut", "matur", "repaid", "repay", "terminat", "success", "done",
    "unpaus", "reclaim", "liquidat",
)

#: Name fragments that mark a state as a lock/freeze — the states
#: ``no_permanent_lock`` is about.
LOCK_HINTS: tuple[str, ...] = (
    "paus", "lock", "frozen", "freez", "halt", "stopp", "suspend", "disabl",
    "emergency", "blocked", "stuck", "dispute",
)

#: Function-name fragments that make an outgoing transition read as *the escape
#: action*. Used only by :func:`fairness_discharges`, which models what an LTL
#: liveness check concludes when it is allowed to assume the action is scheduled.
ESCAPE_ACTION_HINTS: tuple[str, ...] = (
    "unlock", "unpause", "resume", "withdraw", "release", "claim", "redeem",
    "refund", "cancel", "exit", "settle", "finalize", "finalise", "resolve",
    "recover", "rescue", "escape", "sweep",
)


def _hit(name: str, hints: tuple[str, ...]) -> bool:
    low = name.lower()
    return any(h in low for h in hints)


def is_exit_name(name: str) -> bool:
    """Whether *name* reads as a legitimate completion / escape state."""
    return _hit(name, EXIT_HINTS)


def is_lock_name(name: str) -> bool:
    """Whether *name* reads as a lock / freeze state (and is not an exit)."""
    return not is_exit_name(name) and _hit(name, LOCK_HINTS)


# ---------------------------------------------------------------------------
# The finite state machine, as this pass sees it
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Fsm:
    """A transition system lifted out of one ``state-machine-analysis`` machine.

    ``edges`` are ``(src, dst, action)`` triples. ``wildcard`` holds the
    transitions the extractor recorded with no source state: they fire from
    anywhere, so :meth:`adjacency` expands each into an edge out of every member.
    """

    name: str
    states: tuple[str, ...] = ()
    edges: tuple[tuple[str, str, str], ...] = ()
    wildcard: tuple[tuple[str, str], ...] = ()  # (dst, action)
    entry: str = ""
    declared_terminals: tuple[str, ...] = ()

    def adjacency(self) -> dict[str, set[str]]:
        """The successor map, with every wildcard transition expanded."""
        adj: dict[str, set[str]] = {s: set() for s in self.states}
        for src, dst, _action in self.edges:
            adj.setdefault(src, set()).add(dst)
            adj.setdefault(dst, set())
        for dst, _action in self.wildcard:
            adj.setdefault(dst, set())
            for src in adj:
                adj[src].add(dst)
        return adj

    def actions_from(self, state: str) -> tuple[str, ...]:
        """Every action name enabled in *state* (wildcards included)."""
        out = [a for src, _dst, a in self.edges if src == state and a]
        out += [a for _dst, a in self.wildcard if a]
        return tuple(out)


def fsm_from_machine(machine: object) -> Fsm | None:
    """Lift one ``state-machine-analysis.json`` machine into an :class:`Fsm`.

    Returns ``None`` for anything unusable (not a mapping, no states), because a
    malformed upstream artifact must no-op rather than take the phase down.
    """
    if not isinstance(machine, dict):
        return None
    states = tuple(
        str(s) for s in (machine.get("enumMembers") or []) if isinstance(s, str)
    )
    edges: list[tuple[str, str, str]] = []
    wildcard: list[tuple[str, str]] = []
    for t in machine.get("transitions") or []:
        if not isinstance(t, dict):
            continue
        dst = str(t.get("toState") or "")
        if not dst:
            continue
        action = str(t.get("function") or "")
        src = str(t.get("fromState") or "")
        if src:
            edges.append((src, dst, action))
        else:
            wildcard.append((dst, action))
    if not states:
        seen: list[str] = []
        for src, dst, _a in edges:
            for s in (src, dst):
                if s not in seen:
                    seen.append(s)
        for dst, _a in wildcard:
            if dst not in seen:
                seen.append(dst)
        states = tuple(seen)
    if not states:
        return None
    entry = str(machine.get("entryState") or "") or states[0]
    terminals = tuple(
        str(s) for s in (machine.get("terminalStates") or []) if isinstance(s, str)
    )
    name = str(machine.get("enumName") or machine.get("contract") or "Machine")
    return Fsm(
        name=name, states=states, edges=tuple(edges), wildcard=tuple(wildcard),
        entry=entry, declared_terminals=terminals,
    )


# ---------------------------------------------------------------------------
# The AG(EF target) quantification
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class EscapeVerdict:
    """Whether one reachable state can still reach the escape set.

    ``fairnessDischarges`` records what the LTL formulation concludes about the
    same state: an escape-shaped action is *enabled* here, so a liveness check
    that may assume the action is scheduled treats the property as satisfied.
    A state with ``escapable=False`` and ``fairnessDischarges=True`` is exactly
    the bug this pass exists to catch.
    """

    state: str
    escapable: bool
    witness: tuple[str, ...] = ()
    fairness_discharges: bool = False

    def to_dict(self) -> dict:
        d: dict = {"state": self.state, "escapable": self.escapable}
        if self.escapable:
            d["witness"] = list(self.witness)
        else:
            d["proof"] = (
                "no path in the extracted transition graph leaves this state "
                "for any escape state"
            )
            d["fairnessDischarges"] = self.fairness_discharges
        return d


#: What every verdict in this module is, and is not, decided over. (#3512)
#:
#: The model is a graph over state NAMES. It has no balance term, no arithmetic
#: and no revert semantics, so a transition that exists in the graph is modelled
#: as taken even when it always reverts. On one target the real permanent lock
#: was not a missing edge — the edge exists and is taken, and the transition
#: underflows under checked arithmetic and reverts forever, bricking the market.
#: A revert-based lock is invisible to a name graph by construction. That is a
#: fine limitation to have; issuing an unqualified `escapable: true` beside it is
#: not, because that reads as evidence AGAINST a permanent-lock finding.
MODEL_SCOPE_CAVEAT = (
    "decided over the CONTROL GRAPH only: a transition present in the graph is "
    "modelled as taken, so a transition that always reverts (an arithmetic "
    "underflow, a require that can never pass) is invisible here. This model "
    "carries no balance term and no arithmetic, so it cannot decide value "
    "recovery -- only whether an exit-named state is reachable"
)


@dataclass(frozen=True, slots=True)
class ReachabilityReport:
    """The ``AG(EF target)`` verdict for one property over one machine."""

    machine: str
    property_name: str
    formula: str
    entry: str = ""
    sources: tuple[str, ...] = ()   # the states quantified over
    targets: tuple[str, ...] = ()   # the escape set
    verdicts: tuple[EscapeVerdict, ...] = ()
    status: str = "run"             # run | skipped
    skipped_reason: str = ""
    #: Terminal states left OUT of the lock set only because their name reads as
    #: a completion. Not decided either way. (#3512)
    undecided_terminals: tuple[str, ...] = ()

    def permanent_locks(self) -> tuple[EscapeVerdict, ...]:
        return tuple(v for v in self.verdicts if not v.escapable)

    def holds(self) -> bool:
        """True only when the pass ran AND every quantified state can escape."""
        return self.status == "run" and not self.permanent_locks()

    def to_dict(self) -> dict:
        d: dict = {
            "machine": self.machine,
            "property": self.property_name,
            "formula": self.formula,
            "status": self.status,
            "entry": self.entry,
            "sources": list(self.sources),
            "targets": list(self.targets),
            "verdicts": [v.to_dict() for v in self.verdicts],
            "permanentLocks": [v.state for v in self.permanent_locks()],
            # Every verdict here is control-graph reachability. `decides` names
            # what was actually established, so `funds_recoverable` is never
            # read as a statement about funds. (#3512)
            "decides": "exit_state_reachable_in_control_graph",
            "modelScope": "control-graph",
            "guardUnmodelled": True,
            "scopeCaveat": MODEL_SCOPE_CAVEAT,
        }
        if self.skipped_reason:
            d["skippedReason"] = self.skipped_reason
        if self.undecided_terminals:
            d["undecidedTerminals"] = list(self.undecided_terminals)
            d["undecidedReason"] = (
                "these terminal states were left out of the lock set because "
                "their NAME reads as a completion. Nothing verified that they "
                "are one, and a trap whose name sounds like an outcome "
                "('matured', 'settled') is exactly the shape this misses"
            )
        return d


def ctl_formula(is_locked: str, can_escape: str) -> str:
    """The CTL form ``AG(is_locked implies EF can_escape)``.

    Emitted beside the LTL formula from ``modelcheck.properties`` so a reader can
    see both questions stated: "will it escape (given fairness)" and "can it
    escape at all".
    """
    return f"AG({is_locked} implies EF {can_escape})"


def reachable_states(fsm: Fsm) -> tuple[str, ...]:
    """The states reachable from ``fsm.entry``, in declaration order.

    Uses the same least-fixed-point engine the access-control query uses, so
    there is one reachability implementation rather than a second one here.
    """
    adj = fsm.adjacency()
    if not fsm.entry:
        return fsm.states
    return tuple(
        s for s in fsm.states
        if s == fsm.entry or is_reachable(adj, fsm.entry, s).reachable
    )


def fairness_discharges(fsm: Fsm, state: str) -> bool:
    """Whether an escape-shaped action is *enabled* in *state*.

    This is the LTL reading, reproduced so the difference is visible rather than
    argued: under a fairness assumption ``eventually(can_unlock)`` is discharged
    the moment the unlock action is schedulable, no matter where it leads. A
    ``retryUnlock`` transition that loops back onto the locked state satisfies
    this and still never escapes.
    """
    return any(_hit(a, ESCAPE_ACTION_HINTS) for a in fsm.actions_from(state))


def escape_analysis(
    fsm: Fsm, sources: tuple[str, ...], targets: tuple[str, ...],
) -> tuple[EscapeVerdict, ...]:
    """``EF target`` from each source: witness when reachable, proof when not.

    The shortest witness across the target set is kept, so a lead points at the
    nearest escape rather than an arbitrary one.
    """
    adj = fsm.adjacency()
    target_set = set(targets)
    out: list[EscapeVerdict] = []
    for src in sources:
        if src in target_set:
            out.append(EscapeVerdict(src, True, (src,)))
            continue
        best: tuple[str, ...] = ()
        for tgt in targets:
            result = is_reachable(adj, src, tgt)
            if result.reachable and (not best or len(result.witness) < len(best)):
                best = result.witness
        if best:
            out.append(EscapeVerdict(src, True, best))
        else:
            out.append(EscapeVerdict(
                src, False, (), fairness_discharges=fairness_discharges(fsm, src),
            ))
    return tuple(out)


def check_no_permanent_lock(fsm: Fsm) -> ReachabilityReport:
    """``AG(is_locked implies EF not is_locked)`` over *fsm*.

    The lock set is the lock-named states plus every terminal state that is not a
    named completion: a state you can enter and never leave is a permanent lock
    unless its name says the lifecycle is meant to end there.
    """
    reachable = reachable_states(fsm)

    def _lock_like(state: str) -> bool:
        return (
            is_lock_name(state)
            or (state in fsm.declared_terminals and not is_exit_name(state))
        )

    locks = tuple(s for s in reachable if _lock_like(s))
    # A terminal state kept out of the lock set ONLY because its name reads as a
    # completion is not decided, it is assumed. Deciding a liveness question by
    # state naming is how `matured` — the trap on one target, where the matured
    # branch underflows and reverts forever — was excluded from examination with
    # "every terminal state reads as a completion". Report them. (#3512)
    undecided = tuple(
        s for s in reachable
        if s in fsm.declared_terminals and is_exit_name(s) and not is_lock_name(s)
    )
    # The escape set is the complement of the lock set over the WHOLE machine,
    # not just the lock-named states. Computing it as "not lock-named" left a
    # terminal dead end in its own escape set, so a state you can enter and never
    # leave reported as escapable because it could reach itself.
    escapes = tuple(s for s in fsm.states if not _lock_like(s))
    formula = ctl_formula("is_locked", "not is_locked")
    if not locks:
        return ReachabilityReport(
            machine=fsm.name, property_name="no_permanent_lock", formula=formula,
            entry=fsm.entry, targets=escapes, status="skipped",
            undecided_terminals=undecided,
            skipped_reason=(
                "no reachable lock state in this machine: no state name reads "
                "as a pause/freeze and every terminal state reads as a "
                "completion, so there is nothing to quantify over"
                + (
                    f". {len(undecided)} terminal state(s) were classified as a "
                    f"completion by NAME alone ({', '.join(undecided)}) and are "
                    f"undecided, not cleared"
                    if undecided else ""
                )
            ),
        )
    if not escapes:
        return ReachabilityReport(
            machine=fsm.name, property_name="no_permanent_lock", formula=formula,
            entry=fsm.entry, sources=locks, status="skipped",
            undecided_terminals=undecided,
            skipped_reason=(
                "every state in this machine reads as a lock state, so the "
                "escape set is empty and the query has no target"
            ),
        )
    return ReachabilityReport(
        machine=fsm.name, property_name="no_permanent_lock", formula=formula,
        entry=fsm.entry, sources=locks, targets=escapes,
        verdicts=escape_analysis(fsm, locks, escapes),
        undecided_terminals=undecided,
    )


def check_funds_recoverable(fsm: Fsm) -> ReachabilityReport:
    """``AG(balance > 0 implies EF can_withdraw)``, abstracted onto the machine.

    The value-releasing states are the named completion/escape states. Quantified
    over every reachable state, because value can be held in any of them.
    """
    reachable = reachable_states(fsm)
    exits = tuple(s for s in fsm.states if is_exit_name(s))
    formula = ctl_formula("balance > 0", "can_withdraw")
    if not exits:
        return ReachabilityReport(
            machine=fsm.name, property_name="funds_recoverable", formula=formula,
            entry=fsm.entry, sources=reachable, status="skipped",
            skipped_reason=(
                "no state in this machine names a value-releasing outcome "
                "(withdraw / settle / refund / cancel / close), so there is no "
                "target for the recovery query; this is UNKNOWN, not clean"
            ),
        )
    return ReachabilityReport(
        machine=fsm.name, property_name="funds_recoverable", formula=formula,
        entry=fsm.entry, sources=reachable, targets=exits,
        verdicts=escape_analysis(fsm, reachable, exits),
    )


def check_machine(machine: object) -> tuple[ReachabilityReport, ...]:
    """Both reachability properties for one state machine (``()`` when unusable)."""
    fsm = fsm_from_machine(machine)
    if fsm is None:
        return ()
    try:
        return (check_no_permanent_lock(fsm), check_funds_recoverable(fsm))
    except LogosUnavailable as error:
        return tuple(
            ReachabilityReport(machine=fsm.name, property_name=name, formula=formula, entry=fsm.entry,
                               status="skipped", skipped_reason=str(error))
            for name, formula in (
                ("no_permanent_lock", ctl_formula("is_locked", "not is_locked")),
                ("funds_recoverable", ctl_formula("balance > 0", "can_withdraw")),
            )
        )


def check_state_machines(artifact: object) -> tuple[ReachabilityReport, ...]:
    """Every reachability report for a ``state-machine-analysis.json`` payload.

    Degrades to ``()`` on an absent or malformed artifact: this is a complement
    to the checker-backed track, not a gate on it.
    """
    if not isinstance(artifact, dict):
        return ()
    machines = artifact.get("machines")
    if not isinstance(machines, list):
        return ()
    out: list[ReachabilityReport] = []
    for machine in machines:
        out.extend(check_machine(machine))
    return tuple(out)


def permanent_lock_leads(reports: tuple[ReachabilityReport, ...]) -> list[dict]:
    """The permanent-lock leads, one per (machine, state) that cannot escape.

    A lead, not a proven finding: the machine is an abstraction of the code, so
    the reviewer still has to confirm that the guard is genuinely unsatisfiable
    rather than merely unmodelled. Each carries the proof of unreachability and,
    when it applies, the note that the LTL formulation would have passed.
    """
    leads: list[dict] = []
    for report in reports:
        for verdict in report.permanent_locks():
            lead: dict[str, object] = {
                "machine": report.machine,
                "property": report.property_name,
                "formula": report.formula,
                "state": verdict.state,
                "entry": report.entry,
                "escapeStates": list(report.targets),
                "proof": (
                    "no path in the extracted transition graph leaves "
                    f"{verdict.state} for any escape state"
                ),
                "status": "lead",
            }
            if verdict.fairness_discharges:
                lead["ltlWouldPass"] = True
                lead["note"] = (
                    "an escape-shaped action is enabled in this state, so the "
                    "LTL liveness form passes under a fairness assumption while "
                    "the state can still never be left"
                )
            leads.append(lead)
    return leads


def as_quint_reachability_defs(reports: tuple[ReachabilityReport, ...]) -> str:
    """Quint ``val``s naming each reachability query, for checker corroboration.

    Quint and TLA+ are linear-time and cannot express ``EF``, so these are not the
    CTL property: they are named handles a bounded (Apalache) run can be asked to
    corroborate, plus the pure pass's own verdict recorded as a comment so the two
    can be compared instead of silently disagreeing.
    """
    lines: list[str] = []
    for report in reports:
        if report.status != "run":
            continue
        for verdict in report.verdicts:
            if verdict.escapable:
                continue
            name = _quint_ident(f"{report.property_name}_{report.machine}_{verdict.state}")
            lines.append(f"  // CTL: {report.formula}")
            lines.append(
                f"  // pure FSM pass: {verdict.state} cannot reach any escape state"
            )
            lines.append(f'  val {name} = state != "{verdict.state}"')
    return "\n".join(lines) + ("\n" if lines else "")


def reachability_invariant_names(
    reports: tuple[ReachabilityReport, ...],
) -> list[str]:
    """The invariant names :func:`as_quint_reachability_defs` emits, in order."""
    names: list[str] = []
    for report in reports:
        if report.status != "run":
            continue
        for verdict in report.verdicts:
            if not verdict.escapable:
                names.append(_quint_ident(
                    f"{report.property_name}_{report.machine}_{verdict.state}"))
    return names


def _quint_ident(name: str) -> str:
    ident = re.sub(r"\W+", "_", name).strip("_")
    if not ident:
        ident = "prop"
    if ident[0].isdigit():
        ident = "p_" + ident
    return ident
