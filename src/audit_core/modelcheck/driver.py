"""The model checker of the design track, which is Logos (#2082, AUDIT-210).

A reconstructed state machine is a finite transition system over state names, so
it becomes a ``logos.model-v1`` without loss. Logos explores it and answers two
things: whether a state other than a completion has no way on, and, for each state
:mod:`~audit_core.modelcheck.ctl` quantified over, whether an exit stays possible.
The second repeats a verdict that ``ctl`` reached by itself, with an independent
engine, so a disagreement means that one of the two is wrong and is reported.

The Quint and TLA+ texts are still written for a reader who wants to go on from
there. Nothing here runs them: most of their predicates are uninterpreted, and
the checker used to answer such a module with a parse error. (#3641)
"""

from __future__ import annotations

from dataclasses import dataclass, field

from audit_core import logos_client
from audit_core.modelcheck import ctl


@dataclass(frozen=True, slots=True)
class ModelCheckResult:
    """The outcome of checking one temporal property of a spec."""

    tool: str
    status: str  # holds | violated | skipped | error
    invariant: str = ""
    counterexample: tuple[dict, ...] = field(default_factory=tuple)
    skipped_reason: str = ""

    @property
    def holds(self) -> bool:
        return self.status == "holds"

    @property
    def violated(self) -> bool:
        return self.status == "violated"

    def to_dict(self) -> dict:
        d: dict = {"tool": self.tool, "status": self.status, "invariant": self.invariant}
        if self.status == "violated":
            d["counterexample"] = [dict(s) for s in self.counterexample]
        if self.skipped_reason:
            d["skippedReason"] = self.skipped_reason
        return d


@dataclass(frozen=True, slots=True)
class MachineCheck:
    """What Logos said about every state machine of a target."""

    #: ``no_deadlock`` over all machines, with the trace of the first that fails.
    deadlock: ModelCheckResult
    #: One result per ``ctl`` query that ran.
    corroboration: tuple[ModelCheckResult, ...] = ()
    #: Where Logos and ``ctl`` contradict each other.
    disagreements: tuple[str, ...] = ()
    #: Why Logos was not asked, or ``""``.
    skipped_reason: str = ""


def checker_available() -> bool:
    return logos_client.available()


def _is(state: str) -> dict:
    return {"op": "==", "args": [{"var": "state"}, state]}


def _any_of(states: tuple[str, ...]) -> dict:
    return {"op": "or", "args": [_is(s) for s in states]}


def machine_document(
    fsm: ctl.Fsm, reports: tuple[ctl.ReachabilityReport, ...],
) -> dict:
    """*fsm* as a ``logos.model-v1`` with one ``can_reach`` per verdict of *reports*."""
    states = tuple(dict.fromkeys((*fsm.states, *fsm.adjacency(), fsm.entry)))
    done = tuple(s for s in fsm.declared_terminals if ctl.is_exit_name(s))
    actions = [
        {"name": action or "transition", "guard": _is(src), "effect": {"state": dst}}
        for src, dst, action in fsm.edges
    ] + [
        {"name": action or "transition", "effect": {"state": dst}}
        for dst, action in fsm.wildcard
    ]
    return {
        "contract": logos_client.MODEL,
        "name": fsm.name[:300],
        "variables": {"state": {"type": "enum", "values": list(states)}},
        "init": _is(fsm.entry),
        "actions": actions,
        "terminal": _any_of(done) if done else False,
        "properties": [
            {"name": f"{r}:{v}", "kind": "can_reach",
             "from": _is(verdict.state), "expr": _any_of(report.targets)}
            for r, report in enumerate(reports) if report.status == "run"
            for v, verdict in enumerate(report.verdicts)
        ],
    }


def _trace(receipt: dict, prop: str) -> tuple[dict, ...]:
    """The steps after the initial state, each with the action that led to it."""
    run = receipt.get("counterexample") or {}
    if run.get("property") != prop:
        return ()  # the receipt keeps the shortest run only, and it is another's
    return tuple({"action": s["action"], **s["state"]} for s in run["steps"] if s["action"])


def _no_deadlock(checked: list[tuple[ctl.Fsm, dict]]) -> ModelCheckResult:
    decided = 0
    for fsm, receipt in checked:
        status = {c["name"]: c["status"] for c in receipt["claims"]}.get("deadlock_free")
        if status == logos_client.REFUTED:
            return ModelCheckResult(
                logos_client.BINARY, "violated", "no_deadlock",
                _trace(receipt, "deadlock_free")
                or ({"action": f"reach a dead end of {fsm.name}"},))
        decided += status in logos_client.PASSING
    if not decided:
        why = "; ".join(dict.fromkeys(logos_client.error_text(r) for _, r in checked))
        return ModelCheckResult(logos_client.BINARY, "error", "no_deadlock",
                                skipped_reason=why)
    return ModelCheckResult(logos_client.BINARY, "holds", "no_deadlock")


def _corroborate(
    reports: tuple[ctl.ReachabilityReport, ...], receipt: dict,
) -> tuple[list[ModelCheckResult], list[str]]:
    claims = {c["name"]: c["status"] for c in receipt["claims"]}
    results: list[ModelCheckResult] = []
    wrong: list[str] = []
    for r, report in enumerate(reports):
        if report.status != "run":
            continue
        name = f"{report.property_name}:{report.machine}"
        said = [claims.get(f"{r}:{v}") for v in range(len(report.verdicts))]
        for verdict, status in zip(report.verdicts, said, strict=True):
            other = {logos_client.REFUTED: False}.get(
                str(status), True if status in logos_client.PASSING else None)
            if other is not None and other != verdict.escapable:
                wrong.append(
                    f"{name}: {verdict.state} is {'' if verdict.escapable else 'not '}"
                    f"escapable here and {'' if other else 'not '}escapable in Logos")
        status = ("violated" if logos_client.REFUTED in said
                  else "holds" if all(s in logos_client.PASSING for s in said) else "error")
        results.append(ModelCheckResult(
            logos_client.BINARY, status, name,
            skipped_reason=logos_client.error_text(receipt) if status == "error" else ""))
    return results, wrong


def check_machines(artifact: object, *, skip_tools: bool = False) -> MachineCheck:
    """Check every machine of a ``state-machine-analysis.json`` payload with Logos."""
    machines = artifact.get("machines") if isinstance(artifact, dict) else None
    pairs = [(fsm, ctl.check_machine(m))
             for m in (machines if isinstance(machines, list) else [])
             if (fsm := ctl.fsm_from_machine(m)) is not None]
    reason = "skipped (--skip-tools)" if skip_tools else (
        "" if pairs else "no state machine was extracted, so there is nothing to explore")
    receipts: list[dict] = []
    if not reason:
        try:
            receipts = logos_client.ask([machine_document(f, r) for f, r in pairs])
        except logos_client.LogosUnavailable as exc:
            reason = str(exc)
    if reason:
        def skip(name: str) -> ModelCheckResult:
            return ModelCheckResult("none", "skipped", name, skipped_reason=reason)

        return MachineCheck(
            skip("no_deadlock"),
            tuple(skip(f"{r.property_name}:{r.machine}")
                  for _, reports in pairs for r in reports if r.status == "run"),
            skipped_reason=reason)
    results: list[ModelCheckResult] = []
    wrong: list[str] = []
    for (_, reports), receipt in zip(pairs, receipts, strict=True):
        found, contradictions = _corroborate(reports, receipt)
        results += found
        wrong += contradictions
    checked = [(fsm, receipt) for (fsm, _), receipt in zip(pairs, receipts, strict=True)]
    return MachineCheck(_no_deadlock(checked), tuple(results), tuple(wrong))
