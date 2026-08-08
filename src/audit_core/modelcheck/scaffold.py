"""Protocol state-machine → Quint model scaffold from the p2 artifacts (#2083).

audit-core already reconstructs a state machine from the source
(``state_machine_analysis`` / ``logic/rules/statemachine.dl``). Modeling should
start from *that*, not a blank file: this scaffolds a **Quint** spec skeleton from
the reconstructed states + transitions — a ``state`` variable, an ``init``, and one
``action`` per transition (guarded by the source state) — so an auditor fills in
the guards/effects instead of transcribing the machine by hand.

Pure text generation (no toolchain), so the scaffold is produced under graceful
degradation; the checker (#2082) runs it when present.
"""

from __future__ import annotations

import re
from dataclasses import dataclass


def _ident(name: str) -> str:
    """A Quint-safe identifier from an arbitrary state/transition label."""
    ident = re.sub(r"\W+", "_", name.strip()).strip("_")
    if not ident:
        ident = "s"
    if ident[0].isdigit():
        ident = "s_" + ident
    return ident


@dataclass(frozen=True, slots=True)
class Transition:
    action: str
    src: str
    dst: str


def scaffold_spec(
    name: str,
    states: list[str],
    transitions: list[Transition],
    *,
    extra_vars: dict[str, str] | None = None,
) -> str:
    """Render a Quint module skeleton for a state machine."""
    module = _ident(name) or "Protocol"
    state_ids = [_ident(s) for s in states]
    lines: list[str] = [f"module {module} {{"]
    # State enumeration as string constants (Quint has no enums in the MVP form).
    if state_ids:
        lines.append("  // states: " + ", ".join(state_ids))
    lines.append('  var state: str')
    for var, typ in (extra_vars or {}).items():
        lines.append(f"  var {_ident(var)}: {typ}")
    lines.append("")
    init_state = state_ids[0] if state_ids else "initial"
    init_body = [f'    state\' = "{init_state}"']
    for var in (extra_vars or {}):
        init_body.append(f"    // {_ident(var)}' = ...")
    lines.append("  action init = all {")
    lines.extend(init_body)
    lines.append("  }")
    lines.append("")
    for t in transitions:
        act = _ident(t.action)
        lines.append(f"  action {act} = all {{")
        lines.append(f'    state == "{_ident(t.src)}",')
        lines.append(f'    state\' = "{_ident(t.dst)}",')
        lines.append("    // TODO: guard + effect on the extra vars")
        lines.append("  }")
        lines.append("")
    action_names = [_ident(t.action) for t in transitions] or ["init"]
    lines.append("  action step = any {")
    for a in action_names:
        lines.append(f"    {a},")
    lines.append("  }")
    lines.append("}")
    return "\n".join(lines) + "\n"


def transitions_from_artifact(artifact: dict) -> list[Transition]:
    """Extract transitions from a p2 state-machine artifact.

    Accepts the common shapes: ``transitions: [{action|name, from|src, to|dst}]``.
    """
    out: list[Transition] = []
    for t in artifact.get("transitions") or []:
        action = str(t.get("action") or t.get("name") or t.get("event") or "step")
        src = str(t.get("from") or t.get("src") or t.get("source") or "")
        dst = str(t.get("to") or t.get("dst") or t.get("target") or "")
        if src and dst:
            out.append(Transition(action, src, dst))
    return out


def declared_action_names(artifact: dict) -> set[str]:
    """The action names `scaffold_from_artifact` will declare for *artifact*.

    `no_deadlock` builds `enabled(a) or enabled(b) or …` from the MODEL's
    action list, which comes from the state machine plus `attack-surface.json`
    names; the spec declares one action per state-machine TRANSITION. Nothing
    reconciled the two, so every `enabled(...)` argument could be — and on one
    run all 19 were — a name the spec never declares, which is a `QNT404`.
    This is the set to intersect against. (#3641)
    """
    names = {_ident(t.action) for t in transitions_from_artifact(artifact)}
    # `init` and `step` are always emitted; `step` is the disjunction of the
    # transition actions, and with no transitions `init` is the only one.
    return names | {"init", "step"}


def scaffold_from_artifact(artifact: dict, *, name: str = "Protocol") -> str:
    """Scaffold a Quint spec directly from a p2 state-machine artifact."""
    states = [str(s) for s in (artifact.get("states") or [])]
    transitions = transitions_from_artifact(artifact)
    if not states:
        # Derive the state set from the transitions when not listed explicitly.
        seen: list[str] = []
        for t in transitions:
            for s in (t.src, t.dst):
                if s not in seen:
                    seen.append(s)
        states = seen
    return scaffold_spec(str(artifact.get("name") or name), states, transitions)
