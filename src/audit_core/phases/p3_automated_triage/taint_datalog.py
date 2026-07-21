"""Phase 3 — Inter-procedural taint as Datalog over Slither IR (#1988).

Source→sink reachability across call boundaries expressed as ~4 recursive rules
(``logic/rules/taint.dl``) instead of a hand-rolled worklist. Facts come from a
real IR — Slither's ``--print data-dependency`` (already parsed into ``DfgFact``
by ``graph_analysis.parse_slither_data_dependency``) — via a thin adapter, so the
analysis reasons over a sound-ish dependency graph rather than regex proximity.

Graceful degradation is the contract: when Slither is absent the orchestrator
no-ops with a ``skippedReason``. The rule evaluation itself is pure and testable
with hand-authored facts (no toolchain needed).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from audit_core.logic import Datalog
from audit_core.logic.datalog import Const, Derivation
from audit_core.logic.rules import load as load_ruleset
from audit_core.models import DfgFact
from audit_core.runner import run, which

RULESET = "taint"

# Fact predicates the ruleset consumes. A caller passes any subset.
_FACT_PREDS = ("source", "assign", "passes_to", "param_of", "sink")


@dataclass
class TaintFlow:
    """A tainted value reaching a sink, with the facts along the way (provenance)."""

    variable: str
    sink: str
    path: list[str] = field(default_factory=list)


def assign_facts_from_dfg(dfg_facts: list[DfgFact]) -> list[tuple[Const, ...]]:
    """Convert Slither data-dependency facts into ``assign(Var, Dep)`` rows.

    A ``DfgFact(variable=V, dependsOn=[U1, U2])`` means V's value derives from each
    Ui — exactly the local-flow edge ``assign(V, Ui)`` the taint rules follow.
    Variables are qualified by contract.function so identically-named locals in
    different functions do not collide.
    """
    out: list[tuple[Const, ...]] = []
    for f in dfg_facts:
        scope = f"{f.contract}.{f.function}" if f.function else f.contract
        v = f"{scope}:{f.variable}" if scope else f.variable
        for dep in f.dependsOn:
            u = f"{scope}:{dep}" if scope else dep
            out.append((v, u))
    return out


def taint_flows(
    facts: dict[str, list[tuple[Const, ...]]], *, ruleset_text: str | None = None,
) -> list[TaintFlow]:
    """Run the taint rules over *facts* and return the flagged source→sink flows."""
    engine = Datalog().add_rules(ruleset_text or load_ruleset(RULESET))
    for pred in _FACT_PREDS:
        for row in facts.get(pred) or []:
            engine.add_fact(pred, row)
    model = engine.run(provenance=True)

    flows: list[TaintFlow] = []
    for v, label in model.query("flags"):
        proof = model.why("flags", (v, label))
        flows.append(TaintFlow(
            variable=str(v), sink=str(label), path=_leaf_facts(proof)))
    flows.sort(key=lambda fl: (fl.sink, fl.variable))
    return flows


def _leaf_facts(deriv: Derivation | None) -> list[str]:
    if deriv is None:
        return []
    out: list[str] = []
    seen: set[str] = set()

    def walk(node: Derivation) -> None:
        if node.rule is None:
            args = ", ".join(f'"{a}"' if isinstance(a, str) else str(a) for a in node.args)
            s = f"{node.pred}({args})"
            if s not in seen:
                seen.add(s)
                out.append(s)
            return
        for p in node.premises:
            walk(p)

    walk(deriv)
    return sorted(out)


def run_taint_analysis(
    repo: Path,
    *,
    sources: list[tuple[Const, ...]] | None = None,
    sinks: list[tuple[Const, ...]] | None = None,
    skip_tools: bool = False,
) -> dict:
    """Drive Slither data-dependency → taint facts → flagged flows for *repo*.

    Builds ``assign`` facts from Slither's data-dependency IR; *sources* and
    *sinks* (which variables are attacker-influenced / security-sensitive) are
    supplied by the caller (a later pass can derive them from the value-flow /
    control-plane artefacts). No-ops with a ``skippedReason`` when Slither is
    absent — the rule evaluation is covered directly by :func:`taint_flows`.
    """
    repo = Path(repo)
    result: dict = {"tool": "slither (data-dependency)", "ran": False,
                    "skippedReason": "", "flows": []}
    if skip_tools:
        result["skippedReason"] = "skipped (--skip-tools)"
        return result
    if not which("slither"):
        result["skippedReason"] = "slither not found on PATH"
        return result

    proc = run(["slither", ".", "--print", "data-dependency"], cwd=repo, timeout=600)
    text = (proc.stdout or "") + "\n" + (proc.stderr or "")
    from audit_core.phases.p1_fingerprinting.graph_analysis import (
        parse_slither_data_dependency,
    )

    dfg = parse_slither_data_dependency(text)
    facts = {
        "assign": assign_facts_from_dfg(dfg),
        "source": list(sources or []),
        "sink": list(sinks or []),
    }
    flows = taint_flows(facts)
    result["ran"] = True
    result["flows"] = [
        {"variable": f.variable, "sink": f.sink, "path": f.path} for f in flows]
    return result
