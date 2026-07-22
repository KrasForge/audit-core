"""Homoiconic proof terms — replayable derivations beyond findings (#2075).

#2051 attaches Datalog why-provenance (facts + rule chain) to *findings*. The same
referential-transparency payoff applies beyond detection: an invariant-discharge
result ("held / violated because …") and an exploit chain ("reachable via steps
1→2→3") each have a derivation that should be as replayable and inspectable as a
finding's.

This module is that single proof-term type — a :class:`ProofTerm`: a conclusion,
the rule/step that produced it, and its premises (themselves proof terms). It is
homoiconic (a proof is data you transform), carries an ``explain`` pretty-printer
and a JSON form, and :func:`from_derivation` bridges the logic engine's
:class:`~audit_core.logic.datalog.Derivation` into it — so Datalog-derived,
invariant-discharge, and exploit-chain conclusions all speak the same proof
language.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from audit_core.logic.datalog import Derivation
from audit_core.logic.provenance import format_fact


@dataclass(frozen=True, slots=True)
class ProofTerm:
    """A proof that *conclusion* holds: the step that produced it and its premises.

    A leaf (a given fact / axiom) has ``rule == ""`` and no premises; a derived
    conclusion names the rule/step and lists the proofs of its premises.
    """

    conclusion: str
    rule: str = ""
    premises: tuple[ProofTerm, ...] = field(default_factory=tuple)

    @property
    def is_leaf(self) -> bool:
        return not self.rule and not self.premises

    def leaves(self) -> list[str]:
        """The flat, de-duplicated axioms/facts at the leaves (the givens)."""
        out: list[str] = []
        seen: set[str] = set()

        def walk(t: ProofTerm) -> None:
            if t.is_leaf:
                if t.conclusion not in seen:
                    seen.add(t.conclusion)
                    out.append(t.conclusion)
                return
            for p in t.premises:
                walk(p)

        walk(self)
        return sorted(out)

    def rules(self) -> list[str]:
        """The de-duplicated, sorted steps/rules used anywhere in the proof."""
        out: set[str] = set()

        def walk(t: ProofTerm) -> None:
            if t.rule:
                out.add(t.rule)
            for p in t.premises:
                walk(p)

        walk(self)
        return sorted(out)

    def explain(self, indent: int = 0) -> str:
        """A human-readable, multi-line proof tree."""
        pad = "  " * indent
        if self.is_leaf:
            return f"{pad}{self.conclusion}  [given]"
        lines = [f"{pad}{self.conclusion}  [via {self.rule}]"]
        lines += [p.explain(indent + 1) for p in self.premises]
        return "\n".join(lines)

    def to_dict(self) -> dict:
        return {
            "conclusion": self.conclusion,
            "rule": self.rule,
            "premises": [p.to_dict() for p in self.premises],
        }


def leaf(fact: str) -> ProofTerm:
    """A given fact / axiom (a proof leaf)."""
    return ProofTerm(fact)


def step(conclusion: str, rule: str, premises: list[ProofTerm]) -> ProofTerm:
    """A derived conclusion via *rule* from *premises*."""
    return ProofTerm(conclusion, rule, tuple(premises))


def from_derivation(deriv: Derivation | None) -> ProofTerm | None:
    """Bridge a Datalog :class:`Derivation` into a :class:`ProofTerm` (#2051 unify)."""
    if deriv is None:
        return None
    concl = format_fact(deriv.pred, deriv.args)
    if deriv.rule is None:
        return ProofTerm(concl)
    premises = tuple(p for p in (from_derivation(pr) for pr in deriv.premises) if p is not None)
    return ProofTerm(concl, deriv.rule, premises)


def invariant_proof(invariant: str, verdict: str, because: list[str]) -> ProofTerm:
    """A proof term for an invariant-discharge result (held/violated because …)."""
    conclusion = f"invariant {verdict}: {invariant}"
    return ProofTerm(conclusion, f"discharge:{verdict}", tuple(leaf(b) for b in because))


def chain_proof(goal: str, steps: list[str]) -> ProofTerm:
    """A proof term for an exploit chain: *goal* reached via ordered *steps*.

    Each step's proof depends on the previous step, so the term is a spine that
    replays the chain's order.
    """
    acc: ProofTerm | None = None
    for i, s in enumerate(steps, 1):
        premises = [acc] if acc is not None else []
        acc = ProofTerm(f"step {i}: {s}", f"chain-step-{i}", tuple(premises))
    reached = ProofTerm(f"goal reached: {goal}", "chain-goal", (acc,) if acc else ())
    return reached
