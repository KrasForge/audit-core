"""One fact vocabulary for the ASP searches — chains, attack-trees, economics (#2072).

Three clingo/ASP searches exist independently — ``exploit_chain.lp``,
``attack_tree.lp`` and the economic portfolio (now in Logos) — each carrying its *own* facts, so
a search can't jointly reason across them (optimise an exploit chain **by** net
profit while pruning against attack-tree leaves). This module is the shared fact
vocabulary: one :class:`AspFacts` accumulator that every source contributes to,
so a joint program sees findings, their capability edges, their economics, and the
attack-tree structure in a single fact base.

clingo is optional (import-guarded elsewhere), so this module only *builds* the
fact text — the drivers hand it to clingo when present and degrade otherwise. The
predicate names are the canonical union; the three ``.lp`` programs read this one
vocabulary.
"""

from __future__ import annotations

from dataclasses import dataclass, field


def _term(x: object) -> str:
    """Render an ASP term: numbers bare, everything else a quoted string constant."""
    if isinstance(x, bool):
        return "1" if x else "0"
    if isinstance(x, int):
        return str(x)
    escaped = str(x).replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


@dataclass
class AspFacts:
    """An accumulator of ASP facts in the unified vocabulary."""

    lines: list[str] = field(default_factory=list)

    def add(self, pred: str, *args: object) -> AspFacts:
        inner = ", ".join(_term(a) for a in args)
        self.lines.append(f"{pred}({inner}).")
        return self

    def text(self) -> str:
        return "\n".join(self.lines) + ("\n" if self.lines else "")

    def predicates(self) -> set[str]:
        return {ln.split("(", 1)[0] for ln in self.lines}


# ── Contributors: each audit source adds to the SAME fact base ──────────────


def add_finding(facts: AspFacts, fid: str, *, impact: int,
                provides: list[str] | None = None,
                requires: list[str] | None = None) -> None:
    """A candidate finding: its severity weight and capability pre/post-conditions."""
    facts.add("finding", fid)
    facts.add("impact", fid, impact)
    for c in provides or []:
        facts.add("provides", fid, c)
    for c in requires or []:
        facts.add("requires", fid, c)


def add_initial_capability(facts: AspFacts, capability: str) -> None:
    """A baseline capability the attacker already holds."""
    facts.add("initial", capability)


def add_economics(facts: AspFacts, fid: str, *, cost: int, profit: int,
                  detectability: int) -> None:
    """A finding's economics — attacker capital, net profit, detectability."""
    facts.add("cost", fid, cost)
    facts.add("profit", fid, profit)
    facts.add("detectability", fid, detectability)


def add_attack_leaf(facts: AspFacts, leaf: str, *, achieves: str) -> None:
    """An attack-tree leaf and the objective it advances."""
    facts.add("leaf", leaf)
    facts.add("achieves", leaf, achieves)


def add_attack_edge(facts: AspFacts, goal: str, subgoal: str) -> None:
    """An attack-tree decomposition edge (goal → subgoal)."""
    facts.add("subgoal", goal, subgoal)


def link_finding_to_leaf(facts: AspFacts, fid: str, leaf: str) -> None:
    """Cross-reference a finding to the attack-tree leaf it realizes.

    This link is the whole point of the unified vocabulary: a joint program can
    now optimise a chain (findings) that also covers attack-tree leaves and is
    scored by economics — all from one fact base.
    """
    facts.add("realizes", fid, leaf)


def unify(
    findings: list[dict],
    economics: dict[str, dict] | None = None,
    attack_tree: dict | None = None,
) -> AspFacts:
    """Build one fact base from findings (+ optional economics + attack tree).

    *findings*: ``[{id, impact, provides?, requires?, leaf?}]``.
    *economics*: ``{finding_id: {cost, profit, detectability}}``.
    *attack_tree*: ``{initial: [...], leaves: [{leaf, achieves}], edges: [[goal, sub]]}``.
    """
    facts = AspFacts()
    economics = economics or {}
    for f in findings:
        fid = str(f["id"])
        add_finding(
            facts, fid,
            impact=int(f.get("impact", 0)),
            provides=f.get("provides"),
            requires=f.get("requires"),
        )
        if fid in economics:
            e = economics[fid]
            add_economics(facts, fid, cost=int(e.get("cost", 0)),
                          profit=int(e.get("profit", 0)),
                          detectability=int(e.get("detectability", 0)))
        if f.get("leaf"):
            link_finding_to_leaf(facts, fid, str(f["leaf"]))
    if attack_tree:
        for c in attack_tree.get("initial", []):
            add_initial_capability(facts, str(c))
        for leaf in attack_tree.get("leaves", []):
            add_attack_leaf(facts, str(leaf["leaf"]), achieves=str(leaf.get("achieves", "")))
        for goal, sub in attack_tree.get("edges", []):
            add_attack_edge(facts, str(goal), str(sub))
    return facts
