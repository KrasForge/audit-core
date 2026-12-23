"""Lower a SpecIR term to a p10 runtime monitor — the property you fuzzed is the
property you watch (#2064).

p5 checks properties pre-deployment; p10 watches the deployed system. They used
to re-encode "the same" property independently, so a monitored condition could
silently drift from the one that was verified — and p10's monitorability check
(``_is_unmonitorable_offchain``) is a *text* heuristic on the invariant prose,
which mislabels real on-chain invariants.

This lowers the **same** :mod:`SpecIR` term (#2062) p5 verified into a p10
monitor predicate: the on-chain reads it needs, the boolean predicate that must
hold, the pre-state values it must track for ``old(...)`` framing, and the alert
that fires when the invariant breaks — tagged with the invariant so the p10
artifact traces back to the p5 property. Monitorability becomes a structural fact
(all accessors are on-chain reads) rather than a keyword guess; a property the
monitor can't express (a quantifier over an unbounded domain) degrades with a
recorded reason.
"""

# Not connected yet: no command or tool reaches this module.

from __future__ import annotations

from dataclasses import dataclass

from audit_core.specir import Term, accessors, pretty
from audit_core.specir_lower import lower


@dataclass(frozen=True, slots=True)
class MonitorSpec:
    """A p10 monitor derived from a verified SpecIR invariant."""

    name: str
    invariant: str
    predicate: str = ""
    reads: tuple[tuple[str, str], ...] = ()
    tracked: tuple[tuple[str, str], ...] = ()
    trigger: str = ""
    threshold: str = ""
    monitorable: bool = False
    skipped_reason: str = ""

    def to_dict(self) -> dict:
        d: dict = {
            "type": "invariant",
            "name": self.name,
            "invariant": self.invariant,
            "monitorable": self.monitorable,
        }
        if self.monitorable:
            d.update({
                "predicate": self.predicate,
                "reads": [{"target": t, "accessor": a} for t, a in self.reads],
                "trigger": self.trigger,
                "threshold": self.threshold,
            })
            if self.tracked:
                d["tracked"] = [{"var": n, "expr": e} for n, e in self.tracked]
        else:
            d["skippedReason"] = self.skipped_reason
        return d


def to_monitor(term: Term, *, name: str = "specIR") -> MonitorSpec:
    """Lower *term* to a :class:`MonitorSpec`.

    Monitorable iff the term reduces to an on-chain boolean predicate (reuses the
    Foundry lowering, which is exactly "an inline boolean over on-chain reads").
    A quantified property that no assertion backend can express is not monitorable
    inline and degrades with the lowering's reason.
    """
    invariant_text = pretty(term)
    lp = lower(term, "foundry")
    if not lp.ok:
        return MonitorSpec(
            name=name,
            invariant=invariant_text,
            monitorable=False,
            skipped_reason=lp.skipped_reason,
        )
    # lp.code is "assert(<expr>);" — the monitor's predicate is that boolean.
    predicate = lp.code[len("assert("):-2]
    return MonitorSpec(
        name=name,
        invariant=invariant_text,
        predicate=predicate,
        reads=tuple(sorted(accessors(term))),
        tracked=lp.snapshots,
        trigger=f"invariant broken on-chain: {invariant_text}"[:200],
        threshold="predicate == false",
        monitorable=True,
    )


def monitors_from_terms(terms: dict[str, Term]) -> list[dict]:
    """Lower a ``{name: term}`` invariant set into p10 monitor dicts (in order)."""
    return [to_monitor(t, name=n).to_dict() for n, t in terms.items()]
