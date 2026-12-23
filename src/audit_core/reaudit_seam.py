"""Cross-layer incremental re-audit seam — diff → facts → derivations → finding delta (#2109).

#2057 memoizes the parse→facts layer (:mod:`audit_core.incremental`) and #2077
makes the rule fixpoint incremental (:mod:`audit_core.logic.incremental`), but a
PR-native / continuous re-audit only gets cheap when the two are *threaded
together*: a source diff must key which functions' facts are stale (#2057), which
must key which derived tuples / findings are stale (#2077), yielding a finding
**delta**. That cross-layer propagation — change → fact → derivation → finding —
is what this seam owns; #2057 and #2077 each own one layer.

The round trip:

1. :func:`~audit_core.incremental.incremental_map` re-extracts facts only for the
   changed files (content-hash keyed), reusing the cached facts for the rest.
2. The per-file fact sets are aggregated and diffed into a **fact delta**
   (predicates added / removed across the whole tree).
3. :class:`~audit_core.logic.incremental.DifferentialDatalog` evaluates that delta
   against the base — short-circuiting entirely when the changed predicates feed
   no rule — to produce the derived-tuple (finding) delta.

Full re-run stays the fallback (call the producers without a prior state). The
sound passes from the semantics track (#2099 — F2/G2/G3) re-derive through the same
seam, so incremental re-audit covers heuristic *and* sound detectors uniformly.
The equivalence gate D5 (#2113) proves this delta equals a from-scratch recompute.
"""

# Not connected yet: no command or tool reaches this module.

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from audit_core.incremental import IncrementalStats, ReviewState, incremental_map
from audit_core.logic.datalog import Const
from audit_core.logic.incremental import Delta, DifferentialDatalog

# A per-file fact set: predicate -> rows of constant tuples.
FactSet = dict[str, list[tuple[Const, ...]]]


@dataclass(frozen=True, slots=True)
class ReauditResult:
    """The end-to-end finding delta of a diff, with the layer accounting."""

    file_stats: IncrementalStats  # which files re-extracted vs reused (the #2057 layer)
    fact_added: dict[str, list[tuple[Const, ...]]]
    fact_removed: dict[str, list[tuple[Const, ...]]]
    finding_delta: Delta  # the derived-tuple change (the #2077 layer)
    evaluated: bool  # False when the rule layer short-circuited

    @property
    def unchanged(self) -> bool:
        """No file changed a fact that feeds a rule → no finding could change."""
        return self.finding_delta.is_empty

    def to_dict(self) -> dict:
        return {
            "files": {
                "reused": list(self.file_stats.reused),
                "recomputed": list(self.file_stats.recomputed),
                "removed": list(self.file_stats.removed),
            },
            "factDelta": {
                "added": {p: [list(r) for r in rows] for p, rows in self.fact_added.items() if rows},
                "removed": {p: [list(r) for r in rows] for p, rows in self.fact_removed.items() if rows},
            },
            "findingDelta": self.finding_delta.to_dict(),
            "evaluated": self.evaluated,
            "summary": {
                "filesRecomputed": len(self.file_stats.recomputed),
                "findingsAdded": sum(len(v) for v in self.finding_delta.added.values()),
                "findingsRemoved": sum(len(v) for v in self.finding_delta.removed.values()),
            },
        }


def _global_facts(state: ReviewState[FactSet]) -> dict[str, set[tuple[Const, ...]]]:
    """Union the per-file fact sets in *state* into one global fact base."""
    out: dict[str, set[tuple[Const, ...]]] = {}
    for _hash, factset in state.entries.values():
        for pred, rows in factset.items():
            out.setdefault(pred, set()).update(tuple(r) for r in rows)
    return out


def _fact_delta(
    old: dict[str, set[tuple[Const, ...]]],
    new: dict[str, set[tuple[Const, ...]]],
) -> tuple[dict[str, list[tuple[Const, ...]]], dict[str, list[tuple[Const, ...]]]]:
    added: dict[str, list[tuple[Const, ...]]] = {}
    removed: dict[str, list[tuple[Const, ...]]] = {}
    for pred in set(old) | set(new):
        a = new.get(pred, set()) - old.get(pred, set())
        r = old.get(pred, set()) - new.get(pred, set())
        if a:
            added[pred] = sorted(a)
        if r:
            removed[pred] = sorted(r)
    return added, removed


def reaudit(
    prev_state: ReviewState[FactSet] | None,
    sources: list[tuple[str, str]],
    *,
    extract_facts: Callable[[str, str], FactSet],
    rules_text: str,
    outputs: list[str],
) -> tuple[ReviewState[FactSet], ReauditResult]:
    """Thread a source diff through facts → derivations → finding delta.

    *extract_facts* is the pure per-file fact producer (the #2057 ``compute``);
    *rules_text* / *outputs* are the logic-layer ruleset (the #2077 fixpoint).
    Returns the fresh fact memo (persist it for the next diff) and the
    :class:`ReauditResult` carrying the finding delta.
    """
    old_global = _global_facts(prev_state) if prev_state else {}
    new_state, file_stats = incremental_map(prev_state, sources, extract_facts)
    new_global = _global_facts(new_state)

    added, removed = _fact_delta(old_global, new_global)

    diff = DifferentialDatalog(rules_text)
    changed_preds = set(added) | set(removed)
    evaluated = diff.touches_rules(changed_preds)

    base_facts: FactSet = {p: sorted(rows) for p, rows in old_global.items()}
    finding_delta = diff.evaluate(base_facts, added, removed, outputs)

    return new_state, ReauditResult(file_stats, added, removed, finding_delta, evaluated)
