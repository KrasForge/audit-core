"""Shared plumbing for the Phase 1 typed-model (Jev) consumers. (#3713)

Every p1 producer that asks the model a question follows the same contract
(``docs/jev-integration.md`` §2.3, §7): the heuristic answer is computed first
and exactly as before, the model is asked only when it is available, and its
answer is a ranking signal that fills or overrides a field only past a
threshold, with the heuristic kept beside it as ``heuristicValue`` and the
decision id stamped into the object's ``jev`` annotation map. A run without
``TYPESAFE_API_KEY`` never reaches any of this, which is what keeps it
byte-identical to a run from before the model existed.

The thresholds live here, one per decision, so the bench run that replaces
them (§2.7) has one file to edit. Every value below is a provisional default
until it has been measured on bugbench.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

from audit_core import jev
from audit_core.jev import JevAnswer, JevSession

PHASE = "p1"
#: The directory every p1 artefact lives in, relative to the audit-output root.
P1_DIR = "p1_fingerprinting"

# ── thresholds (provisional defaults until measured on bugbench, §2.7) ──────

#: 1.1: P(in scope) above which a path-excluded file is promoted to source.
SCOPE_TAU = 0.7
#: 1.2: P(bucket) above which a protocol category is asserted, and below
#: ``1 - CATEGORY_TAU`` withdrawn; in between the keyword answer stands.
CATEGORY_TAU = 0.7
#: 1.2: the probability the winning bucket needs before a p0/p1 category
#: disagreement counts as settled. Fixed by the issue, not by the bench.
CATEGORY_RESOLVE_TAU = 0.7
#: 1.3: P(implements ERC) past which the per-ERC answer arbitrates the regex.
ERC_TAU = 0.7
#: 1.4: P(upgrade family) past which a family is asserted / withdrawn.
UPGRADE_TAU = 0.7
#: 1.5: Choice confidence for the primary class; Noul threshold for a mix-in.
COMPOSITION_TAU = 0.6
#: 1.6: Choice confidence before a power moves to the answered actor.
ACTOR_TAU = 0.6
#: 1.7: Choice confidence before ``trustLevel`` is filled.
TRUST_TAU = 0.6
#: 1.8: P(unprivileged reach) at or above which a listed function reads as
#: reachable by anyone. A ranking cut only: nothing is dropped below it.
ACCESS_TAU = 0.5
#: 1.9: P(safe) at or above which an ``unknown`` row becomes ``safe``, and at or
#: below which it becomes ``unsafe``. Between the two it stays ``unknown``.
TOKEN_SAFE_TAU = 0.8
TOKEN_UNSAFE_TAU = 0.2
#: 1.10: Choice confidence for custody role / rounding / accounting model, and
#: the Noul threshold for flagging an MEV vector.
VALUE_FLOW_TAU = 0.6
MEV_TAU = 0.7
#: 1.11: P(the import really is the named integration) at or below which the
#: file is dropped from a dependency (the #2821 generic-``IPool`` case), and
#: P(guard present) at or above which a hazard is marked ``guardObserved``.
DEP_IDENTITY_TAU = 0.3
GUARD_OBSERVED_TAU = 0.7
#: 1.12: Choice confidence before a spec-drift verdict is recorded as other
#: than ``unknown``.
SPEC_DRIFT_TAU = 0.6
#: 1.13: Choice confidence before a hunk class replaces the heuristic class.
HUNK_CLASS_TAU = 0.6
#: 1.15: P(intended non-recoverable) needed to KEEP suppressing a stuck-value
#: sink. Deliberately high: a wrong "intentional" hides a real finding (#1979).
INTENTIONAL_SINK_TAU = 0.85
#: 1.16: P(test exercises a category / contract) before it counts.
TEST_CATEGORY_TAU = 0.7


def audit_root(output_dir: Path | None) -> Path | None:
    """The audit-output root a p1 *output_dir* sits in, where decisions land."""
    return Path(output_dir).parent if output_dir is not None else None


def session(output_dir: Path | None) -> JevSession:
    """A p1 session rooted at the audit-output root of *output_dir*."""
    return jev.session(audit_root(output_dir), phase=PHASE)


def consumer(artifact: str, path: str) -> str:
    """``p1_fingerprinting/<artifact>#<field path>``."""
    return f"{P1_DIR}/{artifact}#{path}"


def tri(p: float | None, tau: float) -> bool | None:
    """True above *tau*, False at or below ``1 - tau``, None in between. Pure."""
    if p is None:
        return None
    if p >= tau:
        return True
    if p <= 1.0 - tau:
        return False
    return None


def merge_set(heuristic: Iterable[str], probs: Mapping[str, float | None], tau: float,
              order: Iterable[str] | None = None) -> list[str]:
    """The heuristic set, overridden per member only where the model is sure. Pure.

    A member the model puts past *tau* is added, one it puts at or below
    ``1 - tau`` is withdrawn, and every member it is unsure about keeps its
    heuristic membership: a low-confidence answer never picks a side (§2.4).
    """
    keep = set(heuristic)
    for name, p in probs.items():
        verdict = tri(p, tau)
        if verdict is True:
            keep.add(name)
        elif verdict is False:
            keep.discard(name)
    ordering = list(dict.fromkeys([*(order or ()), *heuristic, *probs]))
    return [n for n in ordering if n in keep]


def stamp(answer: JevAnswer, **extra: Any) -> dict:
    """An annotation row: the caller's fields plus the answer's provenance."""
    return {**extra, **answer.provenance()}


def prob(answer: JevAnswer | None) -> float | None:
    """A Noul answer's probability, or None when it was not answered."""
    return None if answer is None else float(answer.value)


def file_state(repo: Path | str | None, rel: str) -> dict:
    """The comment-free skeleton of one file, shaped like the shared questions'."""
    from audit_core.jev_questions import _skeleton_of

    return _skeleton_of(repo, rel)


def target_state(repo: Path | str | None, files: Iterable[str],
                 facts: Mapping[str, Any] | None = None) -> dict:
    """The in-scope skeletons, plus any upstream *facts*, as one target state."""
    from audit_core.jev_questions import _target_summary

    state = _target_summary(repo, sorted(files))
    if facts:
        state["facts"] = dict(facts)
    return state


__all__ = [
    "ACCESS_TAU", "ACTOR_TAU", "CATEGORY_RESOLVE_TAU", "CATEGORY_TAU", "COMPOSITION_TAU",
    "DEP_IDENTITY_TAU", "ERC_TAU", "GUARD_OBSERVED_TAU", "HUNK_CLASS_TAU",
    "INTENTIONAL_SINK_TAU", "MEV_TAU", "SCOPE_TAU", "SPEC_DRIFT_TAU", "TEST_CATEGORY_TAU",
    "TOKEN_SAFE_TAU", "TOKEN_UNSAFE_TAU", "TRUST_TAU", "UPGRADE_TAU", "VALUE_FLOW_TAU",
    "audit_root", "consumer", "file_state", "merge_set", "prob", "session", "stamp",
    "target_state", "tri",
]
