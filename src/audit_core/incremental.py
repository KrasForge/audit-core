"""Incremental diff-review — re-derive only what changed (#2057).

A re-audit or a PR-diff review re-runs the detectors over the *whole* tree even
when one file changed. That is wasteful, and it is exactly the problem
**salsa** (the Rust incremental-computation framework) solves in the kernel
track (#2052): memoize each derived value by the identity of its inputs and
recompute only the *dirty* subset when an input changes.

This module is the pure-Python realization of that idea, so incremental
re-derivation ships under graceful degradation today and the native salsa engine
accelerates it later behind the same API. A :class:`ReviewState` records, per
file, a content hash and the result last derived from it; :func:`incremental_map`
runs a pure per-file computation only for files whose content hash changed (or
that are new), reuses the cached result for unchanged files, and drops results
for deleted files — reporting exactly what was reused vs recomputed.

The computation must be **pure** in its ``(path, text)`` inputs — the same
functional-core contract the detectors already follow (#2050) — so a cached
result is always valid while the input hash matches.
"""

# Not connected yet: no command or tool reaches this module.

from __future__ import annotations

import hashlib
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Generic, TypeVar

T = TypeVar("T")


def content_hash(text: str) -> str:
    """A stable content address for a source file (SHA-256 of its UTF-8 bytes)."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


@dataclass(frozen=True, slots=True)
class IncrementalStats:
    """What the incremental pass reused vs recomputed."""

    reused: tuple[str, ...]
    recomputed: tuple[str, ...]
    removed: tuple[str, ...]

    @property
    def hit_rate(self) -> float:
        total = len(self.reused) + len(self.recomputed)
        return len(self.reused) / total if total else 1.0

    def to_dict(self) -> dict:
        return {
            "reused": list(self.reused),
            "recomputed": list(self.recomputed),
            "removed": list(self.removed),
            "hitRate": round(self.hit_rate, 4),
        }


@dataclass
class ReviewState(Generic[T]):
    """Prior review state: ``path -> (content hash, result derived from it)``.

    A mutable builder — it is the persisted memo that carries across runs. Use
    :meth:`to_dict` / :meth:`from_dict` to serialize it between a baseline audit
    and an incremental re-audit.
    """

    entries: dict[str, tuple[str, T]] = field(default_factory=dict)

    def result_for(self, path: str) -> T | None:
        hit = self.entries.get(path)
        return hit[1] if hit else None

    def to_dict(self) -> dict:
        """Serialize (results must be JSON-serialisable, e.g. finding dicts)."""
        return {path: {"hash": h, "result": r} for path, (h, r) in self.entries.items()}

    @classmethod
    def from_dict(cls, data: dict | None) -> ReviewState[T]:
        state: ReviewState[T] = cls()
        for path, rec in (data or {}).items():
            state.entries[path] = (rec["hash"], rec["result"])
        return state


def incremental_map(
    prev: ReviewState[T] | None,
    sources: list[tuple[str, str]],
    compute: Callable[[str, str], T],
) -> tuple[ReviewState[T], IncrementalStats]:
    """Derive ``compute(path, text)`` incrementally over *sources*.

    Reuses the cached result from *prev* for any file whose content hash is
    unchanged; recomputes new or modified files; drops files absent from
    *sources*. Returns the fresh :class:`ReviewState` and an
    :class:`IncrementalStats` accounting.
    """
    prev = prev or ReviewState()
    new_state: ReviewState[T] = ReviewState()
    reused: list[str] = []
    recomputed: list[str] = []
    seen: set[str] = set()

    for path, text in sources:
        seen.add(path)
        h = content_hash(text)
        cached = prev.entries.get(path)
        if cached is not None and cached[0] == h:
            new_state.entries[path] = cached
            reused.append(path)
        else:
            new_state.entries[path] = (h, compute(path, text))
            recomputed.append(path)

    removed = [p for p in prev.entries if p not in seen]
    stats = IncrementalStats(
        reused=tuple(sorted(reused)),
        recomputed=tuple(sorted(recomputed)),
        removed=tuple(sorted(removed)),
    )
    return new_state, stats
