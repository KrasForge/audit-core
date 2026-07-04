"""Phase 2 - Historical-findings corpus.

Encodes senior-auditor pattern recognition: what has broken in this kind of
protocol before. The corpus is an offline set of distilled bug patterns keyed by
{category, erc, pattern}, each with the preconditions that make it apply, a code
smell to grep for, a severity prior, and a canonical example. Later stages match
these against a run's fingerprint and localise them to concrete code sites,
producing a targeted checklist so nothing well-known is missed.

This module is the corpus itself: the loader and its schema validation.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from functools import lru_cache
from importlib import resources
from pathlib import Path

_REQUIRED = ("id", "category", "title", "smell", "severityPrior")
_SEVERITIES = {"high", "medium", "low", "info"}


def corpus_root() -> Path:
    """Directory holding the shipped findings-corpus files."""
    return Path(str(resources.files("audit_core") / "json" / "findings-corpus"))


@dataclass(frozen=True)
class CorpusPattern:
    """One distilled historical bug pattern."""

    id: str
    category: str
    title: str
    smell: str
    severity_prior: str
    erc: str = ""
    pattern: str = ""
    preconditions: tuple[str, ...] = field(default_factory=tuple)
    example: str = ""

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "category": self.category,
            "title": self.title,
            "smell": self.smell,
            "severityPrior": self.severity_prior,
            "erc": self.erc,
            "pattern": self.pattern,
            "preconditions": list(self.preconditions),
            "example": self.example,
        }


class CorpusError(ValueError):
    """A corpus entry is malformed."""


def _validate(entry: dict, source: str) -> None:
    for key in _REQUIRED:
        if not entry.get(key):
            raise CorpusError(f"{source}: entry missing required field {key!r}")
    sev = entry["severityPrior"]
    if sev not in _SEVERITIES:
        raise CorpusError(
            f"{source}: entry {entry['id']!r} has invalid severityPrior {sev!r}")
    try:
        re.compile(entry["smell"])
    except re.error as e:
        raise CorpusError(
            f"{source}: entry {entry['id']!r} has an invalid smell regex: {e}") from e


def _parse(entry: dict) -> CorpusPattern:
    return CorpusPattern(
        id=entry["id"],
        category=entry["category"],
        title=entry["title"],
        smell=entry["smell"],
        severity_prior=entry["severityPrior"],
        erc=entry.get("erc", ""),
        pattern=entry.get("pattern", ""),
        preconditions=tuple(entry.get("preconditions", []) or []),
        example=entry.get("example", ""),
    )


@lru_cache(maxsize=1)
def load_corpus() -> tuple[CorpusPattern, ...]:
    """Load and validate every shipped corpus pattern, sorted by id.

    Raises :class:`CorpusError` if any entry is malformed, so a bad corpus fails
    loudly rather than silently dropping patterns.
    """
    root = corpus_root()
    patterns: list[CorpusPattern] = []
    seen: set[str] = set()
    if root.is_dir():
        for path in sorted(root.glob("*.json")):
            try:
                data = json.loads(path.read_text())
            except (OSError, ValueError) as e:
                raise CorpusError(f"{path.name}: unreadable: {e}") from e
            if not isinstance(data, list):
                raise CorpusError(f"{path.name}: expected a list of patterns")
            for entry in data:
                if not isinstance(entry, dict):
                    raise CorpusError(f"{path.name}: entry is not an object")
                _validate(entry, path.name)
                if entry["id"] in seen:
                    raise CorpusError(f"duplicate corpus id {entry['id']!r}")
                seen.add(entry["id"])
                patterns.append(_parse(entry))
    return tuple(sorted(patterns, key=lambda p: p.id))
