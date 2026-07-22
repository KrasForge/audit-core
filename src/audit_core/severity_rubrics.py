"""Platform severity rubrics as versionable data (#2074).

``severity_calibration`` applies platform-specific impact×likelihood tables
(Cantina / Code4rena / Sherlock / Immunefi). Encoding those tables as **data**
(``json/severity_rubrics.json``) rather than code makes them versionable,
diffable, and per-platform selectable — while the *call* on a specific finding
(what impact, what likelihood) stays a reasoning-layer judgment on top. This
module is the thin loader/lookup over that data.
"""

from __future__ import annotations

import json
from functools import lru_cache
from importlib import resources

_LEVELS = ("high", "medium", "low")


@lru_cache(maxsize=1)
def _data() -> dict:
    raw = (resources.files("audit_core.json") / "severity_rubrics.json").read_text()
    return json.loads(raw)


def version() -> str:
    """The rubric-set version (bump when a table changes)."""
    return str(_data().get("version", ""))


def platforms() -> list[str]:
    """The platforms with an encoded rubric (includes ``default``)."""
    return sorted(_data().get("rubrics", {}))


def rubric_for(platform: str) -> dict:
    """The rubric dict for *platform*, falling back to ``default``."""
    rubrics = _data().get("rubrics", {})
    return rubrics.get(platform.strip().lower()) or rubrics["default"]


def _norm(level: str) -> str:
    lv = (level or "").strip().lower()
    # Accept common synonyms so callers can pass their own vocabulary.
    if lv in ("critical", "severe"):
        return "high"
    if lv in ("informational", "info", "none", "qa"):
        return "low"
    return lv if lv in _LEVELS else "medium"


def severity(impact: str, likelihood: str, *, platform: str = "default") -> str:
    """Look up the calibrated severity for an (impact, likelihood) pair.

    *impact* and *likelihood* are normalized to high/medium/low (common synonyms
    accepted); the result is the platform's Title-case severity label.
    """
    matrix = rubric_for(platform)["matrix"]
    key = f"{_norm(impact)}|{_norm(likelihood)}"
    return matrix.get(key, "Medium")


def as_grid(platform: str = "default") -> list[dict]:
    """The rubric as a flat, renderable grid of ``{impact, likelihood, severity}``."""
    matrix = rubric_for(platform)["matrix"]
    grid: list[dict] = []
    for impact in _LEVELS:
        for likelihood in _LEVELS:
            grid.append({
                "impact": impact,
                "likelihood": likelihood,
                "severity": matrix.get(f"{impact}|{likelihood}", "Medium"),
            })
    return grid
