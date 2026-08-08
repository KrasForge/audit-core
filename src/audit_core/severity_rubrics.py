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

#: THE severity ladder, most severe first. Every consumer that orders tiers
#: reads this one; there were two hand-maintained copies and they disagreed.
#: 8A's had `Gas` and no `Invalid`; `render._severity_table`'s had `Invalid` and
#: no `Gas`, and put `Informational` above `QA` where 8A put it below — so a
#: `Gas` finding 8A had happily minted `G-01` sorted after `Invalid`, beneath
#: every real tier. Two ladders for one vocabulary is how #3610 and #3613
#: happened; this is the third copy and the last. (#3674)
SEVERITY_LADDER: tuple[str, ...] = (
    "Critical", "High", "Medium", "Low", "QA", "Gas", "Informational",
    "Invalid",
)

#: The tier that is its own DELIVERABLE rather than a row in the findings
#: table. Code4rena and CodeHawks award the gas pot separately, judge it
#: separately, and want a different format: a table of instances with estimated
#: savings, not an impact/PoC/remediation write-up. (#3674)
GAS_TIER = "Gas"


def ladder_rank(severity: str) -> int:
    """Position of *severity* on :data:`SEVERITY_LADDER`; unknown sorts last."""
    label = str(severity or "").strip()
    for i, tier in enumerate(SEVERITY_LADDER):
        if label.casefold() == tier.casefold():
            return i
    return len(SEVERITY_LADDER)


def is_gas_tier(severity: str) -> bool:
    """Whether *severity* is the separately-awarded gas tier. (#3674)"""
    return str(severity or "").strip().casefold() == GAS_TIER.casefold()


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


def tiers_for(platform: str = "default") -> list[str]:
    """Every distinct severity label *platform*'s matrix can emit. (#3610)

    The apply tool's schema hint hardcoded "Critical | High | Medium | Low |
    Info" — which on a Code4rena run offers a Low tier that platform does not
    have and omits the QA label the framework itself writes. `severity_prep`
    got this right in the same run ("Code4rena: no Critical tier, so top
    severity is High"); the hint contradicted it.
    """
    matrix = rubric_for(platform).get("matrix") or {}
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3,
             "informational": 4, "info": 4, "qa": 5, "invalid": 6, "gas": 7}
    seen = {str(v).strip() for v in matrix.values() if str(v).strip()}
    return sorted(seen, key=lambda s: (order.get(s.lower(), 9), s.lower()))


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
