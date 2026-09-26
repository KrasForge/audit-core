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
    requires_fingerprint: bool = False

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
        requires_fingerprint=bool(entry.get("requiresFingerprint", False)),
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


# -- matching against the fingerprint + smell greps --------------------------


@dataclass(frozen=True)
class CorpusSite:
    """A concrete code site where a pattern's smell was found."""

    file: str
    line: int
    snippet: str

    def to_dict(self) -> dict:
        return {"file": self.file, "line": self.line, "snippet": self.snippet}


@dataclass(frozen=True)
class CorpusMatch:
    """A corpus pattern selected for a run, with where it was localised."""

    pattern: CorpusPattern
    reason: str      # fingerprint | smell | both
    sites: tuple[CorpusSite, ...]

    def to_dict(self) -> dict:
        d = self.pattern.to_dict()
        d["reason"] = self.reason
        d["sites"] = [s.to_dict() for s in self.sites]
        return d


def _as_set(value: object) -> set[str]:
    """Normalise a str or list fingerprint field to a lowercased string set.

    Both branches drop empty/whitespace-only members: an empty string in a list
    axis (``["lending", ""]``) would otherwise survive and, via ``_is_relevant``'s
    two-way substring test, make every corpus pattern "relevant" (``"" in cat`` is
    always true) — a total false-positive blow-up. The str branch already filters
    the scalar form; the list branch is kept consistent here.
    """
    if isinstance(value, str):
        return {value.lower()} if value.strip() else set()
    if isinstance(value, list):
        return {
            str(v).lower()
            for v in value
            if isinstance(v, (str, int)) and str(v).strip()
        }
    return set()


def _fingerprint_axes(fingerprint: dict) -> tuple[set[str], set[str], set[str]]:
    cats = (_as_set(fingerprint.get("category"))
            | _as_set(fingerprint.get("categories"))
            | _as_set(fingerprint.get("protocolType")))
    ercs = (_as_set(fingerprint.get("ercsDetected"))
            | _as_set(fingerprint.get("ercs"))
            | _as_set(fingerprint.get("standards")))
    unusual = (_as_set(fingerprint.get("unusualPatterns"))
               | _as_set(fingerprint.get("patterns")))
    return cats, ercs, unusual


def _is_relevant(pattern: CorpusPattern, axes: tuple[set[str], set[str], set[str]]) -> bool:
    cats, ercs, unusual = axes
    cat = pattern.category.lower()
    # Skip empty axis members defensively: a bare "" would make the two-way
    # substring test ("" in cat) match every pattern. _as_set already filters
    # these out, so this only bites if an empty member reaches here by another
    # path.
    if any(c and (cat in c or c in cat) for c in cats):
        return True
    # Normalise the hyphen so the corpus form (ERC4626) matches Phase-1's
    # hyphenated ercsDetected (ERC-4626) — the ERC axis otherwise never
    # matched. (#979)
    if pattern.erc:
        erc_norm = pattern.erc.lower().replace("-", "")
        if erc_norm in {e.replace("-", "") for e in ercs}:
            return True
    if pattern.pattern.lower() in unusual or pattern.id.lower() in unusual:
        return True
    return False


def _grep_smell(
    smell: str, sources: list[tuple[str, str]], cap: int = 25,
) -> tuple[CorpusSite, ...]:
    try:
        rx = re.compile(smell)
    except re.error:
        return ()
    sites: list[CorpusSite] = []
    for path, text in sources:
        # Number lines on "\n" only (cf. cross_chain_code_scan._lines):
        # str.splitlines() additionally breaks on \r, \f, \v and the Unicode
        # line separators (U+2028/U+2029/NEL), which drifts the reported line
        # vs. the real file's newline-based numbering.
        for i, line in enumerate(text.split("\n"), 1):
            if rx.search(line):
                sites.append(CorpusSite(path, i, line.strip()[:120]))
                if len(sites) >= cap:
                    return tuple(sites)
    return tuple(sites)


def match_corpus(
    fingerprint: dict, sources: list[tuple[str, str]],
) -> list[CorpusMatch]:
    """Select corpus patterns for a run and localise their smells.

    A pattern is selected when it is relevant to the fingerprint (its category,
    ERC, or unusual-pattern axis) or when its smell greps to a concrete site, so
    a known fingerprint pulls in the expected patterns while unrelated ones stay
    out. Each match carries the sites its smell localised to.

    Patterns flagged ``requiresFingerprint`` (the generic weird-ERC20 token
    smells such as ``balanceOf(`` / ``transfer(``, which grep-hit nearly every
    ERC20-touching contract) are never selected on a smell hit alone — they need
    fingerprint relevance too, so they no longer emit on every unrelated run
    (#988). They still select, with sites, for genuinely token-relevant runs.
    """
    axes = _fingerprint_axes(fingerprint)
    matches: list[CorpusMatch] = []
    for pattern in load_corpus():
        relevant = _is_relevant(pattern, axes)
        if pattern.requires_fingerprint and not relevant:
            continue
        sites = _grep_smell(pattern.smell, sources)
        if not relevant and not sites:
            continue
        reason = "both" if relevant and sites else ("fingerprint" if relevant else "smell")
        matches.append(CorpusMatch(pattern, reason, sites))
    return matches


# -- checklist artefact ------------------------------------------------------

_SEV_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}


# -- Jev 2.22: relevance and precondition per (pattern, site) ----------------
#
# `_is_relevant` gates a pattern on a category / ERC substring, and every
# pattern carries `preconditions[]` that nothing ever evaluated, so a pattern
# that passed the gate matched every site of the right shape. With the key set,
# each site is asked, for every pattern localised to it, whether the pattern is
# relevant to this target and whether its preconditions hold in this body.
# Sites below the threshold move to a low-probability list; nothing is
# deleted and the pattern text is unchanged. (#3836)

#: P(preconditions hold at this site) at or above which a site stays on the
#: checklist. A provisional default until measured on bugbench
#: (docs/jev-integration.md §2.7).
PRECONDITION_THRESHOLD = 0.5


def site_questions(patterns: list[CorpusPattern]) -> dict:
    """Two Nouls per pattern localised to one site. Reads ``preconditions``."""
    from audit_core.jev import Noul

    qs: dict = {}
    for p in patterns:
        pre = "; ".join(p.preconditions) or f"the code shape '{p.title}' is present"
        qs[f"relevant:{p.id}"] = Noul(
            f"Is the historical bug pattern '{p.title}' ({p.category}) relevant to "
            f"this target, judged from the fingerprint and the contract?")
        qs[f"precondition:{p.id}"] = Noul(
            f"Do the preconditions of '{p.title}' hold in this function: {pre}? "
            f"Answer about this body, not about the pattern in general.")
    return qs


def apply_site_answers(items: list[dict], answers: dict[tuple[str, int], dict]) -> dict:
    """Fold per-site answers into the checklist items. Pure. (#3836)

    Returns ``{"items": kept, "lowProbability": demoted}``. A site gains
    ``jevPreconditionProbability`` and its decision id; an item keeps the
    sites at or above :data:`PRECONDITION_THRESHOLD`, ranked by that
    probability, and an item with none left moves to ``lowProbability``
    whole. An item with no site, or no answered site, is untouched.
    """
    kept: list[dict] = []
    low: list[dict] = []
    for item in items:
        pid = item["id"]
        answered = False
        rel_prov = None
        for site in item.get("sites") or []:
            ans = answers.get((site["file"], site["line"])) or {}
            pre = ans.get(f"precondition:{pid}")
            rel = ans.get(f"relevant:{pid}")
            if pre is None:
                continue
            answered = True
            site["jevPreconditionProbability"] = round(float(pre.value), 4)
            site["jev"] = {"precondition": pre.provenance()}
            if rel is not None and rel_prov is None:
                rel_prov = {**rel.provenance(), "heuristicValue": item["reason"] != "smell"}
        if not answered:
            kept.append(item)
            continue
        sites = item["sites"]
        above = [s for s in sites if s.get("jevPreconditionProbability", 1.0)
                 >= PRECONDITION_THRESHOLD]
        below = [s for s in sites if s not in above]
        above.sort(key=lambda s: -s.get("jevPreconditionProbability", 1.0))
        item["sites"] = above
        if below:
            item["lowProbabilitySites"] = below
        item["rank"] = max((s.get("jevPreconditionProbability", 0.0) for s in sites),
                           default=0.0)
        if rel_prov:
            item["jev"] = {"relevant": rel_prov}
        (kept if above else low).append(item)
    return {"items": kept, "lowProbability": low}


def ask_site_answers(repo: Path, fingerprint: dict, matches: list[CorpusMatch],
                     jev_root: Path | None) -> dict[tuple[str, int], dict]:
    """One request per site carrying every pattern localised to it. The shell."""
    from audit_core import jev
    from audit_core.jev_state import function_state
    from audit_core.phases.p2_threat_modeling.jev_support import askable, output_root

    by_site: dict[tuple[str, int], list[CorpusPattern]] = {}
    for m in matches:
        for s in m.sites:
            by_site.setdefault((s.file, s.line), []).append(m.pattern)
    fp = {k: fingerprint.get(k) for k in ("category", "categories", "protocolType",
                                          "ercsDetected", "unusualPatterns")
          if fingerprint.get(k)}
    keys, items, consumers = [], [], []
    for (file, line), patterns in by_site.items():
        state = function_state(repo, file, line, context={
            "fingerprint": fp,
            "patterns": [{"id": p.id, "title": p.title, "preconditions": list(p.preconditions)}
                         for p in patterns]})
        if not askable(state):
            continue
        keys.append((file, line))
        items.append((state, site_questions(patterns)))
        consumers.append(f"p2_threat_modeling/checklist.json#sites[{file}:{line}]")
    if not items:
        return {}
    with jev.session(output_root(jev_root), phase="p2") as js:
        results = js.ask_many(items, consumers=consumers)
    return {k: r.answers for k, r in zip(keys, results, strict=True) if r.answers}


def build_checklist(fingerprint: dict, sources: list[tuple[str, str]], *,
                    repo: Path | None = None, jev_root: Path | None = None) -> dict:
    """Assemble the ``checklist.json`` artefact for a run.

    Matches the corpus against the fingerprint and localises each pattern, then
    emits a checklist ordered by severity (high first) with the specific sites to
    inspect and per-severity counts.

    With *repo* and ``TYPESAFE_API_KEY`` set, each site is asked whether its
    patterns' preconditions hold there (Jev 2.22). Without the key the
    artefact is byte-identical to the heuristic one. (#3836)
    """
    matches = match_corpus(fingerprint, sources)
    matches.sort(key=lambda m: (
        _SEV_ORDER.get(m.pattern.severity_prior, 4), m.pattern.id,
    ))

    items: list[dict] = []
    counts = {"high": 0, "medium": 0, "low": 0, "info": 0}
    for m in matches:
        p = m.pattern
        counts[p.severity_prior] = counts.get(p.severity_prior, 0) + 1
        items.append({
            "id": p.id,
            "title": p.title,
            "severity": p.severity_prior,
            "category": p.category,
            "erc": p.erc,
            "pattern": p.pattern,
            "preconditions": list(p.preconditions),
            "example": p.example,
            "reason": m.reason,
            "sites": [s.to_dict() for s in m.sites],
        })
    if repo is not None and any(m.sites for m in matches):
        from audit_core import jev

        if jev.enabled():
            answers = ask_site_answers(Path(repo), fingerprint or {}, matches, jev_root)
            if answers:
                split = apply_site_answers(items, answers)
                items = split["items"]
                counts = {"high": 0, "medium": 0, "low": 0, "info": 0}
                for it in items:
                    counts[it["severity"]] = counts.get(it["severity"], 0) + 1
                return {"items": items, "counts": counts,
                        "lowProbability": split["lowProbability"]}
    return {"items": items, "counts": counts}
