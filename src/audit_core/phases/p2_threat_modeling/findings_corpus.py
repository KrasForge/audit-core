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


def build_checklist(fingerprint: dict, sources: list[tuple[str, str]]) -> dict:
    """Assemble the ``checklist.json`` artefact for a run.

    Matches the corpus against the fingerprint and localises each pattern, then
    emits a checklist ordered by severity (high first) with the specific sites to
    inspect and per-severity counts.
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
    return {"items": items, "counts": counts}


# -- typed-model relevance and preconditions (#3836) -------------------------
#
# `_is_relevant` gates a pattern on category / ERC substrings, and every
# pattern carries `preconditions[]` that nothing ever evaluated, so a pattern
# that passed the gate matched every site of the right shape. With the model
# on, this asks per pattern "is it relevant to this target?" over the
# fingerprint, and per site "does precondition P hold here?" over the code
# around the site. The answers rank the checklist; nothing is deleted.


def _precondition_key(i: int, j: int) -> str:
    return f"pre_{i}_{j}"


def jev_rank_checklist(
    data: dict,
    fingerprint: dict | None,
    repo: Path | None,
    output_dir: Path | None = None,
) -> dict:
    """*data* (a ``checklist.json`` payload) ranked by typed answers.

    Returns *data* unchanged with the model off. With it on: each item carries
    ``jev.relevant`` (the gate result as ``heuristicValue``) and, per site, the
    precondition answers; an item's rank is the best site's weakest
    precondition probability. An item whose every answered site says a
    confident no to a precondition, or that is confidently irrelevant with no
    site answer, moves to ``lowProbability`` with its probabilities, where a
    reviewer can still read it.
    """
    from audit_core import jev
    from audit_core.jev import Noul
    from audit_core.jev_questions import signatures
    from audit_core.jev_state import window_state

    items = [i for i in data.get("items") or [] if isinstance(i, dict)]
    if not jev.enabled() or not items:
        return data
    fp = fingerprint or {}
    rel = jev.ask(
        {"fingerprint": {k: fp.get(k) for k in ("category", "categories", "ercsDetected",
                                                 "protocolType", "unusualPatterns")
                         if fp.get(k)},
         "functions": signatures(repo, limit=200)},
        {f"rel_{n}": Noul(
            f"Is the historical bug pattern {it.get('title')!r} (category "
            f"{it.get('category')!r}) relevant to this target?")
         for n, it in enumerate(items)},
        output_dir=output_dir, phase="p2",
        consumer={f"rel_{n}": f"p2_threat_modeling/checklist.json#items[{it.get('id')}].jev.relevant"
                  for n, it in enumerate(items)},
    )

    # One request per site, every applicable (pattern, precondition) in it.
    site_qs: dict[tuple[str, int], dict] = {}
    for n, it in enumerate(items):
        pres = [str(p) for p in it.get("preconditions") or [] if str(p).strip()]
        if not pres or repo is None:
            continue
        for site in it.get("sites") or []:
            key = (str(site.get("file") or ""), int(site.get("line") or 0))
            if not key[0]:
                continue
            qs = site_qs.setdefault(key, {})
            for j, pre in enumerate(pres):
                qs[_precondition_key(n, j)] = Noul(
                    f"At this site, does this precondition of the pattern "
                    f"{it.get('title')!r} hold: {pre}")
    keys = list(site_qs) if repo is not None else []
    reqs = []
    for f, line in keys:
        assert repo is not None
        state = window_state(repo, f, line, context={"site": f"{f}:{line}"})
        reqs.append((state, site_qs[(f, line)],
                     f"p2_threat_modeling/checklist.json#sites[{f}:{line}]"))
    live = [(k, r) for k, r in zip(keys, reqs, strict=True) if "skippedReason" not in r[0]]
    answers = dict(zip([k for k, _ in live],
                       jev.ask_many([r for _, r in live], output_dir=output_dir, phase="p2"), strict=True))

    kept: list[dict] = []
    low: list[dict] = []
    for n, it in enumerate(items):
        it = dict(it)
        rec: dict = {}
        a = rel.get(f"rel_{n}") if rel else None
        if a is not None:
            rec["relevant"] = a.record(state=jev.noul_state(a), heuristicValue=it.get("reason"))
        pres = [str(p) for p in it.get("preconditions") or [] if str(p).strip()]
        best: float | None = None
        sites = []
        for site in it.get("sites") or []:
            site = dict(site)
            r = answers.get((str(site.get("file") or ""), int(site.get("line") or 0)))
            got = [(j, g) for j in range(len(pres))
                   if r and (g := r.get(_precondition_key(n, j))) is not None]
            if got:
                weakest = min(g.probability for _, g in got)
                site["jev"] = {"preconditions": [
                    g.record(state=jev.noul_state(g), precondition=pres[j])
                    for j, g in got], "probability": round(weakest, 4)}
                best = weakest if best is None else max(best, weakest)
            sites.append(site)
        it["sites"] = sites
        if best is not None:
            rec["rank"] = round(best, 4)
        elif a is not None:
            rec["rank"] = round(a.probability, 4)
        if rec:
            it["jev"] = rec
        refuted = (best is not None and best <= jev.NOUL_NO) or (
            best is None and a is not None and jev.noul_state(a) == "no")
        (low if refuted else kept).append(it)

    kept.sort(key=lambda i: (_SEV_ORDER.get(str(i.get("severity")), 4),
                             -float((i.get("jev") or {}).get("rank", 0.5)), str(i.get("id"))))
    counts = {"high": 0, "medium": 0, "low": 0, "info": 0}
    for i in kept:
        sev = str(i.get("severity"))
        counts[sev] = counts.get(sev, 0) + 1
    out = dict(data)
    out["items"] = kept
    out["counts"] = counts
    if low:
        out["lowProbability"] = low
    return out
