"""Which tools earn their place: Phase 7 findings traced to producers. (AUDIT-208)

``bugbench`` asks which labelled bugs a run found. This asks the opposite, of
engagements that have no labels: of the findings that survived triage, which
producer had pointed at the place first?

**Nearness is not cause.** Nothing in an audit records that a reviewer was led
to a line by a scanner. What the artifacts hold is a location on each side, so
the measurement is "this tool had flagged within :data:`NEAR` lines". A tool
that flags every third line is near everything. ``expectedNear`` is how many
findings its hits would be near if the findings had been scattered over the same
files at random, and ``lift`` is the ratio. A lift around 1 is a tool whose hits
say nothing about where the bugs are, however many findings it is near.

**Silence is not noise.** A detector for a standard no target used has no yield
and has cost nobody anything. It is reported as ``silent`` and kept.
Two verdicts argue for taking a tool out of the default sweep:

* ``zero-yield``: it fired repeatedly on several engagements and no Phase 7 row
  of any rating was within :data:`FAR` lines. The wide net is deliberate. A
  detector reports the head of a function and a reviewer the line inside it, and
  at :data:`NEAR` alone ``signature-scan`` looked worthless on a target where it
  had named the very function whose digest lacked a chain id.
* ``below-chance``: enough hits that chance predicts several findings, and far
  fewer than that. A detector that reports file headers scores low for that
  reason alone, so read the findings' titles before acting on this one.

**What the next audit gets from it.** A tool mixes good detectors with bad ones, so
:func:`learn_order` weighs each detector: how often its hits were near a finding,
against chance. The triage step puts the hits of one severity in that order when
:data:`HISTORY_ENV` names the ``attribution.json``. It removes nothing: the worst
detector of 30 audits was still near a real finding now and then. And it does
nothing unless the order proved better than severity alone on audits that were kept
out of the weights.
"""

from __future__ import annotations

import json
import os
import re
from bisect import bisect_left, bisect_right
from collections.abc import Iterable, Mapping
from dataclasses import asdict, dataclass, field
from pathlib import Path

#: Lines between a hit and a finding for the hit to count as pointing at it.
NEAR = 5
#: The wider net a tool must also miss with before it is called zero-yield.
FAR = 25
#: What it takes to call a tool zero-yield rather than unlucky.
MIN_ENGAGEMENTS = 3
MIN_HITS = 10
#: Below-chance needs this many findings expected, and at most this lift.
MIN_EXPECTED = 5.0
MAX_LIFT = 0.25

#: Where the triage step finds the ``attribution.json`` to order by.
HISTORY_ENV = "AUDIT_CORE_HISTORY"
#: Added to both sides of a weight, so that a few hits cannot move it far.
PRIOR = 5.0
#: The most findings chance may predict for one detector in one audit. Above it the
#: audit counts in proportion: one target with 5,000 style hits is still one target.
AUDIT_CAP = 10.0
#: How many hits a reviewer is assumed to read when an order is measured.
READ = 100
#: Audits with findings it takes before an order is measured at all.
MIN_AUDITS = 5

_SKIP_DIRS = frozenset({
    "node_modules", "lib", "src", "contracts", "test", "out", "cache", "artifacts",
    "target", "venv", "deployments"})

_RANK = {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
_SURVIVES = frozenset(_RANK) - {"informational"}
_SOURCE_SITE_RE = re.compile(r"^(.+?\.(?:sol|vy|circom|yul))(?::(\w+))?")

YIELDS, WEAK, ZERO_YIELD, BELOW_CHANCE, SILENT, NOT_RUN, NO_FINDINGS = (
    "yields", "weak", "zero-yield", "below-chance", "silent", "not-run", "emits-no-findings")


# ── pure core ───────────────────────────────────────────────────────────────


@dataclass(frozen=True, slots=True)
class Hit:
    file: str
    line: int
    rank: int
    detector: str = ""


@dataclass(frozen=True, slots=True)
class Survivor:
    """One Phase 7 finding, with where it is and who recorded it."""

    id: str
    title: str
    severity: str
    file: str = ""
    line: int = 0
    phase: str = ""
    sourceId: str = ""
    lanes: tuple[str, ...] = ()
    #: False for a row that is in Phase 7 but was not rated low or above.
    rated: bool = True


@dataclass(frozen=True, slots=True)
class Engagement:
    name: str
    survivors: tuple[Survivor, ...]
    #: tool → its located hits. A tool that ran and found nothing has ``()``.
    hits: Mapping[str, tuple[Hit, ...]]
    #: tool → seconds, for the runs that recorded it.
    seconds: Mapping[str, float] = field(default_factory=dict)
    #: MCP tool names the phase ledger says ran.
    ran: frozenset[str] = frozenset()


@dataclass(slots=True)
class ToolYield:
    """What one producer contributed over every engagement."""

    tool: str
    engagementsRun: int = 0
    engagementsFired: int = 0
    hits: int = 0
    #: Rated findings this tool had flagged within NEAR lines of.
    findingsNear: int = 0
    #: … and no other tool had.
    findingsOnlyNear: int = 0
    expectedNear: float = 0.0
    lift: float | None = None
    #: Findings near a hit that ended up rated above what the tool said.
    upgraded: int = 0
    #: Share of hits with no rated finding within NEAR lines.
    noiseRatio: float | None = None
    #: Phase 7 rows of any rating within FAR lines. The zero-yield test.
    anyRowWithinFar: int = 0
    seconds: float | None = None
    verdict: str = NOT_RUN


def rank_of(severity: object) -> int:
    return _RANK.get(str(severity or "").strip().lower(), 0)


def covered_lines(lines: Iterable[int], reach: int, last: int) -> int:
    """How many of lines 1..*last* are within *reach* of one of *lines*."""
    total, upto = 0, 0
    for line in sorted(set(lines)):
        start, end = max(line - reach, upto + 1, 1), min(line + reach, last)
        if end >= start:
            total += end - start + 1
            upto = end
    return total


def _within(lines: list[int], at: int, reach: int) -> tuple[int, int]:
    """The slice of sorted *lines* within *reach* of *at*."""
    return bisect_left(lines, at - reach), bisect_right(lines, at + reach)


def _file_lengths(engagement: Engagement) -> dict[str, int]:
    """The last line anything mentioned, per file.

    The sources are often gone by the time an audit is measured. This is a
    lower bound on the length, so ``expectedNear`` errs high and ``lift`` low.
    """
    out: dict[str, int] = {}
    for hits in engagement.hits.values():
        for hit in hits:
            out[hit.file] = max(out.get(hit.file, 0), hit.line)
    for row in engagement.survivors:
        if row.file:
            out[row.file] = max(out.get(row.file, 0), row.line)
    return out


def _verdict(row: ToolYield) -> str:
    if not row.engagementsRun:
        return NOT_RUN
    if not row.hits:
        return SILENT
    if (not row.anyRowWithinFar and row.engagementsFired >= MIN_ENGAGEMENTS
            and row.hits >= MIN_HITS):
        return ZERO_YIELD
    if row.expectedNear >= MIN_EXPECTED and (row.lift or 0) <= MAX_LIFT:
        return BELOW_CHANCE
    if row.findingsNear and (row.lift or 0) > 1.5:
        return YIELDS
    return WEAK


def attribute(engagements: Iterable[Engagement]) -> tuple[list[ToolYield], list[dict]]:
    """``(per-tool yield, per-finding trace)``. Pure."""
    rows: dict[str, ToolYield] = {}
    noisy: dict[str, int] = {}
    traces: list[dict] = []
    for eng in engagements:
        lengths = _file_lengths(eng)
        near: dict[int, list[str]] = {}
        for tool, hits in eng.hits.items():
            row = rows.setdefault(tool, ToolYield(tool))
            row.engagementsRun += 1
            row.engagementsFired += bool(hits)
            row.hits += len(hits)
            if tool in eng.seconds:
                row.seconds = round((row.seconds or 0.0) + eng.seconds[tool], 3)
            by_file: dict[str, list[Hit]] = {}
            for hit in sorted(hits, key=lambda h: h.line):
                by_file.setdefault(hit.file, []).append(hit)
            lines = {f: [h.line for h in hs] for f, hs in by_file.items()}
            used: set[tuple[str, int]] = set()
            for i, finding in enumerate(eng.survivors):
                if not finding.line or finding.file not in lines:
                    continue
                here = lines[finding.file]
                lo, hi = _within(here, finding.line, FAR)
                row.anyRowWithinFar += hi > lo
                if not finding.rated:
                    continue
                length = max(lengths[finding.file], 1)
                row.expectedNear += covered_lines(here, NEAR, length) / length
                lo, hi = _within(here, finding.line, NEAR)
                if hi > lo:
                    near.setdefault(i, []).append(tool)
                    row.findingsNear += 1
                    used.update((finding.file, k) for k in range(lo, hi))
                    row.upgraded += rank_of(finding.severity) > max(
                        h.rank for h in by_file[finding.file][lo:hi])
            noisy[tool] = noisy.get(tool, 0) + len(hits) - len(used)
        for i, finding in enumerate(eng.survivors):
            if not finding.rated:
                continue
            tools = sorted(near.get(i, ()))
            if len(tools) == 1:
                rows[tools[0]].findingsOnlyNear += 1
            traces.append({
                "engagement": eng.name, "id": finding.id, "title": finding.title,
                "severity": finding.severity, "file": finding.file,
                "line": finding.line, "sourcePhase": finding.phase,
                "sourceId": finding.sourceId, "lanes": list(finding.lanes),
                "scannersNear": tools,
            })
    for tool, row in rows.items():
        row.expectedNear = round(row.expectedNear, 2)
        if row.expectedNear:
            row.lift = round(row.findingsNear / row.expectedNear, 2)
        if row.hits:
            row.noiseRatio = round(noisy[tool] / row.hits, 4)
        row.verdict = _verdict(row)
    ranked = sorted(rows.values(), key=lambda r: (
        -r.findingsOnlyNear, -(r.lift or 0) * bool(r.findingsNear),
        -r.findingsNear, r.noiseRatio or 0, r.tool))
    return ranked, traces


def _sites(engagement: Engagement) -> list[tuple[str, int, bool, float]]:
    """``(detector, rank, near a finding, chance of that)`` per distinct hit."""
    lengths = _file_lengths(engagement)
    lines: dict[str, list[int]] = {}
    for row in engagement.survivors:
        if row.rated and row.file and row.line:
            lines.setdefault(row.file, []).append(row.line)
    chance = {}
    for file, at in lines.items():
        at.sort()
        length = max(lengths[file], 1)
        chance[file] = covered_lines(at, NEAR, length) / length
    ranks: dict[tuple[str, str, int], int] = {}
    for tool, hits in engagement.hits.items():
        for hit in hits:
            key = (hit.detector or tool, hit.file, hit.line)
            ranks[key] = max(ranks.get(key, 0), hit.rank)
    out = []
    for (detector, file, line), rank in ranks.items():
        lo, hi = _within(lines.get(file, []), line, NEAR)
        out.append((detector, rank, hi > lo, chance.get(file, 0.0)))
    return out


def _weight(near: float, expected: float) -> float:
    return (near + PRIOR) / (expected + PRIOR)


def _near_share(rows: list[tuple[tuple[float, ...], bool]]) -> float:
    """Share of the first :data:`READ` rows near a finding, ties in random order."""
    groups: dict[tuple[float, ...], list[int]] = {}
    for score, hit in rows:
        group = groups.setdefault(score, [0, 0])
        group[0] += 1
        group[1] += hit
    left = total = min(READ, len(rows))
    found = 0.0
    for _score, (size, near) in sorted(groups.items(), reverse=True):
        take = min(size, left)
        found += near * take / size
        left -= take
    return found / total if total else 0.0


def learn_order(engagements: Iterable[Engagement]) -> tuple[list[dict], dict]:
    """``(weight per detector, how the order did on held-out audits)``. Pure."""
    audits = []
    for engagement in engagements:
        sites = _sites(engagement)
        if any(near for _d, _r, near, _c in sites):
            audits.append(sites)
    # detector -> [near, expected] in each audit
    counts: list[dict[str, list[float]]] = []
    for sites in audits:
        own: dict[str, list[float]] = {}
        for detector, _rank, hit, chance in sites:
            count = own.setdefault(detector, [0.0, 0.0])
            count[0] += hit
            count[1] += chance
        for count in own.values():
            if count[1] > AUDIT_CAP:
                count[0] *= AUDIT_CAP / count[1]
                count[1] = AUDIT_CAP
        counts.append(own)
    total: dict[str, list[float]] = {}
    for own in counts:
        for detector, (near, expected) in own.items():
            count = total.setdefault(detector, [0.0, 0.0, 0.0])
            count[0] += near
            count[1] += expected
            count[2] += 1
    weights: list[dict] = [{
        "detector": detector, "audits": int(audits_with),
        "near": round(near, 2), "expectedNear": round(expected, 2),
        "weight": round(_weight(near, expected), 3),
    } for detector, (near, expected, audits_with) in total.items()]
    weights.sort(key=lambda w: (-w["weight"], w["detector"]))

    plain, ordered, better, worse = 0.0, 0.0, 0, 0
    for sites, own in zip(audits, counts, strict=True):
        without = {
            d: _weight(total[d][0] - count[0], total[d][1] - count[1])
            for d, count in own.items()}
        before = _near_share([((r,), near) for _d, r, near, _c in sites])
        after = _near_share([((r, without[d]), near) for d, r, near, _c in sites])
        plain, ordered = plain + before, ordered + after
        better, worse = better + (after > before), worse + (after < before)
    n = len(audits)
    return weights, {
        "audits": n, "firstHits": READ,
        "bySeverity": round(plain / n, 4) if n else None,
        "withHistory": round(ordered / n, 4) if n else None,
        "auditsBetter": better, "auditsWorse": worse,
        "usable": n >= MIN_AUDITS and ordered > plain and better > worse,
    }


def load_history(path: str | None = None) -> tuple[dict[str, float], str]:
    """``(weight per detector, note)`` from :data:`HISTORY_ENV`. Shell.

    Both are empty when no history is set. A history that cannot be used gives no
    weights and the reason.
    """
    where = os.environ.get(HISTORY_ENV, "") if path is None else path
    if not where:
        return {}, ""
    data = _load(Path(where).expanduser())
    held_out = data.get("heldOut")
    if not isinstance(held_out, dict):
        return {}, f"{HISTORY_ENV} names no attribution.json with learned weights"
    if not held_out.get("usable"):
        return {}, (f"past audits were not used to order the hits: on {held_out.get('audits')} "
                    f"held-out audit(s) that was no better than severity alone")
    weights = {
        str(row["detector"]): float(row["weight"]) for row in _rows(data, "detectors")
        if row.get("detector") and isinstance(row.get("weight"), (int, float))}
    return weights, (f"within one severity, hits are in the order of what "
                     f"{held_out.get('audits')} past audit(s) say about their detector")


def lane_yield(traces: Iterable[dict]) -> list[dict]:
    """Rated findings per Phase 4 lane, and those only one lane found."""
    out: dict[str, dict] = {}
    for trace in traces:
        lanes = trace["lanes"] or [f"(phase {trace['sourcePhase'] or 'unrecorded'})"]
        for lane in lanes:
            row = out.setdefault(lane, {
                "lane": lane, "findings": 0, "onlyThisLane": 0, "highOrCritical": 0})
            row["findings"] += 1
            row["onlyThisLane"] += len(lanes) == 1
            row["highOrCritical"] += rank_of(trace["severity"]) >= _RANK["high"]
    return sorted(out.values(), key=lambda r: (-r["findings"], r["lane"]))


def surface_yield(
    engagements: Iterable[Engagement], tools: Iterable[ToolYield],
) -> list[dict]:
    """Every phase-tagged tool, so what this cannot measure is listed as such."""
    from audit_core.phase_surface import SATISFIED_BY, TOOLS

    engs = list(engagements)
    measured = {row.tool.replace("-", "_"): row for row in tools}
    out = []
    for tool, _cli, phase in TOOLS:
        via = [a for a, members in SATISFIED_BY.items() if tool in members]
        runs = sum(tool in e.ran or any(a in e.ran for a in via) for e in engs)
        row = measured.get(tool)
        spent = [e.seconds[tool] for e in engs if tool in e.seconds]
        out.append({
            "tool": tool, "phase": phase,
            "engagementsRun": max(runs, row.engagementsRun if row else 0),
            "verdict": row.verdict if row else NO_FINDINGS if runs else NOT_RUN,
            "seconds": round(sum(spent), 3) if spent else row.seconds if row else None,
        })
    return out


# ── reading an audit directory ──────────────────────────────────────────────


def _load(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _rows(data: Mapping, key: str) -> list[dict]:
    rows = data.get(key)
    return [r for r in rows if isinstance(r, dict)] if isinstance(rows, list) else []


def _int(value: object) -> int:
    try:
        return int(value)  # type: ignore[call-overload]
    except (TypeError, ValueError):
        return 0


def _survivor(row: dict, p4: Mapping[str, dict], promoted: Mapping[str, str]) -> Survivor:
    own, source = str(row.get("id") or ""), str(row.get("sourceId") or "")
    origin = p4.get(source) or p4.get(promoted.get(own, "")) or p4.get(own) or {}
    site = _SOURCE_SITE_RE.match(source)
    lanes = origin.get("foundByLanes") or [origin.get("lane") or origin.get("tool")]
    severity = str(row.get("severity") or "").strip().lower()
    return Survivor(
        id=own, title=str(row.get("title") or "")[:160], severity=severity,
        file=str(origin.get("file") or row.get("file") or (site.group(1) if site else "")),
        line=_int(origin.get("line") or row.get("line")),
        phase=str(row.get("sourcePhase") or ""), sourceId=source,
        lanes=tuple(sorted({str(x) for x in lanes if x})),
        rated=severity in _SURVIVES,
    )


def read_engagement(output_dir: Path, name: str = "") -> Engagement | None:
    """One completed audit, or ``None`` when Phase 7 produced nothing to trace."""
    root = Path(output_dir)
    triaged = _rows(_load(root / "p7_severity_triage/triaged-findings.json"), "findings")
    if not triaged:
        return None
    p4 = {str(f.get("id")): f
          for f in _rows(_load(root / "p4_manual_review/findings.json"), "findings")}
    promoted = {
        str(c.get("id")): str(c.get("findingId") or c.get("sourceId") or "")
        for c in _rows(_load(root / "p6_exploit_development/exploit-prep.json"), "candidates")}
    hits: dict[str, tuple[Hit, ...]] = {}
    for run in _rows(_load(root / "p3_automated_triage/static-analysis.json"), "runs"):
        located = tuple(
            Hit(str(h.get("file") or ""), line,
                rank_of(h.get("severity")), str(h.get("detector") or ""))
            for h in _rows(run, "findings")
            # One finding may stand for several places in a contract.
            for line in (_int(h.get("line")), *map(_int, h.get("otherLines") or []))
            # Without a line there is no place to be near, and a project-level
            # hit's line is a formality.
            if h.get("file") and line and not h.get("projectLevel"))
        # An error row's silence says nothing, so it is not a run. What a
        # partial run did find still counts.
        if located or run.get("status") == "ok":
            tool = str(run.get("tool") or "")
            hits[tool] = hits.get(tool, ()) + located
    ledger = _load(root / "phase-ledger.json")
    runs = ledger.get("runs")
    runs = runs if isinstance(runs, dict) else {}
    passes = ledger.get("passSeconds")
    seconds = {str(k): float(v) for k, v in (
        passes.items() if isinstance(passes, dict) else ())
        if isinstance(v, (int, float))}
    seconds.update({
        str(k): float(v["seconds"]) for k, v in runs.items()
        if isinstance(v, dict) and isinstance(v.get("seconds"), (int, float))})
    return Engagement(
        name=name or root.name,
        survivors=tuple(_survivor(r, p4, promoted)
                        for r in triaged if not r.get("duplicateOf")),
        hits=hits, seconds=seconds, ran=frozenset(map(str, runs)),
    )


def find_engagements(roots: Iterable[Path]) -> list[tuple[str, Path]]:
    """Every audit directory at or below *roots*, named by its path from there."""
    found: dict[Path, str] = {}
    for root in roots:
        root = Path(root).resolve()
        for here, dirs, _files in os.walk(root):
            if "p7_severity_triage" in dirs:
                out = Path(here)
                rel = out.relative_to(root).as_posix()
                found.setdefault(out, root.name if rel == "." else rel)
            # An audit directory holds no other audit, and the target beside it
            # is mostly vendored code.
            dirs[:] = [] if "p7_severity_triage" in dirs else [
                d for d in sorted(dirs) if d not in _SKIP_DIRS and not d.startswith(".")]
    return sorted((name, path) for path, name in found.items())


def run_attribution(roots: Iterable[Path]) -> dict:
    """Measure every engagement under *roots*."""
    engagements, empty = [], []
    for name, path in find_engagements(roots):
        eng = read_engagement(path, name)
        if eng is None:
            empty.append(name)
        else:
            engagements.append(eng)
    tools, traces = attribute(engagements)
    detectors, held_out = learn_order(engagements)
    located = sum(bool(t["file"] and t["line"]) for t in traces)
    timed = sum(row.seconds is not None for row in tools)
    from audit_core.phases.p3_automated_triage.scan_all import DEMOTED

    notes = [
        f"scannersNear means a hit within {NEAR} lines. No artifact records that "
        f"a scanner led a reviewer to a finding, so read lift, not the count.",
    ]
    if len(traces) > located:
        notes.append(f"{len(traces) - located} of {len(traces)} rated findings carry "
                     f"no line and cannot be credited to any scanner")
    if engagements and timed < len(tools):
        notes.append(f"{len(tools) - timed} of {len(tools)} tools have no recorded "
                     f"runtime: the ledger holds it only for runs since it was added")
    if not engagements:
        notes.append("no completed audit found: nothing here has a "
                     "p7_severity_triage/triaged-findings.json with findings")
    return {
        "engagements": [{
            "name": e.name, "rows": len(e.survivors),
            "rated": sum(s.rated for s in e.survivors), "scannersRun": len(e.hits),
        } for e in engagements],
        "engagementsWithoutFindings": empty,
        "tools": [asdict(row) for row in tools],
        "surface": surface_yield(engagements, tools),
        "lanes": lane_yield(traces),
        "detectors": detectors,
        "heldOut": held_out,
        "zeroYield": [r.tool for r in tools if r.verdict == ZERO_YIELD],
        "belowChance": [r.tool for r in tools if r.verdict == BELOW_CHANCE],
        "demoted": dict(DEMOTED),
        "findings": traces,
        "degraded": not engagements,
        "notes": notes,
    }
