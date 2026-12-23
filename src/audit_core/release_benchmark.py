"""Recall, precision and cost of each release, and what got worse. (AUDIT-212)

``bugbench`` scores one set of runs. This turns such a score into a row of a
history and compares it with the release before.

**Two surfaces, never mixed.** ``report`` is what an audit put in front of the
client: Phase 7 findings rated Medium or above. ``scan`` is what the detectors
emit with no model involved. CI can produce the second on every change; the
first needs an audit to have been run.

**What each number counts**

* *recall*: labelled bugs that a finding matches. A match means the finding
  points at the code the bug is in, by line or by name. It does not show that
  the finding describes that bug, so recall on ``scan`` flatters a detector that
  flags much. The upper bound adds bugs with only a weak match, which
  ``bugbench`` leaves to a person.
* *precision*: findings that match a labelled bug. It is a floor. The corpora
  label the bugs a contest paid for, and a correct finding nobody was paid for
  counts against it. Compare it between releases; do not quote it alone.
* *tokens per verified finding*: tokens spent over Medium-or-above findings that
  pass the AUDIT-INV-01 gate. A run with no usage record or no verified finding
  has no such number, and ``None`` is what it says.

**Releases are compared on the targets both ran.** A release scored on an easier
set would otherwise look like progress.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable, Mapping
from pathlib import Path

from audit_core.bugbench import (
    AUTOMATIC,
    LabelledBug,
    collect_findings,
    load_corpus,
    match_strength,
)
from audit_core.models import effective_severity
from audit_core.token_usage import ARTIFACT as USAGE_ARTIFACT
from audit_core.validation_gate import admission_error

SCHEMA = "audit-core.release-benchmark/v1"
REPORT, SCAN = "report", "scan"
SURFACES = (REPORT, SCAN)
_PAYABLE = frozenset({"critical", "high", "medium"})

#: Percentage points recall or precision may fall before it is a regression.
TOLERANCE_POINTS = 2.0
#: Percent the tokens per verified finding may rise.
TOLERANCE_COST_PCT = 20.0


# ── one target ───────────────────────────────────────────────────────────────


def _payable(row: dict) -> bool:
    return str(effective_severity(row) or "").strip().lower() in _PAYABLE


def _rows(run: Path, rel: str) -> list[dict] | None:
    try:
        data = json.loads((run / rel).read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError):
        return None
    rows = data.get("findings") if isinstance(data, dict) else None
    return [r for r in rows if isinstance(r, dict)] if isinstance(rows, list) else None


def reported_findings(run: Path) -> list[dict] | None:
    """Findings the audit would have submitted, or ``None`` if it never got there."""
    rows = _rows(run, "p7_severity_triage/triaged-findings.json")
    if rows is None:
        return None
    # Triage rows carry no location; the Phase 4 and 6 rows they came from do.
    place: dict[str, dict] = {}
    for rel in ("p4_manual_review/findings.json",
                "p6_exploit_development/validated-findings.json"):
        for r in _rows(run, rel) or []:
            for key in ("id", "sourceId"):
                if r.get(key):
                    place[str(r[key])] = {**place.get(str(r[key]), {}),
                                          **{k: v for k, v in r.items() if v}}
    out = []
    for r in rows:
        if not _payable(r):
            continue
        origin = {**place.get(str(r.get("sourceId") or ""), {}),
                  **place.get(str(r.get("id") or ""), {})}
        located = {k: origin[k] for k in ("file", "line", "function", "description")
                   if origin.get(k) and not r.get(k)}
        out.append({**r, **located})
    return out


def scan_error(run: Path) -> str:
    """``""`` when the detectors read this target, else why there is no score.

    A tree whose layout the source finder does not know yields no finding in
    every tool. Scored, that is 0% recall for detectors that saw nothing.
    """
    try:
        data = json.loads((run / "p3_automated_triage" / "static-analysis.json")
                          .read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError):
        return "the run has no static-analysis.json"
    tools = len(data.get("runs") or []) if isinstance(data, dict) else 0
    if not tools:
        return "static-analysis.json records no tool"
    if 2 * len(data.get("coverageUnknownTools") or []) > tools:
        return "the detectors read no source in this target"
    return ""


def verified_findings(run: Path) -> int | None:
    """Medium-or-above findings with a proof the gate accepts."""
    rows = _rows(run, "p6_exploit_development/validated-findings.json")
    if rows is None:
        return None
    triaged = {str(r.get("id")): r for r in
               _rows(run, "p7_severity_triage/triaged-findings.json") or []}
    return sum(
        1 for r in rows
        if not r.get("nonExploit") and not admission_error(r)
        and _payable(triaged.get(str(r.get("id")), r)))


def tokens_spent(run: Path) -> int | None:
    try:
        data = json.loads((run / USAGE_ARTIFACT).read_text(encoding="utf-8"))
        total = data["tokens"]["total"]
    except (OSError, ValueError, KeyError, TypeError):
        return None
    return total if isinstance(total, int) and total > 0 else None


def score(bugs: Iterable[LabelledBug], findings: Iterable[dict]) -> dict:
    """Both directions of the match for one target. Pure.

    Several findings may describe one bug. Each of them is right, so all count
    for precision and the bug counts once for recall.
    """
    hit: set[str] = set()
    maybe: set[str] = set()
    matched = pending = total = 0
    bugs = list(bugs)
    for finding in findings:
        total += 1
        strengths = {b.bugId: match_strength(b, finding)[0] for b in bugs}
        sure = {i for i, s in strengths.items() if s in AUTOMATIC}
        weak = {i for i, s in strengths.items() if s and s not in AUTOMATIC}
        hit |= sure
        maybe |= weak
        matched += bool(sure)
        pending += bool(weak and not sure)
    return {
        "labelled": len(bugs), "hit": len(hit), "pendingBugs": len(maybe - hit),
        "findings": total, "matched": matched, "pendingFindings": pending,
        "missed": sorted(b.bugId for b in bugs if b.bugId not in hit),
    }


# ── across targets ───────────────────────────────────────────────────────────


def _pct(n: int, d: int) -> float | None:
    return round(100.0 * n / d, 1) if d else None


def summarise(per_target: Mapping[str, dict]) -> dict:
    """Pooled metrics. ``None`` is "not measured" throughout."""
    rows = list(per_target.values())

    def add(key: str) -> int:
        return sum(int(r.get(key) or 0) for r in rows)

    # Cost only over targets that recorded both halves of the ratio: tokens of
    # a run whose verified count is unknown would inflate it, and the reverse.
    priced = [r for r in rows
              if r.get("tokens") is not None and r.get("verified") is not None]
    tokens = sum(r["tokens"] for r in priced)
    verified = sum(r["verified"] for r in priced)
    return {
        "targets": len(rows),
        "labelled": add("labelled"),
        "findings": add("findings"),
        "recallPct": _pct(add("hit"), add("labelled")),
        "recallUpperPct": _pct(add("hit") + add("pendingBugs"), add("labelled")),
        "precisionPct": _pct(add("matched"), add("findings")),
        "precisionUpperPct": _pct(add("matched") + add("pendingFindings"), add("findings")),
        "verifiedFindings": (
            sum(r["verified"] for r in rows if r.get("verified") is not None)
            if any(r.get("verified") is not None for r in rows) else None),
        "costTargets": len(priced),
        "tokens": tokens if priced else None,
        "tokensPerVerifiedFinding": round(tokens / verified) if verified else None,
    }


def corpus_digest(corpus: Mapping[str, list[LabelledBug]], targets: Iterable[str]) -> dict:
    """Target → digest of its labels, so a relabelled target is not compared."""
    return {
        t: hashlib.sha256(json.dumps(
            [[b.bugId, b.description, list(b.loci)] for b in corpus[t]],
            sort_keys=True).encode()).hexdigest()[:16]
        for t in targets}


def compare(current: dict, previous: dict | None) -> dict:
    """What got worse since *previous*, on the targets both releases ran.

    ``status``: ``no-baseline``, ``not-comparable``, ``pass`` or ``regressed``.
    A metric only one side measured is listed as such and decides nothing.
    """
    if previous is None:
        return {"status": "no-baseline", "against": "", "targets": [], "regressions": [],
                "notMeasured": []}
    common = sorted(
        t for t, row in current["perTarget"].items()
        if previous["perTarget"].get(t, {}).get("labels") == row["labels"])
    result: dict = {"against": previous["release"], "targets": common,
                    "regressions": [], "notMeasured": []}
    if not common:
        return {"status": "not-comparable", **result}
    now, then = (summarise({t: e["perTarget"][t] for t in common})
                 for e in (current, previous))
    for metric in ("recallPct", "precisionPct", "tokensPerVerifiedFinding"):
        a, b = then[metric], now[metric]
        if a is None or b is None:
            result["notMeasured"].append(metric)
            continue
        if metric == "tokensPerVerifiedFinding":
            worse = b > a * (1 + TOLERANCE_COST_PCT / 100)
        else:
            worse = b < a - TOLERANCE_POINTS
        if worse:
            result["regressions"].append({"metric": metric, "was": a, "now": b})
    lost = {t: sorted(set(current["perTarget"][t]["missed"])
                      - set(previous["perTarget"][t]["missed"])) for t in common}
    result["newlyMissed"] = {t: ids for t, ids in lost.items() if ids}
    return {"status": "regressed" if result["regressions"] else "pass", **result}


# ── shell ────────────────────────────────────────────────────────────────────


def load_history(path: Path) -> list[dict]:
    """The recorded releases, oldest first. A damaged file is an error.

    Treating it as empty would make the next check pass for want of a baseline.
    """
    if not path.exists():
        return []
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or data.get("schema") != SCHEMA \
            or not isinstance(data.get("releases"), list):
        raise ValueError(f"{path} is not a {SCHEMA} history")
    return data["releases"]


def run_release_benchmark(
    ground_truth: Path,
    runs: Mapping[str, Path],
    *,
    release: str,
    surface: str = REPORT,
    history: list[dict] | None = None,
) -> dict:
    """Score *runs* as *release* and compare with the last one on this surface."""
    if surface not in SURFACES:
        raise ValueError(f"surface must be one of {', '.join(SURFACES)}")
    corpus = load_corpus(ground_truth)
    per_target: dict[str, dict] = {}
    not_scored: dict[str, str] = {}
    for target, bugs in corpus.items():
        run = runs.get(target)
        if run is None:
            not_scored[target] = "not run"
            continue
        if surface == REPORT:
            findings = reported_findings(run)
            if findings is None:
                not_scored[target] = "the run has no Phase 7 triage"
                continue
            cost = {"verified": verified_findings(run), "tokens": tokens_spent(run)}
        else:
            if error := scan_error(run):
                not_scored[target] = error
                continue
            findings = [f for f in collect_findings(run)
                        if f.get("source") == "p3_automated_triage"]
            cost = {"verified": None, "tokens": None}
        per_target[target] = {**score(bugs, findings), **cost}
    for target, digest in corpus_digest(corpus, per_target).items():
        per_target[target]["labels"] = digest
    entry = {
        "release": release,
        "surface": surface,
        "metrics": summarise(per_target),
        "perTarget": per_target,
    }
    earlier = [h for h in history or []
               if h.get("surface") == surface and h.get("release") != release]
    out = {**entry, "notScored": not_scored,
           "comparison": compare(entry, earlier[-1] if earlier else None)}
    if not per_target:
        out["skippedReason"] = "no corpus target has a run to score"
    return out


def record(history: list[dict], result: dict) -> dict:
    """The history document with *result* in it, replacing the same release."""
    entry = {k: result[k] for k in ("release", "surface", "metrics", "perTarget")}
    key = (entry["release"], entry["surface"])
    kept = list(history)
    for i, held in enumerate(kept):
        if (held.get("release"), held.get("surface")) == key:
            kept[i] = entry
            break
    else:
        kept.append(entry)
    return {"schema": SCHEMA, "releases": kept}


def _cell(value: object, unit: str = "") -> str:
    return "not measured" if value is None else f"{value:,}{unit}" if isinstance(
        value, int) else f"{value}{unit}"


def format_result(result: dict) -> str:
    """A short Markdown summary for the CI job page."""
    m, c = result["metrics"], result["comparison"]
    lines = [
        f"## Benchmark: {result['release']} ({result['surface']})", "",
        "| Metric | Value |", "|---|---|",
        f"| Targets scored | {m['targets']} |",
        f"| Labelled bugs pointed at (recall) | {_cell(m['recallPct'], '%')} (up to {_cell(m['recallUpperPct'], '%')}) |",
        f"| Precision, at least | {_cell(m['precisionPct'], '%')} |",
        f"| Verified High/Medium | {_cell(m['verifiedFindings'])} |",
        f"| Tokens per verified High/Medium | {_cell(m['tokensPerVerifiedFinding'])} |", "",
        f"Against {c['against'] or 'nothing'}: **{c['status']}** on {len(c['targets'])} "
        "shared target(s).",
    ]
    lines += [f"- not scored: {t} ({why})" for t, why in result["notScored"].items()]
    lines += [f"- {r['metric']}: from {r['was']} to {r['now']}" for r in c["regressions"]]
    lines += [f"- newly missed in {t}: {', '.join(ids)}"
              for t, ids in c.get("newlyMissed", {}).items()]
    return "\n".join(lines) + "\n"
