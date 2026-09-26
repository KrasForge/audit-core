"""Scoring the pipeline against **real labelled bugs**, not synthetic snippets. (#3305)

``detector_benchmark`` is the only measurement of detection quality in the repo,
and it scores against 51 hand-written snippets written to match the detectors::

    cases: 51, shapes: 57, unexpected: 0, missed: 0

A perfect score on cases authored for the detectors is a tautology, not a
measurement — which is why it has never once indicated a problem. Meanwhile 480
labelled real bugs across 102 real protocols sit unused in the Web3Bugs ground
truth, each with a description, a severity, a difficulty class (L/S/O) and a
reference URL. audit-core ships 223 MCP tools and there is no evidence about
which of them find real bugs.

This module is the scorer. It answers four questions:

1. **L-class recall** — of the generic-oracle-reachable bugs, how many does a run
   surface? That is the honest denominator for the automated surface; S-class
   (62% of the corpus) is out of its reach by construction, so scoring against
   *all* bugs would understate the pipeline and hide the real gap.
2. **Per-tool attribution** — which tool or lane surfaced each hit. This is the
   number that decides whether a tool earns its runtime.
3. **False-positive budget** — findings that match no labelled bug. Recall alone
   is gameable by reporting everything.
4. **What matched nothing, in both directions** — recorded, never scored
   silently.

**The matcher is the risk.** Get it wrong and this becomes the next thing
reporting a confident number that means nothing. Two design choices contain that:

* **Graded, not binary.** A ``locus`` match (the bug names a contract/function
  the finding also names) and a ``symbol`` match (they share a distinctive code
  identifier) are automatic. A ``weak`` match — mechanism-class overlap only — is
  **not scored**; it goes to an adjudication queue for a human.
* **Recall is a range, not a point.** The lower bound counts only automatic
  matches; the upper bound adds everything pending adjudication. Any run with a
  non-empty queue reports the range and says so. Collapsing that to one number is
  precisely the failure mode this exists to avoid.

**First measurement.** Run over a 10-target slice with the automated surface only
(``scan_all``, 60 producers per target), scored against 45 labelled bugs of which
11 are L-class:

* **L-class recall: 18.2% confirmed, 54.5% upper bound** (2 auto-matched, 4
  pending adjudication of 11).
* **False-positive budget: 99.1%** — 1132 of 1142 emitted findings match no
  labelled bug.
* **Attribution**: proxy-scan 3, access-scan 2, then arithmetic / oracle / pragma
  / rounding / validation at 1 each. The other ~53 producers contributed no
  matched hit on this slice.

That is the first evidence in this repo about which tools find real bugs, and it
is the number every remaining proposal should be judged against. It is a slice,
not the corpus — 92 of 102 targets are unrun and excluded from every figure.

The ground truth carries free-text bug descriptions and **no file/function
field**, so locus matching is best-effort extraction from the description
(``"TokenHandler.safeTransferOut does not work on non-standard compliant
tokens"`` → contract ``TokenHandler``, function ``safeTransferOut``). Where no
locus can be extracted, the bug can only ever reach ``weak`` and lands in the
queue. That limitation is reported, not papered over.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

#: Difficulty classes from the Web3Bugs study.
#:   L — a simple/general testing oracle reaches it (reentrancy, overflow, …)
#:   S — needs a high-level semantic spec (functional/business-logic)
#:   O — out of scope in the study (admin-only, off-chain, doubtful)
CLASS_L = "L"
GENERIC_ORACLE_CLASSES = frozenset({CLASS_L})

#: Match strengths, strongest first. Only the first two are scored.
MATCH_LOCUS = "locus"
MATCH_SYMBOL = "symbol"
MATCH_WEAK = "weak"
AUTOMATIC = (MATCH_LOCUS, MATCH_SYMBOL)

#: `Contract.function` or a bare `functionName(` inside a bug description.
_QUALIFIED_RE = re.compile(r"\b([A-Z]\w+)\.(\w+)\b")
_CALL_RE = re.compile(r"\b(\w{4,})\s*\(")
#: A distinctive code identifier: camelCase or PascalCase, ≥5 chars. Ordinary
#: English words are not — matching on those is how a text matcher turns into a
#: coin flip.
_IDENTIFIER_RE = re.compile(r"\b(?:[a-z]+[A-Z]\w*|[A-Z][a-z]+[A-Z]\w*)\b")

#: Words that look like identifiers but carry no locus information.
_STOP_IDENTIFIERS = frozenset({
    "ERC20", "ERC721", "ERC1155", "ERC4626", "ERC777", "USDT", "USDC", "DAI",
    "WETH", "ETH", "NFT", "DeFi", "TWAP", "AMM", "LP", "MEV",
})


@dataclass(frozen=True, slots=True)
class LabelledBug:
    """One ground-truth bug."""

    target: str
    bugId: str
    category: str
    severity: str
    description: str
    reference: str = ""

    @property
    def generic_reachable(self) -> bool:
        return self.category in GENERIC_ORACLE_CLASSES


@dataclass(frozen=True, slots=True)
class Match:
    """A finding matched to a labelled bug, with how strongly."""

    bugId: str
    findingId: str
    strength: str
    evidence: str
    tool: str = ""


def load_ground_truth(path: Path) -> list[LabelledBug]:
    """Load one target's ground-truth JSON into :class:`LabelledBug` records."""
    try:
        data = json.loads(Path(path).read_text(errors="replace"))
    except (OSError, ValueError):
        return []
    if not isinstance(data, dict):
        return []
    target = str(data.get("target") or Path(path).stem)
    out: list[LabelledBug] = []
    for row in data.get("bugs") or []:
        if not isinstance(row, dict):
            continue
        out.append(LabelledBug(
            target=target,
            bugId=str(row.get("bugId") or ""),
            category=str(row.get("category") or "?"),
            severity=str(row.get("bugId") or "")[:1],
            description=str(row.get("description") or ""),
            reference=str(row.get("reference") or ""),
        ))
    return out


def load_corpus(root: Path) -> dict[str, list[LabelledBug]]:
    """Load every ``<target>.json`` under a ground-truth directory."""
    bugs: dict[str, list[LabelledBug]] = {}
    for path in sorted(Path(root).glob("*.json")):
        rows = load_ground_truth(path)
        if rows:
            bugs[rows[0].target] = rows
    return bugs


# ── matching ────────────────────────────────────────────────────────────


def bug_locus(description: str) -> tuple[str, str]:
    """Best-effort ``(contract, function)`` extracted from a bug description.

    The ground truth has no locus field, so this is inference, and it fails
    silently by design: an empty result means the bug can only ever reach a
    ``weak`` match and must go to adjudication rather than be scored on prose
    similarity.
    """
    m = _QUALIFIED_RE.search(description)
    if m:
        return m.group(1), m.group(2)
    call = _CALL_RE.search(description)
    return "", call.group(1) if call else ""


def identifiers(text: str) -> frozenset[str]:
    """Distinctive code identifiers in a text, lowercased."""
    return frozenset(
        tok.lower()
        for tok in _IDENTIFIER_RE.findall(text or "")
        if tok not in _STOP_IDENTIFIERS and len(tok) >= 5
    )


def _finding_text(finding: dict) -> str:
    return " ".join(
        str(finding.get(k) or "")
        for k in ("title", "description", "function", "file", "hypothesis")
    )


def _finding_symbols(finding: dict) -> frozenset[str]:
    syms = set(identifiers(_finding_text(finding)))
    file = str(finding.get("file") or "")
    if file:
        stem = file.replace("\\", "/").rsplit("/", 1)[-1]
        if stem.endswith(".sol"):
            syms.add(stem[:-4].lower())
    fn = str(finding.get("function") or "")
    if fn:
        syms.add(fn.split("(")[0].lower())
    return frozenset(syms)


def match_strength(bug: LabelledBug, finding: dict) -> tuple[str, str]:
    """How strongly ``finding`` matches ``bug``: ``(strength, evidence)``.

    ``("", "")`` when they do not match at all. ``locus`` needs the bug's
    contract *and* function to appear in the finding; ``symbol`` needs a shared
    distinctive identifier; ``weak`` is mechanism-class overlap only and is never
    scored automatically.
    """
    contract, function = bug_locus(bug.description)
    syms = _finding_symbols(finding)

    if function and function.lower() in syms:
        if not contract or contract.lower() in syms:
            return MATCH_LOCUS, (
                f"bug names {contract + '.' if contract else ''}{function}, "
                f"which the finding also names"
            )
        return MATCH_SYMBOL, f"shared function name {function}"

    shared = identifiers(bug.description) & syms
    if shared:
        return MATCH_SYMBOL, f"shared identifier(s): {', '.join(sorted(shared)[:3])}"

    from audit_core.phases.p4_manual_review.lane_convergence import (
        mechanism_signature,
    )

    common = mechanism_signature(bug.description) & mechanism_signature(
        _finding_text(finding),
    )
    if common:
        return MATCH_WEAK, f"same mechanism class: {', '.join(sorted(common))}"
    return "", ""


def _tool_of(finding: dict) -> str:
    """Which tool or lane surfaced this finding. The attribution question."""
    for key in ("tool", "lane", "detector", "check", "source", "sourcePhase"):
        value = str(finding.get(key) or "").strip()
        if value:
            return value
    return "unattributed"


@dataclass  # mutable builder: accumulated per target by `score_target`
class _Scores:
    matches: list[Match] = field(default_factory=list)
    pending: list[Match] = field(default_factory=list)


def score_target(
    bugs: list[LabelledBug],
    findings: list[dict],
) -> dict:
    """Score one target's findings against its labelled bugs. Pure.

    Every bug takes its **strongest** match, so one finding cannot claim a bug on
    weak evidence while a stronger candidate exists. Findings that match no bug
    are the false-positive budget; bugs that match no finding are the misses.
    Both are listed, never summarised away.
    """
    rows = [f for f in findings if isinstance(f, dict)]
    acc = _Scores()
    matched_findings: set[int] = set()

    for bug in bugs:
        best: tuple[int, str, str, int] | None = None  # (rank, strength, ev, idx)
        for i, finding in enumerate(rows):
            strength, evidence = match_strength(bug, finding)
            if not strength:
                continue
            rank = (
                0 if strength == MATCH_LOCUS
                else 1 if strength == MATCH_SYMBOL else 2
            )
            if best is None or rank < best[0]:
                best = (rank, strength, evidence, i)
        if best is None:
            continue
        _rank, strength, evidence, idx = best
        record = Match(
            bugId=bug.bugId,
            findingId=str(rows[idx].get("id") or f"#{idx}"),
            strength=strength,
            evidence=evidence,
            tool=_tool_of(rows[idx]),
        )
        if strength in AUTOMATIC:
            acc.matches.append(record)
            matched_findings.add(idx)
        else:
            # Not scored. A weak match is a hypothesis for a human, and counting
            # it silently is exactly how a benchmark starts reporting a confident
            # number that means nothing.
            acc.pending.append(record)

    hit_ids = {m.bugId for m in acc.matches}
    pending_ids = {m.bugId for m in acc.pending} - hit_ids
    by_class: dict[str, dict] = {}
    for bug in bugs:
        entry = by_class.setdefault(
            bug.category, {"total": 0, "hit": 0, "pending": 0},
        )
        entry["total"] += 1
        if bug.bugId in hit_ids:
            entry["hit"] += 1
        elif bug.bugId in pending_ids:
            entry["pending"] += 1

    unmatched_findings = [
        {
            "findingId": str(f.get("id") or f"#{i}"),
            "title": str(f.get("title") or "")[:80],
            "tool": _tool_of(f),
        }
        for i, f in enumerate(rows) if i not in matched_findings
    ]
    return {
        "target": bugs[0].target if bugs else "",
        "matches": [
            {
                "bugId": m.bugId, "findingId": m.findingId,
                "strength": m.strength, "evidence": m.evidence, "tool": m.tool,
            }
            for m in acc.matches
        ],
        "adjudicationQueue": [
            {
                "bugId": m.bugId, "findingId": m.findingId,
                "strength": m.strength, "evidence": m.evidence, "tool": m.tool,
            }
            for m in acc.pending if m.bugId in pending_ids
        ],
        # Both directions, explicitly. A bug nothing matched is a miss; a finding
        # nothing matched is either a false positive or a real bug the corpus
        # never labelled — and the two are not distinguishable from here, which
        # is itself worth stating.
        "unmatchedBugs": [
            {
                "bugId": b.bugId, "category": b.category,
                "description": b.description[:100], "reference": b.reference,
            }
            for b in bugs if b.bugId not in hit_ids and b.bugId not in pending_ids
        ],
        "unmatchedFindings": unmatched_findings,
        "byClass": by_class,
        "attribution": _attribution(acc.matches),
    }


def _attribution(matches: list[Match]) -> dict[str, list[str]]:
    """tool → the bugs it surfaced. The number that decides a tool's runtime."""
    out: dict[str, list[str]] = {}
    for m in matches:
        out.setdefault(m.tool, []).append(m.bugId)
    return {k: sorted(v) for k, v in sorted(out.items())}


def aggregate(target_scores: list[dict]) -> dict:
    """Roll the per-target scores into the headline numbers. Pure."""
    l_total = sum(s["byClass"].get(CLASS_L, {}).get("total", 0) for s in target_scores)
    l_hit = sum(s["byClass"].get(CLASS_L, {}).get("hit", 0) for s in target_scores)
    l_pending = sum(
        s["byClass"].get(CLASS_L, {}).get("pending", 0) for s in target_scores
    )
    all_total = sum(
        sum(c.get("total", 0) for c in s["byClass"].values()) for s in target_scores
    )
    findings_total = sum(
        len(s["matches"]) + len(s["unmatchedFindings"]) for s in target_scores
    )
    unmatched = sum(len(s["unmatchedFindings"]) for s in target_scores)

    attribution: dict[str, int] = {}
    for s in target_scores:
        for tool, bug_ids in s["attribution"].items():
            attribution[tool] = attribution.get(tool, 0) + len(bug_ids)

    def _pct(n: int, d: int) -> float:
        return round(100.0 * n / d, 1) if d else 0.0

    notes: list[str] = []
    if l_pending:
        notes.append(
            f"{l_pending} L-class bug(s) have only a weak (mechanism-class) match "
            f"and are NOT scored. L-class recall is a RANGE: "
            f"{_pct(l_hit, l_total)}% confirmed to "
            f"{_pct(l_hit + l_pending, l_total)}% if every pending match is "
            f"adjudicated as a hit. Report the range, not a point."
        )
    if not target_scores:
        notes.append("no targets scored. This is 'not measured', not '0% recall'")
    notes.append(
        "L-class is the honest denominator for the automated surface: S-class "
        "(62% of the corpus) needs a high-level semantic spec and is out of its "
        "reach by construction. Scoring against all bugs would hide that."
    )
    notes.append(
        "an unmatched finding is not automatically a false positive. It may be a "
        "real bug the contest never labelled. The budget is a ceiling on noise, "
        "not a count of errors."
    )
    return {
        "targets": len(target_scores),
        "lClassTotal": l_total,
        "lClassHit": l_hit,
        "lClassPendingAdjudication": l_pending,
        "lClassRecallLowerPct": _pct(l_hit, l_total),
        "lClassRecallUpperPct": _pct(l_hit + l_pending, l_total),
        "bugsTotal": all_total,
        "findingsTotal": findings_total,
        "unmatchedFindings": unmatched,
        "falsePositiveBudgetPct": _pct(unmatched, findings_total),
        "attribution": dict(
            sorted(attribution.items(), key=lambda kv: (-kv[1], kv[0]))
        ),
        "notes": notes,
    }


# ── shell ───────────────────────────────────────────────────────────────


def collect_findings(output_dir: Path) -> list[dict]:
    """Every finding a run produced, from the artifacts that carry them.

    Reads the *reported* surface — the automated triage output and the manual
    review findings — so the benchmark scores what the pipeline actually
    surfaces, not what it internally considered.
    """
    rows: list[dict] = []
    sources = (
        ("p3_automated_triage/static-analysis.json", "findings"),
        ("p3_automated_triage/triaged-findings.json", "findings"),
        ("p4_manual_review/findings.json", "findings"),
        ("p4_manual_review/suspicious-sites.json", "sites"),
    )
    for rel, key in sources:
        path = Path(output_dir) / rel
        if not path.is_file():
            continue
        try:
            data = json.loads(path.read_text(errors="replace"))
        except (OSError, ValueError):
            continue
        if not isinstance(data, dict):
            continue
        for row in data.get(key) or []:
            if isinstance(row, dict):
                rows.append({**row, "source": row.get("source") or rel.split("/")[0]})
        # static-analysis.json nests each producer's findings under `runs[]`,
        # with the producing tool on the run. Reading only the top-level key
        # scored every run as zero findings — the benchmark would have reported
        # 0% recall for a pipeline that emitted hundreds, which is exactly the
        # confidently-meaningless number this module exists to avoid.
        for run in data.get("runs") or []:
            if not isinstance(run, dict):
                continue
            tool = str(run.get("tool") or "")
            for row in run.get("findings") or []:
                if isinstance(row, dict):
                    rows.append({
                        **row,
                        "tool": row.get("tool") or tool,
                        "source": row.get("source") or rel.split("/")[0],
                    })
    return _join_triage_probabilities(Path(output_dir), rows)


#: The triage-row fields a probability sweep can read off a scored row.
_TRIAGE_PROBABILITY_FIELDS = ("jevProbability", "jevDecisionId")


def _join_triage_probabilities(output_dir: Path, rows: list[dict]) -> list[dict]:
    """Carry the p3 true-positive probability onto the rows bugbench scores.

    The Jev 3.8 probability lands on the ``triage.json`` bucket rows, and the
    rows this benchmark scores come from ``static-analysis.json``, which the
    triage never rewrites. Without the join ``--probability-field
    jevProbability`` would read every row as unscored and the sweep would
    measure nothing. Keyed on (detector, file, line), then (file, line) so a
    same-line duplicate the triage merged into its survivor takes the
    survivor's score. A row the model never saw stays unscored, which the
    sweep counts apart from a low score. A run without the model adds nothing.
    (#3783)
    """
    path = output_dir / "p3_automated_triage" / "triage.json"
    if not path.is_file():
        return rows
    try:
        triage = json.loads(path.read_text(errors="replace"))
    except (OSError, ValueError):
        return rows
    if not isinstance(triage, dict):
        return rows
    exact: dict[tuple, dict] = {}
    loose: dict[tuple, dict] = {}
    for key in ("confirmedLeads", "suspicious", "dismissed"):
        for r in triage.get(key) or []:
            if not isinstance(r, dict) or r.get("jevProbability") is None:
                continue
            fields = {k: r[k] for k in _TRIAGE_PROBABILITY_FIELDS if k in r}
            exact.setdefault((r.get("detector"), r.get("file"), r.get("line")), fields)
            prev = loose.get((r.get("file"), r.get("line")))
            if prev is None or float(fields["jevProbability"]) > float(prev["jevProbability"]):
                loose[(r.get("file"), r.get("line"))] = fields
    if not exact:
        return rows
    out = []
    for row in rows:
        if row.get("jevProbability") is None:
            hit = exact.get((row.get("detector"), row.get("file"), row.get("line"))) \
                or loose.get((row.get("file"), row.get("line")))
            if hit:
                row = {**row, **hit}
        out.append(row)
    return out


def collect_kill_rates(runs: dict[str, Path], corpus: dict) -> dict:
    """The corpus-independent axis, read off each run. (#3372)

    Recall answers "how many of the *labelled* bugs did we find?", so it is
    bounded by corpus coverage and says nothing at all about a target nobody
    labelled. Mutation kill-rate seeds the fault itself, so it is measurable on
    every run here — including the ones that are **not in the corpus**, which is
    what proves the axis is corpus-independent rather than merely claimed to be.
    """
    from audit_core.phases.p5_dynamic_analysis.invariant_kill_rate import (
        bench_metric,
    )

    per_target: list[dict] = []
    for target, out in sorted(runs.items()):
        path = Path(out) / "p5_dynamic_analysis" / "invariant-kill-rate.json"
        try:
            raw = json.loads(path.read_text(errors="replace"))
        except (OSError, ValueError):
            continue
        metric = bench_metric(raw)
        if metric is None:
            continue
        per_target.append({
            "target": target,
            "inCorpus": target in corpus,
            "labelledBugs": len(corpus.get(target, [])),
            **metric,
        })
    if not per_target:
        return {}
    killed = sum(int(t.get("mutantsKilled") or 0) for t in per_target)
    scored = sum(int(t.get("mutantsScored") or 0) for t in per_target)
    unlabelled = [t["target"] for t in per_target if not t["inCorpus"]]
    notes = [
        "mutation kill-rate scores the DERIVATION layer, not the target's test "
        "suite, and needs no labelled ground truth. It is the axis that does "
        "not depend on corpus coverage."
    ]
    if unlabelled:
        notes.append(
            f"{len(unlabelled)} of these target(s) carry no labelled bugs at "
            f"all ({', '.join(unlabelled[:5])}), so recall is undefined for "
            f"them and this number is the only quality signal they can give."
        )
    return {
        "targets": len(per_target),
        "mutantsScored": scored,
        "mutantsKilled": killed,
        "killRate": round(killed / scored, 4) if scored else None,
        "byTarget": per_target,
        "notes": notes,
    }


#: The thresholds a probability filter is measured at before anything gives it
#: a weight (docs/jev-integration.md §2.7). (#3879)
DEFAULT_THRESHOLDS: tuple[float, ...] = (0.3, 0.5, 0.7)


def finding_probability(finding: dict, field_path: str) -> float | None:
    """The probability at dotted *field_path* in *finding*, or ``None``. Pure.

    ``None`` means "not scored", which the sweep keeps apart from "scored
    low": a finding the filter never saw is not a finding it rejected.
    """
    cur: object = finding
    for part in field_path.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    if isinstance(cur, bool) or not isinstance(cur, (int, float)):
        return None
    p = float(cur)
    return p if 0.0 <= p <= 1.0 else None


def threshold_sweep(
    per_target: list[tuple[list, list[dict]]],
    probability_field: str,
    thresholds: tuple[float, ...] = DEFAULT_THRESHOLDS,
) -> list[dict]:
    """Recall and FP count of a probability filter at each τ. Pure. (#3879)

    ``per_target`` is ``(labelled bugs, findings)`` per scored target. At each
    τ the findings whose *probability_field* is ≥ τ are kept, the unscored
    ones are counted apart (and kept, so the filter is measured only on what it
    judged), and every target is re-scored. ``findingsKept + findingsDropped +
    unscored == total`` on every row.
    """
    rows: list[dict] = []
    for tau in thresholds:
        scores: list[dict] = []
        kept = dropped = unscored = total = 0
        for bugs, findings in per_target:
            keep: list[dict] = []
            for f in findings:
                if not isinstance(f, dict):
                    continue
                total += 1
                p = finding_probability(f, probability_field)
                if p is None:
                    unscored += 1
                    keep.append(f)
                elif p >= tau:
                    kept += 1
                    keep.append(f)
                else:
                    dropped += 1
            scores.append(score_target(bugs, keep))
        agg = aggregate(scores)
        rows.append({
            "threshold": tau,
            "lClassHit": agg["lClassHit"],
            "lClassTotal": agg["lClassTotal"],
            "lClassRecall": agg["lClassRecallLowerPct"],
            "findingsKept": kept,
            "findingsDropped": dropped,
            "unscored": unscored,
            "falsePositives": agg["unmatchedFindings"],
            "falsePositiveBudgetPct": agg["falsePositiveBudgetPct"],
        })
    return rows


def run_bugbench(
    ground_truth_dir: Path,
    runs: dict[str, Path],
    *,
    output_dir: Path | None = None,
    probability_field: str | None = None,
    thresholds: tuple[float, ...] = DEFAULT_THRESHOLDS,
) -> dict:
    """Score a set of completed runs against the corpus ground truth.

    ``runs`` maps a ground-truth target name to that target's ``audit-output``
    directory. A target with no run is reported as **not scored** rather than as
    0% recall — the distinction this whole module exists to preserve.

    Recall is not the only axis reported. Every run's invariant kill-rate
    (#3372) is folded in beside it, including for runs that are not corpus
    targets at all, because that measure needs no labelled bugs. (#3372)
    """
    corpus = load_corpus(Path(ground_truth_dir))
    scores: list[dict] = []
    not_run: list[str] = []
    scored_inputs: list[tuple[list, list[dict]]] = []
    for target, bugs in corpus.items():
        out = runs.get(target)
        if out is None:
            not_run.append(target)
            continue
        findings = collect_findings(Path(out))
        scored_inputs.append((bugs, findings))
        scores.append(score_target(bugs, findings))

    summary: dict = {
        **aggregate(scores),
        "corpusTargets": len(corpus),
        "notScoredCount": len(not_run),
    }
    if probability_field:
        # The unfiltered figures above stay the headline, so a consumer of
        # bugbench.json that does not know about the sweep reads today's shape.
        summary["thresholdSweep"] = threshold_sweep(
            scored_inputs, probability_field, tuple(thresholds))
        summary["probabilityField"] = probability_field
    kill_rates = collect_kill_rates(runs, corpus)
    if kill_rates:
        summary["invariantKillRate"] = kill_rates
    if not_run:
        summary["notes"].insert(
            0,
            f"{len(not_run)} of {len(corpus)} corpus target(s) were not run and "
            f"are excluded from every figure above. Those are unmeasured, not "
            f"missed",
        )
    result = {
        "scores": scores,
        "notScored": sorted(not_run),
        "summary": summary,
    }
    if output_dir is not None:
        from audit_core.artifact_io import atomic_write_text

        Path(output_dir).mkdir(parents=True, exist_ok=True)
        atomic_write_text(
            Path(output_dir) / "bugbench.json", json.dumps(result, indent=2) + "\n",
        )
    return result
