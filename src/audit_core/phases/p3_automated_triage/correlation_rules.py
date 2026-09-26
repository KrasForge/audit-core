"""Phase 3 — Declarative cross-phase correlation / triage promotion (#1987).

A pilot that re-expresses the p3 promotion policy (``cross_referencing.py``'s
always/never-promote detector sets + risk-cluster / review-lane matching) as a
Datalog join over facts, so the policy is editable data and each promotion
carries its derivation (why-provenance, #1989).

This is a self-contained library (not yet wired as its own MCP tool): it takes
findings + the threat model, runs ``logic/rules/correlation.dl``, and returns the
promote / needs-review / blocked decision for each finding with the facts that
drove it. It reuses the *same* ``_HIGH_SIGNAL_DETECTORS`` / ``_NEVER_PROMOTE_DETECTORS``
constants as the imperative path, so the two stay in lock-step.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from audit_core.logic import Datalog
from audit_core.logic.provenance import leaf_facts
from audit_core.logic.rules import load as load_ruleset
from audit_core.phases.p3_automated_triage.cross_referencing import (
    _HIGH_SIGNAL_DETECTORS,
    _NEVER_PROMOTE_DETECTORS,
    _entry_point_stem,
)

if TYPE_CHECKING:
    from audit_core.models import Correlation, CorrelationEntry

RULESET = "correlation"


@dataclass(frozen=True, slots=True)
class CorrelationDecision:
    """One finding's promotion decision + the facts that drove it (provenance)."""

    id: str
    decision: str  # promote | needs-review | blocked
    detector: str = ""
    file: str = ""
    why: list[str] = field(default_factory=list)
    # The finding's own line. `triage_output._correlation_index` keys a verdict
    # on (detector, file, line), and without a line here every verdict keyed at
    # line 0 -- so only a line-0 triage row could ever receive one, and
    # `blocked` suppressed nothing. (#3900)
    line: int = 0


@dataclass(frozen=True, slots=True)
class CorrelationResult:
    promoted: list[CorrelationDecision] = field(default_factory=list)
    needsReview: list[CorrelationDecision] = field(default_factory=list)
    blocked: list[CorrelationDecision] = field(default_factory=list)


def _finding_field(f: dict, *names: str) -> str:
    for n in names:
        v = f.get(n)
        if isinstance(v, str) and v:
            return v
        if isinstance(v, list) and v and isinstance(v[0], str):
            return v[0]
    return ""


def _finding_line(f: dict) -> int:
    """The finding's ``line``, as the triage rows carry it (``0`` if absent)."""
    try:
        return int(str(f.get("line", 0) or 0).strip())
    except (TypeError, ValueError):
        return 0


def _finding_files(f: dict) -> list[str]:
    """All file paths a finding references (``file`` or ``files``/``locations``)."""
    out: list[str] = []
    for n in ("file", "files", "locations", "affectedFiles"):
        v = f.get(n)
        if isinstance(v, str) and v:
            out.append(v)
        elif isinstance(v, list):
            out += [x for x in v if isinstance(x, str)]
    return out


# Keys a review-lane entry can carry a file / contract reference under.
# ``entryPoint`` is the *only* one the canonical ``ReviewQueueEntry`` actually
# has (priority / entryPoint / callChain / stateVarsReadWritten / externalCalls
# / accessControl / crossFunctionDeps).  Reading just the file/contract keys
# meant a real threat-model.json emitted no ``threat_review_lane`` facts at all,
# so the whole ``in_threat_scope`` half of correlation.dl was dead in production
# and every ordinary finding fell through to needs-review. (#2606)
_REVIEW_FILE_KEYS = (
    "entryPoint", "file", "files", "contract", "contracts", "location", "path",
)

# The canonical ``RiskCluster`` (name / description / risks / relatedBoundaries)
# carries no file reference either; the file/contract keys stay for the looser
# cluster shapes other producers emit. (#2606)
_CLUSTER_FILE_KEYS = (
    "file", "files", "contract", "contracts", "location", "path",
)

# An *explicit* source-file reference embedded in a risk cluster's prose, e.g.
# "rounding in src/Vault.sol::withdraw".  Only extension-bearing tokens count:
# feeding a bare cluster name or a trust-boundary name into a file-typed
# predicate would promote every finding whose stem happened to equal it, and a
# guessed promotion costs an auditor as much as a missed one — so an
# unestablishable file reference is withheld, not invented. (#2606)
_SOURCE_REF_RE = re.compile(
    r"[\w./\\-]+\.(?:sol|rs|vy|cairo|move|fe|huff|yul)\b", re.IGNORECASE,
)

_CLUSTER_TEXT_KEYS = ("name", "description", "risks", "relatedBoundaries")


def _strings_of(entry: dict, keys: tuple[str, ...]) -> list[str]:
    """Every string *entry* carries under *keys* (scalar or list-valued)."""
    out: list[str] = []
    for k in keys:
        v = entry.get(k)
        if isinstance(v, str) and v:
            out.append(v)
        elif isinstance(v, list):
            out += [x for x in v if isinstance(x, str) and x]
    return out


def threat_scope_files(threat_model: dict) -> tuple[set[str], set[str]]:
    """Extract ``(review_lane_files, risk_cluster_files)`` from a threat model.

    Tolerant of the threat-model.json shape: pulls the review queue / review
    lanes' ``entryPoint`` (plus any file/contract reference a looser lane shape
    carries) and the risk clusters' file references — including the source files
    a cluster's prose names explicitly.  References are returned *raw*;
    :func:`_join_key` normalises them, so a ``Vault.withdraw`` entry point and a
    ``src/Vault.sol`` path both key on the same source unit. (#2606)
    """
    review: set[str] = set()
    clusters: set[str] = set()

    for key in ("reviewQueue", "reviewLanes", "lanes"):
        for entry in threat_model.get(key) or []:
            if isinstance(entry, dict):
                review.update(_strings_of(entry, _REVIEW_FILE_KEYS))
    for entry in threat_model.get("riskClusters") or []:
        if isinstance(entry, dict):
            clusters.update(_strings_of(entry, _CLUSTER_FILE_KEYS))
            for text in _strings_of(entry, _CLUSTER_TEXT_KEYS):
                clusters.update(_SOURCE_REF_RE.findall(text))
    return review, clusters


def _join_key(ref: str) -> str:
    """Normalise a file / contract / entry-point reference to the join key.

    Strips a trailing ``:line`` / ``:line:col`` locator, then reuses the
    imperative path's ``_entry_point_stem`` so a finding's ``src/Vault.sol:42``,
    a review-queue ``Vault.withdraw`` and a bare ``Vault`` all key on ``vault``.
    The old key was the bare basename, which kept the extension and the case —
    it could never match an ``entryPoint``, the one reference a real review
    queue actually carries. (#2606)
    """
    base = ref.replace("\\", "/").rsplit("/", 1)[-1].split(":", 1)[0]
    return _entry_point_stem(base)


def correlate(
    findings: list[dict],
    threat_model: dict | None = None,
    *,
    review_lane_files: set[str] | None = None,
    risk_cluster_files: set[str] | None = None,
    true_positive: dict[str, str] | None = None,
) -> CorrelationResult:
    """Correlate findings against the threat model, declaratively.

    File matching is by extension-stripped, case-folded basename stem (a
    finding's ``src/Vault.sol:42`` matches a threat-model ``Vault.sol`` path,
    ``Vault`` contract or ``Vault.withdraw`` entry point), mirroring the
    imperative path's stem-based matching but done as a fact-normalisation step
    so the join logic stays clean.

    *true_positive* maps a finding id to ``"likely"`` / ``"unlikely"`` (the
    Jev 3.8 probability bucketed at the bench threshold). A scored finding in
    threat scope is promoted only when it is ``likely``; an unscored one keeps
    the file-level rule. (#3822)
    """
    if threat_model is not None and review_lane_files is None and risk_cluster_files is None:
        review_lane_files, risk_cluster_files = threat_scope_files(threat_model)
    review_bn = {k for k in map(_join_key, review_lane_files or set()) if k}
    cluster_bn = {k for k in map(_join_key, risk_cluster_files or set()) if k}

    engine = Datalog().add_rules(load_ruleset(RULESET))
    for d in sorted(_HIGH_SIGNAL_DETECTORS):
        engine.add_fact("always_promote_detector", (d,))
    for d in sorted(_NEVER_PROMOTE_DETECTORS):
        engine.add_fact("never_promote_detector", (d,))
    for bn in sorted(review_bn):
        engine.add_fact("threat_review_lane", (bn,))
    for bn in sorted(cluster_bn):
        engine.add_fact("risk_cluster_file", (bn,))

    meta: dict[str, dict] = {}
    for i, f in enumerate(findings):
        fid = _finding_field(f, "id", "findingId", "check") or f"F{i}"
        detector = _finding_field(f, "detector", "check", "rule")
        files = _finding_files(f)
        # Use the normalised stem as the join key; keep the first full file for
        # reporting.
        file_key = _join_key(files[0]) if files else ""
        meta[fid] = {"detector": detector, "file": files[0] if files else "",
                     "line": _finding_line(f)}
        engine.add_fact("finding", (fid, file_key, detector))
        if true_positive and fid in true_positive:
            engine.add_fact("true_positive", (fid, true_positive[fid]))

    model = engine.run(provenance=True)

    def _decisions(pred: str, label: str) -> list[CorrelationDecision]:
        out: list[CorrelationDecision] = []
        for (fid,) in model.query(pred):
            fid_s = str(fid)
            proof = model.why(pred, (fid,))
            why = leaf_facts(proof)
            m = meta.get(fid_s, {})
            out.append(CorrelationDecision(
                id=fid_s, decision=label,
                detector=m.get("detector", ""), file=m.get("file", ""), why=why,
                line=m.get("line", 0)))
        return out

    return CorrelationResult(
        promoted=_decisions("promote", "promote"),
        needsReview=_decisions("needs_review", "needs-review"),
        blocked=_decisions("blocked", "blocked"),
    )


def _flatten_findings(static_analysis: dict | None) -> list[dict]:
    """Flatten ``static-analysis.json``'s ``runs[].findings`` into one list.

    Tolerant of the artefact shape: a bare ``findings`` list, or the canonical
    ``runs[].findings`` nesting every scanner writes.
    """
    if not isinstance(static_analysis, dict):
        return []
    flat: list[dict] = []
    top = static_analysis.get("findings")
    if isinstance(top, list):
        flat += [f for f in top if isinstance(f, dict)]
    for run in static_analysis.get("runs") or []:
        if isinstance(run, dict):
            flat += [f for f in (run.get("findings") or []) if isinstance(f, dict)]
    return flat


def _true_positive_facts(
    findings: list[dict], triage: dict | None,
) -> tuple[dict[str, str], dict[str, dict]]:
    """``true_positive`` facts from the triage rows' Jev 3.8 probabilities.

    Joined on (detector, file, line), the key both artefacts carry. Returns
    ``(facts, provenance)`` keyed by finding id; both empty when the triage
    carries no probability, so a no-key run adds no fact. (#3822)
    """
    from audit_core.phases.p3_automated_triage.jev_triage import CORRELATION_TP_THRESHOLD

    if not isinstance(triage, dict):
        return {}, {}
    scored: dict[tuple, dict] = {}
    for key in ("confirmedLeads", "suspicious", "dismissed"):
        for r in triage.get(key) or []:
            if isinstance(r, dict) and isinstance(r.get("jevProbability"), (int, float)):
                scored.setdefault((r.get("detector"), r.get("file"), r.get("line")), r)
    facts: dict[str, str] = {}
    prov: dict[str, dict] = {}
    if not scored:
        return facts, prov
    for i, f in enumerate(findings):
        r = scored.get((f.get("detector"), f.get("file"), f.get("line")))
        if r is None:
            continue
        fid = _finding_field(f, "id", "findingId", "check") or f"F{i}"
        p = float(r["jevProbability"])
        facts[fid] = "likely" if p >= CORRELATION_TP_THRESHOLD else "unlikely"
        prov[fid] = {"jevProbability": round(p, 4),
                     "jevDecisionId": str(r.get("jevDecisionId") or "")}
    return facts, prov


def run_correlation(
    static_analysis: dict | None,
    threat_model: dict | None = None,
    *,
    triage: dict | None = None,
) -> Correlation:
    """Phase 3 — correlate static-analysis findings against the threat model.

    Flattens the static-analysis findings, runs the ``correlation`` ruleset
    (promote / needs-review / blocked with why-provenance), and returns a
    :class:`~audit_core.models.Correlation` artefact.

    *triage* is ``triage.json``: when its rows carry the Jev 3.8 probability,
    each scored finding enters the rules as a ``true_positive`` fact, and the
    file-level-only verdict is kept beside the decision as ``heuristicValue``.
    (#3822)
    """
    from audit_core.models import Correlation, CorrelationEntry

    findings = _flatten_findings(static_analysis)
    tp_facts, tp_prov = _true_positive_facts(findings, triage)
    res = correlate(findings, threat_model or None, true_positive=tp_facts or None)
    heuristic: dict[str, str] = {}
    if tp_facts:
        base = correlate(findings, threat_model or None)
        for d in (*base.promoted, *base.needsReview, *base.blocked):
            heuristic[d.id] = d.decision

    def _entries(decs: list[CorrelationDecision]) -> list[CorrelationEntry]:
        return [
            CorrelationEntry(
                id=d.id, decision=d.decision, detector=d.detector,
                file=d.file, why=list(d.why), line=d.line,
                **({**tp_prov[d.id], "heuristicValue": heuristic.get(d.id, "")}
                   if d.id in tp_prov else {}),
            )
            for d in decs
        ]

    note = (
        f"{len(res.promoted)} promoted, {len(res.needsReview)} need review, "
        f"{len(res.blocked)} blocked across {len(findings)} finding(s)"
        if findings else "no static-analysis findings to correlate"
    )
    return Correlation(
        status="run" if findings else "no-findings",
        findingsAnalyzed=len(findings),
        promoted=_entries(res.promoted),
        needsReview=_entries(res.needsReview),
        blocked=_entries(res.blocked),
        promotedCount=len(res.promoted),
        needsReviewCount=len(res.needsReview),
        blockedCount=len(res.blocked),
        notes=note,
    )
