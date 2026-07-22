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

from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from audit_core.logic import Datalog
from audit_core.logic.provenance import leaf_facts
from audit_core.logic.rules import load as load_ruleset
from audit_core.phases.p3_automated_triage.cross_referencing import (
    _HIGH_SIGNAL_DETECTORS,
    _NEVER_PROMOTE_DETECTORS,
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


def threat_scope_files(threat_model: dict) -> tuple[set[str], set[str]]:
    """Extract ``(review_lane_files, risk_cluster_files)`` from a threat model.

    Tolerant of the threat-model.json shape: pulls file/contract references from
    the review queue / review lanes and from the risk clusters.
    """
    review: set[str] = set()
    clusters: set[str] = set()

    def _files_of(entry: dict) -> list[str]:
        out: list[str] = []
        for k in ("file", "files", "contract", "contracts", "location", "path"):
            v = entry.get(k)
            if isinstance(v, str) and v:
                out.append(v)
            elif isinstance(v, list):
                out += [x for x in v if isinstance(x, str)]
        return out

    for key in ("reviewQueue", "reviewLanes", "lanes"):
        for entry in threat_model.get(key) or []:
            if isinstance(entry, dict):
                review.update(_files_of(entry))
    for entry in threat_model.get("riskClusters") or []:
        if isinstance(entry, dict):
            clusters.update(_files_of(entry))
    return review, clusters


def _basename(path: str) -> str:
    # Basename, minus a trailing ``:line`` / ``:line:col`` locator so a finding's
    # ``src/Vault.sol:42`` joins a threat-model ``Vault.sol`` reference.
    return path.rsplit("/", 1)[-1].split(":", 1)[0]


def correlate(
    findings: list[dict],
    threat_model: dict | None = None,
    *,
    review_lane_files: set[str] | None = None,
    risk_cluster_files: set[str] | None = None,
) -> CorrelationResult:
    """Correlate findings against the threat model, declaratively.

    File matching is by basename (a finding's ``src/Vault.sol:42`` matches a
    threat-model ``Vault.sol`` reference), mirroring the imperative path's
    stem-based matching but done as a fact-normalisation step so the join logic
    stays clean.
    """
    if threat_model is not None and review_lane_files is None and risk_cluster_files is None:
        review_lane_files, risk_cluster_files = threat_scope_files(threat_model)
    review_bn = {_basename(f) for f in (review_lane_files or set())}
    cluster_bn = {_basename(f) for f in (risk_cluster_files or set())}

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
        # Use the basename as the join key; keep the first full file for reporting.
        file_key = _basename(files[0]) if files else ""
        meta[fid] = {"detector": detector, "file": files[0] if files else ""}
        engine.add_fact("finding", (fid, file_key, detector))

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
                detector=m.get("detector", ""), file=m.get("file", ""), why=why))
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


def run_correlation(
    static_analysis: dict | None,
    threat_model: dict | None = None,
) -> Correlation:
    """Phase 3 — correlate static-analysis findings against the threat model.

    Flattens the static-analysis findings, runs the ``correlation`` ruleset
    (promote / needs-review / blocked with why-provenance), and returns a
    :class:`~audit_core.models.Correlation` artefact.
    """
    from audit_core.models import Correlation, CorrelationEntry

    findings = _flatten_findings(static_analysis)
    res = correlate(findings, threat_model or None)

    def _entries(decs: list[CorrelationDecision]) -> list[CorrelationEntry]:
        return [
            CorrelationEntry(
                id=d.id, decision=d.decision, detector=d.detector,
                file=d.file, why=list(d.why),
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
