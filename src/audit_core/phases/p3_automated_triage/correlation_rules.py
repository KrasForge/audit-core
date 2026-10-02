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
    """The finding's ``line`` as an int, 0 when absent or unparseable."""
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
    tp_states: dict[int, str] | None = None,
) -> CorrelationResult:
    """Correlate findings against the threat model, declaratively.

    File matching is by extension-stripped, case-folded basename stem (a
    finding's ``src/Vault.sol:42`` matches a threat-model ``Vault.sol`` path,
    ``Vault`` contract or ``Vault.withdraw`` entry point), mirroring the
    imperative path's stem-based matching but done as a fact-normalisation step
    so the join logic stays clean.

    *tp_states* maps a finding's index to its recorded true-positive answer
    (``yes`` / ``no`` / ``unknown``, row 3.8). A ``no`` becomes a
    ``tp_rejected`` fact, which the ruleset requires to be absent before an
    in-threat-scope promotion. Without it nothing changes. (#3822)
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
        # The line travels with the decision: the triage join is keyed on
        # (detector, file, line), and a decision without one matched only a
        # row at line 0. (#3900)
        meta[fid] = {
            "detector": detector,
            "file": files[0] if files else "",
            "line": _finding_line(f),
        }
        engine.add_fact("finding", (fid, file_key, detector))
        if tp_states and tp_states.get(i) == "no":
            engine.add_fact("tp_rejected", (fid,))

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


def _typed_tp_states(findings: list[dict], triage: dict | None) -> dict[int, dict]:
    """``finding index -> recorded true-positive answer`` from triage.json. (#3822)

    The answer is row 3.8's, recorded on the triage row; this asks nothing.
    Joined on ``(detector, file, line)``, the key ``apply_correlation`` uses.
    """
    from audit_core import jev
    from audit_core.jev_questions import true_positive_record

    if not triage or not jev.enabled():
        return {}
    index: dict[tuple[str, str, int], dict] = {}
    for bucket in ("confirmedLeads", "suspicious", "dismissed"):
        for row in triage.get(bucket) or []:
            if isinstance(row, dict):
                rec = true_positive_record(row)
                if rec is not None:
                    index.setdefault((str(row.get("detector") or ""), str(row.get("file") or ""),
                                      _finding_line(row)), rec)
    out: dict[int, dict] = {}
    for i, f in enumerate(findings):
        files = _finding_files(f)
        key = (_finding_field(f, "detector", "check", "rule"), files[0] if files else "",
               _finding_line(f))
        if key in index:
            out[i] = index[key]
    return out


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
    """
    from audit_core.models import Correlation, CorrelationEntry

    findings = _flatten_findings(static_analysis)
    res = correlate(findings, threat_model or None)

    # The true-positive answer (row 3.8), when triage recorded one, is a
    # per-finding fact the ruleset joins with the file-level condition. The
    # file-level verdict is kept beside each entry as heuristicValue. (#3822)
    records = _typed_tp_states(findings, triage)
    jev_of: dict[str, dict] = {}
    if records:
        from audit_core.jev_questions import recorded_noul_state

        heuristic = {d.id: d.decision for d in
                     (*res.promoted, *res.needsReview, *res.blocked)}
        states = {i: recorded_noul_state(r) for i, r in records.items()}
        res = correlate(findings, threat_model or None, tp_states=states)
        for i, rec in records.items():
            fid = _finding_field(findings[i], "id", "findingId", "check") or f"F{i}"
            jev_of[fid] = {"truePositive": {**rec, "state": states[i],
                                            "heuristicValue": heuristic.get(fid, "")}}

    def _entries(decs: list[CorrelationDecision]) -> list[CorrelationEntry]:
        return [
            CorrelationEntry(
                id=d.id, decision=d.decision, detector=d.detector,
                file=d.file, line=d.line, why=list(d.why),
                jev=jev_of.get(d.id, {}),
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
