"""
Phase 7C — Manual Severity Judgment

Assembles triaged findings from 7A/7B outputs:
  7C.1 — Final Severity Judgment   (apply suggestions + calibration)
  7C.2 — Assumption Validation     (check conditions against threat model)
  7C.3 — Chain Severity Assignment (resolve chained findings)
  7C.4 — Platform Overrides        (apply platform-specific adjustments)
  7C.5 — Edge-Case Re-Grading      (design issues, edge-case conditions)

→ writes ``triaged-findings.json``
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from audit_core.models import (
    TriagedEconomics,
    TriagedFinding,
    TriagedFindings,
    TriagedPoCInfo,
)
from audit_core.runner import log, save_raw

PHASE = "7C"

_VALID_SEVERITIES = frozenset({
    "critical", "high", "medium", "low", "informational",
})

_SEVERITY_RANK: dict[str, int] = {
    "critical": 4, "high": 3, "medium": 2, "low": 1, "informational": 0,
}

# Whole-word so "trusted" does not match inside "untrusted".
_TRUSTED_RE = re.compile(r"\btrusted\b", re.IGNORECASE)
_UNTRUSTED_RE = re.compile(r"\buntrusted\b", re.IGNORECASE)

# Canonical impact-category taxonomy (the 7.5 schema / platform-leaf enum).
_IMPACT_ENUMS = (
    "theft", "insolvency", "permanent-freeze", "temporary-freeze",
    "dilution", "unfair-redemption", "governance-capture", "replay",
    "oracle-abuse", "dos", "misconfiguration", "trust-violation",
    "information-leak",
)


def _norm_sev(sev: str) -> str:
    """Normalise a severity label to the canonical lowercase form."""
    return (sev or "").strip().lower()


def _impact_enum(classification: str, prose: str) -> str:
    """Canonical impact-category enum.

    Prefers the classification enum; otherwise extracts a known enum token from
    7A's human-readable prose ("User fund theft (permissionless)" → "theft").
    """
    cls = (classification or "").strip().lower()
    if cls in _IMPACT_ENUMS:
        return cls
    low = (prose or "").lower()
    for e in _IMPACT_ENUMS:
        if e in low or e.replace("-", " ") in low:
            return e
    return cls


def _log(msg: str) -> None:
    log(PHASE, msg)


# ── 7C.1  Final Severity Judgment ────────────────────────────────────────


def assign_severity(
    severity_prep: dict,
    severity_calibration: dict,
    validated_findings: dict,
) -> list[TriagedFinding]:
    """Combine 7A prep, 7B calibration, and 6C findings into triaged findings."""
    triaged: list[TriagedFinding] = []

    # Build lookup maps
    prep_map: dict[str, dict] = {}
    for pf in severity_prep.get("findings") or []:
        if isinstance(pf, dict):
            prep_map[pf.get("findingId", "")] = pf

    cal_map: dict[str, dict] = {}
    for cf in severity_calibration.get("findings") or []:
        if isinstance(cf, dict):
            cal_map[cf.get("findingId", "")] = cf

    # Iterate validated findings AND candidate-only records. 7A/7B keep both
    # alive, so a candidate promoted for investigation but not merged into
    # findings[] must still reach triaged-findings.json (deduped by id).
    records: list[dict] = []
    seen_ids: set[str] = set()
    for vf in validated_findings.get("findings") or []:
        if isinstance(vf, dict):
            records.append(vf)
            seen_ids.add(vf.get("id", ""))
    for cand in validated_findings.get("candidates") or []:
        if isinstance(cand, dict):
            cid = cand.get("id", "") or cand.get("candidateId", "")
            if cid and cid not in seen_ids:
                records.append(cand)
                seen_ids.add(cid)

    for vf in records:
        fid = vf.get("id", "") or vf.get("candidateId", "")
        title = vf.get("title", "")
        prep = prep_map.get(fid, {})
        cal = cal_map.get(fid, {})

        # Severity: prefer calibration suggestion, fall back to prep typical.
        # Persist lowercase — the 7.5 schema, platform leaves and _SEVERITY_RANK
        # are all lowercase, so a Title-case "Medium" silently fails consumers.
        severity = _norm_sev(
            cal.get("severitySuggestion", "")
            or (prep.get("platformRubric") or {}).get("suggestedSeverity", "")
            or prep.get("typicalSeverity", "")
            or "Medium"
        )

        # Confidence from prep auto-score
        conf_data = prep.get("confidenceScore") or {}
        confidence = conf_data.get("autoConfidence", "") or "medium"

        # Access from prep
        access = prep.get("accessLevel", "") or "permissionless"

        # Impact category — canonical enum, not 7A's human-readable prose.
        impact_cat = _impact_enum(
            vf.get("classification", "") or vf.get("suggestedClassification", ""),
            prep.get("impactCategory", ""),
        )

        # Scope from prep
        scope = prep.get("scope", "")

        # Duration from triage pre-fill
        triage_pf = prep.get("triagePreFill") or {}
        if triage_pf.get("permanent", False):
            duration = "permanent"
        elif triage_pf.get("directTheft", False):
            duration = "permanent"
        else:
            duration = "temporary"

        # Recovery path
        recovery = vf.get("recoveryPath", "") or vf.get("recovery", "")

        # Build triaged finding
        tf = TriagedFinding(
            id=fid,
            title=title,
            severity=severity,
            confidence=confidence,
            impactCategory=impact_cat,
            access=access,
            scope=scope,
            duration=duration,
            recoveryPath=recovery,
            rootCause=vf.get("rootCause", ""),
            impact=vf.get("impact", ""),
            sourcePhase=vf.get("sourcePhase", ""),
            sourceId=vf.get("sourceId", ""),
        )

        # PoC info
        poc_data = vf.get("poc") or {}
        if isinstance(poc_data, dict):
            tf.poc = TriagedPoCInfo(
                file=poc_data.get("file", ""),
                command=poc_data.get("command", ""),
                expectedOutput=poc_data.get("expectedOutput", ""),
            )

        # Economics
        econ_data = vf.get("economics") or {}
        if isinstance(econ_data, dict):
            tf.economics = TriagedEconomics(
                profitable=bool(econ_data.get("profitable", False)),
                capitalRequired=econ_data.get("capitalRequired", ""),
                repeatable=bool(econ_data.get("repeatable", False)),
                scalesWithTVL=bool(econ_data.get("scalesWithTVL", False)),
                notes=econ_data.get("notes", ""),
            )

        # Assumptions from validated finding
        assumptions = vf.get("preconditions") or vf.get("assumptions") or []
        if isinstance(assumptions, list):
            tf.assumptions = [str(a) for a in assumptions if a]

        triaged.append(tf)

    _log(f"assigned severity to {len(triaged)} findings")
    return triaged


# ── 7C.2  Assumption Validation ──────────────────────────────────────────


def validate_assumptions(
    triaged: list[TriagedFinding],
    threat_model: dict,
) -> None:
    """Check finding assumptions against threat model. Mutates in-place."""
    # Gather documented assumptions from threat model
    tm_assumptions: set[str] = set()
    for a in threat_model.get("assumptions") or []:
        if isinstance(a, str):
            tm_assumptions.add(a.lower())
        elif isinstance(a, dict):
            tm_assumptions.add(
                (a.get("description", "") or a.get("text", "")).lower()
            )

    invalidated = 0
    for tf in triaged:
        for assumption in tf.assumptions:
            alower = assumption.lower()
            # A genuine contradiction: one side asserts a trusted actor and the
            # other an untrusted one. Whole-word matching so "trusted" ⊄
            # "untrusted" (an untrusted-tm + untrusted-finding pair agrees).
            a_trusted = bool(_TRUSTED_RE.search(alower))
            a_untrusted = bool(_UNTRUSTED_RE.search(alower))
            for tm_a in tm_assumptions:
                tm_trusted = bool(_TRUSTED_RE.search(tm_a))
                tm_untrusted = bool(_UNTRUSTED_RE.search(tm_a))
                if (tm_trusted and a_untrusted) or (tm_untrusted and a_trusted):
                    tf.conditions = (
                        tf.conditions + "; " if tf.conditions else ""
                    ) + f"contradicts assumption: {tm_a}"
                    invalidated += 1
                    break

    _log(f"assumption validation: {invalidated} contradictions found")


# ── 7C.3  Chain Severity Assignment ──────────────────────────────────────


def resolve_chains(
    triaged: list[TriagedFinding],
    severity_calibration: dict,
) -> None:
    """Resolve 7B chain detection into escalated severity. Mutates in-place.

    Per 7.4/4.1 a chain is *reported as a single finding with the chained
    severity* while "both individual issues are also noted". 7B stamps every
    constituent of a chain with its own ``isChained``/``chainedSeverity``
    (see semi_automated_calibration), so escalating each one independently
    double-counts the chain — a two-Medium chain surfaces as two separate
    Highs, inflating the finding count and the High tally (#1185).

    This records the dependency on every constituent (``chainedWith``, an
    annotation that never moves severity) but raises the severity of only a
    single representative per chain group, so a chain yields one escalated
    finding, not one per member.
    """
    cal_map: dict[str, dict] = {}
    for cf in severity_calibration.get("findings") or []:
        if isinstance(cf, dict):
            cal_map[cf.get("findingId", "")] = cf

    def _chain(fid: str) -> dict:
        return (cal_map.get(fid, {}) or {}).get("chainDetection") or {}

    def _target(m: TriagedFinding) -> int:
        return _SEVERITY_RANK.get(_norm_sev(_chain(m.id).get("chainedSeverity", "")), 2)

    by_id: dict[str, TriagedFinding] = {tf.id: tf for tf in triaged}
    order: dict[str, int] = {tf.id: i for i, tf in enumerate(triaged)}

    # 1) Note the chain dependency on every constituent. This is annotation
    #    only — it never changes severity, so it cannot double-count.
    chained_count = 0
    for tf in triaged:
        if not _chain(tf.id).get("isChained", False):
            continue
        chained_with = _chain(tf.id).get("chainedWith") or []
        if chained_with:
            tf.chainedWith = chained_with
            chained_count += 1

    # 2) Group the constituents present in this triaged set into chains
    #    (connected components over ``chainedWith``), then escalate a single
    #    representative per chain so the chain is counted once.
    seen: set[str] = set()
    chains = 0
    for tf in triaged:
        if tf.id in seen or not _chain(tf.id).get("isChained", False):
            continue

        group: list[TriagedFinding] = []
        stack = [tf.id]
        while stack:
            cur = stack.pop()
            if cur in seen or cur not in by_id or not _chain(cur).get("isChained", False):
                continue
            seen.add(cur)
            group.append(by_id[cur])
            stack.extend(_chain(cur).get("chainedWith") or [])
        chains += 1

        # Representative = a constituent whose own chained severity actually
        # raises it (the weakest link the chain lifts); pick the highest such
        # target, ties broken by triaged order. Members already at/above their
        # chained severity keep their individual (higher) severity.
        escalatable = [
            m for m in group
            if _target(m) > _SEVERITY_RANK.get(_norm_sev(m.severity), 2)
        ]
        if not escalatable:
            continue
        rep = min(escalatable, key=lambda m: (-_target(m), order.get(m.id, 0)))
        rep.severity = _norm_sev(_chain(rep.id).get("chainedSeverity", ""))

    _log(f"chain resolution: {chained_count} chained findings in {chains} chains")


# ── 7C.4  Platform Overrides ────────────────────────────────────────────

# Deterministic destination-platform label translations (7.3 §3.2 side-by-side
# rubric map). Only platforms whose tier set differs from the internal
# Critical/High/Medium/Low/Informational scale remap a label; Cantina, Immunefi
# and private carry the full scale and translate 1:1, so they are absent here.
_PLATFORM_LABEL_MAP: dict[str, dict[str, str]] = {
    # Code4rena / CodeHawks collapse Critical into the single High (3) tier and
    # have no Low tier — sub-Medium bundles into a QA report.
    "code4rena": {"critical": "high", "low": "qa", "informational": "qa"},
    "codehawks": {"critical": "high", "low": "qa", "informational": "qa"},
    # Sherlock rewards only High/Medium: Critical folds into High and anything
    # below strict Medium is invalid (non-payable).
    "sherlock": {
        "critical": "high", "low": "invalid", "informational": "invalid",
    },
}


def apply_platform_overrides(
    triaged: list[TriagedFinding],
    severity_prep: dict,
    scope: dict,
) -> None:
    """7C.4 — Translate each finding's internal grade into the destination
    platform's rubric and **apply** it. Mutates ``severity`` in-place.

    Per doc 7.3 the reported ``severity`` is the *platform's* label; the
    auditor's internal grade is preserved in ``platformNotes`` for traceability.
    Platforms whose tier set differs from the internal scale remap the label
    (Code4rena/CodeHawks have no Critical — top tier is High (3) — and no Low
    tier; Sherlock rewards only High/Medium, so sub-Medium is invalid). The
    translation is applied to the *current* (post-calibration, post-chain) grade,
    so it never clobbers an upstream refinement — it only clamps the grade to a
    label the target platform actually issues. On an unresolved scope-vs-rubric
    platform conflict the difference is recorded but no override is applied.
    """
    # 7A stored the rubric platform in canonical (aliased) form, so resolve the
    # scope platform through the same map before comparing — otherwise "c4" /
    # "cantina" always look like they "differ" from their own rubric.
    from audit_core.phases.p7_severity_triage.automated_severity_prep import (
        _PLATFORM_ALIASES,
    )

    scope_platform_raw = (
        (scope.get("engagement") or {}).get("platform")
        or scope.get("platform") or ""
    ).lower().strip()
    scope_platform = _PLATFORM_ALIASES.get(scope_platform_raw, scope_platform_raw)

    prep_map: dict[str, dict] = {}
    for pf in severity_prep.get("findings") or []:
        if isinstance(pf, dict):
            prep_map[pf.get("findingId", "")] = pf

    overridden = 0
    for tf in triaged:
        prep = prep_map.get(tf.id, {})
        rubric = prep.get("platformRubric") or {}
        platform_raw = rubric.get("platform", "")
        platform = _PLATFORM_ALIASES.get(
            platform_raw.lower(), platform_raw.lower(),
        )
        rubric_notes = rubric.get("rubricNotes", "")

        notes: list[str] = []
        mismatch = bool(
            scope_platform and platform and platform != scope_platform
        )
        if mismatch:
            # Conflicting platform signals — record for the auditor, don't apply.
            notes.append(
                f"scope platform ({scope_platform}) differs from "
                f"rubric platform ({platform_raw})"
            )
        elif platform_raw:
            notes.append(rubric_notes or f"Platform: {platform_raw}")

        # Apply the destination-platform label translation to the current grade.
        # Prefer the rubric's own platform, falling back to the scope platform
        # when 7A did not resolve one. Skip on an unresolved platform mismatch.
        eff_platform = platform or scope_platform
        cur = _norm_sev(tf.severity)
        if not mismatch and cur:
            mapped = _PLATFORM_LABEL_MAP.get(eff_platform, {}).get(cur)
            if mapped and mapped != cur:
                notes.append(
                    f"{eff_platform} rubric: internal grade {cur} → {mapped}"
                )
                tf.severity = mapped
                overridden += 1

        tf.platformNotes = "; ".join(n for n in notes if n)

    _log(f"platform overrides: {overridden} findings re-graded to platform label")


# ── 7C.5  Edge-Case Re-Grading ──────────────────────────────────────────


def apply_edge_case_adjustments(
    triaged: list[TriagedFinding],
    severity_calibration: dict,
) -> None:
    """Downgrade findings with edge-case conditions or design flags. Mutates in-place."""
    cal_map: dict[str, dict] = {}
    for cf in severity_calibration.get("findings") or []:
        if isinstance(cf, dict):
            cal_map[cf.get("findingId", "")] = cf

    adjusted = 0
    for tf in triaged:
        cal = cal_map.get(tf.id, {})

        # Design vs implementation
        design_data = cal.get("designVsImpl") or {}
        if design_data.get("isDesignIssue", False):
            tf.designVsImpl = "design-issue"
            if design_data.get("documentedBehavior") and design_data.get("usersWarned"):
                tf.designVsImpl = "documented-design"

        # Condition realism
        cond_data = cal.get("conditionAnnotation") or {}
        if cond_data.get("hasConditions", False):
            conditions = cond_data.get("conditions") or []
            if conditions:
                joined = "; ".join(conditions)
                tf.conditions = (
                    (tf.conditions + "; " if tf.conditions else "") + joined
                )
            realism = cond_data.get("conditionRealism", "")
            if realism == "edge-case":
                tf.timingConstraint = "edge-case conditions"

        # Calibration warnings
        warnings = cal.get("calibrationWarnings") or []
        if warnings:
            # Record warnings but don't auto-downgrade
            for w in warnings:
                tf.conditions = (
                    (tf.conditions + "; " if tf.conditions else "") + w
                )
            adjusted += 1

        # Check access for privileged role
        if tf.access == "privileged":
            tf.privilegedRole = "privileged-actor"

    _log(f"edge-case adjustments: {adjusted} findings with warnings applied")


# ── Idempotent re-run: merge over the auditor's on-disk edits ─────────────


def _is_blank(v: object) -> bool:
    return v is None or v == "" or v == [] or v == {}


def _merge_finding(existing: dict, rebuilt: dict) -> dict:
    """Overlay a rebuilt finding onto the auditor's on-disk record.

    7C is a *manual* tier: a non-blank value on the existing record is the
    auditor's judgment and wins; the rebuild only fills fields the existing
    record left blank, and any extra key the rebuild doesn't produce
    (finalSeverity, justification, overrides, …) is preserved.
    """
    merged = dict(rebuilt)
    for k, v in existing.items():
        if not _is_blank(v) or k not in merged:
            merged[k] = v
    return merged


def merge_triaged(existing: dict | None, rebuilt: dict) -> dict:
    """Merge a freshly-rebuilt 7C result over an existing triaged-findings.json.

    Blindly overwriting the file discarded any final-severity edits,
    justifications, or extra keys an auditor added. This upserts by finding id
    (existing edits preserved, rebuild fills gaps), keeps findings present only
    in the existing file, and preserves auditor-added top-level keys. Re-running
    with no upstream change reproduces the file. (#1187)
    """
    if not existing:
        return rebuilt
    ex_by_id: dict = {}
    for f in existing.get("findings") or []:
        if isinstance(f, dict) and f.get("id"):
            ex_by_id[f["id"]] = f

    seen: set = set()
    merged_findings: list = []
    for rb in rebuilt.get("findings") or []:
        fid = rb.get("id") if isinstance(rb, dict) else None
        if fid and fid in ex_by_id:
            merged_findings.append(_merge_finding(ex_by_id[fid], rb))
            seen.add(fid)
        else:
            merged_findings.append(rb)
    for fid, ex in ex_by_id.items():
        if fid not in seen:
            merged_findings.append(ex)

    out = dict(rebuilt)
    out["findings"] = merged_findings
    for k, v in existing.items():
        if k not in out:
            out[k] = v
    return out


# ── Orchestrator ─────────────────────────────────────────────────────────


def run_manual_severity_judgment(
    repo: Path,
    severity_prep: dict,
    severity_calibration: dict,
    validated_findings: dict,
    threat_model: dict,
    scope: dict,
    *,
    output_dir: Path | None = None,
) -> TriagedFindings:
    """Phase 7C orchestrator — assemble triaged-findings.json from 7A/7B outputs."""
    _log("starting manual severity judgment prep")

    # 7C.1
    _log("── 7C.1 Final Severity Judgment ──")
    triaged = assign_severity(severity_prep, severity_calibration, validated_findings)

    if not triaged:
        _log("no findings to triage")
        return TriagedFindings()

    # 7C.2
    _log("── 7C.2 Assumption Validation ──")
    validate_assumptions(triaged, threat_model)

    # 7C.3
    _log("── 7C.3 Chain Severity Assignment ──")
    resolve_chains(triaged, severity_calibration)

    # 7C.4
    _log("── 7C.4 Platform Overrides ──")
    apply_platform_overrides(triaged, severity_prep, scope)

    # 7C.5
    _log("── 7C.5 Edge-Case Re-Grading ──")
    apply_edge_case_adjustments(triaged, severity_calibration)

    result = TriagedFindings(findings=triaged)

    if output_dir:
        save_raw(
            output_dir,
            "triaged-findings-summary",
            json.dumps(result.to_dict(), indent=2),
        )

    _log(
        f"triaged-findings assembled: {len(triaged)} findings"
    )
    return result
