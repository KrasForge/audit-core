"""
Phase 8C — Manual Report Writing

Auditor-driven report assembly using 8A prep and 8B validation:
  8C.1 — Executive Summary & System Overview  (meta, scope, architecture)
  8C.2 — Finding Prose Polishing              (pre-filled → polished findings)
  8C.3 — Platform-Specific Formatting         (adapt format per platform)
  8C.4 — Submission Ordering                  (timing-aware ordering)
  8C.5 — Dispute Annotation                   (pre-attach dispute material)
  8C.6 — Traceability                         (finding→PoC→invariant→monitor)

→ writes ``report.json``
"""

from __future__ import annotations

import dataclasses
import json
import re
from pathlib import Path
from typing import Any

from audit_core import jev
from audit_core.exploit_chaining import severity_rank
from audit_core.models import (
    Report,
    ReportFinding,
    ReportMeta,
    RunProvenance,
    ToolRun,
    TraceLink,
    effective_severity,
)
from audit_core.phases.p2_threat_modeling.mitigation_cutset import (
    report_section as mitigation_report_section,
)
from audit_core.phases.p8_reporting.automated_report_prep import (
    gas_optimizations,
    is_scaffold_poc,
)
from audit_core.phases.p8_reporting.cwe_swc import (
    FINDING_CLASSES,
    class_from_label,
    cwe_swc_for,
    explicit_finding_class,
    keyword_finding_class,
)
from audit_core.phases.p8_reporting.jev_p8 import (
    ask_chain_escalation,
    ask_finding_classes,
    ask_theme_scores,
)
from audit_core.phases.p8_reporting.platform import (
    DEFAULT_TEMPLATE,
    PLATFORM_TEMPLATES,
    resolve_template,
)
from audit_core.redact import RedactedMapping, redact_mapping
from audit_core.runner import log, save_raw

PHASE = "8C"


def _log(msg: str) -> None:
    log(PHASE, msg)


# ── 8C.6  Traceability ──────────────────────────────────────────────────


def _norm_title(text: str) -> str:
    """Normalise a finding title for fuzzy matching across artifacts."""
    return "".join(ch for ch in (text or "").lower() if ch.isalnum())


def _index_findings(artifact: dict) -> tuple[dict, dict]:
    """Return (by-id, by-normalised-title) maps for an artifact's findings."""
    by_id: dict[str, dict] = {}
    by_title: dict[str, dict] = {}
    for f in (artifact.get("findings") or []):
        if not isinstance(f, dict):
            continue
        fid = f.get("id") or f.get("findingId") or ""
        if fid:
            by_id.setdefault(fid, f)
        title = _norm_title(f.get("title", ""))
        if title:
            by_title.setdefault(title, f)
    return by_id, by_title


def build_traceability(
    findings: list[ReportFinding],
    report_prep: dict,
    triaged_findings: dict,
    validated_findings: dict,
) -> list[TraceLink]:
    """8C.6 — link each report finding back to its PoC / invariant / source id.

    The forward finding→monitor direction closes via p10's ``invariantCoverage``
    (invariant→monitor): ``monitorRef`` carries the violated-invariant description
    used as the join key.
    """
    v_by_id, v_by_title = _index_findings(validated_findings or {})
    t_by_id, t_by_title = _index_findings(triaged_findings or {})

    # assigned report id → upstream source finding id
    assigned_to_src: dict[str, str] = {}
    for m in (report_prep.get("findingIds") or []):
        if isinstance(m, dict) and m.get("assignedId"):
            assigned_to_src[m["assignedId"]] = m.get("findingId", "")

    links: list[TraceLink] = []
    for f in findings:
        title_key = _norm_title(f.title)
        # Prefer the upstream findingId carried on the report finding (#1281);
        # fall back to re-deriving via report-prep.findingIds (then the id).
        src_id = f.findingId or assigned_to_src.get(f.id, "") or f.id
        v = v_by_id.get(src_id) or v_by_title.get(title_key) or {}
        tr = t_by_id.get(src_id) or t_by_title.get(title_key) or {}

        # #3532's scaffold guard, honoured HERE too. It lives in 8A's
        # `_poc_to_text` and this reader went straight to `poc["file"]`, so
        # every path the finding body correctly suppressed came back in the
        # traceability table: 57 of 57 rows named an unimplemented
        # `Exploit_CAND_*.t.sol.scaffold` as that finding's PoC, and
        # `Exploit_CAND` appeared 57 times in report.md while the bodies
        # carried no PoC at all. That is the prior-audit failure the ship-gate
        # exists to catch. (#3614)
        poc = v.get("poc") or {}
        if isinstance(poc, str):
            poc_file, poc_cmd, poc_status = poc, "", "present" if poc else "none"
        elif is_scaffold_poc(poc):
            # An explicit status, not a blank cell. The traceability table is
            # the report's coverage statement, so "suppressed because the PoC
            # is an unimplemented stub" and "this finding needs no PoC" must
            # not render identically.
            poc_file, poc_cmd = "", ""
            poc_status = "none (unimplemented scaffold)"
        else:
            poc_file = poc.get("file", "")
            poc_cmd = poc.get("command", "")
            poc_status = "present" if (poc_file or poc_cmd) else "none"

        invariant = v.get("invariantViolated", "") or tr.get("invariantViolated", "")
        source_phase = tr.get("sourcePhase", "") or v.get("sourcePhase", "")
        # Prefer the sourceId carried on the report finding (#1281).
        source_id = (
            f.sourceId or tr.get("sourceId", "") or v.get("sourceId", "") or src_id
        )

        links.append(TraceLink(
            findingId=f.id,
            title=f.title,
            sourcePhase=source_phase,
            sourceId=source_id,
            pocFile=poc_file,
            pocCommand=poc_cmd,
            pocStatus=poc_status,
            invariantViolated=invariant,
            monitorRef=invariant,
        ))
    return links


# ── 8C.1  Executive Summary & System Overview ───────────────────────────


#: Tools whose ledger entry cannot describe the run the reader is holding,
#: because `_record_phase_run` writes it only AFTER the tool returns. On a
#: re-run `report_write` read its OWN previous entry and told the reader it was
#: degraded; a newly-degraded run would report itself clean. The status is
#: structurally one run behind, so it is not a coverage fact about this
#: document. Its siblings that run after it are excluded for the same
#: reason. (#3617)
_SELF_REFERENTIAL_TOOLS = frozenset({
    "report_write", "report_validation", "disclosure", "bug_reports",
    "export_sarif", "validate",
})


def tools_from_ledger(
    output_dir: Path | str | None, *, exclude: frozenset[str] | None = None,
) -> tuple[list[str], list[str]]:
    """``(tools that ran, limitation notes)`` from ``phase-ledger.json``. (#3538)

    The report shipped with **no tools appendix at all** — ``meta.toolsUsed``,
    ``meta.methodology``, ``meta.coverageLimitations`` and
    ``provenance.toolsRun`` all empty — while ``report_validation`` passed 37/37
    on completeness. The ledger held every fact needed (131 tools run, 5
    degraded, 2 errored) and nothing read it. The facts were on disk the whole
    time; this is the read.

    A degraded or errored run becomes a limitation note rather than a silent
    omission: "the tool ran" and "the tool ran and could not finish" are
    different claims about coverage, and a report that states neither is making
    the stronger one by default.
    """
    if output_dir is None:
        return [], []
    try:
        from audit_core.phase_closure import load_ledger

        data = load_ledger(Path(output_dir))
    except (OSError, ValueError, ImportError):
        return [], []
    runs = data.get("runs") if isinstance(data, dict) else None
    if not isinstance(runs, dict):
        return [], []
    skip = _SELF_REFERENTIAL_TOOLS if exclude is None else exclude
    ran: list[str] = []
    impaired: dict[str, list[str]] = {}
    reasons: dict[str, str] = {}
    for tool, entry in sorted(runs.items()):
        status = str((entry or {}).get("status") or "") if isinstance(entry, dict) else ""
        ran.append(str(tool))
        if str(tool) in skip:
            # Still listed as having RUN — that part is true and useful. Only
            # its status is one run behind, so it contributes no limitation.
            continue
        if status and status != "ran":
            impaired.setdefault(status, []).append(str(tool))
            why = str((entry or {}).get("reason") or "") if isinstance(
                entry, dict) else ""
            if why:
                reasons[str(tool)] = why
    notes = []
    for status, names in sorted(impaired.items()):
        # The reason, where the ledger has one. A bare label is a coverage
        # claim the reader cannot judge; the auditor on the reported run
        # hand-wrote the explanation this now carries. (#3617)
        detail = ", ".join(
            f"{n} ({reasons[n]})" if n in reasons else n for n in sorted(names))
        notes.append(
            f"{len(names)} tool(s) recorded as '{status}' rather than a clean "
            f"run, so their absences are UNKNOWN, not clean: {detail}")
    return ran, notes


def _report_meta_from(meta_raw: dict) -> ReportMeta:
    """Rebuild :class:`ReportMeta` from the 8A artefact block, field-complete.

    Only keys ReportMeta declares are read, so an artefact carrying extra keys
    degrades instead of raising; every declared field is carried, so 8A→8C
    cannot drop one. (#2194)
    """
    if not isinstance(meta_raw, dict):
        return ReportMeta()
    known = {f.name for f in dataclasses.fields(ReportMeta)}
    return ReportMeta(**{k: v for k, v in meta_raw.items() if k in known and v is not None})


def compose_executive_summary(
    report_prep: dict,
    triaged_findings: dict,
    fingerprint: dict,
    threat_model: dict,
    findings: list[ReportFinding] | None = None,
    theme_order: list[str] | None = None,
) -> tuple[ReportMeta, str, str]:
    """8C.1 — Build meta, executive summary, and system overview.

    *theme_order* (from :func:`rank_risk_themes`, only when the typed model is
    on) orders the risk themes; it must name exactly the themes found here, or
    the alphabetical order stands. The set of themes never changes. (#3851)

    ``findings`` is the assembled report body (the polished ``ReportFinding``
    list this run emits). The exec-summary severity histogram is computed from it
    so the headline can never disagree with the finding table it sits above —
    recomputed at write time rather than read from a ``report-prep`` field that
    was baked before a later severity (re)calibration. (#1962)
    """
    # ── Meta (carry from 8A) ──
    meta_raw = report_prep.get("meta") or {}
    # Built from `meta_raw` wholesale rather than field-by-field: the previous
    # explicit constructor listed 7 of ReportMeta's 8 fields and silently
    # dropped `coverageLimitations`, so a degraded run (#1279) — one where the
    # dynamic-analysis runners never executed — rendered as a clean pass with an
    # empty "Coverage & Limitations" section. Reconstructing from the artefact
    # means a field added to ReportMeta can never be dropped here again. (#2194)
    meta = _report_meta_from(meta_raw)

    # ── Severity distribution for exec summary ──
    # Count from the assembled report body (the ``ReportFinding`` list this run
    # emits), NOT a cached ``report-prep`` field: those findings are exactly what
    # the report table lists, so the headline distribution can never disagree with
    # the table below it even after a severity recalibration between prep and
    # write. Falls back to ``report_prep.preFilled`` only when no findings are
    # supplied (a caller that hasn't polished yet). (#1962, #1782, #1305)
    if findings is not None:
        assembled_sevs = [(f.severity or "Unknown") for f in findings]
    else:
        assembled_sevs = [
            (f.get("severity") or "Unknown")
            for f in (report_prep.get("preFilled") or [])
            if isinstance(f, dict)
        ]
    severity_counts: dict[str, int] = {}
    for sev in assembled_sevs:
        key = sev.capitalize()
        severity_counts[key] = severity_counts.get(key, 0) + 1

    total = len(assembled_sevs)
    dist_parts: list[str] = []
    for sev in ["Critical", "High", "Medium", "Low", "Informational"]:
        cnt = severity_counts.get(sev, 0)
        if cnt:
            dist_parts.append(f"{cnt} {sev}")

    dist_text = ", ".join(dist_parts) if dist_parts else "no findings"

    # ── Risk themes (thematic summary drawn from the triage classification) ──
    findings_list: list[dict] = triaged_findings.get("findings") or []
    risk_themes: set[str] = set()
    for f in findings_list:
        if not isinstance(f, dict):
            continue
        cat = (f.get("impactCategory") or f.get("classification") or "").strip()
        if cat:
            risk_themes.add(cat)
    # Alphabetical put "access control" first whatever the audit found. A
    # typed Score per theme orders them when the model is on; the order is
    # used only when it is a permutation of exactly this set. (#3851)
    if theme_order and set(theme_order) == risk_themes and len(theme_order) == len(risk_themes):
        themes_text = ", ".join(theme_order)
    else:
        themes_text = ", ".join(sorted(risk_themes)) if risk_themes else "N/A"

    exec_summary = (
        f"Audit of {meta.scope or 'target protocol'} "
        f"at commit {meta.commitHash[:8] + '...' if len(meta.commitHash) > 8 else meta.commitHash or 'N/A'}. "
        f"Identified {total} finding(s): {dist_text}. "
        f"Key risk themes: {themes_text}."
    )

    # ── System overview from fingerprint + threat model ──
    # Fingerprint has no `architecture` field; the architecture description
    # lives in `category` (coarse label) + `compositionModel` (richer text).
    arch = ", ".join(p for p in (
        (fingerprint.get("category") or "").strip(),
        (fingerprint.get("compositionModel") or "").strip(),
    ) if p)
    trust = ""
    boundaries = threat_model.get("trustBoundaries") or []
    if boundaries:
        boundary_names = []
        for b in boundaries[:5]:
            if isinstance(b, dict):
                boundary_names.append(b.get("name") or b.get("boundary") or "")
            elif isinstance(b, str):
                boundary_names.append(b)
        trust = "Trust boundaries: " + ", ".join(n for n in boundary_names if n)

    deps = fingerprint.get("dependencies") or []
    dep_text = ""
    if deps:
        dep_names = []
        for d in deps[:5]:
            if isinstance(d, dict):
                dep_names.append(d.get("name") or d.get("package") or "")
            elif isinstance(d, str):
                dep_names.append(d)
        dep_text = "Key dependencies: " + ", ".join(n for n in dep_names if n)

    overview_parts = [p for p in [arch, trust, dep_text] if p]
    system_overview = ". ".join(overview_parts) + "." if overview_parts else ""

    _log("composed executive summary and system overview")
    return meta, exec_summary, system_overview


def risk_theme_stats(triaged_findings: dict) -> list[dict]:
    """``{theme, count, topSeverity, titles}`` per executive-summary risk theme.

    The same set :func:`compose_executive_summary` lists, in alphabetical
    order: the state a theme ranking is asked about. Pure. (#3851)
    """
    stats: dict[str, dict] = {}
    for f in triaged_findings.get("findings") or []:
        if not isinstance(f, dict):
            continue
        cat = (f.get("impactCategory") or f.get("classification") or "").strip()
        if not cat:
            continue
        row = stats.setdefault(cat, {"theme": cat, "count": 0, "topSeverity": "",
                                     "titles": []})
        row["count"] += 1
        sev = str(effective_severity(f) or f.get("severity") or "")
        if sev and (not row["topSeverity"]
                    or severity_rank(sev) > severity_rank(row["topSeverity"])):
            row["topSeverity"] = sev
        title = str(f.get("title") or "").strip()
        if title and len(row["titles"]) < 20:
            row["titles"].append(title)
    return [stats[k] for k in sorted(stats)]


def rank_risk_themes(
    triaged_findings: dict, output_dir: Path | None,
) -> tuple[list[str] | None, dict]:
    """``(theme order, jev records)``, or ``(None, {})`` when the model is off.

    One request, one Score per theme. Descending Score, ties by top severity,
    then by count, then alphabetical, so the order is deterministic given the
    same decisions. Each record keeps the theme's alphabetical position as
    ``heuristicValue``. A theme the model did not answer sorts as level 0. (#3851)
    """
    if not jev.enabled():
        return None, {}
    stats = risk_theme_stats(triaged_findings)
    if len(stats) < 2:
        return None, {}
    answers = ask_theme_scores(stats, output_dir=output_dir)
    if not answers:
        return None, {}

    def _key(row: dict) -> tuple:
        a = answers.get(row["theme"])
        return (-(float(a.value) if a is not None else 0.0),
                -severity_rank(row["topSeverity"]), -row["count"], row["theme"])

    ordered = [r["theme"] for r in sorted(stats, key=_key)]
    alphabetical = [r["theme"] for r in stats]
    records = {t: a.record(rank=ordered.index(t) + 1,
                           heuristicValue=alphabetical.index(t) + 1)
               for t, a in answers.items() if t in alphabetical}
    return ordered, {"riskThemes": records}


# ── 8C.2  Finding Prose Polishing ────────────────────────────────────────


def polish_findings(
    report_prep: dict,
    report_validation: dict,
    *,
    output_dir: Path | None = None,
) -> list[ReportFinding]:
    """8C.2 — Convert pre-filled findings into polished ReportFinding objects.

    With the typed model on, a finding whose explicit class fields resolve to
    nothing is asked one Choice over the canonical class keys, and a confident
    answer replaces the first keyword hit, which is kept as ``heuristicValue``.
    A finding with a resolvable explicit class is never asked. (#3842)
    """
    pre_filled: list[dict] = report_prep.get("preFilled") or []
    class_answers: dict = {}
    if jev.enabled():
        class_answers = ask_finding_classes(
            [(str(f.get("assignedId") or ""), f) for f in pre_filled
             if isinstance(f, dict) and f.get("assignedId")
             and not explicit_finding_class(f)],
            FINDING_CLASSES, output_dir=output_dir)

    # Build lookup of hardening flags and completeness for annotations
    hardening_by_id: dict[str, list[str]] = {}
    for flag in report_validation.get("hardeningFlags") or []:
        aid = flag.get("assignedId", "")
        hardening_by_id.setdefault(aid, []).append(flag.get("suggestion", ""))

    completeness_by_id: dict[str, list[str]] = {}
    for check in report_validation.get("completenessChecks") or []:
        aid = check.get("assignedId", "")
        missing = check.get("missingFields") or []
        if missing:
            completeness_by_id[aid] = missing

    # p7's `duplicateOf` names an UPSTREAM id (`F-012`); the report's table is
    # keyed by the assigned id (`H-01`). Rendering the upstream id would point
    # the reader at a row that is not in the document. (#3672)
    assigned_by_upstream: dict[str, str] = {}
    for f in pre_filled:
        aid = str(f.get("assignedId") or "")
        if not aid:
            continue
        for key in ("findingId", "sourceId"):
            up = str(f.get(key) or "")
            if up:
                assigned_by_upstream.setdefault(up, aid)

    results: list[ReportFinding] = []
    for f in pre_filled:
        aid = f.get("assignedId", "")

        # Build platform notes from any unresolved hardening suggestions
        notes_parts: list[str] = []
        for suggestion in hardening_by_id.get(aid, []):
            if suggestion:
                notes_parts.append(suggestion)

        # If missing fields, note them
        missing = completeness_by_id.get(aid, [])
        if missing:
            notes_parts.append(f"Missing fields: {', '.join(missing)}")

        # 8A.6 — derive CWE/SWC tags from the finding's vulnerability class
        # (falling back to title/root-cause keywords when the upstream class is
        # absent), and carry a per-finding status (default "open"). (#1208)
        class_answer = class_answers.get(aid)
        class_record: dict = {}
        if class_answer is not None:
            keyword = keyword_finding_class(f)
            label = jev.choice_label(class_answer)
            resolved = class_from_label(label, keyword)
            cwe, swc = cwe_swc_for(f, resolved)
            class_record = {"findingClass": class_answer.record(
                label=label, value=resolved, heuristicValue=keyword)}
        else:
            cwe, swc = cwe_swc_for(f)

        results.append(ReportFinding(
            id=aid,
            title=f.get("title", ""),
            severity=f.get("severity", ""),
            confidence=f.get("confidence", ""),
            affectedCode=f.get("affectedCode", ""),
            rootCause=f.get("rootCause", ""),
            attackScenario=f.get("attackScenario", ""),
            impact=f.get("impact", ""),
            # Carry the 8A-drafted narrative forward (previously dropped). (#1664)
            description=f.get("description", ""),
            poc=f.get("poc", ""),
            recommendation=f.get("recommendation", ""),
            platformNotes="; ".join(notes_parts) if notes_parts else "",
            disputeStatus="none",
            disputeNotes="",
            # Carry the upstream identity forward so 8C.6 traceability joins on
            # a stable id without re-deriving via report-prep.findingIds. (#1281)
            # Which prose fields 8A inherited rather than authored, so the
            # posture-B writeup pass can replace them. (#3623)
            seededFields=list(f.get("seededFields") or []),
            findingId=f.get("findingId", ""),
            sourceId=f.get("sourceId", ""),
            # 8A.6 CWE/SWC tags + per-finding status. (#1208)
            cwe=cwe,
            swc=swc,
            status=f.get("status") or "open",
            # Cross-tier merge provenance from 8A's code-locus dedup (#1305).
            # The dedup half shipped; this half — "shows one finding backed by
            # the union of static/manual/dynamic evidence" — was dropped here,
            # so a consumer reading report.json could not tell the finding had
            # been independently corroborated. (#2197)
            mergedFrom=list(f.get("mergedFrom") or []),
            # p7's RETAINED duplicate cluster. Read here so p8 renders p7's
            # grouping rather than re-deriving one that disagrees. Resolved to
            # the report id where the primary is in this report; kept verbatim
            # otherwise, because a primary p8 excluded is still the answer to
            # "what is this a duplicate of". (#3672)
            duplicateOf=assigned_by_upstream.get(
                str(f.get("duplicateOf") or ""),
                str(f.get("duplicateOf") or "")),
            # The trusted-admin annotation's inputs. `_required_privilege`
            # returns `requiredPrivilege` verbatim and consults `access` and
            # the PoC verdict before falling back to its keyword scan; none of
            # the three reached `report.json`, so it never had anything but the
            # keyword scan. (#3671)
            requiredPrivilege=str(f.get("requiredPrivilege") or ""),
            access=str(f.get("access") or ""),
            pocVerified=bool(f.get("pocVerified")),
            jev=class_record,
        ))

    # 8A assigns ids by (severity, confidence, title) and numbers 01..NN in that
    # order; this loop iterated `preFilled` in the order the findings arrived
    # from p7, and nothing re-sorted. So `report.findings` -- what the Markdown
    # renderer walks -- came out C-02, C-01, C-03, C-04, with every tier
    # unsorted, while the correct sequence sat unread in `submissionOrder`. A
    # numbered finding list that does not count up reads as a broken document.
    # (#3456)
    results.sort(key=_report_order_key)
    _log(f"polished {len(results)} findings")
    return results


#: Tier order for the rendered report: the ladder, then anything unrecognised.
_REPORT_TIER_ORDER: dict[str, int] = {
    "critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4,
}

_ASSIGNED_ID_RE = re.compile(r"^([A-Za-z]+)-?(\d+)$")


def _report_order_key(finding: ReportFinding) -> tuple[int, str, int, str]:
    """(severity tier, id prefix, id number, id) for the rendered order. (#3456)"""
    fid = str(getattr(finding, "id", "") or "")
    sev = str(getattr(finding, "severity", "") or "").strip().lower()
    tier = _REPORT_TIER_ORDER.get(sev, len(_REPORT_TIER_ORDER))
    m = _ASSIGNED_ID_RE.match(fid)
    if m:
        return (tier, m.group(1).upper(), int(m.group(2)), fid)
    return (tier, fid.upper(), 0, fid)


# ── 8C.3  Platform-Specific Formatting ──────────────────────────────────

# Was a byte-identical copy of 8A's `_PLATFORM_TEMPLATES`; both now read the
# one shared table so a new platform is added in exactly one place. (#2195)
_PLATFORM_FORMATS = PLATFORM_TEMPLATES
_DEFAULT_FORMAT = DEFAULT_TEMPLATE


#: The tags this pass prefixes onto every note it generates. They are what makes
#: a machine-written compliance note distinguishable from the auditor's own
#: `platformNotes` prose, which matters twice: the recompute below strips only
#: its own previous output (so a re-run neither duplicates a note nor freezes a
#: stale one), and a deliberately-cleared `platformNotes` stays cleared instead
#: of being indistinguishable from the empty default. (#3616)
_COMPLIANCE_TAGS = ("C4", "Cantina", "Sherlock", "Immunefi", "CodeHawks", "Hats")
_COMPLIANCE_NOTE_RE = re.compile(
    r"^\[(?:" + "|".join(_COMPLIANCE_TAGS) + r")\]\s"
)


def _compliance_notes(f: dict, platform: str) -> list[str]:
    """The platform's per-finding submission-requirement gaps. Pure.

    Reads a finding as a plain dict so the same rules can run over a
    ``ReportFinding`` and over the merged ``report.json`` view that carries the
    auditor's authored content.
    """
    notes: list[str] = []
    sev = str(f.get("severity") or "").lower()
    poc = f.get("poc") or ""
    impact = f.get("impact") or ""

    if platform in ("code4rena", "c4", "cantina"):
        # C4 and Cantina both require an inline PoC for High/Critical; tag the
        # note with the actual platform, not always "[C4]". (#1209)
        if sev in ("critical", "high") and not poc:
            tag = "Cantina" if platform == "cantina" else "C4"
            notes.append(f"[{tag}] Missing required inline PoC for High/Critical")
    elif platform == "sherlock":
        if not f.get("attackScenario"):
            notes.append("[Sherlock] Missing required detailed attack scenario")
    elif platform == "immunefi":
        if not poc:
            notes.append("[Immunefi] Missing required working PoC")
        if not impact or "$" not in impact:
            notes.append("[Immunefi] Impact should lead with dollar amount at risk")
    elif platform in ("codehawks", "hats"):
        # CodeHawks/Hats had 8A templates and a format here but no note
        # logic, so their findings carried no platform guidance at all.
        # CodeHawks wants a PoC on High/Critical; both want root cause,
        # impact and recommendation. (#2204, #1209)
        tag = "CodeHawks" if platform == "codehawks" else "Hats"
        if platform == "codehawks" and sev in ("critical", "high") and not poc:
            notes.append(f"[{tag}] Missing required PoC for High/Critical")
        if not f.get("rootCause"):
            notes.append(f"[{tag}] Missing required root cause")
        if not impact:
            notes.append(f"[{tag}] Missing required impact")
        if not f.get("recommendation"):
            notes.append(f"[{tag}] Missing required recommendation")
    return notes


def _authored_note_parts(existing: object) -> list[str]:
    """The segments of ``platformNotes`` this pass did not write."""
    return [
        seg for seg in (s.strip() for s in str(existing or "").split(";"))
        if seg and not _COMPLIANCE_NOTE_RE.match(seg)
    ]


def apply_platform_format(
    findings: list[ReportFinding],
    scope: dict,
) -> tuple[list[ReportFinding], str]:
    """8C.3 — resolve the platform's format. Compliance notes are NOT written here.

    This runs on the *rebuild*, before ``merge_report`` overlays the auditor's
    authored `poc` / `rootCause` / `impact` / `recommendation` prose. Judging
    submission compliance from that view answers about a document nobody ships:
    on the reported run all 13 Highs carried a hand-written inline PoC and all
    13 were flagged "Missing required inline PoC", because the rebuild's `poc`
    was blank (#3532 also blanks a scaffold path) and the merge that fills it in
    had not happened yet. The check now runs post-merge in
    :func:`apply_platform_compliance`. (#3616)
    """
    # Shared resolver: a truthy non-dict `scope["engagement"]` used to raise
    # here, taking down report-write *after* 8A had already succeeded. (#1781, #2195)
    platform, fmt = resolve_template(scope)
    _log(f"applied platform format '{fmt}' for '{platform or 'unknown'}'")
    return findings, fmt


def apply_platform_compliance(report: dict, scope: dict) -> dict:
    """8C.3 (post-merge) — check submission compliance against the shipped report.

    Recomputes every `[Platform] Missing required …` note from the merged
    finding, which is the document the client actually receives, and writes them
    to the machine-owned ``complianceNotes`` rather than sharing ``platformNotes``
    with the auditor's prose. Because the field is rebuilt wholesale, a gap that
    has since been filled stops being reported instead of freezing in place
    behind ``merge_report``'s "auditor prose wins" rule.

    Notes an older version of this pass wrote *into* ``platformNotes`` are
    stripped on the way through, so an existing report.json migrates rather than
    carrying both copies.
    """
    if not isinstance(report, dict):
        return report
    platform, _fmt = resolve_template(scope)
    flagged = 0
    for f in report.get("findings") or []:
        if not isinstance(f, dict):
            continue
        f["platformNotes"] = "; ".join(_authored_note_parts(f.get("platformNotes")))
        gaps = _compliance_notes(f, platform)
        flagged += len(gaps)
        f["complianceNotes"] = gaps
    _log(f"platform compliance for '{platform or 'unknown'}': "
         f"{flagged} unmet requirement(s) across the merged report")
    return report


# ── 8C.4  Submission Ordering ────────────────────────────────────────────


def build_submission_order(
    findings: list[ReportFinding],
    report_prep: dict,
) -> list[str]:
    """8C.4 — Build final submission order from pre-sort + polished findings."""
    # Start with 8A pre-sort if available
    pre_sort: list[str] = report_prep.get("submissionPreSort") or []

    if pre_sort:
        # Use pre-sort as base, extract clean IDs
        order: list[str] = []
        for entry in pre_sort:
            # Entry might be "H-01 [low-value-pattern]"
            clean_id = entry.split("[")[0].strip()
            if clean_id:
                order.append(clean_id)
        # Add any findings not in pre-sort
        existing = set(order)
        for f in findings:
            if f.id and f.id not in existing:
                order.append(f.id)
        _log(f"submission order from pre-sort: {len(order)} findings")
        return order

    # Fallback: sort by severity rank then confidence
    def _sort_key(f: ReportFinding) -> tuple[int, int, str]:
        # Canonical ladder (tolerant of "info"/"informational"); negated so the
        # most severe finding sorts first.
        sev_rank = -severity_rank(f.severity)
        conf_rank = {"high": 0, "medium": 1, "low": 2}.get(
            (f.confidence or "").lower(), 3
        )
        return (sev_rank, conf_rank, f.title.lower())

    sorted_findings = sorted(findings, key=_sort_key)
    order = [f.id for f in sorted_findings if f.id]
    _log(f"submission order from severity sort: {len(order)} findings")
    return order


# ── 8C.5  Dispute Annotation ────────────────────────────────────────────


def annotate_disputes(
    findings: list[ReportFinding],
    report_validation: dict,
) -> list[ReportFinding]:
    """8C.5 — Pre-attach dispute material from 8B dispute prep."""
    dispute_by_id: dict[str, dict] = {}
    for dp in report_validation.get("disputePrep") or []:
        aid = dp.get("assignedId", "")
        if aid:
            dispute_by_id[aid] = dp

    annotated = 0
    for f in findings:
        dp = dispute_by_id.get(f.id, {})
        counterargs = dp.get("likelyCounterarguments") or []
        rebuttals = dp.get("rebuttalTemplates") or []

        if counterargs or rebuttals:
            parts: list[str] = []
            if counterargs:
                parts.append(f"Likely counter-arguments: {'; '.join(counterargs[:3])}")
            if rebuttals:
                parts.append(f"Rebuttal templates: {'; '.join(rebuttals[:3])}")
            f.disputeNotes = " | ".join(parts)
            annotated += 1

    _log(f"annotated {annotated} findings with dispute material")
    return findings


# ── 8C.7  Chained Exploits ───────────────────────────────────────────────

# A genuine capability→impact chain composes a handful of steps (enabler →
# [pivot] → extractor). A chain much longer than that is almost always the
# builder concatenating unrelated findings into one sprawling narrative (the LEND
# run emitted 6-step chains that mostly strung together independent bugs), which
# inflates the report and lowers signal — cap it. (#1975)
_MAX_CHAIN_STEPS = 4


def _chain_over_length(chain: dict) -> bool:
    """True when a chain has more steps than a genuine composition plausibly has."""
    steps = chain.get("steps")
    return isinstance(steps, list) and len(steps) > _MAX_CHAIN_STEPS


def _chain_escalates(chain: dict, answer: Any = None) -> bool:
    """True when a chain is a real capability→impact escalation, not co-located.

    Phase 6.7 emits a chain even when its constituents merely share state without
    the chain manufacturing severity — its own ``rationale`` says so ("co-located
    findings sharing state; no capability→impact escalation" or "held at max member
    severity, not escalated"). Such a "chain" is not a chain (a passkey flag →
    floating pragma is not an attack path); surfacing it inflates the report and
    lowers signal. Treat the builder's own verdict as authoritative: a rationale
    that marks non-escalation is dropped, and a chain whose combined severity does
    not exceed its members' is likewise not a real chain. (#1967)

    Reads the STRUCTURED verdict first. Grepping `rationale` was always the
    fragile half of this -- p6.7 records `escalated` and `severityBasis` for
    exactly this consumer -- and it broke the moment the wording changed:
    `exploit_chains` is now a clustering lane whose rationale says "NOT GRADED",
    which contains neither "no capability" nor "not escalated", so every
    co-located cluster would have been surfaced into the client report as a
    real capability→impact chain. A verdict a producer states explicitly must
    not be re-derived from its prose. (#3698, #3607)
    """
    if "escalated" in chain:
        return bool(chain.get("escalated"))
    heuristic = _chain_escalates_by_prose(chain)
    # Only on the legacy branch: a typed "does this chain manufacture a higher
    # impact than any member alone?" answer, when the model is on and confident.
    # Below the bar the grep stands. The structured verdict above is never
    # second-guessed, and the model is not even asked when it exists. (#3845)
    if answer is None:
        return heuristic
    state = jev.noul_state(answer)
    return heuristic if state == "unknown" else state == "yes"


def _chain_escalates_by_prose(chain: dict) -> bool:
    """The legacy rationale grep and step-role backstop. (#1967, #3845)"""
    rationale = str(chain.get("rationale") or "").lower()
    if ("no capability" in rationale or "not escalated" in rationale
            or "not graded" in rationale):
        return False
    # Structural backstop when the rationale is absent/rewritten: a chain must have
    # both an enabler and an extractor to be a capability→impact path.
    roles = {
        str(s.get("role") or "").lower()
        for s in (chain.get("steps") or []) if isinstance(s, dict)
    }
    if roles and not ({"enabler"} & roles and {"extractor"} & roles):
        return False
    return True


def build_chained_exploits(
    exploit_chains: dict | None,
    *,
    triaged_findings: dict | None = None,
    output_dir: Path | None = None,
) -> list[dict]:
    """8C.7 — fold Phase 6.7's multi-step exploit chains into the report.

    Phase 6.7 constructs ranked multi-step exploit chains into
    ``exploit-chains.json`` — frequently the highest-severity narrative in an
    audit (individually-medium findings that compose into a Critical) — but report
    writing never loaded that artifact, so the composed-exploit story silently
    never reached ``report.json`` (#1278). Carry each *real* chain through so the
    "Chained exploits" section mirrors what p6.7 built, but drop co-located
    "chains" the builder itself flagged as non-escalating so a no-op like
    "passkey flag → floating pragma" never inflates the report (#1967). An absent,
    empty, or malformed payload degrades to an empty section (a clean no-op).
    """
    chains = (exploit_chains or {}).get("chains") or []
    if not isinstance(chains, list):
        return []

    # A legacy chain (no structured `escalated`) gets one typed Noul when the
    # model is on, with its steps, rationale and member findings as state.
    # Off, `answers` is empty and every chain takes the path it took before.
    # (#3845)
    answers: dict = {}
    if jev.enabled():
        pending = [(i, c) for i, c in enumerate(chains)
                   if isinstance(c, dict) and "escalated" not in c]
        if pending:
            members: dict[str, dict] = {}
            for f in (triaged_findings or {}).get("findings") or []:
                if isinstance(f, dict):
                    for k in ("id", "findingId", "sourceId"):
                        if f.get(k):
                            members.setdefault(str(f[k]), f)
            answers = ask_chain_escalation(pending, members, output_dir=output_dir)
    escalates = {i: _chain_escalates(c, answers.get(i))
                 for i, c in enumerate(chains) if isinstance(c, dict)}

    surfaced = []
    for i, c in enumerate(chains):
        if not (isinstance(c, dict) and escalates[i] and not _chain_over_length(c)):
            continue
        a = answers.get(i)
        surfaced.append(c if a is None else {**c, "jev": {"escalates": a.record(
            state=jev.noul_state(a), heuristicValue=_chain_escalates_by_prose(c))}})
    co_located = sum(
        1 for i, c in enumerate(chains) if isinstance(c, dict) and not escalates[i]
    )
    over_len = sum(
        1 for i, c in enumerate(chains)
        if isinstance(c, dict) and escalates[i] and _chain_over_length(c)
    )
    note = f"folded {len(surfaced)} exploit chain(s) into the report"
    if co_located:
        note += f"; dropped {co_located} non-escalating (co-located) chain(s)"
    if over_len:
        note += (
            f"; dropped {over_len} over-length chain(s) "
            f"(> {_MAX_CHAIN_STEPS} steps, likely unrelated findings)"
        )
    _log(note)
    return surfaced


def chain_publication_limit(exploit_chains: dict | None) -> str:
    """A coverage-limitation line when the chain scorecard is not publishable.

    This is the scorecard GATE realised in the deliverable, the way the
    escalation floor is realised through `escalated`. The scorecard computes
    `publishable` every run (no transition executed, one finding carrying too
    many chains as enabler, stopword-linked edges, ungrounded atoms), and
    `build_chained_exploits` already drops ungraded chains -- but a reader of
    the report had no way to learn that the chain lane itself did not clear its
    own bar. An empty Chained-Exploits section and a section held back by the
    gate look identical without this. Returns "" when the scorecard is absent
    or the run is publishable. (#3698)
    """
    card = (exploit_chains or {}).get("scorecard") or {}
    if not card or card.get("publishable"):
        return ""
    why = str(card.get("notPublishableBecause") or "").strip()
    base = (
        "Exploit chains are not published as severity-bearing: the chain-quality "
        "gate did not pass"
    )
    return f"{base} ({why})." if why else f"{base}."


# ── 8C.8  Token & Signature Compatibility ────────────────────────────────

# value-flow.json fields that carry p1's weird-ERC20 / token-compatibility
# analysis. Order is the section's render order.
_TOKEN_COMPAT_FIELDS: tuple[str, ...] = (
    "tokenCompatibilityMatrix",
    "approvalExposure",
    "permit2Usage",
    "signatureSemantics",
    "returnValueAssumptions",
)


def build_token_compatibility(value_flow: dict | None) -> dict:
    """8C.8 — fold p1's weird-ERC20 / token-compatibility analysis into the report.

    Phase 1.2.3's value-flow scan computes a token-compatibility matrix
    (fee-on-transfer / rebasing / ERC-777 / zero-decimals / missing-SafeERC20
    behaviors), approval and Permit2 exposure, signature-scheme risks (replay,
    malleability, missing domain separators), and unchecked return-value sites into
    ``value-flow.json`` — high-signal DeFi vuln classes — but no downstream phase
    read them, so report writing dropped the whole dimension (#1276, #1297). Carry
    the populated fields through verbatim so a "Token & Signature Compatibility"
    section mirrors what p1 found. An absent, empty, or malformed payload degrades
    to an empty dict (a clean no-op), so the section renders only on real signal.
    """
    if not isinstance(value_flow, dict):
        return {}
    out: dict = {}
    for key in _TOKEN_COMPAT_FIELDS:
        val = value_flow.get(key)
        # list fields (matrix, exposure, permit2, return-values): keep if non-empty.
        if isinstance(val, list) and val:
            out[key] = val
        # signatureSemantics is a dict of category→list: keep if any list is non-empty.
        elif isinstance(val, dict) and any(
            isinstance(v, list) and v for v in val.values()
        ):
            out[key] = val
    if out:
        _log(f"folded token-compatibility analysis into the report: {', '.join(out)}")
    return out


# ── 8C.10  Residual trust assumptions ────────────────────────────────────


def build_residual_trust_assumptions(
    interface_contracts: dict | None = None,
    bridge_contracts: dict | None = None,
) -> list[dict]:
    """8C.10 — carry the undischargeable assume-guarantee residue into the report.

    An interface contract whose callee is external cannot be discharged: the
    audit has the ABI and never the implementation. A cross-chain pair whose
    emitting handler sits on a counterparty chain is the same shape. Both
    resolve to a residual trust assumption (#3364, #3366), and the *only* place
    a residual trust assumption does any good is the client's report, as the
    "this holds if the integrated protocol behaves" caveat next to the result it
    qualifies.

    Deduplicated on ``(component, assume)`` because the two producers overlap on
    a bridge whose relayer is also an external callee: the same caveat printed
    twice reads as two separate risks.
    """
    out: list[dict] = []
    seen: set[tuple[str, str]] = set()
    for payload in (interface_contracts, bridge_contracts):
        for entry in (payload or {}).get("residualTrustAssumptions") or []:
            if not isinstance(entry, dict):
                continue
            key = (str(entry.get("component") or ""), str(entry.get("assume") or ""))
            if not key[1] or key in seen:
                continue
            seen.add(key)
            out.append(entry)
    if out:
        _log(f"carried {len(out)} residual trust assumption(s) into the report")
    return out


# ── Orchestrator ─────────────────────────────────────────────────────────


def _extract_informationals(
    validated_findings: dict,
    triaged_findings: dict,
) -> list[str]:
    """Notes for items that are deliberately *not* in the numbered finding set.

    One home per item (#2198). Informational-severity **findings** keep their
    ``I-`` id and stay in ``report.findings``; they are NOT repeated here, which
    is what produced a "Findings (3)" section followed by an "Informationals (2)"
    section restating two of them.

    This carries only the p6 **discarded** candidates — items the pipeline
    explicitly rejected, which have no report id — each with its discard reason,
    so a reader can see what was considered and dismissed and why.

    Three subtractions, each of which shipped a defect in the deliverable (#3538):

    - **A candidate that became a finding is not an informational**, whatever
      the discard reason said at the time. Six findings that ARE in the report
      were restated here as discarded "for insufficient confidence signals",
      so the document contradicted itself about its own findings — asserting on
      one page that M-06 is a confirmed Medium with a runnable PoC, and a few
      pages later that it was dismissed. The contradicting text carried a
      dismissive reason a client would reasonably act on.
    - **A p5 property record is not a candidate finding.** 45 of 74
      informationals were ``DYN-*`` test names, most of them properties that
      PASSED — the same polarity/namespace confusion #3534 fixes upstream.
    - **The discard reason does not belong in a client deliverable.**
      "insufficient confidence signals" is internal triage vocabulary. Printed
      next to work the audit confirmed, it actively misleads. A reader who needs
      it can read ``validated-findings.json``.
    """
    reported = _reported_keys(triaged_findings)
    informationals: list[str] = []
    dropped = 0

    for d in validated_findings.get("discarded") or []:
        if not isinstance(d, dict):
            continue
        title = str(d.get("title") or d.get("id") or "")
        if not title:
            continue
        keys = {
            str(d.get(k) or "").strip().lower()
            for k in ("id", "sourceId", "title")
        } - {""}
        if keys & reported or _is_property_record(d):
            dropped += 1
            continue
        informationals.append(title)

    if dropped:
        _log(f"filtered {dropped} informational(s): each is already a reported "
             f"finding or a p5 property record, not a dismissed candidate")
    return informationals


#: A p5 property row. It is a test name, not a candidate finding.
_PROPERTY_ID_RE = re.compile(r"^(?:DYN|INV|PROP)-", re.I)


def _is_property_record(rec: dict) -> bool:
    """Whether *rec* is a p5 property row rather than a candidate. (#3538)"""
    if str(rec.get("recordKind") or "").startswith("property"):
        return True
    return any(
        _PROPERTY_ID_RE.match(str(rec.get(k) or ""))
        for k in ("id", "sourceId")
    )


def _reported_keys(triaged_findings: dict) -> set[str]:
    """Every id and title the report itself carries, lower-cased. (#3538)

    Keyed on all three back-refs because p6 re-IDs a p4 finding as ``CAND-NNN``
    while preserving the original as ``sourceId``, so the discarded row and the
    reported row frequently agree on only one of them.
    """
    out: set[str] = set()
    for f in (triaged_findings or {}).get("findings") or []:
        if not isinstance(f, dict):
            continue
        for key in ("id", "sourceId", "title"):
            value = str(f.get(key) or "").strip().lower()
            if value:
                out.add(value)
    return out


def _is_blank(v: object) -> bool:
    return v is None or v == "" or v == [] or v == {}


# Per-finding prose (and hand-set annotation) the auditor writes: a non-blank
# existing value wins over the rebuild so hand-written material survives a re-run.
# ``disputeStatus`` belongs here even though it's a small enum, not free prose:
# ``polish_findings`` always rebuilds it to the constant default "none" (never an
# upstream correction), so letting the rebuild win would overwrite an auditor's
# hand-set "disputed" while its paired ``disputeNotes`` prose survives — an
# internally-contradictory record. Every other field is structured metadata
# (severity, confidence, cwe, swc, status, the upstream ids) that must track the
# rebuild so upstream corrections propagate instead of freezing at the first
# write. (#1782, #1195)
_FINDING_PROSE_FIELDS = frozenset({
    "title", "affectedCode", "rootCause", "attackScenario", "impact",
    "description", "poc", "recommendation", "platformNotes", "disputeNotes",
    "disputeStatus",
})


def _merge_report_finding(existing: dict, rebuilt: dict) -> dict:
    """Overlay a rebuilt finding onto the auditor's on-disk record.

    Prose fields keep a non-blank *existing* value (the auditor's edits win);
    structured fields track the rebuild so a corrected severity / confidence /
    cwe / swc / status propagates instead of freezing at the first write (#1782),
    falling back to the existing value only when the rebuild produced a blank. Any
    key the rebuild doesn't produce at all is preserved (auditor-added extras)."""
    merged = dict(rebuilt)
    # `seededFields` shrinks, never grows. 8A re-derives it from the p4 finding
    # every run, so a field the authoring pass already replaced would be marked
    # machine-seeded again and become overwritable a second time. The on-disk
    # copy is the record of what has since been authored, so the intersection
    # is the truth. (#3623)
    if "seededFields" in merged:
        merged["seededFields"] = sorted(
            set(merged.get("seededFields") or [])
            & set(existing.get("seededFields") or [])
        ) if "seededFields" in existing else merged["seededFields"]
    for k, v in existing.items():
        if k == "seededFields":
            continue
        if k not in merged:
            # rebuild never produced this key — keep the auditor's value
            merged[k] = v
        elif k in _FINDING_PROSE_FIELDS:
            # prose: a non-blank auditor edit wins over the rebuild
            if not _is_blank(v):
                merged[k] = v
        elif _is_blank(merged.get(k)) and not _is_blank(v):
            # structured: the rebuild wins, but don't destroy a value it left blank
            merged[k] = v
    return merged


# Top-level prose the rebuild regenerates non-blank (so it isn't caught by the
# "keys absent from the rebuild" rule); preserve the auditor's edits explicitly.
_PRESERVE_TOP = ("executiveSummary", "systemOverview", "informationals")

#: The subset of `_PRESERVE_TOP` that is a LIST of entries rather than one
#: string, and is merged as a union keyed on the entry text. The rebuild's
#: p6-discard entries and the auditor's held-back-candidate entries are
#: different populations and both belong in the section, so `existing wins`
#: would be as wrong as `rebuild wins`. (#3615)
_PRESERVE_TOP_LISTS = frozenset({"informationals"})

#: Every `informationals` entry the rebuild has EVER offered this report.
#:
#: #3615 was right that "existing wins" is wrong, and "union" is not its
#: complement: a union makes deletion and edit unrepresentable. An entry the
#: auditor removed is absent from `existing` and present in the rebuild, so it
#: came back, silently, on every re-run — and on a phase that had to run twice
#: (#3673's other half) that meant every single time. An EDIT is the same event
#: seen through `_entry_key`, which falls back to the entry text for a bare
#: string, so the pre-edit original reappeared beside the edited version.
#:
#: This ledger is what makes the difference decidable. A key in it that is not
#: in `existing` was deleted, which is a decision; a key not in it is genuinely
#: new. It is a tombstone set derived from what happened rather than one the
#: auditor has to maintain. (#3673)
_OFFERED_KEY = "informationalsOffered"


def _offered_keys(report: dict | None, extra: object = None) -> list[str]:
    """The `_OFFERED_KEY` ledger of *report*, extended with *extra*'s keys."""
    out = {
        str(k) for k in ((report or {}).get(_OFFERED_KEY) or [])
        if isinstance(k, str)
    }
    rows = extra if isinstance(extra, list) else []
    out |= {_entry_key(e) for e in rows if _entry_key(e)}
    return sorted(out)


def _report_finding_key(f: dict) -> str:
    """Stable cross-run identity for a report finding (#1961).

    Keys on the upstream ``findingId`` / ``sourceId`` — the triaged/candidate id
    that is stable across runs — before the assigned report ``id``. The assigned
    id (``H-01`` / ``M-01`` / ``I-01``) encodes severity, so it *changes* when a
    finding is recalibrated; keying the merge on it made the recalibrated
    finding look brand-new and left the old-id copy in place, so re-running
    report_write multiplied the finding set. The stable key upserts the same
    finding in place regardless of an id change.
    """
    return f.get("findingId") or f.get("sourceId") or f.get("id") or ""


def merge_report(existing: dict | None, rebuilt: dict) -> dict:
    """Merge a freshly-rebuilt 8C report over an existing report.json.

    8C regenerates the report from 8A/8B every run; a blind overwrite discarded
    the auditor's hand-written executive summary, system overview, and per-finding
    prose. This upserts findings by their stable upstream id (auditor edits
    preserved, rebuild fills gaps), keeps findings present only on disk, preserves
    the auditor's narrative prose and any extra top-level keys, and is idempotent
    with no upstream change. Keying on the stable upstream id (not the volatile
    assigned ``H-/M-/L-`` id, which changes when a severity is recalibrated) keeps
    a re-run from appending a duplicate of every re-graded finding. (#1195, #1961)
    """
    if not existing:
        # Start the ledger on the first write, so a deletion made before the
        # SECOND run is already decidable. Only when there is something to
        # record: an empty ledger is the same state as no ledger, and adding
        # the key unasked would make the no-op merge stop being a no-op.
        # (#3673)
        offered = _offered_keys(None, rebuilt.get("informationals"))
        return {**rebuilt, _OFFERED_KEY: offered} if offered else rebuilt
    ex_by_key: dict = {}
    for f in existing.get("findings") or []:
        if isinstance(f, dict):
            key = _report_finding_key(f)
            if key:
                ex_by_key.setdefault(key, f)

    seen: set = set()
    merged_findings: list = []
    for rb in rebuilt.get("findings") or []:
        key = _report_finding_key(rb) if isinstance(rb, dict) else ""
        if key and key in ex_by_key:
            merged_findings.append(_merge_report_finding(ex_by_key[key], rb))
            seen.add(key)
        else:
            merged_findings.append(rb)
    for key, ex in ex_by_key.items():
        if key not in seen:
            merged_findings.append(ex)

    out = dict(rebuilt)
    out["findings"] = merged_findings
    for k in _PRESERVE_TOP:
        ev = existing.get(k)
        if isinstance(ev, str) and ev.strip():
            out[k] = ev
        # `informationals` met `_PRESERVE_TOP`'s own stated rule — "top-level
        # prose the rebuild regenerates non-blank" — and was simply not
        # enumerated; and the string-only guard would have skipped it anyway,
        # because it is a list. `run_manual_report_writing` rebuilds it
        # wholesale from the p6 `discarded` set, so on a run that discarded
        # nothing the rebuild is `[]` and every re-run silently deleted the
        # auditor's held-back-candidate entries. The catch-all below cannot
        # help: the rebuild always produces the key. (#3615)
        # No `and ev` guard: an auditor who deleted EVERY entry has made the
        # same decision as one who deleted a single entry, and skipping the
        # branch on an empty list handed the section straight back to the
        # rebuild. (#3673)
        elif k in _PRESERVE_TOP_LISTS and isinstance(ev, list):
            rebuilt_list = out.get(k)
            merged = list(ev)
            seen_entries = {_entry_key(e) for e in merged}
            # Offered before and not here now = removed or edited by the
            # auditor. Re-adding it undoes the edit. (#3673)
            previously = set(existing.get(_OFFERED_KEY) or [])
            for entry in rebuilt_list if isinstance(rebuilt_list, list) else []:
                key = _entry_key(entry)
                if key in seen_entries or key in previously:
                    continue
                merged.append(entry)
                seen_entries.add(key)
            out[k] = merged
    offered = _offered_keys(existing, rebuilt.get("informationals"))
    if offered:
        out[_OFFERED_KEY] = offered
    for k, v in existing.items():
        if k not in out:
            out[k] = v
    return out


def _entry_key(entry: object) -> str:
    """A stable identity for one `informationals` entry. Pure. (#3615)"""
    if isinstance(entry, dict):
        for key in ("id", "findingId", "title", "text"):
            value = entry.get(key)
            if isinstance(value, str) and value.strip():
                return value.strip()
        return json.dumps(entry, sort_keys=True)
    return str(entry).strip()


def finalize_report_hygiene(
    report: dict,
    repo: Path | str | None = None,
    output_dir: Path | str | None = None,
) -> RedactedMapping:
    """Scrub the assembled report before it is written outward-facing. (#1967)

    Two passes, in order:

    1. **Relativize machine-local paths** — strip the target-repo / audit-output
       absolute prefixes (and collapse any residual home dir) so the report is
       portable and no local username leaks. Covers the ``/home/<user>/…`` paths
       the secrets-only redaction guard does not.
    2. **Redact secrets** — run the whole object through the redaction guard so a
       private key / mnemonic / API-key-bearing RPC URL pulled from an upstream
       artefact never ships in the report (CLAUDE.md "Before sharing anything
       outward").

    Both passes are done by :func:`~audit_core.redact.redact_mapping`, whose
    ``RedactedMapping`` return type marks the report as outward-safe (#2048). A
    no-op on a clean, already-relative report.

    Before either pass, every 64-hex literal in the target's in-scope source is
    registered as PUBLIC. A ``bytes32`` typehash quoted from shipped source is
    not a secret, and masking it destroyed a finding's whole evidence base: four
    EIP-712 typehashes came out ``[REDACTED]`` across 28 files including
    ``report.md``, leaving a write-up that asserted a difference between two
    values it refused to show. Whatever the guard does mask is logged, so a
    redaction that removes evidence is visible instead of silent. (#3537)
    """
    from audit_core.redact import (
        clear_redaction_log,
        learn_public_constants,
        redaction_log,
    )

    if repo:
        try:
            from audit_core.phases.p1_fingerprinting.fork_delta import gather_sources

            learned = learn_public_constants(gather_sources(Path(repo)))
            if learned:
                _log(f"registered {learned} in-scope source constant(s) as "
                     f"public; they cannot be masked as secrets")
        except OSError as exc:
            _log(f"could not read in-scope source to learn public constants "
                 f"({exc}); a bytes32 quoted away from its declaration may be "
                 f"masked. Check the redaction log below")

    clear_redaction_log()
    roots = [str(p) for p in (output_dir, repo) if p]
    result = redact_mapping(report, roots)
    masked = redaction_log()
    if masked:
        # Never silent. `report_validation` passed 37/37 over a deliverable
        # whose central evidence had been masked out, and only a grep of the
        # finished file caught it.
        _log(f"REDACTED {len(masked)} value(s) from the report: "
             + "; ".join(f"{m['rule']} near '{m['context'][-32:]}'"
                         for m in masked[:5])
             + (f" (+{len(masked) - 5} more)" if len(masked) > 5 else "")
             + ". Check each is a real secret and not a finding's evidence")
    return result


def write_gas_deliverable(
    output_dir: Path | str | None, report: dict
) -> dict | None:
    """Split the gas section out as its own submittable artefact. (#3674)

    A section inside ``report.md`` is not separately submittable, and on
    Code4rena and CodeHawks the gas pot is a separate submission to a separate
    judge in a separate format — which is exactly why the gas report was
    hand-built outside the pipeline on the reported engagement, reproducing id
    assignment, dedup, redaction and rendering by hand for the one deliverable
    with a dollar value attached.

    Written from the FINALISED report, so it inherits the relativized paths and
    the redaction pass rather than needing its own. Nothing is written when the
    audit found no gas rows: an empty gas submission is not a deliverable.
    """
    rows = [
        g for g in (report.get("gasOptimizations") or []) if isinstance(g, dict)
    ]
    if not rows or output_dir is None:
        return None
    payload = {
        "meta": report.get("meta") or {},
        "gasOptimizations": rows,
        "notes": (
            f"{len(rows)} gas optimization instance(s). Submitted separately "
            f"from the security report and judged on its own"
        ),
    }
    out = Path(output_dir) / "gas-optimizations.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    from audit_core.artifact_io import atomic_write_text

    atomic_write_text(out, json.dumps(payload, indent=2) + "\n")
    from audit_core.render import render

    body = render("gas-optimizations.json", payload)
    if body:
        atomic_write_text(out.with_suffix(".md"), body)
    _log(f"wrote the gas deliverable: {len(rows)} instance(s) -> {out.name}")
    return payload


def _carry_provenance(*upstreams: dict | None) -> RunProvenance:
    """Union the degradation provenance of the artefacts the report is built on.

    The report is only as complete as its inputs: if any upstream artefact ran
    degraded, the report did too. Tool names are unioned (order-stable, deduped)
    and ``completeness`` is the worst of the upstream values. An input carrying
    no provenance block contributes nothing. (#2194, #1290)
    """
    runs: list[ToolRun] = []
    skipped: list[str] = []
    seen_run: set[tuple[str, str]] = set()
    seen_skip: set[str] = set()
    degraded = False
    completeness = 1.0

    for art in upstreams:
        prov = (art or {}).get("provenance") if isinstance(art, dict) else None
        if not isinstance(prov, dict):
            continue
        for t in prov.get("toolsRun") or []:
            if not isinstance(t, dict):
                continue
            key = (str(t.get("name", "")), str(t.get("version", "")))
            if key in seen_run:
                continue
            seen_run.add(key)
            runs.append(ToolRun(name=key[0], version=key[1], ok=bool(t.get("ok", True))))
        for name in prov.get("toolsSkipped") or []:
            if name and str(name) not in seen_skip:
                seen_skip.add(str(name))
                skipped.append(str(name))
        degraded = degraded or bool(prov.get("degraded"))
        value = prov.get("completeness")
        if isinstance(value, (int, float)):
            completeness = min(completeness, float(value))

    degraded = degraded or bool(skipped) or any(not t.ok for t in runs)
    return RunProvenance(
        toolsRun=runs,
        toolsSkipped=skipped,
        degraded=degraded,
        completeness=completeness,
    )


def run_manual_report_writing(
    repo: Path,
    report_prep: dict,
    report_validation: dict,
    triaged_findings: dict,
    validated_findings: dict,
    scope: dict,
    fingerprint: dict,
    threat_model: dict,
    *,
    exploit_chains: dict | None = None,
    value_flow: dict | None = None,
    mitigation_cutset: dict | None = None,
    interface_contracts: dict | None = None,
    bridge_contracts: dict | None = None,
    output_dir: Path | None = None,
) -> Report:
    """Phase 8C orchestrator — assemble the final report."""
    _log("starting manual report writing")

    # 8C.2 — polish first so the exec summary (8C.1) can count its severity
    # histogram from the actual assembled report body. (#1962)
    _log("── 8C.2 Finding Prose Polishing ──")
    findings = polish_findings(report_prep, report_validation, output_dir=output_dir)

    # 8C.1
    _log("── 8C.1 Executive Summary & System Overview ──")
    # The theme order: a typed Score per theme when the model is on, else None
    # and the alphabetical order. (#3851)
    theme_order, theme_records = rank_risk_themes(triaged_findings, output_dir)
    meta, exec_summary, system_overview = compose_executive_summary(
        report_prep, triaged_findings, fingerprint, threat_model, findings,
        theme_order=theme_order,
    )

    # The tools appendix. `phase-ledger.json` records every tool this run
    # accounted for and the status of each, and nothing read it — so the
    # deliverable shipped with no appendix while `report_validation` reported
    # 37/37 complete. Only fills what 8A left empty, so a hand-authored list
    # still wins. (#3538)
    ledger_tools, ledger_notes = tools_from_ledger(output_dir)
    # An audit whose TOOLING changed while it ran is a coverage fact about the
    # audit, so it belongs beside the other limitations rather than only in a
    # side file. `output_dir` here is the p8 directory; the defect record sits
    # at the audit-output root. (tool-debugger)
    from audit_core.tool_defects import coverage_note as _defect_note

    defect_note = _defect_note(Path(output_dir).parent if output_dir else None)
    if defect_note:
        ledger_notes = [*ledger_notes, defect_note]
    # A run that sent target source to the typed-decision model says so, and
    # says the answers were ranking signals. Usage only, never a verdict. (#3869)
    from audit_core.jev import coverage_note as _jev_note

    jev_note = _jev_note(Path(output_dir).parent if output_dir else None)
    if jev_note:
        ledger_notes = [*ledger_notes, jev_note]
    if ledger_tools and not meta.toolsUsed:
        meta.toolsUsed = ledger_tools
    for note in ledger_notes:
        if note not in meta.coverageLimitations:
            meta.coverageLimitations.append(note)
    if ledger_tools and not meta.methodology:
        meta.methodology = (
            f"audit-core 11-phase pipeline (p0 scoping through p10 monitoring). "
            f"{len(ledger_tools)} tool(s) accounted for in phase-ledger.json"
            + (f"; {len(ledger_notes)} coverage limitation(s) recorded below"
               if ledger_notes else "")
        )

    # 8C.3
    _log("── 8C.3 Platform-Specific Formatting ──")
    findings, platform_format = apply_platform_format(findings, scope)

    # 8C.4
    _log("── 8C.4 Submission Ordering ──")
    submission_order = build_submission_order(findings, report_prep)

    # 8C.5
    _log("── 8C.5 Dispute Annotation ──")
    findings = annotate_disputes(findings, report_validation)

    # Extract informationals
    informationals = _extract_informationals(validated_findings, triaged_findings)

    # The gas deliverable. Separately awarded and separately judged on
    # Code4rena / CodeHawks, so it is its own section rather than 40 more rows
    # in a security findings table — and it is read from the p7 records, which
    # is where a `Gas` grade is actually assigned. (#3674)
    gas = gas_optimizations(list(triaged_findings.get("findings") or []))
    if gas:
        _log(f"routed {len(gas)} Gas-tier record(s) into the gas deliverable, "
             f"out of the security findings table and its severity total")

    # 8C.6
    _log("── 8C.6 Traceability ──")
    traceability = build_traceability(
        findings, report_prep, triaged_findings, validated_findings,
    )

    # 8C.7
    _log("── 8C.7 Chained Exploits ──")
    chained_exploits = build_chained_exploits(
        exploit_chains, triaged_findings=triaged_findings, output_dir=output_dir)
    # The scorecard gate, surfaced to the reader. A chain set that did not clear
    # its own quality bar is a coverage fact about the audit, so it belongs
    # beside the other limitations rather than only in exploit-chains.json. (#3698)
    chain_limit = chain_publication_limit(exploit_chains)
    if chain_limit and chain_limit not in meta.coverageLimitations:
        meta.coverageLimitations.append(chain_limit)

    # 8C.8
    _log("── 8C.8 Token & Signature Compatibility ──")
    token_compatibility = build_token_compatibility(value_flow)

    # 8C.10 — the p2 mitigation cut-set. Third fold of the same shape as 8C.7
    # and 8C.8: an upstream producer that computed the right thing and had no
    # reader. (#3376)
    _log("── 8C.10 Mitigation Cut-Set ──")
    mitigation_section = mitigation_report_section(mitigation_cutset)
    if mitigation_section:
        _log(f"folded the mitigation cut-set into the report: "
             f"{mitigation_section['summary']}")
    # 8C.10
    _log("── 8C.10 Residual Trust Assumptions ──")
    residual_trust = build_residual_trust_assumptions(
        interface_contracts, bridge_contracts)

    # 8C.9 — degradation provenance for the report itself. `Report.provenance`
    # existed and was never populated, so the second half of the renderer's
    # `_coverage_limitation_lines` (#1290) was dead: neither source produced a
    # line and the "Coverage & Limitations" section was empty even on a run that
    # had degraded. Carry the upstream provenance forward so a report assembled
    # from partial inputs says so. (#2194, #1290)
    provenance = _carry_provenance(report_prep, triaged_findings, validated_findings)

    result = Report(
        meta=meta,
        executiveSummary=exec_summary,
        systemOverview=system_overview,
        # Mark both as template-composed so 8C's authoring pass can replace
        # them. Without this the auto-compose above locked the agent out of the
        # documented prepare/apply path entirely. (#3453)
        generatedSummaryFields=[
            k for k, v in (("executiveSummary", exec_summary),
                           ("systemOverview", system_overview)) if v
        ],
        findings=findings,
        informationals=informationals,
        gasOptimizations=gas,
        submissionOrder=submission_order,
        platformFormat=platform_format,
        traceability=traceability,
        chainedExploits=chained_exploits,
        tokenCompatibility=token_compatibility,
        mitigationCutSet=mitigation_section,
        residualTrustAssumptions=residual_trust,
        provenance=provenance,
        jev=theme_records,
    )

    if output_dir:
        # Relativize before the raw dump. `finalize_report_hygiene` scrubs
        # report.json, but it runs in the CLI/MCP caller *after* this, so the
        # raw copy shipped the absolute `/home/<user>/…` PoC and source paths
        # that p6 recorded. Same shape as #3457. (#3614)
        from audit_core.redact import relativize_paths

        raw = relativize_paths(
            result.to_dict(), [str(p) for p in (output_dir, repo) if p])
        save_raw(output_dir, "report-summary", json.dumps(raw, indent=2))

    _log("manual report writing complete")
    return result
