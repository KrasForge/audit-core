"""
Phase 7B — Semi-Automated Calibration

Tool-assisted severity calibration with auditor triage:
  7B.1 — Severity Suggestion        (combine 7A signals into suggestion)
  7B.2 — Chain Detection            (shared roots, sequential deps, complementary classes)
  7B.3 — Condition Annotation       (extract conditions, assess realism)
  7B.4 — Design vs Implementation   (flag design-level issues)
  7B.5 — Calibration Mistake Check  (guardrail warnings)

→ writes ``severity-calibration.json``
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from pathlib import Path

from audit_core.exploit_chaining import (
    MAX_CHAIN_STEPS,
    corpus_terms,
    locus_tokens,
    severity_rank,
)
from audit_core.models import (
    ChainDetection,
    ConditionAnnotation,
    DesignVsImpl,
    ImmunefiPayoutBand,
    SeverityCalibration,
    SeverityCalibrationFinding,
)
from audit_core.phases.p7_severity_triage import jev_signals as js7
from audit_core.phases.p7_severity_triage.automated_severity_prep import (
    _NUMERIC_PATTERN,
    JevByFinding,
    resolve_confidence,
)
from audit_core.phases.p7_severity_triage.threat_context import (
    ThreatSignals,
    build_threat_context,
    finding_threat_signals,
)
from audit_core.runner import log, save_raw

PHASE = "7B"


def _log(msg: str) -> None:
    log(PHASE, msg)


# ── Whole-word keyword matching ─────────────────────────────────────────


def _boundary_re(keywords) -> re.Pattern[str]:
    r"""Compile a keyword set into one whole-word alternation regex.

    Bare ``kw in text`` membership let ordinary audit prose trip these tables:
    ``edge`` fires inside "ledger"/"hedge", ``never`` inside "whenever" — and,
    worse, ``intended`` inside "unintended" and ``documented`` inside
    "undocumented", so a *negated* phrase matched the affirmative keyword it
    negates and inverted the verdict. Multi-word entries ("by design",
    "near-zero", "extreme parameters") work unchanged under ``\b``. This is the
    same treatment 7C's ``_TRUSTED_RE`` / ``_UNTRUSTED_RE`` already apply, and
    that 8A.5 (#1784) applied to its low-value patterns. (#2215, #2216)
    """
    alts = "|".join(re.escape(k) for k in sorted(keywords, key=len, reverse=True))
    return re.compile(rf"\b(?:{alts})\b", re.IGNORECASE)


# ── 7B.1  Severity Suggestion ───────────────────────────────────────────

# Severity *rank ordering* is owned by ``audit_core.exploit_chaining`` — the
# single source of truth shared with phase 6.7, whose docstring promises the two
# phases "can never drift". 7B emits severities in title case ("Critical" …
# "Informational"); rather than hardcode a parallel rank table that could drift
# from the canonical ladder (#1174), we derive both the label→rank and
# rank→label maps from ``severity_rank`` so any change to the canonical ordering
# flows straight through. (The chained-severity escalation policy below is still
# 7B's own — it only reads its ranks from here.)
_TITLE_SEVERITIES: tuple[str, ...] = (
    "Informational", "Low", "Medium", "High", "Critical",
)
_SEVERITY_RANK: dict[str, int] = {
    label: severity_rank(label) for label in _TITLE_SEVERITIES
}
_RANK_TO_SEVERITY: dict[int, str] = {
    rank: label for label, rank in _SEVERITY_RANK.items()
}


def _ladder_rank(sev: str) -> int | None:
    """Canonical rank of ``sev``, or ``None`` when it is not a ladder label.

    7A.4 legitimately emits platform labels that sit *below* the reporting bar
    and are not on the Informational..Critical ladder at all — ``QA``
    (Code4rena / CodeHawks) and ``invalid`` (Sherlock). Defaulting an
    unrecognised label to Medium made two such non-payable findings satisfy the
    "≥ 2 Medium+" chain rule and surface as a reported High. Ranking them 0
    instead would collapse them into Informational and *rewrite* the platform's
    own label. So an off-ladder label gets no rank, and every consumer decides
    explicitly what to do with it. (#2213)

    Note ``_finding_severity`` already defaults a *missing* severity to Medium,
    so this only ever returns ``None`` for a label that is present but off the
    ladder.
    """
    return _SEVERITY_RANK.get(_norm_severity(sev))


def _clamp_severity(sev: str, *, floor: int = 0, ceiling: int = 4) -> str:
    """Clamp a severity string to within rank bounds.

    Test-only helper — no production caller. (#2223)
    """
    rank = _SEVERITY_RANK.get(sev, 2)
    rank = max(floor, min(ceiling, rank))
    return _RANK_TO_SEVERITY.get(rank, sev)


#: A finding the audit argued against. Escalating one of these is never right,
#: and 7B did exactly that: a record titled "REFUTED reentry path, recorded so it
#: is not re-derived" went from Informational to Critical. (#3443)
_REFUTED_RE = re.compile(r"\brefut\w*|\bnot a bug\b|\bfalse positive\b",
                         re.IGNORECASE)


_REFUTED_STATUSES = frozenset({"refuted", "invalid", "rejected", "withdrawn"})


def _is_refuted(pf: dict, argued_not_a_bug: bool | None = None) -> bool:
    """Whether the audit argued this record down.

    An explicit ``status`` is authoritative. Otherwise the typed model's
    "does this record argue it is not a bug?" (*argued_not_a_bug*, a
    thresholded Noul) decides when it answered, and the title regex only when
    it did not: a "refuted" in a title is a word, not an argument. (#3780)
    """
    status = str(pf.get("status") or "").strip().lower()
    if status in _REFUTED_STATUSES:
        return True
    if argued_not_a_bug is not None:
        return argued_not_a_bug
    return bool(_REFUTED_RE.search(str(pf.get("title") or "")))


def suggest_severity(
    prep_findings: list[dict],
    jev: JevByFinding = None,
) -> list[SeverityCalibrationFinding]:
    """7B.1 — Generate severity suggestions from 7A prep data.

    Reads the upstream grade, which it previously did not: it consulted the
    platform rubric and `typicalSeverity` and nothing else, so it had no opinion
    about what the previous phase had decided. It agreed with p6 on 15 of 101
    findings, emptied the Informational tier (34 records), and promoted three
    findings graded Informational to Critical -- one of them a refutation. And
    it defaulted a blank prior to Medium, which turned all 30 underivable
    records into Mediums indistinguishable from measured ones. (#3443)

    *jev* supplies the refuted Noul (7.10), used only when ``status`` is unset
    and never written to ``status``. (#3780)
    """
    results: list[SeverityCalibrationFinding] = []
    moved = 0

    for pf in prep_findings:
        finding_id = pf.get("findingId", "")
        title = pf.get("title", "")
        warnings: list[str] = []

        # Start from platform rubric suggestion, fallback to typical severity
        rubric = pf.get("platformRubric") or {}
        suggested = rubric.get("suggestedSeverity") or pf.get("typicalSeverity", "")
        upstream = str(pf.get("upstreamSeverity") or "").strip()

        # "We could not derive a severity" and "we derived Medium" are different
        # statements, and the artefact recorded the second. An underived grade
        # stays empty and says so. (#3443)
        if not suggested:
            warnings.append(
                "no severity could be derived: the platform rubric produced no "
                "suggestion and the finding reached 7A with no typical severity "
                "and no upstream grade. This is NOT a Medium, it is undecided"
            )

        # A record the audit refuted must not be escalated. Hold it at the grade
        # it came in with and say why, rather than letting a classification
        # prior lift a documented non-bug to the top of the table.
        stamps: dict = {}
        refuted_ans = ((jev or {}).get(finding_id) or {}).get("refuted")
        argued = js7.noul_verdict(refuted_ans, js7.REFUTED_TAU)
        status_set = str(pf.get("status") or "").strip().lower() in _REFUTED_STATUSES
        if refuted_ans is not None:
            js7.stamp(stamps, "refuted", refuted_ans,
                      heuristic=_is_refuted(pf),
                      applied=argued is not None and not status_set)
        refuted = _is_refuted(pf, None if status_set else argued)
        if upstream and suggested and refuted:
            up_rank = _SEVERITY_RANK.get(_norm_severity(upstream))
            new_rank = _SEVERITY_RANK.get(_norm_severity(suggested))
            if up_rank is not None and new_rank is not None and new_rank > up_rank:
                warnings.append(
                    f"held at the upstream {upstream}: this record is marked "
                    f"refuted, and the rubric would have escalated it to "
                    f"{suggested}. A finding the audit argued against is not a "
                    f"finding to promote"
                )
                suggested = upstream

        delta = 0
        if upstream and suggested:
            up_rank = _SEVERITY_RANK.get(_norm_severity(upstream))
            new_rank = _SEVERITY_RANK.get(_norm_severity(suggested))
            if up_rank is not None and new_rank is not None:
                delta = new_rank - up_rank
                if delta:
                    moved += 1
                    direction = "up" if delta > 0 else "down"
                    warnings.append(
                        f"calibration moved this {abs(delta)} tier(s) {direction}, "
                        f"from the upstream {upstream} to {suggested}. Review the "
                        f"move: the upstream grade was the previous phase's "
                        f"considered judgement"
                    )

        results.append(SeverityCalibrationFinding(
            findingId=finding_id,
            title=title,
            severitySuggestion=suggested,
            upstreamSeverity=upstream,
            severityDelta=delta,
            calibrationWarnings=warnings,
            jev=stamps,
        ))

    _log(
        f"generated severity suggestions for {len(results)} findings "
        f"({moved} moved from the upstream grade)"
    )
    return results


# ── 7B.2  Chain Detection ───────────────────────────────────────────────

# The capability→impact pair table (``are_complementary``), the code-token
# extraction (``rich_tokens``) AND the severity rank ladder (``_SEVERITY_RANK``,
# derived from the canonical ``severity_rank`` above) are all shared with phase
# 6.7 via ``audit_core.exploit_chaining``, so the two phases can never disagree
# on what "chains" or on how severities order (#1174). The chained-severity
# *escalation policy* below is this phase's own, calibrated and tested
# independently — but it reads its ranks from the canonical ladder, not a copy.


def _extract_code_tokens(finding: dict) -> set[str]:
    """Meaningful code-reference tokens — delegates to the shared
    ``exploit_chaining.locus_tokens``.

    This used to call ``rich_tokens``, whose substrate includes ``rootCause``,
    ``title`` and ``preconditions`` — auditor narrative. Combined with a
    one-shared-token edge predicate that linked 625 of 630 pairs on a
    single-file target: the top tokens by frequency were `never`, `that`,
    `with`, `holds`, `only`, `cannot`, `while`, `once`, `every`, `from`. A
    stopword blacklist cannot enumerate English; the locus substrate keys on
    code references and an identifier shape instead. (#3666)
    """
    return locus_tokens(finding)


#: A component larger than this is a detection failure, not a chain.
#: `exploit_chaining` has `MAX_CHAIN_STEPS = 6` for exactly this reason and 7B
#: had no cap at all, so a degenerate all-pairs graph produced 36-member
#: "chains" whose rationales each named the same 36 ids in a rotated order.
#: (#3666)
_MAX_CHAIN_MEMBERS = MAX_CHAIN_STEPS


# ── Chained-severity math ────────────────────────────────────────────────

# Classifications whose exploitation touches shared protocol state / funds.
_FUND_STATE_CLASSIFICATIONS = frozenset({
    "theft", "insolvency", "permanent-freeze", "temporary-freeze",
    "dilution", "unfair-redemption", "oracle-abuse",
    "governance-capture", "replay",
})
# Classifications that, when permissionless, mean direct fund loss.
_PERMISSIONLESS_LOSS_CLASSIFICATIONS = frozenset({"theft", "insolvency", "replay"})


def _norm_severity(sev: str) -> str:
    """Normalise a severity string to canonical ladder casing."""
    s = (sev or "").strip()
    for key in _SEVERITY_RANK:
        if key.lower() == s.lower():
            return key
    return s


def _finding_severity(finding: dict) -> str:
    return _norm_severity(finding.get("severity") or finding.get("typicalSeverity") or "Medium")


def _finding_classification(finding: dict) -> str:
    return (finding.get("classification") or
            finding.get("suggestedClassification") or "").lower().strip()


def _touches_funds_or_state(finding: dict) -> bool:
    # Gate on the classification only. The former free-text fallback matched
    # "fund"/"share"/"asset"/"balance" as substrings of impact/rootCause/title,
    # which is true for almost every DeFi finding, so any two Medium+ findings
    # escalated a chain step. (#1184)
    return _finding_classification(finding) in _FUND_STATE_CLASSIFICATIONS


def _is_conditional_or_privileged(finding: dict) -> bool:
    access = (finding.get("accessLevel") or "").lower()
    if access in ("privileged", "conditional"):
        return True
    actor = (finding.get("requiredActor") or finding.get("actor") or "").lower()
    if any(kw in actor for kw in ("admin", "owner", "governance", "operator", "keeper")):
        return True
    cond = finding.get("conditions") or finding.get("preconditions") or ""
    if isinstance(cond, list):
        cond = " ".join(str(c) for c in cond)
    return bool(str(cond).strip())


def _is_permissionless_loss(finding: dict) -> bool:
    if _finding_classification(finding) not in _PERMISSIONLESS_LOSS_CLASSIFICATIONS:
        return False
    access = (finding.get("accessLevel") or "").lower()
    if access in ("privileged", "conditional"):
        return False
    actor = (finding.get("requiredActor") or finding.get("actor") or "").lower()
    if any(kw in actor for kw in ("attacker", "anyone", "user", "permissionless")):
        return True
    # Require a real permissionless signal — an empty/unknown access level must
    # NOT default to permissionless (that over-escalates every theft/insolvency).
    return access == "permissionless"


def compute_chain_severity(
    base_finding: dict,
    chained_findings: list[dict],
) -> tuple[str, str]:
    """Compute a combined severity for an exploit chain.

    Escalation ladder: Low < Medium < High < Critical.

    * Start from the base finding's severity (or ``typicalSeverity``).
    * Escalate one step when the chain contains >= 2 Medium+ findings that
      touch shared state / funds.
    * Escalate straight to Critical when the chain turns a
      conditional/privileged issue into permissionless fund loss.
    * No escalation for a lone finding or an all-Low/informational chain.

    Returns ``(combined_severity, rationale)`` — the rationale names the
    constituent ids and explains the decision.
    """
    base_id = base_finding.get("id") or base_finding.get("candidateId") or "base"
    base_sev = _finding_severity(base_finding)

    if not chained_findings:
        return base_sev, f"{base_id}: standalone finding, no chain escalation"

    constituents = [base_finding, *chained_findings]
    ids = [f.get("id") or f.get("candidateId") or "?" for f in constituents]
    id_list = ", ".join(ids)

    # A base graded below the reporting bar by the platform rubric (QA /
    # invalid) is a platform decision the chain math must not overturn — and
    # must not re-derive from a rank either, or the label itself is lost. (#2213)
    if _ladder_rank(base_sev) is None:
        return base_sev, (
            f"chain [{id_list}]: '{base_sev}' is a platform label below the "
            f"reporting bar: held, not re-graded by chain escalation"
        )

    ranks = [
        r for r in (_ladder_rank(_finding_severity(f)) for f in constituents)
        if r is not None
    ]
    max_rank = max(ranks)
    max_sev = _RANK_TO_SEVERITY.get(max_rank, base_sev)

    # All-Low / informational chains do not escalate.
    if max_rank <= 1:
        return max_sev, (
            f"chain [{id_list}]: constituents are Low/informational, no escalation"
        )

    # Chain turns a conditional/privileged issue into permissionless fund loss.
    if (any(_is_conditional_or_privileged(f) for f in constituents)
            and any(_is_permissionless_loss(f) for f in constituents)):
        return "Critical", (
            f"chain [{id_list}]: a conditional/privileged issue combines with "
            f"permissionless fund loss, escalated to Critical"
        )

    # An off-ladder platform label is not "Medium+" — it is below the reporting
    # bar, so it must not help satisfy the ≥2 Medium+ escalation rule. (#2213)
    medium_plus = [
        f for f in constituents
        if (_ladder_rank(_finding_severity(f)) or 0) >= 2
    ]
    touches = any(_touches_funds_or_state(f) for f in constituents)

    if len(medium_plus) >= 2 and touches:
        new_rank = min(max_rank + 1, 4)
        new_sev = _RANK_TO_SEVERITY.get(new_rank, "Critical")
        return new_sev, (
            f"chain [{id_list}]: {len(medium_plus)} Medium+ findings touch shared "
            f"state/funds, escalated {max_sev} to {new_sev}"
        )

    return max_sev, (
        f"chain [{id_list}]: no escalation criteria met. Severity held at {max_sev}"
    )


def _model_chain_edges(prep: Mapping) -> tuple[list[str], list[str]] | None:
    """The 7A capability Nouls' edges for one finding, with their decision ids.

    7A asked "does exploiting A give an attacker a capability B needs?" per
    candidate pair and put the edges it cleared on the prep record. 7B reads
    that answer rather than asking the same question again. (#3747)
    """
    rec = ((prep.get("jev") or {}) if isinstance(prep, Mapping) else {}).get(
        "triagePreFill.chainable")
    if not isinstance(rec, Mapping) or not isinstance(rec.get("answer"), list):
        return None
    return [str(x) for x in rec["answer"]], [str(x) for x in rec.get("jevDecisionIds") or []]


def detect_chains(
    calibration_findings: list[SeverityCalibrationFinding],
    findings: list[dict],
    prep_findings: list[dict],
) -> None:
    """7B.2 — Detect exploit chains among findings. Mutates in-place.

    When 7A recorded typed-model chain edges for a finding (7.6), a pair is a
    chain edge only when the model cleared it, in either direction, instead of
    when the two share a locus token; the token edges stay beside it as
    ``heuristicValue``. ``compute_chain_severity`` consumes the edges exactly
    as before and the model never writes the chain's severity. (#3747)
    """
    # Build lookup maps
    finding_map: dict[str, dict] = {}
    for f in findings:
        fid = f.get("id") or f.get("candidateId") or ""
        if fid:
            finding_map[fid] = f

    prep_map: dict[str, dict] = {}
    for pf in prep_findings:
        fid = pf.get("findingId", "")
        if fid:
            prep_map[fid] = pf

    # Extract code tokens per finding
    code_tokens: dict[str, set[str]] = {}
    for fid, f in finding_map.items():
        code_tokens[fid] = _extract_code_tokens(f)
    # Drop the protocol's own vocabulary before comparing. On a single-file
    # target every finding shares it by construction, so it carries no
    # information about whether two findings touch the same code. (#3666)
    common = corpus_terms(code_tokens)
    if common:
        code_tokens = {fid: toks - common for fid, toks in code_tokens.items()}

    # Extract classifications
    classifications: dict[str, str] = {}
    for f in findings:
        fid = f.get("id") or f.get("candidateId") or ""
        cls = (f.get("classification") or f.get("suggestedClassification") or "").lower().strip()
        if fid:
            classifications[fid] = cls

    # Suggested severity per finding (used to build chain-severity inputs).
    cf_sev_map: dict[str, str] = {
        c.findingId: c.severitySuggestion for c in calibration_findings
    }

    # Detect chains for each finding
    for cf in calibration_findings:
        my_tokens = code_tokens.get(cf.findingId, set())
        chained_with: list[str] = []

        for other_cf in calibration_findings:
            if other_cf.findingId == cf.findingId:
                continue
            other_tokens = code_tokens.get(other_cf.findingId, set())

            # A shared code LOCUS, and nothing else, forms an edge.
            #
            # This was `shared_roots or complementary`, which made 7B strictly
            # more permissive than the shared core it is supposed to agree
            # with: `chainable()` (#1152) requires a shared token for ANY edge,
            # precisely because "the pair alone, with no shared locus, would
            # chain unrelated findings into spurious Critical exploits". The
            # capability->impact table still governs the SEVERITY math below
            # (`_FUND_STATE_CLASSIFICATIONS`, `_is_permissionless_loss`); it no
            # longer manufactures the link it then escalates.
            #
            # One shared token is enough AFTER corpus-term removal, and that is
            # where the scale-awareness lives: on a single-file target the
            # protocol's own vocabulary is in every finding and is filtered out
            # above, so a token that survives is specific by construction. On a
            # two-finding set there is no frequency to measure and no
            # degeneracy to prevent, which is why the threshold is not simply
            # raised. (#3666)
            shared = my_tokens & other_tokens
            if shared:
                if other_cf.findingId not in chained_with:
                    chained_with.append(other_cf.findingId)

        model = _model_chain_edges(prep_map.get(cf.findingId, {}))
        if model is not None:
            known = {c.findingId for c in calibration_findings}
            edges = [e for e in model[0] if e in known and e != cf.findingId]
            cf.jev["chainDetection"] = {
                "answer": edges, "heuristicValue": list(chained_with),
                "applied": True, "jevDecisionIds": model[1],
            }
            chained_with = edges

        # A component this large is the all-pairs degeneracy, not a chain.
        # Reported as no chain rather than as a 36-member one: a chain signal
        # that fires on everything carries no information, and it fails in the
        # severity-INFLATING direction. (#3666)
        if len(chained_with) > _MAX_CHAIN_MEMBERS:
            _log(
                f"{cf.findingId}: {len(chained_with)} chain links exceeds the "
                f"{_MAX_CHAIN_MEMBERS}-member cap, so the component is treated "
                f"as a detection failure rather than a chain"
            )
            chained_with = []

        if chained_with:
            # Build finding dicts carrying the suggested severity, then run the
            # chained-severity math to get the combined severity + rationale.
            # accessLevel is computed in 7A prep, not on the validated finding,
            # so join it from prep_map — otherwise every theft/insolvency looks
            # permissionless and two Mediums escalate to Critical.
            base_dict = {
                **finding_map.get(cf.findingId, {}),
                "accessLevel": prep_map.get(cf.findingId, {}).get("accessLevel", ""),
                "id": cf.findingId,
                "severity": cf.severitySuggestion,
            }
            chained_dicts = [
                {
                    **finding_map.get(cid, {}),
                    "accessLevel": prep_map.get(cid, {}).get("accessLevel", ""),
                    "id": cid,
                    "severity": cf_sev_map.get(cid, "Medium"),
                }
                for cid in chained_with
            ]
            chained_sev, rationale = compute_chain_severity(base_dict, chained_dicts)

            cf.chainDetection = ChainDetection(
                isChained=True,
                chainedWith=chained_with,
                chainedSeverity=chained_sev,
                chainRationale=rationale,
            )

    chained_count = sum(1 for cf in calibration_findings if cf.chainDetection.isChained)
    _log(f"chain detection: {chained_count}/{len(calibration_findings)} chained")


# ── 7B.3  Condition Annotation ───────────────────────────────────────────

_CONDITION_KEYS = ("conditions", "preconditions", "prerequisites", "requirements")

_UNLIKELY_KEYWORDS = frozenset({
    "extreme", "rare", "unusual", "unlikely",
    "impossible", "theoretical", "never",
})

_EDGE_CASE_KEYWORDS = frozenset({
    "edge", "corner", "theoretical", "impossible",
    "near-zero", "near-impossible", "extreme parameters",
})

# Whole-word so "edge" does not fire inside "ledger"/"hedge" and "never" does
# not fire inside "whenever" — both common in precondition prose, and both fed
# a spurious "consider downgrading severity" recommendation. (#2216)
_UNLIKELY_RE = _boundary_re(_UNLIKELY_KEYWORDS)
_EDGE_CASE_RE = _boundary_re(_EDGE_CASE_KEYWORDS)

# PoC-setup lines worth lifting into the condition list.
_POC_ASSUMPTION_RE = re.compile(r"\b(?:assume[sd]?|setup:|given:|when:)", re.IGNORECASE)


def extract_poc_assumptions(poc_source: str) -> list[str]:
    """Setup assumptions stated in a PoC's *source text*.

    Pure — the caller reads the file. The previous implementation scanned
    ``poc["file"]``, a filesystem **path**, line-by-line for these markers; a
    path has no newlines, so for the canonical ``PoCInfo`` shape it yielded at
    most one pseudo-condition and normally nothing. (#2223)
    """
    out: list[str] = []
    for line in (poc_source or "").splitlines():
        stripped = line.strip()
        if stripped and _POC_ASSUMPTION_RE.search(stripped):
            out.append(stripped)
    return out


def _read_poc_sources(repo: Path | None, findings: list[dict]) -> dict[str, str]:
    """Shell: read each finding's PoC file so 7B.3 can mine its setup lines.

    The pure core (``extract_poc_assumptions``) does the parsing; this is the
    only part that touches the filesystem. A missing / unreadable / oversized
    PoC degrades to no text rather than raising. (#2223, #2050)
    """
    sources: dict[str, str] = {}
    for f in findings:
        fid = f.get("id") or f.get("candidateId") or ""
        poc_raw = f.get("poc") or ""
        path_str = (
            poc_raw if isinstance(poc_raw, str)
            else str(poc_raw.get("file", "")) if isinstance(poc_raw, dict)
            else ""
        ).strip()
        if not fid or not path_str:
            continue
        p = Path(path_str)
        if not p.is_absolute() and repo is not None:
            p = Path(repo) / p
        try:
            if p.is_file() and p.stat().st_size <= 512_000:
                sources[fid] = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
    return sources


def extract_conditions(orig: dict, poc_source: str = "") -> list[str]:
    """Every precondition a finding states, in a fixed order. Pure.

    Condition fields, then PoC setup assumptions from the PoC's *source text*
    (the orchestrator, the shell, reads the file; without it this contributes
    nothing, which is honest rather than scanning a path string for newlines it
    cannot contain, #2223), then the explicit ``assumptions`` field.
    """
    conditions: list[str] = []
    for key in _CONDITION_KEYS:
        val = orig.get(key) or ""
        if isinstance(val, list):
            for item in val:
                s = str(item).strip()
                if s:
                    conditions.append(s)
        elif isinstance(val, str) and val.strip():
            conditions.append(val.strip())
    conditions.extend(extract_poc_assumptions(poc_source))
    assumptions = orig.get("assumptions") or ""
    if isinstance(assumptions, list):
        for a in assumptions:
            s = str(a).strip()
            if s:
                conditions.append(s)
    elif isinstance(assumptions, str) and assumptions.strip():
        conditions.append(assumptions.strip())
    return conditions


def annotate_conditions(
    calibration_findings: list[SeverityCalibrationFinding],
    findings: list[dict],
    poc_sources: dict[str, str] | None = None,
    jev: JevByFinding = None,
) -> None:
    """7B.3 — Extract conditions and assess realism. Mutates in-place.

    ``poc_sources`` maps findingId → the PoC's source text (read by the
    orchestrator); omit it and PoC setup assumptions simply contribute no
    conditions. (#2223)

    *jev* grades each condition's realism with a Choice instead of
    ``_UNLIKELY_RE`` over the joined text. The least realistic condition sets
    ``conditionRealism``, and only when every condition's answer cleared the
    threshold; the regex verdict stays as ``heuristicValue``. (#3780)
    """
    finding_map: dict[str, dict] = {}
    for f in findings:
        fid = f.get("id") or f.get("candidateId") or ""
        if fid:
            finding_map[fid] = f

    for cf in calibration_findings:
        orig = finding_map.get(cf.findingId, {})
        conditions = extract_conditions(orig, (poc_sources or {}).get(cf.findingId, ""))

        if not conditions:
            cf.conditionAnnotation = ConditionAnnotation(
                hasConditions=False,
                conditions=[],
                conditionRealism="likely",
            )
            continue

        # Assess realism
        all_conditions_lower = " ".join(c.lower() for c in conditions)

        if _EDGE_CASE_RE.search(all_conditions_lower):
            realism = "edge-case"
        elif _UNLIKELY_RE.search(all_conditions_lower):
            realism = "unlikely"
        else:
            realism = "likely"

        answers = (jev or {}).get(cf.findingId) or {}
        read = js7.realism_reading(answers, len(conditions)) if answers else None
        used = [a for n, a in answers.items() if n.startswith("realism.")]
        if used:
            js7.stamp(cf.jev, "conditionAnnotation.conditionRealism", used,
                      answer=read[0] if read else "unknown", heuristic=realism,
                      applied=read is not None)
        if read is not None:
            realism = read[0]

        cf.conditionAnnotation = ConditionAnnotation(
            hasConditions=True,
            conditions=conditions,
            conditionRealism=realism,
        )

    annotated = sum(1 for cf in calibration_findings if cf.conditionAnnotation.hasConditions)
    _log(f"condition annotation: {annotated}/{len(calibration_findings)} have conditions")


# ── 7B.4  Design vs Implementation ──────────────────────────────────────

_DESIGN_KEYWORDS = frozenset({
    "intended", "documented", "by design", "as designed",
    "expected behavior", "expected behaviour", "working as intended",
    "known limitation", "known issue", "design decision",
    "design choice",
})
# "specification" was a design-issue keyword and also set documentedBehavior.
# In audit prose it far more often introduces a spec *violation* — the single
# highest-value bug class here, and the whole remit of the p4
# spec-conformance lane — so "implementation contradicts the specification"
# was graded "working as intended" and nudged toward Informational. (#2215)

_DOCUMENTED_KEYWORDS = frozenset({"documented", "natspec", "readme"})

_USER_WARNING_KEYWORDS = frozenset({
    "warning", "warned", "disclaimer", "notice",
    "documented risk", "acknowledged", "accepted risk",
})

_DESIGN_RE = _boundary_re(_DESIGN_KEYWORDS)
_DOCUMENTED_RE = _boundary_re(_DOCUMENTED_KEYWORDS)
_USER_WARNING_RE = _boundary_re(_USER_WARNING_KEYWORDS)

# Phrases that positively *contradict* the design-issue verdict. Word
# boundaries alone stop "unintended" from matching "intended", but prose
# describing unintended/undocumented behaviour is affirmative evidence of a
# bug, so it counts against the verdict rather than merely failing to match
# for it. (#2215)
_NOT_DESIGN_RE = _boundary_re(frozenset({
    "unintended", "undocumented", "unknown issue", "not intended",
    "not by design", "contradicts", "contradict", "violates the specification",
    "violates the spec", "inconsistent with the specification",
    "deviates from the specification", "spec violation",
}))
_NOT_DOCUMENTED_RE = _boundary_re(frozenset({
    "undocumented", "not documented", "no natspec", "missing natspec",
    "missing documentation",
}))


def flag_design_vs_impl(
    calibration_findings: list[SeverityCalibrationFinding],
    findings: list[dict],
    jev: JevByFinding = None,
) -> None:
    """7B.4 — Flag design-level issues vs implementation bugs. Mutates in-place.

    *jev* answers three Nouls over the finding text: a design decision, an
    explicit "not by design", and "the design itself is the vulnerability".
    ``isDesignIssue`` is the first and neither of the others, applied only when
    all three clear the threshold; the keyword verdict and its negation table
    (#2215) stay as ``heuristicValue``. (#3780)
    """
    finding_map: dict[str, dict] = {}
    for f in findings:
        fid = f.get("id") or f.get("candidateId") or ""
        if fid:
            finding_map[fid] = f

    for cf in calibration_findings:
        orig = finding_map.get(cf.findingId, {})

        # Gather all text fields to search
        search_text = " ".join([
            orig.get("title", ""),
            orig.get("description", ""),
            orig.get("rootCause", ""),
            orig.get("impact", ""),
            orig.get("notes", ""),
        ]).lower()

        negated = bool(_NOT_DESIGN_RE.search(search_text))
        is_design = bool(_DESIGN_RE.search(search_text)) and not negated
        documented = (
            bool(_DOCUMENTED_RE.search(search_text))
            and not _NOT_DOCUMENTED_RE.search(search_text)
        )
        users_warned = bool(_USER_WARNING_RE.search(search_text))

        answers = (jev or {}).get(cf.findingId) or {}
        got = [answers[n] for n in js7.DESIGN_NOULS if n in answers]
        if len(got) == len(js7.DESIGN_NOULS):
            v = [js7.noul_verdict(a, js7.DESIGN_TAU) for a in got]
            applied = None not in v
            model = (bool(v[0]) and not v[1] and not v[2]) if applied else None
            js7.stamp(cf.jev, "designVsImpl.isDesignIssue", got,
                      answer=model, heuristic=is_design, applied=applied,
                      designDecision=js7.reading(got[0]),
                      explicitlyNotDesign=js7.reading(got[1]),
                      designIsVulnerability=js7.reading(got[2]))
            if applied:
                is_design = bool(model)

        cf.designVsImpl = DesignVsImpl(
            isDesignIssue=is_design,
            documentedBehavior=documented,
            usersWarned=users_warned,
        )

    design_count = sum(1 for cf in calibration_findings if cf.designVsImpl.isDesignIssue)
    _log(f"design vs impl: {design_count}/{len(calibration_findings)} flagged as design issues")


# ── 7B.5  Calibration Mistake Check ─────────────────────────────────────

# NOTE: a `_MISTAKE_CHECKS` table used to sit here — declared, documented with
# a format comment, permanently empty and referenced by nothing. The 7B.5 checks
# are all inline conditionals below; the table was removed rather than left as a
# standing invitation to believe the checks are data-driven. (#2223)


def check_calibration_mistakes(
    calibration_findings: list[SeverityCalibrationFinding],
    findings: list[dict],
    prep_findings: list[dict],
    threat_model: dict | None = None,
    jev: JevByFinding = None,
) -> None:
    """7B.5 — Flag potential calibration mistakes. Mutates in-place.

    Reads the p2 ``threat_model`` (loaded and threaded into 7B but historically
    never read, #1273): a finding that crosses a high-risk trust boundary or
    violates an unenforced environment assumption gets a calibration warning
    naming it, so the missing boundary/assumption enforcement informs the final
    severity. Degrades to the pre-#1273 warning set when the threat model is
    empty/absent.

    *jev* answers the predicates that are judgements over the text (a trusted
    actor, a sub-dust rounding loss, a recoverable DoS, a reentrancy that
    extracts nothing) with one Noul each; a warning is emitted when its Noul
    clears the threshold, the substring verdict kept beside it. The warning
    strings stay the templates and this pass never changes a severity. The
    structural checks (low confidence, no platform) stay deterministic, and the
    edge-case and design warnings read 7.10's answers. The threat-model warning
    reads 7A's typed join when 7A recorded one. (#3785, #3738)
    """
    finding_map: dict[str, dict] = {}
    for f in findings:
        fid = f.get("id") or f.get("candidateId") or ""
        if fid:
            finding_map[fid] = f

    prep_map: dict[str, dict] = {}
    for pf in prep_findings:
        fid = pf.get("findingId", "")
        if fid:
            prep_map[fid] = pf

    threat_ctx = build_threat_context(threat_model)

    def predicate(cf: SeverityCalibrationFinding, name: str, heuristic: bool) -> bool:
        ans = ((jev or {}).get(cf.findingId) or {}).get(name)
        if ans is None:
            return heuristic
        verdict = js7.noul_verdict(ans, js7.MISTAKE_TAU)
        js7.stamp(cf.jev, f"calibrationWarnings.{name}", ans, heuristic=heuristic,
                  applied=verdict is not None)
        return heuristic if verdict is None else verdict

    for cf in calibration_findings:
        orig = finding_map.get(cf.findingId, {})
        prep = prep_map.get(cf.findingId, {})
        # Seeded, not reset: 7B.1 records the drift from the upstream grade and
        # the underived-severity case, and this pass used to overwrite both.
        # Every record then carried the same blanket "Verify severity against
        # platform-specific definitions", so a record that moved three tiers and
        # one that did not move at all read identically. (#3443)
        warnings: list[str] = list(cf.calibrationWarnings)
        sev = cf.severitySuggestion
        title_lower = (orig.get("title") or cf.title or "").lower()
        cls = (orig.get("classification") or
               orig.get("suggestedClassification") or "").lower().strip()
        access = prep.get("accessLevel", "")
        # One shared precedence rule for 7A.4 / 7B.5 / 7C — calibrated band
        # (#1301) then the coarse 7A.3 auto-score. (#2214)
        confidence = resolve_confidence(prep)

        high = sev in ("Critical", "High")

        # Privileged actor + Critical severity
        if high and predicate(cf, "privilegedTrusted", access == "privileged"):
            warnings.append(
                "Check if actor is trusted in threat model: may be Informational"
            )

        # "Rounding" in title + High/Critical
        if high and predicate(cf, "roundingSubDust", "rounding" in title_lower):
            warnings.append(
                "Quantify rounding impact: may be Low if sub-dust"
            )

        # "DoS" + Critical
        if sev == "Critical" and predicate(cf, "dosRecoverable", cls == "dos"):
            warnings.append(
                "Check recovery path and attacker cost: likely Medium"
            )

        # "Reentrancy" + High without quantified impact. Use the shared 7A
        # ``_NUMERIC_PATTERN`` (a currency/percentage/unit-qualified magnitude)
        # rather than the bare ``\d+|%`` test — an incidental digit ("ERC20",
        # "L2", "2-step") is not quantified value extraction and must not
        # suppress the guardrail (the #1190 fix, applied to this 7B occurrence).
        if high:
            impact_text = orig.get("impact") or ""
            has_numbers = bool(_NUMERIC_PATTERN.search(impact_text))
            if predicate(cf, "reentrancyNoExtraction",
                         "reentrancy" in title_lower and not has_numbers):
                warnings.append(
                    "Reentrancy without quantified value extraction: verify severity"
                )

        # Low confidence + High/Critical severity
        if confidence == "low" and sev in ("Critical", "High"):
            warnings.append(
                "Consider capping at Medium until PoC is written"
            )

        # No platform calibration
        platform = (prep.get("platformRubric") or {}).get("platform", "")
        if not platform:
            warnings.append(
                "Verify severity against platform-specific definitions"
            )

        # Edge-case conditions + High/Critical
        if (cf.conditionAnnotation.conditionRealism == "edge-case"
                and sev in ("Critical", "High")):
            warnings.append(
                "Edge-case conditions: consider downgrading severity"
            )

        # Design issue flagged but severity still High/Critical
        if cf.designVsImpl.isDesignIssue and sev in ("Critical", "High"):
            warnings.append(
                "Design issue flagged: if documented and users warned, may be Informational"
            )

        # Threat model: a finding that crosses a high-risk trust boundary or
        # violates an unenforced environment assumption breaks something the
        # protocol relied on but does not enforce — calibrate severity to the
        # missing enforcement rather than ignoring the threat context. (#1273)
        threat_sig = _prep_threat_signals(prep) or finding_threat_signals(orig, threat_ctx)
        if threat_sig.crosses_boundary or threat_sig.violates_assumption:
            warnings.append(
                "Threat model: " + "; ".join(threat_sig.reasons)
                + ". Calibrate severity to the unenforced boundary/assumption"
            )

        cf.calibrationWarnings = warnings

    warned_count = sum(1 for cf in calibration_findings if cf.calibrationWarnings)
    _log(f"calibration checks: {warned_count}/{len(calibration_findings)} have warnings")


def _prep_threat_signals(prep: Mapping) -> ThreatSignals | None:
    """7A's typed threat join, when 7A recorded one, instead of re-joining on
    tokens here: the two passes must agree on what a finding violates. (#3738)"""
    rec = ((prep.get("jev") or {}) if isinstance(prep, Mapping) else {}).get("threatSignals")
    if not isinstance(rec, Mapping):
        return None
    return ThreatSignals(
        violates_assumption=bool(rec.get("violatesAssumption")),
        crosses_boundary=bool(rec.get("crossesBoundary")),
        matches_bug_class=bool(rec.get("matchesBugClass")),
        reasons=[str(r) for r in rec.get("answer") or []],
        impact_floor=str(rec.get("impactFloor") or ""),
    )


# ── 7B.7  Immunefi TVL → payout band (doc 7.3.1) ─────────────────────────
#
# Immunefi is *impact-first* for severity, but the *payout* scales with the
# funds placed at risk, floored/capped by the program's TVL tier (doc 7.3.1
# payout table). This computes a TVL-scaled payout estimate/band per finding for
# an Immunefi scope — it never changes the severity VALUE, it only annotates the
# calibration finding with the expected bounty band.
#
# All thresholds below are DOCUMENTED DEFAULTS (Immunefi's published
# severity-classification payout ranges), exposed as named constants and made
# OVERRIDABLE via the phase ``params`` dict so an operator can retune them to a
# specific program's current rules (the "numbers are version-specific" concern).
# When the funds-at-risk magnitude is UNKNOWN, we degrade gracefully and emit no
# band rather than fabricating one.

# Fraction of funds-at-risk Immunefi pays out, per (impact-first) severity.
# Critical ≈ 10% of funds-at-risk is Immunefi's canonical primacy-of-impact rate.
_IMMUNEFI_PAYOUT_PCT: dict[str, float] = {
    "critical": 0.10,
    "high": 0.05,
    "medium": 0.02,
    "low": 0.0,
    "informational": 0.0,
}

# Published Immunefi payout ranges (floor, cap) in USD, per severity (7.3.1
# table: Critical $50K–$10M+, High $10K–$50K, Medium $1K–$10K, Low up to $1K).
# The cap is further scaled down by the TVL tier below, so a small program is
# not quoted a whale-sized cap.
_IMMUNEFI_SEVERITY_BANDS: dict[str, tuple[float, float]] = {
    "critical": (50_000.0, 10_000_000.0),
    "high": (10_000.0, 50_000.0),
    "medium": (1_000.0, 10_000.0),
    "low": (0.0, 1_000.0),
    "informational": (0.0, 0.0),
}

# TVL tiers scale the published severity cap. Each entry is
# ``(tvl_upper_exclusive_usd, cap_multiplier, tier_label)``; the first tier whose
# upper bound the TVL falls under wins. A low-TVL program cannot fund the top of
# the published range, so its cap is scaled down.
_IMMUNEFI_TVL_TIERS: list[tuple[float, float, str]] = [
    (1_000_000.0, 0.02, "TVL<$1M"),
    (100_000_000.0, 0.20, "$1M-$100M"),
    (float("inf"), 1.0, ">$100M"),
]


def _parse_usd(value: str | float | int) -> float:
    """Convert a human-readable USD string ('$1.2M', '500000', '5 M') to float.

    Mirrors the p6 economic-modeling parser so 7B reads the same TVL/loss
    figures p6 produced. Returns 0.0 for anything unparseable.
    """
    if isinstance(value, (int, float)):
        return float(value)
    if not value:
        return 0.0
    m = re.search(r"\$?\s*([\d,]+(?:\.\d+)?)\s*([kmb])?", str(value), re.IGNORECASE)
    if not m:
        return 0.0
    try:
        num = float(m.group(1).replace(",", ""))
    except ValueError:
        return 0.0
    suffix = (m.group(2) or "").lower()
    return num * {"k": 1_000, "m": 1_000_000, "b": 1_000_000_000}.get(suffix, 1.0)


def _scope_tvl_usd(scope: dict) -> float:
    """Best-effort scope TVL/value-at-risk in USD, or 0.0 when unknown.

    Reads the same reachable figures earlier phases used: ``scope.target.tvl``,
    ``scope.chains[].tvl`` (summed), and ``scope.valueAtRisk``. (#1189)
    """
    scope = scope or {}
    target = scope.get("target") or {}
    tvl = _parse_usd(target.get("tvl", "") or scope.get("tvl", ""))
    if tvl:
        return tvl
    # Sum per-chain TVL when the scope declares deployments per chain.
    chains = target.get("chains") or scope.get("chains") or []
    chain_total = 0.0
    for ch in chains:
        if isinstance(ch, dict):
            chain_total += _parse_usd(ch.get("tvl", "") or ch.get("valueLocked", ""))
    if chain_total:
        return chain_total
    return _parse_usd(scope.get("valueAtRisk", ""))


# A loss/value figure embedded in finding prose ("$5M", "up to $250,000").
_LOSS_USD_RE = re.compile(r"\$\s*[\d,]+(?:\.\d+)?\s*[kmb]?", re.IGNORECASE)


def _finding_funds_at_risk_usd(finding: dict) -> float:
    """Largest explicit funds-at-risk / loss figure reachable on a finding.

    Sources what p6/p10 code used: an ``extractableValueUsd`` /
    ``valueAtRisk`` field, the finding economics notes, and any dollar amount in
    the impact prose. Returns 0.0 when no magnitude is stated (caller degrades
    gracefully). (#1189)
    """
    if not isinstance(finding, dict):
        return 0.0
    explicit = _parse_usd(
        finding.get("extractableValueUsd", "")
        or finding.get("valueAtRisk", "")
    )
    econ = finding.get("economics")
    if isinstance(econ, dict):
        explicit = max(
            explicit,
            _parse_usd(econ.get("extractableValueUsd", "")),
        )
        # Dollar figures sometimes only live in the economics notes prose.
        for m in _LOSS_USD_RE.findall(str(econ.get("notes", "") or "")):
            explicit = max(explicit, _parse_usd(m))
    for field_name in ("impact", "description"):
        for m in _LOSS_USD_RE.findall(str(finding.get(field_name, "") or "")):
            explicit = max(explicit, _parse_usd(m))
    return explicit


def _immunefi_thresholds(params: dict | None) -> dict:
    """Resolve Immunefi payout thresholds, applying any ``params`` overrides.

    Defaults are the documented Immunefi values; ``params["immunefi"]`` may
    override ``payoutPct`` (per-severity %), ``severityBands`` (per-severity
    floor/cap), and ``tvlTiers`` (list of ``[upper, multiplier, label]``).
    """
    cfg = ((params or {}).get("immunefi") or {}) if isinstance(params, dict) else {}
    pct = dict(_IMMUNEFI_PAYOUT_PCT)
    pct.update({k.lower(): float(v) for k, v in (cfg.get("payoutPct") or {}).items()})
    bands = dict(_IMMUNEFI_SEVERITY_BANDS)
    for k, v in (cfg.get("severityBands") or {}).items():
        try:
            bands[k.lower()] = (float(v[0]), float(v[1]))
        except (TypeError, ValueError, IndexError):
            continue
    tiers: list[tuple[float, float, str]] = _IMMUNEFI_TVL_TIERS
    raw_tiers = cfg.get("tvlTiers")
    if isinstance(raw_tiers, list) and raw_tiers:
        parsed: list[tuple[float, float, str]] = []
        for t in raw_tiers:
            try:
                upper = float("inf") if t[0] in (None, "inf") else float(t[0])
                parsed.append((upper, float(t[1]), str(t[2]) if len(t) > 2 else ""))
            except (TypeError, ValueError, IndexError):
                continue
        if parsed:
            tiers = parsed
    return {"pct": pct, "bands": bands, "tiers": tiers}


def compute_immunefi_payout_band(
    severity: str,
    funds_at_risk_usd: float,
    tvl_usd: float,
    *,
    params: dict | None = None,
) -> ImmunefiPayoutBand:
    """Immunefi TVL-scaled payout band for one finding (doc 7.3.1).

    ``severity`` is impact-first (unchanged by this function). The payout
    estimate is ``pct[severity] × funds-at-risk``, clamped into the severity's
    published ``[floor, cap]`` where the cap is scaled by the program's TVL tier.
    When both the finding funds-at-risk and the scope TVL are unknown, returns an
    empty (``known=False``) band — no magnitude, no band. (#1189)
    """
    sev = (severity or "").strip().lower()
    th = _immunefi_thresholds(params)
    pct = th["pct"].get(sev, 0.0)
    floor, cap = th["bands"].get(sev, (0.0, 0.0))

    # Funds-at-risk: prefer an explicit finding magnitude; otherwise, impact-first
    # for Critical/High the whole protocol value is nominally at risk, so fall
    # back to scope TVL. Below High, do not assume TVL is the loss.
    far = funds_at_risk_usd
    if far <= 0 and sev in ("critical", "high"):
        far = tvl_usd
    if far <= 0:
        # No magnitude anywhere — degrade gracefully, no band.
        return ImmunefiPayoutBand(known=False, severity=sev)

    # Select the TVL tier (scope TVL, else the funds-at-risk figure as a proxy).
    tier_basis = tvl_usd if tvl_usd > 0 else far
    multiplier, tier_label = 1.0, ">$100M"
    for upper, mult, label in th["tiers"]:
        if tier_basis < upper:
            multiplier, tier_label = mult, label
            break

    scaled_cap = cap * multiplier
    # The published floor is NOT TVL-scaled, so for a low-TVL tier it can exceed
    # the scaled cap (e.g. Medium at <$1M: cap $10K×0.02 = $200 vs floor $1K),
    # which would land estimateUsd above its own reported cap. Clamp the floor to
    # the scaled cap first so floor ≤ cap always holds, then floor-then-cap the
    # estimate into [effective_floor, scaled_cap]. (#1754)
    effective_floor = 0.0 if sev == "informational" else floor
    if scaled_cap > 0:
        effective_floor = min(effective_floor, scaled_cap)
    estimate = pct * far
    estimate = max(estimate, effective_floor)
    if scaled_cap > 0:
        estimate = min(estimate, scaled_cap)

    return ImmunefiPayoutBand(
        known=True,
        severity=sev,
        fundsAtRiskUsd=_fmt_usd(far),
        tvlTier=tier_label,
        estimateUsd=_fmt_usd(estimate),
        payoutFloorUsd=_fmt_usd(effective_floor),
        payoutCapUsd=_fmt_usd(scaled_cap),
        basis=(
            f"Immunefi 7.3.1: {sev} pays {pct:.0%} of funds-at-risk "
            f"({_fmt_usd(far)}); TVL tier {tier_label} caps at {_fmt_usd(scaled_cap)}"
        ),
    )


def _fmt_usd(value: float) -> str:
    """Format a USD float compactly ('$1.2B', '$1.2M', '$50K', '$500')."""
    v = float(value)
    if v >= 1_000_000_000:
        return f"${v / 1_000_000_000:.2f}B".replace(".00B", "B")
    if v >= 1_000_000:
        return f"${v / 1_000_000:.2f}M".replace(".00M", "M")
    if v >= 1_000:
        return f"${v / 1_000:.1f}K".replace(".0K", "K")
    return f"${v:.0f}"


def annotate_immunefi_payout(
    calibration_findings: list[SeverityCalibrationFinding],
    findings: list[dict],
    scope: dict,
    *,
    params: dict | None = None,
) -> None:
    """7B.7 — Attach an Immunefi TVL→payout band to each finding. Mutates in-place.

    Only runs for an Immunefi scope; otherwise a no-op. Never changes severity.
    """
    finding_map: dict[str, dict] = {}
    for f in findings:
        fid = f.get("id") or f.get("candidateId") or ""
        if fid:
            finding_map[fid] = f

    tvl_usd = _scope_tvl_usd(scope)
    banded = 0
    for cf in calibration_findings:
        orig = finding_map.get(cf.findingId, {})
        far = _finding_funds_at_risk_usd(orig)
        band = compute_immunefi_payout_band(
            cf.severitySuggestion, far, tvl_usd, params=params,
        )
        cf.immunefiPayout = band
        if band.known:
            banded += 1

    _log(f"immunefi payout bands: {banded}/{len(calibration_findings)} findings banded")


# ── Orchestrator ─────────────────────────────────────────────────────────


def ask_calibration_questions(repo: Path | None, output_dir: Path | None,
                              prep_findings: list[dict], findings: list[dict],
                              poc_sources: dict[str, str]) -> js7.Asked:
    """Shell: one Jev request per calibrated finding (7.10, 7.11). (#3780, #3785)"""
    by_id = {str(f.get("id") or f.get("candidateId") or ""): f for f in findings}

    def build() -> list[js7.Request]:
        reqs: list[js7.Request] = []
        for i, pf in enumerate(prep_findings):
            fid = str(pf.get("findingId") or "")
            if not fid:
                continue
            orig = by_id.get(fid) or {"id": fid, "title": pf.get("title", "")}
            conditions = extract_conditions(orig, poc_sources.get(fid, ""))
            state, qs = js7.calibration_request(repo, orig, conditions)
            base = f"{js7.CALIBRATION_ARTIFACT}#findings[{i}]"
            reqs.append((fid, state, qs, js7.consumers_for(base, qs, js7.CALIBRATION_FIELDS)))
        return reqs

    return js7.ask_requests(output_dir, builder=build)



def run_semi_automated_calibration(
    repo: Path,
    severity_prep: dict,
    validated_findings: dict,
    threat_model: dict,
    scope: dict,
    *,
    output_dir: Path | None = None,
    params: dict | None = None,
) -> SeverityCalibration:
    """Phase 7B orchestrator — run all semi-automated calibration modules.

    ``params`` carries operator-tunable knobs (e.g. ``params["immunefi"]`` for
    the TVL→payout bands), so the documented defaults can be retuned per program
    without code changes.
    """
    _log("starting semi-automated calibration")

    # Extract prep findings from severity-prep.json
    prep_findings: list[dict] = severity_prep.get("findings") or []

    # Extract raw findings from validated-findings.json
    findings: list[dict] = []
    for f in validated_findings.get("findings") or []:
        if isinstance(f, dict):
            findings.append(f)
    for c in validated_findings.get("candidates") or []:
        if isinstance(c, dict):
            cid = c.get("id") or c.get("candidateId") or ""
            if cid and not any(
                (f.get("id") or f.get("candidateId")) == cid for f in findings
            ):
                findings.append(c)

    # Every 7B question the typed model answers, one request per finding,
    # asked before the pure steps. Nothing is asked without a key. (#3719)
    poc_sources = _read_poc_sources(repo, findings)
    jev = ask_calibration_questions(repo, output_dir, prep_findings, findings,
                                    poc_sources).answers or None

    # 7B.1
    _log("── 7B.1 Severity Suggestion ──")
    calibration_findings = suggest_severity(prep_findings, jev)

    if not calibration_findings:
        _log("no findings to calibrate")
        return SeverityCalibration()

    # 7B.2
    _log("── 7B.2 Chain Detection ──")
    detect_chains(calibration_findings, findings, prep_findings)

    # 7B.3
    _log("── 7B.3 Condition Annotation ──")
    annotate_conditions(calibration_findings, findings, poc_sources, jev)

    # 7B.4
    _log("── 7B.4 Design vs Implementation ──")
    flag_design_vs_impl(calibration_findings, findings, jev)

    # 7B.5 — also reads the p2 threat model (trust boundaries / environment
    # assumptions) to flag findings that break an unenforced protocol assumption.
    _log("── 7B.5 Calibration Mistake Check ──")
    check_calibration_mistakes(
        calibration_findings, findings, prep_findings, threat_model, jev=jev,
    )

    # 7B.7 — Immunefi TVL→payout bands (doc 7.3.1). No-op unless the scope's
    # platform is Immunefi; never changes severity, only annotates the expected
    # bounty band. Degrades gracefully when a funds-at-risk magnitude is unknown.
    platform = (
        (scope.get("engagement") or {}).get("platform")
        or scope.get("platform") or ""
    ).lower().strip()
    if platform == "immunefi":
        _log("── 7B.7 Immunefi TVL to Payout Bands ──")
        annotate_immunefi_payout(
            calibration_findings, findings, scope, params=params,
        )

    result = SeverityCalibration(findings=calibration_findings)

    if output_dir:
        save_raw(
            output_dir, "severity-calibration-summary",
            json.dumps(result.to_dict(), indent=2),
        )

    _log("semi-automated calibration complete")
    return result
