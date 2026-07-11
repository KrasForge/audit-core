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
from pathlib import Path

from audit_core.exploit_chaining import are_complementary, rich_tokens, severity_rank
from audit_core.models import (
    ChainDetection,
    ConditionAnnotation,
    DesignVsImpl,
    ImmunefiPayoutBand,
    SeverityCalibration,
    SeverityCalibrationFinding,
)
from audit_core.phases.p7_severity_triage.threat_context import (
    build_threat_context,
    finding_threat_signals,
)
from audit_core.runner import log, save_raw

PHASE = "7B"


def _log(msg: str) -> None:
    log(PHASE, msg)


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


def _clamp_severity(sev: str, *, floor: int = 0, ceiling: int = 4) -> str:
    """Clamp a severity string to within rank bounds."""
    rank = _SEVERITY_RANK.get(sev, 2)
    rank = max(floor, min(ceiling, rank))
    return _RANK_TO_SEVERITY.get(rank, sev)


def suggest_severity(
    prep_findings: list[dict],
) -> list[SeverityCalibrationFinding]:
    """7B.1 — Generate severity suggestions from 7A prep data."""
    results: list[SeverityCalibrationFinding] = []

    for pf in prep_findings:
        finding_id = pf.get("findingId", "")
        title = pf.get("title", "")

        # Start from platform rubric suggestion, fallback to typical severity
        rubric = pf.get("platformRubric") or {}
        suggested = rubric.get("suggestedSeverity") or pf.get("typicalSeverity", "")

        # If no suggestion at all, default to Medium
        if not suggested:
            suggested = "Medium"

        results.append(SeverityCalibrationFinding(
            findingId=finding_id,
            title=title,
            severitySuggestion=suggested,
        ))

    _log(f"generated severity suggestions for {len(results)} findings")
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
    ``exploit_chaining.rich_tokens`` (len>3, non-stopword, non-numeric) so 7B
    chain detection agrees with p6.7 instead of chaining on stopword overlap
    like ``transfer``/``balance``."""
    return rich_tokens(finding)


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
        return base_sev, f"{base_id}: standalone finding — no chain escalation"

    constituents = [base_finding, *chained_findings]
    ids = [f.get("id") or f.get("candidateId") or "?" for f in constituents]
    id_list = ", ".join(ids)

    ranks = [_SEVERITY_RANK.get(_finding_severity(f), 2) for f in constituents]
    max_rank = max(ranks)
    max_sev = _RANK_TO_SEVERITY.get(max_rank, base_sev)

    # All-Low / informational chains do not escalate.
    if max_rank <= 1:
        return max_sev, (
            f"chain [{id_list}]: constituents are Low/informational — no escalation"
        )

    # Chain turns a conditional/privileged issue into permissionless fund loss.
    if (any(_is_conditional_or_privileged(f) for f in constituents)
            and any(_is_permissionless_loss(f) for f in constituents)):
        return "Critical", (
            f"chain [{id_list}]: a conditional/privileged issue combines with "
            f"permissionless fund loss — escalated to Critical"
        )

    medium_plus = [
        f for f in constituents
        if _SEVERITY_RANK.get(_finding_severity(f), 2) >= 2
    ]
    touches = any(_touches_funds_or_state(f) for f in constituents)

    if len(medium_plus) >= 2 and touches:
        new_rank = min(max_rank + 1, 4)
        new_sev = _RANK_TO_SEVERITY.get(new_rank, "Critical")
        return new_sev, (
            f"chain [{id_list}]: {len(medium_plus)} Medium+ findings touch shared "
            f"state/funds — escalated {max_sev}→{new_sev}"
        )

    return max_sev, (
        f"chain [{id_list}]: no escalation criteria met — severity held at {max_sev}"
    )


def detect_chains(
    calibration_findings: list[SeverityCalibrationFinding],
    findings: list[dict],
    prep_findings: list[dict],
) -> None:
    """7B.2 — Detect exploit chains among findings. Mutates in-place."""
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
        my_cls = classifications.get(cf.findingId, "")
        chained_with: list[str] = []

        for other_cf in calibration_findings:
            if other_cf.findingId == cf.findingId:
                continue
            other_tokens = code_tokens.get(other_cf.findingId, set())
            other_cls = classifications.get(other_cf.findingId, "")

            # Signal 1: Shared root function / contract
            shared_roots = bool(my_tokens and other_tokens and (my_tokens & other_tokens))

            # Signal 2: Complementary classifications (shared capability→impact
            # table with phase 6.7).
            complementary = are_complementary(my_cls, other_cls)

            if shared_roots or complementary:
                if other_cf.findingId not in chained_with:
                    chained_with.append(other_cf.findingId)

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


def annotate_conditions(
    calibration_findings: list[SeverityCalibrationFinding],
    findings: list[dict],
) -> None:
    """7B.3 — Extract conditions and assess realism. Mutates in-place."""
    finding_map: dict[str, dict] = {}
    for f in findings:
        fid = f.get("id") or f.get("candidateId") or ""
        if fid:
            finding_map[fid] = f

    for cf in calibration_findings:
        orig = finding_map.get(cf.findingId, {})
        conditions: list[str] = []

        # Extract from condition-related fields
        for key in _CONDITION_KEYS:
            val = orig.get(key) or ""
            if isinstance(val, list):
                for item in val:
                    s = str(item).strip()
                    if s:
                        conditions.append(s)
            elif isinstance(val, str) and val.strip():
                conditions.append(val.strip())

        # Extract from PoC setup assumptions
        poc_raw = orig.get("poc") or ""
        poc = poc_raw if isinstance(poc_raw, str) else str(poc_raw.get("file", "")) if isinstance(poc_raw, dict) else ""
        poc = poc.strip()
        if poc:
            # Look for "assumes" or "setup:" patterns
            for line in poc.split("\n"):
                line_lower = line.strip().lower()
                if any(kw in line_lower for kw in ("assume", "setup:", "given:", "when:")):
                    conditions.append(line.strip())

        # Extract from explicit assumptions field
        assumptions = orig.get("assumptions") or ""
        if isinstance(assumptions, list):
            for a in assumptions:
                s = str(a).strip()
                if s:
                    conditions.append(s)
        elif isinstance(assumptions, str) and assumptions.strip():
            conditions.append(assumptions.strip())

        if not conditions:
            cf.conditionAnnotation = ConditionAnnotation(
                hasConditions=False,
                conditions=[],
                conditionRealism="likely",
            )
            continue

        # Assess realism
        all_conditions_lower = " ".join(c.lower() for c in conditions)

        if any(kw in all_conditions_lower for kw in _EDGE_CASE_KEYWORDS):
            realism = "edge-case"
        elif any(kw in all_conditions_lower for kw in _UNLIKELY_KEYWORDS):
            realism = "unlikely"
        else:
            realism = "likely"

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
    "design choice", "specification",
})

_USER_WARNING_KEYWORDS = frozenset({
    "warning", "warned", "disclaimer", "notice",
    "documented risk", "acknowledged", "accepted risk",
})


def flag_design_vs_impl(
    calibration_findings: list[SeverityCalibrationFinding],
    findings: list[dict],
) -> None:
    """7B.4 — Flag design-level issues vs implementation bugs. Mutates in-place."""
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

        is_design = any(kw in search_text for kw in _DESIGN_KEYWORDS)
        documented = any(
            kw in search_text
            for kw in ("documented", "natspec", "specification", "readme")
        )
        users_warned = any(kw in search_text for kw in _USER_WARNING_KEYWORDS)

        cf.designVsImpl = DesignVsImpl(
            isDesignIssue=is_design,
            documentedBehavior=documented,
            usersWarned=users_warned,
        )

    design_count = sum(1 for cf in calibration_findings if cf.designVsImpl.isDesignIssue)
    _log(f"design vs impl: {design_count}/{len(calibration_findings)} flagged as design issues")


# ── 7B.5  Calibration Mistake Check ─────────────────────────────────────

_MISTAKE_CHECKS: list[tuple[str, ...]] = [
    # (condition_field, condition_value, severity_condition, warning_text)
    # Format: (check_type, ...)  with check_type determining the logic
]


def check_calibration_mistakes(
    calibration_findings: list[SeverityCalibrationFinding],
    findings: list[dict],
    prep_findings: list[dict],
    threat_model: dict | None = None,
) -> None:
    """7B.5 — Flag potential calibration mistakes. Mutates in-place.

    Reads the p2 ``threat_model`` (loaded and threaded into 7B but historically
    never read, #1273): a finding that crosses a high-risk trust boundary or
    violates an unenforced environment assumption gets a calibration warning
    naming it, so the missing boundary/assumption enforcement informs the final
    severity. Degrades to the pre-#1273 warning set when the threat model is
    empty/absent.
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

    for cf in calibration_findings:
        orig = finding_map.get(cf.findingId, {})
        prep = prep_map.get(cf.findingId, {})
        warnings: list[str] = []
        sev = cf.severitySuggestion
        title_lower = (orig.get("title") or cf.title or "").lower()
        cls = (orig.get("classification") or
               orig.get("suggestedClassification") or "").lower().strip()
        access = prep.get("accessLevel", "")
        # Prefer the calibrated band (#1301) that compounds detection ×
        # validation × economics; fall back to the coarse 7A.3 auto-score.
        confidence = (
            (prep.get("confidence") or {}).get("band", "")
            or (prep.get("confidenceScore") or {}).get("autoConfidence", "")
        )

        # Privileged actor + Critical severity
        if access == "privileged" and sev in ("Critical", "High"):
            warnings.append(
                "Check if actor is trusted in threat model — may be Informational"
            )

        # "Rounding" in title + High/Critical
        if "rounding" in title_lower and sev in ("Critical", "High"):
            warnings.append(
                "Quantify rounding impact — may be Low if sub-dust"
            )

        # "DoS" + Critical
        if cls == "dos" and sev == "Critical":
            warnings.append(
                "Check recovery path and attacker cost — likely Medium"
            )

        # "Reentrancy" + High without quantified impact
        if "reentrancy" in title_lower and sev in ("Critical", "High"):
            impact_text = orig.get("impact") or ""
            has_numbers = bool(re.search(r"\d+|%", impact_text))
            if not has_numbers:
                warnings.append(
                    "Reentrancy without quantified value extraction — verify severity"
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
                "Edge-case conditions — consider downgrading severity"
            )

        # Design issue flagged but severity still High/Critical
        if cf.designVsImpl.isDesignIssue and sev in ("Critical", "High"):
            warnings.append(
                "Design issue flagged — if documented and users warned, may be Informational"
            )

        # Threat model: a finding that crosses a high-risk trust boundary or
        # violates an unenforced environment assumption breaks something the
        # protocol relied on but does not enforce — calibrate severity to the
        # missing enforcement rather than ignoring the threat context. (#1273)
        threat_sig = finding_threat_signals(orig, threat_ctx)
        if threat_sig.crosses_boundary or threat_sig.violates_assumption:
            warnings.append(
                "Threat model: " + "; ".join(threat_sig.reasons)
                + " — calibrate severity to the unenforced boundary/assumption"
            )

        cf.calibrationWarnings = warnings

    warned_count = sum(1 for cf in calibration_findings if cf.calibrationWarnings)
    _log(f"calibration checks: {warned_count}/{len(calibration_findings)} have warnings")


# ── LLM-assisted severity calibration ───────────────────────────────────

_SOURCE_DIRS = ("src", "contracts", "solidity", "protocol")

_SEVERITY_LLM_SYSTEM = """\
You are a smart-contract security auditor performing severity calibration \
for audit findings.

Given each finding's title, suggested severity, calibration context \
(chain detection, conditions, design vs implementation), warnings, and \
the Solidity source code, provide an independent severity assessment with \
detailed reasoning.

Return a JSON object:
{
  "findings": [
    {
      "index": 0,
      "llmSeverity": "Critical|High|Medium|Low|Informational",
      "severityReasoning": "2-3 sentence justification referencing \
specific code, impact quantification, and exploit prerequisites"
    }
  ]
}

Severity criteria:
- **Critical**: Direct loss of funds or permanent protocol breakage with \
no preconditions beyond a standard transaction.
- **High**: Loss of funds or severe disruption requiring specific but \
realistic conditions (e.g., oracle manipulation, front-running).
- **Medium**: Conditional impact, limited loss, or governance/admin \
risk that requires privileged access.
- **Low**: Minor issues, gas inefficiencies, or informational findings \
with theoretical but impractical impact.
- **Informational**: Best practices, code quality, or style issues \
with no security impact.

Consider:
- Does the finding require privileged access? If so, is the admin \
trusted or untrusted per the threat model?
- Are conditions realistic or purely theoretical?
- Is this a design decision (documented, users warned) vs a bug?
- Does chaining with other findings escalate severity?
- Quantify financial impact where possible.
"""


def _find_source_root(repo: Path) -> Path:
    for d in _SOURCE_DIRS:
        candidate = repo / d
        if candidate.is_dir() and any(candidate.rglob("*.sol")):
            return candidate
    return repo


def _collect_sources(repo: Path, *, max_chars: int = 120_000) -> str:
    """Concatenate in-scope Solidity source for the LLM prompt."""
    source_root = _find_source_root(repo)
    parts: list[str] = []
    total = 0
    for sol in sorted(source_root.rglob("*.sol")):
        if any(p in sol.parts for p in ("node_modules", "lib", "forge-std", "openzeppelin")):
            continue
        try:
            text = sol.read_text(errors="replace")
        except OSError:
            continue
        header = f"// ── {sol.relative_to(repo)} ──\n"
        if total + len(header) + len(text) > max_chars:
            break
        parts.append(header + text)
        total += len(header) + len(text)
    return "\n\n".join(parts)


def generate_severity_calibration_llm(
    repo: Path,
    calibration_findings: list[SeverityCalibrationFinding],
    scope: dict,
    *,
    output_dir: Path | None = None,
) -> int:
    """Generate LLM severity assessments for calibration findings.

    Mutates ``calibration_findings`` in place, setting ``llmSeverity``
    and ``severityReasoning``.  Returns the count of findings enriched.
    """
    from audit_core.llm import available, complete_json, model_for_task

    if not available():
        _log("LLM backend not available, skipping severity calibration LLM")
        return 0

    if not calibration_findings:
        return 0

    source_text = _collect_sources(repo)
    if not source_text:
        _log("no Solidity sources found for LLM severity calibration")
        return 0

    # ── build user prompt ───────────────────────────────────────────────
    findings_block: list[dict] = []
    for idx, cf in enumerate(calibration_findings):
        findings_block.append({
            "index": idx,
            "findingId": cf.findingId,
            "title": cf.title,
            "severitySuggestion": cf.severitySuggestion,
            "isChained": cf.chainDetection.isChained,
            "chainedWith": cf.chainDetection.chainedWith,
            "chainedSeverity": cf.chainDetection.chainedSeverity,
            "hasConditions": cf.conditionAnnotation.hasConditions,
            "conditions": cf.conditionAnnotation.conditions,
            "conditionRealism": cf.conditionAnnotation.conditionRealism,
            "isDesignIssue": cf.designVsImpl.isDesignIssue,
            "documentedBehavior": cf.designVsImpl.documentedBehavior,
            "calibrationWarnings": cf.calibrationWarnings,
        })

    user_parts = [f"## Solidity Source\n\n{source_text}"]

    platform = (scope.get("platform") or "").strip()
    if platform:
        user_parts.append(f"## Platform\n\n{platform}")

    user_parts.append(
        "## Findings to Calibrate\n\n```json\n"
        + json.dumps(findings_block, indent=2)[:12000]
        + "\n```"
    )

    user_prompt = "\n\n".join(user_parts)

    try:
        result = complete_json(
            _SEVERITY_LLM_SYSTEM, user_prompt,
            model=model_for_task("severity_calibration"),
        )
    except Exception:
        _log("LLM severity calibration failed")
        return 0

    drafts = result.get("findings", [])
    if not drafts:
        _log("LLM returned no severity assessments")
        return 0

    # ── map results back ────────────────────────────────────────────────
    enriched = 0
    valid_severities = {"Critical", "High", "Medium", "Low", "Informational"}
    for draft in drafts:
        idx = draft.get("index")
        if idx is None or not isinstance(idx, int) or idx < 0 or idx >= len(calibration_findings):
            continue
        cf = calibration_findings[idx]
        sev = draft.get("llmSeverity", "")
        reasoning = draft.get("severityReasoning", "")
        if sev in valid_severities and reasoning:
            cf.llmSeverity = sev
            cf.severityReasoning = reasoning
            enriched += 1

    if output_dir:
        save_raw(output_dir, "llm-severity-calibration", json.dumps(result, indent=2))

    _log(f"LLM calibrated {enriched}/{len(calibration_findings)} findings")
    return enriched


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
    (100_000_000.0, 0.20, "$1M–$100M"),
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
    estimate = pct * far
    if scaled_cap > 0:
        estimate = min(estimate, scaled_cap)
    estimate = max(estimate, floor if sev != "informational" else 0.0)

    return ImmunefiPayoutBand(
        known=True,
        severity=sev,
        fundsAtRiskUsd=_fmt_usd(far),
        tvlTier=tier_label,
        estimateUsd=_fmt_usd(estimate),
        payoutFloorUsd=_fmt_usd(floor),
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


def run_semi_automated_calibration(
    repo: Path,
    severity_prep: dict,
    validated_findings: dict,
    threat_model: dict,
    scope: dict,
    *,
    output_dir: Path | None = None,
    llm: bool = False,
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

    # 7B.1
    _log("── 7B.1 Severity Suggestion ──")
    calibration_findings = suggest_severity(prep_findings)

    if not calibration_findings:
        _log("no findings to calibrate")
        return SeverityCalibration()

    # 7B.2
    _log("── 7B.2 Chain Detection ──")
    detect_chains(calibration_findings, findings, prep_findings)

    # 7B.3
    _log("── 7B.3 Condition Annotation ──")
    annotate_conditions(calibration_findings, findings)

    # 7B.4
    _log("── 7B.4 Design vs Implementation ──")
    flag_design_vs_impl(calibration_findings, findings)

    # 7B.5 — also reads the p2 threat model (trust boundaries / environment
    # assumptions) to flag findings that break an unenforced protocol assumption.
    _log("── 7B.5 Calibration Mistake Check ──")
    check_calibration_mistakes(
        calibration_findings, findings, prep_findings, threat_model,
    )

    # 7B.6 — LLM severity calibration (optional)
    if llm:
        _log("── 7B.6 LLM Severity Calibration ──")
        generate_severity_calibration_llm(
            repo, calibration_findings, scope, output_dir=output_dir,
        )

    # 7B.7 — Immunefi TVL→payout bands (doc 7.3.1). No-op unless the scope's
    # platform is Immunefi; never changes severity, only annotates the expected
    # bounty band. Degrades gracefully when a funds-at-risk magnitude is unknown.
    platform = (
        (scope.get("engagement") or {}).get("platform")
        or scope.get("platform") or ""
    ).lower().strip()
    if platform == "immunefi":
        _log("── 7B.7 Immunefi TVL→Payout Bands ──")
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
