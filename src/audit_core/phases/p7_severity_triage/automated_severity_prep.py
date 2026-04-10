"""
Phase 7A — Automated Severity Prep

Runs four unattended modules:
  7A.1 — Impact Categorisation       (classification → impact category + typical severity)
  7A.2 — Triage Pre-Fill             (metadata → triage question answers)
  7A.3 — Confidence Auto-Score       (evidence signals → high/medium/low)
  7A.4 — Platform Rubric Lookup      (platform → suggested severity)

→ writes ``severity-prep.json``
"""

from __future__ import annotations

import re
from pathlib import Path

from audit_core.models import (
    ConfidenceScore,
    PlatformRubric,
    SeverityPrep,
    SeverityPrepFinding,
    TriagePreFill,
)
from audit_core.runner import log, save_raw

PHASE = "7A"


def _log(msg: str) -> None:
    log(PHASE, msg)


# ── 7A.1  Impact Categorisation ─────────────────────────────────────────

_CLASSIFICATION_TO_IMPACT: dict[str, tuple[str, str]] = {
    "theft": ("User fund theft (permissionless)", "Critical"),
    "insolvency": ("Insolvency / bad debt", "High"),
    "permanent-freeze": ("Permanent fund freeze", "High"),
    "temporary-freeze": ("Temporary fund freeze", "Medium"),
    "dilution": ("Dilution / unfair redemption", "Medium"),
    "unfair-redemption": ("Dilution / unfair redemption", "Medium"),
    "oracle-abuse": ("Oracle abuse", "Medium"),
    "dos": ("Loss of liveness (DoS)", "Medium"),
    "governance-capture": ("Governance capture", "High"),
    "replay": ("Replay / double-spend", "High"),
    "misconfiguration": ("Misconfiguration risk", "Low"),
    "trust-violation": ("Trust model violation", "Medium"),
    "information-leak": ("Information leakage", "Low"),
}

_ACCESS_KEYWORDS: list[tuple[list[str], str]] = [
    (["admin", "owner", "governance", "operator", "keeper", "privileged"], "privileged"),
    (["anyone", "attacker", "user", "permissionless", "untrusted"], "permissionless"),
]

_SCOPE_PROTOCOL_WIDE = frozenset({
    "theft", "insolvency", "permanent-freeze", "governance-capture", "replay",
})


def _infer_access_level(finding: dict) -> str:
    """Infer access level from finding metadata."""
    actor = (finding.get("requiredActor") or finding.get("actor") or "").lower()
    trust = (finding.get("actorTrustLevel") or "").lower()
    priv = (finding.get("privilegeFlag") or "").lower()

    if priv == "trusted" or trust in ("trusted", "restricted-trusted"):
        return "privileged"
    if priv == "untrusted":
        return "permissionless"

    for keywords, level in _ACCESS_KEYWORDS:
        for kw in keywords:
            if kw in actor:
                return level

    # Check preconditions / conditions text
    conditions = (finding.get("conditions") or finding.get("preconditions") or "")
    if isinstance(conditions, list):
        conditions = " ".join(str(c) for c in conditions)
    conditions_lower = conditions.lower()
    if any(kw in conditions_lower for kw in ("specific", "conditional", "requires")):
        return "conditional"

    return "permissionless"


def _infer_scope(classification: str, finding: dict) -> str:
    """Infer scope from classification and finding data."""
    if classification in _SCOPE_PROTOCOL_WIDE:
        return "protocol-wide"

    impact_text = (finding.get("impact") or "").lower()
    if any(kw in impact_text for kw in ("protocol", "all user", "all fund", "total")):
        return "protocol-wide"
    if any(kw in impact_text for kw in ("single", "individual", "one user")):
        return "single-user"

    return "multi-user"


def categorise_impact(
    findings: list[dict],
) -> list[SeverityPrepFinding]:
    """7A.1 — Map each finding's classification to impact category + typical severity."""
    results: list[SeverityPrepFinding] = []

    for finding in findings:
        classification = (finding.get("classification") or
                          finding.get("suggestedClassification") or "").lower().strip()

        impact_cat, typical_sev = _CLASSIFICATION_TO_IMPACT.get(
            classification, ("", ""),
        )

        access_level = _infer_access_level(finding)

        # Privileged theft is lower severity
        if classification == "theft" and access_level == "privileged":
            impact_cat = "User fund theft (privileged)"
            typical_sev = "Medium"

        scope = _infer_scope(classification, finding)

        spf = SeverityPrepFinding(
            findingId=finding.get("id") or finding.get("candidateId") or "",
            title=finding.get("title") or "",
            impactCategory=impact_cat,
            typicalSeverity=typical_sev,
            accessLevel=access_level,
            scope=scope,
        )
        results.append(spf)

    _log(f"categorised {len(results)} findings")
    return results


# ── 7A.2  Triage Pre-Fill ───────────────────────────────────────────────

_PROTOCOL_WIDE_CLASSIFICATIONS = frozenset({
    "theft", "insolvency", "permanent-freeze",
})
_PERMANENT_CLASSIFICATIONS = frozenset({
    "permanent-freeze", "insolvency",
})
_THEFT_CLASSIFICATIONS = frozenset({"theft"})
_TRUST_VIOLATION_CLASSIFICATIONS = frozenset({"trust-violation"})


def prefill_triage(
    prep_findings: list[SeverityPrepFinding],
    findings: list[dict],
) -> None:
    """7A.2 — Pre-populate triage question answers from finding metadata."""
    # Build lookup for original finding data
    finding_map: dict[str, dict] = {}
    for f in findings:
        fid = f.get("id") or f.get("candidateId") or ""
        if fid:
            finding_map[fid] = f

    for spf in prep_findings:
        orig = finding_map.get(spf.findingId, {})
        classification = (orig.get("classification") or
                          orig.get("suggestedClassification") or "").lower().strip()

        # Permissionless
        spf.triagePreFill.permissionless = (spf.accessLevel == "permissionless")

        # Realistic — has PoC
        poc = orig.get("poc") or ""
        spf.triagePreFill.realistic = bool(poc)

        # Protocol-wide
        spf.triagePreFill.protocolWide = (
            classification in _PROTOCOL_WIDE_CLASSIFICATIONS
            or spf.scope == "protocol-wide"
        )

        # Permanent
        spf.triagePreFill.permanent = (
            classification in _PERMANENT_CLASSIFICATIONS
        )

        # Direct theft
        spf.triagePreFill.directTheft = (
            classification in _THEFT_CLASSIFICATIONS
        )

        # Violates assumptions
        spf.triagePreFill.violatesAssumptions = (
            classification in _TRUST_VIOLATION_CLASSIFICATIONS
        )

        # Chainable — detect by title/rootCause similarity across findings
        # Simple heuristic: if another finding shares a function name or contract name
        spf.triagePreFill.chainable = False  # set in a second pass

    # Chainable detection: look for related findings (shared root function/contract)
    _detect_chainable(prep_findings, findings)

    _log(f"pre-filled triage for {len(prep_findings)} findings")


def _detect_chainable(
    prep_findings: list[SeverityPrepFinding],
    findings: list[dict],
) -> None:
    """Detect potentially chainable findings by shared code references."""
    # Extract affected code / function references per finding
    code_refs: dict[str, set[str]] = {}
    for f in findings:
        fid = f.get("id") or f.get("candidateId") or ""
        refs: set[str] = set()
        affected = (f.get("affectedCode") or f.get("affectedFunction") or "").lower()
        for token in re.split(r"[^a-zA-Z0-9_]+", affected):
            if len(token) > 3:
                refs.add(token)
        code_refs[fid] = refs

    # For each finding, check if any other finding shares code references
    for spf in prep_findings:
        my_refs = code_refs.get(spf.findingId, set())
        if not my_refs:
            continue
        for other_id, other_refs in code_refs.items():
            if other_id == spf.findingId:
                continue
            if my_refs & other_refs:
                spf.triagePreFill.chainable = True
                break


# ── 7A.3  Confidence Auto-Score ─────────────────────────────────────────

_NUMERIC_PATTERN = re.compile(r"\d+|%")


def score_confidence(
    prep_findings: list[SeverityPrepFinding],
    findings: list[dict],
) -> None:
    """7A.3 — Score finding confidence based on evidence signals."""
    finding_map: dict[str, dict] = {}
    for f in findings:
        fid = f.get("id") or f.get("candidateId") or ""
        if fid:
            finding_map[fid] = f

    for spf in prep_findings:
        orig = finding_map.get(spf.findingId, {})

        has_poc = bool(orig.get("poc") or "")
        root_cause_verified = bool(orig.get("rootCause") or "")
        impact_text = orig.get("impact") or ""
        impact_quantified = bool(_NUMERIC_PATTERN.search(impact_text))

        signals = sum([has_poc, root_cause_verified, impact_quantified])

        if signals >= 3:
            confidence = "high"
        elif signals == 2:
            confidence = "medium"
        else:
            confidence = "low"

        spf.confidenceScore = ConfidenceScore(
            hasPoc=has_poc,
            rootCauseVerified=root_cause_verified,
            impactQuantified=impact_quantified,
            autoConfidence=confidence,
        )

    _log(f"scored confidence for {len(prep_findings)} findings")


# ── 7A.4  Platform Rubric Lookup ────────────────────────────────────────

_PLATFORM_ALIASES: dict[str, str] = {
    "code4rena": "code4rena",
    "c4": "code4rena",
    "cantina": "code4rena",
    "sherlock": "sherlock",
    "immunefi": "immunefi",
    "private": "private",
}

# Simplified rubric mapping: (access_level, scope) → severity adjustments
_RUBRIC_NOTES: dict[str, str] = {
    "code4rena": "Code4rena: permissionless theft = Critical/High; privileged actor findings check threat model; DoS typically Medium",
    "sherlock": "Sherlock: strict Medium definition — must have concrete impact with realistic conditions; Low threshold higher than C4",
    "immunefi": "Immunefi: impact-first — lead with dollar amount at risk; fork PoC required for Critical/High",
    "private": "Private: map to client rubric; include remediation priority; informational notes expected",
}


def _map_platform_severity(
    typical_sev: str,
    access_level: str,
    scope: str,
    confidence: str,
    platform: str,
) -> str:
    """Map finding attributes to a platform-adjusted severity suggestion."""
    sev = typical_sev

    # Confidence cap: low confidence should not exceed Medium
    if confidence == "low" and sev in ("Critical", "High"):
        sev = "Medium"

    # Access adjustment
    if access_level == "privileged" and sev in ("Critical", "High"):
        sev = "Medium"

    # Scope adjustment
    if scope == "single-user" and sev == "Critical":
        sev = "High"

    # Platform-specific adjustments
    if platform == "sherlock":
        # Sherlock is stricter on Medium — conditional findings may go Low
        if sev == "Medium" and confidence == "low":
            sev = "Low"

    return sev


def lookup_platform_rubric(
    prep_findings: list[SeverityPrepFinding],
    scope: dict,
) -> None:
    """7A.4 — Look up platform severity definitions and map findings."""
    platform_raw = (scope.get("platform") or "").lower().strip()
    platform = _PLATFORM_ALIASES.get(platform_raw, "")
    rubric_notes = _RUBRIC_NOTES.get(platform, "")

    for spf in prep_findings:
        confidence = spf.confidenceScore.autoConfidence
        suggested = _map_platform_severity(
            spf.typicalSeverity, spf.accessLevel, spf.scope,
            confidence, platform,
        )

        spf.platformRubric = PlatformRubric(
            platform=platform or platform_raw,
            suggestedSeverity=suggested,
            rubricNotes=rubric_notes,
        )

    _log(f"looked up rubric for platform '{platform or platform_raw}': {len(prep_findings)} findings")


# ── Orchestrator ─────────────────────────────────────────────────────────


def run_automated_severity_prep(
    repo: Path,
    validated_findings: dict,
    test_results: dict,
    scope: dict,
    threat_model: dict,
    *,
    output_dir: Path | None = None,
) -> SeverityPrep:
    """Phase 7A orchestrator — run all automated severity prep modules."""
    _log("starting automated severity prep")

    # Extract finding list from validated-findings.json
    findings: list[dict] = []
    for f in validated_findings.get("findings") or []:
        if isinstance(f, dict):
            findings.append(f)

    # Also check candidates (from exploit-prep → validated-findings)
    for c in validated_findings.get("candidates") or []:
        if isinstance(c, dict):
            # Avoid duplicates by id
            cid = c.get("id") or c.get("candidateId") or ""
            if cid and not any(
                (f.get("id") or f.get("candidateId")) == cid for f in findings
            ):
                findings.append(c)

    # 7A.1
    _log("── 7A.1 Impact Categorisation ──")
    prep_findings = categorise_impact(findings)

    # 7A.2
    _log("── 7A.2 Triage Pre-Fill ──")
    prefill_triage(prep_findings, findings)

    # 7A.3
    _log("── 7A.3 Confidence Auto-Score ──")
    score_confidence(prep_findings, findings)

    # 7A.4
    _log("── 7A.4 Platform Rubric Lookup ──")
    lookup_platform_rubric(prep_findings, scope)

    result = SeverityPrep(findings=prep_findings)

    if output_dir:
        import json

        save_raw(
            output_dir, "severity-prep-summary",
            json.dumps(result.to_dict(), indent=2),
        )

    _log("automated severity prep complete")
    return result
