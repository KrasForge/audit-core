"""
Phase 8B — Semi-Automated Report Validation

Tool-assisted report validation requiring auditor triage:
  8B.1 — Report Hardening Checks       (vague root cause, unquantified impact, …)
  8B.2 — Finding Completeness          (8 required fields per finding)
  8B.3 — Packaging Mistake Detection   (7 common mistakes)
  8B.4 — Platform Compliance Check     (per-platform requirements)
  8B.5 — Dispute Pre-Preparation       (counterarguments + rebuttal templates)

→ writes ``report-validation.json``
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from audit_core import jev
from audit_core.models import (
    CompletenessCheck,
    DisputePrep,
    HardeningFlag,
    PackagingWarning,
    PlatformComplianceCheck,
    ReportValidation,
    SectionStyle,
)
from audit_core.phases.p8_reporting.jev_p8 import (
    ask_dispute_categories,
    ask_prose_checks,
    decide,
)
from audit_core.phases.p8_reporting.platform import (
    is_known_platform,
    resolve_platform,
)
from audit_core.runner import log, save_raw

PHASE = "8B"


def _log(msg: str) -> None:
    log(PHASE, msg)


# ── 8B.1  Report Hardening Checks ───────────────────────────────────────

_VAGUE_ROOT_CAUSE_PATTERNS = [
    "improper", "incorrect", "wrong", "bad", "issue",
    "not handled", "not checked", "missing check",
]

# Whole-word matching. Bare substring membership fired "issue" inside "issuer"
# and "bad" inside "badge". #1784 gave 8A.5's low-value patterns boundary-aware
# regexes and 8B.5's dispute triggers a \b-anchored matcher for exactly this
# reason; these two tables were left on substring. The `len(rc.split()) < 10`
# gate limited the blast radius but did not remove it. (#2206)
_VAGUE_ROOT_CAUSE_RES = [
    re.compile(rf"\b{re.escape(p)}\b", re.IGNORECASE)
    for p in _VAGUE_ROOT_CAUSE_PATTERNS
]

_AMBIGUOUS_PATTERNS = [
    "could potentially", "might be", "possibly", "maybe",
    "it seems", "appears to", "in some cases",
]

# Whole-word, same reason as the vague-root-cause table above. (#2206)
_AMBIGUOUS_RES = [
    re.compile(rf"\b{re.escape(p)}\b", re.IGNORECASE) for p in _AMBIGUOUS_PATTERNS
]

# Doc 8B.1: a PoC that "contains only 'see attached' / 'see test'" counts as
# missing — a placeholder pointer, not an actual proof.
_PLACEHOLDER_POC = frozenset({
    "see attached", "see test", "see tests", "see poc", "see the test",
    "see attached test", "see the poc", "attached", "tbd", "todo", "n/a",
})


#: ``{assignedId: {check: Answer}}`` from :func:`jev_p8.ask_prose_checks`.
JevAnswers = Mapping[str, Mapping[str, Any]]


def _judged(rule: bool, answers: Mapping[str, Any], check: str,
            sink: dict | None = None) -> tuple[bool, dict]:
    """The rule's verdict, or the typed answer's when it clears the bar. (#3825)

    *sink* collects the record under the check's name, so an answer that
    CLEARED a rule's flag is on the artefact too: it has no flag to ride on.
    """
    if not answers:
        return rule, {}
    verdict, rec = decide(rule, answers.get(check))
    if rec and sink is not None:
        sink[check] = rec
    return verdict, rec


def check_hardening(
    pre_filled: list[dict], jev_answers: JevAnswers | None = None,
    jev_records: dict | None = None,
) -> list[HardeningFlag]:
    """8B.1 — Detect vague root cause, unquantified impact, missing PoC, etc.

    The prose-judgement checks (a vague root cause, an unquantified impact, a
    placeholder PoC, a code link with no line, hedged wording) were a weak-phrase
    regex AND a word count, or a literal table. With *jev_answers* (the typed
    model on), each is one Noul over the authored prose, and the rule's verdict
    rides on the flag as ``heuristicValue``; a low-confidence answer leaves the
    rule standing. An EMPTY field is a measurement, not a judgement, and is never
    asked. The flag categories and messages stay the existing templates. (#3825)
    """
    flags: list[HardeningFlag] = []

    for f in pre_filled:
        aid = f.get("assignedId", "")
        answers = (jev_answers or {}).get(aid) or {}
        sink = jev_records.setdefault(aid, {}) if (answers and jev_records is not None) else None

        # Vague root cause
        rc = (f.get("rootCause") or "").lower().strip()
        if not rc:
            flags.append(HardeningFlag(
                assignedId=aid,
                flag="Root cause is empty",
                category="vague-root-cause",
                suggestion="Add a specific root cause referencing the vulnerable code path",
            ))
        else:
            # Doc 8B.1: vague = empty, <10 words, or a weak phrase.
            vague = (any(pat_re.search(rc) for pat_re in _VAGUE_ROOT_CAUSE_RES)
                     and len(rc.split()) < 10)
            vague, rec = _judged(vague, answers, "vagueRootCause", sink)
            if vague:
                flags.append(HardeningFlag(
                    assignedId=aid,
                    flag=f"Root cause is vague: '{f.get('rootCause', '')}'",
                    category="vague-root-cause",
                    suggestion="Specify the exact code path and state transition that causes the issue",
                    jev=rec,
                ))

        # Unquantified impact. The currency/unit literals are word-boundary
        # anchored so a substring match can't mask a genuinely unquantified
        # impact — e.g. "ETH" inside "m**eth**od", "wei" inside "**wei**ght",
        # "token"/"tvl"/"usd" inside longer words (#1784). Digits, "%", and "$"
        # stay bare. ``tokens?`` keeps the common plural.
        impact = (f.get("impact") or "").strip()
        unquantified, rec = False, {}
        if impact:
            unquantified, rec = _judged(not re.search(
                r"\d|%|\$|\b(?:ETH|tokens?|wei|USD|TVL)\b", impact, re.IGNORECASE,
            ), answers, "unquantifiedImpact", sink)
        if unquantified:
            flags.append(HardeningFlag(
                assignedId=aid,
                flag="Impact has no quantified value",
                category="unquantified-impact",
                suggestion="Add concrete dollar/token amounts or percentages to quantify the impact",
                jev=rec,
            ))

        # Missing PoC reference — empty or a bare "see attached"/"see test".
        poc_raw = f.get("poc") or ""
        poc = poc_raw if isinstance(poc_raw, str) else str(poc_raw.get("file", "")) if isinstance(poc_raw, dict) else ""
        poc = poc.strip()
        placeholder, rec = False, {}
        if poc:
            placeholder, rec = _judged(
                poc.lower().rstrip(".") in _PLACEHOLDER_POC, answers, "placeholderPoc", sink)
        if not poc or placeholder:
            flags.append(HardeningFlag(
                assignedId=aid,
                flag="No PoC provided" if not poc else f"PoC is a placeholder: '{poc}'",
                category="missing-poc",
                suggestion="Add inline PoC code or reference to test file",
                jev=rec,
            ))

        # Missing code link
        code = (f.get("affectedCode") or "").strip()
        if not code:
            flags.append(HardeningFlag(
                assignedId=aid,
                flag="No affected code reference",
                category="missing-code-link",
                suggestion="Add file path and function/line reference",
            ))
        else:
            vague_link, rec = _judged(
                ":" not in code and "/" not in code, answers, "vagueCodeLink", sink)
            if vague_link:
                flags.append(HardeningFlag(
                    assignedId=aid,
                    flag="Affected code may lack specific line/function reference",
                    category="missing-code-link",
                    suggestion="Include file:line or file:function() format",
                    jev=rec,
                ))

        # Ambiguous wording
        title = (f.get("title") or "").lower()
        scenario = (f.get("attackScenario") or "").lower()
        combined = f"{title} {scenario} {impact.lower()}"
        hit = next((pat for pat, pat_re in zip(_AMBIGUOUS_PATTERNS, _AMBIGUOUS_RES, strict=True)
                    if pat_re.search(combined)), "")
        ambiguous, rec = _judged(bool(hit), answers, "ambiguousWording", sink)
        if ambiguous:
            flags.append(HardeningFlag(
                assignedId=aid,
                # The rule's quoted phrase when it found one; a model-only flag
                # has no phrase to quote, and invents none. (#3825)
                flag=(f"Ambiguous wording detected: '{hit}'" if hit
                      else "Ambiguous wording detected"),
                category="ambiguous-wording",
                suggestion="Use definitive language: 'the attacker can ...' instead of hedging",
                jev=rec,
            ))

        # Unstated precondition
        scenario_text = (f.get("attackScenario") or "").strip()
        if not scenario_text:
            flags.append(HardeningFlag(
                assignedId=aid,
                flag="No attack scenario / preconditions stated",
                category="unstated-precondition",
                suggestion="Describe the attack path including all preconditions",
            ))

    _log(f"hardening check produced {len(flags)} flags")
    return flags


# ── 8B.2  Finding Completeness Validation ────────────────────────────────

_REQUIRED_FIELDS = [
    ("title", "Title"),
    ("severity", "Severity + justification"),
    ("affectedCode", "Affected code"),
    ("rootCause", "Root cause"),
    ("attackScenario", "Attack scenario"),
    ("impact", "Impact (quantified)"),
    ("poc", "PoC (inline)"),
    ("recommendation", "Recommendation"),
]


def validate_completeness(pre_filled: list[dict]) -> list[CompletenessCheck]:
    """8B.2 — Check 8 required fields per finding."""
    results: list[CompletenessCheck] = []

    for f in pre_filled:
        aid = f.get("assignedId", "")
        missing: list[str] = []

        for field_key, label in _REQUIRED_FIELDS:
            raw = f.get(field_key)
            # A dict poc (PoCInfo) is "present" only if it carries a file/command;
            # str(dict) is always truthy, so the old check could never flag an
            # empty inline PoC as missing. Mirrors the 8B.4 normalization. (#1199)
            if isinstance(raw, dict):
                raw = raw.get("file") or raw.get("command") or ""
            if not str(raw or "").strip():
                missing.append(label)

        results.append(CompletenessCheck(
            assignedId=aid,
            missingFields=missing,
            complete=len(missing) == 0,
        ))

    _log(f"completeness check: {sum(1 for r in results if r.complete)}/{len(results)} complete")
    return results


# ── 8B.3  Packaging Mistake Detection ───────────────────────────────────

_DANGEROUS_RECOMMENDATIONS = [
    "remove the check", "disable the guard", "remove validation",
    "skip the require", "remove the modifier", "delete the assert",
]

# Doc 8B.3: recommendations that blindly *add* a fix ("add nonReentrant",
# "add require amount > 0") without explaining why it is the right fix.
_UNEXPLAINED_FIX_PATTERNS = [
    "add nonreentrant", "add a nonreentrant", "add reentrancyguard",
    "add require", "add a require", "add the require",
    "add onlyowner", "add the modifier", "add a modifier",
    "add a check", "add validation", "use nonreentrant",
]

# Rationale markers — if present, the recommendation explains the fix and is
# not a blind "add X".
_RATIONALE_MARKERS = [
    "because", "since", "to prevent", "so that", "which prevents",
    "in order to", "this ensures", "otherwise", "to avoid", "to ensure",
    "which stops", "prevents the", "guards against", "which guards",
]


def detect_packaging_mistakes(
    pre_filled: list[dict], jev_answers: JevAnswers | None = None,
    jev_records: dict | None = None,
) -> list[PackagingWarning]:
    """8B.3 — Detect 7 common packaging mistakes.

    Same contract as :func:`check_hardening` for *jev_answers*: the judgement
    checks (missing preconditions, impact inflation, bundled issues, a dangerous
    recommendation) follow a Noul over the authored prose when it clears the
    bar, with the rule's verdict as ``heuristicValue``. A word count and an
    empty field stay measurements. (#3825)
    """
    warnings: list[PackagingWarning] = []

    for f in pre_filled:
        aid = f.get("assignedId", "")
        answers = (jev_answers or {}).get(aid) or {}
        sink = jev_records.setdefault(aid, {}) if (answers and jev_records is not None) else None

        # 1. Vague root cause (overlap with hardening, but as packaging mistake)
        rc = (f.get("rootCause") or "").strip()
        if rc and len(rc.split()) < 4:
            warnings.append(PackagingWarning(
                assignedId=aid,
                mistake="vague-root-cause",
                details=f"Root cause too brief ({len(rc.split())} words): '{rc}'",
            ))

        # 2. Missing preconditions
        scenario = (f.get("attackScenario") or "").strip()
        if scenario and (f.get("severity") or "").lower() in ("medium", "low"):
            lacking, rec = _judged(
                "precondition" not in scenario.lower() and "require" not in scenario.lower(),
                answers, "missingPreconditions", sink)
            if lacking:
                warnings.append(PackagingWarning(
                    assignedId=aid,
                    mistake="missing-preconditions",
                    details="Medium/Low finding lacks explicit preconditions in attack scenario",
                    jev=rec,
                ))

        # 3. Impact inflation
        impact = (f.get("impact") or "").strip().lower()
        sev = (f.get("severity") or "").lower()
        if sev in ("low", "informational") and impact:
            inflation_terms = ["all funds", "total loss", "100%", "catastrophic", "critical"]
            term = next((t for t in inflation_terms if t in impact), "")
            inflated, rec = _judged(bool(term), answers, "impactInflation", sink)
            if inflated:
                warnings.append(PackagingWarning(
                    assignedId=aid,
                    mistake="impact-inflation",
                    details=(f"Severity is {sev} but impact claims '{term}'" if term
                             else f"Severity is {sev} but the impact claims more "
                                  f"than that severity supports"),
                    jev=rec,
                ))

        # 4. No PoC
        poc_raw = f.get("poc") or ""
        poc = poc_raw if isinstance(poc_raw, str) else str(poc_raw.get("file", "")) if isinstance(poc_raw, dict) else ""
        poc = poc.strip()
        if not poc:
            sev = (f.get("severity") or "").lower()
            if sev in ("critical", "high"):
                warnings.append(PackagingWarning(
                    assignedId=aid,
                    mistake="no-poc",
                    details=f"{sev.capitalize()} finding without proof of concept",
                ))

        # 5. Bundled unrelated issues
        title = (f.get("title") or "").strip()
        bundled, rec = _judged(
            " and " in title.lower() and title.count(",") >= 2, answers, "bundledIssues", sink)
        if bundled:
            warnings.append(PackagingWarning(
                assignedId=aid,
                mistake="bundled-issues",
                details="Title suggests multiple unrelated issues bundled together",
                jev=rec,
            ))

        # 6. Dangerous recommendation — either removing a control, or blindly
        #    adding a fix without explaining why (doc 8B.3).
        rec_text = (f.get("recommendation") or "").lower()
        removal = next((p for p in _DANGEROUS_RECOMMENDATIONS if p in rec_text), "")
        unexplained = "" if removal else next(
            (p for p in _UNEXPLAINED_FIX_PATTERNS if p in rec_text), "",
        )
        if unexplained and any(m in rec_text for m in _RATIONALE_MARKERS):
            unexplained = ""
        if removal:
            details = f"Recommendation suggests removing security controls: '{removal}'"
        elif unexplained:
            details = (
                f"Recommendation adds a fix ('{unexplained}') without "
                "explaining why it is the correct remedy"
            )
        else:
            # Only a model-only flag reaches this template: the rule matched
            # nothing to quote. (#3825)
            details = ("Recommendation removes a security control or adds a fix "
                       "without explaining why it is the correct remedy")
        dangerous, rec = (_judged(bool(removal or unexplained), answers,
                                  "dangerousRecommendation", sink)
                          if rec_text.strip() else (False, {}))
        if dangerous:
            warnings.append(PackagingWarning(
                assignedId=aid,
                mistake="dangerous-recommendation",
                details=details,
                jev=rec,
            ))

        # 7. Missing code links
        code = (f.get("affectedCode") or "").strip()
        if not code:
            warnings.append(PackagingWarning(
                assignedId=aid,
                mistake="missing-code-links",
                details="No affected code reference provided",
            ))

    _log(f"packaging check produced {len(warnings)} warnings")
    return warnings


#: The glyph itself, built with chr() so the repo's own AI-tell guard does
#: not flag the one checker whose job is to count it.
_EM_DASH = chr(0x2014)

#: A section this small cannot support a density comparison — one em dash in a
#: 40-word heading block is noise, not a skipped pass.
_STYLE_MIN_WORDS = 250

#: How far above the document's own mean a section's em-dash density has to sit
#: before it reads as "the prose pass did not run here". Deliberately generous:
#: the measured failure had one section at 2.7/1000 and every other at 0.0.
_STYLE_OUTLIER_FACTOR = 3.0


def measure_section_style(markdown: str) -> list[SectionStyle]:
    """Split ``report.md`` on ``^## `` and measure each section's em-dash use.

    A coverage signal, not a score. The ste-plain-writing pass was attested and
    never measured, and the way it failed was localised: one section held 200 em
    dashes and every other held 0, in a document reported as fully rewritten. A
    whole-file number cannot see that; a per-section comparison against the
    document's own mean can, and it needs no threshold tuning because the
    baseline is the report itself.

    Never a pass/fail on the linter score. The skill's own measurement found the
    draft that scored −74% read worse than the one that scored −49%, so a score
    target would make the report worse and still not detect a skipped
    section. (#3623)
    """
    text = str(markdown or "")
    if not text.strip():
        return []
    parts = re.split(r"(?m)^(## .*)$", text)
    rows: list[tuple[str, str]] = [("PREAMBLE", parts[0])]
    rows += [
        (parts[i].strip().lstrip("# ").strip(), parts[i + 1])
        for i in range(1, len(parts) - 1, 2)
    ]

    measured: list[SectionStyle] = []
    for name, body in rows:
        words = len(body.split())
        if not words:
            continue
        dashes = body.count(_EM_DASH)
        measured.append(SectionStyle(
            section=name, words=words, emDashes=dashes,
            density=round(dashes * 1000.0 / words, 2),
        ))
    if not measured:
        return []

    total_words = sum(s.words for s in measured)
    total_dashes = sum(s.emDashes for s in measured)
    for s in measured:
        if s.words < _STYLE_MIN_WORDS or not s.emDashes:
            continue
        # Compared against the REST of the document, not the whole. The failure
        # this exists to catch is one section holding every em dash, and such a
        # section drags the whole-document mean up towards its own value — on
        # the measured run the ratio came out at 2.5x when the true contrast
        # was 182/1000 against 0.
        rest_words = total_words - s.words
        rest_dashes = total_dashes - s.emDashes
        rest = (rest_dashes * 1000.0 / rest_words) if rest_words else 0.0
        if not rest_words:
            continue  # a one-section document has nothing to compare against
        # A document with a uniformly high density is a style choice, not a
        # skipped section; only a section that stands out against the rest is
        # evidence.
        if rest > 0 and s.density < rest * _STYLE_OUTLIER_FACTOR:
            continue
        s.outlierNote = (
            f"{s.emDashes} em dash(es) in {s.words} words "
            f"({s.density}/1000) against {round(rest, 2)}/1000 across the rest "
            f"of the report. That is the shape of a prose pass that did not "
            f"reach this section. Coverage, not a score: re-read it, do not "
            f"chase a number"
        )
    return measured


def check_traceability_pocs(authored_report: dict | None) -> list[PackagingWarning]:
    """8B.3b — no traceability row may name an unimplemented scaffold as a PoC.

    The ship-gate #3614 got past. 8A's ``_poc_to_text`` honoured #3532's
    scaffold guard and 8C's ``build_traceability`` did not, so 57 of 57 rows on
    one run named an ``Exploit_CAND_*.t.sol.scaffold`` as that finding's proof
    while the finding bodies — correctly — carried no PoC at all. Nothing
    compared the two, in this phase or in ``validate``.

    Reads the authored ``report.json``, which 8B already receives, so a re-run
    after 8C catches a stale traceability table before the report ships.
    """
    from audit_core.phases.p8_reporting.automated_report_prep import (
        is_scaffold_poc,
    )

    warnings: list[PackagingWarning] = []
    for row in ((authored_report or {}).get("traceability") or []):
        if not isinstance(row, dict):
            continue
        named = next(
            (str(row.get(k) or "") for k in ("pocFile", "pocCommand")
             if str(row.get(k) or "") and is_scaffold_poc(str(row.get(k) or ""))),
            "",
        )
        if named:
            warnings.append(PackagingWarning(
                assignedId=str(row.get("findingId") or ""),
                mistake="scaffold-poc-in-traceability",
                details=(
                    f"Traceability names an unimplemented PoC scaffold "
                    f"({named}) as this finding's proof. A scaffold is a "
                    f"reservation, not evidence"
                ),
            ))
    if warnings:
        _log(
            f"WARNING: {len(warnings)} traceability row(s) name an "
            f"unimplemented scaffold as a PoC"
        )
    return warnings


# ── 8B.4  Platform Compliance Check ─────────────────────────────────────

# Each requirement is ``(field_key, message, high_critical_only)``. The
# ``high_critical_only`` flag gates the requirement to High/Critical findings
# via an explicit boolean rather than sniffing the human-readable message for
# the literal "High/Critical" — rewording a message no longer silently changes
# severity gating (#1784).
_PLATFORM_REQUIREMENTS: dict[str, list[tuple[str, str, bool]]] = {
    "code4rena": [
        ("poc", "Code4rena requires inline PoC for High/Critical findings", True),
        ("rootCause", "Code4rena requires explicit root cause", False),
        ("impact", "Code4rena requires quantified impact", False),
        ("recommendation", "Code4rena requires explicit recommendation", False),
    ],
    "c4": [
        ("poc", "Code4rena requires inline PoC for High/Critical findings", True),
        ("rootCause", "Code4rena requires explicit root cause", False),
        ("impact", "Code4rena requires quantified impact", False),
        ("recommendation", "Code4rena requires explicit recommendation", False),
    ],
    "cantina": [
        ("poc", "Cantina requires PoC for High/Critical findings", True),
        ("rootCause", "Cantina requires root cause analysis", False),
        ("impact", "Cantina requires impact quantification", False),
    ],
    "sherlock": [
        ("rootCause", "Sherlock requires root cause", False),
        ("attackScenario", "Sherlock requires detailed attack scenario", False),
        ("poc", "Sherlock strongly recommends PoC", False),
    ],
    "immunefi": [
        ("impact", "Immunefi requires impact-first format with quantified damage", False),
        ("poc", "Immunefi requires working PoC", False),
        ("affectedCode", "Immunefi requires affected code reference", False),
    ],
    # CodeHawks and Hats had 8A report templates (#1209) and 8C format handling
    # but no 8B rubric, so `requirements` was empty and every finding — a High
    # with no PoC, no root cause, no impact and no recommendation included —
    # was reported `compliant: true`. (#2204)
    "codehawks": [
        ("poc", "CodeHawks requires a PoC for High/Critical findings", True),
        ("rootCause", "CodeHawks requires explicit root cause", False),
        ("impact", "CodeHawks requires quantified impact", False),
        ("recommendation", "CodeHawks requires explicit recommendation", False),
    ],
    "hats": [
        ("rootCause", "Hats requires explicit root cause", False),
        ("impact", "Hats requires quantified impact", False),
        ("recommendation", "Hats requires explicit recommendation", False),
    ],
    "private": [
        ("rootCause", "Private audit reports require root cause", False),
        ("recommendation", "Private audit reports require actionable recommendation", False),
    ],
}


def check_platform_compliance(
    pre_filled: list[dict],
    scope: dict,
) -> list[PlatformComplianceCheck]:
    """8B.4 — Validate per-platform requirements."""
    # Shared resolver: a truthy non-dict `scope["engagement"]` used to raise
    # here, taking down report-validation *after* 8A had already succeeded with
    # the very same scope. (#1781, #2195)
    platform = resolve_platform(scope)
    requirements = _PLATFORM_REQUIREMENTS.get(platform, [])
    # A platform 8A knows (it has its own report template) but 8B has no rubric
    # for must not read as a clean pass — same "absence isn't a pass" principle
    # as the coverage-limitations work. (#2204)
    unrubriced = is_known_platform(platform) and not requirements

    results: list[PlatformComplianceCheck] = []

    for f in pre_filled:
        aid = f.get("assignedId", "")
        sev = (f.get("severity") or "").lower()
        issues: list[str] = []

        for field_key, msg, high_critical_only in requirements:
            raw = f.get(field_key)
            if isinstance(raw, dict):
                # poc is a PoCInfo dict; use its file/command as the value.
                raw = raw.get("file") or raw.get("command") or ""
            val = str(raw or "").strip()
            if not val:
                # Some requirements only apply to High/Critical findings.
                if high_critical_only and sev not in ("high", "critical"):
                    continue
                issues.append(msg)

        if unrubriced:
            issues.append(
                f"No {platform} compliance rubric is encoded (8B): this finding "
                f"was NOT checked against platform requirements. Absence of "
                f"issues is not a pass"
            )

        results.append(PlatformComplianceCheck(
            assignedId=aid,
            compliant=len(issues) == 0,
            issues=issues,
        ))

    if unrubriced:
        _log(
            f"platform '{platform}' has a report template but no 8B compliance "
            f"rubric, so findings are flagged unchecked rather than compliant"
        )
    elif not requirements:
        _log(f"no platform-specific requirements for '{platform or 'unknown'}'")
    else:
        compliant_count = sum(1 for r in results if r.compliant)
        _log(f"platform compliance ({platform}): {compliant_count}/{len(results)} compliant")

    return results


# ── 8B.5  Dispute Pre-Preparation ───────────────────────────────────────

_DISPUTE_PATTERNS: dict[str, dict[str, list[str]]] = {
    "privileged-actor": {
        "triggers": ["admin", "owner", "governance", "privileged", "multisig", "timelock"],
        "counterarguments": [
            "Admin/owner actions are trusted by design",
            "Protocol has documented trust assumptions for privileged roles",
            "Timelock provides sufficient mitigation",
        ],
        "rebuttals": [
            "The privileged role can be compromised via key theft or social engineering",
            "Trust assumptions are not documented in the codebase",
            "Users cannot react to malicious admin action within timelock period",
        ],
    },
    "rounding": {
        # Triggers are matched whole-word (see _trigger_matches), so the former
        # "truncat" stem is spelled out as its real inflections rather than
        # relying on substring matching. The matcher's optional plural suffix does
        # not cover the "-ing" inflection, so "truncating" is listed too. (#1784)
        "triggers": [
            "rounding", "precision", "truncate", "truncated", "truncates",
            "truncation", "truncating", "round down", "round up", "wei",
        ],
        "counterarguments": [
            "Rounding error is negligible in practice",
            "Loss is bounded to dust amounts per transaction",
            "Standard Solidity integer division behavior",
        ],
        "rebuttals": [
            "Rounding compounds across multiple operations, accumulating to significant loss",
            "Attacker can amplify rounding via repeated small transactions",
            "Loss scales linearly with TVL making it material at scale",
        ],
    },
    "dos": {
        "triggers": ["denial of service", "dos", "block gas", "griefing", "revert", "stuck"],
        "counterarguments": [
            "DoS is temporary and self-resolves",
            "Attack cost exceeds benefit",
            "Alternative execution paths exist",
        ],
        "rebuttals": [
            "DoS during time-sensitive operations (liquidation, oracle update) causes fund loss",
            "Attack cost is minimal compared to blocked value",
            "No documented alternative path for affected users",
        ],
    },
    "oracle": {
        "triggers": ["oracle", "price feed", "chainlink", "twap", "stale price"],
        "counterarguments": [
            "Oracle manipulation requires large capital",
            "TWAP provides sufficient manipulation resistance",
            "Oracle provider handles liveness",
        ],
        "rebuttals": [
            "Flash loan eliminates capital requirement for manipulation",
            "TWAP window is too short for the pool's liquidity depth",
            "No fallback oracle or staleness check in the contract",
        ],
    },
    "reentrancy": {
        "triggers": ["reentrancy", "reentrant", "callback", "hook", "external call"],
        "counterarguments": [
            "Function follows checks-effects-interactions",
            "ReentrancyGuard modifier is applied",
            "No state is read after external call",
        ],
        "rebuttals": [
            "Cross-function reentrancy bypasses single-function CEI pattern",
            "Read-only reentrancy via view functions exposes stale state",
            "State in separate contract is not protected by the guard",
        ],
    },
    "design-issue": {
        "triggers": ["design", "architecture", "by design", "intended", "expected behavior"],
        "counterarguments": [
            "Behavior is documented and intended",
            "Design tradeoff was acknowledged by the team",
            "Users are expected to understand the mechanism",
        ],
        "rebuttals": [
            "Design leads to user fund loss which is a vulnerability regardless of intent",
            "No documentation warns users of this behavior",
            "Reasonable user cannot be expected to understand the risk",
        ],
    },
}


def _threat_model_entries(threat_model: dict) -> list[str]:
    """Flatten trust boundaries + environment assumptions to lowercased blobs.

    TrustBoundary has no ``description``; its substance is in
    ``crossingData`` / ``validation`` / ``assumptions``. ThreatModel exposes
    ``environmentAssumptions`` (each an ``EnvironmentAssumption`` with an
    ``.assumption`` field), not ``assumptions`` / ``.text``.
    """
    entries: list[str] = []
    for tb in threat_model.get("trustBoundaries") or []:
        if isinstance(tb, str):
            entries.append(tb)
        elif isinstance(tb, dict):
            parts = [tb.get("name") or ""]
            for key in ("crossingData", "validation", "assumptions"):
                v = tb.get(key)
                if isinstance(v, list):
                    parts.append(" ".join(str(x) for x in v))
                elif v:
                    parts.append(str(v))
            entries.append(" ".join(p for p in parts if p))
    for a in threat_model.get("environmentAssumptions") or []:
        if isinstance(a, str):
            entries.append(a)
        elif isinstance(a, dict):
            entries.append(a.get("assumption") or "")
    return [e.lower() for e in entries if e and e.strip()]


def _relevant_threat_text(finding_text: str, entries: list[str]) -> str:
    """Return only threat entries sharing a significant token with the finding.

    Appending the audit-global threat model to every finding makes any trigger
    word anywhere fire privileged-actor rebuttals on all findings. Scoping to
    entries that share a ≥5-char token with the finding keeps dispute prep
    per-finding instead of indiscriminate boilerplate.
    """
    ftoks = {w for w in re.split(r"\W+", finding_text) if len(w) >= 5}
    if not ftoks:
        return ""
    hits = [
        e for e in entries
        if ftoks & {w for w in re.split(r"\W+", e) if len(w) >= 5}
    ]
    return " ".join(hits)


_TRIGGER_RE_CACHE: dict[str, re.Pattern[str]] = {}


def _trigger_matches(trigger: str, text: str) -> bool:
    r"""Whole-word (``\b``-anchored) match of a dispute trigger in *text*.

    Bare substring matching over-attached counterarguments — the ``dos`` trigger
    fired inside any word containing "dos", ``owner`` inside "ownership",
    ``hook`` inside "hooked" (#1784). Anchoring each trigger on word boundaries
    keeps dispute prep scoped to findings that actually reference the pattern.
    Multi-word triggers (e.g. "round down") match verbatim between boundaries.

    An optional plural suffix (``(?:e?s)?``) is tolerated so inflected references
    the old substring match caught still fire — "oracles", "callbacks",
    "external calls", "reverts", "owners" — while the trailing ``\b`` still keeps
    "ownership"/"hooked"/"kudos" from matching (the boundary after the optional
    suffix rejects them). It does NOT cover the "-ing"/"-ed" inflections, so a
    trigger needing those spells them out explicitly.
    """
    pat = _TRIGGER_RE_CACHE.get(trigger)
    if pat is None:
        pat = re.compile(rf"\b{re.escape(trigger)}(?:e?s)?\b")
        _TRIGGER_RE_CACHE[trigger] = pat
    return pat.search(text) is not None


def _dispute_contexts(
    pre_filled: list[dict],
    triaged_findings: dict,
    threat_model: dict | None,
    id_map: dict[str, str] | None,
) -> list[tuple[str, str, str, dict]]:
    """``(assignedId, combined text, relevant threat text, triaged row)`` per finding.

    The text the dispute triggers are matched against, and the state the
    typed dispute questions are asked about, built once so the two cannot see
    different findings. (#3830)
    """
    # Build lookup from triaged findings keyed by their real id.
    triaged_map: dict[str, dict] = {}
    for f in triaged_findings.get("findings") or []:
        fid = f.get("id") or f.get("findingId") or ""
        if fid:
            triaged_map[fid] = f

    id_map = id_map or {}
    tm_entries = _threat_model_entries(threat_model) if threat_model else []

    out: list[tuple[str, str, str, dict]] = []
    for f in pre_filled:
        aid = f.get("assignedId", "")

        # Combine text fields to match dispute patterns
        combined = " ".join([
            (f.get("title") or ""),
            (f.get("rootCause") or ""),
            (f.get("attackScenario") or ""),
            (f.get("impact") or ""),
        ]).lower()

        # Also check triaged finding fields. Prefer the upstream findingId
        # carried on the pre-filled record (#1281); fall back to re-deriving via
        # id_map (then aid) for legacy records that lack it.
        resolved = f.get("findingId") or id_map.get(aid, aid)
        triaged = triaged_map.get(resolved, {})
        combined += " " + (triaged.get("designVsImpl") or "").lower()
        # TriagedFinding.conditions is a str (tolerate a list defensively).
        cond = triaged.get("conditions")
        if isinstance(cond, list):
            cond = " ".join(str(c) for c in cond)
        combined += " " + (cond or "").lower()

        # Include only the threat-model context relevant to THIS finding.
        rel = ""
        if tm_entries:
            rel = _relevant_threat_text(combined, tm_entries)
            if rel:
                combined += " " + rel
        out.append((aid, combined, rel, triaged))
    return out


def prepare_dispute_material(
    pre_filled: list[dict],
    triaged_findings: dict,
    threat_model: dict | None = None,
    id_map: dict[str, str] | None = None,
    jev_answers: JevAnswers | None = None,
) -> list[DisputePrep]:
    """8B.5 — Pre-generate counterarguments and rebuttal templates.

    Each pre-filled finding now carries its upstream ``findingId`` (e.g.
    ``VF-001``), so the triaged cross-reference joins on it directly (#1281).
    *id_map* — resolving a report ``assignedId`` (e.g. ``H-01``) back to the
    triaged finding ``id`` — remains a backward-compatible fallback for legacy
    pre-filled records that predate the carried id (root cause of #1201).

    A category is selected by a whole-word trigger, which says the word is
    present and not that the objection applies. With *jev_answers* (the typed
    model on, :func:`jev_p8.ask_dispute_categories`), each category follows a
    Noul "could a judge reasonably dispute this as <category>?" when it clears
    the bar, with the trigger verdict kept as ``heuristicValue`` on the
    ``DisputePrep``. The counterargument and rebuttal text stays canned. (#3830)
    """
    results: list[DisputePrep] = []

    for aid, combined, _rel, _triaged in _dispute_contexts(
            pre_filled, triaged_findings, threat_model, id_map):
        answers = (jev_answers or {}).get(aid) or {}
        counterargs: list[str] = []
        rebuttals: list[str] = []
        records: dict[str, dict] = {}

        for pattern_name, info in _DISPUTE_PATTERNS.items():
            triggered = any(_trigger_matches(t, combined) for t in info["triggers"])
            triggered, rec = _judged(triggered, answers, pattern_name)
            if rec:
                records[pattern_name] = rec
            if triggered:
                counterargs.extend(info["counterarguments"])
                rebuttals.extend(info["rebuttals"])

        # Deduplicate while preserving order
        seen_c: set[str] = set()
        unique_counter: list[str] = []
        for c in counterargs:
            if c not in seen_c:
                unique_counter.append(c)
                seen_c.add(c)

        seen_r: set[str] = set()
        unique_rebut: list[str] = []
        for r in rebuttals:
            if r not in seen_r:
                unique_rebut.append(r)
                seen_r.add(r)

        results.append(DisputePrep(
            assignedId=aid,
            likelyCounterarguments=unique_counter,
            rebuttalTemplates=unique_rebut,
            jev={"categories": records} if records else {},
        ))

    _log(f"dispute prep generated for {len(results)} findings")
    return results


# ── Orchestrator ─────────────────────────────────────────────────────────


def _findings_to_validate(
    report_prep: dict, authored_report: dict | None,
) -> list[dict]:
    """The findings 8B should check: the authored report if 8C has run. (#3274)

    ``report-prep.json``'s ``preFilled`` is the *pre-authoring* skeleton — its
    prose fields are blank by construction. Validating it once the report is
    written reports every finding as missing Root cause / Attack scenario /
    Impact / Recommendation no matter how complete the report actually is: an
    alarm that always fires, and therefore one that can never flag a real gap.
    (Observed on a run where every one of 85 findings was reported incomplete
    and non-compliant while the authored report carried all four fields.)

    8B is documented to run *after* 8C, so prefer ``report.json`` when it has
    findings and fall back to the skeleton otherwise. Authored findings key
    their report id as ``id``; the checks below read ``assignedId``, so it is
    mirrored across rather than left blank.

    The two carry *different* fields, so the authored report is layered **over**
    the skeleton rather than replacing it: 8C authors the prose
    (description/impact/attackScenario/recommendation) but has no ``rootCause``
    in its schema, while 8A pre-fills ``rootCause`` (rejoined from the Phase-6C
    author fields) and ``affectedCode``. Returning the authored finding alone
    therefore dropped every structured field 8C cannot write, and 8B flagged
    "Root cause is empty" on a report whose root causes were fully authored one
    phase upstream. A non-empty authored value always wins. (#3274)
    """
    authored = [
        f for f in ((authored_report or {}).get("findings") or [])
        if isinstance(f, dict)
    ]
    skeleton = [f for f in (report_prep.get("preFilled") or []) if isinstance(f, dict)]
    if not authored:
        return skeleton

    by_id: dict[str, dict] = {}
    for f in skeleton:
        key = str(f.get("assignedId") or f.get("id") or "").strip()
        if key:
            by_id.setdefault(key, f)

    merged: list[dict] = []
    for f in authored:
        aid = str(f.get("assignedId") or f.get("id") or "").strip()
        base = by_id.get(aid, {})
        # Skeleton first, authored on top — but only where the authored value is
        # actually populated, so an empty prose field never blanks a pre-fill.
        row = {**base}
        row.update({k: v for k, v in f.items() if str(v or "").strip()})
        row["assignedId"] = aid
        merged.append(row)
    return merged


def _read_report_markdown(output_dir: Path | None) -> str:
    """``report.md`` as text, or ``""`` when 8C has not written it yet. (#3623)"""
    if output_dir is None:
        return ""
    try:
        return (Path(output_dir) / "report.md").read_text(errors="replace")
    except OSError:
        return ""


def run_semi_automated_report_validation(
    repo: Path,
    report_prep: dict,
    triaged_findings: dict,
    scope: dict,
    threat_model: dict | None = None,
    *,
    output_dir: Path | None = None,
    authored_report: dict | None = None,
) -> ReportValidation:
    """Phase 8B orchestrator — run all semi-automated report validation."""
    _log("starting semi-automated report validation")

    pre_filled: list[dict] = _findings_to_validate(report_prep, authored_report)

    # One typed request per finding carrying every prose check 8B.1 and 8B.3
    # judge, asked only when the model is on. Off, this is None and both
    # steps run the rules they ran before. (#3825)
    prose_answers: dict | None = None
    if jev.enabled():
        prose_answers = ask_prose_checks(pre_filled, output_dir=output_dir) or None

    # 8B.1
    _log("── 8B.1 Report Hardening Checks ──")
    prose_records: dict[str, dict] = {}
    hardening = check_hardening(pre_filled, prose_answers, prose_records)

    # 8B.2
    _log("── 8B.2 Finding Completeness Validation ──")
    completeness = validate_completeness(pre_filled)

    # 8B.3
    _log("── 8B.3 Packaging Mistake Detection ──")
    packaging = detect_packaging_mistakes(pre_filled, prose_answers, prose_records)
    packaging += check_traceability_pocs(authored_report)

    # 8B.4
    _log("── 8B.4 Platform Compliance Check ──")
    compliance = check_platform_compliance(pre_filled, scope)

    # 8B.5 — resolve report assignedId → triaged findingId so the triaged
    # cross-reference (designVsImpl / conditions) actually joins.
    _log("── 8B.5 Dispute Pre-Preparation ──")
    id_map = {
        m.get("assignedId", ""): m.get("findingId", "")
        for m in (report_prep.get("findingIds") or [])
        if isinstance(m, dict) and m.get("assignedId") and m.get("findingId")
    }
    dispute_answers: dict | None = None
    if jev.enabled():
        # The finding, the threat-model entries relevant to it and the platform:
        # the state a judge's objection depends on. (#3830)
        platform = resolve_platform(scope)
        by_aid = {str(f.get("assignedId") or ""): f for f in pre_filled}
        dispute_answers = ask_dispute_categories(
            [(aid, {**by_aid.get(aid, {}),
                    **{k: tri.get(k) for k in ("designVsImpl", "conditions") if tri.get(k)}},
              rel, platform)
             for aid, _c, rel, tri in _dispute_contexts(
                 pre_filled, triaged_findings, threat_model or {}, id_map)],
            output_dir=output_dir) or None
    disputes = prepare_dispute_material(
        pre_filled, triaged_findings, threat_model or {}, id_map=id_map,
        jev_answers=dispute_answers,
    )

    # 8B.6 — prose coverage. `report.md` is written by 8C, so this measures
    # nothing on the first pass through and everything on a re-run, which is
    # the pass where a skipped section would otherwise ship. (#3623)
    _log("── 8B.6 Prose Coverage ──")
    style = measure_section_style(_read_report_markdown(output_dir))
    outliers = [s for s in style if s.outlierNote]
    if outliers:
        _log(
            f"WARNING: {len(outliers)} section(s) of report.md carry an em-dash "
            f"density far above the document's own mean: "
            + ", ".join(f"{s.section} ({s.density}/1000)" for s in outliers)
            + ". The ste-plain-writing pass may not have reached them"
        )
    elif style:
        _log(f"prose coverage measured across {len(style)} section(s); "
             f"no section stands out against the report's own mean")

    # Every prose-check answer, including those that cleared a rule's flag: a
    # suppressed flag has no row to carry its record, and an answer that changed
    # the output must still be on the artefact. (#3825)
    checks = prose_records

    result = ReportValidation(
        hardeningFlags=hardening,
        completenessChecks=completeness,
        packagingWarnings=packaging,
        platformCompliance=compliance,
        disputePrep=disputes,
        styleCoverage=style,
        jev={"checks": {k: v for k, v in checks.items() if v}}
        if any(checks.values()) else {},
    )

    if output_dir:
        save_raw(
            output_dir, "report-validation-summary",
            json.dumps(result.to_dict(), indent=2),
        )

    _log("semi-automated report validation complete")
    return result
