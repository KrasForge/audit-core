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
from collections.abc import Callable, Mapping
from pathlib import Path

from audit_core import jev, severity_rubrics
from audit_core.confidence import compute_confidence
from audit_core.dedup import locus_fingerprint
from audit_core.exploit_chaining import rich_tokens
from audit_core.jev import JevResult
from audit_core.known_issues import build_known_issue_store
from audit_core.models import (
    ConfidenceScore,
    DuplicateLikelihood,
    PlatformRubric,
    SeverityPrep,
    SeverityPrepFinding,
)
from audit_core.phases.p7_severity_triage import jev_p7
from audit_core.phases.p7_severity_triage.threat_context import (
    _SEV_RANK,
    build_threat_context,
    finding_threat_signals,
    max_severity,
)
from audit_core.runner import log, save_raw
from audit_core.validation_gate import unproven_pack_row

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
    # "attacker" and "user" are NOT evidence of permissionlessness — they are
    # the generic words for whoever mounts the attack, and p6's `_extract_actor`
    # DEFAULTS to "attacker". Treating them as permissionless meant every
    # finding with no identified actor was reported as reachable by anyone,
    # which is the severity-inflating direction and defeated every rubric that
    # caps role-gated findings.
    (["anyone", "permissionless", "untrusted", "unprivileged"], "permissionless"),
]

_SCOPE_PROTOCOL_WIDE = frozenset({
    "theft", "insolvency", "permanent-freeze", "governance-capture", "replay",
})


def _has_real_poc(finding: dict) -> bool:
    """True only if the finding carries an actual PoC.

    ``ValidatedFinding.poc`` is a ``PoCInfo`` dataclass that serialises to a
    non-empty dict ``{"file": "", "command": "", "expectedOutput": ""}`` even
    when empty, so a bare ``bool(poc)`` is always True. Check the contents.
    """
    poc = finding.get("poc")
    if isinstance(poc, dict):
        # An unimplemented scaffold is not a PoC. It used to satisfy this by
        # having a `file`, so a finding that had never been demonstrated scored
        # the PoC signal and reached the report claiming one. (#3487)
        if poc.get("scaffold"):
            return False
        return bool(poc.get("file") or poc.get("command"))
    return bool(poc)


# Failing p5 test-run verdicts that mean "the exploit fired" (used when a
# producer records the reproduction on a testRun rather than a violation entry).
_REPRODUCED_RUN_RESULTS = frozenset({
    "fail", "failed", "violated", "violation", "broken", "counterexample",
})


def _reproduced_finding_ids(test_results: dict | None) -> set[str]:
    """Finding ids that p5 dynamic analysis objectively reproduced.

    ``test-results.json`` records a p5 *violation* — a safety invariant that was
    broken, i.e. the exploit fires — tagged with the originating ``findingId``
    (:class:`~audit_core.models.Violation`). A finding whose id appears here has
    an exploit p5 *actually* reproduced: objective corroboration for
    ``hasPoc`` / ``realistic`` independent of the finding's own PoC prose.

    Returns an empty set when ``test-results.json`` is empty/absent (p5 did not
    run) so callers degrade gracefully to the intrinsic PoC signal instead of
    downgrading findings merely because no dynamic run happened. (#1263)
    """
    if not isinstance(test_results, dict):
        return set()
    ids: set[str] = set()
    for v in test_results.get("violations") or []:
        if isinstance(v, dict):
            fid = str(v.get("findingId") or "").strip()
            if fid:
                ids.add(fid)
    # Some producers attach the reproduction to a failing test run rather than a
    # dedicated violation entry; honour a finding-tagged failing run too.
    for run in test_results.get("testRuns") or []:
        if not isinstance(run, dict):
            continue
        fid = str(run.get("findingId") or "").strip()
        result = str(run.get("result") or "").strip().lower()
        if fid and result in _REPRODUCED_RUN_RESULTS:
            ids.add(fid)
    return ids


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

    # The attack scenario names the actor far more often than `requiredActor` is
    # populated — a manually-recorded finding usually has no actor field at all.
    # Reading it here is what stops a role-gated finding from resolving to
    # `permissionless` purely because the metadata was thin.
    prose = " ".join(str(finding.get(k) or "") for k in
                     ("attackScenario", "description", "rootCause", "impact")).lower()
    if prose:
        # A negated claim ("NOT permissionless on this deployment") must not
        # read as the positive one.
        for m in re.finditer(r"permissionless|unprivileged", prose):
            if not re.search(r"\bnot\b|n't|\bnever\b",
                             prose[max(0, m.start() - 24):m.start()]):
                return "permissionless"
        # NOT inferring `privileged` from prose. A description saying
        # "attacker-controlled extraData drives a PRIVILEGED path" is about
        # where the input FLOWS, not about who the attacker has to be — the
        # attacker there is anonymous. Keying on the noun clamped a legitimate
        # Code4rena High (Karak H-01) down to Medium. `privileged` must come
        # from an explicit actor signal (requiredActor / privilegeFlag /
        # actorTrustLevel), which the loop above already handles.

    # `permissionless` was the fallback for a finding with NO access signal at
    # all, which is the severity-INFLATING direction: an unknown actor was
    # reported as "anyone can do this", and every platform rubric that caps
    # role-gated findings then failed to fire. Absence of evidence is not
    # evidence of permissionlessness. (empty != clean)
    return "unknown"


def _explicit_access(finding: dict) -> bool:
    """Whether an upstream agent set the access level outright."""
    trust = (finding.get("actorTrustLevel") or "").lower()
    priv = (finding.get("privilegeFlag") or "").lower()
    return priv in ("trusted", "untrusted") or trust in ("trusted", "restricted-trusted")


def _jev_access_level(finding: dict, heuristic: str, res: JevResult, jrec: dict) -> str:
    """Row 7.2: a confident Choice replaces the keyword guess. (#3727)

    The keyword list reads the prose, and the access level it guesses drives
    every platform cap and the trusted-role ceiling. The Choice reads the
    function's guards. It replaces the guess only above the confidence bar and
    never replaces an access level an upstream agent set outright
    (``privilegeFlag`` / ``actorTrustLevel``). A low-confidence answer, or a
    confident ``unknown``, leaves the keyword value: it never becomes
    ``permissionless`` by being the more probable option.
    """
    label, a = jev_p7.pick_label(res, "accessLevel")
    if a is None:
        return heuristic
    jrec["accessLevel"] = a.record(heuristicValue=heuristic)
    if label and not _explicit_access(finding):
        return label
    return heuristic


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


def _title_case_severity(sev: str) -> str:
    """Normalise a severity label to the Title case 7A uses ("high" → "High")."""
    return (sev or "").strip().capitalize()


#: `sourcePhase` values p6 assigns to records that are LEADS, not findings: a
#: p4 suspicious site (`4S`, whose `sourceId` is a file path shared across
#: records, explicitly documented as "NOT an identity") and a p5 violation
#: promoted from an invariant with no finding behind it (`5.x` with an empty
#: `sourceId`). Both promotions are deliberate and worth carrying. Grading them
#: is not. (#3448)
_LEAD_SOURCE_PHASES: frozenset[str] = frozenset({"4s", "5.x"})

#: What makes a record gradeable: SOME statement of what the bug is. A lead's
#: entire content is an identifier or a prose blob crammed into `title`.
_SUBSTANCE_FIELDS: tuple[str, ...] = (
    "classification", "suggestedClassification", "rootCause", "impact",
    "invariantViolated", "severity",
)


def is_gradeable(finding: dict) -> bool:
    """Whether *finding* is a finding to grade, or a lead to carry. (#3448)

    18 of 101 records p7 graded were p4 suspicious sites and bare p5 invariant
    names -- one whose entire content was the 16-character string
    `ibRatioNeverZero`, another with 2,589 characters of prose in `title` and
    nothing in `rootCause`. With `classification` empty they all took the
    `("", "")` impact default, 7B defaulted every blank to Medium, and they
    landed in `triaged-findings.json` indistinguishable from the 83 real
    findings -- a 22% inflation of the headline count made of leads.

    Only a record from a lead-shaped source with NO substance is held back: a
    hand-authored p5 finding with a real root cause is graded like any other.
    """
    phase = str(finding.get("sourcePhase") or "").strip().lower()
    if phase not in _LEAD_SOURCE_PHASES:
        return True
    return any(str(finding.get(k) or "").strip() for k in _SUBSTANCE_FIELDS)


def upstream_severity(finding: dict) -> str:
    """The severity the finding arrived with, title-cased, or ``""``. (#3442)"""
    for key in ("severity", "finalSeverity", "assignedSeverity"):
        value = finding.get(key)
        if isinstance(value, str) and value.strip():
            return _title_case_severity(value.strip())
    return ""


def categorise_impact(
    findings: list[dict],
    threat_model: dict | None = None,
    limitations: list[str] | None = None,
    not_graded: list[dict] | None = None,
    jev_answers: Mapping[str, JevResult] | None = None,
) -> list[SeverityPrepFinding]:
    """7A.1 — Map each finding's classification to impact category + typical severity.

    ``threat_model`` (optional) feeds an IMPACT FLOOR: a finding that violates an
    unenforced fund-loss assumption or crosses a critical trust boundary is worth
    at least that severity under the threat model, so ``typicalSeverity`` is raised
    to the floor — impact is calibrated from the value/actor the finding puts at
    risk, not anchored to whether a PoC was authored. Absent a threat model the
    floor is empty and behaviour is unchanged. (#1964, #1273)

    ``jev_answers`` (finding id to the typed model's 7A answers, empty when the
    model is off) fills a blank or unmapped impact category (7.1), replaces the
    access-level and scope keyword guesses when confident (7.2, 7.3), and joins
    the threat model by one Noul per item (7.5). Each answer sits beside the
    heuristic value it replaced, under the record's ``jev`` key. (#3719)
    """
    results: list[SeverityPrepFinding] = []
    threat_ctx = build_threat_context(threat_model)
    unmapped: set[str] = set()
    leads: list[str] = []

    for finding in findings:
        # A suspicious site or a bare invariant name is a lead, not a finding.
        # Grading them inflated the headline count by 22% with records whose
        # entire content was an identifier. Carried, counted, not graded. (#3448)
        if not is_gradeable(finding):
            lead_id = str(finding.get("id") or finding.get("candidateId") or "")
            leads.append(lead_id)
            # The COMPLETE set, on the artefact, so the decision survives the
            # phase boundary. The prose note below truncates at 8 and is for a
            # human. (#3609)
            if not_graded is not None:
                not_graded.append({
                    "id": lead_id,
                    "reason": (
                        f"lead-shaped source "
                        f"({finding.get('sourcePhase') or 'unknown'}) with no "
                        f"classification, root cause or impact to grade"),
                })
            continue
        classification = (finding.get("classification") or
                          finding.get("suggestedClassification") or "").lower().strip()

        impact_cat, typical_sev = _CLASSIFICATION_TO_IMPACT.get(
            classification, ("", ""),
        )
        # A classification outside the table is a table GAP, not a finding with
        # no impact. It used to produce a silent `("", "")`, and downstream a
        # blank typicalSeverity becomes a Medium by default in 7B. (#3442)
        if classification and classification not in _CLASSIFICATION_TO_IMPACT:
            unmapped.add(classification)

        fid = str(finding.get("id") or finding.get("candidateId") or "")
        res = (jev_answers or {}).get(fid)
        jrec: dict = {}
        # 7.1: the lookup missed, so the category was going to be blank and 7B
        # was going to call it a Medium. A confident Choice over the same 13
        # categories fills it, and the typical severity is still read from the
        # deterministic table. A mapped classification never consults it.
        # (#3724)
        if res and classification not in _CLASSIFICATION_TO_IMPACT:
            picked, a = jev_p7.pick_label(res, "impactCategory")
            if a is not None:
                jrec["impactCategory"] = a.record(heuristicValue=impact_cat)
            if picked in _CLASSIFICATION_TO_IMPACT:
                impact_cat, typical_sev = _CLASSIFICATION_TO_IMPACT[picked]
                classification = picked

        # The severity the finding ARRIVED with is the most considered signal
        # available at this point, and 7A never read it: it re-derived severity
        # from `classification` alone, so an upstream grade was discarded and a
        # blank or unmapped classification emitted nothing at all. 30 of 101
        # findings therefore reached 7B blank, where `suggest_severity` defaults
        # a blank to Medium -- promoting three the p6 lead had graded
        # Informational, one of them titled "REFUTED reentry path". The upstream
        # grade SEEDS the value; the classification table is the prior for a
        # finding that arrived without one, and the rules below (privileged
        # theft, the threat-model floor) still adjust from there. (#3442)
        upstream = upstream_severity(finding)
        if upstream:
            typical_sev = upstream

        access_level = _infer_access_level(finding)
        if res:
            access_level = _jev_access_level(finding, access_level, res, jrec)

        # Privileged theft is lower severity
        if classification == "theft" and access_level == "privileged":
            impact_cat = "User fund theft (privileged)"
            typical_sev = "Medium"

        scope = _infer_scope(classification, finding)
        if res:
            label, a = jev_p7.pick_label(res, "scope")
            if a is not None:
                jrec["scope"] = a.record(heuristicValue=scope)
            if label:
                scope = label

        # Impact floor from the threat model — raise the typical severity to what
        # the finding can cost, never lower it. (#1964)
        sig = finding_threat_signals(finding, threat_ctx)
        if res:
            sig, join = jev_p7.threat_signals(finding, threat_ctx, res, sig)
            if join.get("items"):
                jrec["threatJoin"] = join
        floor = sig.impact_floor
        if floor:
            typical_sev = _title_case_severity(
                max_severity(typical_sev or "", floor)
            )

        spf = SeverityPrepFinding(
            findingId=finding.get("id") or finding.get("candidateId") or "",
            title=finding.get("title") or "",
            impactCategory=impact_cat,
            upstreamSeverity=upstream,
            typicalSeverity=typical_sev,
            impactFloor=_title_case_severity(floor) if floor else "",
            accessLevel=access_level,
            scope=scope,
            jev=jrec,
        )
        results.append(spf)

    if leads:
        note = (
            f"{len(leads)} record(s) were carried as LEADS and not graded: they "
            f"come from a p4 suspicious site or a p5 invariant name and carry no "
            f"classification, root cause or impact to grade "
            f"({', '.join(leads[:8])}{'...' if len(leads) > 8 else ''}). Graded "
            f"{len(results)} finding(s). The finding count in the report is the "
            f"finding count"
        )
        _log(note)
        if limitations is not None and note not in limitations:
            limitations.append(note)
    blank = sum(1 for r in results if not r.typicalSeverity)
    if unmapped:
        note = (
            f"{len(unmapped)} classification(s) are outside the impact table "
            f"({', '.join(sorted(unmapped))}), so no impact category or typical "
            f"severity was derived for them. That is a gap in the table, not a "
            f"finding with no impact"
        )
        _log(note)
        if limitations is not None and note not in limitations:
            limitations.append(note)
    if blank:
        note = (
            f"{blank} of {len(results)} finding(s) reached calibration with no "
            f"typical severity: they arrived without a severity and their "
            f"classification is blank or unmapped. 7B defaults a blank to "
            f"Medium, so these are Mediums by default rather than by judgement"
        )
        _log(note)
        if limitations is not None and note not in limitations:
            limitations.append(note)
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
    test_results: dict | None = None,
    threat_model: dict | None = None,
    jev_answers: Mapping[str, JevResult] | None = None,
    jev_chain: Mapping[str, Mapping[str, jev.Answer]] | None = None,
) -> None:
    """7A.2 — Pre-populate triage question answers from finding metadata.

    ``realistic`` is corroborated against p5 dynamic analysis: a finding whose
    exploit p5 actually reproduced (``test_results`` violation tagged with its
    id) is realistic on objective evidence. When p5 did not run, we fall back to
    the intrinsic PoC signal rather than downgrading. (#1263)

    ``violatesAssumptions`` additionally reads the p2 ``threat_model`` (loaded and
    threaded here but historically never read, #1273): a finding that crosses a
    high-risk trust boundary or violates an unenforced environment assumption
    answers the "violates protocol assumptions?" triage question yes even when its
    classification is not ``trust-violation``. Degrades to the classification-only
    answer when the threat model is empty/absent.

    ``jev_answers`` replaces the four classification-set booleans
    (``permanent``, ``directTheft``, ``protocolWide``, ``violatesAssumptions``)
    with one Noul each, where the Noul is decisive; ``realistic`` is never
    touched (7.4). ``jev_chain`` is the per-pair chain Noul (7.6). Both are
    empty when the model is off. (#3733, #3747)
    """
    # Build lookup for original finding data
    finding_map: dict[str, dict] = {}
    for f in findings:
        fid = f.get("id") or f.get("candidateId") or ""
        if fid:
            finding_map[fid] = f

    reproduced_ids = _reproduced_finding_ids(test_results)
    threat_ctx = build_threat_context(threat_model)

    for spf in prep_findings:
        orig = finding_map.get(spf.findingId, {})
        classification = (orig.get("classification") or
                          orig.get("suggestedClassification") or "").lower().strip()

        # Permissionless
        spf.triagePreFill.permissionless = (spf.accessLevel == "permissionless")

        # Realistic — an intrinsic PoC OR a p5 reproduction of this finding.
        # Corroborating against test-results keeps a finding p5 could not (or did
        # not) reproduce from being asserted realistic on prose alone, while a
        # reproduced exploit with no intrinsic PoC prose is still realistic.
        spf.triagePreFill.realistic = (
            _has_real_poc(orig) or spf.findingId in reproduced_ids
        )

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

        # Violates assumptions — a trust-violation classification, OR the threat
        # model says this finding crosses a high-risk trust boundary / violates an
        # unenforced environment assumption the protocol relies on. (#1273)
        res = (jev_answers or {}).get(spf.findingId)
        threat_sig = finding_threat_signals(orig, threat_ctx)
        if res:
            threat_sig, _ = jev_p7.threat_signals(orig, threat_ctx, res, threat_sig)
        spf.triagePreFill.violatesAssumptions = (
            classification in _TRUST_VIOLATION_CLASSIFICATIONS
            or threat_sig.violates_assumption
            or threat_sig.crosses_boundary
        )

        # 7.4: the four booleans the classification set decided are each a
        # question about what the finding does. A decisive Noul replaces the
        # set-membership value, which stays beside it; an undecided one leaves
        # it. `realistic` rests on objective evidence and is not asked. (#3733)
        if res:
            recs: dict = {}
            for name in ("permanent", "directTheft", "protocolWide",
                         "violatesAssumptions"):
                verdict, a = jev_p7.noul(res, f"triage_{name}")
                if a is None:
                    continue
                current = getattr(spf.triagePreFill, name)
                recs[name] = a.record(heuristicValue=current)
                if verdict is not None:
                    setattr(spf.triagePreFill, name, verdict)
            if recs:
                spf.jev["triagePreFill"] = recs

        # Chainable — set additively by _detect_chainable below. Deliberately
        # NOT reset here: the dataclass default is already False, and a prior
        # 7A.1b pass (_corroborate_economic_paths, #1176) may have set it True.
        # Resetting erased that economic-path corroboration before it was ever
        # serialized. (#1751)

    # Chainable detection: look for related findings (shared root function/
    # contract). Additive — only ever *sets* True, so it composes with the
    # economic-path corroboration rather than overwriting it.
    _detect_chainable(prep_findings, findings, jev_chain)

    _log(f"pre-filled triage for {len(prep_findings)} findings")


def _chain_refs(findings: list[dict]) -> dict[str, set[str]]:
    """Code-reference tokens per finding, the substrate the token test reads."""
    code_refs: dict[str, set[str]] = {}
    for f in findings:
        fid = f.get("id") or f.get("candidateId") or ""
        # affectedCode / affectedFunction don't exist on ValidatedFinding, so the
        # old extraction always came back empty and chaining degraded to title
        # tokens. Use the shared rich_tokens (rootCause / invariantViolated /
        # title / callSequence / …) — the same substrate 7B and 6.7 chain on. (#1181)
        code_refs[fid] = rich_tokens(f)
    return code_refs


def token_chain_pairs(findings: list[dict]) -> dict[str, list[str]]:
    """Every finding the token test would link each finding to. Pure."""
    code_refs = _chain_refs(findings)
    out: dict[str, list[str]] = {}
    for fid, mine in code_refs.items():
        if not mine:
            continue
        out[fid] = [o for o, refs in code_refs.items() if o != fid and mine & refs]
    return out


def _detect_chainable(
    prep_findings: list[SeverityPrepFinding],
    findings: list[dict],
    jev_chain: Mapping[str, Mapping[str, jev.Answer]] | None = None,
) -> None:
    """Detect potentially chainable findings by shared code references.

    With ``jev_chain`` (7.6), a partner the model answered decides that pair
    from the "does A supply a capability B needs?" Noul instead of the shared
    token; a partner it did not settle keeps the token verdict. Still additive:
    it only ever sets ``chainable``. (#3747)
    """
    code_refs = _chain_refs(findings)

    # For each finding, check if any other finding shares code references
    for spf in prep_findings:
        my_refs = code_refs.get(spf.findingId, set())
        answers = (jev_chain or {}).get(spf.findingId) or {}
        if answers:
            recs: dict = {}
            hit = False
            for other_id, other_refs in code_refs.items():
                if other_id == spf.findingId:
                    continue
                token = bool(my_refs & other_refs)
                a = answers.get(other_id)
                verdict = jev.noul_state(a)
                if a is not None:
                    recs[other_id] = a.record(heuristicValue=token)
                if verdict == "yes" or (verdict == "unknown" and token):
                    hit = True
            if recs:
                spf.jev["chainable"] = recs
            if hit:
                spf.triagePreFill.chainable = True
            continue
        if not my_refs:
            continue
        for other_id, other_refs in code_refs.items():
            if other_id == spf.findingId:
                continue
            if my_refs & other_refs:
                spf.triagePreFill.chainable = True
                break


def _corroborate_economic_paths(
    prep_findings: list[SeverityPrepFinding],
    economic_paths: dict,
) -> None:
    """Fold Phase-6.8 profitable economic attack paths into severity-prep.

    Two effects, both keyed on a path's ``crossRefs``:

    1. ``triagePreFill.chainable`` — an explainable *artifact hint* for the
       reading agent / the 7C manual severity judgment. It is **advisory only**:
       it has no programmatic p7B/p7C consumer (7B re-derives chains from code
       tokens via ``detect_chains``), so it annotates the artifact rather than
       driving an automated escalation. Purely additive — it only ever *sets*
       ``chainable`` True, so it composes with the ``_detect_chainable`` pass in
       :func:`prefill_triage`. (#1176; wiring clarified in #1751)

    2. ``impactFloor`` — the p6 economic verdict reaching the **grade**. A path
       the search proved net-profitable, whose sink impact it graded
       Critical/High, is a corroborated value-at-risk on every finding it rests
       on; it seeds the same #1964 impact floor the threat model uses, so the
       finding is not capped away for lack of an authored PoC. This is the
       raising direction, symmetric with the phase's documented lowering rule
       ("an explicit 'not profitable' verdict genuinely lowers severity"), which
       previously had a mechanism while raising had none — ``maxSeverity`` was
       documented "for the p7 severity pass" that never read it. The floor only
       ever raises: an unprofitable path, or one graded below the finding's
       existing floor, changes nothing. (#2225, #1964)
    """
    referenced: set[str] = set()
    econ_floor: dict[str, str] = {}
    for path in economic_paths.get("paths") or []:
        if not isinstance(path, dict) or not path.get("profitable"):
            continue
        sev = str(path.get("severity") or "").strip()
        for ref in path.get("crossRefs") or []:
            ref_id = str(ref)
            referenced.add(ref_id)
            if sev:
                econ_floor[ref_id] = max_severity(econ_floor.get(ref_id, ""), sev)
    if not referenced:
        return
    raised = 0
    for spf in prep_findings:
        if spf.findingId not in referenced:
            continue
        spf.triagePreFill.chainable = True
        floor = econ_floor.get(spf.findingId, "")
        # "info" is EconomicAttackPath.severity's default — it corroborates
        # nothing, so it must not become a floor.
        if not floor or floor.lower() in ("", "info", "informational"):
            continue
        new_floor = _title_case_severity(max_severity(spf.impactFloor or "", floor))
        if new_floor != spf.impactFloor:
            raised += 1
        spf.impactFloor = new_floor
        spf.typicalSeverity = _title_case_severity(
            max_severity(spf.typicalSeverity or "", new_floor)
        )
    if raised:
        _log(
            f"economic paths raised the impact floor on {raised} finding(s) "
            f"(profitable path severity)"
        )


# ── 7A.3  Confidence Auto-Score ─────────────────────────────────────────

# A loss magnitude — a currency/percentage/unit-qualified number — not any bare
# digit. `\d+|%` matched structural numbers like "ERC4626", "L42", "2-step",
# falsely inflating the impact-quantified confidence signal. (#1190)
_NUMERIC_PATTERN = re.compile(
    r"\$[\d,]+"                                # a dollar amount: $5,000
    r"|\b\d[\d,]*(?:\.\d+)?\s?%"               # a percentage: 50%, 3.5 %
    r"|\b\d[\d,]*(?:\.\d+)?\s?"                # a number qualified by a unit:
    r"(?:eth|weth|wei|gwei|ether|usdc|usdt|usd|dai|btc|bps|tokens?|shares?)\b"
    r"|\bup to\b",
    re.IGNORECASE,
)


def score_confidence(
    prep_findings: list[SeverityPrepFinding],
    findings: list[dict],
    test_results: dict | None = None,
    threat_model: dict | None = None,
    jev_answers: Mapping[str, JevResult] | None = None,
) -> None:
    """7A.3 — Score finding confidence based on evidence signals.

    ``hasPoc`` is corroborated against p5: a finding p5 reproduced (a
    ``test_results`` violation tagged with its id) counts as PoC-backed even if
    its own PoC prose is empty, and a finding is not fabricated as PoC-backed on
    prose alone. Degrades to the intrinsic signal when p5 did not run. (#1263)

    Confidence is additionally corroborated against the p2 ``threat_model``
    (loaded and threaded here but historically never read, #1273): a finding the
    threat model anticipated — it crosses a high-risk trust boundary, violates an
    unenforced environment assumption, or matches a predicted top bug class —
    carries one extra confidence signal, so threat context can lift an otherwise
    under-scored finding a band. Degrades unchanged when the threat model is
    empty/absent.

    ``jev_answers`` replaces the two coarse write-up signals (``bool(rootCause)``
    and the numeric regex) with decisive Nouls (7.7), and hands
    ``compute_confidence`` the "is this a real bug?" probability (7.15). Empty
    when the model is off. (#3752, #3808)
    """
    finding_map: dict[str, dict] = {}
    for f in findings:
        fid = f.get("id") or f.get("candidateId") or ""
        if fid:
            finding_map[fid] = f

    reproduced_ids = _reproduced_finding_ids(test_results)
    threat_ctx = build_threat_context(threat_model)

    # p5 "ran" when test-results exist and were not a degraded/skipped run
    # (#1279): only then does an *unreproduced* finding earn weak validation
    # rather than the phase being treated as absent. (#1301)
    p5_ran = bool(
        isinstance(test_results, dict)
        and not test_results.get("degraded")
        and (
            test_results.get("violations")
            or test_results.get("testRuns")
            or test_results.get("provenProperties")
        )
    )

    for spf in prep_findings:
        orig = finding_map.get(spf.findingId, {})

        has_poc = _has_real_poc(orig) or spf.findingId in reproduced_ids
        root_cause_verified = bool(orig.get("rootCause") or "")
        impact_text = orig.get("impact") or ""
        impact_quantified = bool(_NUMERIC_PATTERN.search(impact_text))

        res = (jev_answers or {}).get(spf.findingId)
        jev_p: float | None = None
        if res:
            # 7.7: a one-word root cause counted, and so did any digit in the
            # impact text. The Nouls grade the write-up's specificity; a
            # decisive answer replaces the coarse signal, which stays beside it.
            # (#3752)
            for name, current in (("rootCauseNamesPath", root_cause_verified),
                                  ("impactQuantified", impact_quantified)):
                verdict, a = jev_p7.noul(res, name)
                if a is None:
                    continue
                spf.jev[name] = a.record(heuristicValue=current)
                if verdict is not None:
                    if name == "rootCauseNamesPath":
                        root_cause_verified = verdict
                    else:
                        impact_quantified = verdict
            real = res.get("realBug")
            if real is not None:
                jev_p = real.probability
                from audit_core import confidence as _conf

                spf.jev["realBug"] = real.record(weight=_conf.JEV_WEIGHT)

        signals = sum([has_poc, root_cause_verified, impact_quantified])
        # A threat-model-anticipated finding is objectively corroborated: count it
        # as one more evidence signal (can only raise confidence, never lower it).
        threat_sig = finding_threat_signals(orig, threat_ctx)
        if res:
            threat_sig, _ = jev_p7.threat_signals(orig, threat_ctx, res, threat_sig)
        if threat_sig.informed:
            signals += 1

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

        # #1301 — calibrated confidence that compounds detection × validation ×
        # economics. Unlike the coarse signal-count band above it reflects the
        # *accumulated* evidence: a finding p5 reproduced AND p6 found profitable
        # outranks a lone detector hit, and one p5 ran against but could not
        # reproduce is demoted. Degrades to available signals when a phase is
        # absent; an auditor override (on the finding) wins.
        spf.confidence = compute_confidence(
            orig,
            reproduced=spf.findingId in reproduced_ids,
            p5_ran=p5_ran,
            jev_p=jev_p,
        )

    _log(f"scored confidence for {len(prep_findings)} findings")


# ── 7A.4  Platform Rubric Lookup ────────────────────────────────────────
#
# Data-driven per-platform rubric engine.  Every adjustment records a
# human-readable rule string so the suggestion is explainable and testable.
# Generic caps run first (shared by all platforms), then a per-platform rule
# function refines the result.

_PLATFORM_ALIASES: dict[str, str] = {
    "code4rena": "code4rena",
    "c4": "code4rena",
    "cantina": "cantina",
    "codehawks": "codehawks",
    "sherlock": "sherlock",
    "immunefi": "immunefi",
    "private": "private",
}

# Concise per-platform summary, used as the rubric note when no adjustment
# rule fires (otherwise the applied rules themselves are the note).
_RUBRIC_NOTES: dict[str, str] = {
    "code4rena": "Code4rena: assets-at-risk test. Direct theft/insolvency = High (no Critical tier); non-fund-loss single-user issues cap at Medium; sub-Medium collapses to QA (no Low tier)",
    # Cantina grades purely off the impact×likelihood grid (`_rubric_cantina`),
    # bypasses the generic caps, and has no QA tier. The former note described
    # an assets-at-risk rubric with a QA tier that Cantina no longer uses. It is
    # in practice unreachable — the grid always yields an applied rule, so
    # `notes` never falls back to the base note — but a wrong description does
    # not belong in the platform notes table. (#2223)
    "cantina": "Cantina: impact × likelihood grid (see severity_rubrics.json); full Critical/High/Medium/Low/Informational scale, no QA tier",
    "codehawks": "CodeHawks: assets-at-risk rubric. Direct theft/insolvency = High (no Critical tier); non-fund-loss single-user issues cap at Medium; sub-Medium collapses to QA (no Low tier)",
    "sherlock": "Sherlock: strict Medium definition. Findings requiring external conditions capped at Medium; sub-Medium is invalid (no Low bucket)",
    "immunefi": "Immunefi: impact-first, scaled by funds-at-risk; runnable PoC required for Critical/High",
    "private": "Private: map to client rubric; include remediation priority; informational notes expected",
}

# Impact categories that represent fund loss / direct value at risk.
_FUND_LOSS_IMPACTS = (
    "theft", "insolvency", "freeze", "dilution", "redemption", "bad debt",
)
# Impact categories that represent *direct* theft / insolvency.
_DIRECT_LOSS_IMPACTS = ("theft", "insolvency")


def _has_fund_loss(impact_category: str) -> bool:
    ic = (impact_category or "").lower()
    return any(kw in ic for kw in _FUND_LOSS_IMPACTS)


def _is_direct_loss(impact_category: str) -> bool:
    ic = (impact_category or "").lower()
    return any(kw in ic for kw in _DIRECT_LOSS_IMPACTS)


def _floors_at_high(ctx: dict) -> bool:
    """Whether the threat model floors this finding's impact at High+ (#1964)."""
    return _SEV_RANK.get((ctx.get("impactFloor") or "").lower(), -1) >= _SEV_RANK["high"]


def _rubric_context(
    sev: str,
    access_level: str,
    scope: str,
    confidence: str,
    has_poc: bool,
    impact_category: str,
    impact_floor: str = "",
) -> dict:
    """Bundle the signals every rubric rule reads."""
    return {
        "severity": sev,
        "accessLevel": access_level,
        "scope": scope,
        "confidence": confidence,
        "hasPoc": has_poc,
        "impactCategory": impact_category,
        "impactFloor": impact_floor,
        "hasFundLoss": _has_fund_loss(impact_category),
        "isDirectLoss": _is_direct_loss(impact_category),
    }


def _apply_generic_caps(sev: str, ctx: dict) -> tuple[str, list[str]]:
    """Generic caps shared by every platform. Returns (severity, rules)."""
    rules: list[str] = []
    # The low-confidence cap is a PoC/reproduction anchor: it drops a
    # mechanism-justified High to Medium when no PoC was authored. When the threat
    # model floors this finding's impact at High+, that anchor is exactly the
    # #1964 under-rating — the finding's value-at-risk is corroborated
    # independent of a PoC — so the cap is suppressed. (#1964)
    if (ctx["confidence"] == "low" and sev in ("Critical", "High")
            and not _floors_at_high(ctx)):
        rules.append(f"Low confidence caps {sev} at Medium")
        sev = "Medium"
    if ctx["accessLevel"] == "privileged" and sev in ("Critical", "High"):
        rules.append(f"Privileged access caps {sev} at Medium")
        sev = "Medium"
    if ctx["scope"] == "single-user" and sev == "Critical":
        rules.append("Single-user scope caps Critical at High")
        sev = "High"
    return sev, rules


def _rubric_code4rena(sev: str, ctx: dict) -> tuple[str, list[str]]:
    """Code4rena assets-at-risk rubric.

    Code4rena has no Critical tier — its top bucket is High (7.3.2, "never use
    Critical") — and no Low tier: sub-Medium issues collapse into a single "QA"
    bucket. This rule emits only High / Medium / QA.
    """
    rules: list[str] = []
    if sev == "Critical":
        rules.append("Code4rena: no Critical tier, so top severity is High")
        sev = "High"
    if (not ctx["isDirectLoss"] and ctx["scope"] == "single-user"
            and sev == "High"):
        rules.append("Code4rena: no direct theft/insolvency and single-user scope caps at Medium")
        sev = "Medium"
    if ctx["confidence"] == "low" and not ctx["hasFundLoss"] and sev == "Medium":
        rules.append("Code4rena: low-confidence non-fund-loss issue drops to QA")
        sev = "QA"
    if sev == "Low":
        rules.append("Code4rena: no Low tier, so sub-Medium collapses to QA")
        sev = "QA"
    return sev, rules


# Cantina's Likelihood × Impact grid (7.3.4 / 7.1.3). Keyed
# ``(likelihood, impact)`` with both axes in {"high","medium","low"}; the cell
# is the reported severity. This is the exact published grid — Cantina makes it
# the primary grading mechanism rather than a compressed tier list.
#
# The cells are no longer a literal here: they are DERIVED from
# ``json/severity_rubrics.json`` (#2074), which is the single source of truth.
# Two encodings of the same grid had already drifted a cell apart (the data said
# Low where the code said Informational for low impact × low likelihood), and
# they key their axes in opposite orders — the data is ``"impact|likelihood"``,
# this table is ``(likelihood, impact)``, which is exactly the trap that made
# reconciling them by hand risky. Deriving the table performs the transposition
# once, in one place, so the two can no longer disagree. (#2221)
_AXIS_LEVELS: tuple[str, ...] = ("high", "medium", "low")
_CANTINA_LI_GRID: dict[tuple[str, str], str] = {
    (likelihood, impact): severity_rubrics.severity(
        impact, likelihood, platform="cantina",
    )
    for impact in _AXIS_LEVELS
    for likelihood in _AXIS_LEVELS
}


def _cantina_impact_axis(ctx: dict) -> str:
    """Grade Cantina's Impact axis (7.3.4).

    ``typicalSeverity`` already encodes impact-in-isolation from the 7.1
    impact-category table, so it seeds the axis: Critical/High impact → High,
    Medium → Medium, sub-Medium → Low. A single-user (bounded) scope is
    "constrained/partial value loss", which demotes an otherwise-High impact to
    the Medium band.
    """
    if ctx.get("jevImpactAxis"):
        # 7.8: a confident Score read from the finding, asked as an input. The
        # grid that combines the two axes is unchanged. (#3758)
        return ctx["jevImpactAxis"]
    sev = (ctx.get("severity") or "").strip().lower()
    if sev in ("critical", "high"):
        impact = "high"
    elif sev == "medium":
        impact = "medium"
    else:
        impact = "low"
    if impact == "high" and ctx.get("scope") == "single-user":
        impact = "medium"
    return impact


def _cantina_likelihood_axis(ctx: dict) -> str:
    """Grade Cantina's Likelihood axis (7.3.4).

    A trusted/privileged-actor precondition pushes likelihood to Low; a path
    gated on a specific state/condition is Medium; a cheap, unprivileged path in
    normal operation is High. Low auto-confidence in the exploit path demotes an
    otherwise-High likelihood to Medium.
    """
    if ctx.get("jevLikelihoodAxis"):
        return ctx["jevLikelihoodAxis"]
    access = ctx.get("accessLevel") or ""
    if access == "privileged":
        return "low"
    if access == "conditional":
        return "medium"
    # permissionless / normal operation
    if ctx.get("confidence") == "low":
        return "medium"
    return "high"


def _rubric_cantina(sev: str, ctx: dict) -> tuple[str, list[str]]:
    """Cantina Likelihood × Impact grid (7.3.4).

    Cantina grades severity as the product of an Impact axis and a Likelihood
    axis read off an explicit grid — not Code4rena's assets-at-risk tier
    collapse. Grade the two axes independently, then read the cell where they
    meet; that cell is the reported severity.
    """
    impact = _cantina_impact_axis(ctx)
    likelihood = _cantina_likelihood_axis(ctx)
    graded = _CANTINA_LI_GRID[(likelihood, impact)]
    return graded, [
        f"Cantina L×I grid (7.3.4): Impact {impact} × Likelihood {likelihood} "
        f"grades to {graded}"
    ]


def _rubric_codehawks(sev: str, ctx: dict) -> tuple[str, list[str]]:
    """CodeHawks assets-at-risk rubric (own entry).

    Mirrors Code4rena: no Critical tier (top bucket is High) and no Low tier
    (sub-Medium collapses to QA). Emits only High / Medium / QA.
    """
    rules: list[str] = []
    if sev == "Critical":
        rules.append("CodeHawks: no Critical tier, so top severity is High")
        sev = "High"
    if (not ctx["isDirectLoss"] and ctx["scope"] == "single-user"
            and sev == "High"):
        rules.append("CodeHawks: no direct theft/insolvency and single-user scope caps at Medium")
        sev = "Medium"
    if ctx["confidence"] == "low" and not ctx["hasFundLoss"] and sev == "Medium":
        rules.append("CodeHawks: low-confidence non-fund-loss issue drops to QA")
        sev = "QA"
    if sev == "Low":
        rules.append("CodeHawks: no Low tier, so sub-Medium collapses to QA")
        sev = "QA"
    return sev, rules


def _rubric_sherlock(sev: str, ctx: dict) -> tuple[str, list[str]]:
    """Sherlock strict-threshold rubric.

    Sherlock has no Low bucket (7.3.3): a finding below the Medium threshold is
    "invalid" (non-payable), never Low.
    """
    rules: list[str] = []
    if ctx["accessLevel"] == "conditional" and sev in ("Critical", "High"):
        rules.append("Sherlock: requires external conditions, capped at Medium")
        sev = "Medium"
    if sev == "Medium" and ctx["confidence"] == "low":
        rules.append("Sherlock: strict Medium threshold, so low-confidence Medium falls below threshold (invalid)")
        sev = "invalid"
    if sev == "Low":
        rules.append("Sherlock: no Low bucket, so sub-Medium is invalid (non-payable)")
        sev = "invalid"
    return sev, rules


def _rubric_immunefi(sev: str, ctx: dict) -> tuple[str, list[str]]:
    """Immunefi impact-first rubric — PoC required for Critical/High.

    Immunefi gates a *payout* on a runnable PoC, but that belongs on the payout
    band, not on the impact grade: a finding whose value-at-risk the threat model
    floors at High+ keeps its impact severity even without an authored PoC (the
    #1964 under-rating). Only when there is no such floor does the missing PoC cap
    the grade. (#1964)
    """
    rules: list[str] = []
    if (not ctx["hasPoc"] and sev in ("Critical", "High")
            and not _floors_at_high(ctx)):
        rules.append(f"Immunefi: no runnable PoC caps {sev} at Medium")
        sev = "Medium"
    return sev, rules


def _rubric_private(sev: str, ctx: dict) -> tuple[str, list[str]]:
    """Private engagement — map to client rubric, no severity change."""
    return sev, ["Private: mapped to client rubric; informational, no severity change"]


# Per-platform rule table. Each entry: (severity, ctx) → (severity, rules).
PLATFORM_RULES: dict[str, Callable[[str, dict], tuple[str, list[str]]]] = {
    "code4rena": _rubric_code4rena,
    "cantina": _rubric_cantina,
    "codehawks": _rubric_codehawks,
    "sherlock": _rubric_sherlock,
    "immunefi": _rubric_immunefi,
    "private": _rubric_private,
}


def apply_platform_rubric(
    typical_sev: str,
    access_level: str,
    scope: str,
    confidence: str,
    has_poc: bool,
    impact_category: str,
    platform: str,
    impact_floor: str = "",
    inputs: Mapping[str, object] | None = None,
) -> tuple[str, list[str]]:
    """Run the data-driven rubric engine.

    Applies generic caps first, then the platform-specific rule function.
    ``impact_floor`` (from the threat model) suppresses the PoC/confidence caps
    that would otherwise under-rate a value-at-risk finding for lack of a PoC.
    Returns ``(adjusted_severity, applied_rules)``.

    ``inputs`` overrides context signals with typed-model answers that cleared
    the bar (``hasFundLoss``, ``jevImpactAxis``, ``jevLikelihoodAxis``, row
    7.8). The rules that read them are unchanged. (#3758)
    """
    ctx = _rubric_context(
        typical_sev, access_level, scope, confidence, has_poc, impact_category,
        impact_floor,
    )
    if inputs:
        ctx.update(inputs)
    rule_fn = PLATFORM_RULES.get(platform)
    # Cantina grades purely through its Likelihood × Impact grid (7.3.4). The
    # generic caps are a Code4rena-style tier collapse that would double-count
    # the same access/confidence signals the grid's Likelihood axis already
    # reads, so Cantina bypasses them and grades straight off the grid.
    if platform == "cantina" and rule_fn is not None:
        return rule_fn(typical_sev, ctx)
    sev, rules = _apply_generic_caps(typical_sev, ctx)
    ctx["severity"] = sev
    if rule_fn is not None:
        sev, platform_rules = rule_fn(sev, ctx)
        rules.extend(platform_rules)
    return sev, rules


def _map_platform_severity(
    typical_sev: str,
    access_level: str,
    scope: str,
    confidence: str,
    platform: str,
) -> str:
    """Backward-compatible thin wrapper over :func:`apply_platform_rubric`.

    Kept for callers/tests that only need the generic + platform-threshold
    behaviour.  Supplies neutral impact/PoC context (a runnable PoC and a
    direct-fund-loss impact) so only the generic caps and platform *threshold*
    rules fire, matching the historical mapping.
    """
    sev, _rules = apply_platform_rubric(
        typical_sev, access_level, scope, confidence,
        has_poc=True, impact_category="theft", platform=platform,
    )
    return sev


def resolve_confidence(prep_finding) -> str:
    """The confidence band p7 grades on — one precedence rule for the phase.

    Prefers the calibrated ``confidence.band`` (#1301, which compounds
    detection × validation × economics) and falls back to the coarse 7A.3
    signal-count ``confidenceScore.autoConfidence`` only when the calibrated
    value is absent — the precedence ``openwiki/pipeline/severity-model.md`` documents and
    that 7B.5 and 7C already used.

    7A.4 did not: it is the one *grading* site in the phase, and it read the
    coarse score, so a finding whose calibrated band was ``low`` but whose
    coarse score was ``medium`` had its cap declined and graded Critical — and
    then 7B.5, reading the calibrated band, warned that the very same finding
    should probably be capped at Medium. The error direction matters: an
    unreproduced, unprofitable, PoC-less finding graded Critical is what the
    phase exists to prevent. Routing all three sites through this helper is
    what stops a fourth precedence rule appearing. (#2214)

    Accepts a ``SeverityPrepFinding`` or its serialised dict form.
    """
    if isinstance(prep_finding, dict):
        calibrated = prep_finding.get("confidence")
        band = calibrated.get("band", "") if isinstance(calibrated, dict) else ""
        coarse_raw = prep_finding.get("confidenceScore")
        coarse = (
            coarse_raw.get("autoConfidence", "") if isinstance(coarse_raw, dict) else ""
        )
    else:
        band = getattr(getattr(prep_finding, "confidence", None), "band", "") or ""
        coarse = (
            getattr(getattr(prep_finding, "confidenceScore", None), "autoConfidence", "")
            or ""
        )
    return band or coarse


def _jev_rubric_inputs(spf: SeverityPrepFinding, res: JevResult, confidence: str,
                       platform: str) -> dict:
    """Row 7.8's answers as rubric inputs, each recorded beside its heuristic."""
    base = _rubric_context(
        spf.typicalSeverity, spf.accessLevel, spf.scope, confidence,
        spf.confidenceScore.hasPoc, spf.impactCategory, spf.impactFloor,
    )
    inputs: dict = {}
    verdict, a = jev_p7.noul(res, "hasFundLoss")
    if a is not None:
        spf.jev["hasFundLoss"] = a.record(heuristicValue=base["hasFundLoss"])
        if verdict is not None:
            inputs["hasFundLoss"] = verdict
    if platform == "cantina":
        for name, key, heuristic in (
                ("cantinaImpact", "jevImpactAxis", _cantina_impact_axis(base)),
                ("cantinaLikelihood", "jevLikelihoodAxis", _cantina_likelihood_axis(base))):
            level, ax = jev_p7.axis_level(res, name)
            if ax is None:
                continue
            spf.jev[name] = ax.record(axis=level or "unknown", heuristicValue=heuristic)
            if level:
                inputs[key] = level
    return inputs


def lookup_platform_rubric(
    prep_findings: list[SeverityPrepFinding],
    scope: dict,
    limitations: list[str] | None = None,
    jev_answers: Mapping[str, JevResult] | None = None,
) -> None:
    """7A.4 — Look up platform severity definitions and map findings.

    ``jev_answers`` feeds Cantina's impact and likelihood axes and the
    ``hasFundLoss`` gate from two Scores and a Noul, each only when it clears
    the bar (7.8); the rubric matrices stay deterministic. (#3758)
    """
    # Platform lives on EngagementMeta (scope["engagement"]["platform"]);
    # the top-level read is a defensive fallback only.
    platform_raw = (
        (scope.get("engagement") or {}).get("platform")
        or scope.get("platform") or ""
    ).lower().strip()
    platform = _PLATFORM_ALIASES.get(platform_raw, "")
    base_note = _RUBRIC_NOTES.get(platform, "")
    # An unknown platform is a real limitation of the RESULT, not a routine
    # event: the slug picks the rubric, so a blank one means the platform's own
    # tier set never applied and the grades below are on audit-core's internal
    # ladder. On a Code4rena run that produced 9 Critical and 7 Low, two tiers
    # C4 does not have -- and the only trace was an INFO log line. (#3441)
    if not platform and prep_findings:
        note = (
            "the engagement platform is unknown"
            + (f" (scope says '{platform_raw}', which matches no rubric)"
               if platform_raw else " (scope.engagement.platform is empty)")
            + f", so no platform rubric ran and all {len(prep_findings)} "
            f"finding(s) below are graded on the generic ladder. Set it with "
            f"`engagement-source --platform <slug>`"
        )
        _log(note)
        if limitations is not None and note not in limitations:
            limitations.append(note)

    for spf in prep_findings:
        # 7A.3 runs before 7A.4, so the calibrated band is available here. (#2214)
        confidence = resolve_confidence(spf)
        has_poc = spf.confidenceScore.hasPoc
        res = (jev_answers or {}).get(spf.findingId)
        inputs = _jev_rubric_inputs(spf, res, confidence, platform) if res else None
        suggested, applied = apply_platform_rubric(
            spf.typicalSeverity, spf.accessLevel, spf.scope,
            confidence, has_poc, spf.impactCategory, platform,
            impact_floor=spf.impactFloor,
            inputs=inputs,
        )
        notes = "; ".join(applied) if applied else base_note

        spf.platformRubric = PlatformRubric(
            platform=platform or platform_raw,
            suggestedSeverity=suggested,
            rubricNotes=notes,
            appliedRules=applied,
        )

    _log(f"looked up rubric for platform '{platform or platform_raw}': {len(prep_findings)} findings")


# ── 7A.5  Duplicate-Likelihood Scoring ──────────────────────────────────


def _dup_tokens(text: str) -> set[str]:
    """Split text into meaningful (len > 3) lowercase tokens."""
    tokens: set[str] = set()
    for tok in re.split(r"[^a-zA-Z0-9_]+", (text or "").lower()):
        if len(tok) > 3:
            tokens.add(tok)
    return tokens


def _jaccard(a: set[str], b: set[str]) -> float:
    if not a or not b:
        return 0.0
    union = len(a | b)
    return len(a & b) / union if union else 0.0


#: Below this, a match is not plausible enough to act on and reporting it is
#: worse than reporting nothing: a wrong `closestMatch` at a believable score
#: invites a reviewer to merge two unrelated findings. On one run it scored an
#: unrelated ERC-20 return-value bug at 0.564 against the audit's Critical
#: memory-aliasing finding and proposed merging them. (#3536)
_DUP_REPORT_FLOOR = 0.5


#: A qualified call site: ``LendingPool.withdrawCollateral``.
_CALL_SITE_RE = re.compile(r"\b([A-Z]\w+)\.(\w+)")

#: A file and a nearby identifier in one free-text locus, e.g.
#: ``Vault.sol deposit`` — the shape a historical corpus entry carries.
_FILE_THEN_FN_RE = re.compile(
    r"([\w./\\-]+\.(?:sol|vy|rs|cairo|move|sw))[\s:#]+([A-Za-z_]\w*)")


def dup_locus(finding: dict) -> str:
    """The code locus duplicate scoring keys on. Pure. (#3536)

    ``dedup.locus_fingerprint`` first — file + function + classification, the
    key #1305/#3451 settled. Its inputs are only present when a producer filled
    a ``file``/``function`` field, and the records this compares are written by
    several producers that each say it differently: a p6 validated finding
    carries the locus as a ``callSequence`` entry
    (``LendingPool.withdrawCollateral``), a historical corpus entry as free text
    (``Vault.sol deposit``). Both are loci. Falling through to none of them means
    scoring on title text, which is the signal that invented duplicates across
    unrelated contracts and missed the real ones.
    """
    if not isinstance(finding, dict):
        return ""
    # `locus_fingerprint` folds the classification into its key. Here that would
    # double-count it, since `_dup_similarity` already scores class agreement as
    # its own term — so take the file::function part and leave the class to the
    # term that measures it.
    fingerprint = locus_fingerprint(finding)
    if fingerprint:
        return "::".join(fingerprint.split("::")[:2])
    blob = " ".join([
        " ".join(_str_list(finding.get("callSequence"))),
        str(finding.get("affectedFunction") or ""),
        str(finding.get("affectedCode") or ""),
        str(finding.get("location") or ""),
    ])
    m = _FILE_THEN_FN_RE.search(blob)
    if m:
        base = re.split(r"[\\/]", m.group(1))[-1]
        return f"{base}::{m.group(2)}".lower()
    m = _CALL_SITE_RE.search(blob)
    return f"{m.group(1)}.{m.group(2)}".lower() if m else ""


def _dup_similarity(
    cls_a: str, tokens_a: set[str], cls_b: str, tokens_b: set[str],
    locus_a: str = "", locus_b: str = "",
) -> float:
    """How likely two findings are the same bug.

    **Locus first, then root cause, then title tokens as a tiebreaker.** Title
    text finds findings that are *described* similarly; a duplicate is one that
    shares a mechanism and a locus, and lane specialists write the same bug up
    in quite different language — which is exactly why it needs detecting. The
    old 50/50 classification-and-tokens blend had no locus term at all, so it
    invented duplicates across unrelated contracts and missed 12 genuine
    clusters that had to be collapsed by hand. Both fields were already
    recorded. (#3536)

    A shared locus is decisive on its own; without one the score cannot pass
    ``_DUP_REPORT_FLOOR`` on class agreement plus perfect token overlap, so a
    locus-less pair is never promoted to a reportable match.
    """
    cls_match = 1.0 if cls_a and cls_b and cls_a == cls_b else 0.0
    tokens = _jaccard(tokens_a, tokens_b)
    if locus_a and locus_b and locus_a == locus_b:
        # Same file, function and classification. The remainder is only there to
        # rank several same-locus candidates against each other.
        return 0.7 + 0.2 * cls_match + 0.1 * tokens
    return 0.25 * cls_match + 0.2 * tokens


def _str_list(value: object) -> list[str]:
    """Coerce a value to a list of strings for tokenisation — robust to
    null / non-list / malformed input (never raises)."""
    if isinstance(value, list):
        return [str(v) for v in value]
    if isinstance(value, str):
        return [value] if value else []
    if value:
        return [str(value)]
    return []


def _dup_text(finding: dict) -> str:
    """Join every code-locus field duplicate scoring tokenises on.

    Draws from the fields that carry signal on a ValidatedFinding (title /
    rootCause / invariantViolated / callSequence — the #1181 enrichment) *and*
    those a historical corpus entry carries (title / affectedCode /
    affectedFunction / tags), so the primary finding and both comparison sides
    (in-scope + corpus) tokenise from the *same* rich substrate instead of the
    pre-#1181 title-only sparse set. Absent fields are simply empty. (#1756)
    """
    if not isinstance(finding, dict):
        return ""
    return " ".join([
        finding.get("title") or "",
        finding.get("rootCause") or "",
        finding.get("invariantViolated") or "",
        " ".join(_str_list(finding.get("callSequence"))),
        finding.get("affectedCode") or finding.get("affectedFunction") or "",
        " ".join(_str_list(finding.get("tags"))),
    ])


def _finding_dup_signals(finding: dict) -> tuple[str, set[str]]:
    """Extract (classification, token-set) used for duplicate scoring.

    The primary finding and both comparison sides route through here (and
    :func:`_dup_text`) so their token sets are drawn symmetrically from the same
    rich fields — a rich-vs-sparse Jaccard systematically depressed in-scope and
    corpus duplicate scores, the residual #1181 asymmetry this closes. (#1756)
    """
    if not isinstance(finding, dict):
        return "", set()
    cls = (finding.get("classification") or
           finding.get("suggestedClassification") or "").lower().strip()
    return cls, _dup_tokens(_dup_text(finding))


def score_duplicate_likelihood(
    prep_findings: list[SeverityPrepFinding],
    findings: list[dict],
    corpus: list[dict],
    prior_findings: list[dict] | None = None,
    *,
    engagement: str = "",
    repo: Path | None = None,
    output_dir: Path | None = None,
) -> None:
    """7A.5 — Score each finding's likelihood of being a known duplicate.

    Compares every finding against the historical *corpus*, against the other
    in-scope findings, and — via the cross-engagement known-issue store (#1295)
    — against any ``prior_findings`` reported on past engagements. The strongest
    match sets the band; a known corpus pattern or a prior-engagement recurrence
    additionally annotates ``knownPattern`` / ``priorEngagementRef`` /
    ``suggestedRemediation``. Mutates in-place.

    With the typed model on (7.9) the scorers stay the candidate generators:
    one Choice over their top candidates plus ``none`` picks the match, and a
    Noul confirms the known issue. Both only rank and confirm; neither sets
    ``duplicateOf`` or ``recordKind``, and the Jaccard score and band are kept
    as they are. (#3774)
    """
    corpus = corpus or []
    finding_map: dict[str, dict] = {}
    for f in findings:
        fid = f.get("id") or f.get("candidateId") or ""
        if fid:
            finding_map[fid] = f

    # Cross-engagement known-issue store: the shipped corpus (for pattern
    # annotation + remediation seeding) plus any prior engagements' findings
    # (keyed by code-locus, so an exact recurrence is caught even if reworded).
    store = build_known_issue_store(
        corpus=corpus,
        prior_findings=prior_findings,
        engagement=engagement,
    )

    # Scoring and finalising are two passes so that, with the model on, every
    # finding's candidate Choice goes out in one concurrent batch between them.
    scored: list[tuple] = []
    for spf in prep_findings:
        orig = finding_map.get(spf.findingId, {})
        # The primary and both comparison sides share one extractor (#1756) so a
        # rich primary is never scored against a title-only sparse comparison
        # side (the residual #1181 asymmetry). Fall back to the prep title when
        # the original finding is missing.
        my_cls, my_tokens = _finding_dup_signals(orig or {"title": spf.title})
        # The locus is the primary signal (#3536). It was recorded all along and
        # never used, so scoring ran on title text alone.
        my_locus = dup_locus(orig) if orig else ""

        best_score = 0.0
        best_match = ""
        best_source = ""
        # Every scored candidate, for the 7.9 Choice: (score, label, source, text).
        cands: list[tuple[float, str, str, str]] = []

        # (a) historical findings corpus — same rich extractor as the primary /
        # in-scope side so the Jaccard is symmetric (#1756).
        for entry in corpus:
            if not isinstance(entry, dict):
                continue
            e_cls, e_tokens = _finding_dup_signals(entry)
            score = _dup_similarity(
                my_cls, my_tokens, e_cls, e_tokens,
                my_locus, dup_locus(entry))
            label = entry.get("title") or entry.get("id") or ""
            cands.append((score, label, "findings-corpus", _dup_text(entry)))
            if score > best_score:
                best_score = score
                best_match = label
                best_source = "findings-corpus"

        # (b) other in-scope findings
        for other in findings:
            oid = other.get("id") or other.get("candidateId") or ""
            if oid == spf.findingId:
                continue
            o_cls, o_tokens = _finding_dup_signals(other)
            score = _dup_similarity(
                my_cls, my_tokens, o_cls, o_tokens,
                my_locus, dup_locus(other))
            label = other.get("title") or oid
            cands.append((score, label, "in-scope-finding", _dup_text(other)))
            if score > best_score:
                best_score = score
                best_match = label
                best_source = "in-scope-finding"

        # (c) cross-engagement known-issue store — annotate the pattern / prior
        # engagement and seed remediation; promote a prior-engagement recurrence
        # to the primary match when it is the strongest signal (#1295).
        match_dict = dict(orig) if orig else {"title": spf.title}
        match = store.match(match_dict)
        if (
            match is not None
            and match.matchSource == "prior-engagement"
            and match.score > best_score
        ):
            best_score = match.score
            best_match = match.closestMatch
            best_source = match.matchSource
        scored.append((spf, orig, best_score, best_match, best_source, match, cands))

    answers: dict[str, JevResult] = {}
    keyed: dict[str, dict[str, tuple[str, str]]] = {}
    if jev.enabled():
        rows = []
        for spf, orig, _s, _m, _src, match, cands in scored:
            top = sorted((c for c in cands if c[0] > 0), key=lambda c: -c[0])
            top = top[:jev_p7.MAX_DUP_CANDIDATES]
            keyed[spf.findingId] = {f"c{i}": (c[1], c[2]) for i, c in enumerate(top)}
            known = None
            if match is not None and (match.knownPattern or match.priorEngagementRef):
                known = {"title": match.closestMatch, "source": match.matchSource,
                         "remediation": match.suggestedRemediation}
            rows.append((orig or {"id": spf.findingId, "title": spf.title},
                         [(f"c{i}", f"{c[1]}: {c[3]}") for i, c in enumerate(top)],
                         known))
        answers = jev_p7.ask_duplicates(rows, repo=repo, output_dir=output_dir)

    for spf, _orig, best_score, best_match, best_source, match, _cands in scored:
        known_pattern = ""
        prior_ref = ""
        remediation = ""
        if match is not None:
            known_pattern = match.knownPattern
            prior_ref = match.priorEngagementRef
            remediation = match.suggestedRemediation

        if best_score >= 0.6:
            band = "high"
        elif best_score >= 0.35:
            band = "medium"
        elif best_score >= 0.15:
            band = "low"
        else:
            band = "none"

        # Below the floor, report the SCORE but not the match. A named
        # `closestMatch` is an invitation to merge, and a wrong one at a
        # believable number is worse output than none: on one run an unrelated
        # ERC-20 return-value bug was proposed at 0.564 as the closest match for
        # the audit's Critical memory-aliasing finding. The same goes for
        # `knownPattern` — an unrelated pattern string ("division before
        # multiplication") lends the match an authority it has not earned.
        # (#3536)
        if best_score < _DUP_REPORT_FLOOR:
            best_match = ""
            best_source = ""
            known_pattern = ""
            prior_ref = ""

        res = answers.get(spf.findingId)
        if res:
            jrec: dict = {}
            label, a = jev_p7.pick_label(res, "duplicateOf")
            if a is not None:
                jrec["duplicateOf"] = a.record(heuristicValue={
                    "closestMatch": best_match, "score": round(best_score, 3)})
                options = keyed.get(spf.findingId, {})
                if label == "none":
                    best_match, best_source = "", ""
                elif label in options:
                    best_match, best_source = options[label]
            verdict, ka = jev_p7.noul(res, "knownIssue")
            if ka is not None:
                jrec["knownIssue"] = ka.record(heuristicValue={
                    "knownPattern": known_pattern,
                    "priorEngagementRef": prior_ref,
                    "score": match.score if match is not None else 0.0})
                # No known-issue match below the bar: kept only on a yes.
                if verdict is not True:
                    known_pattern = ""
                    prior_ref = ""
            if jrec:
                spf.jev["duplicateLikelihood"] = jrec

        spf.duplicateLikelihood = DuplicateLikelihood(
            score=round(best_score, 3),
            band=band,
            closestMatch=best_match,
            matchSource=best_source,
            knownPattern=known_pattern,
            priorEngagementRef=prior_ref,
            suggestedRemediation=remediation,
        )

    _log(f"scored duplicate likelihood for {len(prep_findings)} findings")


# ── Orchestrator ─────────────────────────────────────────────────────────


def run_automated_severity_prep(
    repo: Path,
    validated_findings: dict,
    test_results: dict,
    scope: dict,
    threat_model: dict,
    *,
    output_dir: Path | None = None,
    corpus: list[dict] | None = None,
    prior_findings: list[dict] | None = None,
    economic_paths: dict | None = None,
    engagement: str = "",
    manual_findings: dict | None = None,
) -> SeverityPrep:
    """Phase 7A orchestrator — run all automated severity prep modules.

    When *economic_paths* (the Phase-6.8 ``economic-attack-paths.json``) is
    supplied, findings referenced by a profitable path are marked ``chainable``
    as an explainable artifact hint for the reviewing agent / Phase 7C — there is
    no programmatic p7B consumer of the flag (7B re-derives chains from the code),
    and the earlier corroboration is preserved through serialization. (#1751)
    """
    _log("starting automated severity prep")

    corpus = corpus or []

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

    # ...and the p4 findings p6 never promoted to a candidate.
    #
    # 7C already reads this third source (#3290: "a manual finding is the MOST
    # trustworthy input this phase has — a human confirmed it"), and 7A did
    # not, so 7B could not either: its input is 7A's output. A confirmed p4
    # finding p6 built no PoC for reached the graded ledger with no impact
    # category, no access level, no platform rubric, no confidence score and no
    # calibration row — and #3444's decision task then asked an agent to "weigh
    # the 7A prep + 7B calibration signals" across thirteen nulls.
    #
    # The findings this hits are not a random sample. They are the
    # trusted-admin, centralization, upgrade-safety and dead-state class:
    # exactly the ones that correctly ship without a runnable exploit, and
    # therefore exactly the ones whose grade rests on a written rationale
    # rather than on a measurement. p6 PoC promotion was an implicit
    # precondition for being calibrated at all. (#3668)
    seen_ids = {str(f.get("id") or f.get("candidateId") or "") for f in findings}
    seen_source_ids = {str(f.get("sourceId") or "") for f in findings if f.get("sourceId")}
    for mf in (manual_findings or {}).get("findings") or []:
        if not isinstance(mf, dict):
            continue
        # A pack's static hit is not something "a human confirmed": the bridge
        # wrote it. Unproven, it stays in p4 and p6. (AUDIT-201)
        if unproven_pack_row(mf):
            continue
        mid = str(mf.get("id") or "")
        if mid and mid not in seen_ids and mid not in seen_source_ids:
            findings.append(mf)
            seen_ids.add(mid)

    # 7A.1
    _log("── 7A.1 Impact Categorisation ──")
    # Feed the threat model so impact is floored by the value/actor at risk, not
    # anchored to PoC presence. (#1964/#1273)
    limitations: list[str] = []
    not_graded: list[dict] = []

    # The typed model's 7A answers, one request per gradeable finding (rows
    # 7.1 to 7.5, 7.7, 7.8, 7.15). Off, this is `{}` and no file is read, so
    # every module below runs exactly its keyword path. (#3719)
    jev_answers: dict = {}
    jev_chain: dict = {}
    if jev.enabled():
        platform_raw = (
            (scope.get("engagement") or {}).get("platform")
            or scope.get("platform") or ""
        ).lower().strip() if isinstance(scope, dict) else ""
        jev_answers = jev_p7.ask_prep(
            findings, repo=repo, output_dir=output_dir,
            threat_ctx=build_threat_context(threat_model),
            platform=_PLATFORM_ALIASES.get(platform_raw, ""),
            mapped=_CLASSIFICATION_TO_IMPACT,
        )
        jev_chain = jev_p7.ask_chain_pairs(
            jev_p7.chain_candidates(token_chain_pairs(findings), findings),
            {str(f.get("id") or f.get("candidateId") or ""): f for f in findings},
            repo=repo, output_dir=output_dir,
            artifact=jev_p7.PREP, field="triagePreFill.chainable",
        )

    prep_findings = categorise_impact(
        findings, threat_model, limitations, not_graded, jev_answers)

    # 7A.1b — corroborate `chainable` against Phase-6.8 economic attack paths:
    # a finding a profitable path rests on is chain-corroborated. (#1176)
    if economic_paths:
        _corroborate_economic_paths(prep_findings, economic_paths)

    # 7A.2 — corroborate `realistic` against p5 reproductions (test-results.json);
    # `violatesAssumptions` against the p2 threat model (trust boundaries /
    # environment assumptions).
    _log("── 7A.2 Triage Pre-Fill ──")
    prefill_triage(prep_findings, findings, test_results, threat_model,
                   jev_answers, jev_chain)

    # 7A.3 — corroborate `hasPoc` against p5 reproductions (test-results.json);
    # confidence against the p2 threat model (anticipated boundary/assumption/bug
    # class).
    _log("── 7A.3 Confidence Auto-Score ──")
    score_confidence(prep_findings, findings, test_results, threat_model,
                     jev_answers)

    # 7A.5
    _log("── 7A.5 Duplicate-Likelihood Scoring ──")
    score_duplicate_likelihood(
        prep_findings, findings, corpus, prior_findings, engagement=engagement,
        repo=repo, output_dir=output_dir,
    )

    # 7A.4
    _log("── 7A.4 Platform Rubric Lookup ──")
    lookup_platform_rubric(prep_findings, scope, limitations, jev_answers)

    result = SeverityPrep(
        findings=prep_findings, coverageLimitations=limitations,
        notGraded=not_graded)

    if output_dir:
        import json

        save_raw(
            output_dir, "severity-prep-summary",
            json.dumps(result.to_dict(), indent=2),
        )

    _log("automated severity prep complete")
    return result
