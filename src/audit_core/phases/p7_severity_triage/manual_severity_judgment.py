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
from collections.abc import Mapping
from pathlib import Path

from audit_core.exploit_chaining import canonical_severity, severity_rank
from audit_core.jev import JevAnswer
from audit_core.models import (
    TriagedEconomics,
    TriagedFinding,
    TriagedFindings,
    TriagedPoCInfo,
)
from audit_core.phases.p7_severity_triage import jev_signals as js7
from audit_core.phases.p7_severity_triage.automated_severity_prep import (
    _CLASSIFICATION_TO_IMPACT,
    JevByFinding,
    resolve_confidence,
)
from audit_core.runner import log, save_raw

PHASE = "7C"

_VALID_SEVERITIES = frozenset({
    "critical", "high", "medium", "low", "informational",
})

# Derived from the canonical ladder in ``exploit_chaining`` rather than
# re-declared, so the #1174 "the two phases can never drift" promise covers 7C
# as well — the table *and* the unknown-label default. (#2213)
_SEVERITY_RANK: dict[str, int] = {
    label: severity_rank(label) for label in _VALID_SEVERITIES
}


def _ladder_rank(sev: str) -> int | None:
    """Canonical rank of ``sev``, or ``None`` when it is off the ladder.

    Platform labels below the reporting bar — ``qa`` (Code4rena / CodeHawks),
    ``invalid`` (Sherlock) — are not ladder labels, and neither is an absent
    ``chainedSeverity``. Defaulting them to Medium made them look escalatable
    and let 7C promote a non-payable finding to High; it also let a missing
    ``chainedSeverity`` blank a finding's grade outright. (#2213, #2217)
    """
    return _SEVERITY_RANK.get(_norm_sev(sev))

# ── Sherlock strict-Medium loss floor (doc 7.3.3) ────────────────────────
#
# Sherlock enforces explicit loss thresholds below which a finding is invalid
# regardless of correctness: a RELATIVE floor (min % of affected funds / TVL)
# AND an ABSOLUTE floor (min dollar amount). A finding must clear BOTH to grade
# Medium; High requires clearing the (higher) High floors. These are DOCUMENTED
# DEFAULTS — Sherlock's own figures are version-specific — so they live in named
# constants and are OVERRIDABLE via the phase ``params`` dict
# (``params["sherlock"]``), letting an operator retune to a contest's current
# rules. The floor is only APPLIED when a loss magnitude is KNOWN; an unknown
# magnitude degrades gracefully (no downgrade). (#1189)
_SHERLOCK_MED_REL = 0.0001   # Medium: ≥ 0.01% of affected funds / TVL
_SHERLOCK_MED_ABS = 10.0     # Medium: ≥ $10 absolute
_SHERLOCK_HIGH_REL = 0.01    # High:   ≥ 1% of affected funds / TVL
_SHERLOCK_HIGH_ABS = 10.0    # High:   ≥ $10 absolute


def _parse_usd(value: str | float | int) -> float:
    """Convert a human-readable USD string ('$1.2M', '500000') to float.

    Returns 0.0 for anything unparseable — callers treat 0.0 as "unknown".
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


# A dollar amount embedded in prose ("$5M", "up to $250,000").
_LOSS_USD_RE = re.compile(r"\$\s*[\d,]+(?:\.\d+)?\s*[kmb]?", re.IGNORECASE)


def _scope_tvl_usd(scope: dict) -> float:
    """Best-effort scope TVL / value-at-risk in USD, or 0.0 when unknown."""
    scope = scope or {}
    target = scope.get("target") or {}
    tvl = _parse_usd(target.get("tvl", "") or scope.get("tvl", ""))
    if tvl:
        return tvl
    chains = target.get("chains") or scope.get("chains") or []
    chain_total = 0.0
    for ch in chains:
        if isinstance(ch, dict):
            chain_total += _parse_usd(ch.get("tvl", "") or ch.get("valueLocked", ""))
    if chain_total:
        return chain_total
    return _parse_usd(scope.get("valueAtRisk", ""))


def _finding_loss_usd(tf: TriagedFinding) -> float:
    """Largest explicit loss / funds-at-risk figure reachable on a finding.

    Reads a dollar amount from the impact prose and the economics notes — the
    figures earlier phases (p6/p10) surfaced. Returns 0.0 when the finding states
    no magnitude, so the loss floor degrades gracefully instead of downgrading a
    correct finding whose loss simply was not quantified. (#1189)
    """
    best = 0.0
    econ = getattr(tf, "economics", None)
    econ_notes = getattr(econ, "notes", "") if econ is not None else ""
    for text in (getattr(tf, "impact", "") or "", str(econ_notes or "")):
        for m in _LOSS_USD_RE.findall(text):
            best = max(best, _parse_usd(m))
    return best


def _sherlock_thresholds(params: dict | None) -> dict:
    """Resolve Sherlock loss-floor thresholds, applying ``params`` overrides.

    ``params["sherlock"]`` may override any of ``medRel``, ``medAbs``,
    ``highRel``, ``highAbs``. Defaults are the documented Sherlock figures.
    """
    cfg = ((params or {}).get("sherlock") or {}) if isinstance(params, dict) else {}

    def _num(key: str, default: float) -> float:
        try:
            return float(cfg[key])
        except (KeyError, TypeError, ValueError):
            return default

    return {
        "medRel": _num("medRel", _SHERLOCK_MED_REL),
        "medAbs": _num("medAbs", _SHERLOCK_MED_ABS),
        "highRel": _num("highRel", _SHERLOCK_HIGH_REL),
        "highAbs": _num("highAbs", _SHERLOCK_HIGH_ABS),
    }


def apply_sherlock_loss_floor(
    severity: str,
    loss_usd: float,
    tvl_usd: float,
    *,
    params: dict | None = None,
) -> tuple[str, str]:
    """Enforce Sherlock's strict-Medium loss floor (doc 7.3.3).

    ``severity`` is the current (post-label-map) grade. Only ``high``/``medium``
    are subject to the floors. Returns ``(new_severity, note)`` where ``note`` is
    empty when nothing changed:

    * A Medium/High that fails the Medium floor → ``invalid`` (Sherlock has no
      Low bucket, so sub-Medium is non-payable).
    * A High that clears Medium but fails the High floor → ``medium``.

    A floor is only *applied* when the relevant magnitude is KNOWN: the absolute
    floor needs the loss figure; the relative floor additionally needs the TVL.
    When the loss magnitude is unknown (``loss_usd <= 0``) nothing is downgraded
    — degrade gracefully rather than spuriously invalidate. (#1189)
    """
    sev = _norm_sev(severity)
    if sev not in ("high", "medium"):
        return sev, ""
    if loss_usd <= 0:
        # Magnitude unknown — cannot positively fail a floor, so no downgrade.
        return sev, ""

    th = _sherlock_thresholds(params)
    rel = (loss_usd / tvl_usd) if tvl_usd and tvl_usd > 0 else None

    def _fails(abs_floor: float, rel_floor: float) -> bool:
        # Fail if a KNOWN magnitude is below a floor. The relative floor is only
        # evaluated when TVL is known (rel is not None).
        if loss_usd < abs_floor:
            return True
        return rel is not None and rel < rel_floor

    # Below the strict-Medium floor → invalid (non-payable), regardless of grade.
    if _fails(th["medAbs"], th["medRel"]):
        return "invalid", (
            f"Sherlock 7.3.3 strict-Medium floor: loss ${loss_usd:,.0f}"
            + (f" ({rel:.4%} of TVL)" if rel is not None else "")
            + f" below Medium floor (≥${th['medAbs']:,.0f} and ≥{th['medRel']:.4%})"
            f", which is invalid"
        )

    # Clears Medium; a High that fails the High floor drops to Medium.
    if sev == "high" and _fails(th["highAbs"], th["highRel"]):
        return "medium", (
            f"Sherlock 7.3.3 High floor: loss ${loss_usd:,.0f}"
            + (f" ({rel:.4%} of TVL)" if rel is not None else "")
            + f" clears Medium but is below High floor (≥{th['highRel']:.2%})"
            f", so it is capped at Medium"
        )

    return sev, ""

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
    """Normalise a severity label to the canonical lowercase form.

    The docstring always claimed "canonical"; the body only lowercased, so
    `info` survived beside `informational` as a second bucket -- and `info` is
    off this module's ladder entirely, which put four findings graded at the
    lowest VALID tier into the same class as `qa` and `invalid` (the labels
    #2213/#2217 deliberately excluded as below the reporting bar). They could
    not satisfy the chain-escalation rule, were skipped by the trusted-role
    ceiling's rank comparison, and any `max` over ranks dropped them. The alias
    table lives beside the canonical ladder in `exploit_chaining` so p4's write
    path, `validate` and this module cannot disagree. (#3449)
    """
    return canonical_severity(sev)


# Prose → enum, inverted from 7A's own label table so the two cannot drift.
# Where two enums share a label ("Dilution / unfair redemption") the first
# declared wins, matching the previous search order. (#2224)
_PROSE_TO_IMPACT: dict[str, str] = {}
for _enum, (_label, _sev) in _CLASSIFICATION_TO_IMPACT.items():
    _PROSE_TO_IMPACT.setdefault(_label.strip().lower(), _enum)
del _enum, _label, _sev


def _words(text: str) -> list[str]:
    return re.findall(r"[a-z0-9]+", (text or "").lower())


def _is_subsequence(needle: list[str], hay: list[str]) -> bool:
    """Every ``needle`` word appears in ``hay``, in order, allowing gaps.

    Word-prefix matching, so "leak" matches "leakage".
    """
    it = iter(hay)
    return all(any(h.startswith(n) for h in it) for n in needle)


def _impact_enum(classification: str, prose: str) -> str:
    """Canonical impact-category enum.

    Prefers the classification enum; otherwise recovers it from 7A's
    human-readable prose ("User fund theft (permissionless)" → "theft").

    The prose match is a word *subsequence*, not a contiguous substring: 7A
    writes "Permanent fund freeze" / "Temporary fund freeze" / "Trust model
    violation", and an interposed word defeated the old ``-``→space
    normalisation, so those three categories were unrecoverable and landed
    empty — including as the SARIF rule id, which bucketed every affected
    finding under the generic "triaged-finding". This fallback only runs for
    records carrying neither ``classification`` nor ``suggestedClassification``
    — exactly when it is the last line of defence. (#2224)
    """
    cls = (classification or "").strip().lower()
    if cls in _IMPACT_ENUMS:
        return cls
    low = (prose or "").strip().lower()
    if not low:
        return cls
    exact = _PROSE_TO_IMPACT.get(low)
    if exact:
        return exact
    hay = _words(low)
    for e in _IMPACT_ENUMS:
        if _is_subsequence(e.split("-"), hay):
            return e
    return cls


def _log(msg: str) -> None:
    log(PHASE, msg)


#: A p5 property-violation record. p5 files each violated property as its own
#: upstream row, and p6 carries them forward as candidates.
_PROPERTY_ID_RE = re.compile(r"^(DYN|INV|PROP)-", re.I)

#: A record whose identity is a *file* — a generated harness or PoC scaffold,
#: not a defect. ``.t.sol`` / ``.sol`` / ``.ts`` with no prose title is the shape.
_SCAFFOLD_RE = re.compile(
    r"(?:^|[\\/])(?:Exploit_|PocHarness|Differential|AuditCore|Invariants?|"
    r"Handler|Consolidated)\w*\.(?:t\.sol|sol|ts)$|\.(?:t\.sol|ts)$", re.I
)


#: Words a property record uses to say it HELD. A property that held is not a
#: finding: it is the opposite of one. (#3534)
_HELD_WORDS = frozenset({
    "pass", "passed", "held", "holds", "proven", "proved", "verified",
    "not-violated", "no-violation", "satisfied", "ok", "green",
})

#: …and to say it was VIOLATED.
_VIOLATED_WORDS = frozenset({
    "fail", "failed", "violated", "violation", "broken", "counterexample",
    "falsified", "red",
})


def property_held(rec: dict) -> bool:
    """Whether a p5 property record says the property HELD. Pure. (#3534)

    The polarity was never read. Every ``DYN-*`` row arrived as
    ``property-violation`` at a default Medium severity, so
    ``invariant_notional_conservation`` — which survived 256 runs at depth 64,
    16,384 calls, 0 reverts, and sits in the regression set — became a Medium
    finding. That makes a good dynamic suite a false-positive generator.

    Positive evidence only. An ambiguous record stays a violation, because this
    module's rule is that over-reporting one row is recoverable and losing a
    real finding is not.
    """
    if not isinstance(rec, dict):
        return False
    if rec.get("violated") is False:
        return True
    for key in ("result", "status", "outcome", "verdict"):
        word = str(rec.get(key) or "").strip().lower()
        if word in _VIOLATED_WORDS:
            return False
        if word in _HELD_WORDS:
            return True
    if rec.get("proven") is True or rec.get("provenProperty") is True:
        return True
    return False


def _record_kind(rec: dict) -> str:
    """What *rec* actually is: a defect, a property violation, or bookkeeping.

    Everything reaching p7 is re-keyed into the positional ``CAND-NNN``
    namespace, which erases provenance. On one run that made 148 records look
    like 148 findings when only 105 were: 17 were p5 property rows and 26 were
    p6 scaffold artefacts keyed to a file path. Counted naively the report
    publishes ~1.4x the real total and grades test-harness paths as bugs.

    Classified from what survives the re-keying — the ``sourceId`` back-ref and
    the title — and defaults to ``finding``, so a record this cannot categorise
    is still reported rather than silently dropped. Over-reporting one row is
    recoverable; losing a real finding is not. (#3348)
    """
    src = str(rec.get("sourceId") or "").strip()
    title = str(rec.get("title") or "").strip()

    explicit = str(rec.get("recordKind") or "").strip()
    if explicit:
        return explicit
    if _PROPERTY_ID_RE.match(src) or _PROPERTY_ID_RE.match(
            str(rec.get("id") or "")):
        return "property-held" if property_held(rec) else "property-violation"
    # A title that is only a path/filename names an artefact, not a defect. A
    # real finding title is prose, so require the whole title to be the path.
    if title and " " not in title and _SCAFFOLD_RE.search(title):
        return "scaffold-artifact"
    return "finding"


# ── 7C.1  Final Severity Judgment ────────────────────────────────────────


def assign_severity(
    severity_prep: dict,
    severity_calibration: dict,
    validated_findings: dict,
    manual_findings: dict | None = None,
) -> list[TriagedFinding]:
    """Combine 7A prep, 7B calibration, and 6C findings into triaged findings.

    ``manual_findings`` (the p4 ``findings.json``) plays two roles. It supplies the
    auditor's ``add_finding`` severity as the *prior*: when a finding carries one it
    seeds ``severity`` and the 7A/7B heuristic is preserved as ``suggestedSeverity``,
    rather than the heuristic silently overwriting the auditor's grade; only when no
    prior exists does the heuristic seed ``severity`` (#1960). It is also a **record
    source** in its own right — a finding recorded by ``add_finding`` and never
    promoted through p6 used to contribute no record at all, so a whole manual review
    could reach p8 as an empty report (#3290).
    """
    triaged: list[TriagedFinding] = []

    # Build lookup maps
    prep_map: dict[str, dict] = {}
    for pf in severity_prep.get("findings") or []:
        if isinstance(pf, dict):
            prep_map[pf.get("findingId", "")] = pf

    # 7A's coverage DECISION, not an advisory. `is_gradeable` refused these
    # records and the refusal used to reach this module only as English prose in
    # `coverageLimitations` truncated at 8 ids — so all 25 were re-admitted and
    # graded Medium by the default path, which is #3448's 22% inflation
    # reappearing one phase downstream. Marked, never dropped: they arrive with
    # `recordKind: "lead"`, which `TriagedFindings.realFindings` already
    # excludes and which leaves `severity` blank the way `property-held` and
    # `scaffold-artifact` do. (#3609)
    not_graded: dict[str, str] = {}
    for row in severity_prep.get("notGraded") or []:
        if isinstance(row, dict) and str(row.get("id") or "").strip():
            not_graded[str(row["id"]).strip()] = str(row.get("reason") or "")

    cal_map: dict[str, dict] = {}
    for cf in severity_calibration.get("findings") or []:
        if isinstance(cf, dict):
            cal_map[cf.get("findingId", "")] = cf

    # Auditor prior: p4 add_finding severity, keyed by the finding's own id so a
    # triaged record can resolve it via its sourceId (candidate → p4 finding) or
    # its own id. Blank severities are skipped so they never shadow the heuristic.
    prior_sev: dict[str, str] = {}
    for mf in (manual_findings or {}).get("findings") or []:
        if isinstance(mf, dict):
            fid = str(mf.get("id") or mf.get("findingId") or "")
            sev = _norm_sev(mf.get("severity", ""))
            if fid and sev:
                prior_sev[fid] = sev

    # Iterate validated findings AND candidate-only records. 7A/7B keep both
    # alive, so a candidate promoted for investigation but not merged into
    # findings[] must still reach triaged-findings.json (deduped by id).
    records: list[dict] = []
    seen_ids: set[str] = set()
    # p6 re-IDs every p4 finding as ``CAND-NNN`` but *preserves the original* as
    # ``sourceId``. Deduping on ``id`` alone therefore kept both copies of the
    # same bug: on a real run 52 findings became 93 records (52 F-* + 38 CAND-* +
    # 3 DYN-*) and report.json published "High 25 / Medium 39" against a true
    # 13/21. The key was always available — it just was not used. Track the
    # source ids the p6 records already represent and skip the p4 originals they
    # stand for, while keeping a p4 finding that p6 never saw. (#3301)
    seen_source_ids: set[str] = set()

    def _remember(rec: dict, rid: str) -> None:
        seen_ids.add(rid)
        src = str(rec.get("sourceId") or "").strip()
        if src:
            seen_source_ids.add(src)

    for vf in validated_findings.get("findings") or []:
        if isinstance(vf, dict):
            records.append(vf)
            _remember(vf, vf.get("id", ""))
    for cand in validated_findings.get("candidates") or []:
        if isinstance(cand, dict):
            cid = cand.get("id", "") or cand.get("candidateId", "")
            if cid and cid not in seen_ids:
                records.append(cand)
                _remember(cand, cid)

    # …and the auditor's own p4 findings store. It used to be consulted *only* as
    # the ``prior_sev`` lookup above, so a finding recorded by ``add_finding`` and
    # never promoted through p6 contributed no record at all: triaged-findings.json
    # came back empty, severity_prep saw 0, and the p8 report shipped with none of
    # the hand-found bugs. Passing ``--findings`` did not help, because that
    # argument fed the prior map rather than the record list. A manual finding is
    # the *most* trustworthy input this phase has — a human confirmed it — so it is
    # now a first-class record source, deduped by id against p6 so a finding that
    # did go through exploit validation keeps its richer record. (#3290)
    for mf in (manual_findings or {}).get("findings") or []:
        if isinstance(mf, dict):
            mid = str(mf.get("id") or mf.get("findingId") or "")
            # ``mid in seen_source_ids`` is the p6-already-represents-this test:
            # a p4 finding promoted through exploit validation is present as its
            # CAND-* record, which is the richer one. A p4 finding p6 never saw
            # still gets in — that is the #3290 guarantee and it is unaffected.
            if mid and mid not in seen_ids and mid not in seen_source_ids:
                records.append(mf)
                seen_ids.add(mid)

    kind_counts: dict[str, int] = {}
    for vf in records:
        fid = vf.get("id", "") or vf.get("candidateId", "")
        title = vf.get("title", "")
        kind = "lead" if fid in not_graded else _record_kind(vf)
        prep = prep_map.get(fid, {})
        cal = cal_map.get(fid, {})

        # Heuristic severity from the 7A/7B signals: prefer calibration
        # suggestion, fall back to prep typical. Persist lowercase — the 7.5
        # schema, platform leaves and _SEVERITY_RANK are all lowercase, so a
        # Title-case "Medium" silently fails consumers.
        heuristic = _norm_sev(
            cal.get("severitySuggestion", "")
            or (prep.get("platformRubric") or {}).get("suggestedSeverity", "")
            or prep.get("typicalSeverity", "")
            or "Medium"
        )
        # The auditor's p4 severity (matched via sourceId → p4 finding id, then
        # the finding's own id) is the prior and wins as the base ``severity``;
        # the heuristic is kept as ``suggestedSeverity`` so it informs rather than
        # overrides the auditor's grade. Absent a prior, the heuristic seeds
        # ``severity`` (unchanged behaviour). (#1960)
        prior = prior_sev.get(vf.get("sourceId", "")) or prior_sev.get(fid, "")
        severity = prior or heuristic

        # A record that is not a defect carries NO severity band. The default
        # "Medium" above is a fallback for a finding whose signals were thin,
        # and applying it to a property that HELD, or to a generated harness
        # path, is what let a passing invariant land in the severity artefact
        # as a Medium. Blank, not "info": the grade does not apply. (#3534)
        # A LEAD is the same category of non-defect: 7A refused to grade it
        # because it carries no classification, root cause or impact, and the
        # default "Medium" is the fallback for a finding whose signals were
        # thin, not for a record with no content. (#3609)
        if kind in ("property-held", "scaffold-artifact", "lead"):
            severity = heuristic = ""

        # Confidence: prefer the calibrated band (#1301) that compounds
        # detection × validation × economics; fall back to the coarse 7A.3
        # signal-count auto-score, then to "medium".
        confidence = resolve_confidence(prep) or "medium"

        # Access from prep. This used to fall back to "permissionless", which
        # undid 7A's `_infer_access_level` fix one step later: a record with no
        # prep row (one that reached the ledger by another route, #3668) was
        # graded as "anyone can do this" on no evidence at all, and every cap
        # keyed on permissionless fired on it. Absence of evidence is not
        # evidence of permissionlessness, so the fallback is 7A's own
        # "unknown" -- which no trusted-role ceiling or platform cap keys on --
        # and the record says the signal was missing. (#3897)
        access = str(prep.get("accessLevel") or "").strip() or "unknown"
        missing_access = access == "unknown"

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
            recordKind=kind,
            severity=severity,
            suggestedSeverity=heuristic,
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
        if missing_access:
            tf.conditions = (
                "access level unknown: 7A recorded no access signal for this "
                "record, so no access-keyed cap was applied"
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
                # The determinacy markers, or the booleans above become a
                # verdict they were never entitled to be. #3439 and #3492 fixed
                # this in `validated-findings.json` and neither survived the
                # copy, because the target dataclass had nowhere to put them.
                # (#3667)
                determined=bool(econ_data.get("determined", False)),
                outcome=str(econ_data.get("outcome", "") or ""),
                notes=econ_data.get("notes", ""),
            )

        # Assumptions from validated finding
        assumptions = vf.get("preconditions") or vf.get("assumptions") or []
        if isinstance(assumptions, list):
            tf.assumptions = [str(a) for a in assumptions if a]

        triaged.append(tf)

    mark_duplicates(triaged, records)
    for tf in triaged:
        kind_counts[tf.recordKind] = kind_counts.get(tf.recordKind, 0) + 1

    # Say the breakdown out loud. "148 records" is the number a reader will
    # otherwise quote, and only the `finding` count is a finding count. (#3348)
    real = kind_counts.get("finding", 0)
    non_findings = {k: v for k, v in kind_counts.items() if k != "finding"}
    if non_findings:
        detail = ", ".join(f"{v} {k}" for k, v in sorted(non_findings.items()))
        _log(f"assigned severity to {len(triaged)} records: {real} FINDINGS "
             f"plus {detail}. Quote {real}, not {len(triaged)}")
    else:
        _log(f"assigned severity to {len(triaged)} findings")
    return triaged


def dedupe_key(rec: dict) -> str:
    """What makes two records the same bug: file + function + classification.

    Duplicates in an audit are findings that share a **mechanism and a locus**,
    and lane specialists routinely write the same bug up in quite different
    language — which is exactly why it needs detecting. This is
    ``dedup.locus_fingerprint``, the key #1305/#3451 already settled: both
    halves of the locus are required, so a locus-less record is never collapsed
    into anything and a file alone cannot fold a Low into a Critical. (#3534)
    """
    from audit_core.dedup import locus_fingerprint

    return locus_fingerprint(rec) if isinstance(rec, dict) else ""


def mark_duplicates(
    triaged: list[TriagedFinding], records: list[dict],
) -> list[str]:
    """Mark, never drop, records another record already covers. (#3534)

    Three id namespaces merge here — ``CAND-*`` from p6, ``F-*`` from p4,
    ``DYN-*`` from p5 — and #3301 deduped the p4/p6 pair by ``sourceId``. What
    it cannot catch is two *different* p4 findings that are the same bug: on one
    run 12 such clusters had to be collapsed by hand and the undeduped total was
    122 against a true 37, so every severity band was inflated.

    The later record is marked ``duplicate`` with ``duplicateOf`` pointing at the
    first. Marked rather than removed: a wrong collapse would delete a real
    finding, and that is not recoverable, while a wrongly-marked duplicate is
    one field away from being read back.
    """
    first: dict[str, str] = {}
    notes: list[str] = []
    for tf, rec in zip(triaged, records, strict=False):
        if tf.recordKind != "finding":
            continue
        key = dedupe_key(rec)
        if not key:
            continue
        if key in first:
            tf.recordKind = "duplicate"
            tf.duplicateOf = first[key]
            notes.append(
                f"{tf.id} duplicates {first[key]}: same file, function and "
                f"classification ({key}). Marked, not dropped"
            )
            continue
        first[key] = tf.id
    if notes:
        _log(f"collapsed {len(notes)} duplicate record(s) on (locus, root cause)")
    return notes


def orphan_warnings(
    triaged: list[TriagedFinding], severity_prep: dict, severity_calibration: dict,
) -> list[str]:
    """Records that appear in no 7A/7B artefact, as a warning on THIS artefact.

    ``prepare_severity_decisions`` already diagnoses this correctly ("53 of them
    appear only in triaged-findings.json"), and that note being a line in a
    downstream tool's output is the whole problem: it is easy to miss and it
    does not travel with the artefact the report is built from. (#3534)
    """
    known = {
        str(r.get("findingId") or r.get("id") or "")
        for src in (severity_prep, severity_calibration)
        for key in ("findings", "prepared", "calibrations", "records")
        for r in (src or {}).get(key) or []
        if isinstance(r, dict)
    }
    known.discard("")
    if not known:
        return []
    orphans = [
        f.id for f in triaged
        if f.recordKind == "finding" and f.id and f.id not in known
    ]
    if not orphans:
        return []
    return [
        f"{len(orphans)} record(s) appear only here, in no 7A prep or 7B "
        f"calibration artefact, so their severity rests on the fallback "
        f"heuristic alone: {', '.join(orphans[:20])}"
        + (f" (+{len(orphans) - 20} more)" if len(orphans) > 20 else "")
    ]


# ── 7C.1b  Typed-model duration, record kind, proposed duplicate ─────────


def apply_record_answers(triaged: list[TriagedFinding], jev: JevByFinding = None) -> None:
    """Apply the 7.12 answers after :func:`assign_severity`. Mutates in-place.

    * ``duration`` follows a Choice {permanent, temporary, none} at the
      threshold; it used to be ``permanent`` whenever the class said so.
    * The record-kind Choice is ADVISORY: it is stamped beside
      ``_record_kind``'s answer and never sets ``recordKind``, because the
      partition by ``recordKind`` is what the report counts (§2.3).
    * The duplicate Choice becomes ``proposedDuplicateOf`` for the agent to
      confirm. ``mark_duplicates`` still writes ``duplicateOf`` only from the
      locus fingerprint (#1305, #3451), so a reworded duplicate is proposed,
      never collapsed (#3534).

    A no-op without answers. (#3791)
    """
    if not jev:
        return
    ids = {tf.id for tf in triaged}
    for tf in triaged:
        answers = jev.get(tf.id) or {}
        if not answers:
            continue
        ans = answers.get("duration")
        if ans is not None:
            picked = js7.confident_label(ans, js7.DURATION_TAU)
            js7.stamp(tf.jev, "duration", ans, heuristic=tf.duration,
                      applied=picked is not None, answer=picked or "unknown")
            if picked is not None:
                tf.duration = picked
        ans = answers.get("recordKind")
        if ans is not None:
            picked = js7.confident_label(ans, js7.RECORD_KIND_TAU)
            js7.stamp(tf.jev, "recordKind", ans, heuristic=tf.recordKind,
                      applied=False, answer=picked or "unknown")
        ans = answers.get("duplicateOf")
        if ans is not None:
            picked = js7.confident_label(ans, js7.DUPLICATE_TAU)
            applied = bool(picked) and picked in ids and picked != tf.id
            js7.stamp(tf.jev, "proposedDuplicateOf", ans, heuristic=tf.duplicateOf,
                      applied=applied, answer=picked or "unknown")
            if applied:
                tf.proposedDuplicateOf = str(picked)


def duplicate_candidates(tf: TriagedFinding, triaged: list[TriagedFinding],
                         raw: Mapping[str, dict]) -> list[dict]:
    """In-scope records a 7.12 duplicate Choice is asked over. Pure. (#3791)

    Other findings with the same impact category or in the same file: the
    records that could share a mechanism, which is what #3534's reworded
    duplicates did while their locus strings differed.
    """
    def _file(t: TriagedFinding) -> str:
        loc = js7.finding_locus(raw.get(t.id) or {})
        return loc[0].rsplit("/", 1)[-1].lower() if loc else ""

    mine = _file(tf)
    out = []
    for other in triaged:
        if other.id == tf.id or other.recordKind not in ("finding", "duplicate"):
            continue
        if ((tf.impactCategory and other.impactCategory == tf.impactCategory)
                or (mine and _file(other) == mine)):
            out.append({**(raw.get(other.id) or {}), "id": other.id, "title": other.title,
                        "rootCause": other.rootCause, "impact": other.impact})
    return out[:js7.DUPLICATE_OF_CANDIDATES_MAX]


def ask_triaged_questions(repo: Path | None, output_dir: Path | None,
                          triaged: list[TriagedFinding], raw: Mapping[str, dict],
                          threat_model: dict) -> js7.Asked:
    """Shell: one Jev request per graded record (7.12, 7.13). (#3791, #3796)"""
    def build() -> list[js7.Request]:
        tm_list = threat_model_assumptions(threat_model)
        reqs: list[js7.Request] = []
        for i, tf in enumerate(triaged):
            if tf.recordKind != "finding" or not tf.id:
                continue
            record = {**(raw.get(tf.id) or {}), "id": tf.id, "title": tf.title,
                      "rootCause": tf.rootCause, "impact": tf.impact}
            state, qs = js7.triaged_request(
                repo, record,
                duplicate_candidates=duplicate_candidates(tf, triaged, raw),
                assumptions=tf.assumptions, tm_assumptions=tm_list)
            base = f"{js7.TRIAGED_ARTIFACT}#findings[{i}]"
            reqs.append((tf.id, state, qs, js7.consumers_for(base, qs, js7.TRIAGED_FIELDS)))
        return reqs

    return js7.ask_requests(output_dir, builder=build)


def _raw_records(validated_findings: dict, manual_findings: dict | None) -> dict[str, dict]:
    """Every upstream record by id, for the locus a typed question reads."""
    out: dict[str, dict] = {}
    for src in ((validated_findings or {}).get("findings") or [],
                (validated_findings or {}).get("candidates") or [],
                (manual_findings or {}).get("findings") or []):
        for r in src:
            if isinstance(r, dict):
                rid = str(r.get("id") or r.get("candidateId") or r.get("findingId") or "")
                if rid and rid not in out:
                    out[rid] = r
    return out


# ── 7C.2  Assumption Validation ──────────────────────────────────────────


def threat_model_assumptions(threat_model: dict) -> list[str]:
    """The unenforced threat-model assumptions, lowercased, in a stable order.

    Sorted, because :func:`validate_assumptions` iterates a set, and a typed
    question must name each assumption by a stable index. (#3796)
    """
    out: set[str] = set()
    raw = (
        threat_model.get("environmentAssumptions")
        or threat_model.get("assumptions")
        or []
    ) if isinstance(threat_model, dict) else []
    if isinstance(raw, list):
        for a in raw:
            if isinstance(a, str):
                if a:
                    out.add(a.lower())
            elif isinstance(a, dict):
                if a.get("enforcedInCode"):
                    continue
                text = a.get("assumption", "") or a.get("description", "") or a.get("text", "")
                if text:
                    out.add(text.lower())
    return sorted(out)


def _word_contradiction(a: str, b: str) -> bool:
    """The trusted / untrusted word test, one pair."""
    a_t, a_u = bool(_TRUSTED_RE.search(a)), bool(_UNTRUSTED_RE.search(a))
    b_t, b_u = bool(_TRUSTED_RE.search(b)), bool(_UNTRUSTED_RE.search(b))
    return (b_t and a_u) or (b_u and a_t)


def _judged_contradictions(tf: TriagedFinding, tm_list: list[str],
                           answers: Mapping[str, JevAnswer]) -> int:
    """7.13: contradictions from the typed Nouls, one per finding assumption. (#3796)"""
    found = 0
    for i, assumption in enumerate(tf.assumptions):
        pairs = [(j, answers.get(f"contradicts.{i}.{j}")) for j in range(len(tm_list))]
        if any(a is None for _j, a in pairs):
            continue
        used = [a for _j, a in pairs if a is not None]
        hit = next((j for j, a in pairs
                    if a is not None and float(a.value) >= js7.CONTRADICTION_TAU), None)
        word = next((j for j in range(len(tm_list))
                     if _word_contradiction(assumption.lower(), tm_list[j])), None)
        js7.stamp(tf.jev, f"assumptionContradiction.{i}", used,
                  answer=tm_list[hit] if hit is not None else "",
                  heuristic=tm_list[word] if word is not None else "", applied=True)
        if hit is not None:
            tf.conditions = (
                tf.conditions + "; " if tf.conditions else ""
            ) + f"contradicts assumption: {tm_list[hit]}"
            found += 1
    return found


def validate_assumptions(
    triaged: list[TriagedFinding],
    threat_model: dict,
    jev: JevByFinding = None,
) -> None:
    """Check finding assumptions against threat model. Mutates in-place.

    Reads the canonical ``ThreatModel`` shape p2 actually emits
    (``threat_outputs``): a top-level ``environmentAssumptions`` list whose items
    are ``EnvironmentAssumption`` records carrying the text under the
    ``assumption`` key. Falls back to the legacy top-level ``assumptions`` list
    (with items keyed ``description``/``text``) so older or hand-shaped artifacts
    still parse. Assumptions the code already enforces (``enforcedInCode``) cannot
    be silently violated, so they are skipped — mirroring the #1273 join in
    ``threat_context.build_threat_context``. Before #1752 this read the wrong keys
    (``assumptions``/``description``) and no-oped against a real threat-model.json.

    *jev* replaces the trusted / untrusted word test with a "do these two
    statements contradict each other?" Noul per (finding assumption,
    threat-model assumption) pair, so a contradiction the two words cannot
    express (a finding that assumes a manipulable oracle the threat model
    records as validated) is visible. It stays a warning in ``conditions``:
    never a severity or a status. The word verdict is kept as
    ``heuristicValue``. (#3796)
    """
    # Gather documented assumptions from threat model. Prefer the canonical
    # ``environmentAssumptions``; fall back to the legacy ``assumptions`` list.
    tm_assumptions: set[str] = set()
    raw = (
        threat_model.get("environmentAssumptions")
        or threat_model.get("assumptions")
        or []
    ) if isinstance(threat_model, dict) else []
    if isinstance(raw, list):
        for a in raw:
            if isinstance(a, str):
                if a:
                    tm_assumptions.add(a.lower())
            elif isinstance(a, dict):
                # An assumption enforced in code cannot be silently violated.
                if a.get("enforcedInCode") is True:
                    continue
                text = (
                    a.get("assumption", "")
                    or a.get("description", "")
                    or a.get("text", "")
                )
                if text:
                    tm_assumptions.add(text.lower())

    invalidated = 0
    tm_list = threat_model_assumptions(threat_model) if jev else []
    for tf in triaged:
        answers = (jev or {}).get(tf.id) or {}
        if tm_list and tf.assumptions and any(n.startswith("contradicts.") for n in answers):
            invalidated += _judged_contradictions(tf, tm_list, answers)
            continue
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
        """Rank of the chain's escalation target for ``m``.

        ``-1`` means "no escalation target": an absent or off-ladder
        ``chainedSeverity`` (a hand-edited or partially-written
        severity-calibration.json is a legal shape — ``chainedSeverity``
        defaults to ``""`` on the model). Defaulting it to Medium made such a
        member look escalatable and then wrote the empty string straight onto
        its ``severity``, silently blanking a required enum field that
        report_prep, the SARIF export and the severity histogram all read.
        (#2217, #2213)
        """
        rank = _ladder_rank(_chain(m.id).get("chainedSeverity", ""))
        return -1 if rank is None else rank

    def _current(m: TriagedFinding) -> int:
        """Rank of ``m``'s current severity; ``-1`` for an off-ladder platform
        label (QA / invalid), which chain math must never escalate."""
        rank = _ladder_rank(m.severity)
        return -1 if rank is None else rank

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
        # A member graded with an off-ladder platform label (QA / invalid) is
        # below the reporting bar; it is skipped rather than treated as a
        # Medium waiting to be escalated. A member with no escalation target
        # (_target == -1) is likewise never escalatable. (#2213, #2217)
        escalatable = [
            m for m in group
            if _current(m) >= 0 and _target(m) > _current(m)
        ]
        if not escalatable:
            continue
        rep = min(escalatable, key=lambda m: (-_target(m), order.get(m.id, 0)))
        chained_sev = _norm_sev(_chain(rep.id).get("chainedSeverity", ""))
        if _ladder_rank(chained_sev) is None:
            continue  # never overwrite a grade with an unknown label
        rep.severity = chained_sev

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


#: Per-platform ceiling for a finding whose attacker must already hold a
#: designated role. Both rulebooks state this explicitly:
#:
#:   Code4rena — "All roles assigned by the system are expected to be
#:   trustworthy... Any execution scenario involving privileged functions that
#:   can result in a vulnerability if the function is used with reasonable
#:   assumptions may be classified UP TO A MEDIUM severity level."
#:
#:   Sherlock — "Admin/restricted functions are generally assumed to be used
#:   correctly... Issues that cause loss of funds or state corruption but
#:   require ... restricted roles are classified as MEDIUM."
#:
#: Only platforms with a rule we can cite appear here. Cantina, Immunefi and
#: private engagements are deliberately ABSENT rather than guessed at: inventing
#: a ceiling would silently rewrite grades against a rubric that may not say
#: that. Override per engagement with ``params["trustedRoleCeiling"]``.
_TRUSTED_ROLE_CEILING: dict[str, str] = {
    "code4rena": "medium",
    "codehawks": "medium",
    "sherlock": "medium",
}

#: Access levels meaning the attacker must already hold a role the system grants.
_PRIVILEGED_ACCESS = frozenset({"privileged", "restricted", "trusted"})

def apply_trusted_role_ceiling(
    triaged: list[TriagedFinding], platform: str, *, params: dict | None = None,
) -> list[str]:
    """Clamp role-gated findings to the platform's trusted-role ceiling.

    The rubric layer previously only REMAPPED labels (Critical->High for C4) and
    applied Sherlock's loss floor. It had no notion of *who the attacker has to
    be*, so a finding reachable only by an operator or a restricted agent could
    be reported High on a platform whose rulebook caps exactly that scenario at
    Medium. Internal impact x likelihood is the right way to grade the defect;
    it is not the right way to grade the *submission*.

    Mutates ``severity`` in place and returns the ids it clamped. The pre-clamp
    grade and the reason are appended to ``platformNotes``, so the auditor's own
    judgement stays visible and the downgrade is auditable rather than silent.
    """
    ceilings = dict(_TRUSTED_ROLE_CEILING)
    override = (params or {}).get("trustedRoleCeiling")
    if isinstance(override, dict):
        ceilings.update({str(k).lower(): str(v).lower() for k, v in override.items()})
    ceiling = ceilings.get((platform or "").lower())
    if not ceiling:
        return []

    # Use the canonical ladder rank; an off-ladder label (`qa`, `invalid`) has
    # no rank and is never clamped — it is already below the reporting bar.
    limit = _ladder_rank(ceiling)
    if limit is None:
        return []
    clamped: list[str] = []
    for f in triaged:
        access = str(getattr(f, "access", "") or "").lower()
        if access not in _PRIVILEGED_ACCESS:
            continue
        rank = _ladder_rank(str(getattr(f, "severity", "") or ""))
        if rank is None or rank <= limit:
            continue
        current = _norm_sev(getattr(f, "severity", ""))
        f.severity = ceiling
        clamped.append(getattr(f, "id", ""))
        note = (
            f"[trusted-role ceiling] graded {current} internally, reported "
            f"{ceiling}: the attack requires a designated role ({access}), and "
            f"the {platform} rubric caps such scenarios at {ceiling}."
        )
        existing = str(getattr(f, "platformNotes", "") or "")
        f.platformNotes = f"{existing} {note}".strip()
    return clamped


def apply_platform_overrides(
    triaged: list[TriagedFinding],
    severity_prep: dict,
    scope: dict,
    *,
    params: dict | None = None,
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

    For a Sherlock scope, after the label translation the documented strict-Medium
    **loss floor** (doc 7.3.3) is additionally enforced: a Medium/High whose known
    loss magnitude does not clear the relative-% + absolute-$ floor is downgraded
    (sub-Medium → ``invalid``; a High that clears Medium but not the High floor →
    ``medium``). The floor is only applied when the loss magnitude is known;
    otherwise it degrades gracefully and leaves the grade untouched. The
    thresholds are documented defaults, tunable via ``params["sherlock"]``. (#1189)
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

    # Scope TVL for the Sherlock relative loss floor (shared across findings).
    tvl_usd = _scope_tvl_usd(scope)

    overridden = 0
    floored = 0
    clamped = 0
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
                    f"{eff_platform} rubric: internal grade {cur} maps to {mapped}"
                )
                tf.severity = mapped
                overridden += 1

        # Sherlock strict-Medium loss floor (doc 7.3.3), applied AFTER the label
        # translation so it clamps the platform grade (high/medium). Only fires
        # when the loss magnitude is known — an unknown loss is left untouched.
        if not mismatch and eff_platform == "sherlock":
            new_sev, floor_note = apply_sherlock_loss_floor(
                tf.severity, _finding_loss_usd(tf), tvl_usd, params=params,
            )
            if new_sev != _norm_sev(tf.severity):
                tf.severity = new_sev
                notes.append(floor_note)
                floored += 1

        # Trusted-role ceiling, applied LAST for this finding so it clamps the
        # final platform grade. Uses the same eff_platform / mismatch guard as
        # the label translation — the platform is resolved per finding from its
        # own rubric, so this cannot be hoisted out of the loop.
        if not mismatch:
            if apply_trusted_role_ceiling([tf], eff_platform, params=params):
                clamped += 1
                notes.append(str(tf.platformNotes or "").strip())
                tf.platformNotes = ""

        tf.platformNotes = "; ".join(n for n in notes if n)

    # Trusted-role ceiling, applied LAST so it clamps the final platform grade
    # rather than an intermediate one. Internal impact x likelihood grades the
    # defect; the rubric decides what the SUBMISSION may claim.
    _log(
        f"platform overrides: {overridden} findings re-graded to platform label; "
        f"{floored} Sherlock findings adjusted by loss floor; "
        f"{clamped} clamped to the trusted-role ceiling"
    )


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


def _identity(f: dict) -> str:
    """A finding's STABLE identity, independent of its positional id.

    Upstream ids are positional (`CAND-{idx:03d}` is a running counter over the
    candidate list), so when the candidate set changes — a finding removed
    upstream, another added — every id from the first divergence onward refers
    to a DIFFERENT finding. Keying the merge on the id then grafted the
    auditor's finalSeverity/justification onto an unrelated finding and, because
    the existing non-blank title won, hid the substitution completely.

    Title is the stable handle (`sourceId` where present is stronger still);
    file/line disambiguate two findings that share a title.
    """
    src = str(f.get("sourceId") or "").strip()
    if src:
        return f"src:{src.lower()}"
    title = str(f.get("title") or "").strip().lower()
    if title:
        return f"t:{title}|{f.get('file') or ''}|{f.get('line') or ''}"
    return f"id:{f.get('id') or ''}"


def merge_triaged(existing: dict | None, rebuilt: dict) -> dict:
    """Merge a freshly-rebuilt 7C result over an existing triaged-findings.json.

    Blindly overwriting the file discarded any final-severity edits,
    justifications, or extra keys an auditor added. This upserts by finding
    IDENTITY (existing edits preserved, rebuild fills gaps), keeps findings
    present only in the existing file, and preserves auditor-added top-level
    keys. Re-running with no upstream change reproduces the file. (#1187)

    Matching is by :func:`_identity`, not by id: ids are positional upstream, so
    an id-keyed merge silently mis-attributed severity judgments across
    findings whenever the candidate set changed. Identity-keyed matching also
    means an auditor's judgment correctly FOLLOWS its finding when renumbering
    shifts its id.
    """
    if not existing:
        return rebuilt
    ex_by_key: dict = {}
    for f in existing.get("findings") or []:
        if isinstance(f, dict):
            ex_by_key[_identity(f)] = f

    seen: set = set()
    merged_findings: list = []
    for rb in rebuilt.get("findings") or []:
        key = _identity(rb) if isinstance(rb, dict) else None
        if key and key in ex_by_key:
            # Merge the auditor's record, but the REBUILT id wins: the record
            # must keep the identity the rest of this run refers to.
            merged = _merge_finding(ex_by_key[key], rb)
            if isinstance(rb, dict) and rb.get("id"):
                merged["id"] = rb["id"]
            merged_findings.append(merged)
            seen.add(key)
        else:
            merged_findings.append(rb)
    # Findings only in the existing file are kept so an auditor's own additions
    # (and their judgments) survive a rebuild. Their ids may now collide with a
    # rebuilt record's — ids are positional upstream — so re-key any collision
    # and mark the record, rather than emitting two findings with one id.
    used_ids = {
        f.get("id") for f in merged_findings
        if isinstance(f, dict) and f.get("id")
    }
    for key, ex in ex_by_key.items():
        if key in seen:
            continue
        orphan = dict(ex)
        oid = orphan.get("id")
        if oid in used_ids:
            n = 2
            while f"{oid}-x{n}" in used_ids:
                n += 1
            orphan["id"] = f"{oid}-x{n}"
            orphan["idRekeyedFrom"] = oid
        orphan["staleUpstream"] = True
        used_ids.add(orphan.get("id"))
        merged_findings.append(orphan)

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
    params: dict | None = None,
    manual_findings: dict | None = None,
) -> TriagedFindings:
    """Phase 7C orchestrator — assemble triaged-findings.json from 7A/7B outputs.

    ``params`` carries operator-tunable knobs (e.g. ``params["sherlock"]`` for the
    strict-Medium loss-floor thresholds); the documented defaults apply when it
    is absent. ``manual_findings`` (the p4 ``findings.json``) supplies the
    auditor's ``add_finding`` severity as the prior for each finding (#1960) and is
    itself a record source, so manual findings reach the report without needing a
    p6 promotion (#3290).
    """
    _log("starting manual severity judgment prep")

    # 7C.1
    _log("── 7C.1 Final Severity Judgment ──")
    triaged = assign_severity(
        severity_prep, severity_calibration, validated_findings, manual_findings,
    )

    if not triaged:
        _log("no findings to triage")
        return TriagedFindings()

    # The typed-model answers for 7.12 / 7.13, one request per graded record.
    # Nothing is asked without a key, and every step below then runs exactly
    # as it did. (#3791, #3796)
    jev = ask_triaged_questions(
        repo, output_dir, triaged, _raw_records(validated_findings, manual_findings),
        threat_model).answers or None
    apply_record_answers(triaged, jev)

    # 7C.2
    _log("── 7C.2 Assumption Validation ──")
    validate_assumptions(triaged, threat_model, jev)

    # 7C.3
    _log("── 7C.3 Chain Severity Assignment ──")
    resolve_chains(triaged, severity_calibration)

    # 7C.4
    _log("── 7C.4 Platform Overrides ──")
    apply_platform_overrides(triaged, severity_prep, scope, params=params)

    # 7C.5
    _log("── 7C.5 Edge-Case Re-Grading ──")
    apply_edge_case_adjustments(triaged, severity_calibration)

    warnings = [
        f"{f.id} duplicates {f.duplicateOf}"
        for f in triaged if f.recordKind == "duplicate"
    ]
    warnings += orphan_warnings(triaged, severity_prep, severity_calibration)
    result = TriagedFindings(findings=triaged, mergeWarnings=warnings)

    if output_dir:
        save_raw(
            output_dir,
            "triaged-findings-summary",
            json.dumps(result.to_dict(), indent=2),
        )

    real = len(result.realFindings)
    _log(
        f"triaged-findings assembled: {len(triaged)} record(s), {real} of them "
        f"FINDINGS. Quote {real}"
        + (f"; {len(warnings)} merge warning(s) on the artefact" if warnings else "")
    )
    return result
