"""Phase 7 typed-decision signals: the shell half of every p7 Jev consumer. (#3719)

Phase 7 is where a keyword guess changes a grade. The access level is a word
list over the prose and drives every platform cap; the impact category is an
exact lookup that left 30 of 101 findings blank (#3442); the threat-model join
fires on one shared token ("lock" in ``block``); chain edges, duplicate matches
and design-vs-impl are token overlaps and regexes (``docs/jev-integration.md``
§3.7). Each of those is a label, a probability or a level over state the
framework already has, which is the shape the typed model answers.

The split this module keeps is the one every consumer follows (§7):

* **Here, the shell:** build the state (the finding's own text, plus its
  function body from :func:`audit_core.jev_state.function_state` when the
  record names a locus), ask every question about that state in ONE request,
  and return the answers. Nothing is asked, and no state is built, without a
  key: a run without ``TYPESAFE_API_KEY`` writes the artefacts it always wrote.
* **In the pure cores** (``automated_severity_prep``, ``semi_automated_
  calibration``, ``manual_severity_judgment``, ``severity_proposals``,
  ``threat_context``, ``confidence``, ``dedup``): take the answers as plain
  inputs, apply one only when it clears its threshold, keep the heuristic value
  beside it as ``heuristicValue``, and stamp ``jevDecisionId`` /
  ``jevProbability`` / ``jevConfidence`` with :func:`stamp`.

A model answer is a ranking signal. Nothing here sets ``status``, ``verified``,
``poc.verified``, ``recordKind``, ``duplicateOf`` or ``finalSeverity``.

Every threshold below is a PROVISIONAL default. None has been measured: each is
set on the bugbench / contest-corpus run §2.7 calls for, and until then errs to
the heuristic (a Choice needs 0.6 confidence, a Noul 0.7 either way).
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from audit_core import jev
from audit_core.jev import Choice, JevAnswer, Noul, Question, Score
from audit_core.jev_state import function_state

PHASE = "p7"
PREP_ARTIFACT = "p7_severity_triage/severity-prep.json"
CALIBRATION_ARTIFACT = "p7_severity_triage/severity-calibration.json"
TRIAGED_ARTIFACT = "p7_severity_triage/triaged-findings.json"
TASKS_ARTIFACT = "p7_severity_triage/severity-decision-tasks.json"

# ── thresholds (PROVISIONAL: set on the bench, docs/jev-integration.md §2.7) ─

#: 7.1: a Choice fills a blank / unmapped impact category at this confidence.
IMPACT_CATEGORY_TAU = 0.6
#: 7.2: the access-level Choice overrides the keyword guess at this confidence.
ACCESS_LEVEL_TAU = 0.6
#: 7.3: the scope Choice overrides the substring guess at this confidence.
SCOPE_TAU = 0.6
#: 7.4: a triage boolean follows its Noul at P >= τ (True) or P <= 1-τ (False).
TRIAGE_NOUL_TAU = 0.7
#: 7.7: the same rule for the two coarse confidence signals.
CONFIDENCE_NOUL_TAU = 0.7
#: 7.8: a Cantina axis Score is used at this confidence; `hasFundLoss` as a Noul.
CANTINA_AXIS_TAU = 0.6
FUND_LOSS_TAU = 0.7
#: 7.5: a (finding, threat item) pair joins at this probability, and no lower.
THREAT_JOIN_TAU = 0.7
#: 7.5: the impact-floor Score is used at this confidence (else the keyword floor).
THREAT_FLOOR_TAU = 0.6
#: 7.6: a chain edge at P(A enables B or B enables A) >= τ.
CHAIN_EDGE_TAU = 0.7
#: 7.9: the duplicate Choice, the known-issue Noul and the same-mechanism Noul.
DUPLICATE_TAU = 0.6
KNOWN_ISSUE_TAU = 0.7
MECHANISM_TAU = 0.7
#: 7.10: refuted fallback, condition realism, design-vs-impl.
REFUTED_TAU = 0.7
REALISM_TAU = 0.6
DESIGN_TAU = 0.7
#: 7.11: a calibration-mistake predicate follows its Noul either way at τ.
MISTAKE_TAU = 0.7
#: 7.12: duration, the advisory record kind, the proposed duplicate.
DURATION_TAU = 0.6
RECORD_KIND_TAU = 0.6
#: 7.13: a (finding assumption, threat-model assumption) contradiction.
CONTRADICTION_TAU = 0.7
#: 7.14: the severity pre-score reads as a tier at this confidence, else unknown.
SEVERITY_TAU = 0.6

#: Candidate caps, so one request stays one bounded state.
CHAIN_CANDIDATES_MAX = 12
DUPLICATE_TOP_K = 5
DUPLICATE_OF_CANDIDATES_MAX = 12

# ── readings ────────────────────────────────────────────────────────────────

Answers = Mapping[str, JevAnswer]


def confident_label(ans: JevAnswer | None, tau: float) -> str | None:
    """A Choice's label when its confidence clears *tau*, else ``None``.

    Not :meth:`JevAnswer.label`: that folds a low-confidence answer into
    ``"unknown"``, which some consumers (the access level) also offer as a real
    label, and the two must stay distinguishable.
    """
    if ans is None or ans.primitive != "choice":
        return None
    conf = ans.confidence if ans.confidence is not None else ans.probability
    if conf is None or conf < tau:
        return None
    return str(ans.value)


def noul_verdict(ans: JevAnswer | None, tau: float) -> bool | None:
    """A Noul as True (P >= τ), False (P <= 1-τ) or ``None`` (neither)."""
    if ans is None or ans.primitive != "noul":
        return None
    p = float(ans.value)
    if p >= tau:
        return True
    if p <= 1.0 - tau:
        return False
    return None


def score_label(ans: JevAnswer | None, levels: Sequence[str], tau: float) -> str | None:
    """A Score's most probable level name when its confidence clears *tau*."""
    if ans is None or ans.primitive != "score":
        return None
    if ans.confidence is not None and ans.confidence < tau:
        return None
    i = ans.level()
    return levels[i] if 0 <= i < len(levels) else None


def reading(ans: JevAnswer) -> Any:
    """What the model said, for the record: a label, a probability or a level."""
    if ans.primitive == "noul":
        return round(float(ans.value), 4)
    if ans.primitive == "score":
        return ans.level()
    return str(ans.value)


def stamp(target: dict, key: str, answers: JevAnswer | Sequence[JevAnswer], *,
          heuristic: Any, applied: bool, answer: Any = None, **extra: Any) -> None:
    """Record, beside the field it fed, what the model said and what it replaced.

    ``answer`` defaults to :func:`reading` of a single answer. One answer
    stamps its :meth:`~audit_core.jev.JevAnswer.provenance`; several (a join
    over many pairs) stamp every ``jevDecisionIds``.
    """
    rec: dict[str, Any] = {}
    if isinstance(answers, JevAnswer):
        rec["answer"] = reading(answers) if answer is None else answer
        rec["heuristicValue"] = heuristic
        rec["applied"] = applied
        rec.update(answers.provenance())
    else:
        rec["answer"] = answer
        rec["heuristicValue"] = heuristic
        rec["applied"] = applied
        rec["jevDecisionIds"] = [a.decisionId for a in answers]
    rec.update(extra)
    target[key] = rec


# ── state ───────────────────────────────────────────────────────────────────

#: The finding fields a question is asked over. The judgement is about the
#: write-up and the code, never about which detector fired or how many: a
#: question that restates detection double-counts it (§3.7, 7.15).
FINDING_TEXT_KEYS: tuple[str, ...] = (
    "id", "title", "classification", "suggestedClassification", "description",
    "rootCause", "impact", "attackScenario", "invariantViolated", "preconditions",
    "conditions", "assumptions", "requiredActor", "actorTrustLevel",
    "privilegeFlag", "recoveryPath", "status",
)


def _fid(f: Mapping[str, Any]) -> str:
    return str(f.get("id") or f.get("candidateId") or f.get("findingId") or "")


def finding_text(finding: Mapping[str, Any]) -> dict[str, Any]:
    """The finding's own text, non-empty fields only, in a fixed order."""
    out: dict[str, Any] = {}
    for k in FINDING_TEXT_KEYS:
        v = finding.get(k)
        if v in (None, "", [], {}):
            continue
        out[k] = v if isinstance(v, (str, int, float, bool)) else _plain(v)
    if "id" not in out and _fid(finding):
        out["id"] = _fid(finding)
    return out


def _plain(v: Any) -> Any:
    if isinstance(v, (list, tuple)):
        return [str(x) for x in v]
    if isinstance(v, Mapping):
        return {str(k): str(x) for k, x in v.items()}
    return str(v)


def finding_locus(finding: Mapping[str, Any]) -> tuple[str, int | str] | None:
    """``(file, line or function name)`` a record names, or ``None``."""
    file_ = str(finding.get("file") or "").strip()
    fn = str(finding.get("function") or "").strip()
    if not file_:
        combined = str(finding.get("affectedCode") or finding.get("location")
                       or finding.get("locus") or "").strip()
        if ":" in combined:
            left, _, right = combined.partition(":")
            file_ = left.strip()
            right = right.strip().split("-")[0]
            if right.isdigit():
                return (file_, int(right)) if file_ else None
            fn = fn or right.split("(")[0].strip()
        elif "#" in combined:
            file_, _, fn2 = combined.partition("#")
            fn = fn or fn2.strip()
    if not file_:
        return None
    line = finding.get("line")
    if isinstance(line, int) and line > 0:
        return file_, line
    if isinstance(line, str) and line.strip().isdigit():
        return file_, int(line.strip())
    return (file_, fn) if fn else None


def code_state(repo: Path | str | None, finding: Mapping[str, Any]) -> dict[str, Any] | None:
    """The finding's function body and contract context, or ``None``.

    A locus that cannot be resolved (no file, a file outside the repo, a state
    over the cap) is not an error: the question is then asked over the finding
    text alone, which is all the heuristic it replaces ever read.
    """
    loc = finding_locus(finding)
    if loc is None or repo is None:
        return None
    st = function_state(repo, loc[0], loc[1])
    if st.get("skippedReason") or not st.get("function"):
        return None
    return {k: st[k] for k in ("file", "name", "line", "function", "contract_context") if k in st}


def finding_state(repo: Path | str | None, finding: Mapping[str, Any],
                  **extra: Any) -> dict[str, Any]:
    """The state a per-finding request is asked over: text, code, extra facts."""
    state: dict[str, Any] = {"finding": finding_text(finding)}
    code = code_state(repo, finding)
    if code:
        state["code"] = code
    for k, v in extra.items():
        if v not in (None, "", [], {}):
            state[k] = v
    return state


def session_root(output_dir: Path | None) -> Path | None:
    """The audit-output root (``jev-decisions.json`` lives there, not in p7)."""
    return Path(output_dir).parent if output_dir is not None else None


@dataclass
class Asked:
    """What one batch of per-finding requests produced.

    ``answers`` maps a finding id to its answers; a finding with no entry was
    not answered. ``skipped`` holds ``(id, skippedReason)`` for requests the
    model did not answer while it was enabled (over the cap, a transport
    error). ``skippedReason`` is set when the model was off for the whole batch.
    """

    answers: dict[str, dict[str, JevAnswer]] = field(default_factory=dict)
    skipped: list[tuple[str, str]] = field(default_factory=list)
    skippedReason: str = ""

    def of(self, fid: str) -> dict[str, JevAnswer]:
        return self.answers.get(fid, {})

    def limitation(self, what: str) -> str:
        """A strict-mode coverage sentence, or ``""`` when nothing needs saying.

        Silent when the key is unset: that is the default, and the artefact must
        stay byte-identical to a run without the model.
        """
        if self.skippedReason and self.skippedReason != jev.SKIP_NO_KEY:
            return f"{what}: {self.skippedReason}"
        if self.skipped:
            ids = ", ".join(i for i, _ in self.skipped[:8])
            more = "..." if len(self.skipped) > 8 else ""
            return (f"{what}: Jev did not answer for {len(self.skipped)} record(s) "
                    f"({ids}{more}). The heuristic value stands for them. "
                    f"First reason: {self.skipped[0][1]}")
        return ""


Request = tuple[str, dict[str, Any], dict[str, Question], dict[str, str]]


def ask_requests(output_dir: Path | None, build: Iterable[Request] | None = None, *,
                 builder: Any = None) -> Asked:
    """Ask every request in one session. Never raises.

    *builder* is a zero-argument callable that yields the requests. It is only
    called when the model is enabled, so the no-key path reads no source file
    and builds no state. Each request is ``(finding id, state, questions,
    consumers-per-question)``.
    """
    out = Asked()
    with jev.session(session_root(output_dir), phase=PHASE) as js:
        if not js.enabled:
            out.skippedReason = js.skippedReason
            return out
        reqs = list(build if build is not None else (builder() if builder else []))
        reqs = [r for r in reqs if r[2]]
        results = js.ask_many([(st, qs) for _fid2, st, qs, _c in reqs],
                              consumers=[c for *_x, c in reqs])
        for (fid, _st, _qs, _c), res in zip(reqs, results, strict=True):
            if res.answers:
                out.answers[fid] = dict(res.answers)
            else:
                out.skipped.append((fid, res.skippedReason))
    return out


def consumers_for(base: str, questions: Mapping[str, Question],
                  fields: Mapping[str, str]) -> dict[str, str]:
    """``{question: "<artifact>#<record>.<field>"}``; unmapped names use their prefix."""
    out = {}
    for name in questions:
        key = fields.get(name) or fields.get(name.split(".")[0]) or name
        out[name] = f"{base}.{key}"
    return out


# ── 7A: one request per finding (7.1-7.9, 7.15) ─────────────────────────────

ACCESS_LEVEL = Choice(
    "Which access level does an attacker need to reach this bug? Judge from the "
    "function body and its guards, not from the words the write-up uses for the "
    "attacker.",
    {
        "permissionless": "any address with no role can reach it in normal operation",
        "conditional": "any address, but only in a specific protocol state or with a precondition the attacker does not control",
        "privileged": "only an owner, admin, governance, keeper or other trusted role",
        "unknown": "the finding and the code do not settle who can reach it",
    },
)
ACCESS_LEVELS = tuple(ACCESS_LEVEL.labels)

SCOPE = Choice(
    "Who is affected when this bug is exploited?",
    {
        "single-user": "one user, or only the caller's own position",
        "multi-user": "many users, but not the protocol as a whole",
        "protocol-wide": "the whole protocol: every user, the pool or the treasury",
    },
)

TRIAGE_NOULS: dict[str, Noul] = {
    "permanent": Noul("Is the damage permanent: can no party restore the lost or locked value?"),
    "directTheft": Noul("Does the attacker take funds directly, rather than cause a loss without receiving it?"),
    "protocolWide": Noul("Is the whole protocol affected, rather than one user or a subset?"),
    "violatesAssumptions": Noul("Does the exploit rely on a trust assumption of the protocol that does not hold?"),
}

CONFIDENCE_NOULS: dict[str, Noul] = {
    "impactQuantified": Noul(
        "Does the impact text state a quantified loss (an amount, a share of "
        "funds, or a bound), not just an incidental number such as ERC20 or L2?"),
    "rootCauseNamesPath": Noul(
        "Does the root cause name a specific code path (a function, a state "
        "variable, a check that is missing or wrong)?"),
}

CANTINA_AXIS_LEVELS: tuple[str, ...] = ("low", "medium", "high")
CANTINA_IMPACT = Score("How severe is the direct consequence of this bug?", CANTINA_AXIS_LEVELS)
CANTINA_LIKELIHOOD = Score("How likely is an attacker to exercise this bug?", CANTINA_AXIS_LEVELS)
FUND_LOSS = Noul("Does this bug cause a loss of funds (stolen, frozen, diluted or bad debt)?")

REAL_BUG = Noul(
    "Is this a real, exploitable bug in this code? Judge from the mechanism the "
    "finding describes and the code it names, not from how it was detected.",
    true="The code does what the finding says and it can be exploited.",
    false="The code does not have this bug, or it cannot be exploited.",
)

#: The impact floor levels for a joined threat item (7.5).
FLOOR_LEVELS: tuple[str, ...] = ("low", "medium", "high", "critical")

_THREAT_PHRASES = {
    "assumption": "Does this finding realise (break) this unenforced environment assumption?",
    "boundary": "Does this finding realise the risk of this high-risk trust boundary?",
    "bugClass": "Is this finding an instance of this predicted bug class?",
}

DUPLICATE_NONE = "none"
KNOWN_ISSUE = Noul(
    "Is this finding the known issue described in knownIssue: the same bug, "
    "not only the same bug class?")


def impact_category_question() -> Choice:
    """7.1: a Choice over the 13 classifications of the impact table."""
    from audit_core.phases.p7_severity_triage.automated_severity_prep import (
        _CLASSIFICATION_TO_IMPACT,
    )

    return Choice(
        "Which impact category does this finding fall in?",
        {cls: f"{cat} (typically {sev})" for cls, (cat, sev) in _CLASSIFICATION_TO_IMPACT.items()},
    )


def threat_item_questions(items: Sequence[tuple[str, str, str]]) -> dict[str, Question]:
    """7.5: one Noul per threat item, and a floor Score per value-at-risk item."""
    qs: dict[str, Question] = {}
    for key, kind, _label in items:
        qs[f"threat.{key}"] = Noul(f"{_THREAT_PHRASES[kind]} The item is threatItems['{key}'].")
        if kind != "bugClass":
            qs[f"threatFloor.{key}"] = Score(
                f"How severe is the consequence if threatItems['{key}'] breaks here?",
                FLOOR_LEVELS)
    return qs


#: severity-prep.json field each 7A question feeds.
PREP_FIELDS: dict[str, str] = {
    "impactCategory": "impactCategory",
    "accessLevel": "accessLevel",
    "scope": "scope",
    "permanent": "triagePreFill.permanent",
    "directTheft": "triagePreFill.directTheft",
    "protocolWide": "triagePreFill.protocolWide",
    "violatesAssumptions": "triagePreFill.violatesAssumptions",
    "impactQuantified": "confidenceScore.impactQuantified",
    "rootCauseNamesPath": "confidenceScore.rootCauseVerified",
    "cantinaImpact": "platformRubric",
    "cantinaLikelihood": "platformRubric",
    "fundLoss": "platformRubric",
    "realBug": "confidence",
    "threat": "impactFloor",
    "threatFloor": "impactFloor",
    "enables": "triagePreFill.chainable",
    "duplicateOf": "duplicateLikelihood",
    "knownIssue": "duplicateLikelihood.knownPattern",
}


def prep_request(
    repo: Path | str | None,
    finding: Mapping[str, Any],
    *,
    ask_impact: bool,
    threat_items: Sequence[tuple[str, str, str]] = (),
    related: Sequence[Mapping[str, Any]] = (),
    duplicate_candidates: Sequence[Mapping[str, Any]] = (),
    known_issue: Mapping[str, Any] | None = None,
) -> tuple[dict[str, Any], dict[str, Question]]:
    """Every 7A question about one finding, over one state. (#3724-#3774, #3808)

    7.2 and 7.3 share the request so the function body is sent once (#3729),
    and 7.4, 7.7, 7.8 and 7.15 join it (#3733, #3752, #3758). The threat items,
    the chain candidates and the duplicate candidates are facts in the same
    state, so each finding costs one request, not five.
    """
    state = finding_state(
        repo, finding,
        threatItems={key: label for key, _kind, label in threat_items},
        relatedFindings=[finding_text(r) for r in related],
        duplicateCandidates=[{"key": c["key"], "title": c.get("title", ""),
                              "source": c.get("source", ""),
                              **({"record": finding_text(c["record"])}
                                 if isinstance(c.get("record"), Mapping) else {})}
                             for c in duplicate_candidates],
        knownIssue=dict(known_issue) if known_issue else None,
    )
    qs: dict[str, Question] = {}
    if ask_impact:
        qs["impactCategory"] = impact_category_question()
    qs["accessLevel"] = ACCESS_LEVEL
    qs["scope"] = SCOPE
    qs.update(TRIAGE_NOULS)
    qs.update(CONFIDENCE_NOULS)
    qs["cantinaImpact"] = CANTINA_IMPACT
    qs["cantinaLikelihood"] = CANTINA_LIKELIHOOD
    qs["fundLoss"] = FUND_LOSS
    qs["realBug"] = REAL_BUG
    qs.update(threat_item_questions(threat_items))
    for r in related:
        rid = _fid(r)
        if rid:
            qs[f"enables.{rid}"] = Noul(
                f"Does exploiting this finding give an attacker a capability that "
                f"finding {rid} (in relatedFindings) needs?")
    if duplicate_candidates:
        qs["duplicateOf"] = Choice(
            "Which of duplicateCandidates is the same bug as this finding? "
            "Answer none when none of them is.",
            {**{c["key"]: str(c.get("title") or "")[:200] or None for c in duplicate_candidates},
             DUPLICATE_NONE: "none of the candidates is the same bug"},
        )
    if known_issue:
        qs["knownIssue"] = KNOWN_ISSUE
    return state, qs


def threat_judgements(answers: Answers, items: Sequence[tuple[str, str, str]]
                      ) -> dict[str, tuple[float, str]] | None:
    """The 7.5 answers as :func:`threat_context.finding_threat_signals` input.

    ``None`` unless every item was answered: a partial answer set would join on
    some items and silently drop the others.
    """
    if not items:
        return None
    out: dict[str, tuple[float, str]] = {}
    for key, _kind, _label in items:
        a = answers.get(f"threat.{key}")
        if a is None:
            return None
        floor = score_label(answers.get(f"threatFloor.{key}"), FLOOR_LEVELS, THREAT_FLOOR_TAU)
        out[key] = (float(a.value), floor or "")
    return out


def threat_answers(answers: Answers) -> list[JevAnswer]:
    return [a for n, a in answers.items() if n.startswith(("threat.", "threatFloor."))]


def chain_probabilities(answers: Answers) -> dict[str, JevAnswer]:
    """``{other id: P(this finding enables it)}`` from the 7.6 Nouls."""
    return {n.split(".", 1)[1]: a for n, a in answers.items() if n.startswith("enables.")}


# ── 7B: one request per finding (7.10, 7.11) ────────────────────────────────

REFUTED = Noul("Does this record argue that the finding is not a bug (refuted, a false positive, withdrawn)?")

#: 7.10 realism labels as the issue words them, and the artefact vocabulary
#: (`conditionRealism`) every downstream reader keys on.
REALISM = Choice(
    "How realistic is this precondition?",
    {
        "realistic": "a normal user action or ordinary market state produces it",
        "unlikely": "a rare but reachable state is needed",
        "unrealistic": "extreme parameters, or a state the protocol cannot realistically reach",
    },
)
REALISM_TO_ARTIFACT = {"realistic": "likely", "unlikely": "unlikely", "unrealistic": "edge-case"}
REALISM_RANK = {"likely": 0, "unlikely": 1, "edge-case": 2}

DESIGN_NOULS: dict[str, Noul] = {
    "designDecision": Noul("Is this a design decision rather than an implementation bug?"),
    "explicitlyNotDesign": Noul("Does the text explicitly state that this behaviour is not by design (unintended, a spec violation)?"),
    "designIsVulnerability": Noul("Is the design decision itself the vulnerability?"),
}

#: 7.11: the calibration-mistake predicates that are judgements over the text.
#: Structural checks (low confidence, no platform, the threat-model warning)
#: stay deterministic, and edge-case / design reuse 7.10's answers.
MISTAKE_NOULS: dict[str, Noul] = {
    "privilegedTrusted": Noul("Does exploiting this require an actor the protocol treats as trusted (an owner, admin, governance or keeper)?"),
    "roundingSubDust": Noul("Is this a rounding or precision-loss issue whose loss per exploitation may be below dust?"),
    "dosRecoverable": Noul("Is this a denial of service that some party can recover from (an admin action, a retry, a later state)?"),
    "reentrancyNoExtraction": Noul("Is this a reentrancy issue that only reorders state, without extracting value?"),
}

CALIBRATION_FIELDS: dict[str, str] = {
    "refuted": "severitySuggestion",
    "realism": "conditionAnnotation.conditionRealism",
    "designDecision": "designVsImpl.isDesignIssue",
    "explicitlyNotDesign": "designVsImpl.isDesignIssue",
    "designIsVulnerability": "designVsImpl.isDesignIssue",
    "privilegedTrusted": "calibrationWarnings",
    "roundingSubDust": "calibrationWarnings",
    "dosRecoverable": "calibrationWarnings",
    "reentrancyNoExtraction": "calibrationWarnings",
}


def calibration_request(repo: Path | str | None, finding: Mapping[str, Any],
                        conditions: Sequence[str]) -> tuple[dict[str, Any], dict[str, Question]]:
    """Every 7B question about one finding, over one state. (#3780, #3785)"""
    state = finding_state(repo, finding, extractedConditions=list(conditions))
    qs: dict[str, Question] = {"refuted": REFUTED}
    for i in range(len(conditions)):
        qs[f"realism.{i}"] = Choice(
            f"{REALISM.instructions} The precondition is extractedConditions[{i}].",
            dict(REALISM.options))
    qs.update(DESIGN_NOULS)
    qs.update(MISTAKE_NOULS)
    return state, qs


def realism_reading(answers: Answers, n_conditions: int) -> tuple[str, list[JevAnswer]] | None:
    """The least realistic confident condition, or ``None`` if any was unsure."""
    got: list[JevAnswer] = []
    worst = ""
    for i in range(n_conditions):
        a = answers.get(f"realism.{i}")
        label = confident_label(a, REALISM_TAU)
        if a is None or label is None:
            return None
        got.append(a)
        mapped = REALISM_TO_ARTIFACT.get(label, "")
        if not mapped:
            return None
        if not worst or REALISM_RANK[mapped] > REALISM_RANK[worst]:
            worst = mapped
    return (worst, got) if got else None


# ── 7C: one request per record (7.12, 7.13) ─────────────────────────────────

DURATION = Choice(
    "How long does the damage from this finding last?",
    {
        "permanent": "no party can restore the lost or locked value",
        "temporary": "it ends on its own or some party can restore it",
        "none": "there is no lasting damage",
    },
)
RECORD_KINDS: dict[str, str] = {
    "finding": "a defect in the target code",
    "property-violation": "a violated dynamic-analysis property, not yet a described defect",
    "property-held": "a dynamic-analysis property that held: not a defect",
    "scaffold-artifact": "a generated harness or PoC file, not a defect",
}
RECORD_KIND = Choice("What is this record?", RECORD_KINDS)
CONTRADICTS = "Do these two statements contradict each other?"

TRIAGED_FIELDS: dict[str, str] = {
    "duration": "duration",
    "recordKind": "recordKind",
    "duplicateOf": "proposedDuplicateOf",
    "contradicts": "conditions",
}


def triaged_request(repo: Path | str | None, record: Mapping[str, Any], *,
                    duplicate_candidates: Sequence[Mapping[str, Any]] = (),
                    assumptions: Sequence[str] = (),
                    tm_assumptions: Sequence[str] = ()) -> tuple[dict[str, Any], dict[str, Question]]:
    """Every 7C question about one record, over one state. (#3791, #3796)"""
    state = finding_state(
        repo, record,
        duplicateCandidates=[finding_text(c) for c in duplicate_candidates],
        findingAssumptions=list(assumptions),
        threatModelAssumptions=list(tm_assumptions),
    )
    qs: dict[str, Question] = {"duration": DURATION, "recordKind": RECORD_KIND}
    ids = [_fid(c) for c in duplicate_candidates if _fid(c)]
    if ids:
        qs["duplicateOf"] = Choice(
            "Which record in duplicateCandidates is this record a duplicate of? "
            "Answer none when it is a different bug.",
            {**{i: None for i in dict.fromkeys(ids)}, DUPLICATE_NONE: "a different bug"})
    for i in range(len(assumptions)):
        for j in range(len(tm_assumptions)):
            qs[f"contradicts.{i}.{j}"] = Noul(
                f"{CONTRADICTS} Statement A is findingAssumptions[{i}]; statement B is "
                f"threatModelAssumptions[{j}].")
    return state, qs


# ── 7.14: the severity decision task ────────────────────────────────────────


def severity_request(repo: Path | str | None, record: Mapping[str, Any], *,
                     tiers: Sequence[str], signals: Mapping[str, Any],
                     platform: str) -> tuple[dict[str, Any], dict[str, Question]]:
    """7.14: a Choice over the platform's tiers, with the 7A/7B signals in state."""
    state = finding_state(repo, record, signals=dict(signals), platform=platform)
    return state, {"severity": Choice(
        "What is the correct severity tier for this finding on this platform?",
        list(dict.fromkeys(tiers)))}


# ── 7.9: the cross-tier merge's same-mechanism Noul ─────────────────────────


@dataclass
class MechanismJudgement:
    """A :data:`audit_core.dedup.MechanismJudge` backed by typed-model answers."""

    verdicts: dict[tuple[int, int], tuple[bool, JevAnswer, bool]] = field(default_factory=dict)
    by_obj: dict[tuple[int, int], tuple[int, int]] = field(default_factory=dict)
    ids: dict[int, str] = field(default_factory=dict)

    def __call__(self, a: dict, b: dict) -> bool | None:
        key = self.by_obj.get((id(a), id(b))) or self.by_obj.get((id(b), id(a)))
        if key is None:
            return None
        return self.verdicts[key][0]

    def records(self) -> list[dict[str, Any]]:
        """One provenance row per judged pair, the token verdict beside it."""
        out = []
        for (i, j), (verdict, ans, heuristic) in sorted(self.verdicts.items()):
            rec: dict[str, Any] = {"pair": [self.ids.get(i, str(i)), self.ids.get(j, str(j))]}
            stamp(rec, "sameMechanism", ans, heuristic=heuristic, applied=True, answer=verdict)
            out.append(rec)
        return out


def mechanism_judge(repo: Path | str | None, output_dir: Path | None,
                    findings: list[dict], consumer: str) -> MechanismJudgement | None:
    """Ask "same mechanism?" for every pair past the locus gate. (#3774)

    All pairs involving one finding go in that finding's request. Returns
    ``None`` when the model is off, so the merge runs exactly as before.
    """
    from audit_core.dedup import (
        _MECHANISM_MERGE_THRESHOLD,
        mechanism_candidate_pairs,
        mechanism_overlap,
    )

    pairs = mechanism_candidate_pairs(findings)
    if not pairs or not jev.enabled():
        return None
    by_first: dict[int, list[int]] = {}
    for i, j in pairs:
        by_first.setdefault(i, []).append(j)

    def build() -> list[Request]:
        reqs: list[Request] = []
        for i, js_ in by_first.items():
            state = finding_state(repo, findings[i],
                                  sameLocusFindings={str(j): finding_text(findings[j]) for j in js_})
            qs: dict[str, Question] = {
                f"same.{j}": Noul(
                    f"Do this finding and sameLocusFindings['{j}'] exploit the same "
                    f"mechanism (one bug written up twice), rather than two bugs at "
                    f"one place?")
                for j in js_}
            reqs.append((str(i), state, qs, {n: consumer for n in qs}))
        return reqs

    asked = ask_requests(output_dir, builder=build)
    if not asked.answers:
        return None
    judge = MechanismJudgement()
    for i, js_ in by_first.items():
        ans = asked.of(str(i))
        for j in js_:
            a = ans.get(f"same.{j}")
            if a is None:
                continue
            overlap = mechanism_overlap(findings[i], findings[j]) or 0.0
            judge.verdicts[(i, j)] = (float(a.value) >= MECHANISM_TAU, a,
                                      overlap >= _MECHANISM_MERGE_THRESHOLD)
            judge.by_obj[(id(findings[i]), id(findings[j]))] = (i, j)
            judge.ids[i] = _fid(findings[i]) or str(i)
            judge.ids[j] = _fid(findings[j]) or str(j)
    return judge if judge.verdicts else None


__all__ = [
    "ACCESS_LEVEL", "Asked", "CALIBRATION_FIELDS", "DURATION", "MechanismJudgement",
    "PREP_FIELDS", "REFUTED", "SCOPE", "TRIAGED_FIELDS", "ask_requests",
    "calibration_request", "chain_probabilities", "code_state", "confident_label",
    "consumers_for", "finding_locus", "finding_state", "finding_text",
    "mechanism_judge", "noul_verdict", "prep_request", "score_label",
    "severity_request", "stamp", "threat_judgements", "triaged_request",
]
