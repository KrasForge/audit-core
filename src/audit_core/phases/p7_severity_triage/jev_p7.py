"""Phase 7 typed-decision consumers (#3719, rows 7.1 to 7.15 of
``openwiki/integrations/jev.md`` §3.7).

Phase 7 judges in about fifteen places from the finding's prose: a keyword
list decides who can reach the bug, a substring on ``impact`` decides who it
hurts, a classification-set lookup decides whether the damage is permanent,
one shared token joins a finding to a threat-model assumption, one shared
token links two findings into a chain. Each of those is a question about the
finding text and the code it names, which is the shape the typed model
answers. This module holds the questions, assembles the state, and reads the
answers; the producers call it at the decision point and keep their own
deterministic path for everything the model does not settle.

Three rules hold for every row, so a reviewer can check one shape:

* **Off is unchanged.** Every entry point returns ``{}`` / ``None`` without
  reading a file when :func:`audit_core.jev.enabled` is false, and every
  producer branches on that before anything else. No ``jev`` key, no new field,
  no new ordering.
* **A probability is a ranking signal, never a verdict.** An answer replaces a
  keyword guess only when it clears the confidence bar, the keyword value is
  kept beside it as ``heuristicValue``, and a low-confidence answer leaves the
  field as it is. Nothing here sets ``status``, ``finalSeverity``,
  ``duplicateOf`` or ``recordKind``: the platform rubric, the severity ladder,
  the chain escalation math and the locus gate stay deterministic and consume
  the answers as inputs.
* **One request per state.** All the per-finding questions a producer asks go
  in one request, so the finding's text and body are sent once per phase step.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path
from typing import Any

from audit_core import jev
from audit_core.jev import CHOICE_MIN_CONFIDENCE, Choice, JevResult, Noul, Question, Score

PREP = "p7_severity_triage/severity-prep.json"
CAL = "p7_severity_triage/severity-calibration.json"
TRIAGED = "p7_severity_triage/triaged-findings.json"
TASKS = "p7_severity_triage/severity-decision-tasks.json"
REPORT_PREP = "p8_reporting/report-prep.json"
PHASE = "p7"

#: Caps that keep one request's state well inside the client cap.
MAX_CONDITIONS = 8
MAX_CHAIN_PARTNERS = 8
MAX_DUP_CANDIDATES = 6
MAX_ASSUMPTION_PAIRS = 24


# ── finding as state ───────────────────────────────────────────────────────

#: The finding fields a grader reads. Order is the order a reader expects.
FINDING_TEXT_KEYS: tuple[str, ...] = (
    "title", "classification", "suggestedClassification", "description",
    "rootCause", "impact", "attackScenario", "invariantViolated",
    "preconditions", "conditions", "assumptions", "requiredActor",
    "callSequence", "status",
)


def finding_id(f: Mapping) -> str:
    return str(f.get("id") or f.get("candidateId") or f.get("findingId") or "")


def finding_text(f: Mapping | None) -> dict:
    """The finding's own words, blank keys dropped."""
    if not isinstance(f, Mapping):
        return {}
    return {k: f[k] for k in FINDING_TEXT_KEYS if f.get(k) not in (None, "", [], {})}


def _names(f: Mapping) -> list[str]:
    """Candidate function names a finding points at, most specific first."""
    out: list[str] = []
    for key in ("function", "affectedFunction"):
        v = f.get(key)
        if isinstance(v, str) and v.strip():
            out.append(v.strip())
    for key in ("affectedCode", "location", "locus"):
        v = f.get(key)
        if isinstance(v, str) and ":" in v:
            right = v.split(":", 1)[1].strip()
            if right and not right.split()[0].isdigit():
                out.append(right)
    seq = f.get("callSequence")
    if isinstance(seq, list):
        out.extend(str(s) for s in seq[:2] if s)
    return list(dict.fromkeys(out))


def finding_state(repo: Path | str | None, f: Mapping, *,
                  context: Mapping[str, Any] | None = None) -> dict:
    """The finding text, plus the function body it names when one locates.

    The body comes through :func:`audit_core.jev_state.function_state` (a
    ``file`` + ``line``) or :func:`audit_core.jev_questions.code_state` (a
    function name). A finding that names no locatable function is asked about
    from its text alone: every p7 question is answerable from the write-up, and
    the body only sharpens it.
    """
    from audit_core import jev_questions, jev_state

    ctx: dict[str, Any] = {"finding": finding_text(f)}
    ctx.update(context or {})
    if repo is None:
        return ctx
    file_, line = f.get("file"), str(f.get("line") or "")
    if isinstance(file_, str) and file_ and line.isdigit() and int(line) > 0:
        s = jev_state.function_state(repo, file_, int(line), context=ctx)
        if "function" in s:
            return s
    for name in _names(f):
        s = jev_questions.code_state(repo, name, ctx)
        if "function" in s:
            return s
    return ctx


def _consumer(artifact: str, fid: str) -> str:
    return f"{artifact}#findings[{fid}]"


def confident(a: jev.Answer | None) -> bool:
    """A Choice / Score answer whose confidence clears the bar."""
    return a is not None and a.confidence >= CHOICE_MIN_CONFIDENCE


# ── 7A request: rows 7.1 to 7.5, 7.7, 7.8, 7.15 ────────────────────────────

ACCESS_LEVELS: dict[str, str] = {
    "permissionless": "any address can trigger the bug in normal operation",
    "conditional": "any caller can, but only once a specific state, timing or "
                   "external condition holds",
    "privileged": "only a privileged or trusted role (owner, admin, governance, "
                  "operator, keeper) can trigger it",
    "unknown": "the code and the text do not settle who can trigger it",
}

#: Row 7.2. The four levels ``_infer_access_level`` and every rubric read.
ACCESS_LEVEL = Choice.of(
    "Which access level does an attacker need to reach this bug? Read the "
    "function's guards (modifiers, msg.sender checks, role lookups), not only "
    "the words the write-up uses.",
    ACCESS_LEVELS,
)

SCOPES: dict[str, str] = {
    "single-user": "one user, or the attacker's own position only",
    "multi-user": "many users, but not the protocol as a whole",
    "protocol-wide": "every user or the protocol's own solvency",
}

#: Row 7.3.
SCOPE = Choice.of("Who is affected when this bug is exploited?", SCOPES)

#: Row 7.4: the four triage booleans the classification set used to decide.
TRIAGE_QUESTIONS: dict[str, Noul] = {
    "permanent": Noul(
        "Is the damage this bug causes permanent: funds or functionality lost "
        "for good, with no recovery path in the code?"),
    "directTheft": Noul(
        "Does the attacker take funds directly (they end up holding value "
        "that belonged to users or the protocol)?"),
    "protocolWide": Noul(
        "Is the whole protocol affected (every user, or the protocol's "
        "solvency), rather than one user or a subset?"),
    "violatesAssumptions": Noul(
        "Does the exploit rely on breaking a trust assumption the protocol "
        "makes (a trusted role, an oracle, an external contract, an "
        "environment property)?"),
}

#: Row 7.7: the write-up's specificity. Not "is it real" (that is 7.15).
IMPACT_QUANTIFIED = Noul(
    "Does the impact text state a quantified loss: an amount, a share of "
    "funds, or a bound on what can be taken or frozen?")
ROOT_CAUSE_NAMES_PATH = Noul(
    "Does the root cause name a specific code path: a function, a check or a "
    "state variable whose behaviour causes the bug?")

AXIS_LEVELS: tuple[str, ...] = ("low", "medium", "high")

#: Row 7.8: Cantina's two axes and the fund-loss gate.
CANTINA_IMPACT = Score(
    "How severe is the direct consequence of this bug if it is exploited?",
    ("low: no value lost, a minor or cosmetic malfunction",
     "medium: a bounded or partial loss of value, or a temporary loss of "
     "function",
     "high: a large loss or theft of funds, insolvency, or a permanent freeze"),
)
CANTINA_LIKELIHOOD = Score(
    "How likely is an attacker to exercise this bug?",
    ("low: needs a trusted role, or conditions that rarely hold",
     "medium: needs a specific but reachable state or timing",
     "high: any caller can do it cheaply in normal operation"),
)
FUND_LOSS = Noul(
    "Does this bug cause a loss of funds (theft, insolvency, a freeze, or a "
    "dilution of what users can redeem)?")

#: Row 7.15. Asked about the finding and its code, never about the detectors
#: that flagged it, or the term double-counts the detection phase.
REAL_BUG = Noul(
    "Is this a real, exploitable bug in this code? Judge from what the code "
    "does and what the write-up claims it does, not from how many tools or "
    "reviewers reported it.")

#: Row 7.5: the consequence floor, read as "high" (a value-at-risk floor) or
#: nothing, the two values ``_consequence_floor`` itself can produce.
CONSEQUENCE_FLOOR = Score(
    "If the threat-model items this finding realises break here, how severe "
    "is the consequence?",
    ("contained: no value at risk, or a bounded nuisance",
     "moderate: some value at risk, or a temporary loss of function",
     "severe: funds drained, stolen or frozen, or the protocol made insolvent"),
)


def impact_category_question() -> Choice:
    """Row 7.1: one Choice over the 13 impact categories of 7A's table."""
    from audit_core.phases.p7_severity_triage.automated_severity_prep import (
        _CLASSIFICATION_TO_IMPACT,
    )

    labels: dict[str, str | None] = {k: name for k, (name, _sev) in
                                      _CLASSIFICATION_TO_IMPACT.items()}
    labels["unknown"] = "the finding fits none of these, or the text does not settle it"
    return Choice.of(
        "Which impact category does this finding fall in? Judge from what the "
        "bug lets an attacker do, not from the words in the title.", labels)


def threat_items(ctx) -> list[tuple[str, str, str, set[str], str]]:
    """``(question key, kind, label, keywords, floor)`` per threat-model item."""
    out: list[tuple[str, str, str, set[str], str]] = []
    for kind, rows in (("assumption", ctx.unenforced_assumptions),
                       ("boundary", ctx.risky_boundaries),
                       ("bugClass", ctx.bug_classes)):
        for i, (label, keywords, floor) in enumerate(rows):
            out.append((f"threat_{kind}_{i}", kind, label, keywords, floor))
    return out


def _threat_question(kind: str, label: str) -> Noul:
    what = {
        "assumption": f"breaks the unenforced assumption {label!r}",
        "boundary": f"realises the risk of crossing the trust boundary {label!r}",
        "bugClass": f"is an instance of the predicted bug class {label!r}",
    }[kind]
    return Noul(f"Does this finding {what}? Answer from the mechanism the "
                f"finding describes, not from a word the two happen to share.")


def prep_questions(*, ask_category: bool, threat_ctx=None,
                   platform: str = "") -> dict[str, Question]:
    """Every 7A question about one finding, in one request."""
    qs: dict[str, Question] = {
        "accessLevel": ACCESS_LEVEL,
        "scope": SCOPE,
        **{f"triage_{k}": q for k, q in TRIAGE_QUESTIONS.items()},
        "impactQuantified": IMPACT_QUANTIFIED,
        "rootCauseNamesPath": ROOT_CAUSE_NAMES_PATH,
        "hasFundLoss": FUND_LOSS,
        "realBug": REAL_BUG,
    }
    if ask_category:
        qs["impactCategory"] = impact_category_question()
    if platform == "cantina":
        qs["cantinaImpact"] = CANTINA_IMPACT
        qs["cantinaLikelihood"] = CANTINA_LIKELIHOOD
    if threat_ctx is not None:
        items = threat_items(threat_ctx)
        for key, kind, label, _kw, _floor in items:
            qs[key] = _threat_question(kind, label)
        if any(kind != "bugClass" for _k, kind, *_ in items):
            qs["consequenceFloor"] = CONSEQUENCE_FLOOR
    return qs


def ask_prep(
    findings: Sequence[Mapping],
    *,
    repo: Path | str | None,
    output_dir: Path | str | None,
    threat_ctx=None,
    platform: str = "",
    mapped: Iterable[str] = (),
) -> dict[str, JevResult]:
    """One request per gradeable finding, every 7A question in it.

    ``mapped`` is the set of classifications 7A's table maps: the impact
    category Choice is asked only of a finding whose lookup misses (row 7.1).
    Off returns ``{}`` without reading a file.
    """
    if not jev.enabled():
        return {}
    from audit_core.phases.p7_severity_triage.automated_severity_prep import is_gradeable

    known = set(mapped)
    ctx = threat_ctx if threat_ctx is not None and not threat_ctx.is_empty() else None
    items = [{"label": lbl, "kind": kind} for _k, kind, lbl, _kw, _f in threat_items(ctx)] \
        if ctx is not None else []
    reqs: list[tuple[Any, Mapping[str, Question], str]] = []
    ids: list[str] = []
    for f in findings:
        fid = finding_id(f)
        if not fid or not is_gradeable(dict(f)):
            continue
        cls = str(f.get("classification") or f.get("suggestedClassification") or "").lower().strip()
        extra = {"threatModelItems": items} if items else None
        state = finding_state(repo, f, context=extra)
        reqs.append((state, prep_questions(ask_category=cls not in known, threat_ctx=ctx,
                                           platform=platform),
                     _consumer(PREP, fid)))
        ids.append(fid)
    results = jev.ask_many(reqs, output_dir=output_dir, phase=PHASE)
    return {fid: r for fid, r in zip(ids, results, strict=True) if r}


# ── reading the 7A answers ─────────────────────────────────────────────────


def pick_label(res: JevResult | None, name: str, *, exclude: Iterable[str] = ("unknown",)) -> tuple[str, jev.Answer | None]:
    """``(label, answer)``: the confident label, or ``""`` when it does not settle."""
    a = res.get(name) if res else None
    label = jev.choice_label(a)
    if a is None or label in set(exclude):
        return "", a
    return label, a


def noul(res: JevResult | None, name: str) -> tuple[bool | None, jev.Answer | None]:
    """``(True / False / None, answer)``: ``None`` between the thresholds."""
    a = res.get(name) if res else None
    state = jev.noul_state(a)
    return ({"yes": True, "no": False}.get(state), a)


def axis_level(res: JevResult | None, name: str) -> tuple[str, jev.Answer | None]:
    """A confident Cantina axis Score as ``low`` / ``medium`` / ``high``, else ``""``."""
    a = res.get(name) if res else None
    if not confident(a):
        return "", a
    lvl = a.level  # type: ignore[union-attr]
    return (AXIS_LEVELS[lvl] if 0 <= lvl < len(AXIS_LEVELS) else ""), a


def threat_signals(finding: Mapping, ctx, res: JevResult | None, token_sig):
    """Row 7.5: the threat join from one Noul per item, and the floor from a Score.

    Returns ``(signals, record)``. Without an answer for an item the token join
    decides that item, exactly as today; with one, the item joins only on a
    ``yes``. The floor is the confident Score ("high" on its top level, nothing
    below it) when one exists, else the keyword floor of the items the model
    joined. ``record`` is ``{}`` when no item was answered.
    """
    from audit_core.phases.p7_severity_triage.threat_context import (
        ThreatSignals,
        _finding_tokens,
        max_severity,
    )

    if res is None or ctx is None or ctx.is_empty():
        return token_sig, {}
    items = threat_items(ctx)
    if not any(res.get(k) is not None for k, *_ in items):
        return token_sig, {}
    tokens = _finding_tokens(dict(finding))
    sig = ThreatSignals()
    recs: dict[str, dict] = {}
    seen_kind: set[str] = set()
    keyword_floor = ""
    for key, kind, label, keywords, floor in items:
        token_joined = bool(tokens & keywords)
        a = res.get(key)
        if a is None:
            joined = token_joined
        else:
            joined = jev.noul_state(a) == "yes"
            recs[key] = a.record(label=label, kind=kind, joined=joined,
                                 heuristicValue=token_joined)
        if not joined or kind in seen_kind:
            continue
        seen_kind.add(kind)
        if kind == "assumption":
            sig.violates_assumption = True
            sig.reasons.append(f"violates unenforced assumption '{label}'")
            keyword_floor = max_severity(keyword_floor, floor)
        elif kind == "boundary":
            sig.crosses_boundary = True
            sig.reasons.append(f"crosses high-risk trust boundary '{label}'")
            keyword_floor = max_severity(keyword_floor, floor)
        else:
            sig.matches_bug_class = True
            sig.reasons.append(f"matches predicted bug class '{label}'")
    sig.impact_floor = keyword_floor
    record: dict[str, Any] = {"items": recs}
    if sig.violates_assumption or sig.crosses_boundary:
        fa = res.get("consequenceFloor")
        if confident(fa):
            sig.impact_floor = "high" if fa.level >= len(CONSEQUENCE_FLOOR.levels) - 1 else ""  # type: ignore[union-attr]
            record["floor"] = fa.record(floor=sig.impact_floor,  # type: ignore[union-attr]
                                        heuristicValue=keyword_floor)
    else:
        # No assumption or boundary joined: no floor, exactly as an unmatched
        # finding today.
        sig.impact_floor = ""
    return sig, record


def threat_signals_from_prep(prep_row: Mapping, ctx, token_sig):
    """7B's view of 7A's row-7.5 join, read from ``severity-prep.json``.

    7B asks nothing: the join was decided once, in 7A, and its decision ids
    live on the prep record. A prep row without a recorded join (the model was
    off, or answered nothing) gives back the token join.
    """
    from audit_core.phases.p7_severity_triage.threat_context import ThreatSignals

    join = ((prep_row or {}).get("jev") or {}).get("threatJoin") or {}
    recs = join.get("items") if isinstance(join, Mapping) else None
    if not recs or ctx is None or ctx.is_empty():
        return token_sig
    sig = ThreatSignals()
    seen: set[str] = set()
    for key, kind, label, _kw, _floor in threat_items(ctx):
        rec = recs.get(key)
        joined = bool(rec.get("joined")) if isinstance(rec, Mapping) else (
            label in " ".join(token_sig.reasons))
        if not joined or kind in seen:
            continue
        seen.add(kind)
        if kind == "assumption":
            sig.violates_assumption = True
            sig.reasons.append(f"violates unenforced assumption '{label}'")
        elif kind == "boundary":
            sig.crosses_boundary = True
            sig.reasons.append(f"crosses high-risk trust boundary '{label}'")
        else:
            sig.matches_bug_class = True
            sig.reasons.append(f"matches predicted bug class '{label}'")
    return sig


# ── 7A.5 duplicate and known-issue confirmation: row 7.9 ───────────────────


def duplicate_question(candidates: Sequence[tuple[str, str]]) -> Choice:
    """A Choice over the scorer's top candidates plus ``none``."""
    opts: dict[str, str | None] = {key: text[:300] for key, text in candidates}
    opts["none"] = "none of these is the same bug as this finding"
    return Choice.of(
        "Which of these is the same bug as this finding: the same mechanism "
        "at the same place in the code? A similar title or a shared token is "
        "not enough.", opts)


KNOWN_ISSUE = Noul(
    "Is this finding the known issue described under knownIssue: the same "
    "mechanism, not just the same category or vocabulary?")


def ask_duplicates(
    rows: Sequence[tuple[Mapping, list[tuple[str, str]], Mapping | None]],
    *,
    repo: Path | str | None,
    output_dir: Path | str | None,
) -> dict[str, JevResult]:
    """One request per finding: the duplicate Choice and the known-issue Noul.

    ``rows`` is ``(finding, [(candidate key, candidate text)], known issue)``.
    A finding with neither a candidate nor a known issue is not asked.
    """
    if not jev.enabled():
        return {}
    reqs: list[tuple[Any, Mapping[str, Question], str]] = []
    ids: list[str] = []
    for f, cands, known in rows:
        fid = finding_id(f)
        qs: dict[str, Question] = {}
        context: dict[str, Any] = {}
        if cands:
            qs["duplicateOf"] = duplicate_question(cands)
            context["candidates"] = dict(cands)
        if known:
            qs["knownIssue"] = KNOWN_ISSUE
            context["knownIssue"] = dict(known)
        if not fid or not qs:
            continue
        reqs.append((finding_state(repo, f, context=context), qs,
                     f"{_consumer(PREP, fid)}.duplicateLikelihood"))
        ids.append(fid)
    results = jev.ask_many(reqs, output_dir=output_dir, phase=PHASE)
    return {fid: r for fid, r in zip(ids, results, strict=True) if r}


def mechanism_judge(findings: Sequence[dict], *, repo: Path | str | None,
                    output_dir: Path | str | None):
    """Row 7.9's cross-tier merge Noul, as a judge for ``dedup``.

    Precomputes every same-locus pair whose two members both carry a root
    cause (the only pairs ``_mechanisms_compatible`` decides by token overlap),
    one request per first member with one Noul per partner, and returns
    ``judge(a, b) -> True / False / None``. ``None`` (no answer, or one between
    the thresholds) leaves the overlap threshold to decide. The locus gate is
    not touched: only pairs it already grouped are asked. Off returns ``None``.
    """
    if not jev.enabled():
        return None
    from audit_core import dedup

    groups: dict[str, list[dict]] = {}
    for f in findings:
        fp = dedup.locus_fingerprint(f) if isinstance(f, dict) else ""
        if fp:
            groups.setdefault(fp, []).append(f)
    reqs: list[tuple[Any, Mapping[str, Question], Mapping[str, str]]] = []
    keys: list[list[tuple[int, int, str]]] = []
    for members in groups.values():
        rooted = [m for m in members if dedup._rootcause_tokens(m)]
        for i, a in enumerate(rooted):
            qs: dict[str, Question] = {}
            names: list[tuple[int, int, str]] = []
            partners: dict[str, dict] = {}
            for j, b in enumerate(rooted[i + 1:], start=i + 1):
                key = f"same_{j}"
                partners[key] = finding_text(b)
                qs[key] = Noul(
                    f"Do this finding and the finding under partners.{key} "
                    f"exploit the same mechanism (one root cause, reported "
                    f"twice), rather than two different bugs at the same place?")
                names.append((id(a), id(b), key))
            if not qs:
                continue
            fid = dedup.canonical_finding_id(a) or str(i)
            reqs.append((finding_state(repo, a, context={"partners": partners}), qs,
                         {k: f"{REPORT_PREP}#findings[{fid}].jev.mechanismMerge.{k}"
                          for k in qs}))
            keys.append(names)
    if not reqs:
        return None
    results = jev.ask_many(reqs, output_dir=output_dir, phase=PHASE)
    verdicts: dict[tuple[int, int], tuple[bool, dict]] = {}
    for names, res in zip(keys, results, strict=True):
        for ia, ib, key in names:
            ans = res.get(key) if res else None
            state = jev.noul_state(ans)
            if ans is None or state == "unknown":
                continue
            verdicts[(ia, ib)] = verdicts[(ib, ia)] = (state == "yes", ans.record())

    def judge(x: dict, y: dict) -> bool | None:
        hit = verdicts.get((id(x), id(y)))
        if hit is None:
            return None
        rec = dict(hit[1])
        rec["heuristicValue"] = dedup._mechanisms_compatible(x, y)
        for side in (x, y):
            side.setdefault("jev", {}).setdefault("mechanismMerge", [])
            if rec not in side["jev"]["mechanismMerge"]:
                side["jev"]["mechanismMerge"].append(rec)
        return hit[0]

    return judge


# ── 7B request: rows 7.10 and 7.11 ─────────────────────────────────────────

#: Row 7.10: does the record argue the finding is not a bug.
REFUTED = Noul(
    "Does this record argue that the finding is NOT a bug (refuted, a false "
    "positive, or withdrawn), rather than describing a bug?")

#: The realism labels ``annotate_conditions`` and 7C already read.
REALISM_LABELS: dict[str, str] = {
    "likely": "holds in normal operation, or an attacker can bring it about",
    "unlikely": "can hold, but rarely or only with an unusual setup",
    "edge-case": "unrealistic: needs extreme parameters or a state that "
                 "practically never occurs",
}
_REALISM_ORDER = {"likely": 0, "unlikely": 1, "edge-case": 2}


def condition_question(i: int) -> Choice:
    return Choice.of(
        f"How realistic is the condition under conditions[{i}] for this "
        f"finding's exploit?", REALISM_LABELS)


DESIGN_QUESTIONS: dict[str, Noul] = {
    "designDecision": Noul(
        "Is this a design decision (the code does what its authors intended) "
        "rather than an implementation bug?"),
    "notByDesign": Noul(
        "Does the text explicitly state that the behaviour is NOT by design "
        "(unintended, undocumented, or contrary to the specification)?"),
    "designIsVulnerability": Noul(
        "Is the design decision itself the vulnerability: the intended "
        "behaviour is what puts funds or users at risk?"),
}

#: Row 7.11: the text predicates behind the calibration-mistake warnings.
#: Each is the textual half of a warning's trigger; the severity half stays a
#: comparison against the suggested tier. The structural triggers (low
#: confidence, no platform, edge-case realism, design flag, threat join) are
#: fed by their own rows (7.10, 7.5, 7.15) and stay as they are.
def mistake_questions() -> dict[str, Noul]:
    from audit_core.jev_questions import DOS_RECOVERABLE

    return {
        "privilegedTrusted": Noul(
            "Does exploiting this finding require a privileged role that the "
            "protocol trusts to act honestly?"),
        "roundingSubDust": Noul(
            "Is the loss in this finding caused by rounding, and bounded to a "
            "dust-sized amount per operation?"),
        "isDos": Noul(
            "Is this finding a denial of service: users or the protocol are "
            "blocked from an action, rather than losing value directly?"),
        "dosRecoverable": DOS_RECOVERABLE,
        "reentrancyNoValue": Noul(
            "Is this a reentrancy finding whose write-up does NOT show value "
            "being extracted (it only reorders state, or the amount is not "
            "stated)?"),
    }


def calibration_questions(n_conditions: int, *, ask_refuted: bool) -> dict[str, Question]:
    qs: dict[str, Question] = {}
    if ask_refuted:
        qs["refuted"] = REFUTED
    for i in range(min(n_conditions, MAX_CONDITIONS)):
        qs[f"condition_{i}"] = condition_question(i)
    qs.update(DESIGN_QUESTIONS)
    qs.update(mistake_questions())
    return qs


def explicit_status(row: Mapping | None) -> str:
    return str((row or {}).get("status") or "").strip().lower()


def ask_calibration(
    rows: Sequence[tuple[Mapping, list[str], Mapping | None]],
    *,
    repo: Path | str | None,
    output_dir: Path | str | None,
) -> dict[str, JevResult]:
    """One request per finding: ``(finding, conditions, prep row)``."""
    if not jev.enabled():
        return {}
    reqs: list[tuple[Any, Mapping[str, Question], str]] = []
    ids: list[str] = []
    for f, conditions, prep in rows:
        fid = finding_id(f) or finding_id(prep or {})
        if not fid:
            continue
        # `_is_refuted` reads the prep row's status, and the Noul is only its
        # fallback for an unset one, so it is asked only then.
        status = explicit_status(prep)
        conds = list(conditions)
        n = len(conds) if len(conds) <= MAX_CONDITIONS else 0
        state = finding_state(repo, f or {"title": (prep or {}).get("title", "")},
                              context={"conditions": conds[:MAX_CONDITIONS]} if n else None)
        reqs.append((state, calibration_questions(n, ask_refuted=not status),
                     _consumer(CAL, fid)))
        ids.append(fid)
    results = jev.ask_many(reqs, output_dir=output_dir, phase=PHASE)
    return {fid: r for fid, r in zip(ids, results, strict=True) if r}


def condition_realism(res: JevResult | None, n: int) -> tuple[str, dict]:
    """The worst confident realism over every condition, or ``""``.

    Every condition must be answered confidently; one unsettled condition
    leaves the keyword verdict in place, because the aggregate is the worst
    condition and an unread one could be the worst.
    """
    if res is None or n == 0 or n > MAX_CONDITIONS:
        return "", {}
    labels: list[str] = []
    recs: dict[str, dict] = {}
    for i in range(n):
        a = res.get(f"condition_{i}")
        if a is None:
            return "", {}
        recs[f"condition_{i}"] = a.record()
        label = jev.choice_label(a)
        if label not in _REALISM_ORDER:
            return "", recs
        labels.append(label)
    return max(labels, key=lambda lab: _REALISM_ORDER[lab]), recs


def design_verdict(res: JevResult | None) -> tuple[bool | None, dict]:
    """``isDesignIssue`` from the three Nouls, ``None`` when they do not settle it.

    A design decision that the text says is not by design, or whose design is
    itself the vulnerability, is not the "working as intended" excuse the flag
    stands for, so it reads False.
    """
    if res is None:
        return None, {}
    d, da = noul(res, "designDecision")
    n, na = noul(res, "notByDesign")
    v, va = noul(res, "designIsVulnerability")
    recs = {k: a.record() for k, a in (("designDecision", da), ("notByDesign", na),
                                       ("designIsVulnerability", va)) if a is not None}
    if not recs:
        return None, {}
    if d is False or n is True or v is True:
        return False, recs
    if d is True and n is False and v is False:
        return True, recs
    return None, recs


# ── 7B.2 chain pairs: row 7.6 ──────────────────────────────────────────────


def chain_question(key: str) -> Noul:
    return Noul(
        f"Does exploiting this finding give an attacker a capability (a state, "
        f"a balance, a role, a price) that the finding under partners.{key} "
        f"needs in order to be exploited?")


def chain_candidates(token_pairs: Mapping[str, Iterable[str]],
                     findings: Sequence[Mapping]) -> dict[str, list[str]]:
    """The pairs row 7.6 asks about: the token test's edges plus same-file pairs.

    Asking only about the token edges could remove a spurious link but never
    find a missing one, so two findings in the same source file are candidates
    too. The token edges come first, so the per-finding cap keeps them.
    """
    from audit_core import dedup

    files: dict[str, str] = {}
    for f in findings:
        fid = finding_id(f)
        if fid:
            files[fid] = dedup._norm_file(dict(f))
    out: dict[str, list[str]] = {}
    for fid in files:
        mine = list(token_pairs.get(fid) or [])
        same = [o for o, fl in files.items()
                if o != fid and files[fid] and fl == files[fid] and o not in mine]
        partners = (mine + same)[:MAX_CHAIN_PARTNERS]
        if partners:
            out[fid] = partners
    return out


def ask_chain_pairs(
    pairs: Mapping[str, Sequence[str]],
    finding_map: Mapping[str, Mapping],
    *,
    repo: Path | str | None,
    output_dir: Path | str | None,
    artifact: str = CAL,
    field: str = "chainDetection",
) -> dict[str, dict[str, jev.Answer]]:
    """``{A: {B: answer}}``: one request per base finding A, one Noul per B.

    7A (``chainable``) and 7B (``chainDetection``) ask the identical question
    about the identical state, so the second asks nothing: the request cache
    serves it, under its own consumer.
    """
    if not jev.enabled():
        return {}
    reqs: list[tuple[Any, Mapping[str, Question], Mapping[str, str]]] = []
    order: list[tuple[str, dict[str, str]]] = []
    for fid, partners in pairs.items():
        partners = list(partners)[:MAX_CHAIN_PARTNERS]
        if not partners:
            continue
        keymap = {f"p{i}": oid for i, oid in enumerate(partners)}
        qs = {k: chain_question(k) for k in keymap}
        ctx = {"partners": {k: {"id": oid, **finding_text(finding_map.get(oid, {}))}
                            for k, oid in keymap.items()}}
        base = finding_map.get(fid) or {"id": fid}
        reqs.append((finding_state(repo, base, context=ctx), qs,
                     {k: f"{_consumer(artifact, fid)}.{field}.{oid}"
                      for k, oid in keymap.items()}))
        order.append((fid, keymap))
    results = jev.ask_many(reqs, output_dir=output_dir, phase=PHASE)
    out: dict[str, dict[str, jev.Answer]] = {}
    for (fid, keymap), res in zip(order, results, strict=True):
        if not res:
            continue
        got = {oid: res.get(k) for k, oid in keymap.items() if res.get(k) is not None}
        if got:
            out[fid] = got  # type: ignore[assignment]
    return out


# ── 7C requests: rows 7.12 and 7.13 ────────────────────────────────────────

DURATION_LABELS: dict[str, str] = {
    "permanent": "the damage cannot be undone",
    "temporary": "the damage lasts until someone acts, or wears off",
    "none": "no lasting damage",
}

DURATION = Choice.of("How long does the damage from this finding last?", DURATION_LABELS)

RECORD_KINDS: dict[str, str] = {
    "finding": "a defect in the audited code",
    "property-violation": "a fuzzing or formal property that was broken",
    "property-held": "a property that held: not a defect",
    "scaffold-artifact": "a generated test or PoC file, not a defect",
    "duplicate": "the same bug as another record",
}

RECORD_KIND = Choice.of("What is this record?", RECORD_KINDS)


def triaged_questions(dup_candidates: Sequence[tuple[str, str]]) -> dict[str, Question]:
    qs: dict[str, Question] = {"duration": DURATION, "recordKind": RECORD_KIND}
    if dup_candidates:
        opts: dict[str, str | None] = {cid: text[:300] for cid, text in dup_candidates}
        opts["none"] = "this record duplicates none of them"
        qs["duplicateOf"] = Choice.of(
            "Which of these in-scope findings is this record a duplicate of: "
            "the same mechanism, reported again in other words?", opts)
    return qs


def ask_triaged(
    rows: Sequence[tuple[Mapping, list[tuple[str, str]]]],
    *,
    repo: Path | str | None,
    output_dir: Path | str | None,
) -> dict[str, JevResult]:
    if not jev.enabled():
        return {}
    reqs: list[tuple[Any, Mapping[str, Question], str]] = []
    ids: list[str] = []
    for f, cands in rows:
        fid = finding_id(f)
        if not fid:
            continue
        ctx = {"candidates": dict(cands)} if cands else None
        reqs.append((finding_state(repo, f, context=ctx), triaged_questions(cands),
                     _consumer(TRIAGED, fid)))
        ids.append(fid)
    results = jev.ask_many(reqs, output_dir=output_dir, phase=PHASE)
    return {fid: r for fid, r in zip(ids, results, strict=True) if r}


def assumption_question(i: int, j: int) -> Noul:
    return Noul(
        f"Do the finding assumption findingAssumptions[{i}] and the threat-model "
        f"assumption threatModelAssumptions[{j}] contradict each other: can "
        f"they not both be true of this protocol?")


def ask_assumption_pairs(
    rows: Sequence[tuple[str, list[str]]],
    tm_assumptions: Sequence[Mapping],
    *,
    output_dir: Path | str | None,
) -> dict[str, dict[tuple[int, int], jev.Answer]]:
    """``{finding id: {(i, j): answer}}``: every pair for one finding in one request."""
    if not jev.enabled() or not tm_assumptions:
        return {}
    reqs: list[tuple[Any, Mapping[str, Question], Mapping[str, str]]] = []
    order: list[tuple[str, dict[str, tuple[int, int]]]] = []
    for fid, assumptions in rows:
        if not fid or not assumptions:
            continue
        keymap: dict[str, tuple[int, int]] = {}
        for i in range(len(assumptions)):
            for j in range(len(tm_assumptions)):
                if len(keymap) >= MAX_ASSUMPTION_PAIRS:
                    break
                keymap[f"contradicts_{i}_{j}"] = (i, j)
        state = {"findingAssumptions": list(assumptions),
                 "threatModelAssumptions": [dict(t) for t in tm_assumptions]}
        reqs.append((state, {k: assumption_question(*ij) for k, ij in keymap.items()},
                     {k: f"{_consumer(TRIAGED, fid)}.conditions.{k}" for k in keymap}))
        order.append((fid, keymap))
    results = jev.ask_many(reqs, output_dir=output_dir, phase=PHASE)
    out: dict[str, dict[tuple[int, int], jev.Answer]] = {}
    for (fid, keymap), res in zip(order, results, strict=True):
        if not res:
            continue
        got = {ij: res.get(k) for k, ij in keymap.items() if res.get(k) is not None}
        if got:
            out[fid] = got  # type: ignore[assignment]
    return out


# ── severity decision task pre-score: row 7.14 ─────────────────────────────


def tier_question(tiers: Sequence[str]) -> Choice:
    return Choice.of(
        "What is the correct severity tier for this finding under the "
        "platform's rubric? Weigh the impact and the likelihood the code and "
        "the write-up support, and the 7A / 7B signals beside them.",
        list(tiers))


def ask_tiers(
    rows: Sequence[tuple[str, Mapping, Mapping]],
    tiers: Sequence[str],
    *,
    repo: Path | str | None,
    output_dir: Path | str | None,
) -> dict[str, JevResult]:
    """``rows`` is ``(finding id, finding record, task context)``."""
    if not jev.enabled() or not tiers:
        return {}
    q = tier_question(tiers)
    reqs: list[tuple[Any, Mapping[str, Question], str]] = []
    ids: list[str] = []
    for fid, rec, ctx in rows:
        state = finding_state(repo, rec or {"id": fid},
                              context={"signals": {k: v for k, v in ctx.items()
                                                   if k != "finding"}})
        if (ctx or {}).get("finding"):
            state["finding"] = {**dict(ctx["finding"]), **state.get("finding", {})}
        reqs.append((state, {"proposedSeverity": q},
                     f"{TASKS}#tasks[{fid}]"))
        ids.append(fid)
    results = jev.ask_many(reqs, output_dir=output_dir, phase=PHASE)
    return {fid: r for fid, r in zip(ids, results, strict=True) if r}
