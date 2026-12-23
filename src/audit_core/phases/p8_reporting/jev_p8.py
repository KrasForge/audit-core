"""Phase 8 consumers of the typed-decision model (Jev). (#3720)

Every asking function here runs only when :func:`audit_core.jev.enabled` is
true; the producers call them behind that gate, so a run without
``TYPESAFE_API_KEY`` takes exactly the code path it took before this module
existed and writes the same bytes. Each follows the consumer pattern of
``openwiki/integrations/jev.md`` §2.8:

* the heuristic runs first, unchanged, and its verdict is kept beside the
  answer as ``heuristicValue``;
* every question about one state goes in one request, recorded through
  :func:`audit_core.jev.ask` under the artifact field it feeds;
* a low-confidence answer lands as ``unknown`` and the heuristic verdict
  stands, because "empty is not clean" holds for a model answer as much as for
  a regex;
* a probability is a ranking signal: in Phase 8 it may set a presort flag, a
  diagnostic flag on the authored prose, a dispute category, an ordering key,
  or fill a label a keyword table guessed. It never sets ``finalSeverity``,
  ``recordKind``, ``status`` or ``poc.verified``, never overrides an explicit
  or recorded value, and never writes prose: every message and counterargument
  stays a canned template.

Nothing the redaction guard masks is sent outward: :func:`audit_core.jev.ask`
redacts every state before it is digested, cached or sent, and the states here
carry only the finding's own prose fields, never a PoC transcript or an RPC.

The question wordings live here, so a reviewer reads one file to see what
Phase 8 asks.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path
from typing import Any

from audit_core import jev
from audit_core.jev import Answer, Choice, Noul, Question, Score

PHASE = "p8"
PREP = "p8_reporting/report-prep.json"
VALIDATION = "p8_reporting/report-validation.json"
REPORT = "p8_reporting/report.json"
BUG_REPORTS = "p8_reporting/bug-reports.json"

#: The authored prose fields a Phase-8 question reads. Never the PoC body's
#: execution transcript, never a path outside the finding.
_TEXT_FIELDS = ("title", "severity", "rootCause", "impact", "description",
                "attackScenario", "recommendation", "affectedCode")


def _s(v: object) -> str:
    if isinstance(v, dict):
        return str(v.get("file") or v.get("command") or "")
    if isinstance(v, list):
        return " ".join(str(x) for x in v).strip()
    return str(v or "").strip()


def finding_text(f: Mapping, fields: Sequence[str] = _TEXT_FIELDS) -> dict:
    """The finding's prose fields that are populated, as plain strings."""
    return {k: _s(f.get(k)) for k in fields if _s(f.get(k))}


def decide(rule: bool, answer: Answer | None) -> tuple[bool, dict]:
    """``(verdict, record)`` for one yes/no check with a rule beside a Noul.

    No answer: the rule's verdict and no record. A ``yes`` or ``no`` above the
    bar: the model's verdict, with the rule's kept as ``heuristicValue``. An
    ``unknown`` answer: the rule stands, and the record still says what was
    asked, so a reviewer can see the model was not sure.
    """
    if answer is None:
        return rule, {}
    state = jev.noul_state(answer)
    verdict = rule if state == "unknown" else state == "yes"
    return verdict, answer.record(state=state, heuristicValue=rule)


# ── 8.1 presort: QA class, duplicate of, within-tier rank (#3820) ───────────

QA_CLASS = Noul(
    "Read the finding. Is it a QA or informational class issue: a code-quality, "
    "naming, event-emission, pragma, zero-address-check, magic-number or gas "
    "observation, rather than an issue that can lose funds, freeze them, or "
    "break what the protocol promises its users?",
    true="a QA / informational class issue",
    false="an issue with a security impact",
)

#: The label a duplicate Choice gives when no peer is the same issue.
NO_DUPLICATE = "none"

TIER_RANK = Score(
    "Within its severity tier, how much does this finding matter relative to "
    "its peers listed under tierPeers: how much value is at risk, how directly "
    "an attacker reaches it, and how broadly users are affected?",
    ("peripheral", "minor", "notable", "significant", "central"),
)


def duplicate_question(peers: Mapping[str, str]) -> Choice:
    """Choice over the other findings of the same tier, plus ``none``."""
    options: dict[str, str | None] = {pid: title or None for pid, title in peers.items()}
    options[NO_DUPLICATE] = "no other finding in this tier is the same issue"
    return Choice.of(
        "Is this finding the same issue as one of the other findings in its "
        "severity tier: the same root cause in the same code, so that a judge "
        "would group the two as one submission? Pick that finding, or 'none'. "
        "Similar wording alone does not make two findings duplicates.",
        options,
    )


def ask_presort(
    findings: Sequence[Mapping],
    tier_of: Any,
    id_of: Any,
    *,
    output_dir: Path | str | None,
) -> dict[str, dict[str, Answer]]:
    """``{findingId: {qaClass, duplicateOf, tierRank}}``, one request per finding.

    *tier_of* maps a finding to its severity bucket and *id_of* to its
    canonical id; both are 8A's own functions, passed in so this module does not
    re-derive the tier. A tier peer list over the Choice limit drops only the
    duplicate question for that finding.
    """
    by_tier: dict[str, list[tuple[str, Mapping]]] = {}
    for f in findings:
        fid = str(id_of(f) or "")
        if fid:
            by_tier.setdefault(str(tier_of(f)), []).append((fid, f))
    reqs: list[tuple[Any, Mapping[str, Question], str]] = []
    keys: list[str] = []
    for tier, rows in by_tier.items():
        for fid, f in rows:
            peers = {pid: _s(pf.get("title")) for pid, pf in rows
                     if pid != fid and pid != NO_DUPLICATE}
            qs: dict[str, Question] = {"qaClass": QA_CLASS, "tierRank": TIER_RANK}
            if peers and len(peers) < 255:
                qs["duplicateOf"] = duplicate_question(peers)
            state = {"finding": finding_text(f), "tier": tier,
                     "tierPeers": [{"id": pid, "title": t} for pid, t in peers.items()]}
            reqs.append((state, qs, f"{PREP}#jev.submissionPreSort.{fid}"))
            keys.append(fid)
    out: dict[str, dict[str, Answer]] = {}
    for fid, r in zip(keys, jev.ask_many(reqs, output_dir=output_dir, phase=PHASE), strict=True):
        if r.answers:
            out[fid] = dict(r.answers)
    return out


def tier_rank_key(answers: Mapping[str, Mapping[str, Answer]] | None, fid: str) -> float:
    """The within-tier sort key: the negated expected level, ``0.0`` when unasked."""
    a = (answers or {}).get(fid, {}).get("tierRank")
    return -float(a.value) if a is not None else 0.0


# ── 8.2 hardening and packaging checks over the authored prose (#3825) ─────

#: One Noul per prose-judgement check, keyed by the check's name. The structural
#: checks (an empty field, a word count) are measurements and are not asked.
PROSE_CHECKS: dict[str, Noul] = {
    "vagueRootCause": Noul(
        "Read rootCause. Is it vague: does it fail to name the specific code "
        "path, variable or state transition that goes wrong?"),
    "unquantifiedImpact": Noul(
        "Read impact. Does it fail to quantify the damage: no amount, share of "
        "funds, bound, or concrete affected population?"),
    "placeholderPoc": Noul(
        "Read poc. Is it a placeholder pointer (such as 'see test') or an "
        "unimplemented scaffold, rather than an actual proof of concept or a "
        "reference to one?"),
    "vagueCodeLink": Noul(
        "Read affectedCode. Does it fail to point at a specific file and line "
        "or function?"),
    "ambiguousWording": Noul(
        "Read title, attackScenario and impact. Do they hedge ('could "
        "potentially', 'might', 'it seems') where a definite statement of what "
        "the attacker can do is expected?"),
    "missingPreconditions": Noul(
        "Read attackScenario. Does it fail to state the preconditions the "
        "attack needs: the state, the role, the timing or the configuration "
        "that must hold first?"),
    "impactInflation": Noul(
        "Read severity and impact. Does the impact claim more damage than the "
        "stated severity supports, such as a total loss on a Low finding?"),
    "bundledIssues": Noul(
        "Read title and rootCause. Does this one finding bundle two or more "
        "unrelated issues that a judge would ask to be split into separate "
        "submissions?"),
    "dangerousRecommendation": Noul(
        "Read recommendation. Does it remove or weaken a security control, or "
        "add a fix without explaining why that fix is the right remedy?"),
}


def prose_check_names(f: Mapping) -> list[str]:
    """The checks that apply to *f*: each needs the field it reads to be present.

    The same preconditions the rules carry, so a check is never asked about a
    field the rule would not have looked at.
    """
    sev = _s(f.get("severity")).lower()
    names: list[str] = []
    if _s(f.get("rootCause")):
        names += ["vagueRootCause", "bundledIssues"]
    elif _s(f.get("title")):
        names.append("bundledIssues")
    if _s(f.get("impact")):
        names.append("unquantifiedImpact")
        if sev in ("low", "informational"):
            names.append("impactInflation")
    if _s(f.get("poc")):
        names.append("placeholderPoc")
    if _s(f.get("affectedCode")):
        names.append("vagueCodeLink")
    if any(_s(f.get(k)) for k in ("title", "attackScenario", "impact")):
        names.append("ambiguousWording")
    if _s(f.get("attackScenario")) and sev in ("medium", "low"):
        names.append("missingPreconditions")
    if _s(f.get("recommendation")):
        names.append("dangerousRecommendation")
    return [n for n in PROSE_CHECKS if n in names]


def ask_prose_checks(
    pre_filled: Sequence[Mapping], *, output_dir: Path | str | None,
) -> dict[str, dict[str, Answer]]:
    """``{assignedId: {check: Answer}}``, one request per finding for all checks."""
    reqs: list[tuple[Any, Mapping[str, Question], str]] = []
    keys: list[str] = []
    for f in pre_filled:
        aid = _s(f.get("assignedId"))
        names = prose_check_names(f)
        if not aid or not names:
            continue
        state = {"finding": finding_text(f, (*_TEXT_FIELDS, "poc"))}
        reqs.append((state, {n: PROSE_CHECKS[n] for n in names},
                     f"{VALIDATION}#jev.checks.{aid}"))
        keys.append(aid)
    out: dict[str, dict[str, Answer]] = {}
    for aid, r in zip(keys, jev.ask_many(reqs, output_dir=output_dir, phase=PHASE), strict=True):
        if r.answers:
            out[aid] = dict(r.answers)
    return out


# ── 8.3 dispute categories (#3830) ──────────────────────────────────────────

#: What a judge would argue for each of 8B.5's dispute categories. Keyed by the
#: ``_DISPUTE_PATTERNS`` names; the counterargument and rebuttal text stays the
#: canned template there.
DISPUTE_GROUNDS: dict[str, str] = {
    "privileged-actor": (
        "the attack needs a privileged role (an owner, admin, governance, "
        "multisig or timelock holder) that the protocol trusts by design"),
    "rounding": (
        "the loss is a rounding or precision error small enough to call dust"),
    "dos": (
        "the impact is a denial of service or griefing that is temporary, "
        "self-resolving or more costly to the attacker than to the victim"),
    "oracle": (
        "the attack depends on manipulating a price oracle, or on an oracle "
        "failure, that is too costly or is the oracle provider's responsibility"),
    "reentrancy": (
        "the attack is a reentrancy through an external call or callback that "
        "a guard or checks-effects-interactions ordering already prevents"),
    "design-issue": (
        "the behaviour is intended, documented or an acknowledged design "
        "trade-off rather than a bug"),
}


def dispute_question(category: str) -> Noul:
    return Noul(
        f"Could a contest judge reasonably dispute this finding on the ground "
        f"that {DISPUTE_GROUNDS[category]}? Answer from what the finding and the "
        f"threat-model entries say happens, not from words that merely appear "
        f"in them.",
        true="a judge could reasonably raise this objection",
        false="this objection does not apply to the finding",
    )


def ask_dispute_categories(
    rows: Iterable[tuple[str, Mapping, str, str]],
    *,
    output_dir: Path | str | None,
) -> dict[str, dict[str, Answer]]:
    """``{assignedId: {category: Answer}}`` from ``(aid, finding, threat_text, platform)``."""
    reqs: list[tuple[Any, Mapping[str, Question], str]] = []
    keys: list[str] = []
    qs = {c: dispute_question(c) for c in DISPUTE_GROUNDS}
    for aid, f, threat_text, platform in rows:
        if not aid:
            continue
        state: dict[str, Any] = {
            "finding": finding_text(f, (*_TEXT_FIELDS, "designVsImpl", "conditions"))}
        if threat_text:
            state["threatModel"] = threat_text
        if platform:
            state["platform"] = platform
        reqs.append((state, qs, f"{VALIDATION}#disputePrep.{aid}.jev.categories"))
        keys.append(aid)
    out: dict[str, dict[str, Answer]] = {}
    for aid, r in zip(keys, jev.ask_many(reqs, output_dir=output_dir, phase=PHASE), strict=True):
        if r.answers:
            out[aid] = dict(r.answers)
    return out


# ── 8.4 Immunefi readiness (#3837) ──────────────────────────────────────────

PERMISSIONLESS = "none, permissionless"
CONDITIONAL = "conditional"

ESCALATES = Noul(
    "The attacker in this finding holds a privileged role. Does the attack "
    "escalate beyond that role's intended power: does it defeat a control, "
    "bound or delay the role was meant to be held by, rather than use an "
    "authority the role is trusted with?",
    true="the attack escapes the role's intended authority",
    false="the attack uses only authority the role already has",
)

UNVERIFIED_PRECONDITION = Noul(
    "Does the write-up rely on a precondition the proof of concept did not "
    "verify: a state, configuration, external contract behaviour or deployment "
    "detail it assumes rather than sets up or demonstrates?",
    true="the write-up rests on an unverified precondition",
    false="every precondition the write-up relies on is set up or shown",
)

RUNNABLE_POC = Noul(
    "Is the attached proof of concept runnable exploit code (a test that sets "
    "up the state and executes the attack), rather than pseudocode, a step "
    "list, a scaffold, a stub or a note?",
    true="runnable exploit code",
    false="not runnable as attached",
)

COMPLEXITY = Choice.of(
    "How complex is this attack to carry out?",
    {
        "low": "a single transaction or call any attacker can make, no special "
               "setup, capital or timing",
        "medium": "some setup, capital, timing or a sequence of transactions "
                  "the attacker controls",
        "high": "significant capital, coordination, or conditions the attacker "
                "does not control",
    },
)

#: The complexity sentence each label renders as. Canned, so no model text
#: reaches the submission.
COMPLEXITY_TEXT: dict[str, str] = {
    "low": "Low: a single transaction any attacker can make, with no special "
           "setup, capital or timing",
    "medium": "Medium: needs some setup, capital, timing or a sequence of "
              "transactions the attacker controls",
    "high": "High: needs significant capital, coordination, or conditions the "
            "attacker does not control",
}


def privilege_question(roles: Sequence[str]) -> Choice:
    options: dict[str, str | None] = {}
    for r in roles:
        r = str(r).strip()
        if r and r not in (PERMISSIONLESS, CONDITIONAL) and len(options) < 250:
            options[r] = None
    options[PERMISSIONLESS] = "any address can mount the attack, no role needed"
    options[CONDITIONAL] = ("no role needed, but the attack depends on a state or "
                            "configuration the attacker does not control")
    return Choice.of(
        "Which role must the attacker already hold to mount this attack? Read "
        "the function body's access checks and the finding. A role the write-up "
        "only mentions (a token owner whose deposit is affected, an admin the "
        "attacker does not need) is not a requirement.",
        options,
    )


def actor_roles(output_dir: Path | str | None) -> list[str]:
    """The p1 ``actors.json`` actor names for this run, in file order."""
    root = jev.audit_root(output_dir)
    if root is None:
        return []
    try:
        data = json.loads((root / "p1_fingerprinting" / "actors.json").read_text(errors="replace"))
    except (OSError, ValueError):
        return []
    out: list[str] = []
    for a in (data.get("actors") or []) if isinstance(data, dict) else []:
        name = str(a.get("name") or "").strip() if isinstance(a, dict) else ""
        if name and name not in out:
            out.append(name)
    return out


def ask_immunefi(
    rows: Sequence[tuple[str, Mapping, dict | None]],
    roles: Sequence[str],
    *,
    output_dir: Path | str | None,
) -> dict[str, dict[str, Answer]]:
    """``{findingId: {requiredPrivilege, escalates, unverifiedPrecondition, runnablePoc, complexity}}``.

    *rows* is ``(finding id, finding, code state or None)``; the code state is
    :func:`audit_core.jev_state.function_state` for the cited locus when it
    resolves. The recorded p7 access level rides in the state as a fact, and the
    caller keeps its precedence: the answer is consulted only when nothing
    recorded settles the privilege.
    """
    qs: dict[str, Question] = {
        "requiredPrivilege": privilege_question(roles),
        "escalates": ESCALATES,
        "unverifiedPrecondition": UNVERIFIED_PRECONDITION,
        "complexity": COMPLEXITY,
    }
    reqs: list[tuple[Any, Mapping[str, Question], str]] = []
    keys: list[str] = []
    for fid, f, code in rows:
        state: dict[str, Any] = dict(code or {})
        state["finding"] = finding_text(f, (*_TEXT_FIELDS, "poc"))
        if roles:
            state["roles"] = list(roles)
        access = _s(f.get("access") or f.get("accessLevel"))
        if access:
            state["recordedAccessLevel"] = access
        q = dict(qs)
        if _s(f.get("poc")):
            q["runnablePoc"] = RUNNABLE_POC
        reqs.append((state, q, f"{BUG_REPORTS}#jev.{fid}"))
        keys.append(fid)
    out: dict[str, dict[str, Answer]] = {}
    for fid, r in zip(keys, jev.ask_many(reqs, output_dir=output_dir, phase=PHASE), strict=True):
        if r.answers:
            out[fid] = dict(r.answers)
    return out


# ── 8.5 finding-class fallback (#3842) ──────────────────────────────────────

NO_CLASS = "none"


def finding_class_question(classes: Iterable[str]) -> Choice:
    options: dict[str, str | None] = dict.fromkeys(classes)
    options[NO_CLASS] = "none of these classes fits the finding"
    return Choice.of(
        "Which vulnerability class is this finding? Answer from what goes "
        "wrong in the code, not from words the write-up happens to use.",
        options,
    )


def ask_finding_classes(
    rows: Sequence[tuple[str, Mapping]],
    classes: Iterable[str],
    *,
    output_dir: Path | str | None,
) -> dict[str, Answer]:
    """``{reportId: Answer}`` for the findings that reached the fallback branch."""
    q = {"findingClass": finding_class_question(classes)}
    reqs = [({"finding": finding_text(f)}, q, f"{REPORT}#findings.{aid}.jev")
            for aid, f in rows]
    out: dict[str, Answer] = {}
    for (aid, _f), r in zip(rows, jev.ask_many(reqs, output_dir=output_dir, phase=PHASE), strict=True):
        a = r.get("findingClass")
        if a is not None:
            out[aid] = a
    return out


# ── 8.6 chain escalation fallback (#3845) ───────────────────────────────────

CHAIN_ESCALATES = Noul(
    "Does this chain of findings manufacture a higher impact than any member "
    "finding has alone: does an earlier step give the attacker a capability "
    "that a later step turns into a loss it could not cause by itself? Members "
    "that merely share state or sit in the same contract do not escalate.",
    true="the chain escalates past its members",
    false="the members are co-located, not an escalation",
)


def chain_state(chain: Mapping, members: Mapping[str, Mapping]) -> dict:
    steps = []
    for s in chain.get("steps") or []:
        if not isinstance(s, Mapping):
            continue
        steps.append({k: s.get(k) for k in ("order", "findingId", "title", "role",
                                            "action", "precondition", "postcondition")
                      if s.get(k)})
    state: dict[str, Any] = {
        "chain": {k: chain.get(k) for k in ("title", "combinedSeverity",
                                            "combinedImpact", "rationale") if chain.get(k)},
        "steps": steps,
    }
    found = {}
    for s in steps:
        fid = str(s.get("findingId") or "")
        if fid and fid in members:
            found[fid] = finding_text(members[fid])
    if found:
        state["members"] = found
    return state


def ask_chain_escalation(
    chains: Sequence[tuple[int, Mapping]],
    members: Mapping[str, Mapping],
    *,
    output_dir: Path | str | None,
) -> dict[int, Answer]:
    """``{chain index: Answer}`` for the chains with no structured verdict."""
    reqs = [(chain_state(c, members), {"escalates": CHAIN_ESCALATES},
             f"{REPORT}#chainedExploits.{c.get('id') or i}.jev")
            for i, c in chains]
    out: dict[int, Answer] = {}
    for (i, _c), r in zip(chains, jev.ask_many(reqs, output_dir=output_dir, phase=PHASE), strict=True):
        a = r.get("escalates")
        if a is not None:
            out[i] = a
    return out


# ── 8.7 executive-summary theme ranking (#3851) ─────────────────────────────

THEME_LEVELS = ("incidental", "minor", "notable", "major", "central")


def theme_question(theme: str) -> Score:
    return Score(
        f"How central is the risk theme '{theme}' to the risk this audit "
        f"found? Weigh how severe its findings are, how many there are, and "
        f"whether the highest-impact findings belong to it.",
        THEME_LEVELS,
    )


def ask_theme_scores(
    themes: Sequence[Mapping], *, output_dir: Path | str | None,
) -> dict[str, Answer]:
    """``{theme: Answer}``, one request carrying one Score per theme.

    Each entry of *themes* is ``{theme, count, topSeverity, titles}``.
    """
    from audit_core.jev_questions import safe_key

    names = {safe_key(t["theme"], "theme"): str(t["theme"]) for t in themes}
    if not names or len(names) != len(themes):
        return {}
    qs = {k: theme_question(v) for k, v in names.items()}
    r = jev.ask({"themes": list(themes)}, qs, output_dir=output_dir, phase=PHASE,
                consumer=f"{REPORT}#jev.riskThemes")
    return {names[k]: a for k, a in (r.answers or {}).items()}
