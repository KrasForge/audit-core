"""Phase 8 consumers of the typed-decision model (Jev). (#3720)

Every asking function here runs only when :func:`audit_core.jev.enabled` is
true; the producers call them behind that gate, so a run without
``TYPESAFE_API_KEY`` takes exactly the code path it took before this module
existed and writes the same bytes. Each follows the consumer pattern of
``docs/jev-integration.md`` §2.8:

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
