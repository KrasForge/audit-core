"""Phase 10 consumers of the typed-decision model (Jev). (#3722)

Every function here runs only when :func:`audit_core.jev.enabled` is true; the
p10 producers call them behind that gate, so a run without ``TYPESAFE_API_KEY``
takes exactly the code path it took before this module existed and writes the
same bytes. Each one follows the consumer pattern of
``docs/jev-integration.md`` §2.8:

* the heuristic runs first, unchanged, and its value is kept beside the answer
  as ``heuristicValue``;
* every question about one state goes in one request, recorded through
  :func:`audit_core.jev.ask` under the artifact field it feeds;
* a low-confidence answer lands as ``unknown`` and changes nothing;
* an answer may reorder a list, gate an emission, fill or replace a value the
  issue names, and never sets a status, a finding's severity, a threshold
  number, or the placement solver's choice.

Phase 10 is the runtime group: these are the "decision in production" questions
(which change needs which re-audit, which monitor watches which flow, which
alert is worth waking someone for). The answers here decide what a monitoring
plan contains. They never decide what the audit found.

This module returns answers and small plans; the producers apply them. The
question wordings live here, or in :mod:`audit_core.jev_questions` when another
phase shares the answer (the pause coverage of 9.4, the same-issue pairing).
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

from audit_core import jev, jev_state
from audit_core import jev_questions as jq
from audit_core.jev import CHOICE_MIN_CONFIDENCE, Answer, Choice, Noul, Score

PHASE = "p10"
MON = "p10_monitoring/monitoring.json"
DELTA = "p10_monitoring/reaudit-delta.json"
PLACEMENT = "p10_monitoring/monitor-placement.json"
PATTERNS = "p10_monitoring/monitor-patterns.json"

_IDENT_CALL_RE = re.compile(r"\b([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)?)\s*\(")


def session(output_dir: Path | str | None) -> jev.Session:
    return jev.Session(output_dir=output_dir, phase=PHASE)


def _confident(a: Answer | None) -> bool:
    return a is not None and a.confidence >= CHOICE_MIN_CONFIDENCE


def _score_level(a: Answer | None, n: int) -> int:
    """The most likely level when the Score is confident, else ``-1``."""
    if not _confident(a):
        return -1
    lvl = a.level  # type: ignore[union-attr]
    return lvl if 0 <= lvl < n else -1


def value_flow_digest(value_flow: Mapping | None) -> dict:
    """The value-flow facts a monitor question needs: where value rests and leaves."""
    vf = value_flow if isinstance(value_flow, Mapping) else {}
    vc = vf.get("valueCustody") if isinstance(vf.get("valueCustody"), Mapping) else {}
    out: dict[str, Any] = {}
    for key, src in (("ledgers", vc.get("ledgers")), ("custodiedAssets", vc.get("custodiedAssets")),
                     ("feeExtractionPoints", vf.get("feeExtractionPoints"))):
        if isinstance(src, list):
            vals = [str(x) for x in src if isinstance(x, (str, int, float))][:40]
            if vals:
                out[key] = vals
    if vc.get("direct"):
        out["directCustody"] = True
    return out


def _called_names(*texts: object) -> list[str]:
    """``fn`` / ``C.fn`` names a free-text field calls, in order, deduplicated."""
    out: list[str] = []
    for t in texts:
        for m in _IDENT_CALL_RE.finditer(str(t or "")):
            if m.group(1) not in out:
                out.append(m.group(1))
    return out


def _events_list(repo: Path | str | None, limit: int = 40) -> list[str]:
    return list(jq.declared_events(repo, limit=limit).values())


# ── 10.1 monitor severity per actor and flow (#3883) ───────────────────────

SEVERITY_LABELS: tuple[str, ...] = ("low", "medium", "high", "critical")
SEVERITY_LEVELS: tuple[str, ...] = (
    "low: the watched action cannot move value or change who controls the "
    "protocol",
    "medium: it changes a parameter that affects value only indirectly, within "
    "bounds (a fee inside a cap, a delay)",
    "high: it can move, freeze or reprice a bounded amount of value, or hand a "
    "privileged role to someone else",
    "critical: it can drain custody, replace the code, or take control of the "
    "protocol",
)
SEVERITY_SCORE = Score(
    "Given what this monitor watches, the powers of the actor it watches, the "
    "value the protocol holds and its TVL, how severe is an alert from it?",
    SEVERITY_LEVELS,
)
#: The monitor types whose severity is a per-type literal in 10A. A
#: known-finding monitor carries its finding's calibrated severity and an
#: invariant monitor is ranked by 10.2, so neither is re-scored here.
SEVERITY_SCORED = frozenset({"privileged-action", "upgrade", "value-movement", "oracle-deviation"})


def score_monitor_severity(repo: Path | str | None, monitors: list, actors: Mapping,
                           value_flow: Mapping, tvl: float | None, sess: jev.Session) -> None:
    """Replace each per-type severity literal with the Score's level, in place.

    The literal stays beside it as ``heuristicValue``; an unconfident Score
    leaves the literal standing and records ``unknown``.
    """
    by_name = {str(a.get("name") or ""): a for a in (actors or {}).get("actors") or []
               if isinstance(a, Mapping)}
    vf = value_flow_digest(value_flow)
    reqs: list[tuple[Any, dict, str]] = []
    idx: list[int] = []
    for i, m in enumerate(monitors):
        if m.type not in SEVERITY_SCORED:
            continue
        state: dict[str, Any] = {
            "monitor": {"type": m.type, "trigger": m.trigger, "threshold": m.threshold},
            "valueFlow": vf,
            "tvlUsd": tvl,
        }
        actor = by_name.get(m.owner) if m.owner else None
        if actor:
            state["actor"] = {k: actor.get(k) for k in ("name", "trustLevel", "powers")
                              if actor.get(k)}
            powers = [str(p) for p in actor.get("powers") or []]
            body = jq.bodies(repo, powers, limit=6)
            if body:
                state["powerBodies"] = body
        reqs.append((state, {"severity": SEVERITY_SCORE},
                     f"{MON}#monitoringPlan.monitors[{i}]"))
        idx.append(i)
    for i, res in zip(idx, sess.ask_many(reqs), strict=True):
        a = res.get("severity")
        if a is None:
            continue
        m = monitors[i]
        lvl = _score_level(a, len(SEVERITY_LABELS))
        label = SEVERITY_LABELS[lvl] if lvl >= 0 else "unknown"
        heuristic = m.severity
        if label != "unknown":
            m.severity = label
        m.jev["severity"] = a.record(heuristicValue=heuristic, label=label)


# ── 10.2 which invariants become monitors (#3884) ──────────────────────────

OBSERVABILITY = Choice.of(
    "How can a violation of this invariant be observed on a live deployment?",
    {
        "per-block-state": "by reading the contracts' state each block and "
                           "evaluating the property",
        "event-observable": "from the events the contracts emit, without reading state",
        "off-chain": "not from the chain: it concerns documentation, process, "
                     "governance off-chain or behaviour outside the contracts",
    },
)
IMPORTANCE_LEVELS: tuple[str, ...] = (
    "minor: a violation is a nuisance, no value or control at stake",
    "moderate: a violation degrades the protocol or misprices a small amount",
    "major: a violation puts user funds or a privileged control at risk",
    "critical: a violation means custody is being drained or the protocol is "
    "insolvent",
)
IMPORTANCE = Score(
    "If this invariant were broken on the live deployment, how important would "
    "it be to be alerted at once?",
    IMPORTANCE_LEVELS,
)


def judge_invariants(repo: Path | str | None, entries: list[tuple[str, object]],
                     value_flow: Mapping, sess: jev.Session,
                     heuristic_offchain: Iterable[bool]) -> dict[int, dict]:
    """``{position: {"offchain", "importance", "records"}}`` per invariant.

    ``offchain`` is ``None`` when the Choice was not confident (the keyword
    test then decides), ``importance`` the Score's expected level, or ``None``.
    One request per invariant carries both questions.
    """
    events = _events_list(repo)
    vf = value_flow_digest(value_flow)
    heur = list(heuristic_offchain)
    reqs: list[tuple[Any, dict, str]] = []
    for idx, (bucket, inv) in enumerate(entries):
        text = inv.get("description", "") if isinstance(inv, Mapping) else str(inv)
        record = dict(inv) if isinstance(inv, Mapping) else {"description": text}
        names = _called_names(text, record.get("expression"), record.get("function"))
        for k in ("function", "functions", "locus"):
            v = record.get(k)
            names += [str(x) for x in (v if isinstance(v, list) else [v]) if x and str(x) not in names]
        state: dict[str, Any] = {"invariant": record, "bucket": bucket, "events": events,
                                 "valueFlow": vf}
        body = jq.bodies(repo, names, limit=4)
        if body:
            state["functions"] = body
        reqs.append((state, {"observability": OBSERVABILITY, "importance": IMPORTANCE},
                     f"{MON}#invariantCoverage.entries[{idx}]"))
    out: dict[int, dict] = {}
    for idx, res in enumerate(sess.ask_many(reqs)):
        if not res:
            continue
        obs, imp = res.get("observability"), res.get("importance")
        label = jev.choice_label(obs)
        recs: dict[str, Any] = {}
        if obs is not None:
            recs["observability"] = obs.record(
                heuristicValue="off-chain" if heur[idx] else "on-chain", label=label)
        if imp is not None:
            recs["importance"] = imp.record()
        out[idx] = {
            "offchain": None if label == "unknown" else label == "off-chain",
            "importance": float(imp.value) if imp is not None else None,
            "records": recs,
        }
    return out


# ── 10.3 event is security-relevant (#3903) ────────────────────────────────

EVENT_RELEVANT = Noul(
    "Is this event security-relevant for this target: would an operator "
    "responding to an incident want an alert when it fires, because it marks "
    "value moving, a privilege or parameter changing, or a safety mechanism "
    "engaging? An event emitted for bookkeeping or display, or by a dependency "
    "the target only reads from, is not.",
    true="security-relevant: alert on it",
    false="no security signal: do not alert",
)


def judge_events(repo: Path | str | None, names: list[str], value_flow: Mapping,
                 sess: jev.Session) -> dict[str, Answer]:
    """``{event name: answer}`` for each operational-readiness event name."""
    declared = jq.declared_events(repo, limit=400)
    vf = value_flow_digest(value_flow)
    reqs: list[tuple[Any, dict, str]] = []
    keys: list[str] = []
    for n in names:
        state: dict[str, Any] = {
            "event": n,
            # Only the in-scope declaration and emitters: a vendored library's
            # event is not in the index, so it reaches the model as undeclared.
            "declaration": declared.get(n, ""),
            "declaredInScope": n in declared,
            "emittedBy": jq.emitting_bodies(repo, n),
            "valueFlow": vf,
        }
        reqs.append((state, {"relevant": EVENT_RELEVANT}, f"{MON}#monitoringPlan.events[{n}]"))
        keys.append(n)
    return {k: a for k, r in zip(keys, sess.ask_many(reqs), strict=True)
            if (a := r.get("relevant")) is not None}


# ── 10.4 known-finding monitor selection (#3885) ───────────────────────────

FINDING_OBSERVABLE = Noul(
    "Would a live variant of this finding's exploit leave a trace on-chain "
    "that a monitor could watch for: a call, an event, or a state change on "
    "these contracts?",
    true="observable on-chain",
    false="leaves no on-chain trace a monitor could match",
)
LIVE_VARIANT_LEVELS: tuple[str, ...] = (
    "remote: the fix closes it and no variant path is visible",
    "unlikely: a variant needs an unusual configuration or a privileged mistake",
    "plausible: a variant path through related code is visible",
    "likely: the same pattern recurs elsewhere or the fix is partial",
)
LIVE_VARIANT = Score(
    "How likely is a live variant of this finding to be attempted against the "
    "deployment?", LIVE_VARIANT_LEVELS)


def finding_code(repo: Path | str | None, f: Mapping) -> dict:
    """The function body at a finding's locus, or ``{}``."""
    if repo is None:
        return {}
    file = str(f.get("file") or "")
    line = f.get("line")
    loc = str(f.get("location") or f.get("locus") or "")
    if not file and ":" in loc:
        file, _, rest = loc.rpartition(":")
        line = rest if rest.isdigit() else line
    if file and str(line or "").isdigit() and int(line) > 0:
        s = jev_state.function_state(repo, file, int(line))
        if "function" in s:
            return {"function": s["function"], "contract": s.get("contract", "")}
    for name in (f.get("function"), f.get("affectedFunction")):
        if name:
            s = jq.code_state(repo, str(name))
            if "function" in s:
                return {"function": s["function"], "contract": s.get("contract", "")}
    return {}


_FINDING_FIELDS = ("id", "title", "severity", "category", "rootCause", "attackPath",
                   "impact", "file", "line", "location", "function")


def judge_findings(repo: Path | str | None, findings: list[tuple[str, Mapping]],
                   sess: jev.Session) -> dict[str, dict[str, Answer]]:
    """``{key: {"observable", "likelihood"}}`` per material finding."""
    events = _events_list(repo)
    reqs: list[tuple[Any, dict, str]] = []
    for key, f in findings:
        state: dict[str, Any] = {"finding": {k: f.get(k) for k in _FINDING_FIELDS if f.get(k)},
                                 "events": events}
        state.update(finding_code(repo, f))
        reqs.append((state, {"observable": FINDING_OBSERVABLE, "likelihood": LIVE_VARIANT},
                     f"{MON}#monitoringPlan.findings[{key}]"))
    out: dict[str, dict[str, Answer]] = {}
    for (key, _f), res in zip(findings, sess.ask_many(reqs), strict=True):
        if res:
            out[key] = dict(res.answers or {})
    return out


# ── 10.5 the pause path covers the fund-moving functions (#3886) ───────────

_CONTRACT_DECL_RE = re.compile(r"\b(?:abstract\s+contract|contract)\s+\w+")


def judge_pause(repo: Path | str | None, sess: jev.Session, *, limit: int = 40) -> dict[str, Answer]:
    """``{in-scope file: answer}`` to row 9.4's pause-coverage Noul.

    The files come from the in-scope source index, which excludes ``lib/`` and
    ``node_modules/``, so a vendored ``Pausable`` is never what answers.
    """
    if repo is None:
        return {}
    reqs: list[tuple[Any, dict, str]] = []
    rels: list[str] = []
    for rel, text in jq._sources(repo):
        if len(rels) >= limit:
            break
        if not _CONTRACT_DECL_RE.search(text) or "function" not in text:
            continue
        view = jq.source_view(repo, rel)
        if "skippedReason" in view:
            continue
        reqs.append((view, {"pauseCovers": jq.PAUSE_COVERS_FUNDS},
                     f"{MON}#incidentResponse.pausePaths[{rel}]"))
        rels.append(rel)
    return {rel: a for rel, r in zip(rels, sess.ask_many(reqs), strict=True)
            if (a := r.get("pauseCovers")) is not None}


def pause_paths(answers: Mapping[str, Answer], heuristic_paths: list[str],
                remediation_note: str) -> tuple[bool, list[str], dict]:
    """``(exists, paths, jev record)`` from the per-file answers. Pure.

    A ``yes`` file is a pause path; a ``no`` file is not, whatever the regex
    said; an unconfident answer keeps the regex verdict for that file. A
    regex hit on a file nobody asked about is a vendored or out-of-tree file,
    and is dropped. The remediation note stands only beside a real path.
    """
    paths: list[str] = []
    for rel, a in answers.items():
        st = jev.noul_state(a)
        if st == "yes" or (st == "unknown" and rel in heuristic_paths):
            paths.append(rel)
    paths = paths[:5]
    if paths and remediation_note in heuristic_paths and len(paths) < 5:
        paths.append(remediation_note)
    rec = {"files": {rel: a.record() for rel, a in answers.items()},
           "heuristicValue": list(heuristic_paths)}
    return bool(paths), paths, rec


# ── 10.6 IR escalation class from powers (#3888) ───────────────────────────

ESCALATION_CLASSES: dict[str, int] = {"operational": 1, "security": 2, "governance": 3}
ESCALATION = Choice.of(
    "Given this actor's powers, which escalation class does it belong to in an "
    "incident: who is paged first, and who holds the final say?",
    {
        "operational": "runs routine operations (a keeper, relayer or operator) "
                       "with no power to stop, upgrade or move funds",
        "security": "can stop the bleed (pause, freeze, blocklist) but cannot "
                    "upgrade or move treasury funds",
        "governance": "can upgrade code, move treasury funds or reassign roles: "
                      "the final escalation step",
    },
)


def judge_escalation(repo: Path | str | None, actors: Mapping,
                     sess: jev.Session) -> dict[str, Answer]:
    """``{actor name: answer}`` for every privileged actor."""
    reqs: list[tuple[Any, dict, str]] = []
    names: list[str] = []
    for a in (actors or {}).get("actors") or []:
        if not isinstance(a, Mapping):
            continue
        name = str(a.get("name") or "").strip()
        if not name or name in names:
            continue
        privileged = a.get("powers") or str(a.get("trustLevel") or "").lower() in (
            "privileged", "admin", "trusted", "owner")
        if not privileged:
            continue
        state: dict[str, Any] = {"actor": {k: a.get(k) for k in
                                           ("name", "trustLevel", "powers", "functions")
                                           if a.get(k)}}
        body = jq.bodies(repo, [str(p) for p in a.get("powers") or []], limit=6)
        if body:
            state["powerBodies"] = body
        reqs.append((state, {"escalation": ESCALATION},
                     f"{MON}#incidentResponse.escalationTree[{name}]"))
        names.append(name)
    return {n: a for n, r in zip(names, sess.ask_many(reqs), strict=True)
            if (a := r.get("escalation")) is not None}


# ── 10.8 runbook applicability (#3891) ─────────────────────────────────────

RUNBOOK_KINDS = ("pause", "upgrade", "rescue")
RUNBOOK_QUESTIONS: dict[str, Noul] = {
    "pause": Noul("Does the target have a pause, freeze or circuit-breaker function "
                  "a privileged caller can execute during an incident?"),
    "upgrade": Noul("Can the target's code be replaced after deployment: a proxy "
                    "upgrade, a diamond cut, a beacon change or a mutable "
                    "implementation address?"),
    "rescue": Noul("Does the target have a function a privileged caller can use to "
                   "move at-risk funds out to a safe address (a rescue, sweep, "
                   "recover or emergency withdraw)?"),
}


def judge_runbooks(repo: Path | str | None, output_dir: Path | str | None,
                   upgrade_model: str, pause: Mapping[str, Answer],
                   sess: jev.Session) -> dict[str, Answer]:
    """``{kind: answer}``, one request over the target skeleton."""
    skel = jq.target_skeleton(repo, output_dir)
    if not skel:
        return {}
    state = {
        "skeleton": skel,
        "upgradeModel": upgrade_model,
        "pauseCoverage": {rel: jev.noul_state(a) for rel, a in pause.items()},
    }
    res = sess.ask(state, dict(RUNBOOK_QUESTIONS),
                   {k: f"{MON}#incidentResponse.runbooks.{k}" for k in RUNBOOK_KINDS})
    return {k: a for k in RUNBOOK_KINDS if (a := res.get(k)) is not None}


def runbook_records(answers: Mapping[str, Answer]) -> dict:
    """``{kind: record}`` with ``applicable`` true / false / ``None`` and the reason."""
    out: dict[str, dict] = {}
    for kind, a in answers.items():
        st = jev.noul_state(a)
        applicable = {"yes": True, "no": False}.get(st)
        reason = {
            "yes": f"the target supports a {kind} action",
            "no": (f"the typed model answered that the target has no {kind} "
                   f"action (p={a.probability:.2f}), so the {kind} runbook was "
                   f"not emitted"),
        }.get(st, f"the answer was not confident (p={a.probability:.2f}); the "
                  f"runbook is emitted as before")
        out[kind] = a.record(applicable=applicable, reason=reason, heuristicValue=True)
    return out


# ── 10.9 threshold tier (#3892) ────────────────────────────────────────────


def tier_question(tiers: tuple[str, ...]) -> Score:
    return Score(
        "Given the protocol's TVL and the value flow this monitor watches, which "
        "alert threshold tier fits it? Lower tiers alert on smaller events and "
        "suit a small protocol; higher tiers suit a large one where small "
        "events are routine.",
        tuple(f"tier {i + 1}: {t}" for i, t in enumerate(tiers)),
    )


def pick_threshold_tiers(monitors: list, tiers: Mapping[str, tuple[str, ...]],
                         default: Mapping[str, str], is_placeholder,
                         tvl: float | None, value_flow: Mapping,
                         sess: jev.Session) -> None:
    """Write a preset tier's threshold onto each placeholder monitor, in place.

    Only a preset value is ever written: the model picks the tier, never the
    number. An unconfident Score leaves the placeholder for the static default.
    """
    vf = value_flow_digest(value_flow)
    reqs: list[tuple[Any, dict, str]] = []
    idx: list[int] = []
    for i, m in enumerate(monitors):
        options = tiers.get(m.type)
        if not options or len(options) < 2 or not is_placeholder(m.threshold or ""):
            continue
        state = {"monitor": {"type": m.type, "trigger": m.trigger, "severity": m.severity},
                 "tvlUsd": tvl, "valueFlow": vf}
        reqs.append((state, {"tier": tier_question(options)},
                     f"{MON}#monitoringPlan.monitors[{i}].threshold"))
        idx.append(i)
    for i, res in zip(idx, sess.ask_many(reqs), strict=True):
        a = res.get("tier")
        if a is None:
            continue
        m = monitors[i]
        options = tiers[m.type]
        lvl = _score_level(a, len(options))
        if lvl >= 0:
            m.threshold = options[lvl]
        m.jev["thresholdTier"] = a.record(
            heuristicValue=default.get(m.type, ""),
            tier=lvl + 1 if lvl >= 0 else "unknown")


# ── 10.10 exploit-monitor event and correlation key (#3893) ────────────────

NO_EVENT = "none"


def _event_choice(events: Mapping[str, str]) -> Choice:
    opts: dict[str, str | None] = dict(events)
    opts[NO_EVENT] = "no declared event marks this call"
    return Choice.of("Which of the contract's declared events does this call emit, "
                     "the one a monitor should match?", opts)


def _key_choice(events: Mapping[str, str]) -> Choice:
    opts: dict[str, str | None] = {}
    for ev, sig in events.items():
        params = sig[sig.find("(") + 1:sig.rfind(")")]
        for p in jq.event_params(params):
            opts[f"{ev}.{p}"] = None
    opts[NO_EVENT] = "no parameter identifies the victim or the actor"
    return Choice.of("Which parameter of the emitted event identifies the shared "
                     "victim or account, so linked steps of one attack can be "
                     "correlated?", opts)


def exploit_step_judge(repo: Path | str | None, sess: jev.Session):
    """A ``judge(source_id, steps, guesses)`` for ``build_exploit_monitors``.

    Returns ``None`` (keep the name guess for every step) when no step could be
    located, else ``{"events", "keys", "unknown", "jev"}``: per step the chosen
    event (``None`` keeps the guess), the correlation parameter, which located
    steps found no event, and the records.
    """

    def judge(source_id: str, steps: list[str], guesses: list[str]) -> dict | None:
        reqs: list[tuple[Any, dict, str]] = []
        idx: list[int] = []
        declared: dict[int, dict[str, str]] = {}
        for i, action in enumerate(steps):
            s = jq.code_state(repo, action)
            if "function" not in s:
                continue
            events = jq.declared_events(repo, contract=s.get("contract", ""))
            declared[i] = events
            state = {"call": action, "function": s["function"],
                     "contract": s.get("contract", ""), "events": list(events.values())}
            reqs.append((state, {"event": _event_choice(events),
                                 "correlationKey": _key_choice(events)},
                         f"{PATTERNS}#patterns[{source_id}].steps[{i}]"))
            idx.append(i)
        if not reqs:
            return None
        events_out: list[str | None] = [None] * len(steps)
        keys: list[str | None] = [None] * len(steps)
        unknown: list[int] = []
        recs: dict[str, Any] = {}
        for i, res in zip(idx, sess.ask_many(reqs), strict=True):
            ev, key = res.get("event"), res.get("correlationKey")
            if ev is None:
                continue
            label = jev.choice_label(ev)
            if label in declared[i]:
                events_out[i] = label
                kl = jev.choice_label(key)
                if kl.startswith(f"{label}."):
                    keys[i] = kl.split(".", 1)[1]
            else:
                unknown.append(i)
            step_rec: dict[str, Any] = {"event": ev.record(heuristicValue=guesses[i],
                                                           label=label)}
            if key is not None:
                step_rec["correlationKey"] = key.record(heuristicValue="victim",
                                                        label=keys[i] or "unknown")
            recs[str(i)] = step_rec
        if not recs:
            return None
        return {"events": events_out, "keys": keys, "unknown": unknown, "jev": {"steps": recs}}

    return judge


# ── 10.11 monitor covers flow, cost tier (#3894) ───────────────────────────

COST_TIERS: tuple[int, ...] = (1, 2, 3, 5)
COST_LEVELS: tuple[str, ...] = (
    "1: an event subscription on one contract",
    "2: an event subscription with a per-event lookup or aggregation",
    "3: a periodic read of one external feed or a few state slots",
    "5: a state read and evaluation every block",
)
COST_TIER = Score("What does running this monitor cost, relative to the others?",
                  COST_LEVELS)


def cover_question(flow: str) -> Noul:
    return Noul(f"Does this monitor watch the value flow {flow!r}: would it fire "
                f"when value moves through it, even if it names the functions the "
                f"flow passes through rather than the flow itself?")


def placement_adjuster(repo: Path | str | None, rows: Mapping[str, Mapping],
                       value_flow: Mapping, sess: jev.Session, *, limit: int = 40):
    """An ``adjust(candidates, flows)`` for ``build_monitor_placement``.

    Mutates each candidate's ``covers`` from the per-pair Noul (a confident
    ``no`` removes a name match, a confident ``yes`` adds one, an unconfident
    answer keeps the name match) and its ``cost`` from the cost-tier Score. The
    solver then runs unchanged on the adjusted inputs.
    """
    vf = value_flow_digest(value_flow)

    def adjust(candidates: list, flows: list[str]) -> None:
        reqs: list[tuple[Any, dict, str]] = []
        chosen: list[Any] = []
        for c in candidates[:limit]:
            row = rows.get(c.id) or {}
            sub = {k: row.get(k) for k in ("id", "type", "tool", "trigger", "threshold",
                                           "description", "severity", "dsl", "events")
                   if row.get(k)}
            state: dict[str, Any] = {"monitor": sub, "flows": flows, "valueFlow": vf}
            body = jq.bodies(repo, _called_names(row.get("trigger"), row.get("description"),
                                                 row.get("dsl")), limit=6)
            if body:
                state["functions"] = body
            qs: dict[str, Any] = {f"flow_{j}": cover_question(f) for j, f in enumerate(flows)}
            qs["costTier"] = COST_TIER
            cons = {f"flow_{j}": f"{PLACEMENT}#candidates[{c.id}].covers[{f}]"
                    for j, f in enumerate(flows)}
            cons["costTier"] = f"{PLACEMENT}#candidates[{c.id}].cost"
            reqs.append((state, qs, cons))
            chosen.append(c)
        for c, res in zip(chosen, sess.ask_many(reqs), strict=True):
            if not res:
                continue
            heur = set(c.covers)
            covers: list[str] = []
            pair_recs: dict[str, Any] = {}
            for j, f in enumerate(flows):
                a = res.get(f"flow_{j}")
                st = jev.noul_state(a)
                if st == "yes" or (st == "unknown" and f in heur):
                    covers.append(f)
                if a is not None:
                    pair_recs[f] = a.record(heuristicValue=f in heur)
            c.covers = covers
            rec: dict[str, Any] = {"covers": pair_recs}
            cost = res.get("costTier")
            if cost is not None:
                lvl = _score_level(cost, len(COST_TIERS))
                rec["cost"] = cost.record(heuristicValue=c.cost)
                if lvl >= 0:
                    c.cost = COST_TIERS[lvl]
                    c.costBasis = (f"typed-model cost tier {lvl + 1} of {len(COST_TIERS)} "
                                   f"(type proxy was {rec['cost']['heuristicValue']})")
            c.jev = rec

    return adjust


# ── 10.7 re-scope decision per change (#3890) ──────────────────────────────

CHANGE_ACTION = Choice.of(
    "What does this change cost to re-audit?",
    {
        "no-op": "nothing security-relevant changed (a comment, formatting, a "
                 "rename with no behaviour change)",
        "diff-aware-audit": "re-review the changed code and its callers",
        "full-reaudit": "the change reaches enough of the system that the whole "
                        "codebase must be re-audited",
        "re-scope": "the change alters what the system is (its upgrade model, "
                    "deployments or dependencies), so scoping must be redone",
    },
)
REENTRY_PHASE = Choice.of(
    "Which audit phase should the re-audit of this change re-enter?",
    {
        "0": "scoping: the deployed set or the scope changed",
        "1": "fingerprinting: the architecture, upgrade model or dependencies changed",
        "2": "threat modelling: trust boundaries, roles or invariants changed",
        "3": "automated triage: code changed within the existing model",
        "4": "manual review: a known locus changed and needs a reviewer",
    },
)

_HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@", re.M)


def _hunk_functions(repo: Path | str, rel: str, hunk: str) -> dict[str, str]:
    """``{function: body}`` for the functions the new side of *hunk* touches."""
    out: dict[str, str] = {}
    for m in _HUNK_RE.finditer(hunk or ""):
        start, count = int(m.group(1)), int(m.group(2) or 1)
        for line in range(start, start + max(1, count)):
            s = jev_state.function_state(repo, rel, line)
            name = s.get("name")
            if "function" in s and name not in out:
                out[str(name)] = s["function"]
            if len(out) >= 6:
                return out
    return out


def classify_changes(repo: Path | str | None, changes: list[dict], decisions: list,
                     *, hunks: Mapping[str, str] | None, baseline: list[dict],
                     invariants: Mapping | None, sess: jev.Session) -> None:
    """Set ``action`` / ``reAuditPhase`` on each decision from the Choices, in place.

    A change the scope rule already called ``no-op`` (its locus is named by no
    in-scope entry) is a scope fact and is not asked about. An unconfident
    action leaves the deterministic decision standing, which is the fallback
    the issue asked for: the rule's answer, conservative by construction.
    """
    inv_texts = [str(inv.get("description") or "") for _b, inv in
                 _invariant_entries(invariants) if isinstance(inv, Mapping)]
    reqs: list[tuple[Any, dict, str]] = []
    idx: list[int] = []
    for i, (change, d) in enumerate(zip(changes, decisions, strict=True)):
        if d.action == "no-op":
            continue
        rel = str(change.get("file") or "")
        state: dict[str, Any] = {"change": dict(change), "rule": {
            "action": d.action, "reAuditPhase": d.reAuditPhase, "reason": d.reason}}
        hunk = (hunks or {}).get(rel, "")
        if hunk:
            state["diff"] = hunk
        if repo is not None and rel:
            fns = _hunk_functions(repo, rel, hunk) if hunk else {}
            if fns:
                state["functions"] = fns
            elif not hunk:
                view = jq.source_view(repo, rel, skeleton_only=True)
                if "skeleton" in view:
                    state["skeleton"] = view["skeleton"]
            names = list(state.get("functions") or {})
            state["baselineFindings"] = [
                {k: f.get(k) for k in ("id", "title", "file", "line", "function") if f.get(k)}
                for f in baseline if rel and rel in str(f.get("file") or f.get("location") or "")
            ][:20]
            state["invariants"] = [t for t in inv_texts
                                   if any(n and n in t for n in names)][:20]
        reqs.append((state, {"action": CHANGE_ACTION, "reAuditPhase": REENTRY_PHASE},
                     f"{DELTA}#changeDecisions[{i}]"))
        idx.append(i)
    for i, res in zip(idx, sess.ask_many(reqs), strict=True):
        a, p = res.get("action"), res.get("reAuditPhase")
        if a is None:
            continue
        d = decisions[i]
        old_action, old_phase, old_reason = d.action, d.reAuditPhase, d.reason
        label = jev.choice_label(a)
        recs: dict[str, Any] = {"action": a.record(heuristicValue=old_action, label=label)}
        if label != "unknown":
            d.action = label
            if label == "no-op":
                d.reAuditPhase = ""
            else:
                ph = jev.choice_label(p)
                d.reAuditPhase = ph if ph != "unknown" else (old_phase or "0")
            if d.action != old_action or d.reAuditPhase != old_phase:
                d.reason = (f"typed-model decision {d.action}"
                            f"{' from Phase ' + d.reAuditPhase if d.reAuditPhase else ''}; "
                            f"the rule said {old_action}: {old_reason}")
        if p is not None:
            recs["reAuditPhase"] = p.record(heuristicValue=old_phase,
                                            label=jev.choice_label(p))
        d.jev = recs


def _invariant_entries(invariants: Mapping | None) -> list[tuple[str, object]]:
    out: list[tuple[str, object]] = []
    for bucket in ("accounting", "authorization", "lifecycle", "economic"):
        for inv in ((invariants or {}).get(bucket) or []):
            out.append((bucket, inv))
    return out


# ── 10.12 re-audit delta pairing (#3895) ───────────────────────────────────

MISSING_LABELS: dict[str, str] = {
    "fixed": "the code it pointed at was re-scanned and the issue is gone",
    "out-of-rescanned-scope": "its file or function was not in the re-scanned set, "
                              "so its absence says nothing",
    "merged-renamed": "it was merged into or renamed as another finding of the "
                      "current run",
}
MISSING = Choice.of("This baseline finding has no match in the current run. Why?",
                    MISSING_LABELS)


def _finding_view(repo: Path | str | None, f: Mapping) -> dict:
    view = {k: f.get(k) for k in ("id", "findingId", "title", "category", "severity",
                                  "status", "rootCause", "file", "line", "location",
                                  "function") if f.get(k)}
    code = finding_code(repo, f)
    if code:
        view["code"] = code["function"]
    return view


def pair_findings(repo: Path | str | None, gone: list[tuple[str, dict]],
                  new: list[tuple[str, dict]], rescanned: list[str],
                  current_ids: list[str], sess: jev.Session,
                  *, max_new: int = 25) -> tuple[dict[str, str], dict[str, str], dict]:
    """``(pairs current->baseline, missing baseline->label, records)``.

    One request per baseline finding that vanished: a same-issue Noul for each
    new current finding, and the missing-id Choice, about one state. Pairs are
    matched greedily by probability, one-to-one, above the Noul bar; a
    baseline finding that pairs is not classified as missing.
    """
    cands = new[:max_new]
    reqs: list[tuple[Any, dict, str]] = []
    for bid, b in gone:
        state = {"baseline": _finding_view(repo, b),
                 "candidates": {cid: _finding_view(repo, c) for cid, c in cands},
                 "rescannedFiles": rescanned,
                 "currentFindingIds": current_ids[:200]}
        qs: dict[str, Any] = {f"same_{j}": jq.same_issue_question(cid)
                              for j, (cid, _c) in enumerate(cands)}
        qs["missing"] = MISSING
        cons = {f"same_{j}": f"{DELTA}#pairs[{cid}]" for j, (cid, _c) in enumerate(cands)}
        cons["missing"] = f"{DELTA}#missing[{bid}]"
        reqs.append((state, qs, cons))
    results = sess.ask_many(reqs)
    scored: list[tuple[float, str, str, Answer]] = []
    by_bid: dict[str, jev.JevResult] = {}
    for (bid, _b), res in zip(gone, results, strict=True):
        by_bid[bid] = res
        for j, (cid, _c) in enumerate(cands):
            a = res.get(f"same_{j}")
            if a is not None and jev.noul_state(a) == "yes":
                scored.append((a.probability, bid, cid, a))
    scored.sort(key=lambda t: (-t[0], t[1], t[2]))
    pairs: dict[str, str] = {}
    recs: dict[str, Any] = {"pairs": {}, "missing": {}}
    used_b: set[str] = set()
    for _p, bid, cid, a in scored:
        if bid in used_b or cid in pairs:
            continue
        pairs[cid] = bid
        used_b.add(bid)
        recs["pairs"][cid] = a.record(baselineId=bid, heuristicValue=False)
    missing: dict[str, str] = {}
    for bid, res in by_bid.items():
        if bid in used_b:
            continue
        a = res.get("missing")
        if a is None:
            continue
        label = jev.choice_label(a)
        recs["missing"][bid] = a.record(heuristicValue="fixed", label=label)
        if label != "unknown":
            missing[bid] = label
    return pairs, missing, {k: v for k, v in recs.items() if v}


# ── 10.13 bounty submission dedup (#3898) ──────────────────────────────────


def dedup_submissions(repo: Path | str | None, submissions: list, findings: list[dict],
                      sess: jev.Session, *, max_findings: int = 30) -> list[dict]:
    """One ranked dedup record per submission. Never sets a submission's status.

    The submission text is redacted by :func:`audit_core.jev.ask` before it is
    digested or sent, like every state.
    """
    rows = [f for f in findings if isinstance(f, Mapping)][:max_findings]
    ids = [str(f.get("id") or f.get("findingId") or f.get("title") or f"F{i + 1}")
           for i, f in enumerate(rows)]
    views = {fid: _finding_view(repo, f) for fid, f in zip(ids, rows, strict=True)}
    reqs: list[tuple[Any, dict, str]] = []
    labels: list[str] = []
    for i, sub in enumerate(submissions):
        if isinstance(sub, Mapping):
            label = str(sub.get("id") or sub.get("title") or f"S{i + 1}")
            text = {k: sub.get(k) for k in ("id", "title", "description", "text", "body")
                    if sub.get(k)}
        else:
            label, text = f"S{i + 1}", {"text": str(sub)}
        labels.append(label)
        state = {"submission": text, "findings": views}
        qs = {f"dup_{j}": jq.same_issue_question(fid) for j, fid in enumerate(ids)}
        cons = {f"dup_{j}": f"{MON}#bugBounty.submissionDedup[{label}].{fid}"
                for j, fid in enumerate(ids)}
        reqs.append((state, qs, cons))
    out: list[dict] = []
    for label, res in zip(labels, sess.ask_many(reqs), strict=True):
        pairs = []
        for j, fid in enumerate(ids):
            a = res.get(f"dup_{j}")
            if a is not None:
                pairs.append({"findingId": fid, "probability": round(a.probability, 4),
                              "duplicate": jev.noul_state(a), "jev": a.record()})
        pairs.sort(key=lambda p: (-p["probability"], p["findingId"]))
        row: dict[str, Any] = {"submission": label, "pairs": pairs,
                               "likelyDuplicateOf": [p["findingId"] for p in pairs
                                                     if p["duplicate"] == "yes"]}
        if not res:
            row["skippedReason"] = res.skippedReason
        out.append(row)
    return out
