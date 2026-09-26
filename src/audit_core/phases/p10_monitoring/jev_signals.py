"""Phase 10 typed-decision signals: the shell half of every p10 Jev consumer. (#3722)

Phase 10 is where the audit becomes a running system, and every judgement it
makes today is a fixed table or a substring: a monitor's severity is a literal
per type, the first five invariants in bucket order become monitors, every
``emit`` becomes one, a ``Pausable`` import reads as a working stop, the
escalation class is a substring of the actor's name, every re-audit trigger is
``re-scope``, a renumbered finding reads as new plus fixed
(``docs/jev-integration.md`` §3.10). Each of those is a label, a probability or
a level over state the framework already has.

The split is the one every consumer follows (§7):

* **Here, the shell:** build the state (the monitor, the actor and its power
  bodies, the invariant and the functions it names, the event and its
  emitters, the change and its hunk), ask every question about one state in ONE
  request, and return the answers keyed by the record they are about. Nothing
  is asked, and no state is built, without a key: a run without
  ``TYPESAFE_API_KEY`` writes the artefacts it always wrote.
* **In the pure cores** (``automated_monitoring``, ``semi_automated_monitoring``,
  ``manual_monitoring``, ``monitor_placement``, ``monitor_lowering``,
  ``reaudit_delta``, ``bounty_dedup``): take the answers as plain inputs, apply
  one only when it clears its threshold, keep the heuristic value beside it as
  ``heuristicValue``, and stamp ``jevDecisionId`` / ``jevProbability`` /
  ``jevConfidence`` with :func:`stamp`.

A model answer is a ranking signal. Nothing here sets ``status`` on a
monitoring plan, a finding or a bounty submission, and no threshold NUMBER or
monitor expression is ever a model output: the model picks a preset tier or an
existing declared event, it never writes one.

Every threshold below is a PROVISIONAL default. None has been measured: each is
set on the bugbench run §2.7 calls for, and until then errs to the heuristic.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from audit_core import jev
from audit_core.jev import Choice, JevAnswer, Noul, Question, Score
from audit_core.jev_state import function_state, functions
from audit_core.phases.p2_threat_modeling.jev_support import (
    FunctionIndex,
    actor_power_pairs,
    bodies,
    source_files,
)
from audit_core.phases.p7_severity_triage.jev_signals import (
    code_state,
    confident_label,
    finding_text,
    reading,
    score_label,
)

PHASE = "p10"
MONITORING_ARTIFACT = "p10_monitoring/monitoring.json"
PATTERNS_ARTIFACT = "p10_monitoring/monitor-patterns.json"
PLACEMENT_ARTIFACT = "p10_monitoring/monitor-placement.json"
DELTA_ARTIFACT = "p10_monitoring/reaudit-delta.json"
DEDUP_ARTIFACT = "p10_monitoring/bounty-dedup.json"

# ── thresholds (PROVISIONAL: set on the bench, docs/jev-integration.md §2.7) ─

#: 10.1: a monitor-severity Score replaces the per-type literal at this confidence.
MONITOR_SEVERITY_TAU = 0.6
#: 10.2: the observability Choice replaces the keyword test at this confidence.
INVARIANT_OBSERVABILITY_TAU = 0.6
#: 10.3: an event whose P(security-relevant) is below this emits no monitor.
EVENT_RELEVANCE_TAU = 0.5
#: 10.4: a finding whose P(live variant observable on-chain) is below this
#: emits no known-finding monitor.
FINDING_OBSERVABLE_TAU = 0.5
#: 10.5: a contract has a pause path when P(exercisable stop covers the fund
#: paths) clears this.
PAUSE_TAU = 0.5
#: 10.6: the escalation-class Choice replaces the name-substring rank here.
ESCALATION_TAU = 0.6
#: 10.7: the re-scope action and re-entry phase Choices are used at this
#: confidence; below it the change records the conservative ``re-scope``.
CHANGE_TAU = 0.6
#: 10.8: a runbook kind the target supports with P below this is not emitted.
RUNBOOK_TAU = 0.5
#: 10.9: the threshold-tier Score picks a preset at this confidence.
THRESHOLD_TIER_TAU = 0.6
#: 10.10: the exploit-step event and correlation Choices are used here.
EXPLOIT_EVENT_TAU = 0.6
#: 10.11: a (monitor, flow) coverage Noul adds a pair at P >= τ and removes a
#: name-matched one at P <= 1-τ; the cost-tier Score is used at this confidence.
COVERAGE_TAU = 0.7
COST_TIER_TAU = 0.6
#: 10.12: a (baseline, current) pair is the same issue at P >= τ; the missing-id
#: Choice is used at this confidence.
SAME_ISSUE_TAU = 0.7
MISSING_TAU = 0.6
#: 10.13: a (submission, finding) pair is flagged as a probable duplicate here.
DUPLICATE_TAU = 0.7

#: Candidate caps, so one request stays one bounded state.
MAX_EVENT_EMITTERS = 4
MAX_PAIR_CANDIDATES = 12
MAX_DEDUP_CANDIDATES = 12
MAX_FLOW_RECORDS = 4
_SKELETON_BUDGET = 60_000

# ── questions ───────────────────────────────────────────────────────────────

#: 10.1: the monitor severity rungs, lowest first. The same four labels the
#: per-type literals already use, so a scored severity is a drop-in value.
MONITOR_SEVERITY_LEVELS: tuple[str, ...] = ("low", "medium", "high", "critical")
MONITOR_SEVERITY = Score(
    "How severe is an alert from this monitor for THIS target? Judge from what "
    "the watched actor can actually do (its powers and their function bodies), "
    "how much value the watched flow moves, and the target's TVL. A setter that "
    "only changes a fee is lower than a call that can move the treasury.",
    MONITOR_SEVERITY_LEVELS,
)

#: 10.2: how an invariant can be observed at runtime.
OBSERVABILITY = Choice(
    "How can a violation of this invariant be observed on a deployed contract?",
    {
        "per-block-state": "by reading contract state (a view call or storage) every block",
        "event-observable": "from the events the contracts emit",
        "off-chain": "not observable on-chain: a documentary, legal, social or off-chain property",
    },
)
IMPORTANCE_LEVELS: tuple[str, ...] = ("negligible", "low", "medium", "high", "critical")
INVARIANT_IMPORTANCE = Score(
    "How important is it to watch this invariant live? Judge from the value the "
    "functions it names move and what breaks if it fails.",
    IMPORTANCE_LEVELS,
)

#: 10.3.
EVENT_RELEVANT = Noul(
    "Is this event security-relevant for this target: does it mark a movement of "
    "value, a privileged action, a configuration change or a state transition an "
    "incident responder must see? Library bookkeeping (for example an ENS "
    "resolver record used only for display) is not.",
    true="An alert on this event carries a security signal.",
    false="The event carries no security signal for this target.",
)

#: 10.4.
FINDING_OBSERVABLE = Noul(
    "Would a live variant of this finding leave a trace a monitor can see on "
    "chain (an event, a state change, a call pattern)?",
    true="A live variant is observable on-chain.",
    false="A live variant leaves no on-chain trace a monitor can match.",
)
LIKELIHOOD_LEVELS: tuple[str, ...] = ("remote", "unlikely", "possible", "likely", "very-likely")
LIVE_VARIANT_LIKELIHOOD = Score(
    "How likely is a live variant of this finding on the deployed code, given "
    "the fixed function body and what an attacker needs?",
    LIKELIHOOD_LEVELS,
)

#: 10.6: escalation classes, lowest rank first. The rank is the list index + 1,
#: the scale ``_escalation_rank`` already uses.
ESCALATION_CLASSES: dict[str, str] = {
    "operator": "an operator, keeper or relayer: routine powers, no custody or code control",
    "security-responder": "a guardian or security role: can pause or freeze, not upgrade or move treasury",
    "governance-or-multisig": "holds the keys that matter: upgrade, treasury, role admin (owner, multisig, governance, timelock)",
}
ESCALATION_CLASS = Choice(
    "Which escalation class does this actor belong to, judged from the powers it "
    "holds and their function bodies, not from its name?",
    ESCALATION_CLASSES,
)

#: 10.7.
CHANGE_ACTION = Choice(
    "What re-audit does this change require?",
    {
        "no-op": "nothing security-relevant changed (a comment, formatting, an out-of-scope file)",
        "diff-aware-audit": "re-run triage and review on the changed code and its callers",
        "re-scope": "the audited surface or trust model changed; re-scope and re-fingerprint",
        "full-reaudit": "the change is broad or fundamental; re-audit from Phase 0",
    },
)
REENTRY_PHASE = Choice(
    "Which audit phase must the re-audit re-enter?",
    {
        "0": "p0 scoping",
        "1": "p1 fingerprinting",
        "2": "p2 threat modelling",
        "3": "p3 automated triage",
        "4": "p4 manual review",
    },
)

#: 10.8.
RUNBOOK_KINDS: dict[str, str] = {
    "pause": "pause or freeze the protocol (a pause function a key-holder can call)",
    "upgrade": "upgrade the code behind the deployed address (a proxy, upgradeTo, a mutable implementation)",
    "rescue": "rescue or sweep funds to a safe address (a rescue, sweep or emergencyWithdraw function)",
}

#: 10.9: preset threshold tiers, by the size of the target, smallest first.
#: The model picks a tier; the numbers are the preset table's, never its own.
THRESHOLD_TIER_LEVELS: tuple[str, ...] = ("under-1m", "1m-100m", "100m-1b", "over-1b")
THRESHOLD_TIER = Score(
    "Which alert-threshold tier fits this monitor on this target, from its TVL "
    "and the value the watched flow moves? A small protocol needs a low line, a "
    "very large one a high line.",
    THRESHOLD_TIER_LEVELS,
)

#: 10.11: cost tiers, cheapest first. The relative units TYPE_COST uses.
COST_TIER_LEVELS: tuple[str, ...] = (
    "1: an event subscription",
    "2: an event plus a value filter",
    "3: an external feed poll",
    "4: a periodic state read",
    "5: a per-block state read",
)
COST_TIER = Score(
    "How expensive is this monitor to run continuously, in on-chain reads and "
    "alert volume?",
    COST_TIER_LEVELS,
)

#: 10.12.
MISSING_CLASSES: dict[str, str] = {
    "fixed": "the code no longer has the issue",
    "out-of-rescanned-scope": "the finding's code was not in the files the current run re-scanned",
    "merged/renamed": "the issue is still reported, under another id or merged into another finding",
}
MISSING_CLASS = Choice(
    "This baseline finding is absent from the current run. Why?",
    MISSING_CLASSES,
)

# ── readings and stamps ─────────────────────────────────────────────────────

Answers = Mapping[str, JevAnswer]


def audit_root(output_dir: Path | str | None) -> Path | None:
    """The audit-output root for *output_dir* (the parent of ``p10_*``)."""
    if output_dir is None:
        return None
    p = Path(output_dir)
    return p.parent if p.name.startswith("p10_") else p


def session(output_dir: Path | str | None) -> jev.JevSession:
    """A Phase-10 Jev session on the audit-output root."""
    return jev.session(audit_root(output_dir), phase=PHASE)


def stamp(answer: JevAnswer, heuristic: Any, *, applied: bool, value: Any = None,
          **extra: Any) -> dict:
    """What the model said, what it replaced, and whether it was used."""
    return {
        "answer": reading(answer) if value is None else value,
        "heuristicValue": heuristic,
        "applied": applied,
        **extra,
        **answer.provenance(),
    }


def noul_p(ans: JevAnswer | None) -> float | None:
    """A Noul's P(true), or ``None``."""
    if ans is None or ans.primitive != "noul":
        return None
    return float(ans.value)


def score_value(ans: JevAnswer | None) -> float | None:
    """A Score's expected level (0-based), for ordering. ``None`` when unanswered."""
    if ans is None or ans.primitive != "score":
        return None
    return float(ans.value)


def level_name(ans: JevAnswer, levels: Sequence[str]) -> str:
    i = ans.level()
    return levels[i] if 0 <= i < len(levels) else str(i)


# ── asking ──────────────────────────────────────────────────────────────────

#: ``(key, state, questions, consumer)``.
Request = tuple[Any, dict[str, Any], dict[str, Question], str]


@dataclass
class Asked:
    """What one batch of keyed requests produced.

    ``answers`` maps a record key to its answers. ``enabled`` is False when the
    model was off for the whole batch, and ``skippedReason`` then says why.
    """

    answers: dict[Any, dict[str, JevAnswer]] = field(default_factory=dict)
    skipped: list[tuple[Any, str]] = field(default_factory=list)
    enabled: bool = False
    skippedReason: str = ""

    def of(self, key: Any) -> dict[str, JevAnswer]:
        return self.answers.get(key, {})

    def get(self, key: Any, name: str) -> JevAnswer | None:
        return self.answers.get(key, {}).get(name)


def ask_keyed(js: jev.JevSession, builder: Callable[[], Iterable[Request]]) -> Asked:
    """Ask every request *builder* yields, in one session. Never raises.

    *builder* is only called when the model is enabled, so the no-key path
    reads no source file and builds no state. A state carrying a
    ``skippedReason`` is not asked about.
    """
    out = Asked()
    if not js.enabled:
        out.skippedReason = js.skippedReason
        return out
    out.enabled = True
    reqs = [r for r in builder() if r[2] and not r[1].get("skippedReason")]
    results = js.ask_many([(st, qs) for _k, st, qs, _c in reqs],
                          consumers=[c for *_x, c in reqs])
    for (key, _st, _qs, _c), res in zip(reqs, results, strict=True):
        if res.answers:
            out.answers[key] = dict(res.answers)
        else:
            out.skipped.append((key, res.skippedReason))
    return out


# ── source facts ────────────────────────────────────────────────────────────

_EVENT_DECL_RE = re.compile(r"\bevent\s+(\w+)\s*\(([^)]*)\)\s*(?:anonymous\s*)?;")
_IDENT_CALL_RE = re.compile(r"\b([A-Za-z_]\w*)\s*\(")
_IDENT_RE = re.compile(r"\b([A-Za-z_]\w{2,})\b")


def parse_event_params(params: str) -> list[dict[str, Any]]:
    """``address indexed who, uint256 amt`` → ``[{type, name, indexed}, ...]``."""
    out: list[dict[str, Any]] = []
    for i, raw in enumerate(p.strip() for p in params.split(",")):
        if not raw:
            continue
        toks = raw.split()
        indexed = "indexed" in toks
        toks = [t for t in toks if t != "indexed"]
        name = toks[-1] if len(toks) >= 2 else f"arg{i}"
        out.append({"type": toks[0] if toks else "", "name": name, "indexed": indexed})
    return out


def declared_events(text: str) -> list[dict[str, Any]]:
    """Every ``event`` declaration in *text*: name, params, the declaration."""
    out = []
    for m in _EVENT_DECL_RE.finditer(text):
        out.append({"name": m.group(1), "params": parse_event_params(m.group(2)),
                    "declaration": " ".join(m.group(0).split())})
    return out


class SourceIndex:
    """The in-tree sources a p10 state is built from. Vendored code excluded.

    Built once per run and only when the model is enabled. ``files`` comes from
    the same selector the Phase-2 consumers use (tests, mocks, scripts,
    ``lib/`` and ``node_modules/`` left out), so a library event or a vendored
    ``Pausable`` never reaches a state.
    """

    def __init__(self, repo: Path | str | None) -> None:
        self.repo = Path(repo) if repo is not None else None
        self.files = source_files(repo)
        self._text: dict[str, str] = {}
        self._fn_index: FunctionIndex | None = None

    def text(self, rel: str) -> str:
        if rel not in self._text:
            try:
                self._text[rel] = (self.repo / rel).read_text(  # type: ignore[operator]
                    encoding="utf-8", errors="replace")
            except (OSError, TypeError):
                self._text[rel] = ""
        return self._text[rel]

    @property
    def functions(self) -> FunctionIndex:
        if self._fn_index is None:
            self._fn_index = FunctionIndex(self.repo, self.files)
        return self._fn_index

    def events_in(self, rel: str) -> list[dict[str, Any]]:
        return declared_events(self.text(rel))

    def event_declarations(self, name: str) -> list[dict[str, Any]]:
        out = []
        for rel in self.files:
            for ev in self.events_in(rel):
                if ev["name"] == name:
                    out.append({"file": rel, **ev})
        return out

    def emitters(self, event: str, cap: int = MAX_EVENT_EMITTERS) -> list[tuple[str, str]]:
        """``(file, function)`` for the functions whose body emits *event*."""
        pat = re.compile(rf"\bemit\s+{re.escape(event)}\s*\(")
        out: list[tuple[str, str]] = []
        for rel in self.files:
            text = self.text(rel)
            if not pat.search(text):
                continue
            for fn in functions(text):
                if pat.search(text[fn["start"]:fn["end"]]):
                    out.append((rel, fn["name"]))
                    if len(out) >= cap:
                        return out
        return out

    def named_functions(self, text: str, cap: int = 6) -> list[tuple[str, str]]:
        """``(file, fn)`` for every unambiguous in-tree function *text* names."""
        out: list[tuple[str, str]] = []
        seen: set[str] = set()
        for m in _IDENT_RE.finditer(str(text or "")):
            name = m.group(1)
            if name in seen:
                continue
            seen.add(name)
            loc = self.functions.locate(name)
            if loc:
                out.append(loc)
                if len(out) >= cap:
                    break
        return out

    def skeletons(self, budget: int = _SKELETON_BUDGET) -> list[dict[str, str]]:
        """The in-tree skeletons, in path order, within *budget* characters."""
        try:
            from audit_core.phases.p1_fingerprinting.skeleton import skeletonize
        except Exception:  # noqa: BLE001 - the skeleton is an aid
            skeletonize = None  # type: ignore[assignment]
        out: list[dict[str, str]] = []
        used = 0
        for rel in self.files:
            text = self.text(rel)
            try:
                skel = skeletonize(text, Path(rel).suffix or ".sol") if skeletonize else text
            except Exception:  # noqa: BLE001
                skel = text
            if used + len(skel) > budget:
                continue
            used += len(skel)
            out.append({"path": rel, "skeleton": skel})
        return out


def value_flow_summary(value_flow: Mapping[str, Any] | None) -> dict[str, Any]:
    """The value-flow facts a monitor question reads, without the bulk."""
    vf = value_flow if isinstance(value_flow, Mapping) else {}
    vc = vf.get("valueCustody") if isinstance(vf.get("valueCustody"), Mapping) else {}
    orisks = vf.get("oracleRisks") if isinstance(vf.get("oracleRisks"), Mapping) else {}
    out: dict[str, Any] = {}
    for k in ("direct", "ledgers", "custodiedAssets"):
        if vc.get(k):
            out[k] = vc[k]
    if vf.get("feeExtractionPoints"):
        out["feeExtractionPoints"] = vf["feeExtractionPoints"]
    flagged = sorted(k for k, v in orisks.items() if v and k != "feeds")
    if flagged:
        out["oracleRisks"] = flagged
    return out


def actor_record(actor: Mapping[str, Any]) -> dict[str, Any]:
    return {k: actor.get(k) for k in ("name", "trustLevel", "powers", "description")
            if actor.get(k)}


def _actor_by_name(actors: Mapping[str, Any] | None) -> dict[str, dict]:
    out: dict[str, dict] = {}
    for a in (actors or {}).get("actors") or []:
        if isinstance(a, dict) and str(a.get("name") or "").strip():
            out.setdefault(str(a["name"]).strip().lower(), a)
    return out


# ── 10.1: monitor severity ──────────────────────────────────────────────────


def ask_monitor_severity(js: jev.JevSession, monitors: Sequence[Any], *, repo: Path | None,
                         actors: Mapping[str, Any] | None, value_flow: Mapping[str, Any] | None,
                         tvl: float | None) -> Asked:
    """One Score per monitor (known-finding monitors keep the finding's severity)."""
    def build() -> Iterable[Request]:
        by_name = _actor_by_name(actors)
        vf = value_flow_summary(value_flow)
        for i, m in enumerate(monitors):
            if getattr(m, "type", "") == "known-finding":
                continue
            state: dict[str, Any] = {"monitor": {k: getattr(m, k, "") for k in
                                                 ("type", "trigger", "threshold", "owner")}}
            actor = by_name.get(str(getattr(m, "owner", "") or "").strip().lower())
            if actor:
                state["actor"] = actor_record(actor)
                body = bodies(repo, actor_power_pairs(actor))
                if body:
                    state["powerBodies"] = body
            if vf:
                state["valueFlow"] = vf
            if tvl:
                state["tvlUsd"] = tvl
            yield (i, state, {"severity": MONITOR_SEVERITY},
                   f"{MONITORING_ARTIFACT}#monitoringPlan.monitors[{i}].severity")
    return ask_keyed(js, build)


# ── 10.2: invariant observability and importance ────────────────────────────


def ask_invariants(js: jev.JevSession, entries: Sequence[tuple[str, Any]], *,
                   index: SourceIndex | None, value_flow: Mapping[str, Any] | None) -> Asked:
    """A Choice (observability) and a Score (importance) per invariant, by position."""
    def build() -> Iterable[Request]:
        from audit_core.phases.p10_monitoring.monitor_placement import value_flows

        flows = value_flows(dict(value_flow) if isinstance(value_flow, Mapping) else None)
        for pos, (bucket, inv) in enumerate(entries):
            rec = ({k: inv.get(k) for k in ("id", "description", "category", "contract",
                                             "severity", "expression") if inv.get(k)}
                   if isinstance(inv, dict) else {"description": str(inv)})
            text = " ".join(str(v) for v in rec.values())
            state: dict[str, Any] = {"invariant": rec, "bucket": bucket}
            if index is not None:
                named = index.named_functions(text)
                body = bodies(index.repo, named)
                if body:
                    state["functions"] = body
                evs = []
                for rel in sorted({f for f, _ in named}):
                    evs += [e["declaration"] for e in index.events_in(rel)]
                if evs:
                    state["events"] = evs[:20]
            low = text.lower()
            protected = [f for f in flows if f.lower() in low]
            if protected:
                state["valueFlows"] = protected
            yield (pos, state, {"observability": OBSERVABILITY,
                                "importance": INVARIANT_IMPORTANCE},
                   f"{MONITORING_ARTIFACT}#invariantCoverage.entries[{pos}]")
    return ask_keyed(js, build)


# ── 10.3: event relevance ───────────────────────────────────────────────────


def ask_event_relevance(js: jev.JevSession, events: Sequence[str], *,
                        index: SourceIndex | None, actors: Mapping[str, Any] | None,
                        value_flow: Mapping[str, Any] | None) -> Asked:
    """A Noul per event name the p9 operational-readiness scan collected."""
    def build() -> Iterable[Request]:
        vf = value_flow_summary(value_flow)
        acts = [actor_record(a) for a in _actor_by_name(actors).values()][:12]
        for name in dict.fromkeys(events):
            state: dict[str, Any] = {"event": name}
            if index is not None:
                decls = index.event_declarations(name)
                if decls:
                    state["declarations"] = [f"{d['file']}: {d['declaration']}" for d in decls[:4]]
                body = bodies(index.repo, index.emitters(name))
                if body:
                    state["emitters"] = body
            if vf:
                state["valueFlow"] = vf
            if acts:
                state["actors"] = acts
            yield (name, state, {"securityRelevant": EVENT_RELEVANT},
                   f"{MONITORING_ARTIFACT}#monitoringPlan.monitors[event={name}]")
    return ask_keyed(js, build)


# ── 10.4: known-finding observability and live-variant likelihood ───────────


def ask_known_findings(js: jev.JevSession, candidates: Sequence[tuple[str, dict]], *,
                       repo: Path | None, index: SourceIndex | None) -> Asked:
    """A Noul (observable) and a Score (live-variant likelihood) per finding key."""
    def build() -> Iterable[Request]:
        for key, f in candidates:
            state: dict[str, Any] = {"finding": {
                **finding_text(f),
                **{k: f[k] for k in ("attackPath", "severity") if f.get(k)},
            }}
            code = code_state(repo, f)
            if code:
                state["code"] = code
                if index is not None and code.get("file"):
                    evs = [e["declaration"] for e in index.events_in(str(code["file"]))]
                    if evs:
                        state["events"] = evs[:20]
            yield (key, state, {"observable": FINDING_OBSERVABLE,
                                "likelihood": LIVE_VARIANT_LIKELIHOOD},
                   f"{MONITORING_ARTIFACT}#monitoringPlan.monitors[finding={key}]")
    return ask_keyed(js, build)


# ── 10.5: pause covers the fund paths (shares 9.4) ──────────────────────────


def ask_pause_paths(js: jev.JevSession, repo: Path, candidates: Sequence[str]) -> Asked:
    """The shared 9.4 / 10.5 operational-control request, per candidate contract."""
    from audit_core.jev_questions import operational_control_request

    def build() -> Iterable[Request]:
        for rel in candidates:
            state, qs = operational_control_request(repo, rel)
            yield (rel, state, qs, f"{MONITORING_ARTIFACT}#incidentResponse.pausePaths")
    return ask_keyed(js, build)


# ── 10.6: escalation class ──────────────────────────────────────────────────


def ask_escalation(js: jev.JevSession, actors: Sequence[dict], *, repo: Path | None) -> Asked:
    """A Choice per privileged actor, keyed by the lower-cased name."""
    def build() -> Iterable[Request]:
        for a in actors:
            name = str(a.get("name") or "").strip()
            state: dict[str, Any] = {"actor": actor_record(a)}
            body = bodies(repo, actor_power_pairs(a))
            if body:
                state["powerBodies"] = body
            yield (name.lower(), state, {"escalationClass": ESCALATION_CLASS},
                   f"{MONITORING_ARTIFACT}#incidentResponse.escalationTree[{name}]")
    return ask_keyed(js, build)


# ── 10.7: per-change re-scope decision ──────────────────────────────────────

_HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@", re.M)


def hunk_lines(hunk: str) -> list[int]:
    """The first CHANGED new-file line of every hunk in a unified diff.

    Not the hunk header's start: that is three context lines early, which
    lands in the function above the change.
    """
    out: list[int] = []
    line, first = 0, None
    for raw in (hunk or "").splitlines():
        m = _HUNK_RE.match(raw)
        if m:
            if first is not None:
                out.append(first)
            line, first = int(m.group(1)), None
            continue
        if not line:
            continue
        if raw.startswith("+") and not raw.startswith("+++"):
            first = line if first is None else first
            line += 1
        elif raw.startswith("-") and not raw.startswith("---"):
            first = line if first is None else first
        else:
            line += 1
    if first is not None:
        out.append(first)
    return out


def file_diff(repo: Path, since: str, until: str | None, path: str) -> str:
    """``git diff`` for one file, or ``""``. Never raises."""
    from audit_core.runner import run

    ref = f"{since}..{until}" if until else since
    try:
        res = run(["git", "diff", "-U3", ref, "--", path], cwd=repo)
    except Exception:  # noqa: BLE001 - a missing hunk leaves the state thinner
        return ""
    return res.stdout if res.returncode == 0 else ""


def ask_changes(js: jev.JevSession, decisions: Sequence[dict], changes: Sequence[dict], *,
                repo: Path | None, hunks: Mapping[str, str] | None,
                baseline: Sequence[dict], invariants: Mapping[str, Any] | None) -> Asked:
    """Two Choices (action, re-entry phase) per change, keyed by its row index."""
    def build() -> Iterable[Request]:
        inv_texts = []
        for bucket in ("accounting", "authorization", "lifecycle", "economic"):
            for inv in (invariants or {}).get(bucket) or []:
                d = inv.get("description") if isinstance(inv, dict) else str(inv)
                if d:
                    inv_texts.append(str(d))
        for i, (row, change) in enumerate(zip(decisions, changes, strict=True)):
            state: dict[str, Any] = {
                "change": {k: v for k, v in change.items() if v not in (None, "", [], {})},
                "deterministic": {"action": row.get("action"), "reAuditPhase": row.get("reAuditPhase"),
                                  "reason": row.get("reason")},
            }
            files = [str(f) for f in (change.get("files") or []) if f] if isinstance(
                change.get("files"), list) else ([str(change["file"])] if change.get("file") else [])
            fns: list[dict] = []
            for rel in files:
                hunk = (hunks or {}).get(rel, "")
                if hunk:
                    state.setdefault("hunks", {})[rel] = hunk[:12_000]
                for line in hunk_lines(hunk)[:4]:
                    st = function_state(repo, rel, line)
                    if st.get("function") and not st.get("skippedReason"):
                        fns.append({"file": rel, "name": st.get("name"), "function": st["function"],
                                    "contract_context": {k: v for k, v in (st.get("contract_context")
                                                                          or {}).items()
                                                         if k != "skeleton"}})
            if fns:
                state["functions"] = fns
            names = {str(f.get("name")) for f in fns if f.get("name")}
            loci = [{k: f.get(k) for k in ("id", "title", "file", "line", "function") if f.get(k)}
                    for f in baseline
                    if isinstance(f, dict) and any(str(f.get("file") or f.get("affectedCode") or "")
                                                   .startswith(rel) for rel in files)]
            if loci:
                state["baselineFindingLoci"] = loci[:10]
            named = [t for t in inv_texts if any(re.search(rf"\b{re.escape(n)}\b", t) for n in names)]
            if named:
                state["invariants"] = named[:10]
            yield (i, state, {"action": CHANGE_ACTION, "reAuditPhase": REENTRY_PHASE},
                   f"{DELTA_ARTIFACT}#changeDecisions[{i}]")
    return ask_keyed(js, build)


# ── 10.8: runbook applicability ─────────────────────────────────────────────


def ask_runbook_support(js: jev.JevSession, repo: Path, *, monitoring: Mapping[str, Any],
                        scope: Mapping[str, Any] | None) -> Asked:
    """One request, a Noul per runbook kind, over the target's skeletons."""
    def build() -> Iterable[Request]:
        index = SourceIndex(repo)
        state: dict[str, Any] = {"skeletons": index.skeletons()}
        ir = monitoring.get("incidentResponse") if isinstance(monitoring.get("incidentResponse"),
                                                              Mapping) else {}
        pause = {k: ir.get(k) for k in ("pausePathExists", "pausePaths") if k in ir}
        if isinstance(ir.get("jev"), Mapping) and ir["jev"].get("pausePaths"):
            pause["jev"] = ir["jev"]["pausePaths"]
        if pause:
            state["pause"] = pause
        plan = monitoring.get("monitoringPlan") if isinstance(monitoring.get("monitoringPlan"),
                                                              Mapping) else {}
        ups = [m.get("trigger") for m in plan.get("monitors") or []
               if isinstance(m, Mapping) and m.get("type") == "upgrade"]
        if ups:
            state["upgradeMonitors"] = ups
        if isinstance(scope, Mapping) and scope.get("upgradeSurface"):
            state["upgradeSurface"] = scope["upgradeSurface"]
        qs: dict[str, Question] = {
            kind: Noul(f"Does this target support the incident action: {desc}? Judge from "
                       f"the code, not from comments or imports alone.")
            for kind, desc in RUNBOOK_KINDS.items()
        }
        yield ("target", state, qs, f"{MONITORING_ARTIFACT}#incidentResponse.jev.runbooks")
    return ask_keyed(js, build)


# ── 10.9: threshold tier ────────────────────────────────────────────────────


def ask_threshold_tiers(js: jev.JevSession, monitors: Sequence[Any], indices: Sequence[int], *,
                        tvl: float | None, value_flow: Mapping[str, Any] | None) -> Asked:
    def build() -> Iterable[Request]:
        vf = value_flow_summary(value_flow)
        for i in indices:
            m = monitors[i]
            state: dict[str, Any] = {"monitor": {k: getattr(m, k, "") for k in
                                                 ("type", "trigger", "severity")}}
            if tvl:
                state["tvlUsd"] = tvl
            if vf:
                state["valueFlow"] = vf
            yield (i, state, {"tier": THRESHOLD_TIER},
                   f"{MONITORING_ARTIFACT}#monitoringPlan.monitors[{i}].threshold")
    return ask_keyed(js, build)


# ── 10.10: exploit-step event and correlation key ───────────────────────────


def event_options(events: Sequence[dict]) -> tuple[dict[str, str | None], dict[str, str | None]]:
    """The event Choice's and the correlation Choice's options for one contract."""
    ev_opts: dict[str, str | None] = {e["name"]: e["declaration"] for e in events}
    ev_opts["none"] = "no declared event is emitted by this call"
    corr: dict[str, str | None] = {}
    for e in events:
        for p in e["params"]:
            corr[f"{e['name']}.{p['name']}"] = f"{p['type']}{' indexed' if p['indexed'] else ''}"
    corr["none"] = "no argument identifies the victim or the position"
    return ev_opts, corr


def ask_exploit_events(js: jev.JevSession, scenarios: Sequence[tuple[str, list[str]]], *,
                       index: SourceIndex | None) -> Asked:
    """Two Choices per exploit step, keyed ``(source_id, step)``.

    A step whose call resolves to no in-tree contract, or whose contract
    declares no event, is not asked: there is nothing to choose from, and the
    consumer records it ``unknown`` instead of inventing a name.
    """
    def build() -> Iterable[Request]:
        if index is None:
            return
        for sid, actions in scenarios:
            for step, action in enumerate(actions):
                loc = index.functions.locate(action)
                if loc is None:
                    continue
                events = index.events_in(loc[0])
                if not events:
                    continue
                ev_opts, corr = event_options(events)
                st = function_state(index.repo, loc[0], loc[1])
                state: dict[str, Any] = {"call": action,
                                         "events": [e["declaration"] for e in events]}
                if st.get("function") and not st.get("skippedReason"):
                    state["function"] = st["function"]
                yield ((sid, step), state, {
                    "event": Choice("Which declared event does this call emit, the one a "
                                    "monitor for this exploit step should watch?", ev_opts),
                    "correlation": Choice("Which event argument identifies the victim or the "
                                          "position the exploit targets, the key to correlate "
                                          "the steps on?", corr),
                }, f"{PATTERNS_ARTIFACT}#patterns[sourceId={sid}].events[{step}]")
    return ask_keyed(js, build)


# ── 10.11: monitor covers flow, cost tier ───────────────────────────────────


def _flow_records(value_flow: Any, flow: str, out: list, depth: int = 0) -> None:
    if len(out) >= MAX_FLOW_RECORDS or depth > 4:
        return
    if isinstance(value_flow, dict):
        if any(isinstance(v, str) and flow in v for v in value_flow.values()) and depth:
            out.append({k: v for k, v in value_flow.items() if isinstance(v, (str, int, float, bool))})
            return
        for v in value_flow.values():
            _flow_records(v, flow, out, depth + 1)
    elif isinstance(value_flow, list):
        for v in value_flow:
            _flow_records(v, flow, out, depth + 1)


def ask_monitor_coverage(js: jev.JevSession, rows: Sequence[dict], flows: Sequence[str], *,
                         value_flow: Mapping[str, Any] | None, index: SourceIndex | None) -> Asked:
    """Per monitor, one request: a Noul per flow and a cost-tier Score."""
    def build() -> Iterable[Request]:
        flow_ctx: list[dict[str, Any]] = []
        for f in flows:
            recs: list = []
            _flow_records(value_flow, f, recs)
            ctx: dict[str, Any] = {"flow": f}
            if recs:
                ctx["records"] = recs
                if index is not None:
                    body = bodies(index.repo, index.named_functions(
                        " ".join(str(v) for r in recs for v in r.values()), cap=3))
                    if body:
                        ctx["functions"] = [{"file": b["file"], "name": b["name"]} for b in body]
            flow_ctx.append(ctx)
        for row in rows:
            mid = str(row.get("id") or row.get("name") or "")
            if not mid:
                continue
            state = {"monitor": {k: row.get(k) for k in ("id", "type", "tool", "trigger", "threshold",
                                                        "description", "events", "dsl")
                                 if row.get(k)},
                     "flows": flow_ctx}
            qs: dict[str, Question] = {
                f"covers:{i}": Noul(f"Does this monitor watch the value flow `{f}`: would it "
                                    f"alert on an abnormal movement through it?")
                for i, f in enumerate(flows)
            }
            qs["cost"] = COST_TIER
            yield (mid, state, qs, f"{PLACEMENT_ARTIFACT}#candidates[{mid}]")
    return ask_keyed(js, build)


# ── 10.12: re-audit pairing ─────────────────────────────────────────────────


def ask_pairings(js: jev.JevSession, base_only: Sequence[dict], cur_only: Sequence[dict], *,
                 repo: Path | None, rescanned: Sequence[str] | None,
                 fid: Callable[[dict], str]) -> Asked:
    """Per unmatched baseline finding: a same-issue Noul per candidate and the
    missing-id Choice, in one request keyed by the baseline id."""
    def rec(f: dict) -> dict[str, Any]:
        out = finding_text(f)
        for k in ("file", "line", "function", "category", "affectedCode"):
            if f.get(k):
                out[k] = f[k]
        return out

    def build() -> Iterable[Request]:
        cands = list(cur_only)[:MAX_PAIR_CANDIDATES]
        for b in base_only:
            bid = fid(b)
            state: dict[str, Any] = {"baseline": rec(b),
                                     "candidates": [rec(c) for c in cands],
                                     "rescannedFiles": list(rescanned) if rescanned else
                                     "unknown: no diff range was given, so the whole tree was re-run"}
            code = code_state(repo, b)
            if code:
                state["baselineCode"] = code
            qs: dict[str, Question] = {
                f"same:{fid(c)}": Noul(f"Is current finding {fid(c)} the same issue as the "
                                       f"baseline finding (same root cause and locus), whatever "
                                       f"its id?")
                for c in cands
            }
            qs["missing"] = MISSING_CLASS
            yield (bid, state, qs, f"{DELTA_ARTIFACT}#pairing[{bid}]")
    return ask_keyed(js, build)


# ── 10.13: bounty dedup ─────────────────────────────────────────────────────


def ask_dedup(js: jev.JevSession,
              submissions: Sequence[tuple[str, dict, list[tuple[str, dict]]]], *,
              repo: Path | None) -> Asked:
    """Per submission, one request: a duplicate Noul per ``(finding id, finding)``."""
    def build() -> Iterable[Request]:
        for sid, sub, cands in submissions:
            findings = []
            for fid, f in cands:
                r = {"id": fid, **finding_text(f)}
                for k in ("file", "line", "function", "affectedCode", "severity"):
                    if f.get(k):
                        r[k] = f[k]
                poc = f.get("poc")
                if isinstance(poc, dict) and (poc.get("summary") or poc.get("file")):
                    r["poc"] = {k: poc[k] for k in ("summary", "file") if poc.get(k)}
                code = code_state(repo, f)
                if code:
                    r["code"] = code.get("function")
                findings.append(r)
            state = {"submission": sub, "findings": findings}
            qs: dict[str, Question] = {
                f"dup:{fid}": Noul(
                    f"Is this bounty submission a duplicate of audited finding {fid}: "
                    f"the same root cause at the same place, whatever the wording?")
                for fid, _f in cands
            }
            yield (sid, state, qs, f"{DEDUP_ARTIFACT}#records[{sid}]")
    return ask_keyed(js, build)


__all__ = [
    "Asked", "COST_TIER_LEVELS", "ESCALATION_CLASSES", "IMPORTANCE_LEVELS", "LIKELIHOOD_LEVELS",
    "MONITOR_SEVERITY_LEVELS", "RUNBOOK_KINDS", "SourceIndex", "THRESHOLD_TIER_LEVELS",
    "ask_changes", "ask_dedup", "ask_escalation", "ask_event_relevance", "ask_exploit_events",
    "ask_invariants", "ask_keyed", "ask_known_findings", "ask_monitor_coverage",
    "ask_monitor_severity", "ask_pairings", "ask_pause_paths", "ask_runbook_support",
    "ask_threshold_tiers", "audit_root", "confident_label", "declared_events", "file_diff",
    "level_name", "noul_p", "score_label", "score_value", "session", "stamp",
]
