"""Phase 4C — finding proposals via an MCP prepare/apply handshake.

Manual review (Phase 4) is 40-60% of an audit and has no generative assist: the
4A/4B tiers build a risk-ordered review work-queue (``review-prep.synthesisLeads``)
and a 12-objective attack checklist (``review-workspace.attackChecklist``), but
every finding cell is left empty for the auditor to fill by reading code.

This pass turns that blank-page work into review-and-confirm — under **posture B:
the framework never calls an LLM API.** The reasoning lives in the connected MCP
client's model (Claude, Copilot, a custom agent) driving the pipeline. Two
deterministic steps:

1. :func:`prepare_finding_proposal_tasks` — turns the work-queue leads and the
   relevant attack-checklist cells into ordered *tasks* (each a code target +
   objective + the 4A/4B context) plus the ``Finding`` schema and instructions.
   No LLM call.
2. The agent reads the source for each task and returns proposed findings (or
   suspicious sites), or clears the lead.
3. :func:`apply_finding_proposals` — writes each proposal into ``findings.json``
   (or ``suspicious-sites.json``) as ``status="proposed"``, idempotently and
   **never overwriting a finding the auditor has already confirmed** at that
   site, recording what was added/skipped for the audit trail.

The confirm/reject judgment — and genuine novel-bug discovery no upstream signal
points at — stays human. This raises recall and kills blank-page time; it does
not auto-confirm anything.
"""

from __future__ import annotations

import json
from dataclasses import asdict
from pathlib import Path

from audit_core import jev
from audit_core.artifact_io import atomic_write_text
from audit_core.filelock import artifact_lock
from audit_core.jev import Choice, Noul, Score
from audit_core.models import (
    Finding,
    FindingProposalApplyResult,
    FindingProposalTask,
    FindingProposalTasks,
)
from audit_core.phases.p4_manual_review.manual_findings import (
    _load,
    _next_id,
    _save,
    _upsert_raw,
    add_suspicious_site,
)
from audit_core.phases.p4_manual_review.jev_support import (
    SourceIndex,
    askable,
    code_state,
    output_root,
    record_skips,
    stamp,
    tri_state,
)
from audit_core.runner import log

PHASE = "4C-proposals"

# The Finding fields an agent should return per proposed finding.
_SCHEMA_HINT: dict[str, str] = {
    "kind": '"finding" (default) or "suspicious-site"',
    "title": "string: concise finding title",
    "file": "string: path to the affected file",
    "line": "int: affected line",
    "severity": "string: Critical | High | Medium | Low | Info (optional)",
    "description": "string: the bug, grounded in the source",
    "hypothesis": "string: the attack hypothesis to prove",
    "riskCluster": "string: the risk cluster this belongs to",
    "attackObjective": "int: the attack-checklist objective, if applicable",
    "lane": "string: the review lane",
    "needsPoc": "bool: needs a Phase-6 PoC",
    "needsFuzz": "bool: needs Phase-5 fuzzing",
    "needsFormal": "bool: needs formal verification",
    "function": "string: (suspicious-site only) affected function",
    "reason": "string: (suspicious-site only) why it is suspicious",
}

_INSTRUCTIONS = (
    "Investigate this review lead: read the referenced source (the target file / "
    "contract / entry point) for the stated objective. If you find a plausible "
    "bug, return a proposed finding matching the schema; if it is only a "
    "not-yet-confirmed lead, return it as kind=\"suspicious-site\"; if the code "
    "is safe on this axis, return nothing for it. Ground every claim in the "
    "source. Do not fabricate. These are proposals the auditor will confirm or "
    "reject; they are written with status=\"proposed\"."
)

_STATUS_PROPOSED = "proposed"

# Top-level run fields that mark a pre-#1924 applied.json (no "runs" key) as a real
# legacy run worth migrating into runs[0] rather than dropping. (#1924 re-review)
_LEGACY_RUN_FIELDS = ("notes", "findingsAdded", "sitesAdded", "addedCount")


def _log(msg: str) -> None:
    log(PHASE, msg)


def _as_int(v: object) -> int:
    """Tolerant int coercion — a non-numeric agent value degrades to 0 rather
    than raising and aborting the whole apply batch."""
    try:
        return int(str(v).strip())
    except (TypeError, ValueError):
        return 0


def prepare_finding_proposal_tasks(
    review_prep: dict,
    review_workspace: dict,
    *,
    max_tasks: int = 40,
    output_dir: Path | None = None,
    scope: dict | None = None,
    repo: Path | None = None,
    threat_model: dict | None = None,
    fingerprint: dict | None = None,
    expected_policies: dict | None = None,
) -> dict:
    """Prepare the Phase-4 finding-proposal tasks (posture-B *prepare* step).

    Deterministic — no LLM call. Builds tasks from the 4A work-queue leads
    (highest priority first) and the relevant 4B attack-checklist cells, capped
    to *max_tasks*. Writes ``finding-proposal-tasks.json`` when *output_dir* is
    given.

    *scope* validates the anchors this step INHERITS. A task whose target is a
    path the engagement excluded is a wiring bug upstream, and on one target it
    reached 40 of 40 tasks before anyone noticed — every finding proposal in the
    phase addressed to a `make`-generated duplicate that the target's own
    Makefile deletes. Refusing to emit it surfaces the bug at the first task
    rather than the fortieth. (#3521)

    *repo* turns on the typed-model pass (Jev 4.18 / 4.19) when
    ``TYPESAFE_API_KEY`` is set: every task is pre-scored before the cap and its
    closed-vocabulary proposal fields are pre-filled for the agent to confirm.
    *threat_model* names the risk clusters; *fingerprint* and
    *expected_policies* are the facts the shared 2.16 lane answer is asked
    with. Without the key nothing changes. (#3916, #3917)
    """
    tasks: list[FindingProposalTask] = []
    excluded_targets: list[str] = []

    # 1. Risk-ordered synthesis leads (the auditor's actual work queue).
    leads = review_prep.get("synthesisLeads") if isinstance(review_prep, dict) else None
    for i, lead in enumerate(leads or []):
        if not isinstance(lead, dict):
            continue
        tasks.append(FindingProposalTask(
            taskId=f"lead-{i}",
            kind="lead",
            target=str(lead.get("entryPoint", "")),
            objective="review the highest-risk entry point end to end",
            # Tolerant: a non-numeric finalPriority (e.g. "high" from a
            # reconstructed review-prep.json) must not abort the whole prepare. (#1924)
            priority=_as_int(lead.get("finalPriority", 0)),
            context=lead,
            instructions=_INSTRUCTIONS,
        ))

    # 2. Relevant attack-checklist cells (contract × objective) not yet worked.
    checklist = (
        review_workspace.get("attackChecklist")
        if isinstance(review_workspace, dict) else None
    )
    for j, cell in enumerate(checklist or []):
        if not isinstance(cell, dict) or not cell.get("relevant"):
            continue
        target = str(cell.get("contract", ""))
        if _is_excluded(target, scope):
            excluded_targets.append(target)
            continue
        tasks.append(FindingProposalTask(
            taskId=f"checklist-{j}",
            kind="checklist",
            target=target,
            objective=str(cell.get("objectiveLabel", "")),
            priority=0,
            context={"objective": cell.get("objective"),
                     "notes": cell.get("notes", "")},
            instructions=_INSTRUCTIONS,
        ))

    model_rows: list[dict] | None = None
    model_skips: list[str] = []
    if repo is not None and tasks and jev.enabled():
        model_rows, model_skips = _prescore_tasks(
            [t.to_dict() for t in tasks], repo, output_dir,
            threat_model=threat_model, fingerprint=fingerprint,
            expected_policies=expected_policies)
        truncated = len(model_rows) > max_tasks
        model_rows = model_rows[:max_tasks]
    # Highest-priority leads first; cap so the queue stays actionable.
    tasks.sort(key=lambda t: t.priority, reverse=True)
    if model_rows is None:
        truncated = len(tasks) > max_tasks
    tasks = tasks[:max_tasks]

    if tasks:
        note = f"{len(tasks)} review task(s) prepared for the connected agent"
        if truncated:
            note += f" (capped at {max_tasks}; raise --max-tasks for more)"
    else:
        note = (
            "no review leads or relevant attack-checklist cells found: run 4A "
            "review-prep and 4B review-workspace first"
        )
    if excluded_targets:
        dropped = sorted(set(excluded_targets))
        note += (
            f". {len(excluded_targets)} checklist cell(s) were NOT turned into "
            f"tasks because their target is listed in scope.outOfScope: "
            + ", ".join(dropped[:5]) + (", …" if len(dropped) > 5 else "")
            + ". That is an upstream wiring bug, not an empty checklist: "
            "re-run review_workspace against the in-scope tree"
        )
    _log(note)

    result = FindingProposalTasks(
        tasks=tasks, taskCount=len(tasks), schemaHint=dict(_SCHEMA_HINT), notes=note,
    ).to_dict()
    if model_rows is not None:
        # The typed-model order and pre-fills (4.18 / 4.19): same tasks, same
        # cap, a different order. (#3916, #3917)
        result["tasks"] = model_rows
        record_skips(result, model_skips)
    if output_dir is not None:
        out = output_dir / "finding-proposal-tasks.json"
        out.parent.mkdir(parents=True, exist_ok=True)
        atomic_write_text(out, json.dumps(result, indent=2) + "\n")
    return result


# ── Jev 4.18 / 4.19: pre-score every task, pre-fill the typed fields ────────
#
# The cap kept the first 40 tasks by `priority`, and every checklist task is
# priority 0, so on most targets the checklist was cut wholesale whatever it
# pointed at; and the task carried no code, so the agent started from a name.
# With the model on, every task is asked, before the cap, how likely it is to
# yield a reportable finding (a Score that replaces `priority` for the sort)
# and whether it is worth a generative pass at all (a Noul that sends the
# decided "no" tasks to the back). The same request pre-fills the proposal's
# closed-vocabulary fields for the agent to confirm; `title`, `description` and
# `hypothesis` stay the agent's. The state asked over is attached to the task,
# so the agent reads the code the model read. (#3916, #3917)

#: The yield Score, lowest rung first. Its level replaces `priority`.
YIELD_LEVELS: tuple[str, ...] = (
    "unlikely: the code gives this objective little to work with",
    "possible: worth a look",
    "likely: the code has the shape this objective exploits",
    "very likely: a reportable finding is probably here",
)

#: P(worth an agent pass) at or below ``1 - x`` sends a task behind every task
#: the model did not rule out; at or above ``x`` it is recorded as worth it.
#: Tasks are never removed by it. A provisional default until the tasks on
#: labelled bugs surviving the cap are measured on bugbench at 0.3 / 0.5 / 0.7
#: (docs/jev-integration.md §2.7). (#3916)
PASS_GATE_THRESHOLD = 0.7

#: Confidence a pre-fill Choice must clear, and the bar a pre-fill Noul must
#: clear either way; below them the field is left blank for the agent.
#: Provisional until agreement with the agents' final values is measured on
#: bugbench (§2.7). (#3917)
PREFILL_CONFIDENCE = jev.DEFAULT_CHOICE_CONFIDENCE
PREFILL_NOUL_THRESHOLD = 0.7

PROPOSAL_KINDS: dict[str, str] = {
    "finding": "a plausible bug the agent can ground in the source",
    "suspicious-site": "a lead worth recording that is not yet a confirmed bug",
}
SEVERITY_LEVELS: tuple[str, ...] = ("Info", "Low", "Medium", "High", "Critical")

#: Risk-cluster names offered to the pre-fill Choice.
_MAX_CLUSTERS = 60


def _objectives() -> dict[str, str]:
    from audit_core.phases.p4_manual_review.semi_automated_review import _OBJECTIVES

    return {str(n): label for n, label in _OBJECTIVES}


def _cluster_names(threat_model: dict | None) -> list[str]:
    rows = (threat_model or {}).get("riskClusters") if isinstance(threat_model, dict) else None
    names = [str(r.get("name") or "").strip() for r in rows or [] if isinstance(r, dict)]
    return list(dict.fromkeys(n for n in names if n))[:_MAX_CLUSTERS]


def proposal_questions(clusters: list[str]) -> dict[str, jev.Question]:
    """The 4.18 pre-score and the 4.19 pre-fills, asked in one request per task."""
    qs: dict[str, jev.Question] = {
        "yield": Score("How likely is this review task to yield a reportable "
                       "finding, judged from the code it points at and its objective?",
                       YIELD_LEVELS),
        "worthPass": Noul("Is this task worth an agent's generative review pass, "
                          "rather than being cleared from the code as it stands?"),
        "kind": Choice("If this task yields anything, is it a finding or a "
                       "suspicious site?", PROPOSAL_KINDS),
        "attackObjective": Choice("Which attack objective does this task's most "
                                  "likely bug serve?", _objectives()),
        "severity": Score("If this task yields a finding, how severe is it likely to be?",
                          SEVERITY_LEVELS),
        "needsPoc": Noul("Would a finding here need a runnable proof of concept to "
                         "be demonstrated (it is exploitable, not informational)?"),
        "needsFuzz": Noul("Would a finding here be best confirmed by invariant fuzzing?"),
        "needsFormal": Noul("Would a finding here need formal or symbolic verification?"),
    }
    if clusters:
        qs["riskCluster"] = Choice("Which threat-model risk cluster does this task's "
                                   "most likely bug belong to?", clusters)
    return qs


def _task_state(task: dict, code: dict, clusters: list[str]) -> dict:
    ctx = task.get("context") if isinstance(task.get("context"), dict) else {}
    return {
        "task": {k: task.get(k) for k in ("kind", "target", "objective")},
        "lead": {k: ctx.get(k) for k in ("entryPoint", "accessControl", "callChain",
                                         "boostReasons", "objective", "notes") if k in ctx},
        "code": code,
        "riskClusters": clusters,
    }


def apply_proposal_answers(task: dict, answers: dict | None,
                           lane: tuple[str, dict] | None = None) -> None:
    """Fold one task's 4.18 / 4.19 answers onto it. Pure (mutates *task*).

    ``priority`` takes the yield level, with the heuristic priority beside it.
    Each pre-fill lands in ``prefill`` only when its answer clears its bar, and
    every answer is recorded under ``jev`` whether it did or not. *lane* is the
    shared 2.16 routing ``(lane, provenance)`` when one was answered.
    """
    if not answers:
        return
    j = dict(task.get("jev") or {})
    prefill: dict = {}
    y = answers.get("yield")
    if y is not None:
        j["priority"] = stamp(y, task.get("priority"), value=y.level(), applied=True)
        task["priority"] = y.level()
    w = answers.get("worthPass")
    if w is not None:
        j["worthPass"] = stamp(w, value=tri_state(w, PASS_GATE_THRESHOLD), applied=False)
    for name in ("kind", "riskCluster"):
        a = answers.get(name)
        if a is not None:
            label = a.label(PREFILL_CONFIDENCE)
            ok = label != "unknown"
            j[name] = stamp(a, value=label, applied=ok)
            if ok:
                prefill[name] = label
    a = answers.get("attackObjective")
    if a is not None:
        label = a.label(PREFILL_CONFIDENCE)
        ok = label != "unknown"
        j["attackObjective"] = stamp(a, value=label, applied=ok)
        if ok:
            prefill["attackObjective"] = int(label)
    s = answers.get("severity")
    if s is not None:
        sev = SEVERITY_LEVELS[max(0, min(s.level(), len(SEVERITY_LEVELS) - 1))]
        j["severity"] = stamp(s, value=sev, applied=True)
        prefill["severity"] = sev
    for name in ("needsPoc", "needsFuzz", "needsFormal"):
        a = answers.get(name)
        if a is not None:
            decided = tri_state(a, PREFILL_NOUL_THRESHOLD)
            j[name] = stamp(a, value=decided, applied=decided is not None)
            if decided is not None:
                prefill[name] = decided
    if lane is not None:
        prefill["lane"] = lane[0]
        j["lane"] = {**lane[1], "value": lane[0], "applied": True}
    task["jev"] = j
    if prefill:
        task["prefill"] = prefill
        task["instructions"] = str(task.get("instructions") or "") + _PREFILL_NOTE


_PREFILL_NOTE = (
    "\n\nPRE-FILLED: `prefill` holds typed-model guesses for the closed-vocabulary "
    "fields. They are ranking signals, not verdicts. Return this task's `taskId` "
    "with your proposal to accept a pre-fill for any field you leave out; any "
    "value you supply wins."
)


def order_tasks(rows: list[dict]) -> list[dict]:
    """Model order: decided not-worth-it last, then yield, then heuristic priority. Pure."""
    def key(pos_row: tuple[int, dict]) -> tuple:
        pos, t = pos_row
        j = t.get("jev") or {}
        gate = (j.get("worthPass") or {}).get("value")
        heur = (j.get("priority") or {}).get("heuristicValue", t.get("priority", 0))
        scored = "priority" in j
        return (1 if gate is False else 0, 0 if scored else 1,
                -int(t.get("priority") or 0), -_as_int(heur), pos)

    return [t for _, t in sorted(enumerate(rows), key=key)]


def _prescore_tasks(rows: list[dict], repo: Path, output_dir: Path | None, *,
                    threat_model: dict | None, fingerprint: dict | None,
                    expected_policies: dict | None) -> tuple[list[dict], list[str]]:
    """The shell: one request per task (4.18 + 4.19), plus the shared lane answer."""
    from audit_core.jev_questions import review_lane_request
    from audit_core.phases.p4_manual_review.lane_briefing_jev import (
        SKIP_NO_LANE_FACTS,
        routing_from_answers,
        shared_lane_facts,
    )

    index = SourceIndex(repo)
    clusters = _cluster_names(threat_model)
    qs = proposal_questions(clusters)
    builder = shared_lane_facts()
    skips: list[str] = [] if builder is not None else [SKIP_NO_LANE_FACTS]
    items, lane_items, lane_of = [], [], {}
    for t in rows:
        code = code_state(repo, index, str(t.get("target") or ""))
        state = _task_state(t, code if askable(code) else {}, clusters)
        t["jevState"] = state
        items.append((state, qs))
        loc = index.locate(str(t.get("target") or "")) if t.get("kind") == "lead" else None
        if builder is not None and loc is not None and askable(code):
            lf = builder(str(code.get("name") or ""), fingerprint=fingerprint,
                         expected_policies=expected_policies)
            lstate, lqs = review_lane_request(repo, loc[0], loc[1], lf)
            if askable(lstate):
                lane_of[len(lane_items)] = t["taskId"]
                lane_items.append((lstate, lqs))
    where = "p4_manual_review/finding-proposal-tasks.json#tasks"
    with jev.session(output_root(output_dir), phase="p4") as js:
        results = js.ask_many(items, consumers=[
            {**{n: f"{where}[{t['taskId']}].prefill.{n}" for n in qs},
             "yield": f"{where}[{t['taskId']}].priority",
             "worthPass": f"{where}[{t['taskId']}].jev.worthPass"}
            for t in rows])
        lane_res = js.ask_many(lane_items, consumers=[
            f"{where}[{lane_of[i]}].prefill.lane" for i in range(len(lane_items))])
    lanes: dict[str, tuple[str, dict]] = {}
    for i, res in enumerate(lane_res):
        route = routing_from_answers(res.answers)
        if route:
            lanes[lane_of[i]] = (route["lanes"][0], route["provenance"])
        elif res.answers is None:
            skips.append(res.skippedReason)
    for t, res in zip(rows, results, strict=True):
        if res.answers is None:
            skips.append(res.skippedReason)
            continue
        apply_proposal_answers(t, res.answers, lanes.get(str(t.get("taskId"))))
    return order_tasks(rows), skips



def _is_excluded(target: str, scope: dict | None) -> bool:
    """Whether *target* names a path the engagement listed out of scope. (#3521)"""
    if not target or not scope:
        return False
    text = str(target).replace("\\", "/")
    return any(
        str(entry or "").strip().replace("\\", "/") in text
        for entry in (scope.get("outOfScope") or []) if str(entry or "").strip()
    )


def _any_text(p: dict, keys: tuple[str, ...]) -> bool:
    """True when at least one of *keys* holds non-blank text. An explicit ``null``
    counts as blank — ``dict.get`` only covers an absent key. (#2367)"""
    return any(str(p.get(k) or "").strip() for k in keys)


def _content_skip_reason(p: dict) -> str:
    """Why *p* claims nothing reviewable, or ``""`` when it does claim something.

    A proposal must assert *something*: a finding needs a ``title`` or a
    ``description``, a suspicious site needs a ``file``, ``function`` or
    ``reason``. Every other key a batch may carry (``lane``, ``notes``,
    ``severity``, …) is ancillary — a row holding only those is the agent's
    "lane clean, nothing found" sentinel, not a proposal, and materialising it
    would hand the auditor a blank finding to triage. (#2367)
    """
    if str(p.get("kind", "")) == "suspicious-site":
        if _any_text(p, ("file", "function", "reason", "description")):
            return ""
        return "suspicious-site proposal has no file, function or reason"
    if _any_text(p, ("title", "description")):
        return ""
    return "proposal has neither a title nor a description"


def _normalise_proposals(proposals: object) -> list[dict]:
    """Accept ``{"proposals": [...]}``, a bare list of proposal objects, or a
    single bare proposal-shaped dict (``{"title": ..., "file": ...}``) — the last
    of which would otherwise be neither list nor wrapper and get silently dropped
    with addedCount=0. (#1924)

    A lone dict is only treated as a proposal when it carries real content per
    :func:`_content_skip_reason` (a finding claim, or a locatable suspicious
    site). A dict with only ancillary keys (``lane``/``notes``/``severity``/…) is
    a "nothing-found" sentinel, not a finding, and yields ``[]`` — otherwise it
    would be materialised as a spurious blank proposed finding. (#1924 re-review)
    The same content test now also runs per element of a list/wrapped batch, in
    :func:`apply_finding_proposals`. (#2367)
    """
    if isinstance(proposals, dict):
        if "proposals" in proposals:
            proposals = proposals["proposals"]
        elif not _content_skip_reason(proposals):
            proposals = [proposals]  # a single bare proposal with real content
        else:
            proposals = []
    if isinstance(proposals, list):
        return [p for p in proposals if isinstance(p, dict)]
    return []


def _match_proposal_index(
    findings: list, file: str, line: int, title: str, description: str,
) -> int | None:
    """Index of an existing finding that is the *same* finding as the proposal, else None.

    Keying on ``(file, line, title)`` alone loses the match the moment the auditor
    edits a confirmed finding's title, so an agent re-proposing the same site with
    the original title would append a duplicate next to the human's. Match on
    ``(file, line)`` plus a stable discriminator — title *or* description — so a
    title edit still matches (the description carries it) while two genuinely
    distinct findings on one line (different title *and* description) stay
    separate. Empty discriminators never match, so a blank proposal never collapses
    onto an unrelated finding. (#1924)
    """
    for i, e in enumerate(findings):
        if not isinstance(e, dict):
            continue
        if str(e.get("file", "")) != file or _as_int(e.get("line", 0)) != line:
            continue
        e_title = str(e.get("title", ""))
        e_desc = str(e.get("description", ""))
        if (title and e_title == title) or (description and e_desc == description):
            return i
    return None


def _append_apply_provenance(
    output_dir: Path, result: dict, proposals: list[dict],
) -> dict:
    """Append this run's provenance to ``finding-proposals-applied.json`` instead
    of overwriting it, so earlier runs' audit trails are not lost. The top-level
    fields mirror the latest run (backward-compatible); ``runs`` accumulates every
    run's record. (#1924)

    A pre-#1924 applied.json carries the run fields at top level with no ``runs``
    key; that legacy record is migrated into ``runs[0]`` — when it is a real run
    (a non-empty ``notes``/``findingsAdded``/``sitesAdded``/``addedCount``) — so
    its audit trail survives the first post-upgrade run rather than being dropped.
    An empty/blank prior is not migrated. (#1924 re-review)
    """
    applied_path = output_dir / "finding-proposals-applied.json"
    # Read-modify-write of an accumulating audit trail: two concurrent applies
    # would each read the same `runs` list and each write it back with only their
    # own run appended, dropping the other. Serialise the whole span, and replace
    # atomically so an interrupted write cannot truncate the history. (#3300)
    with artifact_lock(applied_path):
        prior_runs: list = []
        if applied_path.exists():
            try:
                prior = json.loads(applied_path.read_text())
            except (OSError, json.JSONDecodeError):
                prior = None
            if isinstance(prior, dict):
                if isinstance(prior.get("runs"), list):
                    prior_runs = prior["runs"]
                elif any(prior.get(k) for k in _LEGACY_RUN_FIELDS):
                    prior_runs = [prior]  # migrate a legacy top-level run record
        this_run = {**result, "proposals": proposals}
        payload = {**result, "proposals": proposals, "runs": [*prior_runs, this_run]}
        atomic_write_text(applied_path, json.dumps(payload, indent=2) + "\n")
    # Returned so the caller can hand the *accumulated* payload back to its
    # shell. Both entrypoints used to rewrite this path with the bare result,
    # whose model declared neither `runs` nor `proposals`, so the apply history
    # and the record of what the agent proposed were destroyed after every
    # single run and never survived on disk. (#2364)
    return payload


def apply_finding_proposals(
    proposals: object,
    *,
    output_dir: Path,
    repo: Path | None = None,
) -> dict:
    """Apply agent-proposed findings / sites (posture-B *apply* step).

    Writes each proposal into ``findings.json`` (``status="proposed"``) or, when
    ``kind == "suspicious-site"``, into ``suspicious-sites.json``. A finding
    proposal is **skipped** when a finding already exists at the same site
    (matched on ``(file, line)`` plus a title/description discriminator) with a
    status other than ``proposed`` — i.e. the auditor has confirmed/edited it, or a
    rich finding carries the model-default blank status — so agent output never
    overwrites human work. A proposal that claims nothing (no title/description,
    or a suspicious site with no file/function/reason) is skipped with a reason
    rather than written as a blank finding. Unknown per-finding keys (e.g. a #1292
    ``lineage`` trail) are preserved via the shared key-preserving upsert. Records
    what was added/skipped for the audit trail.

    A proposal carrying the ``taskId`` of a task the typed model pre-filled
    (4.19) takes each pre-fill for a field it leaves out, unless the finding
    already holds a value there: an agent's value always wins. *repo* turns on
    the 4.20 "same bug?" pass when ``TYPESAFE_API_KEY`` is set, which merges a
    reworded or re-anchored proposal onto the existing finding it duplicates.
    Without the key and without pre-filled tasks nothing changes.
    (#3917, #3918)
    """
    proposals_rows = _normalise_proposals(proposals)
    findings_path = output_dir / "findings.json"

    with artifact_lock(findings_path):
        return _apply_finding_proposals_locked(
            proposals_rows, output_dir=output_dir, findings_path=findings_path,
            repo=repo,
        )


def _apply_finding_proposals_locked(
    proposals_rows: list[dict],
    *,
    output_dir: Path,
    findings_path: Path,
    repo: Path | None = None,
) -> dict:
    """The load → merge → save body of :func:`apply_finding_proposals`.

    Split out so the whole span runs inside one ``artifact_lock`` on
    ``findings.json`` — the ``_load`` … ``_save`` pair here is the same lost-update
    shape as the recorders, and an apply racing a lane's ``add_finding`` would
    drop one of them. ``add_suspicious_site`` (called below) takes its own lock on
    a *different* artifact, and nothing takes those two in the opposite order.
    (#3300)
    """
    raw = _load(findings_path)
    # Work on the raw dicts so unknown per-finding keys survive — never rebuild
    # from the Finding dataclass. (#1924)
    findings_rows: list = list(raw.get("findings", []))

    # Dedup within-batch: the same finding / site touched twice in one apply
    # counts once (net insertions), keyed by finding id / site identity. (#1924)
    added_by_id: dict[str, dict] = {}
    sites_by_key: dict[tuple, dict] = {}
    skipped: list[dict] = []

    # Typed-model inputs, both absent on a no-key run: the 4.19 pre-fills the
    # prepare step wrote, and the 4.20 same-bug matches. (#3917, #3918)
    prefills = _task_prefills(output_dir)
    model_matches: dict[int, tuple[int, dict]] = {}
    match_skips: list[str] = []
    if repo is not None and findings_rows and jev.enabled():
        model_matches, match_skips = _same_bug_matches(
            proposals_rows, findings_rows, repo, output_dir)

    for pi, p in enumerate(proposals_rows):
        # Content-check every proposal, not just a lone bare dict: the sentinel
        # guard used to live only in `_normalise_proposals`, so a "nothing found"
        # row arriving inside a list — the MCP tool's declared parameter type —
        # or under a {"proposals": [...]} wrapper became a blank
        # status="proposed" finding, and re-applying the same sentinel appended
        # another one every time (blank discriminators never match in
        # `_match_proposal_index`, so it could not dedupe). Skip it with a
        # reason so the audit trail says why. (#2367)
        content_reason = _content_skip_reason(p)
        if content_reason:
            skipped.append({
                "title": str(p.get("title", "") or ""),
                "file": str(p.get("file", "") or ""),
                "line": _as_int(p.get("line", 0)),
                "reason": content_reason,
            })
            continue

        if p.get("kind") == "suspicious-site":
            file = str(p.get("file", ""))
            function = str(p.get("function", ""))
            reason = str(p.get("reason", "") or p.get("description", ""))
            add_suspicious_site(
                output_dir,
                file=file,
                function=function,
                reason=reason,
                lane=str(p.get("lane", "")),
                severity=str(p.get("severity", "")),
                hypothesis=str(p.get("hypothesis", "")),
                riskCluster=str(p.get("riskCluster", "")),
            )
            sites_by_key[(file, function, reason)] = {"file": file, "function": function}
            continue

        title = str(p.get("title", ""))
        file = str(p.get("file", ""))
        line = _as_int(p.get("line", 0))
        description = str(p.get("description", ""))

        # Never overwrite a finding the auditor has touched (any status other than
        # "proposed", including the blank model default that a rich human finding
        # may carry — a sparse proposal must not replace it). (#1924)
        idx = _match_proposal_index(findings_rows, file, line, title, description)
        match_jev: dict | None = None
        if idx is None and pi in model_matches:
            # 4.20: a reworded or re-anchored proposal of an existing finding.
            # A dedup hint only: it never sets `verified` or a status. (#3918)
            idx, match_jev = model_matches[pi]
        if idx is not None and str(findings_rows[idx].get("status", "")) != _STATUS_PROPOSED:
            skipped.append({
                "title": title, "file": file, "line": line,
                "reason": f"confirmed finding exists "
                          f"(status={findings_rows[idx].get('status', '')})",
                **({"jev": {"match": match_jev}} if match_jev else {}),
            })
            continue

        fid = (
            (str(findings_rows[idx].get("id", "")) if idx is not None else "")
            or _next_id("F-", findings_rows)
        )
        fields = asdict(Finding(
            id=fid,
            lane=str(p.get("lane", "")),
            status=_STATUS_PROPOSED,
            severity=str(p.get("severity", "")),
            title=title,
            file=file,
            line=line,
            description=description,
            riskCluster=str(p.get("riskCluster", "")),
            attackObjective=_as_int(p.get("attackObjective", 0)),
            hypothesis=str(p.get("hypothesis", "")),
            needsPoc=bool(p.get("needsPoc", False)),
            needsFuzz=bool(p.get("needsFuzz", False)),
            needsFormal=bool(p.get("needsFormal", False)),
        ))
        pf = prefills.get(str(p.get("taskId") or ""))
        recs: dict = {}
        if pf:
            recs = _apply_prefill(fields, p, pf,
                                  findings_rows[idx] if idx is not None else None)
        if match_jev:
            recs["match"] = match_jev
        if recs:
            prior = findings_rows[idx].get("jev") if idx is not None else None
            fields["jev"] = {**(prior if isinstance(prior, dict) else {}), **recs}
        findings_rows = _upsert_raw(findings_rows, fields, idx)
        added_by_id[fid] = {"id": fid, "title": title, "file": file, "line": line}

    _save(findings_path, {**raw, "findings": findings_rows, "notes": raw.get("notes", "")})

    added = list(added_by_id.values())
    sites_added = list(sites_by_key.values())
    notes = (
        f"added {len(added)} proposed finding(s), {len(sites_added)} suspicious "
        f"site(s); {len(skipped)} skipped (already confirmed, or nothing "
        f"claimed)"
    )
    _log(notes)
    result = FindingProposalApplyResult(
        findingsAdded=added, sitesAdded=sites_added, skipped=skipped,
        addedCount=len(added) + len(sites_added), notes=notes,
    )
    # The persisted payload carries `runs`/`proposals`; both are declared on
    # FindingProposalApplyResult so the CLI/MCP shells can no longer drop
    # them. (#2364)
    payload = result.to_dict()
    record_skips(payload, match_skips)
    return _append_apply_provenance(output_dir, payload, proposals_rows)


# ── Jev 4.19 (apply side): take a pre-fill for a field the agent left out ───

#: The proposal fields a pre-fill may supply.
_PREFILL_FIELDS = ("kind", "lane", "attackObjective", "riskCluster", "severity",
                   "needsPoc", "needsFuzz", "needsFormal")


def _task_prefills(output_dir: Path) -> dict[str, dict]:
    """``{taskId: {"prefill": {...}, "jev": {...}}}`` from the prepared tasks.

    Only tasks the typed model pre-filled appear, so without a keyed prepare
    run this is empty and apply behaves exactly as before. Never raises.
    """
    path = output_dir / "finding-proposal-tasks.json"
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    out: dict[str, dict] = {}
    for t in (data.get("tasks") if isinstance(data, dict) else None) or []:
        if isinstance(t, dict) and isinstance(t.get("prefill"), dict) and t.get("taskId"):
            out[str(t["taskId"])] = {"prefill": t["prefill"], "jev": t.get("jev") or {}}
    return out


def _blank(v: object) -> bool:
    return v is None or v == "" or v is False or v == 0 or v == [] or v == {}


def _apply_prefill(fields: dict, proposal: dict, pf: dict, existing: dict | None) -> dict:
    """Fill each field the proposal left out from the pre-fill. Pure (mutates *fields*).

    Never clobbers: a value the proposal carries wins, and so does a non-blank
    value the finding already holds (an earlier agent answer, or an auditor's
    edit), which is kept rather than reset to the dataclass default. Returns the
    provenance of each field the pre-fill supplied.
    """
    recs: dict = {}
    for k in _PREFILL_FIELDS:
        if k not in pf["prefill"] or k == "kind":
            continue  # `kind` routes a proposal; it is not a Finding field
        if k in proposal and not _blank(proposal.get(k)):
            continue
        if existing is not None and not _blank(existing.get(k)):
            fields[k] = existing[k]
            continue
        fields[k] = pf["prefill"][k]
        rec = pf["jev"].get(k)
        # The heuristic here is "the agent left it blank": there was no value.
        recs[k] = {**(rec if isinstance(rec, dict) else {}), "value": fields[k],
                   "applied": True, "heuristicValue": None}
    return recs


# ── Jev 4.20: does a proposal duplicate an existing finding? ────────────────
#
# A proposal matched an existing finding only on the identical (file, line)
# plus an exact title or description, so the same bug reworded, or anchored
# two lines away, became a second finding. Each (proposal, existing finding)
# pair within MATCH_WINDOW lines of one file is asked "same bug?", all pairs of
# a file in one request, over both write-ups and the functions they point at.
# A pair merges only at MATCH_THRESHOLD; the exact-match verdict (no match) is
# kept beside it. (#3918)

#: Lines apart a proposal and an existing finding may be and still be asked.
MATCH_WINDOW = 20

#: P(same bug) at or above which a proposal merges onto the existing finding.
#: A provisional default until measured on bugbench (docs/jev-integration.md
#: §2.7). (#3918)
MATCH_THRESHOLD = 0.7

#: Function-body characters one file's request carries.
_MATCH_BODY_BUDGET = 40_000


def same_bug_pairs(proposals: list[dict], findings: list) -> dict[str, list[tuple[int, int]]]:
    """``{file: [(proposal index, finding index)]}`` worth asking. Pure.

    A proposal the exact rule already matches is not asked about, and neither
    is a suspicious site or a proposal that claims nothing.
    """
    out: dict[str, list[tuple[int, int]]] = {}
    for pi, p in enumerate(proposals):
        if p.get("kind") == "suspicious-site" or _content_skip_reason(p):
            continue
        file, line = str(p.get("file", "")), _as_int(p.get("line", 0))
        if not file or _match_proposal_index(
                findings, file, line, str(p.get("title", "")),
                str(p.get("description", ""))) is not None:
            continue
        for fi, e in enumerate(findings):
            if (isinstance(e, dict) and str(e.get("file", "")) == file
                    and abs(_as_int(e.get("line", 0)) - line) <= MATCH_WINDOW):
                out.setdefault(file, []).append((pi, fi))
    return out


def _same_bug_matches(proposals: list[dict], findings: list, repo: Path,
                      output_dir: Path) -> tuple[dict[int, tuple[int, dict]], list[str]]:
    """The shell: one request per file carrying every candidate pair."""
    from audit_core.jev_state import function_state

    pairs_by_file = same_bug_pairs(proposals, findings)
    items, metas = [], []
    for file, pairs in pairs_by_file.items():
        bodies: dict[str, str] = {}
        budget = _MATCH_BODY_BUDGET
        rows, qs, cons = [], {}, {}
        for k, (pi, fi) in enumerate(pairs):
            p, e = proposals[pi], findings[fi]
            for ln in (_as_int(p.get("line", 0)), _as_int(e.get("line", 0))):
                st = function_state(repo, file, ln) if ln > 0 else {}
                if askable(st) and st.get("name") and st["name"] not in bodies:
                    body = str(st.get("function") or "")
                    if len(body) <= budget:
                        bodies[str(st["name"])] = body
                        budget -= len(body)
            rows.append({
                "id": f"p{k}",
                "proposal": {k2: p.get(k2) for k2 in ("title", "description", "line")},
                "existing": {k2: e.get(k2) for k2 in ("id", "title", "description", "line")},
            })
            qs[f"p{k}"] = Noul(
                f"Do the proposal and the existing finding in pair p{k} report the "
                f"same bug: the same root cause in the same code, even if worded "
                f"differently or anchored a few lines apart? Two different bugs in "
                f"one function are NOT the same bug.")
            cons[f"p{k}"] = f"p4_manual_review/findings.json#findings[{e.get('id', fi)}].jev.match"
        items.append(({"file": file, "functions": bodies, "pairs": rows}, qs))
        metas.append((pairs, cons))
    if not items:
        return {}, []
    with jev.session(output_root(output_dir), phase="p4") as js:
        results = js.ask_many(items, consumers=[m[1] for m in metas])
    best: dict[int, tuple[float, int, dict]] = {}
    skips: list[str] = []
    for (pairs, _cons), res in zip(metas, results, strict=True):
        if res.answers is None:
            skips.append(res.skippedReason)
            continue
        for k, (pi, fi) in enumerate(pairs):
            a = res.answers.get(f"p{k}")
            if a is None or not a.holds(MATCH_THRESHOLD):
                continue
            p = float(a.value)
            if pi not in best or p > best[pi][0]:
                best[pi] = (p, fi, stamp(a, None, value=True, applied=True,
                                         findingId=str(findings[fi].get("id", ""))))
    return {pi: (fi, rec) for pi, (_p, fi, rec) in best.items()}, skips
