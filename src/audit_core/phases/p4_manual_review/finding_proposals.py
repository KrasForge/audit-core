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
from typing import cast

from audit_core.artifact_io import atomic_write_text
from audit_core.filelock import artifact_lock
from audit_core.jev import JevResult
from audit_core.models import (
    Finding,
    FindingProposalApplyResult,
    FindingProposalTask,
    FindingProposalTasks,
)
from audit_core.phases.p4_manual_review.manual_findings import (
    _bump_seq_floor,
    _load,
    _next_id,
    _save,
    _seq_floor,
    _upsert_raw,
    _validated_severity,
    add_suspicious_site,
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

    With the typed model on and *repo* given, every task is pre-scored before
    the cap and its closed-vocabulary fields pre-filled; see
    :func:`jev_prescore_tasks`. (#3916, #3917)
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

    # Highest-priority leads first; cap so the queue stays actionable. With the
    # typed model on, a yield Score replaces `priority` for the sort and the
    # cap, and a confident "not worth a pass" sorts a task to the back, so the
    # cap cuts it first; `priority` itself is left as it was. (#3916)
    answers = jev_prescore_tasks(
        tasks, repo=repo, threat_model=threat_model, output_dir=output_dir)
    if answers:
        order = {id(t): i for i, t in enumerate(sorted(
            tasks, key=lambda t: t.priority, reverse=True))}
        tasks.sort(key=lambda t: _jev_sort_key(t, order[id(t)]))
    else:
        tasks.sort(key=lambda t: t.priority, reverse=True)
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
    )
    if output_dir is not None:
        out = output_dir / "finding-proposal-tasks.json"
        out.parent.mkdir(parents=True, exist_ok=True)
        atomic_write_text(out, json.dumps(result.to_dict(), indent=2) + "\n")
    return result.to_dict()



# ── typed pre-score and pre-fill (#3916, #3917) ─────────────────────────
#
# The tasks were sorted by `priority` and cut at 40, and every checklist task
# carries priority 0, so the cap kept the first 40 leads and cut the checklist
# almost wholesale, whatever either one held. With the model on, each task is
# asked, in ONE request with its code as state, how likely it is to yield a
# reportable finding (a Score that replaces `priority` for the sort and the
# cap), whether it is worth an agent's generative pass (a Noul: a confident
# "no" sorts it to the back), and the closed-vocabulary proposal fields:
# `kind`, `lane` (the 2.16 lane Choice), `attackObjective`, `riskCluster`,
# `severity` and the three `needs*` flags. Those land under `jev.prefill` for
# the agent to confirm or change. `title`, `description` and `hypothesis` are
# generative and stay the agent's, and the apply step never reads a pre-fill,
# so an agent's value can never be overwritten by one.

TASK_YIELD_LEVELS: tuple[str, ...] = (
    "very unlikely: the code has nothing on this axis",
    "unlikely: the axis applies but the code looks guarded",
    "possible: the axis applies and the guard is not obvious",
    "likely: a concrete weakness on this axis is visible",
    "very likely: the code shows a specific exploitable shape",
)

SEVERITY_LEVELS: tuple[str, ...] = ("Info", "Low", "Medium", "High", "Critical")

_NEEDS: dict[str, str] = {
    "needsPoc": "Would a finding here need a Phase-6 proof-of-concept exploit to demonstrate?",
    "needsFuzz": "Would a finding here need Phase-5 fuzzing to establish?",
    "needsFormal": "Would a finding here need formal verification to establish?",
}


def _task_questions(objectives: dict[str, str], clusters: list[str]) -> dict:
    from audit_core.jev import Choice, Noul, Score
    from audit_core.jev_questions import lane_questions

    qs: dict = {
        "yield": Score("How likely is this review task to yield a reportable "
                       "finding?", TASK_YIELD_LEVELS),
        "worth": Noul("Is this task worth an agent's generative pass: is there "
                      "a concrete question about this code to answer?"),
        "kind": Choice.of(
            "If this task yields anything, is it a finding or only a "
            "suspicious site to keep?",
            {"finding": "a plausible, grounded bug",
             "suspicious-site": "a lead not yet confirmed",
             "unknown": "the code does not settle it"}),
        "lane": lane_questions()["primaryLane"],
        "severity": Score("If this task yields a finding, how severe is it "
                          "likely to be?", SEVERITY_LEVELS),
        **{k: Noul(v) for k, v in _NEEDS.items()},
    }
    if objectives:
        qs["attackObjective"] = Choice.of(
            "Which attack-checklist objective does this task serve?",
            {**objectives, "0": "none of these"})
    if clusters:
        qs["riskCluster"] = Choice.of(
            "Which threat-model risk cluster would a finding here belong to?",
            [*clusters, "none"])
    return qs


def _task_state(task: FindingProposalTask, repo: Path, clusters: list[dict]) -> dict:
    from audit_core.jev_questions import code_state, contract_skeleton

    state: dict = {"task": {"kind": task.kind, "target": task.target,
                            "objective": task.objective, "context": task.context}}
    code = code_state(repo, task.target) if task.kind == "lead" else {}
    if "function" in code:
        state["code"] = {k: code[k] for k in ("file", "name", "line", "function",
                                              "contract_context") if k in code}
    else:
        skel = contract_skeleton(repo, task.target)
        if skel:
            state["code"] = {"contract": task.target, "contract_context": skel}
    if clusters:
        state["threatModel"] = {"riskClusters": clusters}
    return state


def jev_prescore_tasks(
    tasks: list[FindingProposalTask],
    *,
    repo: Path | None,
    threat_model: dict | None = None,
    output_dir: Path | None = None,
) -> dict[str, object]:
    """Pre-score and pre-fill every task in place; ``{taskId: answers}``.

    ``{}`` with the model off or no repo, and then no task is touched.
    """
    from audit_core import jev

    if not jev.enabled() or repo is None or not tasks:
        return {}
    from audit_core.phases.p4_manual_review.semi_automated_review import _OBJECTIVES

    objectives = {str(i): label for i, label in _OBJECTIVES}
    clusters = [
        {"name": str(c.get("name") or ""), "description": str(c.get("description") or "")}
        for c in ((threat_model or {}).get("riskClusters") or [])
        if isinstance(c, dict) and str(c.get("name") or "").strip()
    ][:60]
    qs = _task_questions(objectives, [c["name"] for c in clusters])
    states = [_task_state(t, repo, clusters) for t in tasks]
    reqs = [(s, qs, f"p4_manual_review/finding-proposal-tasks.json#tasks[{t.taskId}]")
            for t, s in zip(tasks, states, strict=True)]
    results = jev.ask_many(reqs, output_dir=output_dir, phase="p4")
    out: dict[str, object] = {}
    for t, s, r in zip(tasks, states, results, strict=True):
        if not r:
            continue
        out[t.taskId] = r
        t.jev = _task_record(t, r, objectives)
        t.jev["state"] = s
        if t.jev.get("prefill"):
            t.instructions += (
                "\n\njev.prefill holds typed pre-filled values for the "
                "closed-vocabulary fields, each with its probability. Confirm "
                "or change them; your value always wins, and title, "
                "description and hypothesis are yours alone.")
    return out


def _task_record(task: FindingProposalTask, r: JevResult,
                 objectives: dict[str, str]) -> dict:
    """``{priority, worthAgentPass, prefill}`` for one task's answers. Pure."""
    from audit_core import jev

    get = r.get
    rec: dict = {}
    y = get("yield")
    if y is not None:
        rec["priority"] = y.record(heuristicValue=task.priority)
    w = get("worth")
    if w is not None:
        rec["worthAgentPass"] = w.record(state=jev.noul_state(w))
    prefill: dict = {}
    for name in ("kind", "lane", "attackObjective", "riskCluster"):
        a = get(name)
        if a is None:
            continue
        label = jev.choice_label(a)
        if name == "attackObjective":
            value: object = int(label) if label in objectives else 0
        else:
            value = "" if label in ("unknown", "none") else label
        prefill[name] = {"value": value, **a.record()}
    s = get("severity")
    if s is not None:
        level = s.level
        prefill["severity"] = {
            "value": SEVERITY_LEVELS[level] if 0 <= level < len(SEVERITY_LEVELS) else "",
            **s.record()}
    for name in _NEEDS:
        a = get(name)
        if a is None:
            continue
        state = jev.noul_state(a)
        prefill[name] = {"value": {"yes": True, "no": False}.get(state, "unknown"),
                         **a.record(state=state)}
    if prefill:
        rec["prefill"] = prefill
    return rec


def _jev_sort_key(task: FindingProposalTask, fallback: int) -> tuple:
    """Not-worth-a-pass last, then the yield Score, then today's order."""
    rec = task.jev or {}
    worth = (rec.get("worthAgentPass") or {}).get("state")
    pr = rec.get("priority")
    level = float(pr["answer"]) if isinstance(pr, dict) else None
    return (worth == "no", 0 if level is not None else 1, -(level or 0.0), fallback)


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


# ── typed "same bug?" dedup (#3918) ─────────────────────────────────────
#
# `_match_proposal_index` matches only on identical (file, line) plus an exact
# title or description, so a reworded proposal on the same bug, or one cited
# two lines away, became a second finding. With the model on, each proposal
# that matched nothing exactly is paired with the existing findings in the
# same file within SAME_BUG_WINDOW lines, and every pair of a file is asked
# "same bug?" in one request, with both write-ups and the code as state. A
# confident yes is treated as the match the exact test missed (so it is then
# held to the same never-overwrite-a-confirmed-finding rule); anything else
# keeps the exact verdict, which rides beside every answer as
# `heuristicValue`. A dedup hint only: it never sets a status or `verified`.

SAME_BUG_WINDOW = 40


def jev_same_bug_pairs(
    proposals_rows: list[dict],
    findings_rows: list,
    *,
    repo: Path | None,
    output_dir: Path | None = None,
) -> dict[int, list[tuple[str, object]]]:
    """``{proposal index: [(finding id, answer)]}`` for the unmatched proposals.

    ``{}`` with the model off, so the keyless apply asks nothing.
    """
    from audit_core import jev
    from audit_core.jev_questions import same_bug_question

    if not jev.enabled():
        return {}
    by_file: dict[str, list[tuple[int, dict]]] = {}
    for pi, p in enumerate(proposals_rows):
        if _content_skip_reason(p) or p.get("kind") == "suspicious-site":
            continue
        file, line = str(p.get("file", "")), _as_int(p.get("line", 0))
        if _match_proposal_index(findings_rows, file, line, str(p.get("title", "")),
                                 str(p.get("description", ""))) is not None:
            continue
        cands = [
            e for e in findings_rows
            if isinstance(e, dict) and str(e.get("id") or "")
            and str(e.get("file", "")) == file
            and abs(_as_int(e.get("line", 0)) - line) <= SAME_BUG_WINDOW
        ]
        if cands:
            by_file.setdefault(file, []).append((pi, {"proposal": p, "candidates": cands}))
    reqs: list[tuple] = []
    plans: list[list[tuple[int, str, str]]] = []
    for file, rows in by_file.items():
        writeups: dict[str, dict] = {}
        qs: dict = {}
        consumers: dict[str, str] = {}
        plan: list[tuple[int, str, str]] = []
        lines: set[int] = set()
        for pi, row in rows:
            p = row["proposal"]
            pk = f"p{pi}"
            writeups[pk] = {k: p.get(k) for k in ("title", "description", "hypothesis", "line")}
            lines.add(_as_int(p.get("line", 0)))
            for e in row["candidates"]:
                fid = str(e["id"])
                fk = f"f_{fid}"
                writeups.setdefault(fk, {k: e.get(k) for k in (
                    "title", "description", "hypothesis", "line")})
                lines.add(_as_int(e.get("line", 0)))
                name = f"{pk}__{fid}"
                qs[name] = same_bug_question(pk, fk)
                consumers[name] = (f"p4_manual_review/finding-proposals-applied.json"
                                   f"#proposals[{pi}].sameBug[{fid}]")
                plan.append((pi, fid, name))
        state: dict = {"file": file, "writeups": writeups}
        if repo is not None:
            from audit_core.jev_state import function_state

            code = {}
            for ln in sorted(lines):
                st = function_state(repo, file, ln) if ln > 0 else {}
                if "function" in st and st.get("name") not in code:
                    code[st["name"]] = st["function"]
            if code:
                state["code"] = code
        reqs.append((state, qs, consumers))
        plans.append(plan)
    out: dict[int, list[tuple[str, object]]] = {}
    for plan, r in zip(plans, jev.ask_many(reqs, output_dir=output_dir, phase="p4"),
                       strict=True):
        if not r:
            continue
        for pi, fid, name in plan:
            a = r.get(name)
            if a is not None:
                out.setdefault(pi, []).append((fid, a))
    return out


def _typed_match(
    findings_rows: list, pairs: list[tuple[str, object]],
) -> tuple[int | None, dict]:
    """``(index, record)``: the confident same-bug match, and every pair's answer."""
    from audit_core import jev

    record: dict = {}
    best: tuple[float, int] | None = None
    index = {str(e.get("id") or ""): i for i, e in enumerate(findings_rows)
             if isinstance(e, dict)}
    for fid, a in pairs:
        ans = cast("jev.Answer", a)
        state = jev.noul_state(ans)
        record[fid] = ans.record(state=state, heuristicValue=False)
        if state == "yes" and fid in index and (best is None or ans.probability > best[0]):
            best = (ans.probability, index[fid])
    return (best[1] if best else None), ({"sameBug": record} if record else {})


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
    """
    proposals_rows = _normalise_proposals(proposals)
    findings_path = output_dir / "findings.json"

    # The typed "same bug?" pairs are asked from a snapshot, before the lock,
    # so a network call never holds findings.json; the locked merge resolves
    # them by finding id against the rows it re-reads. (#3918)
    from audit_core import jev

    same_bug = jev_same_bug_pairs(
        proposals_rows, list(_load(findings_path).get("findings") or []),
        repo=repo, output_dir=output_dir) if jev.enabled() else {}

    with artifact_lock(findings_path):
        return _apply_finding_proposals_locked(
            proposals_rows, output_dir=output_dir, findings_path=findings_path,
            same_bug=same_bug,
        )


def _apply_finding_proposals_locked(
    proposals_rows: list[dict],
    *,
    output_dir: Path,
    findings_path: Path,
    same_bug: dict[int, list[tuple[str, object]]] | None = None,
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
    # The same monotonic id floor `add_finding` honours. This used to allocate
    # with `_next_id("F-", findings_rows)` and save without carrying the floor
    # forward, so an id the auditor had retired by deleting its finding was
    # issued again here, to an unrelated proposal, and every stale reference to
    # the old id silently pointed at the new bug (the #2428 defect, on the
    # second write path into findings.json).
    floor = _seq_floor(raw, "nextFindingSeq")

    # Dedup within-batch: the same finding / site touched twice in one apply
    # counts once (net insertions), keyed by finding id / site identity. (#1924)
    added_by_id: dict[str, dict] = {}
    sites_by_key: dict[tuple, dict] = {}
    skipped: list[dict] = []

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

        # Folded onto the ladder like every other write path. This used to
        # store `str(p.get("severity"))` verbatim, so `Info` and `severe`
        # reached p7 in findings.json, past the one fold #3450 put on the write
        # side; and a site proposal's bad severity raised out of
        # `add_suspicious_site` mid-batch, so the whole batch was lost after
        # some of its sites had already been written. An unplaceable severity
        # is now this proposal's skip reason, and the rest of the batch applies.
        try:
            severity = _validated_severity(str(p.get("severity", "") or "")) or ""
        except ValueError as exc:
            skipped.append({
                "title": str(p.get("title", "") or ""),
                "file": str(p.get("file", "") or ""),
                "line": _as_int(p.get("line", 0)),
                "reason": str(exc),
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
                severity=severity,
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
        match_jev: dict = {}
        if idx is None and (same_bug or {}).get(pi):
            # The exact test missed; a confident typed "same bug" stands in for
            # it, and every pair asked is recorded beside the miss. (#3918)
            idx, match_jev = _typed_match(findings_rows, same_bug[pi])  # type: ignore[index]
        if idx is not None and str(findings_rows[idx].get("status", "")) != _STATUS_PROPOSED:
            skipped.append({
                "title": title, "file": file, "line": line,
                "reason": f"confirmed finding exists "
                          f"(status={findings_rows[idx].get('status', '')})",
                **({"jev": match_jev} if match_jev else {}),
            })
            continue

        fid = (
            (str(findings_rows[idx].get("id", "")) if idx is not None else "")
            or _next_id("F-", findings_rows, floor)
        )
        fields = asdict(Finding(
            id=fid,
            lane=str(p.get("lane", "")),
            status=_STATUS_PROPOSED,
            severity=severity,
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
        findings_rows = _upsert_raw(findings_rows, fields, idx)
        added_by_id[fid] = {"id": fid, "title": title, "file": file, "line": line,
                            **({"jev": match_jev} if match_jev else {})}

    _save(findings_path, {
        **raw, "findings": findings_rows, "notes": raw.get("notes", ""),
        "nextFindingSeq": _bump_seq_floor("F-", findings_rows, floor),
    })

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
    return _append_apply_provenance(output_dir, result.to_dict(), proposals_rows)
