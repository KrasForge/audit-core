"""Phase 4C — machine-checkable expressions for the invariants a lane recorded.

Phase 2 has a ``prepare_invariant_expressions`` → author → ``apply`` cycle, and
on the reference engagement it worked extremely well: **70 of 72** p2 invariants
came out carrying a Solidity expression, which is the single reason Phase 5
could decide anything at all.

Phase 4's ``add_untested_invariant`` had no equivalent, and produced **0 of 20**
— on the phase that states the highest-value properties, because a review lane
writes down an invariant only after it has understood the code well enough to
know what would break. Some of those 20 were explicitly addressed to the next
phase:

    AUTHORITY-BINDING INVARIANT (violated — this is the encodable form of
    F-001/F-004/F-005/F-006, **for p5 to fuzz**)

The lane that understood the bug best had no channel to hand it over in
executable form. Not because anyone decided against it: the field did not exist
and nothing ever asked. This module is the missing request, and it is
deliberately the same shape as the p2 one so there is one pattern to learn:

1. :func:`prepare_untested_invariant_expression_tasks` — one task per recorded
   invariant that has no expression yet. No LLM call.
2. The reviewing agent proposes an ``expression``.
3. :func:`apply_untested_invariant_expressions` — writes it back onto
   ``untested-invariants.json`` through the ordinary recorder, so ids, the
   sequence floor and the artefact lock all behave exactly as they do for a
   hand-recorded invariant.

**An empty expression stays a legitimate answer.** A property needing an
event-log oracle, or quantifying over a domain no fixture can enumerate, is
recorded with ``notes`` saying so. That is an honest untested; the failure this
fixes is the *silent* one. (#3705)
"""

from __future__ import annotations

import json
from pathlib import Path

from audit_core import jev
from audit_core.artifact_io import atomic_write_text
from audit_core.handshake import (
    reconciliation_note,
    task_count,
    unanswered,
)
from audit_core.models import (
    InvariantExpressionApplyResult,
    InvariantExpressionTask,
    InvariantExpressionTasks,
)
from audit_core.phases.p2_threat_modeling.invariant_expressions import (
    expression_defect,
)
from audit_core.phases.p4_manual_review.jev_support import (
    SourceIndex,
    output_root,
    record_skips,
    stamp,
)
from audit_core.runner import log

PHASE = "4C-untested-invariant-expressions"

#: The two artefacts of the handshake.
TASKS_FILE = "untested-invariant-expression-tasks.json"
APPLY_FILE = "untested-invariant-expression-apply.json"

_SCHEMA_HINT: dict[str, str] = {
    "expression": (
        "string: a Solidity boolean over the contract under test, e.g. "
        "`target.totalSupply() >= target.balanceOf(address(0))`; or a statement "
        "sequence ending in an assert, e.g. "
        "`vm.prank(notOwner); vm.expectRevert(); target.setFee(1);`"
    ),
    "expressionLang": "string: (optional) defaults to solidity",
    "notes": "string: (optional) why the property cannot be stated in code",
}

_INSTRUCTIONS = (
    "You recorded this invariant while reviewing. Write the machine-checkable "
    "Solidity form so Phase 5 can FUZZ it instead of listing it. Two shapes "
    "work. A PREDICATE is a boolean the fuzzer can assert after any call "
    "sequence: prefer this. A SCENARIO is a `;`-separated statement sequence "
    "that drives its own calls (vm.prank / vm.expectRevert) and ends in an "
    "assert: use it for 'only R may call F'. Call through `target` for the "
    "contract under test, or name another protocol instance directly "
    "(`founderNFT.totalMinted()`) - a contract-typed state variable is "
    "declared and bound for you, and a cast (`Vault(v).totalAssets()`) works "
    "for anything it cannot resolve. Name only members that exist (see "
    "context.publicMembers). Return a JSON object keyed by invariant id. "
    "Leave `expression` empty and say why in `notes` when the property "
    "genuinely cannot be stated in code - an event-log oracle, or a "
    "quantifier over a domain no fixture can enumerate. That is recorded as "
    "honestly untested. A wrong guess costs a real property, because an "
    "expression that does not compile is dropped."
)


def _log(msg: str) -> None:
    log(PHASE, msg)


def _rows(untested: object) -> list[dict]:
    """The invariant records in an ``untested-invariants.json`` payload."""
    if not isinstance(untested, dict):
        return []
    got = untested.get("invariants")
    return [r for r in got if isinstance(r, dict)] if isinstance(got, list) else []


def prepare_untested_invariant_expression_tasks(
    untested: dict,
    *,
    public_members: list[str] | None = None,
    output_dir: Path | None = None,
    repo: Path | None = None,
) -> dict:
    """Prepare p4 invariant-expression tasks (posture-B *prepare* step).

    Deterministic, no LLM call. One task per recorded invariant with no
    expression; one that already carries an expression is counted, not re-asked.

    *repo* turns on the shared 2.30 encodability triage (Jev 4.21) when
    ``TYPESAFE_API_KEY`` is set: each task carries the encodability class, the
    contract and its members, and the list is ordered encodable-first. The
    expression itself stays the agent's. Without the key nothing changes.
    (#3919)
    """
    rows = _rows(untested)
    members = list(public_members or [])

    tasks: list[InvariantExpressionTask] = []
    already = 0
    for r in rows:
        inv_id = str(r.get("id") or "")
        if not inv_id:
            continue
        if str(r.get("expression") or "").strip():
            already += 1
            continue
        tasks.append(InvariantExpressionTask(
            invariantId=inv_id,
            description=str(r.get("description") or ""),
            category=str(r.get("category") or ""),
            # A p4 invariant records where the reviewer saw it, in `source`.
            locus=str(r.get("source") or ""),
            targetFields=["expression"],
            context={
                "recordedBy": "p4 review lane",
                "notes": r.get("notes"),
                "publicMembers": members,
            },
            instructions=_INSTRUCTIONS + (
                "" if members else
                "\n\nNOTE: context.publicMembers is EMPTY for this run, so the "
                "member list you would normally check an expression against is "
                "not available. Read the contract named in `locus` before "
                "naming any member, and leave `expression` empty rather than "
                "guessing."
            ),
        ))

    note = (
        f"{len(tasks)} recorded invariant(s) need a machine-checkable "
        f"expression; {already} already carry one"
        if tasks else
        (f"all {already} recorded invariant(s) already carry an expression"
         if already else
         "untested-invariants.json holds no invariant records, so there is "
         "nothing to encode. The review lanes record them with "
         "add_untested_invariant")
    )
    _log(note)
    result = InvariantExpressionTasks(
        tasks=tasks, taskCount=len(tasks), alreadyEncoded=already,
        schemaHint=dict(_SCHEMA_HINT), notes=note,
    ).to_dict()
    if repo is not None and result["tasks"] and jev.enabled():
        _triage_tasks(result, rows, repo, output_dir)
    if output_dir is not None:
        out = Path(output_dir) / TASKS_FILE
        out.parent.mkdir(parents=True, exist_ok=True)
        atomic_write_text(out, json.dumps(result, indent=2) + "\n")
    return result


# ── Jev 4.21: the shared 2.30 encodability triage ───────────────────────────
#
# One task per blank expression, in artifact order, with no pre-score: the
# agent authored a scenario-only property before a one-line predicate and had
# no hint which was which. Each task is asked the SHARED 2.30 question
# (`jev_questions.invariant_encodability_request`, the same state shape p2
# builds), so the class and the contract come from one decision identity
# across both phases. The model never writes an expression: `apply` reads only
# the agent's proposals, and a `not-encodable` label never removes a task.
# (#3919)

#: Confidence the encodability and contract Choices must clear; below it the
#: task records ``unknown``. The value the p2 producer of this shared answer
#: reads it at; provisional until measured on bugbench (§2.7). (#3919)
ENCODABILITY_CONFIDENCE = jev.DEFAULT_CHOICE_CONFIDENCE
_MAX_CANDIDATE_CONTRACTS = 24
_ENCODABILITY_ORDER = {"single-contract-predicate": 0, "needs-scenario": 1,
                       "unknown": 2, "not-encodable": 3}


def _contracts(index: SourceIndex) -> dict[str, dict]:
    """``{contract: {file, functions}}`` in discovery order."""
    out: dict[str, dict] = {}
    for r in index.rows():
        if not r["contract"]:
            continue
        c = out.setdefault(r["contract"], {"file": r["file"], "functions": []})
        if r["kind"] == "function" and r["name"] not in c["functions"]:
            c["functions"].append(r["name"])
    return out


def _candidates(locus: str, contracts: dict[str, dict]) -> list[dict]:
    """The contracts an invariant recorded at *locus* may concern. Pure.

    The contracts of the file the lane recorded it in when the locus names
    one; otherwise the first in-scope contracts, as p2 offers.
    """
    file = str(locus or "").split(":", 1)[0].replace("\\", "/")
    named = [c for c, v in contracts.items()
             if file and (v["file"] == file or v["file"].endswith("/" + file)
                          or file.endswith(v["file"]))]
    pick = named or list(contracts)[:_MAX_CANDIDATE_CONTRACTS]
    return [{"contract": c, "members": contracts[c].get("functions", [])} for c in pick]


def apply_task_triage(task: dict, answers: dict | None, candidates: list[dict]) -> None:
    """Fold a 2.30 answer onto a p4 task dict. Pure (mutates *task*)."""
    if not answers:
        return
    prov: dict = {}
    enc = answers.get("encodability")
    if enc is not None:
        task["encodability"] = enc.label(ENCODABILITY_CONFIDENCE)
        prov["encodability"] = stamp(enc, value=task["encodability"], applied=True)
    con = answers.get("contract")
    if con is not None:
        label = con.label(ENCODABILITY_CONFIDENCE)
        task["contract"] = label
        task["members"] = next((list(c["members"]) for c in candidates
                                if c["contract"] == label), [])
        prov["contract"] = stamp(con, task.get("locus"), value=label, applied=True)
    if prov:
        task["jev"] = {**dict(task.get("jev") or {}), **prov}


def order_tasks(tasks: list[dict]) -> list[dict]:
    """Encodable first; the artifact position kept beside it. Pure (stable)."""
    ranked = sorted(enumerate(tasks), key=lambda pt: _ENCODABILITY_ORDER.get(
        str(pt[1].get("encodability") or "unknown"), 2))
    out = []
    for new, (old, t) in enumerate(ranked):
        if "jev" in t:
            t["jev"]["order"] = {"value": new, "heuristicValue": old}
        out.append(t)
    return out


def _triage_tasks(result: dict, rows: list[dict], repo: Path,
                  output_dir: Path | None) -> None:
    """The shell: the shared encodability request per task."""
    from audit_core.jev_questions import invariant_encodability_request

    contracts = _contracts(SourceIndex(repo))
    by_id = {str(r.get("id") or ""): r for r in rows}
    items, cands = [], []
    for t in result["tasks"]:
        row = by_id.get(str(t.get("invariantId")), {})
        cand = _candidates(str(t.get("locus") or ""), contracts)
        cands.append(cand)
        items.append(invariant_encodability_request(dict(row), cand))
    consumers = [f"p4_manual_review/{TASKS_FILE}#tasks[{t.get('invariantId')}]"
                 for t in result["tasks"]]
    with jev.session(output_root(output_dir), phase="p4") as js:
        results = js.ask_many(items, consumers=consumers)
    skips = []
    for t, res, cand in zip(result["tasks"], results, cands, strict=True):
        if res.answers is None:
            skips.append(res.skippedReason)
            continue
        apply_task_triage(t, res.answers, cand)
    result["tasks"] = order_tasks(result["tasks"])
    record_skips(result, skips)


def _normalise(proposals: object) -> dict[str, dict]:
    """Accept ``{id: {...}}``, ``{"proposals": …}``, a list, or ``{id: "expr"}``.

    The same four shapes the p2 pair accepts, and for the same reason: an agent
    reaches for the terse one first and a rejected payload reads as a tool that
    does not work.
    """
    out: dict[str, dict] = {}
    if isinstance(proposals, dict) and "proposals" in proposals:
        proposals = proposals["proposals"]
    if isinstance(proposals, list):
        for r in proposals:
            if isinstance(r, dict):
                inv_id = str(r.get("invariantId") or r.get("id") or "")
                if inv_id:
                    out[inv_id] = {k: v for k, v in r.items()
                                   if k not in ("invariantId", "id")}
    elif isinstance(proposals, dict):
        for inv_id, v in proposals.items():
            if isinstance(v, dict):
                out[str(inv_id)] = v
            elif isinstance(v, str):
                out[str(inv_id)] = {"expression": v}
    return out


def apply_untested_invariant_expressions(
    output_dir: Path,
    proposals: object,
    *,
    replace: bool = False,
) -> dict:
    """Apply proposed expressions onto ``untested-invariants.json``.

    Writes through :func:`manual_findings.add_untested_invariant`, so the
    record keeps its id, the sequence floor is respected, and the write is
    serialised by the same artefact lock every other p4 recorder uses. A
    proposal naming an id no lane recorded is INSERTED when it carries a
    statement, the way the p2 pair does (#3472): the reasoning layer is the
    stronger producer of properties and capping it to what was already written
    down inverts the pipeline.

    An empty proposed expression is skipped rather than written, so an agent
    with nothing to say cannot erase a real expression. A malformed one is
    rejected rather than stored — storing it would count the invariant as
    encoded and take it off the prepare worklist forever (#3643).
    """
    from audit_core.phases.p4_manual_review.manual_findings import (
        add_untested_invariant,
    )

    out_dir = Path(output_dir)
    existing = _read_json(out_dir / "untested-invariants.json")
    by_id = {str(r.get("id") or ""): r for r in _rows(existing) if r.get("id")}
    props = _normalise(proposals)

    applied: list[dict] = []
    skipped: list[dict] = []
    inserted: list[dict] = []
    for inv_id, fields in props.items():
        expr = str(fields.get("expression") or "").strip()
        notes = str(fields.get("notes") or "").strip()
        row = by_id.get(inv_id)
        statement = str(
            fields.get("statement") or fields.get("description") or "").strip()

        if row is None and not statement:
            skipped.append({
                "invariantId": inv_id,
                "reason": (
                    "unknown invariant id, and the payload cannot be recorded "
                    "as a new one: a new invariant needs a statement "
                    "(statement/description). An empty expression is fine and "
                    "is recorded as such"
                ),
            })
            continue

        if expr:
            defect = expression_defect(expr)
            if defect:
                # Rejected, not stored, and the invariant stays on the
                # worklist. A placeholder that reaches a machine field reports
                # as covered while asserting nothing. (#3643)
                skipped.append({
                    "invariantId": inv_id,
                    "reason": f"expression rejected as not machine-checkable: "
                              f"{defect}",
                })
                expr = ""
                if row is not None:
                    continue
        elif row is not None:
            skipped.append({
                "invariantId": inv_id,
                "reason": "no expression proposed"
                          + (f": {notes}" if notes else ""),
            })
            continue

        prior = str(row.get("expression") or "").strip() if row else ""
        if prior and not (replace or bool(fields.get("replace"))):
            skipped.append({
                "invariantId": inv_id,
                "reason": ("expression already set by the reviewer; pass "
                           "replace=true to correct it"),
            })
            continue

        add_untested_invariant(
            out_dir,
            invariant_id=inv_id,
            description=statement or None,
            category=str(fields.get("category") or "") or None,
            source=str(fields.get("locus") or fields.get("source") or "") or None,
            expression=expr or None,
            expression_lang=str(fields.get("expressionLang") or "") or None,
            notes=notes or None,
        )
        record = {"invariantId": inv_id, "expression": expr}
        if prior:
            # Recorded, not dropped: a replace is a decision someone has to be
            # able to review.
            record["previousExpression"] = prior
        applied.append(record)
        if row is None:
            inserted.append({"invariantId": inv_id, "expression": expr})

    notes = (
        f"applied {len(applied)} invariant expression(s)"
        + (f" ({len(inserted)} newly recorded)" if inserted else "")
        + f"; {len(skipped)} skipped. "
        f"Phase 5 compiles each and drops the ones that do not build, so this "
        f"count is what was proposed, not what will be asserted."
    )
    tasks = task_count(out_dir, TASKS_FILE)
    left = unanswered(tasks, len(props))
    reconciled = reconciliation_note(
        tasks, len(props), noun="untested-invariant-expression task",
        subject="invariant")
    if reconciled:
        notes += f" {reconciled}"
    _log(notes)
    result = InvariantExpressionApplyResult(
        taskCount=tasks, unansweredCount=left,
        applied=applied, skipped=skipped, appliedCount=len(applied),
        notes=notes, proposals=dict(props), inserted=inserted,
    )
    out = out_dir / APPLY_FILE
    out.parent.mkdir(parents=True, exist_ok=True)
    atomic_write_text(out, json.dumps(result.to_dict(), indent=2) + "\n")
    return result.to_dict()


def _read_json(path: Path) -> dict:
    """A JSON artefact, or ``{}``. Never raises."""
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}
