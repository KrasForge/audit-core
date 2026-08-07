"""Phase 2E — invariant expressions via an MCP prepare/apply handshake.

Phase 2 states an invariant as prose, and Phase 5 can only compile one that
carries a machine-checkable ``expression``. That field is documented in a
dataclass comment ("populated at p2 and auditor-editable") and **nowhere else**:
no skill, no command, no phase doc ever asks for it. Measured across ten
engagements, 983 invariants carried 2 expressions, so ``invariant_suite``
encoded 0 of 2705 properties and every fuzz campaign that ran decided nothing.

The invariants were never the problem — the p2 descriptions are accurate
("Only default-admin can setTokenURI", "sum(user_claims) <= balanceOf(protocol)").
They just never got a Solidity form. This pass is the missing request:

1. :func:`prepare_invariant_expression_tasks` — one task per invariant that has
   no expression yet, carrying its description, category, locus and the target's
   public members so the agent writes against names that exist. No LLM call.
2. The agent proposes an ``expression`` (and optionally ``expressionLang``).
3. :func:`apply_invariant_expressions` — writes it onto the matching
   ``invariants.json`` record, never overwriting one already present.

The framework makes no LLM API call (posture B): a connected client's model
authors the expression, the auditor owns it, and Phase 5 compiles what survives
its own build check.
"""

from __future__ import annotations

import json
from pathlib import Path

from audit_core.artifact_io import atomic_write_text
from audit_core.models import (
    InvariantExpressionApplyResult,
    InvariantExpressionTask,
    InvariantExpressionTasks,
)
from audit_core.phases.p2_threat_modeling.invariant_shapes import (
    INVARIANT_CATEGORIES,
    invariant_records,
)
from audit_core.runner import log

PHASE = "2E-invariant-expressions"

_SCHEMA_HINT: dict[str, str] = {
    "expression": (
        "string: a Solidity boolean over the contract under test, e.g. "
        "`target.totalSupply() >= target.balanceOf(address(0))`; or a statement "
        "sequence ending in an assert, e.g. "
        "`vm.prank(notOwner); vm.expectRevert(); target.setFee(1);`"
    ),
    "expressionLang": "string: (optional) defaults to solidity",
    "notes": "string: (optional) what you assumed, or why it is not encodable",
}

_INSTRUCTIONS = (
    "Write a machine-checkable Solidity form of this invariant. Two shapes "
    "work. A PREDICATE is a boolean expression the fuzzer can assert after any "
    "call sequence: prefer this. A SCENARIO is a `;`-separated statement "
    "sequence that drives its own calls (vm.prank / vm.expectRevert) and ends "
    "in an assert: use it for 'only R may call F', which is otherwise hard to "
    "state as a predicate. Call through `target` for the contract under test, "
    "or cast an instance the fixture supplies, e.g. `MasterDeployer(md).barFee()` "
    "- a free lowercase name like `md` is declared for you as an address the "
    "fixture assigns. Name only members that exist (see context.publicMembers). "
    "Return a JSON object keyed by invariant id. Leave `expression` empty and "
    "say why in `notes` if the property genuinely cannot be stated in code: an "
    "expression that does not compile is dropped, so a wrong guess costs a real "
    "property."
)


def _log(msg: str) -> None:
    log(PHASE, msg)


def _rows(source: object) -> list[dict]:
    """The invariant records in an ``invariants.json``-shaped artefact.

    Delegates to the one shared flattener. This function used to accept a flat
    list or ``{"invariants": [...]}`` and nothing else — neither of which
    `spec_reconstruction` emits — so it returned ``[]`` for every real artefact
    and both halves of this module have never worked on a live engagement.
    (#3405)
    """
    return invariant_records(source)


def prepare_invariant_expression_tasks(
    invariants: dict,
    *,
    public_members: list[str] | None = None,
    output_dir: Path | None = None,
) -> dict:
    """Prepare invariant-expression tasks (posture-B *prepare* step).

    Deterministic, no LLM call. One task per invariant that has no expression;
    an invariant that already carries one is counted, not re-asked. Writes
    ``invariant-expression-tasks.json`` when *output_dir* is given.
    """
    rows = _rows(invariants)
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
            locus=str(r.get("locus") or ""),
            targetFields=["expression"],
            context={
                "evidence": r.get("evidence"),
                "witness": r.get("witness"),
                "publicMembers": members,
            },
            instructions=_INSTRUCTIONS,
        ))

    note = (
        f"{len(tasks)} invariant(s) need a machine-checkable expression; "
        f"{already} already carry one"
        if tasks else
        (f"all {already} invariant(s) already carry an expression"
         if already else
         "no invariants found. Run spec_reconstruction (p2) first")
    )
    _log(note)
    result = InvariantExpressionTasks(
        tasks=tasks, taskCount=len(tasks), alreadyEncoded=already,
        schemaHint=dict(_SCHEMA_HINT), notes=note,
    )
    if output_dir is not None:
        out = output_dir / "invariant-expression-tasks.json"
        out.parent.mkdir(parents=True, exist_ok=True)
        atomic_write_text(out, json.dumps(result.to_dict(), indent=2) + "\n")
    return result.to_dict()


def _normalise(proposals: object) -> dict[str, dict]:
    """Accept ``{id: {...}}``, ``{"proposals": …}`` or a list of records."""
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
                # The terse form an agent reaches for first: {id: "<expression>"}.
                out[str(inv_id)] = {"expression": v}
    return out


def _insert_record(invariants: object, fields: dict, inv_id: str) -> dict | None:
    """Append a new invariant record into *invariants*, in its own shape.

    Returns the record, or ``None`` when the payload is too thin to be one.
    Appends into the category list `spec_reconstruction` writes, so the
    category-keyed structure `threat_outputs` reads survives the write-back —
    the same reason `_rows` hands back the caller's own dicts. (#3472)
    """
    statement = str(
        fields.get("statement") or fields.get("description") or ""
    ).strip()
    expression = str(fields.get("expression") or "").strip()
    if not statement or not expression:
        return None
    category = str(fields.get("category") or "").strip().lower()
    if category not in INVARIANT_CATEGORIES:
        category = "accounting"

    record = {
        "id": inv_id,
        "description": statement,
        "category": category,
        "related": [str(x) for x in (fields.get("related") or [])],
        "expression": expression,
        "expressionLang": str(fields.get("expressionLang") or "solidity"),
        # Kept distinguishable from the extractor's own output on purpose: an
        # auditor-derived property and a spec-reconstructed one carry different
        # weight when a later phase decides what to trust.
        "source": "auditor-derived",
    }
    if isinstance(invariants, dict):
        group = invariants.get(category)
        if not isinstance(group, list):
            group = []
            invariants[category] = group
        group.append(record)
    elif isinstance(invariants, list):
        invariants.append(record)
    else:
        return None
    return record


def apply_invariant_expressions(
    invariants: dict,
    proposals: object,
    *,
    replace: bool = False,
    output_dir: Path | None = None,
) -> dict:
    """Apply proposed expressions onto ``invariants.json`` (posture-B *apply*).

    Three behaviours, in the order they are checked:

    **Insert.** An id `spec_reconstruction` never emitted is recorded as a new
    invariant when the payload carries what a record needs (a statement and an
    expression; ``category`` and ``related`` optional), marked
    ``source: auditor-derived``. This used to be a flat ``"unknown invariant
    id"`` skip, which capped the recordable invariant set at whatever the
    *automated* extractor happened to find. On the reported engagement the
    reasoning layer derived 29 encodable invariants -- three of them mapping
    onto confirmed high-severity bugs, one needing no fixture at all -- and not
    one could be written down, while 12 of the extractor's 31 were dispatch-tag
    noise. The extractor is the weaker of the two; capping the strong one to it
    inverts the pipeline. (#3472)

    **Overwrite.** Off by default: an expression the auditor wrote is the
    accountable version. *replace* (or ``replace: true`` on the proposal) turns
    it on for a correction, and the prior expression is recorded in the receipt
    rather than dropped -- an expression known to be wrong could otherwise only
    be fixed by hand-editing ``invariants.json``.

    **Fill.** The original behaviour, unchanged. An empty proposed expression is
    skipped rather than written, so "the agent had nothing to say" cannot erase
    a real one.
    """
    rows = _rows(invariants)
    by_id = {str(r.get("id") or ""): r for r in rows if r.get("id")}
    props = _normalise(proposals)

    # Matching against records that do not exist yet would report every proposal
    # as "unknown invariant id" and hide the real cause, exactly as the severity
    # pair used to. Say which step is missing instead.
    empty_reason = (
        "invariants.json holds no invariant records: run spec_reconstruction "
        "(p2) before apply_invariant_expressions"
    )

    applied: list[dict] = []
    skipped: list[dict] = []
    inserted: list[dict] = []
    for inv_id, fields in props.items():
        row = by_id.get(inv_id)
        if row is None:
            record = _insert_record(invariants, fields, inv_id)
            if record is not None:
                inserted.append({
                    "invariantId": inv_id,
                    "category": record["category"],
                    "expression": record["expression"],
                })
                applied.append({
                    "invariantId": inv_id, "expression": record["expression"],
                })
                continue
            skipped.append({
                "invariantId": inv_id,
                "reason": empty_reason if not by_id else (
                    "unknown invariant id, and the payload cannot be recorded "
                    "as a new one: a new invariant needs both a statement "
                    "(statement/description) and an expression"
                ),
            })
            continue
        expr = str(fields.get("expression") or "").strip()
        if not expr:
            skipped.append({
                "invariantId": inv_id,
                "reason": "no expression proposed"
                          + (f": {fields['notes']}" if fields.get("notes") else ""),
            })
            continue
        existing = str(row.get("expression") or "").strip()
        if existing:
            if not (replace or bool(fields.get("replace"))):
                skipped.append({
                    "invariantId": inv_id,
                    "reason": (
                        "expression already set by auditor; pass replace=true "
                        "to correct it"
                    ),
                })
                continue
            row["expression"] = expr
            row["expressionLang"] = str(fields.get("expressionLang") or "solidity")
            applied.append({
                "invariantId": inv_id,
                "expression": expr,
                # Recorded, not dropped: a replace is a decision someone has to
                # be able to review.
                "previousExpression": existing,
            })
            continue
        row["expression"] = expr
        row["expressionLang"] = str(fields.get("expressionLang") or "solidity")
        applied.append({"invariantId": inv_id, "expression": expr})

    notes = (
        f"applied {len(applied)} invariant expression(s)"
        + (f" ({len(inserted)} newly recorded)" if inserted else "")
        + f"; {len(skipped)} skipped. "
        f"Phase 5 compiles each and drops the ones that do not build, so this "
        f"count is what was proposed, not what will be asserted."
    )
    _log(notes)
    result = InvariantExpressionApplyResult(
        applied=applied, skipped=skipped, appliedCount=len(applied), notes=notes,
        proposals=dict(props), inserted=inserted,
    )
    if output_dir is not None:
        out = output_dir / "invariant-expression-apply.json"
        out.parent.mkdir(parents=True, exist_ok=True)
        atomic_write_text(out, json.dumps(result.to_dict(), indent=2) + "\n")
        # The point of `apply` is that the *invariants* now carry expressions,
        # so write the updated artefact back, not only the receipt.
        #
        # `invariants` is written back verbatim, in the shape it arrived in:
        # `_rows` hands out the caller's own record dicts, so the writes above
        # already landed inside the category-keyed structure. Serialising a
        # flattened model here instead would have destroyed the categories
        # `threat_outputs` reads — which is why fixing the unregistered gate key
        # alone would have been worse than the failure it fixed. (#3405)
        #
        # Nothing to apply means nothing to write: an `invariants` that came
        # back empty (an absent or unreadable upstream) would otherwise overwrite
        # a real invariants.json with `{}`.
        inv_out = output_dir / "invariants.json"
        if rows and isinstance(invariants, dict) and inv_out.parent.is_dir():
            atomic_write_text(inv_out, json.dumps(invariants, indent=2) + "\n")
    return result.to_dict()
