"""Phase 5B — two tries at an invariant ``solc`` rejects, before it is dropped. (AUDIT-211)

``invariant_suite`` compiles the p2 and p4 expressions for the first time anybody
has. It isolates the ones that fail and ships the rest, which used to be the end
of it: a property with a misspelt getter was lost as surely as one that could
never be stated in code. ``AUDIT-INV-05`` puts a bounded loop in between:

1. ``invariant_suite`` records each rejected expression with solc's own error.
2. :func:`prepare_invariant_repairs` turns those into tasks. No LLM call.
3. The connected agent corrects the Solidity.
4. :func:`apply_invariant_repairs` writes the correction back to the p2 or p4
   record it came from, and ``invariant_suite`` is run again.

A property gets :data:`MAX_ATTEMPTS` corrections. After that it is dropped, with
every expression tried and the error each one earned kept in
``invariant-repairs.json``.

Records are matched on the **expression**, not on the consolidated id: ids are
handed out per consolidation run, so after one more recorded finding ``INV-C-004``
can be a different property.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Mapping
from pathlib import Path

from audit_core.artifact_io import atomic_write_text
from audit_core.handshake import reconciliation_note, task_count
from audit_core.phases.p2_threat_modeling.invariant_expressions import (
    _normalise,
    expression_defect,
)
from audit_core.runner import log

PHASE = "5B-invariant-repairs"

MAX_ATTEMPTS = 2
#: ``AUDIT-INV-05``: share of encoded invariants that have to compile.
SURVIVAL_FLOOR = 0.90

SUITE_FILE = "invariant-suite.json"
TASKS_FILE = "invariant-repair-tasks.json"
APPLY_FILE = "invariant-repair-apply.json"
LEDGER_FILE = "invariant-repairs.json"

#: States of a rejected property. Only the first gets a task.
REPAIRABLE, EXHAUSTED, DECLINED, UNTESTED = (
    "repairable", "exhausted", "declined", "not-compiled")

_P2 = "p2_threat_modeling/invariants.json"
_P4 = "p4_manual_review/untested-invariants.json"

_INSTRUCTIONS = (
    "`solc` rejected this invariant. Correct the Solidity in `expression` so it "
    "compiles and still states `description`. Read `error` first, then the "
    "contract: `publicMembers` lists what `target` exposes, and `previous` holds "
    "what was already tried. Do not weaken the property to make it build. If it "
    "cannot be stated in Solidity, leave `expression` empty and say why in "
    "`notes`; that drops it with your reason. Return a list of "
    "{invariantId, expression, notes}."
)


def _key(expression: object) -> str:
    return " ".join(str(expression or "").split())


def _read(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _write(path: Path, data: Mapping) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    atomic_write_text(path, json.dumps(data, indent=2) + "\n")


def load_ledger(p5_dir: Path | None) -> list[dict]:
    """``[{original, attempts: [{expression, previousError}], declined}]``."""
    rows = _read(Path(p5_dir) / LEDGER_FILE).get("repairs") if p5_dir else None
    return [r for r in rows if isinstance(r, dict)] if isinstance(rows, list) else []


def _tried(record: Mapping) -> list[str]:
    return [str(record.get("original") or ""),
            *(str(a.get("expression") or "") for a in record.get("attempts") or ())]


def find(ledger: Iterable[dict], expression: str) -> dict | None:
    """The repair record *expression* belongs to, at any stage. Pure."""
    want = _key(expression)
    return next((r for r in ledger if want in map(_key, _tried(r))), None) if want else None


def overlay(entries: list[Mapping], ledger: list[dict]) -> list[Mapping]:
    """*entries* with a superseded expression replaced by its latest repair. Pure.

    p2 and p4 records are corrected in place, but a property derived in phase 5
    is regenerated with the old expression by every re-derivation.
    """
    if not ledger:
        return entries
    out: list[Mapping] = []
    for e in entries:
        record = find(ledger, str(e.get("expression") or ""))
        latest = _tried(record)[-1] if record else ""
        out.append({**e, "expression": latest} if latest else e)
    return out


def classify(
    rejected: Mapping[str, str], entries: Iterable[Mapping], ledger: list[dict],
    *, not_compiled: Iterable[str] = (),
) -> list[dict]:
    """One row per rejected property: what it was, why, and what is left. Pure."""
    by_id = {str(e.get("id") or ""): e for e in entries}
    skip = set(not_compiled)
    rows = []
    for pid, error in rejected.items():
        entry = by_id.get(pid, {})
        expression = str(entry.get("expression") or "")
        record = find(ledger, expression) or {}
        used = len(record.get("attempts") or ())
        state = (UNTESTED if pid in skip or not expression
                 else DECLINED if record.get("declined")
                 else EXHAUSTED if used >= MAX_ATTEMPTS else REPAIRABLE)
        rows.append({
            "id": pid, "state": state, "attempts": used, "expression": expression,
            "error": error, "description": str(entry.get("description") or ""),
            "locus": str(entry.get("locus") or ""),
            "sources": list(entry.get("sources") or []),
        })
    return rows


def skip_reason(row: Mapping) -> str:
    """The ``skipped[].reason`` of a rejected property. Pure."""
    error, used = row["error"], row["attempts"]
    if row["state"] == REPAIRABLE:
        return (f"does not compile, repair {used + 1} of {MAX_ATTEMPTS} is open "
                f"(invariant-repairs-prepare): {error}")
    if row["state"] == EXHAUSTED:
        return f"dropped: does not compile after {used} repairs: {error}"
    if row["state"] == DECLINED:
        return f"dropped: does not compile and the repair was declined: {error}"
    return f"dropped: {error}"


def compile_gate(encoded: int, rows: list[dict], *, compiled: bool) -> dict:
    """The ``compileGate`` record of ``invariant-suite.json``. Pure.

    ``repair-pending`` is not a failure yet: the rate is final once no property
    has a repair left.
    """
    attempted = encoded + len(rows)
    open_ = sum(r["state"] == REPAIRABLE for r in rows)
    rate = encoded / attempted if attempted else None
    status = ("not-run" if not compiled or rate is None
              else "pass" if rate >= SURVIVAL_FLOOR and not open_
              else "repair-pending" if open_ else "fail")
    return {
        "status": status, "floor": SURVIVAL_FLOOR, "attempted": attempted,
        "survived": encoded if compiled else 0,
        "survivalRate": round(rate, 4) if compiled and rate is not None else None,
        "repairsOpen": open_, "dropped": len(rows) - open_,
        "maxAttempts": MAX_ATTEMPTS,
    }


def gate_note(gate: Mapping) -> str:
    if gate["status"] == "repair-pending":
        return (f"{gate['repairsOpen']} rejected property/properties can still be "
                f"repaired: run invariant-repairs-prepare, correct them, "
                f"invariant-repairs-apply, then invariant-suite again.")
    if gate["status"] == "fail":
        return (f"COMPILE GATE FAILED: {gate['survivalRate']:.0%} of the encoded "
                f"properties compile, under the {gate['floor']:.0%} floor, and no "
                f"repair is left.")
    return ""


def prepare_invariant_repairs(
    p5_dir: Path, *, public_members: Iterable[str] = (),
) -> dict:
    """One task per rejected property that still has a repair left."""
    suite = _read(Path(p5_dir) / SUITE_FILE)
    ledger = load_ledger(p5_dir)
    members = list(public_members)
    tasks = []
    for row in suite.get("repairs") or []:
        if row.get("state") != REPAIRABLE:
            continue
        record = find(ledger, row["expression"]) or {}
        if record and _key(_tried(record)[-1]) != _key(row["expression"]):
            continue  # corrected since this suite was built
        tasks.append({
            "invariantId": row["id"], "attempt": row["attempts"] + 1,
            "maxAttempts": MAX_ATTEMPTS, "description": row["description"],
            "locus": row["locus"], "expression": row["expression"],
            "error": row["error"],
            "previous": [{"expression": was, "error": a.get("previousError", "")}
                         for was, a in zip(_tried(record), record.get("attempts") or (),
                                           strict=False)] if record else [],
            "publicMembers": members, "instructions": _INSTRUCTIONS,
        })
    if not suite:
        note = f"{SUITE_FILE} is missing or unreadable: run invariant-suite first"
    elif tasks:
        note = f"{len(tasks)} invariant(s) solc rejected can be repaired"
    else:
        note = "no rejected invariant has a repair open"
    result = {"tasks": tasks, "taskCount": len(tasks), "notes": note}
    _write(Path(p5_dir) / TASKS_FILE, result)
    log(PHASE, note)
    return result


def _refusal(row: Mapping | None, record: Mapping | None, expression: str) -> str:
    """Why a proposed correction is not applied, or ``""``. Pure."""
    if row is None:
        return "not a property the last invariant-suite run rejected"
    if row.get("state") != REPAIRABLE:
        return f"no repair left ({row.get('state')})"
    if record and _key(_tried(record)[-1]) != _key(row["expression"]):
        return "already corrected: run invariant-suite to compile that correction first"
    if not expression:
        return ""
    if _key(expression) in map(_key, _tried(record) if record else [row["expression"]]):
        return "identical to an expression solc already rejected"
    if not re.search(r"[A-Za-z_]\w*\s*[.(\[]", expression):
        return "reads no contract state, so it would hold whatever the target does"
    defect = expression_defect(expression)
    return f"not machine-checkable: {defect}" if defect else ""


def apply_invariant_repairs(output_dir: Path, proposals: object) -> dict:
    """Write corrections back to where each expression was authored.

    *output_dir* is the audit output root, because the sources are in p2 and p4.
    A refused proposal does not use up an attempt.
    """
    root = Path(output_dir)
    p5_dir = root / "p5_dynamic_analysis"
    rows = {str(r.get("id") or ""): r for r in _read(p5_dir / SUITE_FILE).get("repairs") or []}
    ledger = load_ledger(p5_dir)
    answers = _normalise(proposals)
    applied: list[dict] = []
    skipped: list[dict] = []
    for pid, fields in answers.items():
        expression = str(fields.get("expression") or "").strip()
        notes = str(fields.get("notes") or "").strip()
        row = rows.get(pid)
        record = find(ledger, row["expression"]) if row else None
        why = _refusal(row, record, expression)
        if not why and not expression and not notes:
            why = "no expression proposed, and no note saying why"
        if why or row is None:
            skipped.append({"invariantId": pid, "reason": why})
            continue
        if record is None:
            record = {"original": row["expression"], "description": row["description"],
                      "attempts": []}
            ledger.append(record)
        if not expression:
            record["declined"] = notes
            applied.append({"invariantId": pid, "declined": notes})
            continue
        record["attempts"].append({
            "expression": expression, "previousError": row["error"], "notes": notes})
        applied.append({
            "invariantId": pid, "attempt": len(record["attempts"]),
            "expression": expression, "previousExpression": row["expression"],
            "writtenTo": _write_back(root, row, expression)})
    _write(p5_dir / LEDGER_FILE, {"maxAttempts": MAX_ATTEMPTS, "repairs": ledger})
    note = (f"applied {len(applied)} repair(s), {len(skipped)} refused. Run "
            f"invariant-suite to compile them.")
    tasks = task_count(p5_dir, TASKS_FILE)
    reconciled = reconciliation_note(
        tasks, len(answers), noun="invariant-repair task", subject="invariant")
    result = {
        "applied": applied, "appliedCount": len(applied), "skipped": skipped,
        "taskCount": tasks, "notes": f"{note} {reconciled}".strip(),
    }
    _write(p5_dir / APPLY_FILE, result)
    log(PHASE, str(result["notes"]))
    return result


def _write_back(root: Path, row: Mapping, expression: str) -> list[str]:
    """Correct the p2/p4 record and the consolidated entry; the files touched."""
    from audit_core.phases.p4_manual_review.manual_findings import add_untested_invariant

    old, touched = _key(row["expression"]), []
    ids = {(str(s.get("artifact")), str(s.get("id"))) for s in row.get("sources") or ()
           if isinstance(s, Mapping)}

    def correct(relative: str, groups: Iterable[str], wanted: set[str]) -> None:
        path = root / relative
        data = _read(path)
        hit = False
        for group in groups:
            for e in data.get(group) or ():
                if (isinstance(e, dict) and str(e.get("id")) in wanted
                        and _key(e.get("expression")) == old):
                    e["expression"] = expression
                    hit = True
        if hit:
            _write(path, data)
            touched.append(relative)

    correct(_P2, ("accounting", "authorization", "lifecycle", "economic"),
            {i for a, i in ids if a == _P2})
    # Through the recorder, which holds the artefact lock the review lanes use.
    p4 = _read(root / _P4).get("invariants") or ()
    for e in p4:
        if (isinstance(e, dict) and (_P4, str(e.get("id"))) in ids
                and _key(e.get("expression")) == old):
            add_untested_invariant(
                (root / _P4).parent, invariant_id=str(e["id"]), expression=expression)
            touched.append(_P4)
    correct("p5_dynamic_analysis/invariants-consolidated.json", ("invariants",),
            {str(row["id"])})
    return list(dict.fromkeys(touched))
