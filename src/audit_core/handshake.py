"""The prepare/apply handshake's missing denominator. (#3620)

Every posture-B pair in the pipeline — author fields, severity decisions, report
write-ups, invariant expressions — has the same shape: a ``prepare`` writes N
tasks, an agent answers some of them, and an ``apply`` merges what came back.

Each ``apply`` counts its own input and none of them read the task file they are
answering. So a handshake that covered 9% of its own task list reads, in every
artefact and every log line, exactly like one that covered all of it:

    author-field-tasks.json      taskCount: 131
    author-field-proposals.json  appliedCount: 12, skipped: 0

Nothing joined those two numbers. On the reported run 119 findings kept empty
``rootCause`` / ``impact`` / ``preconditions``, p7 graded on the blanks, and
Phase 8 discovered it by having to author 47 root causes it should have
inherited. Every number in that record was honest; the denominator was simply
absent.

The whole fix is one reconciled sentence, computed here so the four pairs cannot
drift on what it says.
"""

from __future__ import annotations

import json
from pathlib import Path


def task_count(output_dir: Path | str | None, filename: str) -> int:
    """``taskCount`` from the sibling task file, or ``0`` when unreadable.

    Degrades to 0 rather than raising: an ``apply`` that cannot find its task
    file must still apply. It simply cannot reconcile, and
    :func:`reconciliation_note` then says nothing rather than something wrong.
    """
    if output_dir is None:
        return 0
    path = Path(output_dir) / filename
    try:
        data = json.loads(path.read_text(errors="replace"))
    except (OSError, ValueError):
        return 0
    if not isinstance(data, dict):
        return 0
    count = data.get("taskCount")
    if isinstance(count, bool) or not isinstance(count, int):
        tasks = data.get("tasks")
        return len(tasks) if isinstance(tasks, list) else 0
    return max(count, 0)


def unanswered(tasks: int, answered: int) -> int:
    """How many prepared tasks the agent never proposed on. Pure."""
    return max(int(tasks) - int(answered), 0)


def reconciliation_note(
    tasks: int, answered: int, *, noun: str = "task", subject: str = "record",
) -> str:
    """The sentence that turns an unanswered handshake into a reported fact.

    Empty when there is nothing to reconcile against (no task file) or when the
    handshake was fully answered — a complete run should not carry a caveat.
    """
    left = unanswered(tasks, answered)
    if not tasks or not left:
        return ""
    return (
        f"{answered} of {tasks} {noun}(s) answered; {left} {subject}(s) were "
        f"prepared and never proposed on, so their fields are still empty. "
        f"That is an UNANSWERED handshake, not a completed one"
    )
