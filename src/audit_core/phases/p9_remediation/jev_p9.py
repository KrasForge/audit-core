"""Phase 9 typed-decision questions and the state they are asked about. (#3721)

Phase 9 judges a fix in about a dozen places, and most of them were a proxy
for a question nobody asked: a commit matched a finding when its message
carried the id (#1221), a fix was "suspicious" when it touched another file
(#2228), an incomplete fix was any same-category hit elsewhere. This module
holds the questions the p9 producers ask in place of those proxies, and the
state builders they share, so 9A, 9B and the fix-verdict tasks ask the SAME
causal-path question about the SAME finding state and their answers agree.

What phase 9 measures it keeps: the regression suite's pass/fail, a PoC return
code of 0 or 124, and the compiler storage-layout diff are never sent to the
model and never overridden (``docs/jev-integration.md`` §2.5).

Every helper here is inert with the model off: :func:`audit_core.jev.enabled`
is checked by each consumer before anything is read, and a consumer that gets
no answer keeps today's behaviour exactly.
"""

from __future__ import annotations

import threading
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from audit_core import jev
from audit_core.jev import Choice, Noul

PHASE = "p9"

#: The p9 artifacts every consumer string below is rooted at.
P9 = "p9_remediation"
REMEDIATION = f"{P9}/remediation.json"
REVIEW = f"{P9}/remediation-review.json"

# ── state ──────────────────────────────────────────────────────────────────

#: The finding keys a question needs. The rest (PoC blobs, traceability, the
#: rendered markdown) is noise the model would be charged for and could anchor on.
_FINDING_KEYS = ("id", "findingId", "title", "severity", "rootCause", "description",
                 "impact", "category", "classification", "file", "line", "function",
                 "location")


def finding_record(finding: Mapping | None) -> dict:
    """The part of a finding a question is asked about."""
    f = finding if isinstance(finding, Mapping) else {}
    return {k: f[k] for k in _FINDING_KEYS if f.get(k) not in (None, "", [], {})}


def _finding_line(finding: Mapping) -> int | None:
    for key in ("line", "startLine", "lineStart"):
        val = finding.get(key)
        if isinstance(val, bool):
            continue
        if isinstance(val, int) and val > 0:
            return val
        if isinstance(val, str) and val.strip().isdigit():
            return int(val.strip())
    return None


def locus_state(repo: Path | str | None, finding: Mapping | None,
                context: Mapping[str, Any] | None = None) -> dict:
    """The finding's code as state: the function at its locus plus *context*.

    The locus is ``file`` + ``line`` (or ``function``), then a ``Contract.fn``
    name located anywhere in the tree. A finding with no locus that resolves
    still gets a state, ``{finding, **context}``: the diff and the finding's
    own words are what most p9 questions turn on, and refusing to ask because
    the finding carries no line is the exact weakness #1221 left behind.
    """
    from audit_core import jev_questions
    from audit_core.jev_state import function_state

    f = finding if isinstance(finding, Mapping) else {}
    ctx = {"finding": finding_record(f), **dict(context or {})}
    if repo is not None:
        file = str(f.get("file") or "").split(":")[0].strip()
        where: int | str | None = _finding_line(f) or (str(f.get("function") or "") or None)
        if file and where:
            fs = function_state(repo, file, where, context=ctx)
            if "skippedReason" not in fs:
                return fs
        name = str(f.get("function") or "")
        if name:
            fs = jev_questions.code_state(repo, name, context=ctx)
            if "skippedReason" not in fs:
                return fs
    return ctx


_diff_memo: dict[tuple[str, str], str] = {}
_diff_lock = threading.Lock()


def reset() -> None:
    """Forget every memoised commit diff (tests, and between runs)."""
    with _diff_lock:
        _diff_memo.clear()


def commit_diff(repo: Path | str, commit: str) -> str:
    """``git show`` of *commit*, read once per run. ``""`` when it cannot be read."""
    if not commit or not (Path(repo) / ".git").exists():
        return ""
    key = (str(repo), commit)
    with _diff_lock:
        hit = _diff_memo.get(key)
    if hit is not None:
        return hit
    from audit_core.runner import run

    result = run(["git", "show", "--unified=3", "--no-color", commit], cwd=Path(repo), timeout=20)
    text = result.stdout if result.returncode == 0 and result.stdout else ""
    with _diff_lock:
        _diff_memo[key] = text
    return text


def production_diff(diff_text: str) -> str:
    """*diff_text* without its test-file hunks (the 9B rule, #1770)."""
    from audit_core.phases.p9_remediation.semi_automated_remediation import _production_diff

    return _production_diff(diff_text)


def recorded_noul(record: Mapping | None) -> str:
    """``yes`` / ``no`` / ``unknown`` from a recorded Noul (an ``Answer.record()``)."""
    if not isinstance(record, Mapping) or not isinstance(record.get("probability"), (int, float)):
        return "unknown"
    p = float(record["probability"])
    if p >= jev.NOUL_YES:
        return "yes"
    if p <= jev.NOUL_NO:
        return "no"
    return "unknown"


# ── 9.1 / 9.7: the commit and the finding's causal path ────────────────────

COMMIT_ADDRESSES = Noul(
    "Does this commit address the finding in the state? Read the commit's diff "
    "against the finding's root cause and the code at its locus. Answer from "
    "what the diff changes, not from the commit message: a message that names "
    "the finding is not a fix, and a fix whose message does not name it is "
    "still a fix.",
    true="the diff changes the code the finding is about, in a way meant to fix it",
    false="the diff is about something else",
)

#: Shared by 9.1 (does the fix commit change the causal path) and 9.7 (is the
#: changed code on the causal path, or is the fix in an unrelated place). One
#: wording, so the two phases' answers about one fix can be compared.
CAUSAL_PATH = Noul(
    "Does the diff change code on the finding's causal path: the code that runs "
    "between the entry point an attacker calls and the harmful state change the "
    "root cause describes? A base contract the vulnerable contract inherits "
    "from, a modifier it applies, or a helper it calls is on the path. A "
    "different contract the vulnerable code never reaches is not.",
    true="the changed code executes on the path the finding's exploit takes",
    false="the changed code is not reached by the finding's exploit",
)


# ── 9.2: what a failed PoC re-run means ────────────────────────────────────

POC_OUTCOMES: dict[str, str] = {
    "neutralised-by-fix": "the exploit's own step now reverts or no longer "
                          "produces the gain, because of the fix (a checked-"
                          "arithmetic panic, a new require, a reentrancy guard)",
    "failed-unrelated": "the test failed for a reason that has nothing to do "
                        "with the fix: setUp drifted, a fork block moved, an "
                        "unrelated helper reverted",
    "build/setup-error": "the test never ran its exploit: compilation, "
                         "dependency or test-discovery failure",
    "still-exploitable-different-assert": "the exploit still works, but the "
                                          "test's assertion no longer matches "
                                          "how it now shows",
}

POC_OUTCOME = Choice.of(
    "A proof-of-concept test that passed while the exploit worked was re-run "
    "after the fix and exited non-zero. From the output tail, the test source "
    "and the fix diff, what does the failure mean?",
    POC_OUTCOMES,
)
