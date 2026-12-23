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
model and never overridden (``openwiki/integrations/jev.md`` §2.5).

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
from audit_core.jev import Choice, Noul, Score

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


# ── 9.5: the bug class a captured finding belongs to ───────────────────────

#: A closed taxonomy, so two findings of one class fold together in the
#: knowledge base whatever their titles say. The labels are the 21 families of
#: ``openwiki/pipeline/detectors.md``, in its order, so a captured class can be looked up
#: in the catalogue of how audit-core covers it. ``other`` is a real answer
#: (the class is not in the list); ``unknown`` is what a low-confidence answer
#: is recorded as, and is never offered as an option.
BUG_CLASSES: dict[str, str] = {
    "reentrancy-composition": "re-entering before state settles, or trusting an "
                              "untrusted callback",
    "access-control": "a privileged action is reachable by a caller who should not have it",
    "arithmetic-precision": "overflow, rounding direction or precision loss",
    "accounting-value-math": "share, fee, reward or balance accounting that drifts "
                             "or can be inflated",
    "oracle-price-manipulation": "a price or rate the protocol reads can be moved or is stale",
    "mev-ordering-slippage": "transaction ordering, front-running, missing slippage "
                             "or deadline bounds",
    "denial-of-service": "a function or funds can be blocked, or griefed, from working",
    "low-level-calls-encoding": "an unchecked call or return value, or an encoding "
                                "or selector collision",
    "upgradeability-proxies": "a proxy, initializer or storage layout is unsafe",
    "token-integration": "a token's non-standard ERC-20 family behaviour breaks an "
                         "assumption",
    "signatures-replay": "a signature, permit or message can be reused, forged or misbound",
    "account-abstraction": "an ERC-4337, modular-account or delegated-EOA flaw",
    "cross-chain-bridges-l2": "a cross-domain message or L2 assumption is "
                              "unauthenticated, replayable or lost",
    "cryptography-zk": "a cryptographic, ZK verifier or precompile flaw",
    "governance": "voting, proposal or timelock logic can be captured or bypassed",
    "randomness-time": "predictable randomness, or logic that depends on time it "
                       "should not",
    "restaking-intents": "a restaking, slashing or intent-settlement flaw",
    "hooks-amm-transient": "a singleton-AMM hook or transient-storage flaw",
    "business-logic-state": "the code breaks the protocol's own rules or state machine",
    "supply-chain-compiler": "a dependency, provenance or compiler problem",
    "code-hygiene": "informational: dead code, naming, events, documentation",
    "other": "the finding fits none of the classes above",
}

BUG_CLASS = Choice.of(
    "Which bug class does this finding belong to? Judge from the root cause, "
    "the fixed function and the fix diff, not from the finding's title.",
    BUG_CLASSES,
)


# ── 9.6: what kind of fix the diff is ──────────────────────────────────────

FIX_CATEGORIES: dict[str, str] = {
    "access-tightened": "the fix restricts who may call the vulnerable path",
    "removal": "the fix deletes the vulnerable code or feature",
    "guard-added": "the fix adds a check, revert or guard in front of the "
                   "unchanged logic",
    "logic-rewrite": "the fix changes what the vulnerable logic computes or the "
                     "order it runs in",
    "unknown": "the diff does not show which of these it is",
}

FIX_CATEGORY = Choice.of(
    "Which kind of change is this fix, judged against the finding's root cause "
    "and the fixed function? Weigh what the diff does to the vulnerable path, "
    "not which keywords appear in it.",
    FIX_CATEGORIES,
)

FIX_KINDS: dict[str, str] = {
    "root-cause-fix": "the change removes the root cause the finding describes",
    "compensating-control": "the root cause is still there and the change limits "
                            "the damage (a pause, a cap, a rate limit, a delay)",
    "mixed": "the change removes the root cause and also adds a compensating "
             "control",
}

FIX_KIND = Choice.of(
    "Does this diff remove the finding's root cause, or does it add a "
    "compensating control around a root cause that is still there? A pause or "
    "cap modifier added to some other function is not a control on this "
    "finding.",
    FIX_KINDS,
)

#: ``classification`` vocabulary (fix | mitigation) for each FIX_KINDS label.
#: ``mixed`` removes the root cause, which is what ``fix`` means here: the
#: compensating control beside it does not make the fix a mitigation (#2239).
FIX_KIND_CLASSIFICATION = {"root-cause-fix": "fix", "compensating-control": "mitigation",
                           "mixed": "fix"}


# ── 9.9: storage layout, when the compiler diff is not there ───────────────

STORAGE_LAYOUTS: dict[str, str] = {
    "safe-append": "new state variables are appended after every existing one, "
                   "or the new declarations are not storage at all",
    "unsafe-reorder": "an existing variable moves slot: one is inserted before "
                      "it, removed, or reordered",
    "unsafe-type-change": "an existing variable keeps its slot but changes type "
                          "or size",
    "unknown": "the diff does not show where the new declarations land",
}

STORAGE_LAYOUT = Choice.of(
    "This fix to an upgradeable contract adds state-variable declarations. "
    "From the diff of the declarations, the contract's declaration list and "
    "the audited layout baseline if given, does the new layout keep every "
    "existing variable in its slot?",
    STORAGE_LAYOUTS,
)

#: 9.10: is a candidate site the same bug, still unfixed.
SAME_ROOT_CAUSE_UNFIXED = Noul(
    "The state shows a finding, the function its fix changed, the fix diff, and "
    "a candidate site elsewhere that a detector put in the same category. Does "
    "the candidate site have the SAME root cause as the finding, and is it still "
    "unfixed after this diff? A different bug of the same category is not the "
    "same root cause.",
    true="the same bug is still present at the candidate site",
    false="the site is a different bug, or the fix covers it",
)

#: 9.14: how urgently one entry of the fix order should be applied.
FIX_PRIORITY = Score(
    "This entry of the fix order is a guard (or a root-cause fix) and the "
    "findings it closes. Given those findings' severity, whether the guard's "
    "precondition holds on this target, and the code at the first finding's "
    "locus, how urgently should it be applied?",
    (
        "defer: closes nothing that matters on this target",
        "low: closes low-severity or hard-to-reach findings",
        "medium: closes a medium finding, or a high one behind a hard precondition",
        "high: closes a reachable high-severity finding",
        "urgent: closes a reachable critical finding, or several high ones at once",
    ),
)

#: 9.12: the root-cause verdict task, pre-filled. The labels are the overlay's
#: own vocabulary (``fix_verdict_proposals._VALID_VERDICTS``).
ROOT_CAUSE_VERDICTS: dict[str, str] = {
    "fixed-root-cause": "the diff removes the root cause the finding describes",
    "symptom-only": "the diff blocks the reported exploit path but the root "
                    "cause is still there (another path or input reaches it)",
    "new-issue": "the diff introduces a new problem of its own",
}

ROOT_CAUSE_VERDICT = Choice.of(
    "Does this fix address the finding's root cause, only mask the symptom, or "
    "introduce a new issue? Weigh the diff against the stated root cause, the "
    "fixed function and the PoC re-run result.",
    ROOT_CAUSE_VERDICTS,
)

#: The verdicts that may not derive ``fixed``.
ADVERSE_VERDICTS = frozenset({"symptom-only", "new-issue"})


def distribution_text(answer: Any) -> str:
    """A Choice answer's distribution, as the rationale of an unconfirmed pre-fill."""
    probs = getattr(answer, "probabilities", None) or {}
    parts = [f"{k} {float(v):.2f}" for k, v in sorted(probs.items(), key=lambda kv: -kv[1])]
    return "typed-model distribution: " + ", ".join(parts) if parts else ""


#: 9.11: is a hit the fix's own diff introduced a real new bug.
REAL_NEW_BUG = Noul(
    "A detector flagged the line shown, which the fix added. Given the "
    "detector's output, the diff and the enclosing function, is this a real "
    "new bug the fix introduced, rather than a pattern match on safe code (a "
    "checked call, a bounded loop, a trusted callee)?",
    true="the fix introduced a real bug at this line",
    false="the flagged line is safe as written",
)

#: 9.8: the rubric each new external call is scored on. Level 0 is the lowest.
REENTRANCY_LEVELS: tuple[str, ...] = (
    "none: the call is guarded (nonReentrant or equivalent), or nothing the "
    "callee could exploit is read or written after it",
    "low: state is touched after the call, but only state a re-entrant caller "
    "cannot profit from",
    "moderate: the call precedes a state write, and a guard elsewhere may or "
    "may not cover the re-entry path",
    "high: the call precedes a state write a re-entrant caller can exploit, "
    "with no guard on this function",
    "critical: an unguarded low-level call that hands control to the caller "
    "before the balance or accounting it depends on is updated",
)


def reentrancy_question(call: str) -> Score:
    """9.8's Score for one new external call, named by its source text."""
    return Score(
        f"The fix adds this external call: `{call}`. Given the modifiers and "
        f"guards on the enclosing function and the order of the state writes "
        f"around the call, how exposed is it to reentrancy?",
        REENTRANCY_LEVELS,
    )


#: ``storageLayoutSafe`` for each label. ``unknown`` is absent: an unsure
#: answer leaves the heuristic value standing.
STORAGE_LAYOUT_SAFE = {"safe-append": True, "unsafe-reorder": False,
                       "unsafe-type-change": False}

_BASELINE_CAP = 30_000


def storage_baseline(output_dir: Path | str | None) -> Any:
    """p1's ``storage-layout-baseline.json`` when it exists and fits, else ``None``."""
    import json

    root = jev.audit_root(output_dir)
    if root is None:
        return None
    path = root / "p1_fingerprinting" / "storage-layout-baseline.json"
    try:
        text = path.read_text()
    except OSError:
        return None
    if len(text) > _BASELINE_CAP:
        return None
    try:
        return json.loads(text)
    except ValueError:
        return None
