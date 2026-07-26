"""Phase 3 - Governance checkpoint accounting pass.

On-chain voting weight is read from *historical* checkpoints, and two mechanical
bugs in that machinery silently corrupt every vote:

* a hand-rolled checkpoint binary search whose boundary comparator or empty-history
  default diverges from the OZ ``Checkpoints`` reference (a non-strict ``>=`` / ``<=``
  at the boundary, a ``low = mid`` that drops the ``+ 1``, a ``high = mid + 1`` that
  overshoots, or a ``ckpts[high - 1]`` return with no ``high == 0`` guard). Any of
  these reads voting power from the wrong block at a checkpoint boundary
  (``getPastVotes`` / ``balanceOfAt`` off-by-one);
* an ERC20Votes-style token that overrides ``_afterTokenTransfer`` / ``_update`` for
  its own accounting but never calls ``_moveVotingPower`` / ``_moveDelegateVotes``
  (or defines delegation yet omits the move-on-transfer hook entirely) — transferring
  the underlying token leaves the delegatee's checkpoint stale or double-counted.

Scoped to checkpoint / ERC20Votes-shaped files. Heuristic, folds into triage. The
OZ ``Checkpoints`` / ``ERC20Votes`` reference implementations stay quiet.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from ._solparse import strip_noncode

_FUNC_RE = re.compile(r"\bfunction\s+(\w+)\s*\(")

# -- 10.6 checkpoint binary-search off-by-one --------------------------------

# A file that reads voting weight from historical checkpoints.
_CKPT_SCOPE_RE = re.compile(
    r"getPastVotes|getPriorVotes|getPastBalance|balanceOfAt|getVotesAt"
    r"|_checkpointsLookup|_upperBinaryLookup|_lowerBinaryLookup"
    r"|\bcheckpoints?\b|\bfromBlock\b|\bCheckpoint\b")

# A hand-rolled binary search: a loop, a `mid` midpoint, and an array indexed by
# `mid`. Together these identify the search body (an OZ `Checkpoints` *library*
# call is not hand-rolled and has no such body).
_LOOP_RE = re.compile(r"\b(?:while|for)\b")
_MID_ASSIGN_RE = re.compile(r"\bmid\b\s*=")
_MID_INDEX_RE = re.compile(r"\[\s*mid\s*\]")

# Divergences from the OZ reference (`ckpts[mid].fromBlock > blockNumber` →
# `high = mid` else `low = mid + 1`; `return high == 0 ? 0 : ckpts[high-1]`).
# A non-strict boundary comparator on the checkpoint key selects the wrong side —
# but only when it is the *upper* update it guards (see `_nonstrict_drives_upper`).
_NONSTRICT_CMP_RE = re.compile(
    r"\.(?:fromBlock|key|_?blockNumber)\s*(?:>=|<=)"
    r"|(?:>=|<=)\s*(?:blockNumber|_blockNumber|_key\b)")
# `low = mid;` drops the `+ 1` (infinite loop / off-by-one).
_LOW_EQ_MID_RE = re.compile(r"\blow\s*=\s*mid\s*;")
# `high = mid;` — the OZ upper-bound update. Written with the `+ 1` variant below
# excluded by construction: `mid` must be followed by the statement terminator.
_HIGH_EQ_MID_RE = re.compile(r"\b(?:high|upper|hi)\s*=\s*mid\s*;")
# `high = mid + 1;` overshoots the upper bound (OZ uses `high = mid`).
_HIGH_EQ_MID_PLUS_RE = re.compile(r"\bhigh\s*=\s*mid\s*\+")
# The `if (` head of a conditional, used to pair a comparator with the branch it
# actually drives.
_IF_RE = re.compile(r"\bif\s*\(")
# An empty-history dereference `ckpts[high - 1]` with no `high == 0` / length
# guard underflows / reads the wrong slot when there are no checkpoints.
_HIGH_MINUS1_RE = re.compile(r"\[\s*(?:high|upper|hi)\s*-\s*1\s*\]")
_EMPTY_GUARD_RE = re.compile(
    r"(?:high|upper|hi|length|len)\s*==\s*0|==\s*0\s*\?|\?\s*0\s*:")

# -- 10.8 delegation checkpoint not moved on transfer ------------------------

# An ERC20Votes-shaped file: it has delegation / voting-checkpoint machinery.
_VOTES_SCOPE_RE = re.compile(
    r"ERC20Votes|ERC721Votes|_moveVotingPower|_moveDelegateVotes"
    r"|_transferVotingUnits|_writeCheckpoint|\bdelegates?\s*\(|_delegate\b")
# The contract defines its own move / checkpoint machinery (so it is the votes
# implementer, not a thin subclass that correctly defers to a votes-aware super).
_MOVE_MACHINERY_RE = re.compile(
    r"_moveVotingPower|_moveDelegateVotes|_transferVotingUnits"
    r"|_writeCheckpoint|\bcheckpoints\b")
# The contract implements votes accounting *itself* — a real move / checkpoint
# writer, not merely a `checkpoints`-named member (which a thin subclass can hold
# while deferring the actual move to a votes-aware super). Distinguishes the
# votes implementer that must move-on-transfer from the subclass that inherits it.
_OWN_MACHINERY_RE = re.compile(
    r"_moveVotingPower|_moveDelegateVotes|_transferVotingUnits|_writeCheckpoint")
# The move-on-transfer call itself.
_MOVE_CALL_RE = re.compile(
    r"_moveVotingPower|_moveDelegateVotes|_transferVotingUnits")
# A subclass that defers the vote-move to a votes-aware parent by chaining into
# `super._update` / `super._afterTokenTransfer` (OZ v5's required
# `override(ERC20, ERC20Votes)` hook chains to `ERC20Votes._update`, which moves
# the delegated voting power). Counts as the move only when the file does not
# implement its own move machinery.
_SUPER_MOVE_CALL_RE = re.compile(
    r"\bsuper\s*\.\s*(?:_update|_afterTokenTransfer)\b")
# A delegation entry point is defined (for the "delegation defined but no hook"
# case).
_DELEGATE_DEF_RE = re.compile(r"\bfunction\s+_?delegate(?:BySig)?\s*\(")
# An abstract votes *base* — OZ v5 `Votes.sol`, the canonical ERC-5805 base. It
# owns the delegation + checkpoint machinery but deliberately holds no token
# balances: it *defines* `_transferVotingUnits` for the derived token's `_update`
# to call, and/or leaves the voting-unit supply abstract (`_getVotingUnits`
# declared with no body). The move-on-transfer hook lives in the consumer's file
# by design, so 10.8b previously read that split as a missing hook and flagged the
# reference implementation itself at high severity (#2568).
_VOTES_BASE_DEF_RE = re.compile(r"\bfunction\s+_transferVotingUnits\s*\(")
_ABSTRACT_UNITS_RE = re.compile(r"\bfunction\s+_getVotingUnits\s*\([^)]*\)[^{;]*;")
# The transfer hooks that must move voting power.
_HOOK_NAMES = ("_afterTokenTransfer", "_update")
_HOOK_DEF_RE = re.compile(r"\bfunction\s+(?:_afterTokenTransfer|_update)\s*\(")


@dataclass(frozen=True)
class CheckpointIssue:
    """A governance checkpoint-accounting exposure."""

    shape: str  # checkpoint-binary-search-offbyone
    #             | delegation-not-moved-on-transfer
    file: str
    line: int
    snippet: str
    rationale: str

    def to_dict(self) -> dict:
        return {
            "shape": self.shape,
            "file": self.file,
            "line": self.line,
            "snippet": self.snippet,
            "rationale": self.rationale,
        }


def _func_bodies(text: str) -> list[tuple[str, str, int]]:
    out: list[tuple[str, str, int]] = []
    for m in _FUNC_RE.finditer(text):
        brace = text.find("{", m.end())
        semi = text.find(";", m.end())
        if brace == -1 or (semi != -1 and semi < brace):
            continue
        depth, j = 0, brace
        while j < len(text):
            if text[j] == "{":
                depth += 1
            elif text[j] == "}":
                depth -= 1
                if depth == 0:
                    break
            j += 1
        out.append((m.group(1), text[brace:j + 1],
                    text.count("\n", 0, m.start()) + 1))
    return out


def _if_branches(body: str) -> list[tuple[str, str]]:
    """``(condition, then-branch)`` text pairs for every ``if`` in *body*.

    Needed because a comparator only means something together with the branch it
    drives — see `_nonstrict_drives_upper` (#2567). An unbalanced / truncated
    conditional is skipped rather than guessed at.
    """
    out: list[tuple[str, str]] = []
    for m in _IF_RE.finditer(body):
        depth, j = 0, m.end() - 1
        while j < len(body):
            if body[j] == "(":
                depth += 1
            elif body[j] == ")":
                depth -= 1
                if depth == 0:
                    break
            j += 1
        if j >= len(body):
            continue
        cond = body[m.end():j]
        k = j + 1
        while k < len(body) and body[k].isspace():
            k += 1
        if k < len(body) and body[k] == "{":
            depth, e = 0, k
            while e < len(body):
                if body[e] == "{":
                    depth += 1
                elif body[e] == "}":
                    depth -= 1
                    if depth == 0:
                        break
                e += 1
            then = body[k:e + 1]
        else:
            semi = body.find(";", k)
            then = body[k:semi + 1] if semi != -1 else body[k:]
        out.append((cond, then))
    return out


def _nonstrict_drives_upper(body: str) -> bool:
    """True if a non-strict boundary comparator guards the *upper* update.

    The OZ upper-lookup narrows with `if (key > q) high = mid; else low = mid + 1`.
    Its mirror image — `if (key <= q) low = mid + 1; else high = mid` — is the same
    search written the other way round and is equally correct, so judging the
    comparator on its own (as this rule used to, matching `>=`/`<=` anywhere in the
    function) reported a correct search as a high-severity off-by-one (#2567). The
    comparator is a divergence only when the branch it actually guards is
    `high = mid`: that narrows on `key >= q` and drops the checkpoint written at
    exactly `q`. When no conditional pairs the two, the signal cannot be
    established soundly and is withheld rather than guessed.
    """
    return any(_NONSTRICT_CMP_RE.search(cond) and _HIGH_EQ_MID_RE.search(then)
               for cond, then in _if_branches(body))


def _binary_search_divergence(body: str) -> str | None:
    """Return a description of how a hand-rolled checkpoint search diverges from
    the OZ ``Checkpoints`` reference, or ``None`` if it matches."""
    if not (_LOOP_RE.search(body) and _MID_ASSIGN_RE.search(body)
            and _MID_INDEX_RE.search(body)):
        return None
    if _nonstrict_drives_upper(body):
        return ("the boundary comparator on the checkpoint key is non-strict "
                "(`>=` / `<=`) where OZ `Checkpoints` uses a strict `>`, and it "
                "drives the `high = mid` branch, so a query landing exactly on a "
                "checkpoint block picks the wrong side")
    if _LOW_EQ_MID_RE.search(body):
        return ("the lower bound is updated `low = mid` without the `+ 1` the OZ "
                "reference uses, so the search fails to converge / skips a block")
    if _HIGH_EQ_MID_PLUS_RE.search(body):
        return ("the upper bound is updated `high = mid + 1`, overshooting the OZ "
                "`high = mid`, so the boundary checkpoint is read one slot too high")
    if _HIGH_MINUS1_RE.search(body) and not _EMPTY_GUARD_RE.search(body):
        return ("the empty-history return dereferences `[high - 1]` with no "
                "`high == 0` / length guard, so an empty checkpoint array "
                "underflows or reads the wrong slot")
    return None


def find_checkpoint_issues(sources: list[tuple[str, str]]) -> list[CheckpointIssue]:
    """Flag checkpoint binary-search off-by-ones and unmoved delegation."""
    issues: list[CheckpointIssue] = []
    for path, raw in sources:
        # Blank comments / string literals (offsets preserved) so a `>= blockNumber`
        # in a comment can't trip `_NONSTRICT_CMP_RE`, and a `super._update` in a
        # doc-comment can't masquerade as a real deferral.
        text = strip_noncode(raw)
        ckpt_scope = bool(_CKPT_SCOPE_RE.search(text))
        votes_scope = bool(_VOTES_SCOPE_RE.search(text))
        if not (ckpt_scope or votes_scope):
            continue

        has_machinery = bool(_MOVE_MACHINERY_RE.search(text))
        # The file implements votes accounting itself (a real move / checkpoint
        # writer), rather than only holding a `checkpoints`-named member while
        # deferring the move to a votes-aware super.
        implements_votes = bool(_OWN_MACHINERY_RE.search(text))
        # The file is the abstract votes base, not the token that must hold the
        # move-on-transfer hook (#2568).
        is_votes_base = bool(_VOTES_BASE_DEF_RE.search(text)
                             or _ABSTRACT_UNITS_RE.search(text))
        has_hook_def = bool(_HOOK_DEF_RE.search(text))

        for name, body, line in _func_bodies(text):
            # 10.6 hand-rolled checkpoint binary search off-by-one.
            if ckpt_scope:
                why = _binary_search_divergence(body)
                if why is not None:
                    issues.append(CheckpointIssue(
                        "checkpoint-binary-search-offbyone", path, line,
                        f"function {name}",
                        f"{name} is a hand-rolled checkpoint binary search where "
                        f"{why}; voting power is read from the wrong block at a "
                        "checkpoint boundary — mirror the OZ `Checkpoints` "
                        "upper-lookup (strict `>`, `low = mid + 1`, `high = mid`, "
                        "`high == 0 ? 0 : ...`)"))

            # 10.8a overrides a transfer hook but never moves voting power. A thin
            # subclass whose hook only chains `super._update` /
            # `super._afterTokenTransfer` defers the move to a votes-aware parent
            # (unless it implements its own move machinery, in which case the hook
            # must call it) — that is not a finding.
            defers_to_super = (bool(_SUPER_MOVE_CALL_RE.search(body))
                               and not implements_votes)
            if (votes_scope and has_machinery and name in _HOOK_NAMES
                    and not _MOVE_CALL_RE.search(body)
                    and not defers_to_super):
                issues.append(CheckpointIssue(
                    "delegation-not-moved-on-transfer", path, line,
                    f"function {name}",
                    f"{name} overrides the ERC20Votes transfer hook but never calls "
                    "`_moveVotingPower` / `_moveDelegateVotes` (nor "
                    "`_transferVotingUnits`); transferring the token leaves the "
                    "delegatee's checkpoint stale or double-counted — move the "
                    "delegated voting power on every transfer"))

        # 10.8b delegation is defined but there is no move-on-transfer hook at all.
        # Requires the file to implement its own votes machinery: a thin subclass
        # that merely holds a `checkpoints` member defers the hook to a votes-aware
        # parent and is not a finding. An abstract votes base is excluded for the
        # mirror-image reason — it hands the hook *down* to the token that inherits
        # it, so the hook's absence here is the design, not a bug (#2568).
        if (votes_scope and implements_votes and not is_votes_base
                and _DELEGATE_DEF_RE.search(text)
                and not has_hook_def
                and not _has_move_in_hook(text)):
            m = _DELEGATE_DEF_RE.search(text)
            assert m is not None
            issues.append(CheckpointIssue(
                "delegation-not-moved-on-transfer", path,
                text.count("\n", 0, m.start()) + 1, "delegation without transfer hook",
                "defines delegation and checkpoint machinery but overrides no "
                "`_afterTokenTransfer` / `_update` hook, so a plain token transfer "
                "never moves the delegatee's voting checkpoint (stale delegated "
                "power) — add the move-on-transfer hook"))
    return issues


def _has_move_in_hook(text: str) -> bool:
    """True if some transfer hook body already moves voting power."""
    for name, body, _ in _func_bodies(text):
        if name in _HOOK_NAMES and _MOVE_CALL_RE.search(body):
            return True
    return False


# -- static-analysis output --------------------------------------------------

from dataclasses import asdict  # noqa: E402
from pathlib import Path  # noqa: E402

from audit_core.models import (  # noqa: E402
    StaticAnalysis,
    StaticAnalysisFinding,
    StaticAnalysisRun,
)

_TAG = "governance-attack"
_META = {
    "checkpoint-binary-search-offbyone": ("high", "medium"),
    "delegation-not-moved-on-transfer": ("high", "medium"),
}


def scan_findings(sources: list[tuple[str, str]]) -> list[StaticAnalysisFinding]:
    out: list[StaticAnalysisFinding] = []
    for issue in find_checkpoint_issues(sources):
        sev, conf = _META.get(issue.shape, ("medium", "medium"))
        out.append(StaticAnalysisFinding(
            detector=issue.shape, severity=sev, file=issue.file, line=issue.line,
            description=f"[{_TAG}] {issue.rationale}", confidence=conf))
    return out


def scan_repo(repo: Path) -> list[StaticAnalysisFinding]:
    from audit_core.phases.p1_fingerprinting.fork_delta import gather_sources

    return scan_findings(gather_sources(Path(repo)))


def fold_into_static_analysis(
    existing: dict | None, findings: list[StaticAnalysisFinding],
) -> dict:
    data = dict(existing) if existing else StaticAnalysis().to_dict()
    runs = list(data.get("runs") or [])
    runs.append(asdict(StaticAnalysisRun(
        tool="checkpoint-scan", command="audit-core checkpoint-scan",
        pathFilters=[], findings=findings)))
    data["runs"] = runs
    return data
