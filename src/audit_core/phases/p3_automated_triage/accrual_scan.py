"""Phase 3 - stale reward/interest accumulator ("sync before mutate") pass.

Reward and lending protocols keep a *global accumulator* that must be brought
current **before** any per-user balance change, or the change is priced against a
stale accumulator:

* **Staking reward-per-share** — MasterChef (``accRewardPerShare`` / ``rewardDebt``)
  and Synthetix ``StakingRewards`` (``rewardPerTokenStored`` /
  ``userRewardPerTokenPaid``). Every path that changes a staked balance —
  ``stake`` / ``deposit`` / ``withdraw`` / ``unstake`` — must first run the
  pool's sync routine (``updatePool`` / ``updateReward`` / ``massUpdatePools``),
  as a modifier or the first call. A path that mutates the balance *without*
  syncing lets the staker harvest rewards they never earned, or dilutes every
  other staker's share.
* **Lending interest-index** — Compound/Aave forks (``borrowIndex`` /
  ``exchangeRateStored``). A borrow / repay / redeem / liquidate path that mutates
  lending balances without calling ``accrueInterest`` first misprices debt and
  collateral against a stale index.

The class is behind real losses (SushiSwap-MasterChef reward desyncs; the lending
half at Sonne Finance ~$20M and zkLend ~$9.5M).

Source-level, folds into triage. **Fingerprint-gated**: a file is only inspected
when it *defines* both an accumulator identifier and a sync routine — i.e. the
contract itself asserts "sync is required" — so ordinary ERC-20s and vaults never
trip it. A path is flagged only when it (1) is a known balance-mutating entry
point, (2) directly mutates a stake/balance variable in its own body, and (3)
neither carries the sync modifier nor calls the sync routine before that first
mutation. ``emergencyWithdraw`` (which deliberately forfeits rewards) and any path
that syncs first are silent by design.

**Cross-function sync is resolved**: an entry point that delegates the mutation
to an internal ``_deposit`` / ``_redeem`` is handled by splicing the called
non-sync helpers' bodies in at their call site, so the mutation is seen in the
entry's flow and the sync-before-mutate check applies with ordering preserved —
a wrapper that syncs (modifier or call) before delegating stays silent, one that
delegates *without* syncing is flagged.

**The reward-claim half is covered**: a ``getReward`` / ``claim`` / ``harvest``
entry that reads what a user is owed (a ``rewards[..]`` mapping access or an
``earned()`` / ``pendingReward()`` computation) without syncing first is flagged
under ``unsynced-reward-claim`` — the payout is priced against a stale
accumulator. Cross-function inlining and the sync-before check apply the same
way, so a claim that syncs (modifier or call) before reading the owed amount
stays silent.

Known v1 blind spot (documented, not a bug): a mutation or owed-amount read
reached only through an imported library or base contract whose source is not in
the analysed set — an inherent limit of single-file analysis. A helper defined in
the *same* file is inlined, including one invoked via ``this.foo()`` (the call
token resolves to the local body regardless of the ``this.`` receiver).
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from pathlib import Path

from audit_core.logic import Datalog
from audit_core.models import (
    StaticAnalysis,
    StaticAnalysisFinding,
    StaticAnalysisRun,
)

from ._solparse import line_of as _line_of
from ._solparse import strip_noncode

_FUNC_RE = re.compile(r"\bfunction\s+(\w+)\s*\(")
_VIEW_RE = re.compile(r"\b(?:view|pure)\b")
# A call to a named function: the handle for cross-function inlining.
_CALL_RE = re.compile(r"\b(\w+)\s*\(")


def _match_brace(text: str, open_pos: int) -> int:
    """Index of the ``}`` matching the ``{`` at *open_pos* (or end of text)."""
    depth = 0
    for j in range(open_pos, len(text)):
        c = text[j]
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return j
    return len(text) - 1


def _match_paren(text: str, open_pos: int) -> int:
    """Index of the ``)`` matching the ``(`` at *open_pos* (or end of text)."""
    depth = 0
    for j in range(open_pos, len(text)):
        c = text[j]
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return j
    return len(text) - 1


def _sync_sentinel(sig: str) -> str:
    """The signature's modifier region — everything after the parameter list.

    When a helper body is spliced into its caller (``_inline_calls``) only the
    body travels, so a **sync modifier carried on the helper's own signature**
    (``function _deposit(...) internal updatePool { ... }``) would be dropped and
    ``_is_synced`` would wrongly see no sync — a false positive on a wrapper that
    delegates to a helper that *does* sync via its modifier. Prepending this
    region to the inlined body keeps that modifier's sync token ahead of the
    spliced mutation, so the sync-before-mutate check stays correct. Only the
    post-parameter region is returned, so parameter names never leak into the
    match; the region carries no assignment, so it cannot introduce a mutation.
    """
    open_paren = sig.find("(")
    if open_paren < 0:
        return ""
    return sig[_match_paren(sig, open_paren) + 1:] + " "


def _inline_calls(
    body: str, bodies: dict[str, str], sync_re: re.Pattern[str],
) -> str:
    """Splice called local helpers' bodies in at their call site.

    A balance mutation is often delegated from the public entry point to an
    internal ``_deposit`` / ``_redeem``; the entry itself has no direct mutation,
    so a sink-anchored pass misses it (the documented cross-function blind spot).
    Splicing the helper body in *at the call position* exposes the mutation in
    the entry's own flow with ordering preserved, so the existing
    sync-before-mutate check applies unchanged.

    Calls to the **sync routine** are left as tokens (not inlined), so a sync
    that happens via a call — directly or inside another helper — is still seen
    by ``_is_synced``. A sync carried as a **modifier** on the spliced helper's
    signature survives too, because ``bodies`` prepends each helper's modifier
    region (see ``_sync_sentinel``) to its body. Recursion / cycles are bounded
    by inlining each helper name at most once; a helper called again keeps its
    (harmless) call token.
    """
    visited: set[str] = set()
    while True:
        target: re.Match[str] | None = None
        for cand in _CALL_RE.finditer(body):
            name = cand.group(1)
            if name in bodies and name not in visited and not sync_re.search(name):
                target = cand
                break
        if target is None:
            return body
        name = target.group(1)
        visited.add(name)
        paren = body.index("(", target.end() - 1)
        close = _match_paren(body, paren)
        body = body[:target.start()] + " " + bodies[name] + " " + body[close + 1:]


def _functions(text: str) -> list[tuple[str, str, str, int]]:
    """Yield ``(name, signature, body, line)`` for every function with a body.

    ``signature`` spans ``function`` .. the body ``{`` (so it carries the modifier
    list); ``body`` is the brace-delimited block. Interface / abstract
    declarations (a ``;`` before any ``{``) are skipped. Param lists, modifiers
    and ``returns`` clauses hold no braces, so the first ``{`` after the name is
    always the body — mirrors ``vault_scan._func_bodies``.
    """
    out: list[tuple[str, str, str, int]] = []
    for m in _FUNC_RE.finditer(text):
        brace = text.find("{", m.end())
        semi = text.find(";", m.end())
        if brace < 0 or (0 <= semi < brace):
            continue
        end = _match_brace(text, brace)
        out.append(
            (m.group(1), text[m.start():brace], text[brace:end + 1],
             _line_of(text, m.start())))
    return out


@dataclass(frozen=True)
class AccrualIssue:
    """A balance-mutating path that does not sync its accumulator first."""

    shape: str      # unsynced-reward-accrual | unsynced-interest-accrual |
    #                 unsynced-reward-claim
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


# -- shape configs -----------------------------------------------------------
# An assignment operator that is a real write: ``=`` (not ``==``), ``+=``, ``-=``.
_ASSIGN = r"(?:\+=|-=|=(?!=))"

# Staking reward-per-share.
_REWARD_ACC_RE = re.compile(
    r"\b(?:accRewardPerShare|acc[A-Z]\w*PerShare|rewardPerTokenStored|"
    r"rewardPerToken|userRewardPerTokenPaid|rewardDebt|rewardIndex)\b")
_REWARD_SYNC_RE = re.compile(
    r"\b(?:updatePool|massUpdatePools|_updatePool|updateReward|_updateReward|"
    r"updateRewards|_updateRewards)\b")
_REWARD_ENTRY = frozenset({"stake", "deposit", "withdraw", "unstake", "unbond"})
_REWARD_MUT_RE = re.compile(
    r"\.amount\s*" + _ASSIGN                                    # user.amount = / +=
    + r"|\b_?[Bb]alances?\s*\[[^\]]*\]\s*" + _ASSIGN            # _balances[x] =
    + r"|\bbalanceOf\s*\[[^\]]*\]\s*" + _ASSIGN                 # balanceOf[x] =
    + r"|\b_?[Ss]hares?\s*\[[^\]]*\]\s*" + _ASSIGN              # shares[x] =
    + r"|\b_?total(?:Supply|Staked|Shares|Deposits?)\s*" + _ASSIGN
    + r"|\b_?staked(?:Balance|Amount)\w*\s*" + _ASSIGN
    + r"|\b_mint\s*\(|\b_burn\s*\(")                            # share mint/burn

# Reward-claim entry points (the payout half). These pay out accrued rewards, so
# they must sync the accumulator *before* reading what is owed, exactly like the
# stake-mutating paths — a claim priced against a stale accumulator over- or
# under-pays. ``harvest`` is included; MasterChef forks that harvest via
# ``deposit(pid, 0)`` are already covered by the stake shape.
_REWARD_CLAIM_ENTRY = frozenset({
    "getReward", "getRewards", "claim", "claimReward", "claimRewards",
    "claimRewardsFor", "harvest"})
# The point where a claim reads/settles what a user is owed — the amount that is
# mispriced when the accumulator is stale. A per-user ``rewards[..]`` mapping
# access, or an ``earned`` / ``pendingReward`` / ``claimable`` computation.
_REWARD_CLAIM_TOUCH_RE = re.compile(
    r"\brewards?\s*\[[^\]]*\]"                                  # rewards[x] / reward[x]
    + r"|\b_?earned\s*\("                                      # earned(account)
    + r"|\b_?pendingRewards?\s*\("                             # pendingReward(...)
    + r"|\b_?claimable\w*\s*\(")                               # claimable(...)

# Lending interest-index.
_LEND_ACC_RE = re.compile(
    r"\b(?:borrowIndex|exchangeRateStored|accrualBlockNumber|"
    r"accrualBlockTimestamp)\b")
_LEND_SYNC_RE = re.compile(r"\b(?:accrueInterest|_accrueInterest)\b")
_LEND_ENTRY = frozenset({
    "mint", "redeem", "redeemUnderlying", "borrow", "repay", "repayBorrow",
    "repayBorrowBehalf", "liquidateBorrow", "seize"})
_LEND_MUT_RE = re.compile(
    r"\baccountTokens\s*\[[^\]]*\]\s*" + _ASSIGN
    + r"|\baccountBorrows\s*\[[^\]]*\]\s*\.?\w*\s*" + _ASSIGN
    + r"|\b_?total(?:Borrows|Supply|Reserves)\s*" + _ASSIGN)


def _is_synced(sig: str, body: str, sync_re: re.Pattern[str],
               mut: re.Match[str]) -> bool:
    """True when the accumulator is synced before *mut*: a sync modifier on the
    signature, or a sync call earlier in the body than the first mutation."""
    if sync_re.search(sig):
        return True
    return any(s.start() < mut.start() for s in sync_re.finditer(body))


_REWARD_RATIONALE = (
    "{name} changes a staked balance without first syncing the reward "
    "accumulator (no updatePool/updateReward modifier and no sync call before "
    "the balance mutation); rewards are then computed against a stale "
    "accRewardPerShare/rewardPerToken, letting the caller over-claim or dilute "
    "other stakers")
_LEND_RATIONALE = (
    "{name} mutates lending balances without first calling accrueInterest (no "
    "accrue modifier and no accrueInterest() before the mutation); debt and "
    "collateral are then priced against a stale interest index")
_CLAIM_RATIONALE = (
    "{name} pays out accrued rewards but reads what is owed without first syncing "
    "the reward accumulator (no updatePool/updateReward modifier and no sync call "
    "before the rewards[..]/earned() read); the payout is then computed against a "
    "stale accRewardPerShare/rewardPerToken, over- or under-paying the claimer")


# Shape 2 (ordering): a balance-mutating entry point whose (inlined) body never
# syncs the accumulator before the mutation. `synced` is computed by _is_synced
# over the inlined body; the rule fires when a mutation is present but unsynced. (#2005)
_RULES = """
unsynced(K) :- mutates(K), not synced(K).
"""


def find_accrual_issues(sources: list[tuple[str, str]]) -> list[AccrualIssue]:
    """Flag balance-mutating entry points that skip the accumulator sync."""
    issues: list[AccrualIssue] = []
    for path, raw in sources:
        text = strip_noncode(raw)  # blank comments/strings; offsets preserved
        reward_file = bool(
            _REWARD_ACC_RE.search(text) and _REWARD_SYNC_RE.search(text))
        lend_file = bool(
            _LEND_ACC_RE.search(text) and _LEND_SYNC_RE.search(text))
        if not (reward_file or lend_file):
            continue
        funcs = _functions(text)
        # name -> body without the outer braces, for cross-function inlining.
        # The signature's modifier region is prepended so a sync modifier carried
        # on the helper (not just a sync call in its body) survives the splice.
        bodies = {
            name: _sync_sentinel(sig) + body[1:-1]
            for name, sig, body, _line in funcs
        }
        engine = Datalog().add_rules(_RULES)
        emit_meta: dict[str, tuple[str, str, int, str]] = {}
        for name, sig, body, line in funcs:
            if _VIEW_RE.search(sig):
                continue
            if reward_file and name in _REWARD_ENTRY:
                flat = _inline_calls(body, bodies, _REWARD_SYNC_RE)
                mut = _REWARD_MUT_RE.search(flat)
                if mut:
                    key = f"{line}:{name}:reward"
                    engine.add_fact("mutates", (key,))
                    if _is_synced(sig, flat, _REWARD_SYNC_RE, mut):
                        engine.add_fact("synced", (key,))
                    emit_meta[key] = ("unsynced-reward-accrual", name, line,
                                      _REWARD_RATIONALE.format(name=name))
            if reward_file and name in _REWARD_CLAIM_ENTRY:
                flat = _inline_calls(body, bodies, _REWARD_SYNC_RE)
                touch = _REWARD_CLAIM_TOUCH_RE.search(flat)
                if touch:
                    key = f"{line}:{name}:claim"
                    engine.add_fact("mutates", (key,))
                    if _is_synced(sig, flat, _REWARD_SYNC_RE, touch):
                        engine.add_fact("synced", (key,))
                    emit_meta[key] = ("unsynced-reward-claim", name, line,
                                      _CLAIM_RATIONALE.format(name=name))
            if lend_file and name in _LEND_ENTRY:
                flat = _inline_calls(body, bodies, _LEND_SYNC_RE)
                mut = _LEND_MUT_RE.search(flat)
                if mut:
                    key = f"{line}:{name}:lend"
                    engine.add_fact("mutates", (key,))
                    if _is_synced(sig, flat, _LEND_SYNC_RE, mut):
                        engine.add_fact("synced", (key,))
                    emit_meta[key] = ("unsynced-interest-accrual", name, line,
                                      _LEND_RATIONALE.format(name=name))
        model = engine.run()
        for key, (shape, name, line, rationale) in emit_meta.items():
            if model.contains("unsynced", (key,)):
                issues.append(AccrualIssue(shape, path, line, f"{name}(...)", rationale))
    return issues


# -- static-analysis output --------------------------------------------------

_TAG = "reward-accounting"
_META = {
    "unsynced-reward-accrual": ("high", "medium"),
    "unsynced-interest-accrual": ("high", "low"),
    "unsynced-reward-claim": ("high", "low"),
}


def scan_findings(sources: list[tuple[str, str]]) -> list[StaticAnalysisFinding]:
    out: list[StaticAnalysisFinding] = []
    for issue in find_accrual_issues(sources):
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
        tool="accrual-scan", command="audit-core accrual-scan",
        pathFilters=[], findings=findings)))
    data["runs"] = runs
    return data
