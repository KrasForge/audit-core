"""
Unsynced-Accumulator detector  (reward-accounting: sync-before-mutate)

Reward and lending protocols keep a *global accumulator* — a staking
``accRewardPerShare`` / ``rewardPerTokenStored``, or a lending ``borrowIndex`` /
``exchangeRateStored`` — that must be brought current **before** any per-user
balance change (or reward read), or the change is priced against a stale
accumulator.  Every ``stake`` / ``deposit`` / ``withdraw`` / ``unstake`` (and the
lending ``mint`` / ``redeem`` / ``borrow`` / ``repay`` / ``liquidate``) path must
first run the pool's sync routine (``updatePool`` / ``updateReward`` /
``accrueInterest``) — as a modifier or the first call.  A path that mutates the
balance *without* syncing lets the staker harvest rewards they never earned, or
misprices debt/collateral against a stale index.  The reward-*claim* half is the
same hazard: a ``getReward`` / ``claim`` / ``harvest`` that reads what a user is
owed without syncing first over- or under-pays.

Why this belongs in a Slither plugin (and not only in the offline Python pass):
the check needs the **call graph + modifier resolution + CFG ordering** to prove
"sync dominates the first mutation".  The offline ``accrual_scan.py`` approximates
that with ``_inline_calls`` (poor-man's inlining, splicing helper bodies at the
call site) and ``_is_synced`` (a text-offset stand-in for dominance).  Slither
gives the real thing natively: nodes walked in CFG order, ``InternalCall`` edges
followed into helpers, and modifiers resolved to their bodies.  This closes the
Python's documented cross-function blind spot — an entry point that carries the
sync modifier while an internal ``_deposit`` performs the mutation, or a helper
that syncs via its *own* modifier before mutating.

Additive-only / complement, not a move:
  * Stock Slither has no "sync-before-mutate" accumulator check — this is the
    genuinely additive part, and all this detector implements.
  * The detector fires only when the target compiles.  MasterChef / Compound /
    Aave forks are multi-file and routinely will not compile from partial
    Etherscan source, which is exactly where the single-file offline
    ``accrual_scan.py`` earns its keep.  That Python floor stays exactly as-is.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

from slither.core.declarations import Function
from slither.core.variables.state_variable import StateVariable
from slither.detectors.abstract_detector import (
    AbstractDetector,
    DetectorClassification,
)
from slither.slithir.operations import (
    InternalCall,
    LibraryCall,
)

if TYPE_CHECKING:
    from slither.core.cfg.node import Node
    from slither.core.declarations import Contract


# ── fingerprint gate: the contract must itself assert "sync is required" ─────
# Staking reward-per-share accumulator + its sync routine.
_REWARD_ACC_RE = re.compile(
    r"(?:accRewardPerShare|acc[A-Z]\w*PerShare|rewardPerTokenStored|"
    r"rewardPerToken|userRewardPerTokenPaid|rewardDebt|rewardIndex)"
)
_REWARD_SYNC_RE = re.compile(
    r"^_?(?:updatePool|massUpdatePools|updateReward|updateRewards)$"
)
# Lending interest-index accumulator + its sync routine.
_LEND_ACC_RE = re.compile(
    r"(?:borrowIndex|exchangeRateStored|accrualBlockNumber|accrualBlockTimestamp)"
)
_LEND_SYNC_RE = re.compile(r"^_?accrueInterest$")

# ── entry points (balance-mutating / reward-reading) ────────────────────────
_REWARD_ENTRY = frozenset({"stake", "deposit", "withdraw", "unstake", "unbond"})
_REWARD_CLAIM_ENTRY = frozenset({
    "getReward", "getRewards", "claim", "claimReward", "claimRewards",
    "claimRewardsFor", "harvest",
})
_LEND_ENTRY = frozenset({
    "mint", "redeem", "redeemUnderlying", "borrow", "repay", "repayBorrow",
    "repayBorrowBehalf", "liquidateBorrow", "seize",
})

# ── mutation / owed-read predicates (matched against state-var names) ────────
_REWARD_BAL_RE = re.compile(
    r"(?:balance|share|amount|staked|deposit|"
    r"total(?:Supply|Staked|Shares|Deposits?))",
    re.IGNORECASE,
)
_LEND_BAL_RE = re.compile(
    r"(?:accountTokens|accountBorrows|"
    r"total(?:Borrows|Supply|Reserves))",
    re.IGNORECASE,
)
# Reward-claim reads what a user is owed: a ``rewards[..]`` mapping or an
# ``earned()`` / ``pendingReward()`` / ``claimable()`` computation.
_CLAIM_READ_RE = re.compile(r"^_?rewards?$")
_CLAIM_CALL_RE = re.compile(r"^_?(?:earned|pendingRewards?|claimable\w*)$")
# Share mint/burn is a balance mutation even without a named state-var write.
_MINT_BURN_RE = re.compile(r"^_?(?:mint|burn)$")


class UnsyncedAccumulator(AbstractDetector):
    """Detect balance-mutating / reward-reading paths that skip the accumulator sync."""

    ARGUMENT = "audit-core-unsynced-accumulator"
    HELP = "Balance mutation / reward read not preceded by the accumulator sync (stale accRewardPerShare / borrowIndex)"
    IMPACT = DetectorClassification.HIGH
    CONFIDENCE = DetectorClassification.MEDIUM

    #: Python-detector shapes this plugin covers (for cross-layer dedup with the
    #: offline ``accrual_scan.py`` pass on ``(file, line-window, shape)``).
    SHAPES = (
        "unsynced-reward-accrual",
        "unsynced-interest-accrual",
        "unsynced-reward-claim",
    )

    WIKI = "https://github.com/example/audit-core/docs/bug%20classes/13-accounting.md#unsynced-accumulator"
    WIKI_TITLE = "Unsynced Reward / Interest Accumulator"
    WIKI_DESCRIPTION = (
        "A staking or lending path mutates a per-user balance (or reads an owed "
        "reward) without first syncing the global accumulator "
        "(accRewardPerShare / rewardPerTokenStored / borrowIndex / "
        "exchangeRateStored).  The change is then priced against a stale "
        "accumulator, letting the caller over-claim rewards, dilute other "
        "stakers, or misprice debt and collateral.  Stock Slither has no "
        "sync-before-mutate accumulator check."
    )
    WIKI_EXPLOIT_SCENARIO = (
        "1. `deposit()` writes `userInfo[msg.sender].amount` but never calls "
        "`updatePool()` first (the sync modifier sits on a sibling entry point, "
        "not this path).\n"
        "2. `accRewardPerShare` is stale, so the depositor's `rewardDebt` is "
        "computed against an out-of-date accumulator.\n"
        "3. The attacker harvests rewards accrued before their stake — value "
        "drained from honest stakers."
    )
    WIKI_RECOMMENDATION = (
        "Run the pool sync routine (updatePool / updateReward / accrueInterest) "
        "before any balance mutation or owed-reward read on every entry point — "
        "either as a modifier applied to the entry itself or as the first "
        "statement — including entry points that delegate the mutation to an "
        "internal helper."
    )

    def _detect(self) -> list:
        results = []
        for contract in self.compilation_unit.contracts_derived:
            results.extend(self._check_contract(contract))
        return results

    # ── per-contract analysis ──────────────────────────────────────────

    def _check_contract(self, contract: Contract) -> list:
        results = []

        reward_file = self._defines_accumulator_and_sync(
            contract, _REWARD_ACC_RE, _REWARD_SYNC_RE)
        lend_file = self._defines_accumulator_and_sync(
            contract, _LEND_ACC_RE, _LEND_SYNC_RE)
        if not (reward_file or lend_file):
            return results

        for fn in contract.functions:
            if fn.is_constructor or fn.is_fallback or fn.is_receive:
                continue
            if fn.view or fn.pure:
                continue

            if reward_file and fn.name in _REWARD_ENTRY:
                if self._unsynced(fn, _REWARD_SYNC_RE, self._reward_mutation):
                    results.append(self._report(
                        "unsynced-reward-accrual", fn,
                        "changes a staked balance without first syncing the "
                        "reward accumulator (no updatePool/updateReward modifier "
                        "and no sync call dominates the balance mutation); "
                        "rewards are priced against a stale "
                        "accRewardPerShare/rewardPerToken"))

            if reward_file and fn.name in _REWARD_CLAIM_ENTRY:
                if self._unsynced(fn, _REWARD_SYNC_RE, self._claim_touch):
                    results.append(self._report(
                        "unsynced-reward-claim", fn,
                        "pays out accrued rewards but reads what is owed without "
                        "first syncing the reward accumulator; the payout is "
                        "priced against a stale accRewardPerShare/rewardPerToken"))

            if lend_file and fn.name in _LEND_ENTRY:
                if self._unsynced(fn, _LEND_SYNC_RE, self._lend_mutation):
                    results.append(self._report(
                        "unsynced-interest-accrual", fn,
                        "mutates lending balances without first calling "
                        "accrueInterest (no accrue modifier and no accrueInterest "
                        "call dominates the mutation); debt and collateral are "
                        "priced against a stale interest index"))

        return results

    def _report(self, shape: str, fn: Function, why: str) -> object:
        info = [
            f"Unsynced accumulator [{shape}]: ",
            fn,
            f" {why}.\n",
        ]
        return self.generate_result(info)

    # ── fingerprint gate ────────────────────────────────────────────────

    @staticmethod
    def _defines_accumulator_and_sync(
        contract: Contract,
        acc_re: re.Pattern[str],
        sync_re: re.Pattern[str],
    ) -> bool:
        """True when the contract itself defines both an accumulator-named state
        variable and a sync routine — i.e. it asserts "sync is required", so
        ordinary ERC-20s / vaults never trip the detector."""
        has_acc = any(
            acc_re.search(v.name) for v in contract.state_variables
        )
        if not has_acc:
            return False
        return any(sync_re.search(f.name) for f in contract.functions)

    # ── the sync-before-mutate core (call graph + modifiers + CFG order) ─

    def _unsynced(
        self,
        fn: Function,
        sync_re: re.Pattern[str],
        mut_pred,
    ) -> bool:
        """True when *fn* reaches a mutation/owed-read that no sync dominates.

        Events are produced by walking the CFG in order and following
        ``InternalCall`` / ``LibraryCall`` edges into local helpers (both run in
        the caller's context), with each function's sync *modifier* emitted as a
        leading ``sync`` event.  The first event decides: a ``sync`` before any
        ``mut`` means the accumulator is current (silent); a ``mut`` first means
        the mutation is unsynced (flagged).  This is the real dominance the
        offline pass can only approximate with text offsets — and it sees a
        mutation delegated to an internal helper, closing the cross-function
        blind spot.
        """
        for event in self._flow_events(fn, sync_re, mut_pred, frozenset()):
            if event == "sync":
                return False
            if event == "mut":
                return True
        return False

    def _flow_events(
        self,
        fn: Function,
        sync_re: re.Pattern[str],
        mut_pred,
        visited: frozenset,
    ) -> list:
        """Ordered ``"sync"`` / ``"mut"`` event stream for *fn*, inlining local
        helper calls in CFG order.  ``visited`` bounds recursion / cycles."""
        events: list = []
        if fn is None or fn in visited:
            return events
        visited = visited | {fn}

        # A sync carried as a modifier on this function's own signature dominates
        # everything in the body — emit it first (mirrors the offline
        # ``_sync_sentinel`` that keeps a helper's sync modifier ahead of the
        # spliced mutation).
        if self._has_sync_modifier(fn, sync_re):
            events.append("sync")

        for node in fn.nodes:
            for ir in node.irs:
                callee = self._inlinable_callee(ir)
                if callee is None:
                    continue
                if sync_re.search(callee.name):
                    events.append("sync")
                else:
                    events.extend(
                        self._flow_events(callee, sync_re, mut_pred, visited))
            if mut_pred(node):
                events.append("mut")
        return events

    def _has_sync_modifier(
        self, fn: Function, sync_re: re.Pattern[str]
    ) -> bool:
        """True when *fn* applies a modifier that is (or transitively calls) the
        sync routine."""
        for mod in fn.modifiers:
            if sync_re.search(mod.name):
                return True
            if self._reaches_sync_call(mod, sync_re, set()):
                return True
        return False

    def _reaches_sync_call(
        self, fn: Function, sync_re: re.Pattern[str], seen: set
    ) -> bool:
        """Whether *fn* reaches a call to the sync routine over context-preserving
        (internal / library) call edges."""
        if fn is None or fn in seen:
            return False
        seen.add(fn)
        for node in fn.nodes:
            for ir in node.irs:
                callee = self._inlinable_callee(ir)
                if callee is None:
                    continue
                if sync_re.search(callee.name):
                    return True
                if self._reaches_sync_call(callee, sync_re, seen):
                    return True
        return False

    @staticmethod
    def _inlinable_callee(ir) -> Function | None:
        """The local Function reached by an internal / library call — the calls
        that run in the caller's context and can therefore be inlined for
        ordering.  External (``HighLevelCall``) edges are not followed."""
        if isinstance(ir, (InternalCall, LibraryCall)):
            fn = getattr(ir, "function", None)
            if isinstance(fn, Function):
                return fn
        return None

    # ── mutation / owed-read predicates ─────────────────────────────────

    @staticmethod
    def _writes_matching(node: Node, name_re: re.Pattern[str]) -> bool:
        for var in node.state_variables_written:
            if isinstance(var, StateVariable) and name_re.search(var.name):
                return True
        return False

    @classmethod
    def _reward_mutation(cls, node: Node) -> bool:
        if cls._writes_matching(node, _REWARD_BAL_RE):
            return True
        return cls._calls_matching(node, _MINT_BURN_RE)

    @classmethod
    def _lend_mutation(cls, node: Node) -> bool:
        if cls._writes_matching(node, _LEND_BAL_RE):
            return True
        return cls._calls_matching(node, _MINT_BURN_RE)

    @classmethod
    def _claim_touch(cls, node: Node) -> bool:
        for var in node.state_variables_read:
            if isinstance(var, StateVariable) and _CLAIM_READ_RE.search(var.name):
                return True
        return cls._calls_matching(node, _CLAIM_CALL_RE)

    @staticmethod
    def _calls_matching(node: Node, name_re: re.Pattern[str]) -> bool:
        """Whether *node* calls a function whose name matches *name_re* (used for
        _mint / _burn mutations and earned() / pendingReward() owed reads)."""
        for ir in node.irs:
            fn = getattr(ir, "function", None)
            if fn is not None and getattr(fn, "name", None) and name_re.search(fn.name):
                return True
        return False
