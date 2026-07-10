# 23. Reward / Emissions Accounting

Canonical bug class IDs: `reward-accounting`

Rule categories: `accumulation`, `accounting`

The reward-debt / `accRewardPerShare` / `rewardPerTokenStored` pattern (MasterChef,
Synthetix `StakingRewards`, and their thousands of forks) is one of the highest-frequency
bug families in audit contests. This class is *code-correctness*, distinct from the
incentive-design failures in [class 22](22-economic-game-theoretic.md): here the intended
distribution is clear and the code computes it wrong — an index read before it is updated,
a stake changed before pending is settled, an accumulator that truncates, or a total that
can exceed what was funded. Backed by the `accumulation` / `accounting` rule categories, the
Phase-4 [reward and emissions accounting review](../4.%20manual-review/4C/4.21%20reward%20and%20emissions%20accounting%20review.md)
lane (4.21), and the Phase-5 reward-conservation invariant template; the cross-file cases
ride in [4.2 accounting review](../4.%20manual-review/4C/4.2%20accounting%20review.md).

| # | Bug Class | Description | Status | Pipeline Reference |
|---|---|---|---|---|
| 23.1 | Claim before index update | `harvest` / claim (or a reward view) reads a stale `accRewardPerShare` / `rewardPerToken` because the pool index is not updated (`updatePool` / `updateReward`) first → the payout is computed against an out-of-date index | ✅ | `accumulation` category; review `4.21` |
| 23.2 | Stake change without settling pending | `deposit` / `withdraw` / `stake` mutates the user's `amount` (or `rewardDebt`) before paying or booking the pending reward → rewards are lost, or a later claim over-credits against the new balance | ✅ | `accounting` category; review `4.21` |
| 23.3 | `rewardDebt` not moved on share transfer | A transferable staking receipt / LP position moves shares without moving the matching `rewardDebt` / `userRewardPerTokenPaid` → the receiving account double-claims the sender's accrued rewards | ✅ | `accounting` category; review `4.21` |
| 23.4 | Distribution with zero total stake | `accRewardPerShare += reward * ACC / totalStaked` (or `rewardPerToken += reward * 1e18 / totalSupply`) executed when the total is zero → division-by-zero revert, or reward silently stranded / mis-attributed to the first later staker | ✅ | Value-flow `DIVISION_ZERO_RISK_PATTERN` (`totalSupply`/`totalStaked`); review `4.21` |
| 23.5 | Accumulator scaling precision loss | The `ACC_PRECISION` / `1e12` (or `1e18`) scale truncates on small stakes, low emission rate, or high-decimal tokens → per-update reward rounds to zero and accrues nothing, or drifts over many updates | ✅ | `defi-math` + `accumulation` categories; `rounding-scan`; boundary-fuzz (5B) |
| 23.6 | Rate / period change without checkpoint | A reward-rate, emission-schedule, or `periodFinish` change is applied without first checkpointing accrual to the change block → the new rate is applied retroactively over the whole elapsed window (over- or under-paying) | ✅ | Review `4.21`; business-logic `4.15` |
| 23.7 | Reward over-distribution / conservation | Σ of all claimable rewards can exceed what was funded (unbacked `notifyRewardAmount`, rounding that favors claimants, or double-accrual) → the last claimants are DoS'd or the pool is drained | ✅ | Phase-5 `reward_conservation` invariant; review `4.21` |

## Detection Approach for Gaps

No open detection gaps remain in this bug class — every row has a rule category, a structured review lane (4.21), or an invariant template.

**23.1–23.3 — Ordering:** The safe shape is *settle then mutate*: update the pool index, pay/book the pending reward against the **old** balance, then change the balance and reset `rewardDebt = newBalance * accRewardPerShare / ACC`. Flag any state-changing reward path that reorders these, and any transfer hook on a reward-bearing token that doesn't move reward debt. The `accumulation` / `accounting` categories surface the index-math sites; the ordering is confirmed in 4.21.

**23.4 — Zero total stake:** The value-flow `DIVISION_ZERO_RISK_PATTERN` already flags division by `totalSupply` / `totalStaked` / `totalShares`; in a reward context the fix is to skip the accrual (or bank it) when the total is zero rather than divide.

**23.5 — Precision:** Boundary-fuzz the accumulator (Phase 5B) across small stakes, low rates, and 6-/8-decimal reward tokens to confirm per-update reward doesn't round to zero and that drift over many updates is bounded and non-favoring.

**23.6–23.7 — Rate change & conservation:** Confirm every rate/period change checkpoints accrual first (4.21), and seed the Phase-5 `reward_conservation` invariant so the fuzzer proves Σ claimable never exceeds funded rewards. Pairs with the 4.2 accounting review for cross-contract reward routers.
