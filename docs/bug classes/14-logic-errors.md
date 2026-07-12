# 14. Logic Errors (Protocol-Specific)

Canonical bug class IDs: `accounting`, `trust-violation`

These are harder to detect statically because they depend on protocol-specific intent.

| # | Bug Class | Description | Status | Pipeline Reference |
|---|---|---|---|---|
| 14.1 | Incorrect liquidation threshold | Over-aggressive → drains healthy users; under-aggressive → protocol accrues bad debt (see [class 24](24-liquidation-and-bad-debt.md) for the full liquidation & bad-debt surface) | ✅ | `liquidation-manipulation`; severity prep maps to impact |
| 14.2 | Internal/external accounting divergence | Internal tracking of balances diverges from actual token balances over time | ✅ | `accounting`; value-flow detects `accounting_vars` + `self_balance` patterns |
| 14.3 | Incorrect state machine transition | Protocol allows impossible state transition (e.g., redeem before vesting cliff, vote after period ends) | ✅ | `build_logic_risks` — state enum + assignment without transition guard detection |
| 14.4 | Missing slashing conditions | Validator/staker not slashed for provable misbehavior | ✅ | `build_logic_risks` — staking/validator without slash/penalty function |
| 14.5 | Interest rate model error | Rate curve has discontinuity at utilization boundaries, 0% utilization edge case, or overflow at 100% | ✅ | `build_logic_risks` — rate function without boundary clamping detection |
| 14.6 | Withdrawal queue fairness violation | FIFO violated, large withdrawal blocks small ones, or queue can be griefed to DOS | ✅ | `build_logic_risks` — queue without FIFO/partial fill or bounded length |
| 14.7 | Dual-path state conflict | Emergency and normal paths write overlapping state without shared boolean guard → ghost entries / double-spend | ✅ | `emergency` rule category; Semgrep `emergency-no-completion-guard`; Slither `audit-core-dual-path-conflict` |
| 14.8 | *(reserved)* | | | |
| 14.9 | One-sided conditional storage update | If-without-else updates a storage counter (increment, decrement, or assign) — diverges over time | ✅ | `accounting` rule category; Semgrep `one-sided-conditional-storage-update` |
| 14.10 | Mint-without-burn lifecycle asymmetry | Contract mints tokens but has no corresponding burn path — supply grows unboundedly | ✅ | `accounting` rule category; Semgrep `mint-without-burn` |
| 14.11 | Zero-key sentinel collision in mapping | Mapping enable/register function doesn't guard against key==0 — activates uninitialised zero-slot | ✅ | `accounting` rule category; Semgrep `zero-sentinel-mapping-enable` |
| 14.12 | Sliding-window rate-limit boundary bypass | Rate-limit counter hard-reset to zero at window boundary — attacker extracts ~2x limit around reset | ✅ | `bridge` rule category; Slither `audit-core-sliding-window-rate-limit` |
| 14.13 | Vesting / streaming release math | A cliff not enforced, linear/stream release rounding, over-claim past `end`, or a revocation that leaves `claimable > allocated` (Sablier stream, Merkle vester, escrow) → a claimant draws more or sooner than the schedule allows | ✅ | `build_logic_risks` (state/transition); review `4.6 lifecycle state review` + `4.2 accounting` |
| 14.14 | PSM / redemption-module accounting | A peg-stability / redemption module with asymmetric mint↔redeem fees, redemption honored at par during a depeg, or a redemption path that bypasses the intended cap/queue → arbitrage drains the reserve or the last redeemer is left short | ❌ | Manual — accounting `4.2` + economic `4.5` (cross-ref 14.6, 22.4/22.5) |
| 14.15 | Strategy report / loss accounting | A vault `report()` books profit/loss wrong — unrealized gains counted as realized, a loss not socialized into the share price, or a strategy migration that mis-transfers `totalDebt` / double-counts assets → share price diverges from real backing (Yearn-v3-style multi-strategy vaults) | ❌ | Manual — accounting `4.2` (cross-ref class 3 ERC-4626, class 23) |
| 14.16 | Profit-unlock / drip manipulation | Profit is unlocked linearly via locked shares to stop deposit-sandwiching, but the unlock-rate / locked-shares accounting is manipulable — a deposit right before a `report` captures already-earned profit, or the lock never releases and strands value | ✅ | `accumulation` category; review `4.21 reward and emissions accounting review` |

## Detection Approach for Gaps

**14.3–14.6** are logic-level bugs that require understanding protocol intent:

- **14.3**: Deterministic invariant extraction (Phase 2.3 `spec-reconstruction`) can identify expected state transitions from NatSpec and documentation. Compare against actual code paths.
- **14.4**: Detect staking/validator contracts without `slash()` or penalty functions. Flag as informational for auditor review.
- **14.5**: Detect interest rate functions (`getRate`, `getBorrowRate`, `getSupplyRate`). Test boundary conditions: 0% utilization, 100% utilization, kink point ± 1 wei. Strong fuzzing candidate (Phase 5B).
- **14.6**: Detect FIFO queue implementations. Check if large requests can block small ones (missing partial fill) or if queue length is bounded.

**14.13 — Vesting / streaming:** `build_logic_risks` flags the state/transition shape; confirm in the 4.6 lifecycle and 4.2 accounting lanes that the cliff gates the first release, that linear/stream math rounds *against* the claimant, that claiming is bounded by `min(vested, allocated − claimed)`, and that revocation cannot leave total claimable above what was funded.

**14.14 — PSM / redemption module:** Logic + economic. Confirm mint and redeem fees are symmetric (or the asymmetry is intended and bounded), that redemption during a depeg cannot be honored at par against a cheaper collateral, and that the redemption cap/queue can't be bypassed. Model the arbitrage in the 4.5 economic lane and reproduce on a fork.

**14.15–14.16 — Vault strategy accounting:** For multi-strategy vaults (Yearn v3 shape), confirm `report()` realizes only actual gains, socializes losses into `pricePerShare` immediately, and that a strategy add/migrate transfers `totalDebt` exactly once. For profit-unlock (14.16), the drip is an accumulator — check in the 4.21 reward lane that locked shares release on the intended schedule, that a deposit cannot front-run a `report` to capture already-earned profit (`accumulation`), and that the lock always eventually fully releases. Cross-ref the ERC-4626 rounding rules (class 3) and reward accounting (class 23).
