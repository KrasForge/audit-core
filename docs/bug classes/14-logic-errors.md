# 14. Logic Errors (Protocol-Specific)

Canonical bug class IDs: `accounting`, `trust-violation`

These are harder to detect statically because they depend on protocol-specific intent.

| # | Bug Class | Description | Status | Pipeline Reference |
|---|---|---|---|---|
| 14.1 | Incorrect liquidation threshold | Over-aggressive → drains healthy users; under-aggressive → protocol accrues bad debt | ✅ | `liquidation-manipulation`; severity prep maps to impact |
| 14.2 | Internal/external accounting divergence | Internal tracking of balances diverges from actual token balances over time | ✅ | `accounting`; value-flow detects `accounting_vars` + `self_balance` patterns |
| 14.3 | Incorrect state machine transition | Protocol allows impossible state transition (e.g., redeem before vesting cliff, vote after period ends) | ✅ | `build_logic_risks` — state enum + assignment without transition guard detection |
| 14.4 | Missing slashing conditions | Validator/staker not slashed for provable misbehavior | ✅ | `build_logic_risks` — staking/validator without slash/penalty function |
| 14.5 | Interest rate model error | Rate curve has discontinuity at utilization boundaries, 0% utilization edge case, or overflow at 100% | ✅ | `build_logic_risks` — rate function without boundary clamping detection |
| 14.6 | Withdrawal queue fairness violation | FIFO violated, large withdrawal blocks small ones, or queue can be griefed to DOS | ✅ | `build_logic_risks` — queue without FIFO/partial fill or bounded length |

## Detection Approach for Gaps

**14.3–14.6** are logic-level bugs that require understanding protocol intent:

- **14.3**: LLM-assisted invariant extraction (Phase 2.3 `--llm`) can identify expected state transitions from NatSpec and documentation. Compare against actual code paths.
- **14.4**: Detect staking/validator contracts without `slash()` or penalty functions. Flag as informational for auditor review.
- **14.5**: Detect interest rate functions (`getRate`, `getBorrowRate`, `getSupplyRate`). Test boundary conditions: 0% utilization, 100% utilization, kink point ± 1 wei. Strong fuzzing candidate (Phase 5B).
- **14.6**: Detect FIFO queue implementations. Check if large requests can block small ones (missing partial fill) or if queue length is bounded.
