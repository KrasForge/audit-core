# 5. MEV & Transaction Ordering

Canonical bug class IDs: `mev-extraction`, `temporal-manipulation`

| # | Bug Class | Description | Status | Pipeline Reference |
|---|---|---|---|---|
| 5.1 | Sandwich attack | Swap without slippage protection or with stale deadline | ✅ | `mev-extraction`; value-flow `sandwich_targets`, `slippage_params` |
| 5.2 | Front-running | First-come first-served claim, liquidation, or initialization race | ✅ | `mev-extraction`; value-flow `frontrun_targets` |
| 5.3 | Back-running | Extracting value after a large trade or oracle update | ✅ | Value-flow `backrun_targets` |
| 5.4 | Missing / useless deadline | Swap `deadline` set to `block.timestamp` (always passes) or `type(uint256).max` | ✅ | Value-flow `mevExposure.uselessDeadlines`; boundary analysis `useless deadline` |
| 5.5 | Missing slippage protection | `amountOutMin = 0` or no minimum return check on swap | ✅ | Value-flow detects presence of slippage params; absence is flagged |
| 5.6 | Block stuffing / censorship griefing | Attacker fills blocks to delay time-sensitive operations (auction end, liquidation window) | ✅ | Value-flow `mevExposure.blockStuffingRisks`; boundary analysis `block stuffing` |

## Detection Approach for Gaps

**5.4 — Missing/useless deadline:** Detect swap calls where `deadline` parameter is `block.timestamp` or `type(uint256).max`. Pattern: function has `deadline` parameter but passes it as `block.timestamp` in the external call.

**5.6 — Block stuffing:** Flag time-sensitive operations (auctions with hard end blocks, liquidation windows with block number thresholds) that don't have a grace period or extension mechanism.
