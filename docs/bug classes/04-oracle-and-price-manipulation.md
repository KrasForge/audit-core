# 4. Oracle & Price Manipulation

Canonical bug class IDs: `price-manipulation`

Rule categories: `oracle`

| # | Bug Class | Description | Status | Pipeline Reference |
|---|---|---|---|---|
| 4.1 | Spot price manipulation | Using AMM reserves or spot price as valuation source — flash-loan manipulable | ✅ | `price-manipulation`; `oracle` rule category |
| 4.2 | Stale oracle data | No staleness check on Chainlink `latestRoundData()` (`updatedAt` not verified) | ✅ | `oracle` rule category; Slither plugin detectors |
| 4.3 | Oracle sequencer downtime | L2 sequencer goes down, oracle still returns cached price | ✅ | Value-flow `sequencer_risk`; trust boundaries `sequencerAware` |
| 4.4 | Multi-oracle inconsistency | Fallback oracle disagrees with primary, no arbitration logic or deviation threshold | ✅ | Value-flow `oracleRisks.multiOracleNoDeviation`; boundary analysis `multi-oracle` |
| 4.5 | Oracle decimal mismatch | Assuming all Chainlink feeds return 8 decimals (USD feeds = 8, ETH feeds = 18) | ✅ | Value-flow `oracleRisks.decimalMismatches`; boundary analysis `decimal mismatch` |
| 4.6 | TWAP manipulation | TWAP window too short (<30min), attackable with sustained multi-block manipulation | ✅ | Value-flow `oracleRisks.twapShortWindows`; boundary analysis `twap` |
| 4.7 | Oracle round completeness | Not checking `answeredInRound >= roundId` on `latestRoundData()` | ✅ | Value-flow `oracleRisks.roundCompletenessGaps`; boundary analysis `round completeness` |
| 4.8 | Donation attack on price observation | Donating tokens to inflate `totalAssets` / deflate share price used as oracle by composing protocol | ✅ | `erc4626` category; `donation-attack` in boundary analysis |
| 4.9 | Oracle min/max-answer floor | Chainlink aggregators clamp the reported price to `minAnswer`/`maxAnswer`; when a listed asset trades below the floor the feed keeps returning `minAnswer`, so collapsing collateral is valued far above its real worth (LUNA → Venus / Blizz) | ✅ | `oracle_guard_scan.py` (`oracle-guard-scan`); doc `oracle-validation.md`; review `4.17` |
| 4.10 | Deprecated `latestAnswer()` / `latestRound()` | Reading price through the deprecated `latestAnswer()` / `latestRound()` API returns no round metadata (`updatedAt`, `answeredInRound`), so the staleness (4.2) and round-completeness (4.7) guards cannot be applied at all | ✅ | `oracle_guard_scan.py` (`oracle-scan`); review `4.17` |
| 4.11 | Pull-oracle confidence interval ignored | A pull oracle's price (Pyth) is consumed without checking its confidence band `conf`, or via `getPriceUnsafe`, so a wide / uncertain price is treated as exact | ✅ | `oracle-scan` `pull-oracle-unsafe-read` / `pull-oracle-confidence-ignored`; review `4.17` |
| 4.12 | Non-atomic pull update-then-read | `updatePriceFeeds` and the price read are separate steps, so a stale or attacker-chosen update is consumed (or the update is skipped) | ✅ | `oracle-scan` `pull-oracle-nonatomic-update`; review `4.17` |
| 4.13 | Pull-oracle update-fee griefing | `updatePriceFeeds` fee / refund handling lets an attacker grief updates or force a stale read by making the update revert | ❌ | Manual — review `4.17` pull-oracle sub-section |
| 4.14 | Pull-oracle exponent / publisher trust | Signed `expo` scaling mis-applied, or the per-publisher trust set (RedStone signers, API3 dAPI mapping) is unbounded / unverified | ❌ | Manual — review `4.17` pull-oracle sub-section |
| 4.15 | Optimistic-oracle liveness / dispute handling | An integration with an assert-and-dispute oracle (UMA Optimistic Oracle / OOv3, used by Polymarket, Across, Cozy, and similar schemes) reads or settles the value before its liveness window closes, treats a *disputed* assertion as resolved, or fails to handle the DVM-escalated outcome → a wrong or premature value settles the protocol | ✅ | `oracle-scan` `optimistic-oracle-unsettled-read`; review `4.17` (optimistic-oracle sub-section) |
| 4.16 | Optimistic-oracle bond / dispute economics | The dispute bond is smaller than the profit from a false assertion (cost-to-dispute < profit-from-corruption), the bond / reward accounting is mishandled, or an attacker can grief the liveness window (assert at a low-liveness moment, spam disputes) → an incorrect assertion goes unchallenged or honest resolution is delayed | ❌ | Manual — review `4.17` + economic `4.5` (cross-ref 22.7) |

## Detection Approach for Gaps

**4.4 — Multi-oracle inconsistency:** Detect contracts that import 2+ `AggregatorV3Interface` or similar. Check for deviation comparison logic between feeds. Flag when fallback oracle is used but no deviation check exists.

**4.5 — Oracle decimal mismatch:** Detect `latestRoundData()` calls where the result is used in arithmetic with hardcoded `1e8` or `1e18` without a `decimals()` call on the feed.

**4.6 — TWAP manipulation:** Detect Uniswap V3 `observe()` or `consult()` calls. Extract the observation window parameter. Flag windows under 1800 seconds.

**4.7 — Round completeness:** Pattern match `latestRoundData()` destructuring where `answeredInRound` is not compared against `roundId`. Simple Semgrep rule.

**4.9 — Oracle min/max-answer floor:** `oracle_guard_scan.py` flags `latestRoundData()` / `latestAnswer()` consumers that never compare the answer against the feed's `minAnswer` / `maxAnswer` bounds. The floor is exploitable whenever a listed collateral can trade below `minAnswer` — the protocol reads the clamped floor instead of the true (near-zero) price and lets the position stay solvent on paper.

**4.10 — Deprecated `latestAnswer()`:** Flag `latestAnswer()` / `latestRound()` calls. They return no `updatedAt` / `answeredInRound`, so neither the staleness (4.2) nor the round-completeness (4.7) check is possible — recommend migrating to `latestRoundData()` and validating both.

**4.11–4.14 — Pull-based oracles (Pyth / RedStone / API3):** No dedicated detector yet — reviewed in the `4.17` pull-oracle sub-section. Confirm the confidence band is checked (reject when `conf/price` exceeds a threshold), the update-and-read is atomic within one tx with a bounded age, update-fee handling can't be griefed into a stale read, and the signed `expo` scaling and publisher-trust set are correct.

**4.15–4.16 — Optimistic (assert-and-dispute) oracles (UMA-style):** A distinct oracle *type* — the value is asserted, challengeable during a liveness window, and only final once the window passes undisputed (or the DVM resolves a dispute). Reviewed in the `4.17` optimistic-oracle sub-section. Confirm the protocol reads/settles only after liveness has elapsed with no open dispute, that a disputed assertion is *not* treated as resolved (and the escalated outcome is handled), that the dispute bond is large enough that cost-to-dispute exceeds the profit from a false assertion (price the spread in the 4.5 economic lane, cross-ref 22.7), and that the liveness window can't be griefed (a low-liveness assertion, dispute spam) into settling a wrong value.
